//! Zero-database unit tests for `pm-service::verifier` (`#347` Slice 2).

use pm_data::{
    mock::{MockCertificateJob, MockModuleBuildJob, MockVerificationJob},
    DataError, MockVerifierRepo, VerifierWorkerRepository,
};
use pm_domain::*;
use pm_service::VerifierService;

fn trusted_caller(member: &str) -> WorkerCaller {
    WorkerCaller {
        member_id: Some(member.into()),
        trusted_verifier: true,
        roles: vec!["trusted_verifier".into()],
    }
}

fn draft_caller(member: Option<&str>) -> WorkerCaller {
    WorkerCaller {
        member_id: member.map(str::to_string),
        trusted_verifier: false,
        roles: vec!["draft_verifier".into()],
    }
}

fn admin_caller() -> WorkerCaller {
    WorkerCaller {
        member_id: Some("ops".into()),
        trusted_verifier: true,
        roles: vec!["admin".into()],
    }
}

fn prover_caller(member: &str) -> WorkerCaller {
    WorkerCaller {
        member_id: Some(member.into()),
        trusted_verifier: false,
        roles: vec!["prover".into()],
    }
}

fn heartbeat_req(worker_id: &str, version: &str, caps: &str) -> WorkerHeartbeatInput {
    WorkerHeartbeatInput {
        worker_id: worker_id.into(),
        backend: "lean".into(),
        worker_version: version.into(),
        max_concurrency: 2,
        active_jobs: 0,
        memory_tier: "16g".into(),
        available_memory_bytes: Some(16 * 1024 * 1024 * 1024),
        capabilities_json: caps.into(),
    }
}

#[tokio::test]
async fn certificate_completion_requires_the_members_own_heavy_session() {
    let repo = MockVerifierRepo::new();
    let svc = VerifierService::new(repo.clone(), "lean", HealthPolicyConfig::default());
    let owner = trusted_caller("alice");
    let now = 1_000.0;
    svc.record_heartbeat(
        &owner,
        &heartbeat_req("w-alice", "2.14.0", r#"{"protocol_version":2}"#),
        now,
    )
    .await
    .unwrap();
    repo.seed_workers(|state| {
        state.admissions.insert(
            "lease-grant".into(),
            WorkerAdmissionGrant {
                token_hash: "lease-grant".into(),
                member_id: "alice".into(),
                worker_id: "w-alice".into(),
                tier: "heavy".into(),
                baseline_id: "fixture".into(),
                expires_at: now + 60.0,
            },
        );
    });
    repo.seed_queue(|queue| {
        queue.certificate_jobs.push(MockCertificateJob {
            task_id: "fixture".into(),
            status: "CLAIMED".into(),
            worker_id: Some("w-alice".into()),
            worker_admission: Some("lease-grant".into()),
            lease_epoch: 2,
            lease_expires_at: Some(now + 90.0),
            ..Default::default()
        });
    });
    let req = CompleteCertificateJobRequest {
        task_id: "fixture".into(),
        worker_id: "w-alice".into(),
        lease_epoch: 2,
        merge_version: 1,
        admission_token_hash: "lease-grant".into(),
        outcome: CertificateJobOutcome::Failed(Some("example failure".into())),
        now,
    };
    assert!(matches!(
        svc.complete_certificate_job(&admin_caller(), &req).await,
        Err(DomainError::Forbidden(_))
    ));
    let expired = CompleteCertificateJobRequest {
        now: now + 61.0,
        ..req.clone()
    };
    assert!(matches!(
        svc.complete_certificate_job(&owner, &expired).await,
        Err(DomainError::Forbidden(_))
    ));
    svc.complete_certificate_job(&owner, &req).await.unwrap();
}

#[tokio::test]
async fn heartbeat_validates_roles_protocol_version_and_sanitizes_capabilities() {
    let repo = MockVerifierRepo::new();
    let svc = VerifierService::new(repo.clone(), "lean", HealthPolicyConfig::default());
    let now = 1_000.0;

    // Anonymous and prover-only callers are rejected.
    let req = heartbeat_req("w-alpha", "2.14.0", r#"{"protocol_version":2}"#);
    assert!(matches!(
        svc.record_heartbeat(&WorkerCaller::default(), &req, now)
            .await,
        Err(DomainError::Unauthorized(_))
    ));
    assert!(matches!(
        svc.record_heartbeat(&prover_caller("ada"), &req, now).await,
        Err(DomainError::Forbidden(_))
    ));
    // Draft verifier without member_id is rejected.
    assert!(matches!(
        svc.record_heartbeat(&draft_caller(None), &req, now).await,
        Err(DomainError::Forbidden(_))
    ));

    // Modern worker declaring protocol_version manages compatibility by protocol (#274)
    // and forged `profile_inventory_at` is stripped before persistence.
    let modern = heartbeat_req(
        "w-modern",
        "2.9.0",
        r#"{"protocol_version":2,"kinds":["L1","L2","AXIOMS"],"profile_inventory_at":999999}"#,
    );
    let resp = svc
        .record_heartbeat(&trusted_caller("alice"), &modern, now)
        .await
        .expect("modern heartbeat");
    assert!(resp.ok);
    assert!(!resp.update_available);
    assert_eq!(resp.protocol_version, Some(2));
    assert_eq!(resp.effective_kinds, vec!["L1", "L2", "AXIOMS"]);
    let stored = repo.get_worker("w-modern", now).await.unwrap().unwrap();
    assert!(!stored.capabilities_json.contains("profile_inventory_at"));

    // Legacy Lean worker < 2.10.0 without protocol_version is restricted to L2 and marked outdated.
    let legacy = heartbeat_req("w-legacy", "2.9.1", r#"{"kinds":["L1","L2","AXIOMS"]}"#);
    let legacy_resp = svc
        .record_heartbeat(&trusted_caller("alice"), &legacy, now)
        .await
        .expect("legacy heartbeat");
    assert!(legacy_resp.update_available);
    assert_eq!(legacy_resp.effective_kinds, vec!["L2"]);

    // Worker ownership conflict when another member tries to hijack the same worker_id.
    assert!(matches!(
        svc.record_heartbeat(&trusted_caller("bob"), &modern, now + 1.0)
            .await,
        Err(DomainError::Conflict(_))
    ));

    // Invalid inputs map to BadRequest.
    let bad_tier = WorkerHeartbeatInput {
        memory_tier: "64g".into(),
        ..modern.clone()
    };
    assert!(matches!(
        svc.record_heartbeat(&trusted_caller("alice"), &bad_tier, now)
            .await,
        Err(DomainError::BadRequest(_))
    ));
}

#[tokio::test]
async fn claim_respects_memory_tier_dispatch_health_and_slot_capacity() {
    let repo = MockVerifierRepo::new();
    let svc = VerifierService::new(repo.clone(), "lean", HealthPolicyConfig::default());
    let now = 2_000.0;
    let alice = trusted_caller("alice");

    // Register an 8g worker with max_concurrency = 1.
    let mut hb = heartbeat_req("w-8g", "2.14.0", r#"{"protocol_version":2}"#);
    hb.memory_tier = "8g".into();
    hb.max_concurrency = 1;
    svc.record_heartbeat(&alice, &hb, now).await.unwrap();

    // Seed a 16g job and an 8g job.
    repo.seed_queue(|q| {
        q.verification_jobs.push(MockVerificationJob {
            job_id: "vj_heavy".into(),
            memory_tier: "16g".into(),
            priority: 10,
            created_at: now - 5.0,
            seq: 1,
            ..Default::default()
        });
        q.verification_jobs.push(MockVerificationJob {
            job_id: "vj_light".into(),
            memory_tier: "8g".into(),
            priority: 1,
            created_at: now - 2.0,
            seq: 2,
            ..Default::default()
        });
    });

    // 8g worker skips 16g job and claims 8g job.
    let claimed = svc
        .claim_verification_job(
            &alice,
            &ClaimJobInput {
                worker_id: "w-8g".into(),
                backend: "lean".into(),
                ..Default::default()
            },
            now,
        )
        .await
        .unwrap()
        .expect("should claim 8g job");
    assert_eq!(claimed.job_id, "vj_light");
    assert_eq!(claimed.lease_epoch, 1);

    // Worker is now at max_concurrency=1, so second claim returns None.
    repo.seed_queue(|q| {
        q.verification_jobs.push(MockVerificationJob {
            job_id: "vj_light_2".into(),
            memory_tier: "8g".into(),
            created_at: now,
            seq: 3,
            ..Default::default()
        });
    });
    assert!(svc
        .claim_verification_job(
            &alice,
            &ClaimJobInput {
                worker_id: "w-8g".into(),
                backend: "lean".into(),
                ..Default::default()
            },
            now + 1.0,
        )
        .await
        .unwrap()
        .is_none());

    // Heartbeat extends the lease; wrong epoch returns Conflict.
    let next_exp = svc
        .heartbeat_verification_job(&alice, "vj_light", "w-8g", 1, Some(120.0), now + 10.0)
        .await
        .expect("heartbeat succeeds");
    assert!((next_exp - (now + 130.0)).abs() < 1e-6);
    assert!(matches!(
        svc.heartbeat_verification_job(&alice, "vj_light", "w-8g", 99, Some(120.0), now + 10.0)
            .await,
        Err(DomainError::Conflict(_))
    ));
}

#[tokio::test]
async fn env_fault_requeues_triggers_auto_cooldown_and_preserves_active_cooldown() {
    let repo = MockVerifierRepo::new();
    let policy = HealthPolicyConfig {
        env_streak: 2,
        cooldown_min_seconds: 60,
        cooldown_max_seconds: 1800,
        ..Default::default()
    };
    let svc = VerifierService::new(repo.clone(), "lean", policy);
    let now = 3_000.0;
    let alice = trusted_caller("alice");

    svc.record_heartbeat(
        &alice,
        &heartbeat_req("w-flaky", "2.14.0", r#"{"protocol_version":2}"#),
        now,
    )
    .await
    .unwrap();

    repo.seed_queue(|q| {
        q.verification_jobs.push(MockVerificationJob {
            job_id: "vj_retry".into(),
            max_attempts: 3,
            created_at: now - 1.0,
            seq: 1,
            ..Default::default()
        });
        q.verification_jobs.push(MockVerificationJob {
            job_id: "vj_inflight".into(),
            max_attempts: 3,
            created_at: now,
            seq: 2,
            ..Default::default()
        });
    });

    // Claim both jobs (max_concurrency = 2).
    let job1 = svc
        .claim_verification_job(
            &alice,
            &ClaimJobInput {
                worker_id: "w-flaky".into(),
                backend: "lean".into(),
                ..Default::default()
            },
            now,
        )
        .await
        .unwrap()
        .unwrap();
    let inflight = svc
        .claim_verification_job(
            &alice,
            &ClaimJobInput {
                worker_id: "w-flaky".into(),
                backend: "lean".into(),
                ..Default::default()
            },
            now,
        )
        .await
        .unwrap()
        .unwrap();

    let env_report = VerifyResultReport {
        ok: false,
        guard_ok: true,
        backend: "lean".into(),
        compiler_checked: false,
        duration_ms: 420,
        diagnostic: "cannot connect to the docker daemon".into(),
        ..Default::default()
    };

    // First ENV_FAULT: requeued (attempts 1 < max 3), env_streak becomes 1, no cooldown yet.
    let out1 = svc
        .complete_verification_job(
            &alice,
            &CompleteJobInput {
                job_id: job1.job_id.clone(),
                worker_id: "w-flaky".into(),
                lease_epoch: job1.lease_epoch,
                report: env_report.clone(),
            },
            now + 5.0,
        )
        .await
        .unwrap();
    assert_eq!(out1.execution_class, Some(ExecutionClass::EnvFault));
    assert!(out1.retryable);
    assert!(!out1.counts_toward_job_outcome);
    let w_after_1 = repo
        .get_worker("w-flaky", now + 5.0)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(w_after_1.jobs_failed_env, 1);
    assert_eq!(w_after_1.env_streak, 1);
    assert!(w_after_1.cooldown_until.is_none());

    // Re-claim the requeued job and hit a second ENV_FAULT -> trips WORKER_AUTO_COOLDOWN (60s).
    let job1_retry = svc
        .claim_verification_job(
            &alice,
            &ClaimJobInput {
                worker_id: "w-flaky".into(),
                backend: "lean".into(),
                ..Default::default()
            },
            now + 6.0,
        )
        .await
        .unwrap()
        .expect("requeued job should be claimable again");
    assert_eq!(job1_retry.job_id, job1.job_id);
    assert_eq!(job1_retry.lease_epoch, 2);

    svc.complete_verification_job(
        &alice,
        &CompleteJobInput {
            job_id: job1_retry.job_id,
            worker_id: "w-flaky".into(),
            lease_epoch: job1_retry.lease_epoch,
            report: env_report,
        },
        now + 10.0,
    )
    .await
    .unwrap();

    let w_cooled = repo
        .get_worker("w-flaky", now + 10.0)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(w_cooled.cooldown_until, Some(now + 70.0));
    assert_eq!(w_cooled.cooldown_level, 1);
    assert_eq!(
        w_cooled.cooldown_reason.as_deref(),
        Some("ENV_FAULT_STREAK")
    );

    // While in cooldown, worker cannot claim new jobs.
    assert!(svc
        .claim_verification_job(
            &alice,
            &ClaimJobInput {
                worker_id: "w-flaky".into(),
                backend: "lean".into(),
                ..Default::default()
            },
            now + 20.0,
        )
        .await
        .unwrap()
        .is_none());

    // An earlier in-flight healthy completion CANNOT lift an active cooldown.
    let ok_out = svc
        .complete_verification_job(
            &alice,
            &CompleteJobInput {
                job_id: inflight.job_id,
                worker_id: "w-flaky".into(),
                lease_epoch: inflight.lease_epoch,
                report: VerifyResultReport {
                    ok: true,
                    guard_ok: true,
                    backend: "lean".into(),
                    compiler_checked: true,
                    duration_ms: 800,
                    ..Default::default()
                },
            },
            now + 25.0,
        )
        .await
        .unwrap();
    assert!(ok_out.effective_ok);
    let w_still_cooled = repo
        .get_worker("w-flaky", now + 25.0)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(w_still_cooled.cooldown_until, Some(now + 70.0));
    assert_eq!(w_still_cooled.jobs_completed, 1);

    let events = svc
        .list_health_events(&admin_caller(), None, 10)
        .await
        .unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].event, "WORKER_AUTO_COOLDOWN");
}

#[tokio::test]
async fn certificate_admission_and_trusted_build_guards_work() {
    let repo = MockVerifierRepo::new();
    let svc = VerifierService::new(repo.clone(), "lean", HealthPolicyConfig::default());
    let now = 4_000.0;
    let draft = draft_caller(Some("bob"));
    let trusted = trusted_caller("alice");

    svc.record_heartbeat(
        &draft,
        &heartbeat_req("w-bob", "2.14.0", r#"{"protocol_version":2}"#),
        now,
    )
    .await
    .unwrap();
    svc.record_heartbeat(
        &trusted,
        &heartbeat_req("w-alice", "2.14.0", r#"{"protocol_version":2}"#),
        now,
    )
    .await
    .unwrap();

    repo.seed_queue(|q| {
        q.certificate_jobs.push(MockCertificateJob {
            task_id: "task-1".into(),
            baseline_id: "base-v1".into(),
            created_at: now - 1.0,
            ..Default::default()
        });
        q.module_build_jobs.push(MockModuleBuildJob {
            build_key: "mb-1".into(),
            module: "Goldbach.Aux".into(),
            backend: "lean".into(),
            baseline_id: Some("base-v1".into()),
            created_at: now - 1.0,
            seq: 1,
            ..Default::default()
        });
    });

    // Roles alone cannot claim a private certificate source.
    for caller in [&trusted, &admin_caller()] {
        assert!(matches!(
            svc.claim_certificate_job(
                caller,
                &ClaimCertificateInput {
                    worker_id: "w-alice".into(),
                    baseline_id: "base-v1".into(),
                    ..Default::default()
                },
                now,
            )
            .await,
            Err(DomainError::Forbidden(_))
        ));
    }

    // Draft worker without admission cannot claim certificate or module build.
    assert!(matches!(
        svc.claim_certificate_job(
            &draft,
            &ClaimCertificateInput {
                worker_id: "w-bob".into(),
                baseline_id: "base-v1".into(),
                ..Default::default()
            },
            now,
        )
        .await,
        Err(DomainError::Forbidden(_))
    ));
    assert!(matches!(
        svc.claim_module_build_job(
            &draft,
            &ClaimBuildInput {
                worker_id: "w-bob".into(),
                backend: "lean".into(),
                ..Default::default()
            },
            now,
        )
        .await,
        Err(DomainError::Forbidden(_))
    ));

    repo.seed_workers(|s| {
        for (token_hash, tier, member_id, worker_id, expires_at) in [
            ("tok_shared", "basic", "bob", "w-bob", now + 600.0),
            ("tok_adv", "heavy", "bob", "w-bob", now + 600.0),
            ("tok_expired", "heavy", "bob", "w-bob", now),
            ("tok_worker", "heavy", "bob", "w-other", now + 600.0),
            ("tok_member", "heavy", "alice", "w-bob", now + 600.0),
        ] {
            s.admissions.insert(
                token_hash.into(),
                WorkerAdmissionGrant {
                    token_hash: token_hash.into(),
                    member_id: member_id.into(),
                    worker_id: worker_id.into(),
                    tier: tier.into(),
                    baseline_id: "base-v1".into(),
                    expires_at,
                },
            );
        }
    });
    for (caller, token_hash, baseline_id) in [
        (&draft, "tok_shared", "base-v1"),
        (&draft, "tok_expired", "base-v1"),
        (&draft, "tok_worker", "base-v1"),
        (&draft, "tok_member", "base-v1"),
        (&draft, "tok_adv", "base-other"),
        (&admin_caller(), "tok_adv", "base-v1"),
    ] {
        assert!(matches!(
            svc.claim_certificate_job(
                caller,
                &ClaimCertificateInput {
                    worker_id: "w-bob".into(),
                    baseline_id: baseline_id.into(),
                    admission_token_hash: Some(token_hash.into()),
                    ..Default::default()
                },
                now,
            )
            .await,
            Err(DomainError::Forbidden(_))
        ));
    }

    let cert = svc
        .claim_certificate_job(
            &draft,
            &ClaimCertificateInput {
                worker_id: "w-bob".into(),
                baseline_id: "base-v1".into(),
                admission_token_hash: Some("tok_adv".into()),
                image: Some("img@sha256:aaa".into()),
                lease_ttl_seconds: Some(300.0),
            },
            now,
        )
        .await
        .unwrap()
        .expect("advanced admission claims certificate");
    assert_eq!(cert.task_id, "task-1");

    // Trusted worker claims and completes module build cleanly.
    let build = svc
        .claim_module_build_job(
            &trusted,
            &ClaimBuildInput {
                worker_id: "w-alice".into(),
                backend: "lean".into(),
                baseline_id: Some("base-v1".into()),
                lease_ttl_seconds: None,
            },
            now,
        )
        .await
        .unwrap()
        .expect("trusted worker claims build");
    assert_eq!(build.build_key, "mb-1");
    svc.complete_module_build_job(
        &trusted,
        &CompleteModuleBuildJobRequest {
            build_key: build.build_key,
            worker_id: "w-alice".into(),
            lease_epoch: build.lease_epoch,
            ok: true,
            diagnostic: String::new(),
            now: now + 20.0,
        },
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn admin_cooldown_metrics_and_storage_fault_mapping() {
    let repo = MockVerifierRepo::new();
    let svc = VerifierService::new(repo.clone(), "lean", HealthPolicyConfig::default());
    let now = 5_000.0;
    let alice = trusted_caller("alice");
    let admin = admin_caller();

    svc.record_heartbeat(
        &alice,
        &heartbeat_req("w-ops", "2.14.0", r#"{"protocol_version":2}"#),
        now,
    )
    .await
    .unwrap();

    // Non-admin cannot set cooldown or view health events.
    assert!(matches!(
        svc.set_worker_cooldown(
            &alice,
            &SetWorkerCooldownInput {
                worker_id: "w-ops".into(),
                scope: CooldownScope::Worker,
                duration_seconds: Some(300),
                reason: "maintenance".into(),
            },
            now,
        )
        .await,
        Err(DomainError::Forbidden(_))
    ));

    // Admin sets member cooldown and releases it.
    let ev1 = svc
        .set_worker_cooldown(
            &admin,
            &SetWorkerCooldownInput {
                worker_id: "w-ops".into(),
                scope: CooldownScope::Member,
                duration_seconds: Some(300),
                reason: "member inspection".into(),
            },
            now,
        )
        .await
        .unwrap();
    assert_eq!(ev1.event, "MANUAL_COOLDOWN");

    let metrics = svc.pool_metrics(now + 10.0).await.unwrap();
    assert_eq!(metrics.total_workers, 1);
    assert_eq!(metrics.online_workers, 1);
    assert_eq!(metrics.cooldown_workers, 1);
    assert_eq!(metrics.total_slots, 2);

    let ev2 = svc
        .set_worker_cooldown(
            &admin,
            &SetWorkerCooldownInput {
                worker_id: "w-ops".into(),
                scope: CooldownScope::Member,
                duration_seconds: None,
                reason: "clear cooldown".into(),
            },
            now + 15.0,
        )
        .await
        .unwrap();
    assert_eq!(ev2.event, "MANUAL_RELEASE");

    let after_first = svc
        .list_health_events(&admin, Some(ev1.id), 50)
        .await
        .unwrap();
    assert_eq!(after_first.len(), 1);
    assert_eq!(after_first[0].id, ev2.id);

    assert!(matches!(
        svc.list_health_events(&admin, Some(-1), 10).await,
        Err(DomainError::BadRequest(_))
    ));

    // Pool timeout maps cleanly to ServiceUnavailable.
    repo.fail_next_worker_op(DataError::PoolTimeout("saturated".into()));
    assert!(matches!(
        svc.pool_metrics(now + 20.0).await,
        Err(DomainError::ServiceUnavailable(_))
    ));
}

#[test]
fn classification_handles_oom_lean_diag_and_transport() {
    use pm_service::verifier::classification::classify_verify_result;

    let oom = classify_verify_result(&VerifyResultReport {
        ok: false,
        guard_ok: true,
        backend: "lean".into(),
        compiler_checked: false,
        compile_cgroup_oom_kill: true,
        diagnostic: "killed".into(),
        ..Default::default()
    });
    assert_eq!(oom.execution_class, Some(ExecutionClass::ResourceLimit));
    assert!(oom.confirmed_oom);
    assert!(oom.retryable);

    let diag = classify_verify_result(&VerifyResultReport {
        ok: false,
        guard_ok: true,
        backend: "lean".into(),
        compiler_checked: true,
        diagnostic: "Proof.lean:4:2: error: unsolved goals".into(),
        ..Default::default()
    });
    assert_eq!(diag.execution_class, Some(ExecutionClass::LeanDiag));
    assert!(!diag.retryable);
    assert!(diag.counts_toward_job_outcome);

    let transport = classify_verify_result(&VerifyResultReport {
        ok: false,
        guard_ok: true,
        backend: "lean".into(),
        compiler_checked: false,
        diagnostic: "HTTP Error 499: connection reset by peer".into(),
        ..Default::default()
    });
    assert_eq!(transport.execution_class, Some(ExecutionClass::Transport));
    assert!(transport.retryable);
}

#[tokio::test]
async fn job_heartbeat_enforces_worker_ownership_and_metrics_render_includes_pool() {
    let repo = MockVerifierRepo::new();
    let svc = VerifierService::new(repo.clone(), "lean", HealthPolicyConfig::default());
    let now = 6_000.0;
    let alice = trusted_caller("alice");
    let bob = draft_caller(Some("bob"));

    svc.record_heartbeat(
        &alice,
        &heartbeat_req("w-own", "2.14.0", r#"{"protocol_version":2}"#),
        now,
    )
    .await
    .unwrap();

    // Another member cannot renew or complete Alice's worker leases.
    assert!(matches!(
        svc.heartbeat_verification_job(&bob, "vj_1", "w-own", 1, None, now + 5.0)
            .await,
        Err(DomainError::Forbidden(_))
    ));
    assert!(matches!(
        svc.heartbeat_module_build_job(&bob, "mb_1", "w-own", 1, None, now + 5.0)
            .await,
        Err(DomainError::Forbidden(_))
    ));

    // Certificate claim infers baseline_id from heavy admission grant when omitted.
    svc.record_heartbeat(
        &bob,
        &heartbeat_req("w-bob-cert", "2.14.0", r#"{"protocol_version":2}"#),
        now,
    )
    .await
    .unwrap();
    repo.seed_workers(|s| {
        s.admissions.insert(
            "tok_heavy_infer".into(),
            WorkerAdmissionGrant {
                token_hash: "tok_heavy_infer".into(),
                member_id: "bob".into(),
                worker_id: "w-bob-cert".into(),
                tier: "heavy".into(),
                baseline_id: "base-infer".into(),
                expires_at: now + 600.0,
            },
        );
        s.metrics = DbMetricsSnapshot {
            verification_jobs: vec![VerificationJobBucket {
                status: "QUEUED".into(),
                memory_tier: "8g".into(),
                count: 2,
            }],
            shared_sampling_total: 1.0,
            ..Default::default()
        };
    });
    repo.seed_queue(|q| {
        q.certificate_jobs.push(MockCertificateJob {
            task_id: "task-infer".into(),
            merge_version: 1,
            source_sha256: "abc".into(),
            baseline_id: "base-infer".into(),
            baseline_json: "{}".into(),
            status: "QUEUED".into(),
            created_at: now - 1.0,
            ..Default::default()
        });
    });

    let claimed = svc
        .claim_certificate_job(
            &bob,
            &ClaimCertificateInput {
                worker_id: "w-bob-cert".into(),
                baseline_id: String::new(),
                admission_token_hash: Some("tok_heavy_infer".into()),
                ..Default::default()
            },
            now,
        )
        .await
        .unwrap()
        .expect("baseline inferred from heavy admission");
    assert_eq!(claimed.task_id, "task-infer");

    let text = svc
        .render_prometheus_metrics(
            Some(&HostRuntimeMetrics {
                db_pool_connections: 4,
                db_pool_idle_connections: 3,
                reclaim_leader_runs_total: 2,
                http_requests_total: 11,
                ..Default::default()
            }),
            now,
        )
        .await
        .unwrap();
    assert!(text.contains("proofmesh_verification_jobs{memory_tier=\"8g\",status=\"QUEUED\"} 2\n"));
    assert!(text.contains("proofmesh_verifier_workers{state=\"online\"} 2\n"));
    assert!(text.contains("proofmesh_rust_db_pool_connections{state=\"active\"} 1\n"));
    assert!(text.contains("proofmesh_rust_http_requests_total 11\n"));
}
