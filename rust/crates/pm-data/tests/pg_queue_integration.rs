//! Real PostgreSQL 16 concurrency & chaos tests for Phase 2 (`#346`):
//! - 8x20 `FOR UPDATE SKIP LOCKED` contention (zero duplicate claims, trigger `active_jobs` exact)
//! - Epoch + worker_id writeback fencing on verification, certificate, and module build queues
//! - Cross-connection `LISTEN/NOTIFY` wakeup & fallback timeout via `PgQueueNotifier`
//! - Multi-instance single-active `LeaseReclaimer` (`pg_try_advisory_xact_lock`) & PG triggers
//! - Rust `db-load` namespace protection (existing `pm_bench_*` untouched) + real benchmark run

use pm_data::bench::run_db_load;
use pm_data::{
    queue_channel_for_schema, DataError, DbLoadConfig, DbLoadWorkload, LeaseReclaimer,
    PgPoolConfig, PgPoolHandle, PgQueueNotifier, PgRepositories, VerifierQueueRepository,
};
use pm_domain::*;
use sqlx::Row;
use std::collections::HashSet;
use std::env;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::task::JoinSet;

fn bootstrap_schema(dsn: &str, schema: &str) {
    const BOOTSTRAP: &str = "
import os, sys
from proofmesh.db import ProofMeshDB
ProofMeshDB(dsn=os.environ['PROOFMESH_DATABASE_URL'], schema=sys.argv[1]).close()
";
    let status =
        Command::new(env::var_os("PROOFMESH_TEST_PYTHON").unwrap_or_else(|| "python3".into()))
            .current_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.."))
            .env("PYTHONDONTWRITEBYTECODE", "1")
            .env("PROOFMESH_DATABASE_URL", dsn)
            .arg("-c")
            .arg(BOOTSTRAP)
            .arg(schema)
            .status()
            .expect("launch Python schema bootstrapper");
    assert!(status.success(), "canonical schema bootstrap failed");
}

async fn exercise_pg_phase2(dsn: &str, schema: &str) {
    let pool = PgPoolHandle::connect(&PgPoolConfig {
        max_connections: 16,
        acquire_timeout: Duration::from_secs(10),
        statement_timeout: Some(Duration::from_secs(15)),
        ..PgPoolConfig::new(dsn).with_schema(schema)
    })
    .await
    .unwrap();
    let channel = queue_channel_for_schema(Some(schema));
    let repo = PgRepositories::new(pool.clone()).with_notify_channel(channel.clone());

    // Seed base task, node, 8 workers, and 160 queued verification jobs for 8x20 SKIP LOCKED test.
    {
        let mut tx = pool.begin_read_write().await.unwrap();
        sqlx::query(
            "INSERT INTO tasks(task_id, module_name, frozen_statement, imports, backend)
             VALUES ('t1', 'Demo.Queue', 'True', '[]', 'lean')",
        )
        .execute(&mut *tx)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO nodes(task_id, node_id, status, statement, imports)
             VALUES ('t1', 'n1', 'OPEN', 'True', '[]')",
        )
        .execute(&mut *tx)
        .await
        .unwrap();
        for w in 0..8 {
            let wid = format!("worker-{w}");
            sqlx::query(
                "INSERT INTO verifier_workers(worker_id, trusted, member_id, backend, max_concurrency, last_heartbeat_at)
                 VALUES ($1, 1, 'ada', 'lean', 32, 100.0)",
            )
            .bind(&wid)
            .execute(&mut *tx)
            .await
            .unwrap();
        }
        for i in 0..160_i32 {
            let jid = format!("vj_{i:04}");
            sqlx::query(
                "INSERT INTO verification_jobs(job_id, kind, backend, status, source, created_at, priority, task_id, node_id)
                 VALUES ($1, 'L1', 'lean', 'QUEUED', 'theorem x : True := trivial', $2, $3, 't1', 'n1')",
            )
            .bind(&jid)
            .bind(100.0 + i as f64 * 0.01)
            .bind(i % 5)
            .execute(&mut *tx)
            .await
            .unwrap();
        }
        tx.commit().await.unwrap();
    }

    // 1. 8x20 concurrent FOR UPDATE SKIP LOCKED contention test.
    let mut set = JoinSet::new();
    for w in 0..8 {
        let repo = repo.clone();
        set.spawn(async move {
            let worker_id = format!("worker-{w}");
            let mut claimed = Vec::with_capacity(20);
            for _ in 0..20 {
                let job = repo
                    .claim_verification_job(&ClaimVerificationJobRequest {
                        worker_id: worker_id.clone(),
                        worker_member_id: Some("ada".into()),
                        backend: "lean".into(),
                        kinds: vec!["L1".into()],
                        lease_ttl_seconds: 60.0,
                        now: 200.0,
                        ..Default::default()
                    })
                    .await
                    .unwrap()
                    .expect("expected 160 total jobs for 8x20 workers");
                claimed.push((worker_id.clone(), job));
            }
            claimed
        });
    }

    let mut all_claimed = Vec::with_capacity(160);
    while let Some(res) = set.join_next().await {
        all_claimed.extend(res.unwrap());
    }
    assert_eq!(all_claimed.len(), 160);
    let unique_ids: HashSet<&str> = all_claimed.iter().map(|(_, j)| j.job_id.as_str()).collect();
    assert_eq!(unique_ids.len(), 160, "SKIP LOCKED must never double-claim");

    // Queue is now drained.
    assert!(repo
        .claim_verification_job(&ClaimVerificationJobRequest {
            worker_id: "worker-0".into(),
            backend: "lean".into(),
            lease_ttl_seconds: 60.0,
            now: 200.0,
            ..Default::default()
        })
        .await
        .unwrap()
        .is_none());

    // Sum of active_jobs across all 8 workers equals 160 before completion.
    let total_active_before: i64 =
        sqlx::query_scalar("SELECT coalesce(sum(active_jobs), 0)::bigint FROM verifier_workers")
            .fetch_one(pool.pool())
            .await
            .unwrap();
    assert_eq!(total_active_before, 160);

    // 2. Epoch & worker fence check on one claimed job before completing all 160.
    let (sample_worker, sample_job) = all_claimed[0].clone();
    assert!(matches!(
        repo.heartbeat_verification_job(&HeartbeatJobRequest {
            job_id: sample_job.job_id.clone(),
            worker_id: sample_worker.clone(),
            lease_epoch: sample_job.lease_epoch + 1,
            lease_ttl_seconds: 30.0,
            now: 205.0,
        })
        .await,
        Err(DataError::Conflict(_))
    ));
    assert!(matches!(
        repo.complete_verification_job(&CompleteVerificationJobRequest {
            job_id: sample_job.job_id.clone(),
            worker_id: "wrong-worker".into(),
            lease_epoch: sample_job.lease_epoch,
            terminal_status: VerificationTerminalStatus::Done,
            result_json: Some("{\"ok\":true}".into()),
            completion_digest: None,
            execution_class: None,
            retryable: None,
            counts_toward_job_outcome: None,
            now: 205.0,
        })
        .await,
        Err(DataError::Conflict(_))
    ));

    // Valid heartbeat succeeds.
    let new_expiry = repo
        .heartbeat_verification_job(&HeartbeatJobRequest {
            job_id: sample_job.job_id.clone(),
            worker_id: sample_worker.clone(),
            lease_epoch: sample_job.lease_epoch,
            lease_ttl_seconds: 90.0,
            now: 210.0,
        })
        .await
        .unwrap();
    assert_eq!(new_expiry, 300.0);

    // 3. Connect PgQueueNotifier BEFORE completing jobs to verify cross-connection LISTEN/NOTIFY.
    let mut notifier = PgQueueNotifier::connect(&pool, channel.clone(), Duration::from_millis(80))
        .await
        .unwrap();
    // Fallback timeout returns Ok(None) when quiet.
    assert!(notifier.wait_for_event().await.unwrap().is_none());

    // Complete all 160 jobs concurrently; PG trigger `release_verifier_slot` must bring active_jobs to 0.
    let mut complete_set = JoinSet::new();
    for (worker_id, job) in all_claimed {
        let repo = repo.clone();
        complete_set.spawn(async move {
            repo.complete_verification_job(&CompleteVerificationJobRequest {
                job_id: job.job_id,
                worker_id,
                lease_epoch: job.lease_epoch,
                terminal_status: VerificationTerminalStatus::Done,
                result_json: Some("{\"ok\":true}".into()),
                completion_digest: Some("sha256_ok".into()),
                execution_class: Some("LEAN_DIAG".into()),
                retryable: Some(false),
                counts_toward_job_outcome: Some(true),
                now: 220.0,
            })
            .await
            .unwrap();
        });
    }
    while let Some(res) = complete_set.join_next().await {
        res.unwrap();
    }

    let event = notifier
        .wait_for_event()
        .await
        .unwrap()
        .expect("expected PG LISTEN/NOTIFY event after job completion");
    assert_eq!(event.channel, channel);
    assert!(event.payload.starts_with("verification_completed:"));

    let total_active_after: i64 =
        sqlx::query_scalar("SELECT coalesce(sum(active_jobs), 0)::bigint FROM verifier_workers")
            .fetch_one(pool.pool())
            .await
            .unwrap();
    assert_eq!(
        total_active_after, 0,
        "PG trigger release_verifier_slot must return active_jobs to exact 0"
    );

    // 4. Certificate & module build queues + trigger active_jobs accuracy.
    const CERTIFICATE_SOURCE: &str =
        "import Mathlib\n\n-- fixture \u{6D4B}\ntheorem Conjectures.Demo.Queue : True := by trivial\n";
    const SOURCE_SHA256: &str = "43d0029f00bf0d36819964068a558699caceb04287d1e3ca21823114159c5ff7";
    const OVERLAY_REF: &str =
        "Aux.Shared@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    {
        let mut tx = pool.begin_read_write().await.unwrap();
        sqlx::query(
            "INSERT INTO verifier_admissions(token_hash, member_id, worker_id, tier, baseline_id, expires_at)
             VALUES ('adm_ok', 'ada', 'worker-0', 'heavy', 'base1', 900.0)",
        )
        .execute(&mut *tx)
        .await
        .unwrap();
        sqlx::query(
            "UPDATE tasks SET module_name = 'Conjectures.Demo.Queue', merge_version = 1,
                 merged_source = $1, allowed_imports = '[\"Mathlib\",\"Aux.Shared\"]'
             WHERE task_id = 't1'",
        )
        .bind(CERTIFICATE_SOURCE)
        .execute(&mut *tx)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO tasks(task_id, module_name, frozen_statement, imports, backend, merge_version, merged_source)
             VALUES ('missing-source', 'Conjectures.Demo.Missing', 'True', '[]', 'lean', 1, NULL),
                    ('stale-version', 'Conjectures.Demo.Stale', 'True', '[]', 'lean', 2, $1),
                    ('wrong-digest', 'Conjectures.Demo.Wrong', 'True', '[]', 'lean', 1, $1)",
        )
        .bind(CERTIFICATE_SOURCE)
        .execute(&mut *tx)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO certificate_jobs(task_id, merge_version, source_sha256, baseline_id, baseline_json, created_at)
             VALUES ('missing-source', 1, $1, 'base1', '{}', 90.0),
                    ('stale-version', 1, $1, 'base1', '{}', 91.0),
                    ('wrong-digest', 1, repeat('0', 64), 'base1', '{}', 92.0)",
        )
        .bind(SOURCE_SHA256)
        .execute(&mut *tx)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO certificate_jobs(
                 task_id, merge_version, source_sha256, baseline_id, baseline_json, created_at,
                 overlay_modules, required_imports, overlay_profile, required_profile, required_modules
             ) VALUES ('t1', 1, $1, 'base1', '{}', 100.0, $2, '[\"Aux.Static\"]',
                       '[\"leanprover/lean4:v4.36.0\",null]', 'heavy', '[]')",
        )
        .bind(SOURCE_SHA256)
        .bind(serde_json::json!([OVERLAY_REF]).to_string())
        .execute(&mut *tx)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO module_build_jobs(build_key, module, backend, status, baseline_id, created_at, updated_at)
             VALUES ('bk_1', 'Lib.Core', 'lean', 'QUEUED', 'base1', 100.0, 100.0)",
        )
        .execute(&mut *tx)
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    let certificate_claim = ClaimCertificateJobRequest {
        worker_id: "worker-0".into(),
        worker_member_id: "ada".into(),
        worker_admission: "adm_ok".into(),
        baseline_id: "base1".into(),
        image: Some("img:v1".into()),
        lease_ttl_seconds: 30.0,
        now: 300.0,
    };
    for rejected_claim in [
        ClaimCertificateJobRequest {
            now: 900.0,
            ..certificate_claim.clone()
        },
        ClaimCertificateJobRequest {
            worker_admission: String::new(),
            ..certificate_claim.clone()
        },
        ClaimCertificateJobRequest {
            worker_member_id: "other-member".into(),
            ..certificate_claim.clone()
        },
    ] {
        assert!(repo
            .claim_certificate_job(&rejected_claim)
            .await
            .unwrap()
            .is_none());
    }
    let mut task_update = pool.begin_read_write().await.unwrap();
    sqlx::query("SELECT task_id FROM tasks WHERE task_id = 't1' FOR UPDATE")
        .execute(&mut *task_update)
        .await
        .unwrap();
    assert!(repo
        .claim_certificate_job(&certificate_claim)
        .await
        .unwrap()
        .is_none());
    task_update.rollback().await.unwrap();

    let cert = repo
        .claim_certificate_job(&certificate_claim)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(cert.task_id, "t1");
    assert_eq!(cert.merge_version, 1);
    assert_eq!(cert.source, CERTIFICATE_SOURCE);
    assert_eq!(cert.source_sha256, SOURCE_SHA256);
    assert_eq!(cert.module, "Conjectures.Demo.Queue");
    assert_eq!(cert.statement, "True");
    assert_eq!(cert.allowed_imports, ["Mathlib", "Aux.Shared"]);
    assert_eq!(cert.overlay_modules, [OVERLAY_REF]);
    assert_eq!(cert.required_imports, ["Aux.Static"]);
    assert_eq!(
        cert.overlay_profile.as_deref(),
        Some(r#"["leanprover/lean4:v4.36.0",null]"#)
    );
    assert_eq!(cert.required_profile.as_deref(), Some("heavy"));
    assert!(cert.required_modules.is_empty());
    let unclaimed: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM certificate_jobs
         WHERE status = 'QUEUED' AND attempts = 0 AND worker_id IS NULL",
    )
    .fetch_one(pool.pool())
    .await
    .unwrap();
    assert_eq!(unclaimed, 3);
    let build = repo
        .claim_module_build_job(&ClaimModuleBuildJobRequest {
            worker_id: "worker-0".into(),
            backend: "lean".into(),
            baseline_id: Some("base1".into()),
            lease_ttl_seconds: 30.0,
            now: 300.0,
        })
        .await
        .unwrap()
        .unwrap();
    let w0_active: i32 =
        sqlx::query_scalar("SELECT active_jobs FROM verifier_workers WHERE worker_id = 'worker-0'")
            .fetch_one(pool.pool())
            .await
            .unwrap();
    assert_eq!(w0_active, 2);

    // Use one pinned merged source and a synthetic artifact with non-UTF-8
    // bytes to verify the database preserves the worker's exact result.
    let source = "toy source";
    let source_sha256 = "e8f9967f4cb7b1b19f35312aeec5923cd37b6250af5fc148a2e110ddc3314be3";
    let artifact = b"KPRF\x01\x00\xff\x80test";
    let artifact_sha256 = "ce9fcb3142ecb21459686b73065c2e80bd63c0c892bcbf2df2212874ab709ced";
    let dependencies = [CertificateDependency {
        module: "Demo.Dependency".into(),
        sha256: "a".repeat(64),
    }];
    sqlx::query("UPDATE tasks SET merged_source = $1, merge_version = $2 WHERE task_id = $3")
        .bind(source)
        .bind(cert.merge_version)
        .bind(&cert.task_id)
        .execute(pool.pool())
        .await
        .unwrap();
    sqlx::query("UPDATE certificate_jobs SET source_sha256 = $1 WHERE task_id = $2")
        .bind(source_sha256)
        .bind(&cert.task_id)
        .execute(pool.pool())
        .await
        .unwrap();

    let completion = CompleteCertificateJobRequest {
        task_id: cert.task_id,
        worker_id: "worker-0".into(),
        lease_epoch: cert.lease_epoch,
        merge_version: cert.merge_version,
        admission_token_hash: "adm_ok".into(),
        outcome: CertificateJobOutcome::Ready(CertificateArtifact {
            source_sha256: source_sha256.into(),
            sha256: artifact_sha256.into(),
            bytes: artifact.to_vec(),
            dependencies: dependencies.to_vec(),
        }),
        now: 310.0,
    };
    for invalid in [
        CompleteCertificateJobRequest {
            lease_epoch: completion.lease_epoch - 1,
            ..completion.clone()
        },
        CompleteCertificateJobRequest {
            now: cert.lease_expires_at,
            ..completion.clone()
        },
        CompleteCertificateJobRequest {
            merge_version: completion.merge_version + 1,
            ..completion.clone()
        },
        CompleteCertificateJobRequest {
            admission_token_hash: String::new(),
            ..completion.clone()
        },
        CompleteCertificateJobRequest {
            admission_token_hash: "other-admission".into(),
            ..completion.clone()
        },
    ] {
        assert!(matches!(
            repo.complete_certificate_job(&invalid).await,
            Err(DataError::Conflict(_))
        ));
    }

    // A lease valid at request arrival can expire while completing waits on
    // another transaction. Holding the certificate row makes this reproducible.
    let mut held = pool.begin_read_write().await.unwrap();
    sqlx::query("SELECT task_id FROM certificate_jobs WHERE task_id = $1 FOR UPDATE")
        .bind(&completion.task_id)
        .execute(&mut *held)
        .await
        .unwrap();
    let wait_request = CompleteCertificateJobRequest {
        now: cert.lease_expires_at - 0.1,
        ..completion.clone()
    };
    let (late, ()) = tokio::join!(biased;
        repo.complete_certificate_job(&wait_request),
        async {
            tokio::time::sleep(Duration::from_millis(400)).await;
            held.rollback().await.unwrap();
        },
    );
    assert!(matches!(late, Err(DataError::Conflict(_))));

    sqlx::query("UPDATE verifier_admissions SET expires_at = 309.0 WHERE token_hash = 'adm_ok'")
        .execute(pool.pool())
        .await
        .unwrap();
    assert!(matches!(
        repo.complete_certificate_job(&completion).await,
        Err(DataError::Conflict(_))
    ));
    sqlx::query("UPDATE verifier_admissions SET expires_at = 900.0 WHERE token_hash = 'adm_ok'")
        .execute(pool.pool())
        .await
        .unwrap();

    // An unchanged epoch and matching request digest are insufficient if the
    // task was replanned or its source differs from the queued source.
    sqlx::query("UPDATE tasks SET merged_source = 'changed' WHERE task_id = $1")
        .bind(&completion.task_id)
        .execute(pool.pool())
        .await
        .unwrap();
    assert!(matches!(
        repo.complete_certificate_job(&completion).await,
        Err(DataError::Conflict(_))
    ));
    sqlx::query("UPDATE tasks SET merged_source = $1 WHERE task_id = $2")
        .bind(source)
        .bind(&completion.task_id)
        .execute(pool.pool())
        .await
        .unwrap();
    let pending: (String, Option<Vec<u8>>) =
        sqlx::query_as("SELECT status, artifact FROM certificate_jobs WHERE task_id = $1")
            .bind(&completion.task_id)
            .fetch_one(pool.pool())
            .await
            .unwrap();
    assert_eq!(pending, ("CLAIMED".to_string(), None));

    repo.complete_certificate_job(&completion).await.unwrap();
    let persisted: (String, i32, String, Vec<u8>, String, String) = sqlx::query_as(
        "SELECT status, merge_version, source_sha256, artifact, artifact_sha256, dependency_json
         FROM certificate_jobs WHERE task_id = $1",
    )
    .bind(&completion.task_id)
    .fetch_one(pool.pool())
    .await
    .unwrap();
    assert_eq!(persisted.0, "READY");
    assert_eq!(persisted.1, completion.merge_version);
    assert_eq!(persisted.2, source_sha256);
    assert_eq!(persisted.3, artifact);
    assert_eq!(persisted.4, artifact_sha256);
    assert_eq!(
        serde_json::from_str::<Vec<CertificateDependency>>(&persisted.5).unwrap(),
        dependencies
    );
    assert!(matches!(
        repo.complete_certificate_job(&completion).await,
        Err(DataError::Conflict(_))
    ));

    repo.complete_module_build_job(&CompleteModuleBuildJobRequest {
        build_key: build.build_key,
        worker_id: "worker-0".into(),
        lease_epoch: build.lease_epoch,
        ok: true,
        diagnostic: String::new(),
        now: 310.0,
    })
    .await
    .unwrap();

    let w0_active_after: i32 =
        sqlx::query_scalar("SELECT active_jobs FROM verifier_workers WHERE worker_id = 'worker-0'")
            .fetch_one(pool.pool())
            .await
            .unwrap();
    assert_eq!(w0_active_after, 0);

    // 5. Single-active LeaseReclaimer leader election + PG triggers (`clear_participant_budget` & slot release).
    {
        let mut tx = pool.begin_read_write().await.unwrap();
        sqlx::query(
            "UPDATE nodes
             SET status = 'LEASED', claimed_by = 'ada:1', lease_epoch = 3,
                 lease_expires_at = 400.0, initial_activity_deadline_at = 400.0,
                 verify_attempts_used = 2
             WHERE node_id = 'n1'",
        )
        .execute(&mut *tx)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO contribution_sessions(task_id, node_id, lease_epoch, agent_id, member_key, started_at, last_activity_at, outcome)
             VALUES ('t1', 'n1', 3, 'ada:1', 'ada', 350.0, 360.0, 'ACTIVE')",
        )
        .execute(&mut *tx)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO verification_jobs(job_id, kind, backend, status, source, created_at, worker_id, lease_epoch, lease_expires_at, attempts, max_attempts)
             VALUES ('vj_exp_retry', 'L1', 'lean', 'CLAIMED', 'src', 300.0, 'worker-1', 1, 400.0, 1, 3),
                    ('vj_exp_done', 'L1', 'lean', 'CLAIMED', 'src', 300.0, 'worker-1', 3, 400.0, 3, 3)",
        )
        .execute(&mut *tx)
        .await
        .unwrap();
        sqlx::query("UPDATE verifier_workers SET active_jobs = 2 WHERE worker_id = 'worker-1'")
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }

    // Hold the schema advisory lock on a separate transaction to simulate another active Host leader.
    let mut blocker = pool.begin_read_write().await.unwrap();
    let held: bool =
        sqlx::query_scalar("SELECT pg_try_advisory_xact_lock(hashtext(current_schema()))")
            .fetch_one(&mut *blocker)
            .await
            .unwrap();
    assert!(held);

    let standby = repo.reclaim_if_leader(500.0).await.unwrap();
    assert!(!standby.acquired_lock);
    assert_eq!(standby.total_reclaimed(), 0);
    blocker.rollback().await.unwrap();

    // Now this replica wins the advisory lock and reclaims everything cleanly.
    let leader = repo.reclaim_if_leader(500.0).await.unwrap();
    assert!(leader.acquired_lock);
    assert_eq!(leader.expired_nodes, 1);
    assert_eq!(leader.retried_verification_jobs, 1);
    assert_eq!(leader.expired_verification_jobs, 1);

    // Verify `clear_participant_budget` trigger cleared budget columns and session recorded initial inactivity.
    let node_row = sqlx::query(
        "SELECT status, initial_activity_deadline_at, verify_attempts_used FROM nodes WHERE node_id = 'n1'",
    )
    .fetch_one(pool.pool())
    .await
    .unwrap();
    assert_eq!(node_row.get::<String, _>("status"), "OPEN");
    assert_eq!(
        node_row.get::<Option<f64>, _>("initial_activity_deadline_at"),
        None
    );
    assert_eq!(node_row.get::<i32, _>("verify_attempts_used"), 0);

    let session_outcome: String = sqlx::query_scalar(
        "SELECT outcome FROM contribution_sessions WHERE node_id = 'n1' AND lease_epoch = 3",
    )
    .fetch_one(pool.pool())
    .await
    .unwrap();
    assert_eq!(session_outcome, "EXPIRED_INITIAL_INACTIVITY");

    let w1_active_after: i32 =
        sqlx::query_scalar("SELECT active_jobs FROM verifier_workers WHERE worker_id = 'worker-1'")
            .fetch_one(pool.pool())
            .await
            .unwrap();
    assert_eq!(
        w1_active_after, 0,
        "reclaimed CLAIMED jobs must release worker slots via PG trigger"
    );

    pool.close().await;
}

async fn exercise_db_load(dsn: &str) {
    let admin = PgPoolHandle::connect(&PgPoolConfig::new(dsn))
        .await
        .unwrap();
    let sentinel_schema = format!("pm_bench_keep_{}", std::process::id());
    sqlx::query(&format!(
        "DROP SCHEMA IF EXISTS \"{sentinel_schema}\" CASCADE"
    ))
    .execute(admin.pool())
    .await
    .unwrap();
    sqlx::query(&format!("CREATE SCHEMA \"{sentinel_schema}\""))
        .execute(admin.pool())
        .await
        .unwrap();
    sqlx::query(&format!(
        "CREATE TABLE \"{sentinel_schema}\".sentinel(v INT NOT NULL)"
    ))
    .execute(admin.pool())
    .await
    .unwrap();
    sqlx::query(&format!(
        "INSERT INTO \"{sentinel_schema}\".sentinel(v) VALUES (42)"
    ))
    .execute(admin.pool())
    .await
    .unwrap();

    // Existing pm_bench_* schema MUST be rejected without touching its data.
    let mut existing_cfg = DbLoadConfig::new(dsn);
    existing_cfg.schema = Some(sentinel_schema.clone());
    existing_cfg.workers = 2;
    existing_cfg.ops_per_worker = 2;
    assert!(matches!(
        run_db_load(&existing_cfg).await,
        Err(DataError::Conflict(_))
    ));
    let preserved: i32 = sqlx::query_scalar(&format!(
        "SELECT v FROM \"{sentinel_schema}\".sentinel LIMIT 1"
    ))
    .fetch_one(admin.pool())
    .await
    .unwrap();
    assert_eq!(preserved, 42);
    sqlx::query(&format!(
        "DROP SCHEMA IF EXISTS \"{sentinel_schema}\" CASCADE"
    ))
    .execute(admin.pool())
    .await
    .unwrap();

    // Fresh pm_bench_* schema runs all 4 concurrent workloads and cleans up automatically.
    let mut cfg = DbLoadConfig::new(dsn);
    cfg.workers = 4;
    cfg.ops_per_worker = 10;
    cfg.workloads = DbLoadWorkload::all();
    let report = run_db_load(&cfg).await.unwrap();
    assert!(report.schema.starts_with("pm_bench_"));
    assert_eq!(report.workloads.len(), 4);
    for w in &report.workloads {
        assert_eq!(w.ops, 40, "workload {} ops mismatch", w.name);
        assert_eq!(
            w.errors, 0,
            "workload {} errors: {:?}",
            w.name, w.error_breakdown
        );
        assert!(w.qps > 0.0);
        eprintln!(
            "db-load {:12} ops={} qps={:.1} p50={:.2}ms p95={:.2}ms p99={:.2}ms max={:.2}ms",
            w.name, w.ops, w.qps, w.p50_ms, w.p95_ms, w.p99_ms, w.max_ms
        );
    }

    // Confirm disposable benchmark schema was dropped.
    let leftover: Option<i32> =
        sqlx::query_scalar("SELECT 1 FROM information_schema.schemata WHERE schema_name = $1")
            .bind(&report.schema)
            .fetch_optional(admin.pool())
            .await
            .unwrap();
    assert!(leftover.is_none(), "benchmark schema should be cleaned up");
    admin.close().await;
}

#[tokio::test]
async fn postgres_phase2_queue_and_bench_contract() {
    let Ok(dsn) = env::var("PROOFMESH_DATABASE_URL") else {
        if env::var("PROOFMESH_REQUIRE_PG_TEST").as_deref() == Ok("1") {
            panic!("PROOFMESH_REQUIRE_PG_TEST=1 requires PROOFMESH_DATABASE_URL");
        }
        eprintln!("Skipping PostgreSQL Phase 2 contract (PROOFMESH_DATABASE_URL unset)");
        return;
    };

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let schema = format!("pm_q2_{}_{}", std::process::id(), nanos % 1_000_000_000);
    let admin = PgPoolHandle::connect(&PgPoolConfig::new(&dsn))
        .await
        .unwrap();
    sqlx::query(&format!("CREATE SCHEMA \"{schema}\""))
        .execute(admin.pool())
        .await
        .unwrap();

    let dsn_for_task = dsn.clone();
    let schema_for_task = schema.clone();
    let result = tokio::spawn(async move {
        bootstrap_schema(&dsn_for_task, &schema_for_task);
        exercise_pg_phase2(&dsn_for_task, &schema_for_task).await;
        exercise_db_load(&dsn_for_task).await;
        eprintln!(
            "Verified PostgreSQL 16 Phase 2 queue, NOTIFY, reclaim, and db-load ({schema_for_task})"
        );
    })
    .await;

    sqlx::query(&format!("DROP SCHEMA IF EXISTS \"{schema}\" CASCADE"))
        .execute(admin.pool())
        .await
        .unwrap();
    admin.close().await;
    result.unwrap();
}
