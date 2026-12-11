//! Phase 2 Verifier scheduling and worker control-plane business layer (`pm-service::verifier`).
//!
//! Strictly free of SQL drivers and HTTP types: orchestrates worker registration,
//! admission verification, `SKIP LOCKED` job/certificate/build claim & writeback,
//! fault attribution, and cooldown transitions solely via `pm-data` traits.

mod certificate;
pub mod classification;
pub mod health;
pub mod validation;

pub use certificate::decode_certificate_artifact;

use crate::verifier::{
    classification::classify_verify_result,
    health::{
        aggregate_pool_metrics, compute_worker_health_status, evaluate_env_fault_cooldown,
        is_worker_dispatch_healthy,
    },
    validation::{
        effective_worker_kinds, eligible_memory_tiers, validate_capabilities, validate_capacity,
        validate_claim_filters, validate_cooldown_params, validate_lease_ttl,
        validate_worker_identity, validate_worker_version, worker_update_available,
    },
};
use pm_data::{
    DataError, LeaseReclaimer, MetricsRepository, VerifierQueueRepository, VerifierWorkerRepository,
};
use pm_domain::{
    render_prometheus_metrics, ApplyCooldownCommand, ClaimBuildInput, ClaimCertificateInput,
    ClaimCertificateJobRequest, ClaimJobInput, ClaimModuleBuildJobRequest,
    ClaimVerificationJobRequest, ClaimedCertificateJob, ClaimedModuleBuildJob,
    ClaimedVerificationJob, CompleteCertificateJobRequest, CompleteJobInput,
    CompleteModuleBuildJobRequest, CompleteVerificationJobRequest, CooldownScope, DomainError,
    ExecutionClass, HealthPolicyConfig, HeartbeatJobRequest, HostRuntimeMetrics, MemoryTier,
    NewHealthEvent, ReclaimReport, RecordWorkerOutcome, SetWorkerCooldownInput,
    UpsertWorkerHeartbeat, VerificationTerminalStatus, VerifierPoolMetrics, WorkerCaller,
    WorkerControlRecord, WorkerHealthEventRecord, WorkerHeartbeatInput, WorkerHeartbeatResponse,
    HOST_VERSION,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

/// Hashes a raw worker admission session token into the SHA-256 hex key stored in
/// `verifier_admissions.token_hash` (matching `proofmesh/admission.py::digest`).
pub fn hash_admission_session(session: &str) -> String {
    hex::encode(Sha256::digest(session.as_bytes()))
}

fn canonicalize_json(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by_key(|(a, _)| *a);
            let mut sorted = serde_json::Map::with_capacity(entries.len());
            for (k, v) in entries {
                sorted.insert(k.clone(), canonicalize_json(v));
            }
            Value::Object(sorted)
        }
        Value::Array(items) => Value::Array(items.iter().map(canonicalize_json).collect()),
        other => other.clone(),
    }
}

/// Computes the deterministic SHA-256 hex digest of a completion payload using
/// recursively sorted object keys (aligned with `proofmesh/verifier_pool.py::complete_job`).
pub fn hash_completion_payload(payload: &Value) -> String {
    let canonical = canonicalize_json(payload);
    let encoded = serde_json::to_string(&canonical).unwrap_or_default();
    hex::encode(Sha256::digest(encoded.as_bytes()))
}

/// Phase 2 Verifier control-plane service.
#[derive(Debug, Clone)]
pub struct VerifierService<R> {
    repo: R,
    backend: String,
    policy: HealthPolicyConfig,
}

impl<R> VerifierService<R> {
    pub fn new(repo: R, backend: impl Into<String>, policy: HealthPolicyConfig) -> Self {
        Self {
            repo,
            backend: backend.into(),
            policy,
        }
    }

    pub fn backend(&self) -> &str {
        &self.backend
    }

    pub fn policy(&self) -> &HealthPolicyConfig {
        &self.policy
    }
}

fn authorize_verifier(caller: &WorkerCaller) -> Result<(), DomainError> {
    if !caller.is_authenticated() {
        return Err(DomainError::Unauthorized("bearer token required".into()));
    }
    if !caller.has_verifier_access() {
        return Err(DomainError::Forbidden("verifier role required".into()));
    }
    Ok(())
}

fn authorize_admin(caller: &WorkerCaller) -> Result<(), DomainError> {
    if !caller.is_authenticated() {
        return Err(DomainError::Unauthorized("bearer token required".into()));
    }
    if !caller.is_admin() {
        return Err(DomainError::Forbidden("admin role required".into()));
    }
    Ok(())
}

fn check_worker_ownership(
    caller: &WorkerCaller,
    worker: &WorkerControlRecord,
) -> Result<(), DomainError> {
    if caller.is_admin() {
        return Ok(());
    }
    if worker.member_id != caller.member_id {
        return Err(DomainError::Forbidden(
            "worker_id registered to another member".into(),
        ));
    }
    Ok(())
}

impl<R: VerifierQueueRepository + VerifierWorkerRepository + LeaseReclaimer> VerifierService<R> {
    /// Register or refresh a verifier worker heartbeat.
    pub async fn record_heartbeat(
        &self,
        caller: &WorkerCaller,
        input: &WorkerHeartbeatInput,
        now: f64,
    ) -> Result<WorkerHeartbeatResponse, DomainError> {
        authorize_verifier(caller)?;
        validate_worker_identity(&input.worker_id, &input.backend)?;
        let version = validate_worker_version(&input.backend, &input.worker_version)?;
        let memory_tier = validate_capacity(
            input.max_concurrency,
            input.active_jobs,
            &input.memory_tier,
            input.available_memory_bytes,
        )?;
        let caps = validate_capabilities(&input.capabilities_json)?;

        let trusted = caller.trusted_verifier || caller.is_admin();
        if !trusted && caller.member_id.is_none() {
            return Err(DomainError::Forbidden(
                "draft verifier requires a member identity".into(),
            ));
        }

        let effective_kinds = effective_worker_kinds(
            &input.backend,
            &version,
            caps.declared_kinds.as_deref(),
            caps.protocol_version,
        );
        let update_available = worker_update_available(&version, caps.protocol_version);

        let record = self
            .repo
            .upsert_worker_heartbeat(&UpsertWorkerHeartbeat {
                worker_id: input.worker_id.clone(),
                member_id: caller.member_id.clone(),
                trusted,
                backend: input.backend.clone(),
                worker_version: version,
                max_concurrency: input.max_concurrency,
                active_jobs: input.active_jobs,
                memory_tier: memory_tier.as_str().to_string(),
                available_memory_bytes: input.available_memory_bytes,
                capabilities_json: caps.sanitized_json,
                now,
            })
            .await
            .map_err(DataError::into_domain)?;

        let status = compute_worker_health_status(&record, now);
        Ok(WorkerHeartbeatResponse {
            ok: true,
            worker_id: record.worker_id,
            server_time: now,
            host_version: HOST_VERSION.to_string(),
            update_available,
            target_tag: format!("v{HOST_VERSION}"),
            health_status: status.as_str().to_string(),
            protocol_version: caps.protocol_version,
            effective_kinds,
        })
    }

    /// Claim the next eligible verification job using `FOR UPDATE SKIP LOCKED`.
    pub async fn claim_verification_job(
        &self,
        caller: &WorkerCaller,
        input: &ClaimJobInput,
        now: f64,
    ) -> Result<Option<ClaimedVerificationJob>, DomainError> {
        authorize_verifier(caller)?;
        validate_worker_identity(&input.worker_id, &input.backend)?;
        validate_claim_filters(&input.kinds, &input.job_classes)?;
        let ttl = validate_lease_ttl(input.lease_ttl_seconds.unwrap_or(self.policy.job_lease_ttl))?;

        let Some(worker) = self
            .repo
            .get_worker(&input.worker_id, now)
            .await
            .map_err(DataError::into_domain)?
        else {
            return Err(DomainError::NotFound(format!(
                "worker {} is not registered",
                input.worker_id
            )));
        };
        check_worker_ownership(caller, &worker)?;

        if worker.backend != input.backend {
            return Err(DomainError::BadRequest(
                "worker backend does not match claim backend".into(),
            ));
        }

        // Respect dispatch health (cooldowns, memory pressure, self-check, staleness) and slot cap.
        if !is_worker_dispatch_healthy(&worker, "L1", now, self.policy.worker_stale_seconds)
            || worker.active_jobs >= worker.max_concurrency
        {
            return Ok(None);
        }

        // Validate admission token if provided (or required for non-trusted workers on Lean).
        if let Some(ref token_hash) = input.admission_token_hash {
            let grant = self
                .repo
                .get_active_admission(token_hash, now)
                .await
                .map_err(DataError::into_domain)?
                .ok_or_else(|| {
                    DomainError::Forbidden("verifier admission expired or unknown".into())
                })?;
            if grant.worker_id != worker.worker_id
                || worker.member_id.as_deref() != Some(grant.member_id.as_str())
            {
                return Err(DomainError::Forbidden(
                    "verifier admission does not match worker identity".into(),
                ));
            }
        }

        let caps = validate_capabilities(&worker.capabilities_json)?;
        let allowed_kinds = effective_worker_kinds(
            &worker.backend,
            &worker.worker_version,
            caps.declared_kinds.as_deref(),
            caps.protocol_version,
        );
        let kinds = if input.kinds.is_empty() {
            allowed_kinds
        } else {
            input
                .kinds
                .iter()
                .filter(|k| allowed_kinds.iter().any(|allowed| allowed == *k))
                .cloned()
                .collect()
        };
        if kinds.is_empty() {
            return Ok(None);
        }

        let worker_tier = MemoryTier::parse(&worker.memory_tier).unwrap_or(MemoryTier::Tier8g);
        let memory_tiers = eligible_memory_tiers(worker_tier);

        let req = ClaimVerificationJobRequest {
            worker_id: worker.worker_id,
            worker_member_id: worker.member_id,
            worker_admission: input.admission_token_hash.clone(),
            claim_id: input.claim_id.clone(),
            backend: input.backend.clone(),
            kinds,
            job_classes: input.job_classes.clone(),
            memory_tiers,
            environment_pin: input.environment_pin.clone(),
            lease_ttl_seconds: ttl,
            now,
        };
        self.repo
            .claim_verification_job(&req)
            .await
            .map_err(DataError::into_domain)
    }

    /// Renew a claimed verification job lease (fenced by worker_id + lease_epoch + expiry).
    pub async fn heartbeat_verification_job(
        &self,
        caller: &WorkerCaller,
        job_id: &str,
        worker_id: &str,
        lease_epoch: i32,
        lease_ttl_seconds: Option<f64>,
        now: f64,
    ) -> Result<f64, DomainError> {
        authorize_verifier(caller)?;
        validate_worker_identity(worker_id, &self.backend)?;
        let ttl = validate_lease_ttl(lease_ttl_seconds.unwrap_or(self.policy.job_lease_ttl))?;
        let worker = self
            .repo
            .get_worker(worker_id, now)
            .await
            .map_err(DataError::into_domain)?
            .ok_or_else(|| {
                DomainError::NotFound(format!("worker {worker_id} is not registered"))
            })?;
        check_worker_ownership(caller, &worker)?;
        self.repo
            .heartbeat_verification_job(&HeartbeatJobRequest {
                job_id: job_id.to_string(),
                worker_id: worker_id.to_string(),
                lease_epoch,
                lease_ttl_seconds: ttl,
                now,
            })
            .await
            .map_err(DataError::into_domain)
    }

    /// Classify, fence-complete (or requeue), and record worker fault attribution for a verification job.
    pub async fn complete_verification_job(
        &self,
        caller: &WorkerCaller,
        input: &CompleteJobInput,
        now: f64,
    ) -> Result<pm_domain::ClassifiedOutcome, DomainError> {
        authorize_verifier(caller)?;
        validate_worker_identity(&input.worker_id, &self.backend)?;

        let worker = self
            .repo
            .get_worker(&input.worker_id, now)
            .await
            .map_err(DataError::into_domain)?
            .ok_or_else(|| {
                DomainError::NotFound(format!("worker {} is not registered", input.worker_id))
            })?;
        check_worker_ownership(caller, &worker)?;

        let classified = classify_verify_result(&input.report);
        let attempts_budget = self
            .repo
            .get_verification_job_attempts(&input.job_id)
            .await
            .map_err(DataError::into_domain)?;

        let should_requeue = classified.retryable
            && matches!(
                classified.execution_class,
                Some(ExecutionClass::EnvFault | ExecutionClass::Transport)
            )
            && attempts_budget.is_some_and(|(attempts, max_attempts)| attempts < max_attempts);

        let terminal_status = if classified.effective_ok {
            VerificationTerminalStatus::Done
        } else if should_requeue {
            VerificationTerminalStatus::Requeue
        } else {
            VerificationTerminalStatus::Failed
        };

        let result_json = input.report.result_json.clone().or_else(|| {
            Some(
                json!({
                    "ok": classified.effective_ok,
                    "guard_ok": input.report.guard_ok,
                    "backend": input.report.backend,
                    "compiler_checked": input.report.compiler_checked,
                    "duration_ms": input.report.duration_ms,
                    "peak_rss_mb": input.report.peak_rss_mb,
                    "errors": input.report.errors,
                    "diagnostic": input.report.diagnostic,
                    "lean_error_digest": input.report.lean_error_digest,
                    "verifiable_fact": input.report.verifiable_fact,
                    "execution_class": classified.execution_class.map(ExecutionClass::as_str),
                    "retryable": classified.retryable,
                    "counts_toward_job_outcome": classified.counts_toward_job_outcome,
                    "suggested_action": classified.suggested_action,
                })
                .to_string(),
            )
        });

        self.repo
            .complete_verification_job(&CompleteVerificationJobRequest {
                job_id: input.job_id.clone(),
                worker_id: input.worker_id.clone(),
                lease_epoch: input.lease_epoch,
                terminal_status,
                result_json,
                completion_digest: input.report.completion_digest.clone(),
                execution_class: classified.execution_class.map(|c| c.as_str().to_string()),
                retryable: Some(classified.retryable),
                counts_toward_job_outcome: Some(classified.counts_toward_job_outcome),
                now,
            })
            .await
            .map_err(DataError::into_domain)?;

        let auto_cd = if classified.execution_class == Some(ExecutionClass::EnvFault) {
            evaluate_env_fault_cooldown(&worker, &self.policy, now)
        } else {
            None
        };

        if let Some(ref decision) = auto_cd {
            tracing::warn!(
                worker_id = %worker.worker_id,
                cooldown_until = decision.until,
                cooldown_level = decision.level,
                reason = %decision.reason,
                "verifier auto-cooldown triggered"
            );
        }

        self.repo
            .record_worker_outcome(&RecordWorkerOutcome {
                worker_id: worker.worker_id,
                now,
                ok: classified.effective_ok,
                execution_class: classified.execution_class,
                duration_ms: input.report.duration_ms,
                auto_cooldown_until: auto_cd.as_ref().map(|d| d.until),
                auto_cooldown_reason: auto_cd.as_ref().map(|d| d.reason.clone()),
                auto_cooldown_level: auto_cd.as_ref().map(|d| d.level),
                health_event: auto_cd.map(|d| d.event),
            })
            .await
            .map_err(DataError::into_domain)?;

        Ok(classified)
    }

    /// Claim the next certificate job; requires trusted verifier or active `advanced` admission grant.
    pub async fn claim_certificate_job(
        &self,
        caller: &WorkerCaller,
        input: &ClaimCertificateInput,
        now: f64,
    ) -> Result<Option<ClaimedCertificateJob>, DomainError> {
        authorize_verifier(caller)?;
        validate_worker_identity(&input.worker_id, &self.backend)?;
        let ttl = validate_lease_ttl(
            input
                .lease_ttl_seconds
                .unwrap_or(self.policy.certificate_lease_ttl),
        )?;

        let worker = self
            .repo
            .get_worker(&input.worker_id, now)
            .await
            .map_err(DataError::into_domain)?
            .ok_or_else(|| {
                DomainError::NotFound(format!("worker {} is not registered", input.worker_id))
            })?;
        check_worker_ownership(caller, &worker)?;

        let token_hash = input.admission_token_hash.as_deref().ok_or_else(|| {
            DomainError::Forbidden("certificate claims require heavy admission".into())
        })?;
        let grant = self
            .repo
            .get_active_admission(token_hash, now)
            .await
            .map_err(DataError::into_domain)?
            .ok_or_else(|| {
                DomainError::Forbidden("certificate admission expired or unknown".into())
            })?;
        let requested_baseline = input.baseline_id.trim();
        if grant.tier != "heavy"
            || grant.worker_id != worker.worker_id
            || worker.member_id.as_deref() != Some(grant.member_id.as_str())
            || caller.member_id.as_deref() != Some(grant.member_id.as_str())
            || (!requested_baseline.is_empty() && grant.baseline_id != requested_baseline)
        {
            return Err(DomainError::Forbidden(
                "heavy admission grant does not match worker, member or baseline".into(),
            ));
        }

        if !is_worker_dispatch_healthy(
            &worker,
            "CERTIFICATE",
            now,
            self.policy.worker_stale_seconds,
        ) || worker.active_jobs >= worker.max_concurrency
        {
            return Ok(None);
        }

        self.repo
            .claim_certificate_job(&ClaimCertificateJobRequest {
                worker_id: worker.worker_id,
                worker_member_id: grant.member_id,
                worker_admission: token_hash.to_string(),
                baseline_id: grant.baseline_id,
                image: input.image.clone(),
                lease_ttl_seconds: ttl,
                now,
            })
            .await
            .map_err(DataError::into_domain)
    }

    pub async fn heartbeat_certificate_job(
        &self,
        caller: &WorkerCaller,
        task_id: &str,
        worker_id: &str,
        lease_epoch: i32,
        lease_ttl_seconds: Option<f64>,
        now: f64,
    ) -> Result<f64, DomainError> {
        authorize_verifier(caller)?;
        validate_worker_identity(worker_id, &self.backend)?;
        let ttl =
            validate_lease_ttl(lease_ttl_seconds.unwrap_or(self.policy.certificate_lease_ttl))?;
        let worker = self
            .repo
            .get_worker(worker_id, now)
            .await
            .map_err(DataError::into_domain)?
            .ok_or_else(|| {
                DomainError::NotFound(format!("worker {worker_id} is not registered"))
            })?;
        check_worker_ownership(caller, &worker)?;
        self.repo
            .heartbeat_certificate_job(&HeartbeatJobRequest {
                job_id: task_id.to_string(),
                worker_id: worker_id.to_string(),
                lease_epoch,
                lease_ttl_seconds: ttl,
                now,
            })
            .await
            .map_err(DataError::into_domain)
    }

    pub async fn complete_certificate_job(
        &self,
        caller: &WorkerCaller,
        req: &CompleteCertificateJobRequest,
    ) -> Result<(), DomainError> {
        authorize_verifier(caller)?;
        validate_worker_identity(&req.worker_id, &self.backend)?;
        let worker = self
            .repo
            .get_worker(&req.worker_id, req.now)
            .await
            .map_err(DataError::into_domain)?
            .ok_or_else(|| {
                DomainError::NotFound(format!("worker {} is not registered", req.worker_id))
            })?;
        check_worker_ownership(caller, &worker)?;
        let grant = self
            .repo
            .get_active_admission(&req.admission_token_hash, req.now)
            .await
            .map_err(DataError::into_domain)?
            .ok_or_else(|| {
                DomainError::Forbidden("certificate admission expired or unknown".into())
            })?;
        if grant.tier != "heavy"
            || grant.worker_id != worker.worker_id
            || worker.member_id.as_deref() != Some(grant.member_id.as_str())
            || caller.member_id.as_deref() != Some(grant.member_id.as_str())
        {
            return Err(DomainError::Forbidden(
                "heavy admission grant does not match worker".into(),
            ));
        }
        self.repo
            .complete_certificate_job(req)
            .await
            .map_err(DataError::into_domain)
    }

    /// Claim the next module build job; strictly restricted to trusted builders.
    pub async fn claim_module_build_job(
        &self,
        caller: &WorkerCaller,
        input: &ClaimBuildInput,
        now: f64,
    ) -> Result<Option<ClaimedModuleBuildJob>, DomainError> {
        authorize_verifier(caller)?;
        validate_worker_identity(&input.worker_id, &input.backend)?;
        if !(caller.trusted_verifier || caller.is_admin()) {
            return Err(DomainError::Forbidden(
                "trusted module builder required".into(),
            ));
        }
        let ttl = validate_lease_ttl(
            input
                .lease_ttl_seconds
                .unwrap_or(self.policy.build_lease_ttl),
        )?;

        let worker = self
            .repo
            .get_worker(&input.worker_id, now)
            .await
            .map_err(DataError::into_domain)?
            .ok_or_else(|| {
                DomainError::NotFound(format!("worker {} is not registered", input.worker_id))
            })?;
        check_worker_ownership(caller, &worker)?;

        if !is_worker_dispatch_healthy(&worker, "L1", now, self.policy.worker_stale_seconds)
            || worker.active_jobs >= worker.max_concurrency
        {
            return Ok(None);
        }

        self.repo
            .claim_module_build_job(&ClaimModuleBuildJobRequest {
                worker_id: worker.worker_id,
                backend: input.backend.clone(),
                baseline_id: input.baseline_id.clone(),
                lease_ttl_seconds: ttl,
                now,
            })
            .await
            .map_err(DataError::into_domain)
    }

    pub async fn heartbeat_module_build_job(
        &self,
        caller: &WorkerCaller,
        build_key: &str,
        worker_id: &str,
        lease_epoch: i32,
        lease_ttl_seconds: Option<f64>,
        now: f64,
    ) -> Result<f64, DomainError> {
        authorize_verifier(caller)?;
        validate_worker_identity(worker_id, &self.backend)?;
        if !(caller.trusted_verifier || caller.is_admin()) {
            return Err(DomainError::Forbidden(
                "trusted module builder required".into(),
            ));
        }
        let ttl = validate_lease_ttl(lease_ttl_seconds.unwrap_or(self.policy.build_lease_ttl))?;
        let worker = self
            .repo
            .get_worker(worker_id, now)
            .await
            .map_err(DataError::into_domain)?
            .ok_or_else(|| {
                DomainError::NotFound(format!("worker {worker_id} is not registered"))
            })?;
        check_worker_ownership(caller, &worker)?;
        self.repo
            .heartbeat_module_build_job(&HeartbeatJobRequest {
                job_id: build_key.to_string(),
                worker_id: worker_id.to_string(),
                lease_epoch,
                lease_ttl_seconds: ttl,
                now,
            })
            .await
            .map_err(DataError::into_domain)
    }

    pub async fn complete_module_build_job(
        &self,
        caller: &WorkerCaller,
        req: &CompleteModuleBuildJobRequest,
    ) -> Result<(), DomainError> {
        authorize_verifier(caller)?;
        validate_worker_identity(&req.worker_id, &self.backend)?;
        if !(caller.trusted_verifier || caller.is_admin()) {
            return Err(DomainError::Forbidden(
                "trusted module builder required".into(),
            ));
        }
        let worker = self
            .repo
            .get_worker(&req.worker_id, req.now)
            .await
            .map_err(DataError::into_domain)?
            .ok_or_else(|| {
                DomainError::NotFound(format!("worker {} is not registered", req.worker_id))
            })?;
        check_worker_ownership(caller, &worker)?;
        self.repo
            .complete_module_build_job(req)
            .await
            .map_err(DataError::into_domain)
    }

    /// Admin-only manual worker/member cooldown set or release.
    pub async fn set_worker_cooldown(
        &self,
        caller: &WorkerCaller,
        input: &SetWorkerCooldownInput,
        now: f64,
    ) -> Result<WorkerHealthEventRecord, DomainError> {
        authorize_admin(caller)?;
        validate_worker_identity(&input.worker_id, &self.backend)?;
        let reason = validate_cooldown_params(input.duration_seconds, &input.reason)?;

        let worker = self
            .repo
            .get_worker(&input.worker_id, now)
            .await
            .map_err(DataError::into_domain)?
            .ok_or_else(|| DomainError::NotFound(input.worker_id.clone()))?;

        if input.scope == CooldownScope::Member && worker.member_id.is_none() {
            return Err(DomainError::BadRequest(
                "member cooldown requires a member-scoped worker".into(),
            ));
        }

        let until = input.duration_seconds.map(|secs| now + secs as f64);
        let event_name = if until.is_some() {
            "MANUAL_COOLDOWN"
        } else {
            "MANUAL_RELEASE"
        };
        let previous_until = match input.scope {
            CooldownScope::Worker => worker.cooldown_until,
            CooldownScope::Member => worker.member_cooldown_until,
        };
        let actor = caller.member_id.clone().unwrap_or_else(|| "host".into());
        let payload = json!({
            "worker_id": worker.worker_id,
            "at": now,
            "event": event_name,
            "reason": reason,
            "actor": actor,
            "scope": input.scope.as_str(),
            "member_id": worker.member_id,
            "cooldown_until": until,
            "previous_cooldown_until": previous_until,
        });

        let recorded = self
            .repo
            .apply_cooldown(&ApplyCooldownCommand {
                worker_id: worker.worker_id.clone(),
                member_id: worker.member_id,
                scope: input.scope,
                until,
                reason,
                now,
                event: NewHealthEvent {
                    worker_id: worker.worker_id,
                    at: now,
                    event: event_name.into(),
                    payload_json: payload.to_string(),
                },
            })
            .await
            .map_err(DataError::into_domain)?;
        tracing::info!(
            worker_id = %recorded.worker_id,
            event = %recorded.event,
            event_id = recorded.id,
            "verifier cooldown transition recorded"
        );
        Ok(recorded)
    }

    /// Admin-only audit feed of verifier health & cooldown transitions.
    pub async fn list_health_events(
        &self,
        caller: &WorkerCaller,
        after_id: Option<i64>,
        limit: i64,
    ) -> Result<Vec<WorkerHealthEventRecord>, DomainError> {
        authorize_admin(caller)?;
        if after_id.is_some_and(|id| id < 0) {
            return Err(DomainError::BadRequest(
                "after must be a nonnegative event ID".into(),
            ));
        }
        let clamped_limit = limit.clamp(1, 100);
        self.repo
            .list_health_events(after_id, clamped_limit)
            .await
            .map_err(DataError::into_domain)
    }

    /// Single-active background lease & queue reclaimer entrypoint.
    pub async fn reclaim_expired(&self, now: f64) -> Result<ReclaimReport, DomainError> {
        self.repo
            .reclaim_if_leader(now)
            .await
            .map_err(DataError::into_domain)
    }

    /// Aggregated fleet metrics snapshot for `/metrics` exposition.
    pub async fn pool_metrics(&self, now: f64) -> Result<VerifierPoolMetrics, DomainError> {
        let workers = self
            .repo
            .list_workers(Some(&self.backend), now)
            .await
            .map_err(DataError::into_domain)?;
        Ok(aggregate_pool_metrics(
            &workers,
            now,
            self.policy.worker_stale_seconds,
        ))
    }
}

impl<R: MetricsRepository + VerifierWorkerRepository> VerifierService<R> {
    /// Renders Prometheus text exposition combining durable database metrics,
    /// live verifier pool gauges, and optional host runtime telemetry.
    pub async fn render_prometheus_metrics(
        &self,
        runtime: Option<&HostRuntimeMetrics>,
        now: f64,
    ) -> Result<String, DomainError> {
        let db = self
            .repo
            .metrics_snapshot()
            .await
            .map_err(DataError::into_domain)?;
        let workers = self
            .repo
            .list_workers(Some(&self.backend), now)
            .await
            .map_err(DataError::into_domain)?;
        let pool = aggregate_pool_metrics(&workers, now, self.policy.worker_stale_seconds);
        Ok(render_prometheus_metrics(&db, Some(&pool), runtime))
    }
}
