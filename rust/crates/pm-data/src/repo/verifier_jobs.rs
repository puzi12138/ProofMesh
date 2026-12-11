//! Phase 2 Verifier queue repositories using PostgreSQL `FOR UPDATE SKIP LOCKED`
//! and epoch-fenced writebacks.
//!
//! Respects canonical PostgreSQL triggers installed by `proofmesh/db.py`:
//! - Claims increment `verifier_workers.active_jobs` bounded by `max_concurrency`.
//! - Completions/failures/requeues NEVER decrement `active_jobs` manually because
//!   `release_verifier_slot`, `release_certificate_slot`, and `release_build_slot`
//!   decrement it automatically whenever `status` leaves `'CLAIMED'`.

use super::*;
use crate::notify::emit_notify;
use async_trait::async_trait;
use sqlx::{types::Json, Row};

fn stale_lease(kind: &str) -> DataError {
    DataError::Conflict(format!("stale or mismatched {kind} lease"))
}

#[async_trait]
pub trait VerifierQueueRepository: Send + Sync {
    async fn claim_verification_job(
        &self,
        req: &ClaimVerificationJobRequest,
    ) -> Result<Option<ClaimedVerificationJob>, DataError>;

    async fn heartbeat_verification_job(&self, req: &HeartbeatJobRequest)
        -> Result<f64, DataError>;

    async fn complete_verification_job(
        &self,
        req: &CompleteVerificationJobRequest,
    ) -> Result<(), DataError>;

    async fn claim_certificate_job(
        &self,
        req: &ClaimCertificateJobRequest,
    ) -> Result<Option<ClaimedCertificateJob>, DataError>;

    async fn heartbeat_certificate_job(&self, req: &HeartbeatJobRequest) -> Result<f64, DataError>;

    async fn complete_certificate_job(
        &self,
        req: &CompleteCertificateJobRequest,
    ) -> Result<(), DataError>;

    async fn claim_module_build_job(
        &self,
        req: &ClaimModuleBuildJobRequest,
    ) -> Result<Option<ClaimedModuleBuildJob>, DataError>;

    async fn heartbeat_module_build_job(&self, req: &HeartbeatJobRequest)
        -> Result<f64, DataError>;

    async fn complete_module_build_job(
        &self,
        req: &CompleteModuleBuildJobRequest,
    ) -> Result<(), DataError>;

    async fn touch_worker_heartbeat(&self, worker_id: &str, now: f64) -> Result<(), DataError>;
}

#[async_trait]
impl VerifierQueueRepository for PgRepositories {
    async fn claim_verification_job(
        &self,
        req: &ClaimVerificationJobRequest,
    ) -> Result<Option<ClaimedVerificationJob>, DataError> {
        let mut tx = self.pool.begin_read_write().await?;
        let expires_at = req.now + req.lease_ttl_seconds;
        let row = sqlx::query(CLAIM_VERIFICATION_JOB)
            .bind(&req.backend)
            .bind(req.kinds.as_slice())
            .bind(req.job_classes.as_slice())
            .bind(req.memory_tiers.as_slice())
            .bind(req.now)
            .bind(&req.worker_member_id)
            .bind(&req.worker_id)
            .bind(&req.worker_admission)
            .bind(&req.claim_id)
            .bind(expires_at)
            .fetch_optional(&mut *tx)
            .await?;

        let Some(row) = row else {
            tx.commit().await?;
            return Ok(None);
        };

        let created_at: f64 = row.try_get("created_at")?;
        let job = ClaimedVerificationJob {
            job_id: row.try_get("job_id")?,
            kind: row.try_get("kind")?,
            backend: row.try_get("backend")?,
            job_class: row.try_get("job_class")?,
            memory_tier: row.try_get("memory_tier")?,
            source: row.try_get("source")?,
            expected_signature: row.try_get("expected_signature")?,
            allow_sorry: row.try_get::<i32, _>("allow_sorry")? != 0,
            target_module: row.try_get("target_module")?,
            task_id: row.try_get("task_id")?,
            node_id: row.try_get("node_id")?,
            worker_id: row.try_get("worker_id")?,
            lease_epoch: row.try_get("lease_epoch")?,
            lease_expires_at: row.try_get("lease_expires_at")?,
            attempts: row.try_get("attempts")?,
            max_attempts: row.try_get("max_attempts")?,
            priority: row.try_get("priority")?,
            trust_tier: row.try_get("trust_tier")?,
        };

        let wait_seconds = (req.now - created_at).max(0.0);
        let retry = i32::from(job.attempts > 1);
        sqlx::query(INSERT_VERIFICATION_ATTEMPT)
            .bind(&job.job_id)
            .bind(job.lease_epoch)
            .bind(&req.worker_id)
            .bind(&req.worker_member_id)
            .bind(wait_seconds)
            .bind(retry)
            .bind(&req.environment_pin)
            .execute(&mut *tx)
            .await?;

        sqlx::query(INCREMENT_WORKER_ACTIVE_JOBS)
            .bind(&req.worker_id)
            .execute(&mut *tx)
            .await?;

        emit_notify(
            &mut tx,
            &self.notify_channel,
            &format!("verification_claimed:{}", job.job_id),
        )
        .await?;
        tx.commit().await?;
        Ok(Some(job))
    }

    async fn heartbeat_verification_job(
        &self,
        req: &HeartbeatJobRequest,
    ) -> Result<f64, DataError> {
        let mut tx = self.pool.begin_read_write().await?;
        let next_expiry = req.now + req.lease_ttl_seconds;
        let updated: Option<f64> = sqlx::query_scalar(HEARTBEAT_VERIFICATION_JOB)
            .bind(next_expiry)
            .bind(&req.job_id)
            .bind(&req.worker_id)
            .bind(req.lease_epoch)
            .bind(req.now)
            .fetch_optional(&mut *tx)
            .await?;
        let Some(expiry) = updated else {
            return Err(stale_lease("verification job"));
        };
        tx.commit().await?;
        Ok(expiry)
    }

    async fn complete_verification_job(
        &self,
        req: &CompleteVerificationJobRequest,
    ) -> Result<(), DataError> {
        let mut tx = self.pool.begin_read_write().await?;
        let started_at: Option<Option<f64>> = match req.terminal_status {
            VerificationTerminalStatus::Requeue => {
                sqlx::query_scalar(REQUEUE_VERIFICATION_JOB)
                    .bind(&req.result_json)
                    .bind(&req.execution_class)
                    .bind(&req.job_id)
                    .bind(&req.worker_id)
                    .bind(req.lease_epoch)
                    .bind(req.now)
                    .fetch_optional(&mut *tx)
                    .await?
            }
            VerificationTerminalStatus::Done | VerificationTerminalStatus::Failed => {
                let status = match req.terminal_status {
                    VerificationTerminalStatus::Done => "DONE",
                    VerificationTerminalStatus::Failed => "FAILED",
                    VerificationTerminalStatus::Requeue => unreachable!(),
                };
                sqlx::query_scalar(FINISH_VERIFICATION_JOB)
                    .bind(status)
                    .bind(req.now)
                    .bind(&req.result_json)
                    .bind(&req.completion_digest)
                    .bind(&req.execution_class)
                    .bind(&req.job_id)
                    .bind(&req.worker_id)
                    .bind(req.lease_epoch)
                    .bind(req.now)
                    .fetch_optional(&mut *tx)
                    .await?
            }
        };

        let Some(started_at) = started_at else {
            return Err(stale_lease("verification job"));
        };

        let duration_seconds = started_at.map(|start| (req.now - start).max(0.0));
        let retryable = req.retryable.map(i32::from);
        let counts = req.counts_toward_job_outcome.map(i32::from);
        sqlx::query(FINISH_VERIFICATION_ATTEMPT)
            .bind(req.now)
            .bind(&req.completion_digest)
            .bind(&req.execution_class)
            .bind(retryable)
            .bind(counts)
            .bind(duration_seconds)
            .bind(&req.job_id)
            .bind(req.lease_epoch)
            .execute(&mut *tx)
            .await?;

        // Do NOT decrement verifier_workers.active_jobs here: the PostgreSQL trigger
        // `release_verifier_slot` decrements it automatically when status leaves 'CLAIMED'.
        emit_notify(
            &mut tx,
            &self.notify_channel,
            &format!("verification_completed:{}", req.job_id),
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    async fn claim_certificate_job(
        &self,
        req: &ClaimCertificateJobRequest,
    ) -> Result<Option<ClaimedCertificateJob>, DataError> {
        let mut tx = self.pool.begin_read_write().await?;
        let expires_at = req.now + req.lease_ttl_seconds;
        let row = sqlx::query(CLAIM_CERTIFICATE_JOB)
            .bind(&req.baseline_id)
            .bind(&req.worker_id)
            .bind(&req.worker_admission)
            .bind(&req.image)
            .bind(expires_at)
            .bind(&req.worker_member_id)
            .bind(req.now)
            .fetch_optional(&mut *tx)
            .await?;

        let Some(row) = row else {
            tx.commit().await?;
            return Ok(None);
        };

        let job = ClaimedCertificateJob {
            task_id: row.try_get("task_id")?,
            merge_version: row.try_get("merge_version")?,
            source_sha256: row.try_get("source_sha256")?,
            source: row.try_get("source")?,
            module: row.try_get("module")?,
            statement: row.try_get("statement")?,
            allowed_imports: row.try_get::<Json<Vec<String>>, _>("allowed_imports")?.0,
            overlay_modules: row.try_get::<Json<Vec<String>>, _>("overlay_modules")?.0,
            required_imports: row.try_get::<Json<Vec<String>>, _>("required_imports")?.0,
            overlay_profile: row.try_get("overlay_profile")?,
            required_profile: row.try_get("required_profile")?,
            required_modules: row.try_get::<Json<Vec<String>>, _>("required_modules")?.0,
            baseline_id: row.try_get("baseline_id")?,
            baseline_json: row.try_get("baseline_json")?,
            worker_id: row.try_get("worker_id")?,
            lease_epoch: row.try_get("lease_epoch")?,
            lease_expires_at: row.try_get("lease_expires_at")?,
            attempts: row.try_get("attempts")?,
        };

        sqlx::query(INCREMENT_WORKER_ACTIVE_JOBS)
            .bind(&req.worker_id)
            .execute(&mut *tx)
            .await?;

        emit_notify(
            &mut tx,
            &self.notify_channel,
            &format!("certificate_claimed:{}", job.task_id),
        )
        .await?;
        tx.commit().await?;
        Ok(Some(job))
    }

    async fn heartbeat_certificate_job(&self, req: &HeartbeatJobRequest) -> Result<f64, DataError> {
        let mut tx = self.pool.begin_read_write().await?;
        let next_expiry = req.now + req.lease_ttl_seconds;
        let updated: Option<f64> = sqlx::query_scalar(HEARTBEAT_CERTIFICATE_JOB)
            .bind(next_expiry)
            .bind(&req.job_id)
            .bind(&req.worker_id)
            .bind(req.lease_epoch)
            .bind(req.now)
            .fetch_optional(&mut *tx)
            .await?;
        let Some(expiry) = updated else {
            return Err(stale_lease("certificate job"));
        };
        tx.commit().await?;
        Ok(expiry)
    }

    async fn complete_certificate_job(
        &self,
        req: &CompleteCertificateJobRequest,
    ) -> Result<(), DataError> {
        let started = std::time::Instant::now();
        let mut tx = self.pool.begin_read_write().await?;
        // Keep the task's current merge pinned until the artifact and receipt
        // commit. Replans and new merges acquire this same task row lock.
        let (module, source_sha256): (String, String) = sqlx::query_as(LOCK_CERTIFICATE_SOURCE)
            .bind(&req.task_id)
            .bind(req.merge_version)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or_else(|| stale_lease("certificate job"))?;
        sqlx::query_scalar::<_, i32>(LOCK_CERTIFICATE_JOB)
            .bind(&req.task_id)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or_else(|| stale_lease("certificate job"))?;

        let (status, diagnostic, artifact, artifact_sha256, dependencies) = match &req.outcome {
            CertificateJobOutcome::Ready(result) => {
                if result.source_sha256 != source_sha256 {
                    return Err(stale_lease("certificate job"));
                }
                if result
                    .dependencies
                    .iter()
                    .any(|dependency| dependency.module == module)
                {
                    return Err(DataError::Conflict(
                        "certificate dependency matches the task module".into(),
                    ));
                }
                let dependencies = serde_json::to_string(&result.dependencies)
                    .map_err(|error| DataError::Query(error.to_string()))?;
                (
                    "READY",
                    None,
                    Some(result.bytes.as_slice()),
                    Some(result.sha256.as_str()),
                    Some(dependencies),
                )
            }
            CertificateJobOutcome::Failed(diagnostic) => {
                ("FAILED", diagnostic.as_deref(), None, None, None)
            }
        };
        let result = sqlx::query(COMPLETE_CERTIFICATE_JOB)
            .bind(status)
            .bind(diagnostic)
            .bind(artifact)
            .bind(artifact_sha256)
            .bind(dependencies)
            .bind(&req.task_id)
            .bind(req.merge_version)
            .bind(source_sha256)
            .bind(&req.worker_id)
            .bind(req.lease_epoch)
            // Charge time spent waiting on the task and certificate locks
            // against both expirations, while retaining the testable clock.
            .bind(req.now + started.elapsed().as_secs_f64())
            .bind(&req.admission_token_hash)
            .execute(&mut *tx)
            .await?;
        if result.rows_affected() == 0 {
            return Err(stale_lease("certificate job"));
        }
        // `release_certificate_slot` trigger decrements active_jobs automatically.
        emit_notify(
            &mut tx,
            &self.notify_channel,
            &format!("certificate_completed:{}", req.task_id),
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    async fn claim_module_build_job(
        &self,
        req: &ClaimModuleBuildJobRequest,
    ) -> Result<Option<ClaimedModuleBuildJob>, DataError> {
        let mut tx = self.pool.begin_read_write().await?;
        let expires_at = req.now + req.lease_ttl_seconds;
        let row = sqlx::query(CLAIM_MODULE_BUILD_JOB)
            .bind(&req.backend)
            .bind(&req.baseline_id)
            .bind(&req.worker_id)
            .bind(expires_at)
            .bind(req.now)
            .fetch_optional(&mut *tx)
            .await?;

        let Some(row) = row else {
            tx.commit().await?;
            return Ok(None);
        };

        let job = ClaimedModuleBuildJob {
            build_key: row.try_get("build_key")?,
            module: row.try_get("module")?,
            backend: row.try_get("backend")?,
            baseline_id: row.try_get("baseline_id")?,
            image: row.try_get("image")?,
            inventory_field: row.try_get("inventory_field")?,
            worker_id: row.try_get("worker_id")?,
            lease_epoch: row.try_get("lease_epoch")?,
            lease_expires_at: row.try_get("lease_expires_at")?,
            attempts: row.try_get("attempts")?,
        };

        sqlx::query(INCREMENT_WORKER_ACTIVE_JOBS)
            .bind(&req.worker_id)
            .execute(&mut *tx)
            .await?;

        emit_notify(
            &mut tx,
            &self.notify_channel,
            &format!("build_claimed:{}", job.build_key),
        )
        .await?;
        tx.commit().await?;
        Ok(Some(job))
    }

    async fn heartbeat_module_build_job(
        &self,
        req: &HeartbeatJobRequest,
    ) -> Result<f64, DataError> {
        let mut tx = self.pool.begin_read_write().await?;
        let next_expiry = req.now + req.lease_ttl_seconds;
        let updated: Option<f64> = sqlx::query_scalar(HEARTBEAT_MODULE_BUILD_JOB)
            .bind(next_expiry)
            .bind(&req.job_id)
            .bind(&req.worker_id)
            .bind(req.lease_epoch)
            .bind(req.now)
            .fetch_optional(&mut *tx)
            .await?;
        let Some(expiry) = updated else {
            return Err(stale_lease("module build"));
        };
        tx.commit().await?;
        Ok(expiry)
    }

    async fn complete_module_build_job(
        &self,
        req: &CompleteModuleBuildJobRequest,
    ) -> Result<(), DataError> {
        let mut tx = self.pool.begin_read_write().await?;
        let result = sqlx::query(COMPLETE_MODULE_BUILD_JOB)
            .bind(req.ok)
            .bind(&req.diagnostic)
            .bind(req.now)
            .bind(&req.build_key)
            .bind(&req.worker_id)
            .bind(req.lease_epoch)
            .execute(&mut *tx)
            .await?;
        if result.rows_affected() == 0 {
            return Err(stale_lease("module build"));
        }
        // `release_build_slot` trigger decrements active_jobs automatically.
        emit_notify(
            &mut tx,
            &self.notify_channel,
            &format!("build_completed:{}", req.build_key),
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    async fn touch_worker_heartbeat(&self, worker_id: &str, now: f64) -> Result<(), DataError> {
        let result =
            sqlx::query("UPDATE verifier_workers SET last_heartbeat_at = $1 WHERE worker_id = $2")
                .bind(now)
                .bind(worker_id)
                .execute(self.pool.pool())
                .await?;
        if result.rows_affected() == 0 {
            return Err(DataError::NotFound(format!("worker {worker_id}")));
        }
        Ok(())
    }
}

const INCREMENT_WORKER_ACTIVE_JOBS: &str = "
UPDATE verifier_workers
SET active_jobs = LEAST(max_concurrency, active_jobs + 1)
WHERE worker_id = $1";

const CLAIM_VERIFICATION_JOB: &str = "
WITH candidate AS (
    SELECT job_id
    FROM verification_jobs
    WHERE status = 'QUEUED'
      AND backend = $1
      AND (cardinality($2::text[]) = 0 OR kind = ANY($2))
      AND (cardinality($3::text[]) = 0 OR job_class = ANY($3))
      AND (cardinality($4::text[]) = 0 OR memory_tier = ANY($4))
      AND (expires_at IS NULL OR expires_at > $5)
      AND (affinity_until IS NULL OR affinity_until <= $5 OR preferred_member_id = $6)
    ORDER BY priority DESC, created_at ASC, seq ASC
    FOR UPDATE SKIP LOCKED
    LIMIT 1
)
UPDATE verification_jobs j
SET status = 'CLAIMED',
    worker_id = $7,
    worker_member_id = $6,
    worker_admission = $8,
    claim_id = $9,
    started_at = $5,
    lease_expires_at = $10,
    attempts = j.attempts + 1,
    lease_epoch = j.lease_epoch + 1,
    first_claimed_at = COALESCE(j.first_claimed_at, $5)
FROM candidate
WHERE j.job_id = candidate.job_id
RETURNING j.job_id, j.kind, j.backend, j.job_class, j.memory_tier, j.source,
          j.expected_signature, j.allow_sorry, j.target_module, j.task_id, j.node_id,
          j.worker_id, j.lease_epoch, j.lease_expires_at, j.attempts, j.max_attempts,
          j.priority, j.trust_tier, j.created_at";

const INSERT_VERIFICATION_ATTEMPT: &str = "
INSERT INTO verification_attempts(
    job_id, epoch, worker_id, member_id, wait_seconds, retry, environment_pin
) VALUES ($1, $2, $3, $4, $5, $6, $7)";

const HEARTBEAT_VERIFICATION_JOB: &str = "
UPDATE verification_jobs
SET lease_expires_at = $1
WHERE job_id = $2
  AND status = 'CLAIMED'
  AND worker_id = $3
  AND lease_epoch = $4
  AND lease_expires_at > $5
RETURNING lease_expires_at";

const FINISH_VERIFICATION_JOB: &str = "
UPDATE verification_jobs
SET status = $1,
    source = '',
    completed_at = $2,
    result_json = $3,
    completion_digest = $4,
    execution_class = $5
WHERE job_id = $6
  AND status = 'CLAIMED'
  AND worker_id = $7
  AND lease_epoch = $8
  AND lease_expires_at > $9
RETURNING started_at";

const REQUEUE_VERIFICATION_JOB: &str = "
UPDATE verification_jobs
SET status = 'QUEUED',
    worker_id = NULL,
    worker_member_id = NULL,
    worker_admission = NULL,
    claim_id = NULL,
    started_at = NULL,
    lease_expires_at = NULL,
    affinity_until = NULL,
    result_json = COALESCE($1, result_json),
    execution_class = COALESCE($2, execution_class)
WHERE job_id = $3
  AND status = 'CLAIMED'
  AND worker_id = $4
  AND lease_epoch = $5
  AND lease_expires_at > $6
RETURNING started_at";

const FINISH_VERIFICATION_ATTEMPT: &str = "
UPDATE verification_attempts
SET finished_at = $1,
    completion_digest = $2,
    execution_class = $3,
    retryable = $4,
    counts_toward_job_outcome = $5,
    duration_seconds = $6
WHERE job_id = $7
  AND epoch = $8
  AND finished_at IS NULL";

// Keep the admitted lease and the matching task version stable through claim.
// Hash the exact UTF-8 bytes the Worker will receive.
const CLAIM_CERTIFICATE_JOB: &str = "
WITH candidate AS (
    SELECT c.task_id, t.merged_source AS source, t.module_name AS module,
           t.frozen_statement AS statement, t.allowed_imports::jsonb AS allowed_imports
    FROM certificate_jobs c
    JOIN tasks t ON t.task_id = c.task_id AND t.merge_version = c.merge_version
    JOIN verifier_admissions a
      ON a.token_hash = $3 AND a.worker_id = $2 AND a.baseline_id = c.baseline_id
      AND a.member_id = $6 AND a.tier = 'heavy' AND a.expires_at > $7
    WHERE c.status = 'QUEUED'
      AND c.baseline_id = $1
      AND t.merged_source IS NOT NULL
      AND encode(sha256(convert_to(t.merged_source, 'UTF8')), 'hex') = c.source_sha256
    ORDER BY c.created_at ASC, c.task_id ASC
    FOR UPDATE OF c SKIP LOCKED FOR SHARE OF t, a SKIP LOCKED
    LIMIT 1
)
UPDATE certificate_jobs c
SET status = 'CLAIMED',
    worker_id = $2,
    worker_admission = $3,
    image = COALESCE($4, c.image),
    lease_epoch = c.lease_epoch + 1,
    attempts = c.attempts + 1,
    lease_expires_at = $5
FROM candidate
WHERE c.task_id = candidate.task_id
RETURNING c.task_id, c.merge_version, c.source_sha256, c.baseline_id, c.baseline_json,
          c.worker_id, c.lease_epoch, c.lease_expires_at, c.attempts,
          candidate.source, candidate.module, candidate.statement, candidate.allowed_imports,
          c.overlay_modules::jsonb AS overlay_modules,
          c.required_imports::jsonb AS required_imports, c.overlay_profile, c.required_profile,
          c.required_modules::jsonb AS required_modules";

const HEARTBEAT_CERTIFICATE_JOB: &str = "
UPDATE certificate_jobs
SET lease_expires_at = $1
WHERE task_id = $2
  AND status = 'CLAIMED'
  AND worker_id = $3
  AND lease_epoch = $4
  AND lease_expires_at > $5
RETURNING lease_expires_at";

const LOCK_CERTIFICATE_SOURCE: &str = "
SELECT module_name, encode(sha256(convert_to(merged_source, 'UTF8')), 'hex')
FROM tasks
WHERE task_id = $1 AND merge_version = $2 AND merged_source IS NOT NULL
FOR NO KEY UPDATE";

const LOCK_CERTIFICATE_JOB: &str = "
SELECT 1 FROM certificate_jobs WHERE task_id = $1 FOR NO KEY UPDATE";

const COMPLETE_CERTIFICATE_JOB: &str = "
UPDATE certificate_jobs c
SET status = $1,
    diagnostic = $2,
    artifact = $3,
    artifact_sha256 = $4,
    dependency_json = $5
WHERE c.task_id = $6
  AND c.status = 'CLAIMED'
  AND c.merge_version = $7
  AND c.source_sha256 = $8
  AND c.worker_id = $9
  AND c.lease_epoch = $10
  AND c.lease_expires_at > $11
  AND c.worker_admission = $12
  AND EXISTS (
      SELECT 1 FROM verifier_admissions a
      WHERE a.token_hash = $12 AND a.worker_id = c.worker_id
        AND a.baseline_id = c.baseline_id AND a.tier = 'heavy'
        AND a.expires_at > $11
  )";

const CLAIM_MODULE_BUILD_JOB: &str = "
WITH candidate AS (
    SELECT build_key
    FROM module_build_jobs
    WHERE status = 'QUEUED'
      AND backend = $1
      AND ($2::text IS NULL OR baseline_id = $2)
      AND (assigned_worker IS NULL OR assigned_worker = $3)
    ORDER BY created_at ASC, seq ASC
    FOR UPDATE SKIP LOCKED
    LIMIT 1
)
UPDATE module_build_jobs b
SET status = 'CLAIMED',
    worker_id = $3,
    lease_epoch = b.lease_epoch + 1,
    attempts = b.attempts + 1,
    lease_expires_at = $4,
    updated_at = $5
FROM candidate
WHERE b.build_key = candidate.build_key
RETURNING b.build_key, b.module, b.backend, b.baseline_id, b.image, b.inventory_field,
          b.worker_id, b.lease_epoch, b.lease_expires_at, b.attempts";

const HEARTBEAT_MODULE_BUILD_JOB: &str = "
UPDATE module_build_jobs
SET lease_expires_at = $1
WHERE build_key = $2
  AND status = 'CLAIMED'
  AND worker_id = $3
  AND lease_epoch = $4
  AND lease_expires_at > $5
RETURNING lease_expires_at";

const COMPLETE_MODULE_BUILD_JOB: &str = "
UPDATE module_build_jobs
SET status = CASE WHEN $1 THEN 'DONE' WHEN attempts < 3 THEN 'QUEUED' ELSE 'FAILED' END,
    worker_id = NULL,
    lease_expires_at = NULL,
    diagnostic = $2,
    updated_at = $3
WHERE build_key = $4
  AND status = 'CLAIMED'
  AND worker_id = $5
  AND lease_epoch = $6
  AND lease_expires_at > $3";
