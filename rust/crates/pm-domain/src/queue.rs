use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ClaimVerificationJobRequest {
    pub worker_id: String,
    pub worker_member_id: Option<String>,
    pub backend: String,
    pub kinds: Vec<String>,
    pub job_classes: Vec<String>,
    pub memory_tiers: Vec<String>,
    pub worker_admission: Option<String>,
    pub claim_id: Option<String>,
    pub environment_pin: Option<String>,
    pub lease_ttl_seconds: f64,
    pub now: f64,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ClaimedVerificationJob {
    pub job_id: String,
    pub kind: String,
    pub backend: String,
    pub job_class: String,
    pub memory_tier: String,
    pub source: String,
    pub expected_signature: Option<String>,
    pub allow_sorry: bool,
    pub target_module: Option<String>,
    pub task_id: Option<String>,
    pub node_id: Option<String>,
    pub worker_id: String,
    pub lease_epoch: i32,
    pub lease_expires_at: f64,
    pub attempts: i32,
    pub max_attempts: i32,
    pub priority: i32,
    pub trust_tier: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct HeartbeatJobRequest {
    pub job_id: String,
    pub worker_id: String,
    pub lease_epoch: i32,
    pub lease_ttl_seconds: f64,
    pub now: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum VerificationTerminalStatus {
    Done,
    Failed,
    Requeue,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CompleteVerificationJobRequest {
    pub job_id: String,
    pub worker_id: String,
    pub lease_epoch: i32,
    pub terminal_status: VerificationTerminalStatus,
    pub result_json: Option<String>,
    pub completion_digest: Option<String>,
    pub execution_class: Option<String>,
    pub retryable: Option<bool>,
    pub counts_toward_job_outcome: Option<bool>,
    pub now: f64,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ClaimCertificateJobRequest {
    pub worker_id: String,
    pub worker_member_id: String,
    pub worker_admission: String,
    pub baseline_id: String,
    pub image: Option<String>,
    pub lease_ttl_seconds: f64,
    pub now: f64,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ClaimedCertificateJob {
    pub task_id: String,
    pub merge_version: i32,
    pub source_sha256: String,
    pub source: String,
    pub module: String,
    pub statement: String,
    pub allowed_imports: Vec<String>,
    pub overlay_modules: Vec<String>,
    pub required_imports: Vec<String>,
    pub overlay_profile: Option<String>,
    pub required_profile: Option<String>,
    pub required_modules: Vec<String>,
    pub baseline_id: String,
    pub baseline_json: String,
    pub worker_id: String,
    pub lease_epoch: i32,
    pub lease_expires_at: f64,
    pub attempts: i32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CompleteCertificateJobRequest {
    pub task_id: String,
    pub worker_id: String,
    pub lease_epoch: i32,
    pub merge_version: i32,
    pub admission_token_hash: String,
    pub outcome: CertificateJobOutcome,
    pub now: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum CertificateJobOutcome {
    Ready(CertificateArtifact),
    Failed(Option<String>),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CertificateArtifact {
    pub source_sha256: String,
    pub sha256: String,
    pub bytes: Vec<u8>,
    pub dependencies: Vec<CertificateDependency>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CertificateDependency {
    pub module: String,
    pub sha256: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ClaimModuleBuildJobRequest {
    pub worker_id: String,
    pub backend: String,
    pub baseline_id: Option<String>,
    pub lease_ttl_seconds: f64,
    pub now: f64,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ClaimedModuleBuildJob {
    pub build_key: String,
    pub module: String,
    pub backend: String,
    pub baseline_id: Option<String>,
    pub image: Option<String>,
    pub inventory_field: Option<String>,
    pub worker_id: String,
    pub lease_epoch: i32,
    pub lease_expires_at: f64,
    pub attempts: i32,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct CompleteModuleBuildJobRequest {
    pub build_key: String,
    pub worker_id: String,
    pub lease_epoch: i32,
    pub ok: bool,
    pub diagnostic: String,
    pub now: f64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueueEvent {
    pub channel: String,
    pub payload: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReclaimReport {
    pub acquired_lock: bool,
    pub expired_nodes: u64,
    pub retried_verification_jobs: u64,
    pub expired_verification_jobs: u64,
    pub expired_certificate_jobs: u64,
    pub retried_build_jobs: u64,
    pub failed_build_jobs: u64,
}

impl ReclaimReport {
    pub fn total_reclaimed(&self) -> u64 {
        self.expired_nodes
            + self.retried_verification_jobs
            + self.expired_verification_jobs
            + self.expired_certificate_jobs
            + self.retried_build_jobs
            + self.failed_build_jobs
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct WorkloadMetrics {
    pub name: String,
    pub ops: u64,
    pub errors: u64,
    pub qps: f64,
    pub p50_ms: f64,
    pub p95_ms: f64,
    pub p99_ms: f64,
    pub max_ms: f64,
    pub error_breakdown: BTreeMap<String, u64>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct PoolOccupancy {
    pub size: u32,
    pub idle: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct DbLoadReport {
    pub schema: String,
    pub workers: usize,
    pub elapsed_secs: f64,
    pub pool: PoolOccupancy,
    pub workloads: Vec<WorkloadMetrics>,
}
