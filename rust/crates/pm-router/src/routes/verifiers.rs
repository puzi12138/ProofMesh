//! Phase 2 Verifier control-plane routes (`/api/verifiers/*` and `/api/admin/verifiers/*`).
//!
//! All state transitions delegate through [`VerifierControlService`] so `pm-router`
//! remains strictly free of SQL drivers and HTTP clients.

use std::time::{Duration, Instant};

use axum::extract::{Path, Request, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use pm_domain::{
    ClaimBuildInput, ClaimCertificateInput, ClaimJobInput, ClaimedCertificateJob,
    ClaimedModuleBuildJob, ClaimedVerificationJob, CompleteCertificateJobRequest, CompleteJobInput,
    CompleteModuleBuildJobRequest, CooldownScope, SetWorkerCooldownInput, VerifyResultReport,
    WorkerCaller, WorkerHealthEventRecord, WorkerHeartbeatInput,
};
use pm_service::verifier::{hash_admission_session, hash_completion_payload};
use serde_json::{json, Map, Value};

use crate::error::ApiError;
use crate::extract::{credentials, now_seconds, parse_pairs};
use crate::routes::json_response;
use crate::service::VerifierControlService;
use crate::AppState;

/// Body size caps aligned with `proofmesh/server.py::_route_post`.
const MAX_WORKER_BODY_BYTES: usize = 16 * 1024 * 1024;
const MAX_COOLDOWN_BODY_BYTES: usize = 4096;
const MAX_CLAIM_WAIT_SECONDS: f64 = 30.0;
const MAX_BUILD_DIAGNOSTIC_BYTES: usize = 8192;
const MAX_CERT_ERROR_CHARS: usize = 1024;
const DEFAULT_HEALTH_EVENTS_LIMIT: i64 = 100;

fn respond(result: Result<Response, ApiError>) -> Response {
    match result {
        Ok(resp) => resp,
        Err(err) => err.into_response(),
    }
}

fn require_verifier_service(state: &AppState) -> Result<&dyn VerifierControlService, ApiError> {
    state
        .verifier()
        .ok_or_else(|| ApiError::service_unavailable("verifier_service_not_wired"))
}

async fn authenticate_verifier<'a>(
    state: &'a AppState,
    headers: &HeaderMap,
    now: f64,
) -> Result<(&'a dyn VerifierControlService, WorkerCaller), ApiError> {
    let service = require_verifier_service(state)?;
    let auth = service
        .authenticate(credentials(headers), now)
        .await
        .map_err(ApiError::from)?;
    let caller = auth.to_worker_caller();
    if !caller.has_verifier_access() {
        return Err(ApiError::forbidden("verifier role required"));
    }
    Ok((service, caller))
}

async fn authenticate_admin<'a>(
    state: &'a AppState,
    headers: &HeaderMap,
    now: f64,
) -> Result<(&'a dyn VerifierControlService, WorkerCaller), ApiError> {
    let service = require_verifier_service(state)?;
    let auth = service
        .authenticate(credentials(headers), now)
        .await
        .map_err(ApiError::from)?;
    let caller = auth.to_worker_caller();
    if !caller.is_admin() {
        return Err(ApiError::forbidden("admin role required"));
    }
    Ok((service, caller))
}

fn check_json_content_type(headers: &HeaderMap) -> Result<(), ApiError> {
    let media_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .map(|raw| raw.split(';').next().unwrap_or_default().trim());
    if !media_type.is_some_and(|ct| ct.eq_ignore_ascii_case("application/json")) {
        return Err(ApiError::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "expected application/json",
        ));
    }
    Ok(())
}

async fn read_json_object(
    request: Request,
    max_bytes: usize,
    reject_spoofed_identity: bool,
) -> Result<Map<String, Value>, ApiError> {
    check_json_content_type(request.headers())?;
    let bytes = axum::body::to_bytes(request.into_body(), max_bytes)
        .await
        .map_err(|_| ApiError::payload_too_large("request too large"))?;
    let parsed: Value =
        serde_json::from_slice(&bytes).map_err(|_| ApiError::bad_request("invalid JSON body"))?;
    let Value::Object(map) = parsed else {
        return Err(ApiError::bad_request("expected JSON object"));
    };
    if reject_spoofed_identity && (map.contains_key("member_id") || map.contains_key("trusted")) {
        return Err(ApiError::bad_request("expected worker arguments"));
    }
    Ok(map)
}

fn required_string(map: &Map<String, Value>, key: &str) -> Result<String, ApiError> {
    map.get(key)
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| ApiError::bad_request(format!("{key} must be a string")))
}

fn optional_string(map: &Map<String, Value>, key: &str) -> Result<Option<String>, ApiError> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(ApiError::bad_request(format!("{key} must be a string"))),
    }
}

fn required_i32(map: &Map<String, Value>, key: &str) -> Result<i32, ApiError> {
    let Some(value) = map.get(key) else {
        return Err(ApiError::bad_request(format!("{key} is required")));
    };
    let Some(n) = value.as_i64() else {
        return Err(ApiError::bad_request(format!("{key} must be an integer")));
    };
    i32::try_from(n).map_err(|_| ApiError::bad_request(format!("{key} out of range")))
}

fn optional_i32(map: &Map<String, Value>, key: &str, default: i32) -> Result<i32, ApiError> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(value) => {
            let Some(n) = value.as_i64() else {
                return Err(ApiError::bad_request(format!("{key} must be an integer")));
            };
            i32::try_from(n).map_err(|_| ApiError::bad_request(format!("{key} out of range")))
        }
    }
}

fn optional_i64(map: &Map<String, Value>, key: &str) -> Result<Option<i64>, ApiError> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => value
            .as_i64()
            .map(Some)
            .ok_or_else(|| ApiError::bad_request(format!("{key} must be an integer"))),
    }
}

fn optional_f64(map: &Map<String, Value>, key: &str) -> Result<Option<f64>, ApiError> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => {
            let Some(num) = value.as_f64() else {
                return Err(ApiError::bad_request(format!("{key} must be a number")));
            };
            if !num.is_finite() {
                return Err(ApiError::bad_request(format!("{key} must be finite")));
            }
            Ok(Some(num))
        }
    }
}

fn optional_string_list(
    map: &Map<String, Value>,
    key: &str,
) -> Result<Option<Vec<String>>, ApiError> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| {
                item.as_str()
                    .map(str::to_string)
                    .ok_or_else(|| ApiError::bad_request(format!("{key} entries must be strings")))
            })
            .collect::<Result<Vec<_>, _>>()
            .map(Some),
        Some(_) => Err(ApiError::bad_request(format!(
            "{key} must be a list of strings"
        ))),
    }
}

fn parse_wait_seconds(map: &Map<String, Value>) -> Result<f64, ApiError> {
    let wait = optional_f64(map, "wait_seconds")?.unwrap_or(0.0);
    if !(0.0..=MAX_CLAIM_WAIT_SECONDS).contains(&wait) {
        return Err(ApiError::bad_request(
            "wait_seconds must be between 0 and 30",
        ));
    }
    Ok(wait)
}

fn parse_admission_hash(map: &Map<String, Value>) -> Result<Option<String>, ApiError> {
    if let Some(session) = optional_string(map, "session")? {
        if session.is_empty() {
            return Err(ApiError::bad_request("session must not be empty"));
        }
        return Ok(Some(hash_admission_session(&session)));
    }
    optional_string(map, "admission_token_hash")
}

fn effective_wait_budget(wait_seconds: f64, request_timeout: Duration) -> Duration {
    if wait_seconds <= 0.0 {
        return Duration::ZERO;
    }
    let safe_cap = request_timeout.saturating_sub(Duration::from_secs(1));
    Duration::from_secs_f64(wait_seconds).min(safe_cap)
}

async fn wait_for_queue_wakeup(
    wakeup: &mut Option<tokio::sync::broadcast::Receiver<()>>,
    remaining: Duration,
) {
    if let Some(rx) = wakeup.as_mut() {
        let _ = tokio::time::timeout(remaining.min(Duration::from_secs(1)), rx.recv()).await;
    } else {
        tokio::time::sleep(remaining.min(Duration::from_millis(250))).await;
    }
}

fn parse_verify_result(value: &Value) -> Result<VerifyResultReport, ApiError> {
    let Value::Object(obj) = value else {
        return Err(ApiError::bad_request("result must be a JSON object"));
    };
    let ok = obj
        .get("ok")
        .and_then(Value::as_bool)
        .ok_or_else(|| ApiError::bad_request("result.ok must be a boolean"))?;
    let guard_ok = obj
        .get("guard_ok")
        .and_then(Value::as_bool)
        .ok_or_else(|| ApiError::bad_request("result.guard_ok must be a boolean"))?;
    let backend = required_string(obj, "backend")?;
    let compiler_checked = obj
        .get("compiler_checked")
        .and_then(Value::as_bool)
        .ok_or_else(|| ApiError::bad_request("result.compiler_checked must be a boolean"))?;
    let duration_ms = match obj.get("duration_ms") {
        None | Some(Value::Null) => 0,
        Some(v) => v
            .as_i64()
            .filter(|n| *n >= 0)
            .ok_or_else(|| ApiError::bad_request("result.duration_ms must be nonnegative"))?,
    };
    let peak_rss_mb = optional_f64(obj, "peak_rss_mb")?;
    if peak_rss_mb.is_some_and(|v| v < 0.0) {
        return Err(ApiError::bad_request("invalid peak_rss_mb"));
    }
    let compile_cgroup_oom_kill = match obj.get("compile_cgroup_oom_kill") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(flag)) => *flag,
        Some(_) => {
            return Err(ApiError::bad_request(
                "result.compile_cgroup_oom_kill must be boolean",
            ))
        }
    };
    let completion_digest = optional_string(obj, "completion_digest")?
        .unwrap_or_else(|| hash_completion_payload(value));

    Ok(VerifyResultReport {
        ok,
        guard_ok,
        backend,
        compiler_checked,
        duration_ms,
        peak_rss_mb,
        errors: optional_string_list(obj, "errors")?.unwrap_or_default(),
        diagnostic: optional_string(obj, "diagnostic")?.unwrap_or_default(),
        lean_error_digest: optional_string(obj, "lean_error_digest")?.unwrap_or_default(),
        verifiable_fact: optional_string(obj, "verifiable_fact")?.unwrap_or_default(),
        execution_class: optional_string(obj, "execution_class")?,
        compile_cgroup_oom_kill,
        result_json: None,
        completion_digest: Some(completion_digest),
    })
}

fn job_wire_json(job: &ClaimedVerificationJob, now: f64) -> Value {
    json!({
        "job_id": job.job_id,
        "kind": job.kind,
        "backend": job.backend,
        "job_class": job.job_class,
        "memory_tier": job.memory_tier,
        "source": job.source,
        "expected_signature": job.expected_signature,
        "allow_sorry": job.allow_sorry,
        "target_module": job.target_module,
        "worker_id": job.worker_id,
        "lease_epoch": job.lease_epoch,
        "lease_expires_at": job.lease_expires_at,
        "lease_ttl": (job.lease_expires_at - now).max(1.0),
        "attempts": job.attempts,
        "max_attempts": job.max_attempts,
        "priority": job.priority,
        "trust_tier": job.trust_tier,
        "supports_phase_timings": true,
        "supports_execution_classes": true,
        "supports_failure_provenance": true,
    })
}

fn build_wire_json(build: &ClaimedModuleBuildJob, now: f64) -> Value {
    json!({
        "build_key": build.build_key,
        "module": build.module,
        "backend": build.backend,
        "baseline_id": build.baseline_id,
        "image": build.image,
        "inventory_field": build.inventory_field,
        "worker_id": build.worker_id,
        "lease_epoch": build.lease_epoch,
        "lease_expires_at": build.lease_expires_at,
        "lease_ttl": (build.lease_expires_at - now).max(1.0),
        "attempts": build.attempts,
    })
}

fn certificate_wire_json(cert: &ClaimedCertificateJob, now: f64) -> Value {
    let baseline: Value = serde_json::from_str(&cert.baseline_json).unwrap_or_else(|_| json!({}));
    json!({
        "task_id": cert.task_id,
        "merge_version": cert.merge_version,
        "source_sha256": cert.source_sha256,
        "source": cert.source,
        "module": cert.module,
        "statement": cert.statement,
        "allowed_imports": cert.allowed_imports,
        "overlay_modules": cert.overlay_modules,
        "required_imports": cert.required_imports,
        "overlay_profile": cert.overlay_profile,
        "required_profile": cert.required_profile,
        "required_modules": cert.required_modules,
        "baseline_id": cert.baseline_id,
        "baseline": baseline,
        "worker_id": cert.worker_id,
        "lease_epoch": cert.lease_epoch,
        "lease_expires_at": cert.lease_expires_at,
        "lease_ttl": (cert.lease_expires_at - now).max(1.0),
        "attempts": cert.attempts,
    })
}

fn health_event_wire_json(record: &WorkerHealthEventRecord) -> Value {
    let mut payload = serde_json::from_str::<Value>(&record.payload_json)
        .ok()
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_else(|| {
            let mut fallback = Map::new();
            fallback.insert("worker_id".to_string(), json!(record.worker_id));
            fallback.insert("at".to_string(), json!(record.at));
            fallback.insert("event".to_string(), json!(record.event));
            fallback
        });
    payload.insert("id".to_string(), json!(record.id));
    Value::Object(payload)
}

/// `POST /api/verifiers/heartbeat`
pub async fn heartbeat(State(state): State<AppState>, request: Request) -> Response {
    respond(heartbeat_inner(state, request).await)
}

async fn heartbeat_inner(state: AppState, request: Request) -> Result<Response, ApiError> {
    let now = now_seconds();
    let (service, caller) = authenticate_verifier(&state, request.headers(), now).await?;
    let map = read_json_object(request, MAX_WORKER_BODY_BYTES, true).await?;
    let capabilities_json = match map.get("capabilities") {
        None | Some(Value::Null) => "{}".to_string(),
        Some(obj @ Value::Object(_)) => obj.to_string(),
        Some(_) => {
            return Err(ApiError::bad_request(
                "invalid worker capacity or capabilities",
            ))
        }
    };
    let input = WorkerHeartbeatInput {
        worker_id: required_string(&map, "worker_id")?,
        backend: required_string(&map, "backend")?,
        worker_version: optional_string(&map, "worker_version")?
            .unwrap_or_else(|| "unknown".to_string()),
        max_concurrency: optional_i32(&map, "max_concurrency", 1)?,
        active_jobs: optional_i32(&map, "active_jobs", 0)?,
        memory_tier: optional_string(&map, "memory_tier")?.unwrap_or_else(|| "8g".to_string()),
        available_memory_bytes: optional_i64(&map, "available_memory_bytes")?,
        capabilities_json,
    };
    let resp = service.record_heartbeat(&caller, &input, now).await?;
    let payload = serde_json::to_value(resp)
        .map_err(|err| ApiError::internal("serialize_payload").with_message(err.to_string()))?;
    Ok(json_response(&payload))
}

/// `POST /api/verifiers/jobs/claim`
pub async fn claim_job(State(state): State<AppState>, request: Request) -> Response {
    respond(claim_job_inner(state, request).await)
}

async fn claim_job_inner(state: AppState, request: Request) -> Result<Response, ApiError> {
    let now = now_seconds();
    let (service, caller) = authenticate_verifier(&state, request.headers(), now).await?;
    let map = read_json_object(request, MAX_WORKER_BODY_BYTES, true).await?;
    let job_classes = match optional_string_list(&map, "classes")? {
        Some(classes) => classes,
        None => optional_string_list(&map, "job_classes")?
            .unwrap_or_else(|| vec!["SHORT".to_string(), "LONG".to_string()]),
    };
    let environment_pin = match map.get("environment_pin") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(other @ Value::Object(_)) => Some(other.to_string()),
        Some(_) => return Err(ApiError::bad_request("invalid environment_pin")),
    };
    let wait_seconds = parse_wait_seconds(&map)?;
    let input = ClaimJobInput {
        worker_id: required_string(&map, "worker_id")?,
        backend: required_string(&map, "backend")?,
        kinds: optional_string_list(&map, "kinds")?.unwrap_or_default(),
        job_classes,
        admission_token_hash: parse_admission_hash(&map)?,
        claim_id: optional_string(&map, "claim_id")?,
        environment_pin,
        lease_ttl_seconds: optional_f64(&map, "lease_ttl_seconds")?,
    };

    let wait_budget = effective_wait_budget(wait_seconds, state.timeout());
    let deadline = Instant::now() + wait_budget;
    let mut wakeup = (!wait_budget.is_zero())
        .then(|| service.subscribe_queue_events())
        .flatten();

    loop {
        let attempt_now = now_seconds();
        if let Some(job) = service
            .claim_verification_job(&caller, &input, attempt_now)
            .await?
        {
            return Ok(json_response(&json!({
                "job": job_wire_json(&job, attempt_now)
            })));
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Ok(json_response(&json!({ "job": Value::Null })));
        }
        wait_for_queue_wakeup(&mut wakeup, remaining).await;
    }
}

/// `POST /api/verifiers/jobs/{job_id}/heartbeat`
pub async fn heartbeat_job(
    State(state): State<AppState>,
    Path(job_id): Path<String>,
    request: Request,
) -> Response {
    respond(heartbeat_job_inner(state, job_id, request).await)
}

async fn heartbeat_job_inner(
    state: AppState,
    job_id: String,
    request: Request,
) -> Result<Response, ApiError> {
    let now = now_seconds();
    let (service, caller) = authenticate_verifier(&state, request.headers(), now).await?;
    let map = read_json_object(request, MAX_WORKER_BODY_BYTES, true).await?;
    let worker_id = required_string(&map, "worker_id")?;
    let lease_epoch = required_i32(&map, "lease_epoch")?;
    let lease_ttl_seconds = optional_f64(&map, "lease_ttl_seconds")?;
    let lease_expires_at = service
        .heartbeat_verification_job(
            &caller,
            &job_id,
            &worker_id,
            lease_epoch,
            lease_ttl_seconds,
            now,
        )
        .await?;
    Ok(json_response(
        &json!({ "ok": true, "lease_expires_at": lease_expires_at }),
    ))
}

/// `POST /api/verifiers/jobs/{job_id}/complete`
pub async fn complete_job(
    State(state): State<AppState>,
    Path(job_id): Path<String>,
    request: Request,
) -> Response {
    respond(complete_job_inner(state, job_id, request).await)
}

async fn complete_job_inner(
    state: AppState,
    job_id: String,
    request: Request,
) -> Result<Response, ApiError> {
    let now = now_seconds();
    let (service, caller) = authenticate_verifier(&state, request.headers(), now).await?;
    let map = read_json_object(request, MAX_WORKER_BODY_BYTES, true).await?;
    let result_value = map
        .get("result")
        .or_else(|| map.get("result_payload"))
        .ok_or_else(|| ApiError::bad_request("result is required"))?;
    let input = CompleteJobInput {
        job_id,
        worker_id: required_string(&map, "worker_id")?,
        lease_epoch: required_i32(&map, "lease_epoch")?,
        report: parse_verify_result(result_value)?,
    };
    service
        .complete_verification_job(&caller, &input, now)
        .await?;
    Ok(json_response(&json!({ "ok": true })))
}

/// `POST /api/verifiers/builds/claim`
pub async fn claim_build(State(state): State<AppState>, request: Request) -> Response {
    respond(claim_build_inner(state, request).await)
}

async fn claim_build_inner(state: AppState, request: Request) -> Result<Response, ApiError> {
    let now = now_seconds();
    let (service, caller) = authenticate_verifier(&state, request.headers(), now).await?;
    let map = read_json_object(request, MAX_WORKER_BODY_BYTES, true).await?;
    let wait_seconds = parse_wait_seconds(&map)?;
    let input = ClaimBuildInput {
        worker_id: required_string(&map, "worker_id")?,
        backend: required_string(&map, "backend")?,
        baseline_id: optional_string(&map, "baseline_id")?,
        lease_ttl_seconds: optional_f64(&map, "lease_ttl_seconds")?,
    };

    let wait_budget = effective_wait_budget(wait_seconds, state.timeout());
    let deadline = Instant::now() + wait_budget;
    let mut wakeup = (!wait_budget.is_zero())
        .then(|| service.subscribe_queue_events())
        .flatten();

    loop {
        let attempt_now = now_seconds();
        if let Some(build) = service
            .claim_module_build_job(&caller, &input, attempt_now)
            .await?
        {
            return Ok(json_response(&json!({
                "build": build_wire_json(&build, attempt_now)
            })));
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Ok(json_response(&json!({ "build": Value::Null })));
        }
        wait_for_queue_wakeup(&mut wakeup, remaining).await;
    }
}

/// `POST /api/verifiers/builds/{build_key}/heartbeat`
pub async fn heartbeat_build(
    State(state): State<AppState>,
    Path(build_key): Path<String>,
    request: Request,
) -> Response {
    respond(heartbeat_build_inner(state, build_key, request).await)
}

async fn heartbeat_build_inner(
    state: AppState,
    build_key: String,
    request: Request,
) -> Result<Response, ApiError> {
    let now = now_seconds();
    let (service, caller) = authenticate_verifier(&state, request.headers(), now).await?;
    let map = read_json_object(request, MAX_WORKER_BODY_BYTES, true).await?;
    let worker_id = required_string(&map, "worker_id")?;
    let lease_epoch = required_i32(&map, "lease_epoch")?;
    let lease_ttl_seconds = optional_f64(&map, "lease_ttl_seconds")?;
    let lease_expires_at = service
        .heartbeat_module_build_job(
            &caller,
            &build_key,
            &worker_id,
            lease_epoch,
            lease_ttl_seconds,
            now,
        )
        .await?;
    Ok(json_response(
        &json!({ "ok": true, "lease_expires_at": lease_expires_at }),
    ))
}

/// `POST /api/verifiers/builds/{build_key}/complete`
pub async fn complete_build(
    State(state): State<AppState>,
    Path(build_key): Path<String>,
    request: Request,
) -> Response {
    respond(complete_build_inner(state, build_key, request).await)
}

async fn complete_build_inner(
    state: AppState,
    build_key: String,
    request: Request,
) -> Result<Response, ApiError> {
    let now = now_seconds();
    let (service, caller) = authenticate_verifier(&state, request.headers(), now).await?;
    let map = read_json_object(request, MAX_WORKER_BODY_BYTES, true).await?;
    let ok = map
        .get("ok")
        .and_then(Value::as_bool)
        .ok_or_else(|| ApiError::bad_request("invalid module build result"))?;
    let diagnostic = optional_string(&map, "diagnostic")?.unwrap_or_default();
    if diagnostic.len() > MAX_BUILD_DIAGNOSTIC_BYTES {
        return Err(ApiError::bad_request("invalid module build result"));
    }
    let req = CompleteModuleBuildJobRequest {
        build_key,
        worker_id: required_string(&map, "worker_id")?,
        lease_epoch: required_i32(&map, "lease_epoch")?,
        ok,
        diagnostic,
        now,
    };
    service.complete_module_build_job(&caller, &req).await?;
    Ok(json_response(&json!({ "ok": true })))
}

/// `POST /api/verifiers/certificates/claim`
pub async fn claim_certificate(State(state): State<AppState>, request: Request) -> Response {
    respond(claim_certificate_inner(state, request).await)
}

async fn claim_certificate_inner(state: AppState, request: Request) -> Result<Response, ApiError> {
    let now = now_seconds();
    let (service, caller) = authenticate_verifier(&state, request.headers(), now).await?;
    let map = read_json_object(request, MAX_WORKER_BODY_BYTES, true).await?;
    if map.contains_key("paused") {
        return Err(ApiError::bad_request("invalid certificate arguments"));
    }
    let session = optional_string(&map, "session")?;
    if session.as_deref() == Some("") {
        return Err(ApiError::bad_request("session must not be empty"));
    }
    let input = ClaimCertificateInput {
        worker_id: required_string(&map, "worker_id")?,
        baseline_id: optional_string(&map, "baseline_id")?.unwrap_or_default(),
        admission_token_hash: session.as_deref().map(hash_admission_session),
        image: optional_string(&map, "image")?,
        lease_ttl_seconds: optional_f64(&map, "lease_ttl_seconds")?,
    };
    let payload = match service.claim_certificate_job(&caller, &input, now).await? {
        Some(cert) => json!({ "job": certificate_wire_json(&cert, now) }),
        None => json!({ "job": Value::Null }),
    };
    Ok(json_response(&payload))
}

/// `POST /api/verifiers/certificates/{task_id}/heartbeat`
pub async fn heartbeat_certificate(
    State(state): State<AppState>,
    Path(task_id): Path<String>,
    request: Request,
) -> Response {
    respond(heartbeat_certificate_inner(state, task_id, request).await)
}

async fn heartbeat_certificate_inner(
    state: AppState,
    task_id: String,
    request: Request,
) -> Result<Response, ApiError> {
    let now = now_seconds();
    let (service, caller) = authenticate_verifier(&state, request.headers(), now).await?;
    let map = read_json_object(request, MAX_WORKER_BODY_BYTES, true).await?;
    let worker_id = required_string(&map, "worker_id")?;
    let lease_epoch = required_i32(&map, "lease_epoch")?;
    let lease_ttl_seconds = optional_f64(&map, "lease_ttl_seconds")?;
    let lease_expires_at = service
        .heartbeat_certificate_job(
            &caller,
            &task_id,
            &worker_id,
            lease_epoch,
            lease_ttl_seconds,
            now,
        )
        .await?;
    Ok(json_response(
        &json!({ "ok": true, "lease_expires_at": lease_expires_at }),
    ))
}

/// `POST /api/verifiers/certificates/{task_id}/complete`
pub async fn complete_certificate(
    State(state): State<AppState>,
    Path(task_id): Path<String>,
    request: Request,
) -> Response {
    respond(complete_certificate_inner(state, task_id, request).await)
}

async fn complete_certificate_inner(
    state: AppState,
    task_id: String,
    request: Request,
) -> Result<Response, ApiError> {
    let (service, caller) = authenticate_verifier(&state, request.headers(), now_seconds()).await?;
    let map = read_json_object(request, MAX_WORKER_BODY_BYTES, true).await?;
    let session = required_string(&map, "session")?;
    if session.is_empty() {
        return Err(ApiError::bad_request("session must not be empty"));
    }
    let req = CompleteCertificateJobRequest {
        task_id,
        worker_id: required_string(&map, "worker_id")?,
        lease_epoch: required_i32(&map, "lease_epoch")?,
        merge_version: required_i32(&map, "merge_version")?,
        admission_token_hash: hash_admission_session(&session),
        outcome: certificate_outcome(&map)?,
        now: now_seconds(),
    };
    service.complete_certificate_job(&caller, &req).await?;
    Ok(json_response(&json!({ "ok": true })))
}

fn certificate_outcome(
    map: &Map<String, Value>,
) -> Result<pm_domain::CertificateJobOutcome, ApiError> {
    use pm_domain::CertificateJobOutcome::{Failed, Ready};
    use pm_service::verifier::decode_certificate_artifact;

    let error_msg = match optional_string(map, "error")? {
        Some(msg) => Some(msg),
        None => optional_string(map, "diagnostic")?,
    };
    if let Some(ref msg) = error_msg {
        if msg.is_empty() || msg.chars().count() > MAX_CERT_ERROR_CHARS {
            return Err(ApiError::bad_request("invalid certificate error"));
        }
    }
    let ok = match map.get("ok") {
        None | Some(Value::Null) => error_msg.is_none(),
        Some(Value::Bool(flag)) => *flag,
        Some(_) => return Err(ApiError::bad_request("ok must be a boolean")),
    };
    let result = map.get("result").filter(|value| !value.is_null());
    if !ok && result.is_none() {
        return Ok(Failed(error_msg));
    }
    if !ok || error_msg.is_some() {
        return Err(ApiError::bad_request("invalid certificate result or error"));
    }
    let result = result.ok_or_else(|| ApiError::bad_request("missing certificate result"))?;
    let artifact = decode_certificate_artifact(result)?;

    // The older Rust endpoint also accepted these top-level metadata fields.
    // They may accompany a complete result, but cannot supply missing bytes
    // or replace the validated result's digest and dependencies.
    if optional_string(map, "artifact_sha256")?.is_some_and(|sha| sha != artifact.sha256)
        || map
            .get("dependencies")
            .filter(|value| !value.is_null())
            .is_some_and(|value| result.get("dependencies") != Some(value))
    {
        return Err(ApiError::bad_request("conflicting certificate metadata"));
    }
    if let Some(raw) = optional_string(map, "dependency_json")? {
        let value: Value = serde_json::from_str(&raw)
            .map_err(|_| ApiError::bad_request("invalid dependency_json"))?;
        if result.get("dependencies") != Some(&value) {
            return Err(ApiError::bad_request("conflicting certificate metadata"));
        }
    }
    Ok(Ready(artifact))
}

/// `POST /api/admin/verifiers/cooldown`
pub async fn set_cooldown(State(state): State<AppState>, request: Request) -> Response {
    respond(set_cooldown_inner(state, request).await)
}

async fn set_cooldown_inner(state: AppState, request: Request) -> Result<Response, ApiError> {
    let now = now_seconds();
    let (service, caller) = authenticate_admin(&state, request.headers(), now).await?;
    let map = read_json_object(request, MAX_COOLDOWN_BODY_BYTES, false).await?;

    let allowed = ["worker_id", "duration_seconds", "reason", "scope"];
    if !map.contains_key("worker_id")
        || !map.contains_key("duration_seconds")
        || !map.contains_key("reason")
        || map.keys().any(|k| !allowed.contains(&k.as_str()))
    {
        return Err(ApiError::bad_request(
            "expected worker_id, duration_seconds and reason",
        ));
    }

    let scope = match optional_string(&map, "scope")? {
        None => CooldownScope::Worker,
        Some(raw) => CooldownScope::parse(&raw)
            .ok_or_else(|| ApiError::bad_request("cooldown scope must be worker or member"))?,
    };
    let input = SetWorkerCooldownInput {
        worker_id: required_string(&map, "worker_id")?,
        scope,
        duration_seconds: optional_i64(&map, "duration_seconds")?,
        reason: required_string(&map, "reason")?,
    };
    let event = service.set_worker_cooldown(&caller, &input, now).await?;
    Ok(json_response(&health_event_wire_json(&event)))
}

/// `GET /api/admin/verifiers/health-events`
pub async fn list_health_events(State(state): State<AppState>, request: Request) -> Response {
    respond(list_health_events_inner(state, request).await)
}

async fn list_health_events_inner(state: AppState, request: Request) -> Result<Response, ApiError> {
    let now = now_seconds();
    let (service, caller) = authenticate_admin(&state, request.headers(), now).await?;
    let pairs = parse_pairs(request.uri())?;
    let after_values: Vec<&str> = pairs
        .iter()
        .filter(|(k, _)| k == "after")
        .map(|(_, v)| v.as_str())
        .collect();
    if after_values.len() > 1 {
        return Err(ApiError::bad_request(
            "after must be a nonnegative event ID",
        ));
    }
    let after_id = match after_values.first() {
        None => None,
        Some(raw) => match raw.parse::<i64>() {
            Ok(id) if id >= 0 => Some(id),
            _ => {
                return Err(ApiError::bad_request(
                    "after must be a nonnegative event ID",
                ))
            }
        },
    };
    let events = service
        .list_health_events(&caller, after_id, DEFAULT_HEALTH_EVENTS_LIMIT)
        .await?;
    let wire: Vec<Value> = events.iter().map(health_event_wire_json).collect();
    Ok(json_response(&json!({ "events": wire })))
}

#[cfg(test)]
mod certificate_completion_tests {
    use super::*;
    use pm_domain::CertificateJobOutcome::{Failed, Ready};

    const SOURCE_SHA256: &str = "e8f9967f4cb7b1b19f35312aeec5923cd37b6250af5fc148a2e110ddc3314be3";
    const KPROOF_SHA256: &str = "ce9fcb3142ecb21459686b73065c2e80bd63c0c892bcbf2df2212874ab709ced";

    fn worker_result() -> Value {
        json!({
            "source_sha256": SOURCE_SHA256,
            "kproof_sha256": KPROOF_SHA256,
            "kproof": "S1BSRgEA/4B0ZXN0",
            "dependencies": [{"module": "Demo.Dependency", "sha256": "a".repeat(64)}],
        })
    }

    #[test]
    fn certificate_completion_recovers_exact_bytes_and_accepts_existing_error_forms() {
        let result = worker_result();
        for payload in [
            json!({"result": result}),
            json!({
                "ok": true,
                "artifact_sha256": KPROOF_SHA256,
                "dependency_json": result["dependencies"].to_string(),
                "dependencies": result["dependencies"],
                "result": result,
            }),
        ] {
            let outcome = certificate_outcome(payload.as_object().unwrap()).unwrap();
            let Ready(artifact) = outcome else {
                panic!("successful worker result did not yield an artifact");
            };
            assert_eq!(artifact.bytes, b"KPRF\x01\x00\xff\x80test");
            assert_eq!(artifact.sha256, KPROOF_SHA256);
            assert_eq!(artifact.source_sha256, SOURCE_SHA256);
            assert_eq!(artifact.dependencies[0].module, "Demo.Dependency");
        }

        for payload in [
            json!({"error": "compiler failed"}),
            json!({"ok": false, "diagnostic": "compiler failed"}),
        ] {
            assert_eq!(
                certificate_outcome(payload.as_object().unwrap()).unwrap(),
                Failed(Some("compiler failed".into()))
            );
        }
    }

    #[test]
    fn incomplete_or_inconsistent_certificate_completion_is_rejected() {
        for payload in [
            json!({"ok": true, "artifact_sha256": KPROOF_SHA256}),
            json!({"result": null}),
            json!({"result": "missing artifact"}),
            json!({"ok": false, "result": worker_result()}),
            json!({"error": "failure", "result": worker_result()}),
            json!({"ok": true, "error": "failure"}),
            json!({"result": worker_result(), "artifact_sha256": SOURCE_SHA256}),
            json!({"result": worker_result(), "dependency_json": "[]"}),
        ] {
            assert!(certificate_outcome(payload.as_object().unwrap()).is_err());
        }
        for (key, value) in [
            ("kproof", json!("not base64")),
            ("kproof", json!("S1BSRgE=")),
            ("kproof", json!("Ynl0ZXM=")),
            ("kproof_sha256", json!(SOURCE_SHA256)),
            ("source_sha256", json!("not a digest")),
            (
                "dependencies",
                json!([{"module": " Demo.Dep", "sha256": "a".repeat(64)}]),
            ),
            (
                "dependencies",
                json!([{"module": "Demo.Dep", "sha256": "bad digest"}]),
            ),
            (
                "dependencies",
                json!([
                    {"module": "Demo.Dep", "sha256": "a".repeat(64)},
                    {"module": "Demo.Dep", "sha256": "b".repeat(64)},
                ]),
            ),
        ] {
            let mut result = worker_result();
            result[key] = value;
            let payload = json!({"result": result});
            assert!(
                certificate_outcome(payload.as_object().unwrap()).is_err(),
                "{key}"
            );
        }
    }
}
