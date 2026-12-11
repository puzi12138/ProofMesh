use std::collections::HashSet;

use base64::{engine::general_purpose::STANDARD, Engine};
use pm_domain::{CertificateArtifact, CertificateDependency, DomainError};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

// Worker wire contract from proofmesh/goldbach_contract.py and the Python Host
// certificate queue. The artifact itself is still opaque to the Host.
const KPROOF_MAGIC: &[u8] = b"KPRF\x01";
const MAX_KPROOF_BYTES: usize = 8 * 1024 * 1024;
const MAX_DEPENDENCIES: usize = 4096;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkerCertificate<'a> {
    source_sha256: &'a str,
    kproof_sha256: &'a str,
    kproof: &'a str,
    dependencies: Vec<CertificateDependency>,
}

fn is_sha256(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn is_dependency_module(module: &str) -> bool {
    module.split('.').all(|part| {
        let mut bytes = part.bytes();
        bytes.next().is_some_and(|byte| byte.is_ascii_alphabetic())
            && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    })
}

/// Decode and validate a successful result as sent by `worker.pyz`.
pub fn decode_certificate_artifact(result: &Value) -> Result<CertificateArtifact, DomainError> {
    // Read strings from the parsed request without copying the base64 input.
    let result = WorkerCertificate::deserialize(result)
        .map_err(|_| DomainError::BadRequest("invalid certificate payload".into()))?;
    if !is_sha256(result.source_sha256) || result.kproof.len() > MAX_KPROOF_BYTES.div_ceil(3) * 4 {
        return Err(DomainError::BadRequest(
            "invalid certificate payload or source digest".into(),
        ));
    }
    let bytes = STANDARD
        .decode(result.kproof)
        .map_err(|_| DomainError::BadRequest("invalid KProof encoding".into()))?;
    let sha256 = hex::encode(Sha256::digest(&bytes));
    if !(KPROOF_MAGIC.len() + 1..=MAX_KPROOF_BYTES).contains(&bytes.len())
        || !bytes.starts_with(KPROOF_MAGIC)
        || sha256 != result.kproof_sha256
    {
        return Err(DomainError::BadRequest(
            "invalid KProof format, size or digest".into(),
        ));
    }
    let mut seen = HashSet::new();
    if result.dependencies.len() > MAX_DEPENDENCIES
        || result.dependencies.iter().any(|dependency| {
            !is_dependency_module(&dependency.module)
                || !is_sha256(&dependency.sha256)
                || !seen.insert(dependency.module.as_str())
        })
    {
        return Err(DomainError::BadRequest(
            "invalid certificate dependencies".into(),
        ));
    }
    Ok(CertificateArtifact {
        source_sha256: result.source_sha256.to_string(),
        sha256,
        bytes,
        dependencies: result.dependencies,
    })
}
