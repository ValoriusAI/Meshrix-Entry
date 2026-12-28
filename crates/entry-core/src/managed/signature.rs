//! Detached `ML-DSA-87` task signature verification and organization policy
//! evaluation (`meshrix.managed-endpoint/1` + `pq-mldsa87-v1`).
//!
//! The Meshrix server relays `ManagedSignature` byte-for-byte without holding
//! signing keys. This module evaluates signatures on the device against:
//! 1. The organization's `signaturePolicy` sheet (synced via
//!    `POST /api/endpoints/worker/signature-policy` into `managed/signature-policy.json`).
//! 2. Device-local trusted `ML-DSA-87` keys and strict-requirement flags in
//!    `ManagedConfig.security`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use ml_dsa::{EncodedVerifyingKey, MlDsa87};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::b64::{b64_std_decode_strict, b64u_decode, b64u_encode};
use crate::envelope::{jcs_canonicalize, PinnedKeyLookup, SIGNATURE_ALG_ML_DSA_87};
use crate::error::{entry_error, Result};
use crate::keys::{
    constant_time_bytes_eq, verify_mldsa87_bool, ML_DSA_87_PUBLIC_KEY_BASE64_CHARS,
    ML_DSA_87_PUBLIC_KEY_BYTES, ML_DSA_87_SIGNATURE_BASE64_CHARS, ML_DSA_87_SIGNATURE_BYTES,
};

use super::config::{managed_dir, ManagedSecuritySettings};
use super::wire::{ManagedSignature, ManagedTaskAssignment};

pub const MAX_SIGNATURE_PAYLOAD_BYTES: usize = 64 * 1024;
pub const MAX_SIGNATURE_POLICY_BYTES: usize = 64 * 1024;
const MAX_SIGNATURE_STRING_CHARS: usize = 8 * 1024;
const SIGNATURE_POLICY_FILE: &str = "signature-policy.json";

fn default_mldsa87_alg() -> String {
    SIGNATURE_ALG_ML_DSA_87.to_string()
}

fn is_default_mldsa87_alg(alg: &str) -> bool {
    alg == SIGNATURE_ALG_ML_DSA_87
}

/// Device-pinned or organization-published `ML-DSA-87` verifying key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TrustedSigningKey {
    pub key_id: String,
    #[serde(
        default = "default_mldsa87_alg",
        skip_serializing_if = "is_default_mldsa87_alg"
    )]
    pub alg: String,
    /// Raw 2,592-byte FIPS 204 `ML-DSA-87` public key encoded as 3,456-char standard Base64.
    pub public_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureRequirement {
    Optional,
    MutatingOnly,
    Required,
}

/// State of the device's cached organization signature policy sheet.
#[derive(Debug, Clone, PartialEq)]
pub enum PolicyCacheState {
    /// No authenticated organization signature policy has been synced and
    /// persisted on this device yet (`managed/signature-policy.json` is absent).
    Missing,
    /// An authenticated organization policy response has been persisted on disk.
    /// `None` means the organization explicitly published no policy sheet
    /// (`{"policy": null}`); `Some(doc)` holds the published JSON object.
    Present(Option<Value>),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "status",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase"
)]
pub enum SignatureVerificationStatus {
    Verified { key_id: String },
    UnsignedAllowed,
}

impl SignatureVerificationStatus {
    pub fn code_label(&self) -> String {
        match self {
            Self::Verified { key_id } => format!("verified:{key_id}"),
            Self::UnsignedAllowed => "unsigned".to_string(),
        }
    }
}

fn policy_path(data_dir: &Path) -> PathBuf {
    managed_dir(data_dir).join(SIGNATURE_POLICY_FILE)
}

/// Load the cached organization signature policy state, distinguishing an
/// unsynced/missing policy file from an authenticated persisted policy sheet.
pub fn load_signature_policy_state(data_dir: &Path) -> Result<PolicyCacheState> {
    let path = policy_path(data_dir);
    use std::io::Read;
    let raw = match crate::private_fs::open_owned_file(&path) {
        Ok(mut file) => {
            let mut bytes = Vec::new();
            file.read_to_end(&mut bytes).map_err(|e| {
                entry_error(
                    "managed_signature_policy_read_failed",
                    "The cached signature policy could not be read.",
                )
                .caused_by(e)
            })?;
            bytes
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(PolicyCacheState::Missing);
        }
        Err(e) => {
            return Err(entry_error(
                "managed_signature_policy_read_failed",
                "The cached signature policy could not be read.",
            )
            .caused_by(e));
        }
    };
    if raw.len() > MAX_SIGNATURE_POLICY_BYTES {
        return Err(entry_error(
            "managed_signature_policy_invalid",
            "The cached signature policy exceeds the 64 KiB protocol bound.",
        ));
    }
    let parsed: Option<Value> = serde_json::from_slice(&raw).map_err(|e| {
        entry_error(
            "managed_signature_policy_invalid",
            "The cached signature policy is malformed JSON.",
        )
        .caused_by(e)
    })?;
    if let Some(ref doc) = parsed {
        if !doc.is_object() {
            return Err(entry_error(
                "managed_signature_policy_invalid",
                "The cached signature policy must be a JSON object or null.",
            ));
        }
    }
    Ok(PolicyCacheState::Present(parsed))
}

/// Load the cached organization signature policy sheet, if any.
pub fn load_signature_policy(data_dir: &Path) -> Result<Option<Value>> {
    match load_signature_policy_state(data_dir)? {
        PolicyCacheState::Missing => Ok(None),
        PolicyCacheState::Present(policy) => Ok(policy),
    }
}

/// Persist the organization's signature policy sheet atomically (`None` clears).
pub fn save_signature_policy(data_dir: &Path, policy: Option<&Value>) -> Result<()> {
    super::config::ensure_managed_root(data_dir)?;
    if let Some(doc) = policy {
        if !doc.is_object() {
            return Err(entry_error(
                "managed_signature_policy_invalid",
                "The organization signature policy must be a JSON object.",
            ));
        }
        let encoded = serde_json::to_vec(doc)?;
        if encoded.len() > MAX_SIGNATURE_POLICY_BYTES {
            return Err(entry_error(
                "managed_signature_policy_invalid",
                "The organization signature policy exceeds the 64 KiB protocol bound.",
            ));
        }
    }
    let body = serde_json::to_vec_pretty(&policy)?;
    crate::private_fs::private_write_atomic(&policy_path(data_dir), &body).map_err(|e| {
        entry_error(
            "managed_signature_policy_write_failed",
            "The signature policy could not be persisted.",
        )
        .caused_by(e)
    })
}

/// Canonical deterministic JSON bytes (RFC 8785 JCS UTF-16 sorted object keys,
/// no insignificant whitespace) used as the detached `ML-DSA-87` signing input.
pub fn canonical_json_bytes(value: &Value) -> Vec<u8> {
    if let Ok(jcs) = jcs_canonicalize(value) {
        return jcs.into_bytes();
    }
    let mut out = String::new();
    write_canonical_json(value, &mut out);
    out.into_bytes()
}

fn write_canonical_json(value: &Value, out: &mut String) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => out.push_str(&n.to_string()),
        Value::String(s) => {
            if let Ok(encoded) = serde_json::to_string(s) {
                out.push_str(&encoded);
            }
        }
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical_json(item, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            out.push('{');
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
            for (i, key) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                if let Ok(encoded_key) = serde_json::to_string(key.as_str()) {
                    out.push_str(&encoded_key);
                }
                out.push(':');
                write_canonical_json(&map[*key], out);
            }
            out.push('}');
        }
    }
}

/// Resolve `(alg, keyId)` against a slice of pinned `TrustedSigningKey` entries
/// for `crate::envelope::verify_envelope`.
pub fn resolve_pinned_key_from_slice(
    keys: &[TrustedSigningKey],
    alg: &str,
    key_id: &str,
) -> PinnedKeyLookup {
    if alg != SIGNATURE_ALG_ML_DSA_87 {
        return PinnedKeyLookup::Unpinned;
    }
    let Some(entry) = keys.iter().find(|k| k.key_id == key_id) else {
        return PinnedKeyLookup::Unpinned;
    };
    if entry.alg != SIGNATURE_ALG_ML_DSA_87 {
        return PinnedKeyLookup::Malformed;
    }
    match parse_verifying_key(&entry.public_key) {
        Ok(raw) => PinnedKeyLookup::RawBytes(raw),
        Err(_) => PinnedKeyLookup::Malformed,
    }
}

/// Evaluate an incoming assignment's detached `ManagedSignature` against the
/// device security settings and capability posture before the task is
/// authorized to launch. Organization policy participates only when the local
/// operator explicitly accepts it as advisory input.
///
/// Canonical Agent tasks always require a trusted `ML-DSA-87` signature over all
/// six claims, even if local policy permits unsigned custom capabilities.
/// Zero `Ed25519`, `P-256`, or unpinned self-attested fallback is permitted.
pub fn verify_assignment_signature(
    assignment: &ManagedTaskAssignment,
    policy_state: &PolicyCacheState,
    local_security: &ManagedSecuritySettings,
    capability_requires_signature: bool,
    capability_is_mutating: bool,
) -> Result<SignatureVerificationStatus> {
    let use_org_policy = local_security.accept_advisory_org_policy;
    let (policy_missing, org_policy) = match (use_org_policy, policy_state) {
        (true, PolicyCacheState::Missing) => (true, None),
        (true, PolicyCacheState::Present(pol)) => (false, pol.as_ref()),
        (false, _) => (false, None),
    };

    let org_requires = if !use_org_policy {
        false
    } else {
        match policy_state {
            PolicyCacheState::Missing => false,
            PolicyCacheState::Present(pol) => match parse_policy_requirement(pol.as_ref()) {
                SignatureRequirement::Required => true,
                SignatureRequirement::MutatingOnly => capability_is_mutating,
                SignatureRequirement::Optional => false,
            },
        }
    };
    let agent_task = assignment.capability_id == "agent.task.dispatch"
        || super::schema::is_evaluator_capability(&assignment.capability_id);
    let must_verify = agent_task
        || local_security.require_signature
        || capability_requires_signature
        || org_requires;
    let unsynced_blocks_unsigned = policy_missing && !local_security.allow_unsigned_without_policy;

    let trusted_keys = collect_trusted_keys(org_policy, local_security)?;

    let Some(sig) = &assignment.signature else {
        if must_verify {
            return Err(entry_error(
                "managed_signature_required",
                "A verified ML-DSA-87 task signature is required by policy before execution.",
            ));
        }
        if unsynced_blocks_unsigned {
            return Err(entry_error(
                "managed_signature_policy_unsynced",
                "Organization signature policy has not been synced; unsigned tasks are refused until an authenticated policy is persisted.",
            ));
        }
        return Ok(SignatureVerificationStatus::UnsignedAllowed);
    };

    validate_signature_envelope(sig)?;

    if sig.algorithm != SIGNATURE_ALG_ML_DSA_87 {
        return Err(entry_error(
            "managed_signature_invalid",
            format!(
                "Unsupported task signature algorithm '{}'; expected 'ml-dsa-87'.",
                sig.algorithm
            ),
        ));
    }

    let Some(verifying_key) = trusted_keys.get(&sig.key_id) else {
        if must_verify || !trusted_keys.is_empty() {
            return Err(entry_error(
                "managed_signature_untrusted",
                format!(
                    "Task signature keyId '{}' is not in the trusted ML-DSA-87 signing key set.",
                    sig.key_id
                ),
            ));
        }
        if unsynced_blocks_unsigned {
            return Err(entry_error(
                "managed_signature_policy_unsynced",
                "Organization signature policy has not been synced; unverified task signatures are refused until an authenticated policy is persisted.",
            ));
        }
        validate_legacy_payload_claims(&sig.payload, assignment)?;
        return Ok(SignatureVerificationStatus::UnsignedAllowed);
    };

    let raw_sig = decode_signature_bytes(&sig.signature)?;
    let canonical_bytes = canonical_json_bytes(&sig.payload);

    let verified = if is_v2_dispatch_core(&sig.payload) {
        let mut domain_input = Vec::with_capacity(
            super::policy_v2::ENDPOINT_DISPATCH_SIGNING_DOMAIN.len() + canonical_bytes.len(),
        );
        domain_input
            .extend_from_slice(super::policy_v2::ENDPOINT_DISPATCH_SIGNING_DOMAIN.as_bytes());
        domain_input.extend_from_slice(&canonical_bytes);
        verify_mldsa87_bool(verifying_key, &domain_input, &raw_sig)
    } else if agent_task {
        verify_mldsa87_bool(verifying_key, &canonical_bytes, &raw_sig)
    } else {
        verify_mldsa87_bool(verifying_key, &canonical_bytes, &raw_sig) || {
            let exact_bytes = serde_json::to_vec(&sig.payload).unwrap_or_default();
            !constant_time_bytes_eq(&exact_bytes, &canonical_bytes)
                && verify_mldsa87_bool(verifying_key, &exact_bytes, &raw_sig)
        }
    };

    if !verified {
        return Err(entry_error(
            "managed_signature_invalid",
            "ML-DSA-87 signature verification failed for the task payload.",
        ));
    }

    if is_v2_dispatch_core(&sig.payload) {
        validate_v2_dispatch_payload_claims(&sig.payload, assignment)?;
    } else if agent_task {
        if sig.payload != agent_task_payload(assignment) {
            return Err(entry_error(
                "managed_signature_invalid",
                "Signed Agent task payload must match the six canonical assignment claims.",
            ));
        }
    } else {
        validate_legacy_payload_claims(&sig.payload, assignment)?;
    }

    Ok(SignatureVerificationStatus::Verified {
        key_id: sig.key_id.clone(),
    })
}

fn is_v2_dispatch_core(payload: &Value) -> bool {
    payload.get("v").and_then(Value::as_i64) == Some(2)
        && payload.get("cryptoSuite").and_then(Value::as_str)
            == Some(crate::envelope::PQ_CRYPTO_SUITE_MLDSA87_V1)
}

fn validate_v2_dispatch_payload_claims(
    payload: &Value,
    assignment: &ManagedTaskAssignment,
) -> Result<()> {
    let parsed = super::policy_v2::validate_dispatch_core_v2(payload)?;
    if parsed.task_id != assignment.task_id {
        return Err(entry_error(
            "managed_signature_invalid",
            "Signed v2 taskId does not match assignment taskId.",
        ));
    }
    if parsed.organization_id != assignment.organization_id {
        return Err(entry_error(
            "managed_signature_invalid",
            "Signed v2 organizationId does not match this device's organization.",
        ));
    }
    if let Some(ref ep) = parsed.endpoint_id {
        if ep != &assignment.endpoint_id {
            return Err(entry_error(
                "managed_signature_invalid",
                "Signed v2 endpointId does not match this device.",
            ));
        }
    }
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0);
    if now_ms > parsed.expires_at {
        return Err(entry_error(
            "managed_signature_expired",
            "Signed v2 dispatch has expired (expiresAt).",
        ));
    }
    Ok(())
}

/// Parse a raw 2,592-byte FIPS 204 `ML-DSA-87` verifying key from 3,456-char
/// canonical standard Base64 (or strict base64url).
pub fn parse_verifying_key(encoded: &str) -> Result<Vec<u8>> {
    let trimmed = encoded.trim();
    let raw = if trimmed.len() == ML_DSA_87_PUBLIC_KEY_BASE64_CHARS {
        b64_std_decode_strict(trimmed, Some(ML_DSA_87_PUBLIC_KEY_BYTES)).map_err(|_| {
            entry_error(
                "managed_signature_key_invalid",
                "ML-DSA-87 public key must be valid 3,456-char standard Base64.",
            )
        })?
    } else {
        b64u_decode(trimmed, ML_DSA_87_PUBLIC_KEY_BYTES).map_err(|_| {
            entry_error(
                "managed_signature_key_invalid",
                "ML-DSA-87 public key must decode to exactly 2,592 bytes (3,456-char standard Base64).",
            )
        })?
    };
    if raw.len() != ML_DSA_87_PUBLIC_KEY_BYTES
        || EncodedVerifyingKey::<MlDsa87>::try_from(raw.as_slice()).is_err()
    {
        return Err(entry_error(
            "managed_signature_key_invalid",
            "ML-DSA-87 public key must decode to a valid 2,592-byte FIPS 204 verifying key.",
        ));
    }
    Ok(raw)
}

fn decode_signature_bytes(encoded: &str) -> Result<Vec<u8>> {
    let bytes = if encoded.len() == ML_DSA_87_SIGNATURE_BASE64_CHARS {
        b64_std_decode_strict(encoded, Some(ML_DSA_87_SIGNATURE_BYTES)).map_err(|_| {
            entry_error(
                "managed_signature_invalid",
                "Managed ML-DSA-87 signature value must be valid 6,172-char standard Base64.",
            )
        })?
    } else {
        b64u_decode(encoded, ML_DSA_87_SIGNATURE_BYTES).map_err(|_| {
            entry_error(
                "managed_signature_invalid",
                "Managed ML-DSA-87 signature value must decode to 4,627 bytes.",
            )
        })?
    };
    if bytes.len() != ML_DSA_87_SIGNATURE_BYTES {
        return Err(entry_error(
            "managed_signature_invalid",
            "ML-DSA-87 detached signature must be exactly 4,627 bytes.",
        ));
    }
    Ok(bytes)
}

fn validate_signature_envelope(sig: &ManagedSignature) -> Result<()> {
    let alg_ok = !sig.algorithm.is_empty()
        && sig.algorithm.len() <= 64
        && sig
            .algorithm
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && sig.algorithm.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        });
    let key_ok = (1..=160).contains(&sig.key_id.len())
        && sig
            .key_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'));
    let val_ok = (1..=MAX_SIGNATURE_STRING_CHARS).contains(&sig.signature.len())
        && sig
            .signature
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'_' | b'-'));
    let payload_len = serde_json::to_vec(&sig.payload)
        .map(|b| b.len())
        .unwrap_or(usize::MAX);

    if !alg_ok || !key_ok || !val_ok || payload_len > MAX_SIGNATURE_PAYLOAD_BYTES {
        return Err(entry_error(
            "managed_signature_invalid",
            "The detached task signature envelope violates protocol bounds.",
        ));
    }
    Ok(())
}

pub(super) fn agent_task_payload(assignment: &ManagedTaskAssignment) -> Value {
    serde_json::json!({
        "taskId": assignment.task_id,
        "organizationId": assignment.organization_id,
        "endpointId": assignment.endpoint_id,
        "capabilityId": assignment.capability_id,
        "workspaceId": assignment.workspace_id.as_deref().unwrap_or_default(),
        "inputDigest": b64u_encode(&Sha256::digest(canonical_json_bytes(&assignment.input))),
    })
}

fn validate_legacy_payload_claims(
    payload: &Value,
    assignment: &ManagedTaskAssignment,
) -> Result<()> {
    let obj = payload.as_object().ok_or_else(|| {
        entry_error(
            "managed_signature_invalid",
            "Signed task payload must be a JSON object.",
        )
    })?;

    let signed_task = obj.get("taskId").and_then(Value::as_str).ok_or_else(|| {
        entry_error(
            "managed_signature_invalid",
            "Signed task payload must commit to 'taskId'.",
        )
    })?;
    if signed_task != assignment.task_id {
        return Err(entry_error(
            "managed_signature_invalid",
            "Signed taskId does not match the task assignment.",
        ));
    }

    let signed_cap = obj
        .get("capabilityId")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            entry_error(
                "managed_signature_invalid",
                "Signed task payload must commit to 'capabilityId'.",
            )
        })?;
    if signed_cap != assignment.capability_id {
        return Err(entry_error(
            "managed_signature_invalid",
            "Signed capabilityId does not match the task assignment.",
        ));
    }

    let signed_input = obj.get("input");
    let signed_input_digest = obj.get("inputDigest").and_then(Value::as_str);
    if signed_input.is_some() == signed_input_digest.is_some() {
        return Err(entry_error(
            "managed_signature_invalid",
            "Signed task payload must commit to exactly one of 'input' or 'inputDigest'.",
        ));
    }
    if let Some(signed_input) = signed_input {
        if canonical_json_bytes(signed_input) != canonical_json_bytes(&assignment.input) {
            return Err(entry_error(
                "managed_signature_invalid",
                "Signed input does not match the task assignment input.",
            ));
        }
    }
    if let Some(digest) = signed_input_digest {
        let actual = b64u_encode(&Sha256::digest(canonical_json_bytes(&assignment.input)));
        if digest != actual {
            return Err(entry_error(
                "managed_signature_invalid",
                "Signed inputDigest does not match the task assignment input.",
            ));
        }
    }

    if let Some(rev) = obj.get("capabilityRevision").and_then(Value::as_u64) {
        if rev != assignment.capability_revision {
            return Err(entry_error(
                "managed_signature_invalid",
                "Signed capabilityRevision does not match the task assignment.",
            ));
        }
    }

    if let Some(org) = obj.get("organizationId").and_then(Value::as_str) {
        if org != assignment.organization_id {
            return Err(entry_error(
                "managed_signature_invalid",
                "Signed organizationId does not match this device's organization.",
            ));
        }
    }

    if let Some(ep) = obj.get("endpointId").and_then(Value::as_str) {
        if !ep.is_empty() && ep != assignment.endpoint_id {
            return Err(entry_error(
                "managed_signature_invalid",
                "Signed endpointId does not match this device.",
            ));
        }
    }

    let signed_ws = obj
        .get("workspaceId")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());
    let assigned_ws = assignment.workspace_id.as_deref().filter(|s| !s.is_empty());
    if signed_ws != assigned_ws {
        return Err(entry_error(
            "managed_signature_invalid",
            "Signed workspaceId does not match the task assignment workspace.",
        ));
    }

    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    if let Some(not_before) = obj.get("notBeforeMs").and_then(Value::as_u64) {
        if now_ms + 30_000 < not_before {
            return Err(entry_error(
                "managed_signature_invalid",
                "Task signature is not yet valid (notBeforeMs).",
            ));
        }
    }
    if let Some(expires_at) = obj.get("expiresAtMs").and_then(Value::as_u64) {
        if now_ms > expires_at {
            return Err(entry_error(
                "managed_signature_expired",
                "Task signature has expired (expiresAtMs).",
            ));
        }
    }

    Ok(())
}

fn parse_policy_requirement(org_policy: Option<&Value>) -> SignatureRequirement {
    let Some(obj) = org_policy.and_then(Value::as_object) else {
        return SignatureRequirement::Optional;
    };
    if obj.get("requireSignature").and_then(Value::as_bool) == Some(true)
        || obj.get("required").and_then(Value::as_bool) == Some(true)
    {
        return SignatureRequirement::Required;
    }
    match obj
        .get("mode")
        .or_else(|| obj.get("enforcement"))
        .and_then(Value::as_str)
    {
        Some("required" | "enforce" | "strict") => SignatureRequirement::Required,
        Some("mutating-only" | "mutating_only" | "writable") => SignatureRequirement::MutatingOnly,
        Some("optional" | "disabled" | "none" | "off") | None => SignatureRequirement::Optional,
        Some(_) => SignatureRequirement::Required,
    }
}

fn collect_trusted_keys(
    org_policy: Option<&Value>,
    local_security: &ManagedSecuritySettings,
) -> Result<BTreeMap<String, Vec<u8>>> {
    let mut out = BTreeMap::new();
    if let Some(obj) = org_policy.and_then(Value::as_object) {
        if let Some(keys_val) = obj.get("trustedKeys").or_else(|| obj.get("keys")) {
            match keys_val {
                Value::Array(items) => {
                    for item in items {
                        let alg_ok = item
                            .get("alg")
                            .and_then(Value::as_str)
                            .is_none_or(|a| a == SIGNATURE_ALG_ML_DSA_87);
                        if !alg_ok {
                            continue;
                        }
                        if let (Some(kid), Some(pk)) = (
                            item.get("keyId").and_then(Value::as_str),
                            item.get("publicKey").and_then(Value::as_str),
                        ) {
                            if let Ok(vk) = parse_verifying_key(pk) {
                                out.insert(kid.to_string(), vk);
                            }
                        }
                    }
                }
                Value::Object(map) => {
                    for (kid, val) in map {
                        let alg_ok = val
                            .get("alg")
                            .and_then(Value::as_str)
                            .is_none_or(|a| a == SIGNATURE_ALG_ML_DSA_87);
                        if !alg_ok {
                            continue;
                        }
                        let pk_opt = val
                            .as_str()
                            .or_else(|| val.get("publicKey").and_then(Value::as_str));
                        if let Some(pk) = pk_opt {
                            if let Ok(vk) = parse_verifying_key(pk) {
                                out.insert(kid.clone(), vk);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }
    // Local operator-pinned keys take precedence over organization keys on collision.
    for key in &local_security.trusted_keys {
        if key.alg != SIGNATURE_ALG_ML_DSA_87 {
            return Err(entry_error(
                "managed_signature_key_invalid",
                format!(
                    "Unsupported trusted signing key algorithm '{}'; expected 'ml-dsa-87'.",
                    key.alg
                ),
            ));
        }
        let vk = parse_verifying_key(&key.public_key)?;
        out.insert(key.key_id.clone(), vk);
    }
    Ok(out)
}

#[cfg(all(test, feature = "local-agent-runtime"))]
mod tests {
    use super::*;
    use crate::b64::{b64_std_encode, b64u_encode};
    use crate::keys::{generate_mldsa87_keypair, mldsa87_keypair_from_seed};
    use crate::managed::tests::{agent_signer_key, fixture_signature, work_context, SIGNER_KEY_ID};
    use crate::managed::wire::MANAGED_ENDPOINT_PROTOCOL;
    use serde_json::json;

    fn sample_assignment(capability: &str) -> ManagedTaskAssignment {
        ManagedTaskAssignment {
            protocol: MANAGED_ENDPOINT_PROTOCOL.to_string(),
            task_id: "task_sig_01".to_string(),
            endpoint_id: "end_01".to_string(),
            organization_id: "org_01".to_string(),
            capability_id: capability.to_string(),
            capability_revision: 2,
            workspace_id: Some("repo.main".to_string()),
            input: json!({
                "prompt": "Continue work.",
                "workContext": work_context(),
                "resume": "native-session-1",
            }),
            lease_id: "lease_00000001".to_string(),
            lease_seq: 1,
            signature: None,
        }
    }

    #[test]
    fn signed_dispatch_work_context_mldsa87_deterministic_vector() {
        const KEY_ID: &str = "agent.task.signer:65b60673d6ed884b";
        const TASK_ID: &str =
            "mtask_bdeb05c82ea99332f321d32490ea0ee81af6c7fa3494a63fa5cf1246958459b1";
        const INPUT_DIGEST: &str = "t0Pr9KIybdKw26uCeiJ4QS8GnY4LxSC4KDL7jiWbW4o";

        let seed: [u8; 32] = std::array::from_fn(|i| (i + 1) as u8);
        let signer = mldsa87_keypair_from_seed(&seed).unwrap();
        let public_key_b64 = signer.public_key_b64();
        assert_eq!(public_key_b64.len(), ML_DSA_87_PUBLIC_KEY_BASE64_CHARS);
        assert_eq!(
            signer.public_key_raw(),
            parse_verifying_key(&public_key_b64).unwrap()
        );

        let input = json!({
            "prompt": "修复跨仓恢复与验证闭环 <check>&\u{2028}line\u{2029}sep",
            "resume": "sess_orig_conversation_42",
            "workContext": {
                "schemaVersion": 1,
                "bindingId": "bind:proj-alpha:batch-7",
                "generation": 3,
                "resource": {
                    "type": "git",
                    "url": "https://example.invalid/org/repo.git",
                    "branch": "feature/kanban-loop",
                    "baseCommit": "0123456789abcdef0123456789abcdef01234567"
                },
                "workIds": ["TASK-101", "TASK-102"]
            }
        });
        crate::managed::schema::validate_agent_input_for("agent.task.dispatch", &input).unwrap();
        assert_eq!(
            b64u_encode(&Sha256::digest(canonical_json_bytes(&input))),
            INPUT_DIGEST
        );

        let payload = json!({
            "capabilityId": "agent.task.dispatch",
            "endpointId": "ep_fixture_worker",
            "inputDigest": INPUT_DIGEST,
            "organizationId": "org_fixture_kanban",
            "taskId": TASK_ID,
            "workspaceId": "ws_fixture_repo"
        });
        let sig_b64 = b64_std_encode(&signer.sign(&canonical_json_bytes(&payload)));
        assert_eq!(sig_b64.len(), ML_DSA_87_SIGNATURE_BASE64_CHARS);

        let assignment = ManagedTaskAssignment {
            protocol: MANAGED_ENDPOINT_PROTOCOL.to_owned(),
            task_id: TASK_ID.to_owned(),
            organization_id: "org_fixture_kanban".to_owned(),
            endpoint_id: "ep_fixture_worker".to_owned(),
            workspace_id: Some("ws_fixture_repo".to_owned()),
            capability_id: "agent.task.dispatch".to_owned(),
            capability_revision: 1,
            lease_id: "lease_fixture".to_owned(),
            lease_seq: 1,
            input,
            signature: Some(ManagedSignature {
                algorithm: SIGNATURE_ALG_ML_DSA_87.to_owned(),
                key_id: KEY_ID.to_owned(),
                payload,
                signature: sig_b64,
            }),
        };
        let signature = assignment.signature.as_ref().unwrap();
        assert_eq!(signature.payload, agent_task_payload(&assignment));
        assert_eq!(signature.payload.as_object().unwrap().len(), 6);

        let security = ManagedSecuritySettings {
            require_signature: true,
            trusted_keys: vec![TrustedSigningKey {
                key_id: KEY_ID.to_owned(),
                alg: SIGNATURE_ALG_ML_DSA_87.to_owned(),
                public_key: public_key_b64,
                label: None,
            }],
            ..Default::default()
        };
        assert_eq!(
            verify_assignment_signature(
                &assignment,
                &PolicyCacheState::Missing,
                &security,
                true,
                true
            )
            .unwrap(),
            SignatureVerificationStatus::Verified {
                key_id: KEY_ID.to_owned()
            }
        );

        // Legacy Ed25519 or P-256 algorithm names are strictly rejected.
        for disallowed_alg in ["ed25519", "ecdsa-p256", "es256"] {
            let mut downgraded = assignment.clone();
            downgraded.signature.as_mut().unwrap().algorithm = disallowed_alg.to_owned();
            assert_eq!(
                verify_assignment_signature(
                    &downgraded,
                    &PolicyCacheState::Missing,
                    &security,
                    true,
                    true
                )
                .unwrap_err()
                .code,
                "managed_signature_invalid"
            );
        }
    }

    #[test]
    fn canonical_agent_tasks_require_exact_trusted_claims_even_under_optional_policy() {
        let security = ManagedSecuritySettings {
            trusted_keys: vec![agent_signer_key()],
            allow_unsigned_without_policy: true,
            ..Default::default()
        };
        let verify = |task: &ManagedTaskAssignment| {
            verify_assignment_signature(task, &PolicyCacheState::Missing, &security, false, false)
        };
        for capability in [
            "agent.task.dispatch",
            "agent.task.verify",
            "agent.task.review",
        ] {
            let mut task = sample_assignment(capability);
            task.workspace_id = None;
            if capability != "agent.task.dispatch" {
                task.input = json!({"prompt": "Review"});
            }
            assert_eq!(
                verify(&task).unwrap_err().code,
                "managed_signature_required"
            );
            let claims = json!({
                "taskId": task.task_id,
                "organizationId": task.organization_id,
                "endpointId": task.endpoint_id,
                "capabilityId": capability,
                "workspaceId": "",
                "inputDigest": b64u_encode(&Sha256::digest(canonical_json_bytes(&task.input))),
            });
            task.signature = Some(fixture_signature(claims.clone()));
            assert_eq!(
                verify(&task).unwrap(),
                SignatureVerificationStatus::Verified {
                    key_id: SIGNER_KEY_ID.to_string()
                }
            );
            assert_eq!(
                verify_assignment_signature(
                    &task,
                    &PolicyCacheState::Missing,
                    &ManagedSecuritySettings::default(),
                    false,
                    false
                )
                .unwrap_err()
                .code,
                "managed_signature_untrusted"
            );

            let reject = |payload: Value| {
                let mut invalid = task.clone();
                invalid.signature = Some(fixture_signature(payload.clone()));
                assert_eq!(
                    verify(&invalid).unwrap_err().code,
                    "managed_signature_invalid",
                    "{capability}: {payload}"
                );
            };
            for key in claims.as_object().unwrap().keys() {
                let mut missing = claims.clone();
                missing.as_object_mut().unwrap().remove(key);
                reject(missing);
                let mut wrong = claims.clone();
                wrong[key] = json!("other");
                reject(wrong);
            }
            for (key, value) in [
                ("workspaceId", Value::Null),
                ("endpointId", json!("")),
                ("organizationId", json!(42)),
                ("capabilityRevision", json!(task.capability_revision)),
                ("unexpected", json!("extra")),
            ] {
                let mut changed = claims.clone();
                changed[key] = value;
                reject(changed);
            }
            let mut raw = claims;
            raw.as_object_mut().unwrap().remove("inputDigest");
            raw["input"] = task.input.clone();
            reject(raw);
        }
    }

    #[test]
    fn publication_only_commit_is_bound_by_the_dispatch_input_digest() {
        let security = ManagedSecuritySettings {
            trusted_keys: vec![agent_signer_key()],
            allow_unsigned_without_policy: true,
            ..Default::default()
        };
        let verify = |task: &ManagedTaskAssignment| {
            verify_assignment_signature(task, &PolicyCacheState::Missing, &security, false, false)
        };
        let mut task = sample_assignment("agent.task.dispatch");
        task.workspace_id = None;
        task.input.as_object_mut().unwrap().remove("resume");
        task.signature = Some(fixture_signature(agent_task_payload(&task)));
        task.input["publicationOnlyCommit"] = json!("a".repeat(40));
        assert_eq!(verify(&task).unwrap_err().code, "managed_signature_invalid");
        task.signature = Some(fixture_signature(agent_task_payload(&task)));
        verify(&task).unwrap();
        task.input["publicationOnlyCommit"] = json!("b".repeat(40));
        assert_eq!(verify(&task).unwrap_err().code, "managed_signature_invalid");
        task.input
            .as_object_mut()
            .unwrap()
            .remove("publicationOnlyCommit");
        assert_eq!(verify(&task).unwrap_err().code, "managed_signature_invalid");
    }

    #[test]
    fn legacy_capabilities_still_accept_raw_input_and_optional_scope_claims() {
        let mut task = sample_assignment("custom.agent");
        task.workspace_id = None;
        let security = ManagedSecuritySettings {
            trusted_keys: vec![agent_signer_key()],
            require_signature: true,
            ..Default::default()
        };
        for payload in [
            json!({"taskId": task.task_id, "capabilityId": task.capability_id, "input": task.input}),
            json!({
                "taskId": task.task_id,
                "capabilityId": task.capability_id,
                "capabilityRevision": task.capability_revision,
                "inputDigest": b64u_encode(&Sha256::digest(canonical_json_bytes(&task.input))),
            }),
        ] {
            task.signature = Some(fixture_signature(payload));
            assert_eq!(
                verify_assignment_signature(
                    &task,
                    &PolicyCacheState::Missing,
                    &security,
                    false,
                    true
                )
                .unwrap(),
                SignatureVerificationStatus::Verified {
                    key_id: SIGNER_KEY_ID.to_string()
                }
            );
        }
    }

    #[test]
    fn mldsa87_signature_verifies_and_rejects_input_or_workspace_tampering() {
        let signing_key = generate_mldsa87_keypair();
        let pub_b64 = signing_key.public_key_b64();

        let mut assignment = sample_assignment("agent.task.dispatch");
        let payload = json!({
            "taskId": "task_sig_01",
            "organizationId": "org_01",
            "endpointId": "end_01",
            "capabilityId": "agent.task.dispatch",
            "workspaceId": "repo.main",
            "inputDigest": b64u_encode(&Sha256::digest(canonical_json_bytes(&assignment.input))),
        });
        let sig_bytes = signing_key.sign(&canonical_json_bytes(&payload));
        assignment.signature = Some(ManagedSignature {
            algorithm: SIGNATURE_ALG_ML_DSA_87.to_string(),
            key_id: SIGNER_KEY_ID.to_string(),
            payload,
            signature: b64_std_encode(&sig_bytes),
        });

        let policy = PolicyCacheState::Present(Some(json!({
            "mode": "required",
            "trustedKeys": [{ "keyId": SIGNER_KEY_ID, "alg": "ml-dsa-87", "publicKey": pub_b64 }]
        })));
        let advisory_security = ManagedSecuritySettings {
            accept_advisory_org_policy: true,
            ..Default::default()
        };
        let status =
            verify_assignment_signature(&assignment, &policy, &advisory_security, false, true)
                .unwrap();
        assert_eq!(
            status,
            SignatureVerificationStatus::Verified {
                key_id: SIGNER_KEY_ID.to_string()
            }
        );

        for (pointer, value) in [
            ("/prompt", json!("Different prompt.")),
            ("/resume", json!("native-session-2")),
            ("/workContext/generation", json!(2)),
            ("/workContext/resource/branch", json!("feature/other")),
            ("/workContext/workIds/0", json!("other")),
        ] {
            let mut tampered = assignment.clone();
            *tampered.input.pointer_mut(pointer).unwrap() = value;
            let err =
                verify_assignment_signature(&tampered, &policy, &advisory_security, false, true)
                    .unwrap_err();
            assert_eq!(err.code, "managed_signature_invalid");
        }
        let mut unbound = assignment.clone();
        unbound.workspace_id = None;
        assert!(
            verify_assignment_signature(&unbound, &policy, &advisory_security, false, true)
                .is_err()
        );

        let mut wrong_task = assignment.clone();
        wrong_task.task_id = "task_other".to_string();
        let err =
            verify_assignment_signature(&wrong_task, &policy, &advisory_security, false, true)
                .unwrap_err();
        assert_eq!(err.code, "managed_signature_invalid");

        let unsigned = sample_assignment("agent.task.dispatch");
        let err = verify_assignment_signature(&unsigned, &policy, &advisory_security, false, true)
            .unwrap_err();
        assert_eq!(err.code, "managed_signature_required");
    }

    #[test]
    fn missing_policy_cache_fails_closed_while_persisted_optional_allows_unsigned() {
        let dir = tempfile::tempdir().unwrap();
        let unsigned = sample_assignment("custom.agent");

        let state = load_signature_policy_state(dir.path()).unwrap();
        assert_eq!(state, PolicyCacheState::Missing);
        let advisory_security = ManagedSecuritySettings {
            accept_advisory_org_policy: true,
            ..Default::default()
        };
        let err = verify_assignment_signature(&unsigned, &state, &advisory_security, false, true)
            .unwrap_err();
        assert_eq!(err.code, "managed_signature_policy_unsynced");

        let dev_sec = ManagedSecuritySettings {
            allow_unsigned_without_policy: true,
            accept_advisory_org_policy: true,
            ..Default::default()
        };
        assert_eq!(
            verify_assignment_signature(&unsigned, &state, &dev_sec, false, true).unwrap(),
            SignatureVerificationStatus::UnsignedAllowed
        );
        let strict_dev_sec = ManagedSecuritySettings {
            require_signature: true,
            allow_unsigned_without_policy: true,
            accept_advisory_org_policy: true,
            ..Default::default()
        };
        assert_eq!(
            verify_assignment_signature(&unsigned, &state, &strict_dev_sec, false, true)
                .unwrap_err()
                .code,
            "managed_signature_required"
        );

        let optional_doc = json!({ "mode": "optional" });
        save_signature_policy(dir.path(), Some(&optional_doc)).unwrap();
        let persisted = load_signature_policy_state(dir.path()).unwrap();
        assert_eq!(persisted, PolicyCacheState::Present(Some(optional_doc)));
        assert_eq!(
            verify_assignment_signature(&unsigned, &persisted, &advisory_security, false, true)
                .unwrap(),
            SignatureVerificationStatus::UnsignedAllowed
        );

        save_signature_policy(dir.path(), None).unwrap();
        let persisted_null = load_signature_policy_state(dir.path()).unwrap();
        assert_eq!(persisted_null, PolicyCacheState::Present(None));
        assert_eq!(
            verify_assignment_signature(
                &unsigned,
                &persisted_null,
                &advisory_security,
                false,
                true,
            )
            .unwrap(),
            SignatureVerificationStatus::UnsignedAllowed
        );

        let unknown_mode = PolicyCacheState::Present(Some(json!({ "mode": "hardware-only" })));
        assert_eq!(
            verify_assignment_signature(&unsigned, &unknown_mode, &advisory_security, false, true)
                .unwrap_err()
                .code,
            "managed_signature_required"
        );
    }

    #[test]
    fn local_sovereignty_ignores_cloud_policy_and_cloud_cannot_weaken_local_requirement() {
        let unsigned = sample_assignment("custom.agent");
        let cloud_required = PolicyCacheState::Present(Some(json!({
            "mode": "required",
            "trustedKeys": []
        })));

        assert_eq!(
            verify_assignment_signature(
                &unsigned,
                &cloud_required,
                &ManagedSecuritySettings::default(),
                false,
                true,
            )
            .unwrap(),
            SignatureVerificationStatus::UnsignedAllowed
        );

        let local_strict = ManagedSecuritySettings {
            require_signature: true,
            accept_advisory_org_policy: true,
            ..Default::default()
        };
        let cloud_optional = PolicyCacheState::Present(Some(json!({ "mode": "optional" })));
        assert_eq!(
            verify_assignment_signature(&unsigned, &cloud_optional, &local_strict, false, true)
                .unwrap_err()
                .code,
            "managed_signature_required"
        );
    }

    #[test]
    fn expired_cryptographically_valid_signatures_emit_managed_signature_expired() {
        let signer = generate_mldsa87_keypair();
        let trusted = TrustedSigningKey {
            key_id: "k_exp_1".to_string(),
            alg: SIGNATURE_ALG_ML_DSA_87.to_string(),
            public_key: signer.public_key_b64(),
            label: None,
        };
        let security = ManagedSecuritySettings {
            require_signature: true,
            trusted_keys: vec![trusted],
            ..Default::default()
        };

        // 1. Legacy ML-DSA-87 payload with expiresAtMs in the past.
        let mut legacy_task = sample_assignment("custom.cmd");
        let legacy_payload = json!({
            "taskId": legacy_task.task_id,
            "organizationId": legacy_task.organization_id,
            "endpointId": legacy_task.endpoint_id,
            "capabilityId": legacy_task.capability_id,
            "capabilityRevision": legacy_task.capability_revision,
            "workspaceId": legacy_task.workspace_id,
            "input": legacy_task.input,
            "expiresAtMs": 1_000_000u64,
        });
        let legacy_sig = b64_std_encode(&signer.sign(&canonical_json_bytes(&legacy_payload)));
        legacy_task.signature = Some(ManagedSignature {
            algorithm: SIGNATURE_ALG_ML_DSA_87.to_string(),
            key_id: "k_exp_1".to_string(),
            payload: legacy_payload,
            signature: legacy_sig,
        });
        let err = verify_assignment_signature(
            &legacy_task,
            &PolicyCacheState::Missing,
            &security,
            true,
            true,
        )
        .unwrap_err();
        assert_eq!(err.code, "managed_signature_expired");

        // Tampered expired signature must still return managed_signature_invalid.
        let mut tampered_legacy = legacy_task.clone();
        tampered_legacy.signature.as_mut().unwrap().signature =
            b64_std_encode(&vec![0x42u8; ML_DSA_87_SIGNATURE_BYTES]);
        let tampered_err = verify_assignment_signature(
            &tampered_legacy,
            &PolicyCacheState::Missing,
            &security,
            true,
            true,
        )
        .unwrap_err();
        assert_eq!(tampered_err.code, "managed_signature_invalid");

        // 2. Signed v2 dispatch envelope with expiresAt in the past.
        let mut v2_task = sample_assignment("agent.task.dispatch");
        v2_task.input = json!({"prompt": "run check"});
        let v2_payload = json!({
            "v": 2,
            "cryptoSuite": crate::envelope::PQ_CRYPTO_SUITE_MLDSA87_V1,
            "dispatchId": "disp_exp_0001",
            "taskId": v2_task.task_id,
            "pipelineId": "pipe_exp_0001",
            "policyId": "pol_exp_0001",
            "policyDigest": format!("sha256:{}", "a".repeat(64)),
            "organizationId": v2_task.organization_id,
            "endpointId": v2_task.endpoint_id,
            "capabilityId": v2_task.capability_id,
            "issuedAt": 1_000_000i64,
            "expiresAt": 1_000_500i64,
        });
        let canonical = canonical_json_bytes(&v2_payload);
        let mut domain_input = Vec::with_capacity(
            super::super::policy_v2::ENDPOINT_DISPATCH_SIGNING_DOMAIN.len() + canonical.len(),
        );
        domain_input.extend_from_slice(
            super::super::policy_v2::ENDPOINT_DISPATCH_SIGNING_DOMAIN.as_bytes(),
        );
        domain_input.extend_from_slice(&canonical);
        let raw_sig = signer.sign(&domain_input);
        v2_task.signature = Some(ManagedSignature {
            algorithm: SIGNATURE_ALG_ML_DSA_87.to_string(),
            key_id: "k_exp_1".to_string(),
            payload: v2_payload,
            signature: b64_std_encode(&raw_sig),
        });
        let v2_err = verify_assignment_signature(
            &v2_task,
            &PolicyCacheState::Missing,
            &security,
            true,
            true,
        )
        .unwrap_err();
        assert_eq!(v2_err.code, "managed_signature_expired");
    }
}
