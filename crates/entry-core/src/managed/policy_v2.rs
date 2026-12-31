//! Signed multi-stage endpoint execution policy (`meshrix.policy.v2\0`),
//! signed task dispatch envelope (`meshrix.dispatch.v2\0`), ordered stage
//! checkpoint / offline `reconcile` contracts, and lightweight mailbox verdict
//! and unified text-patch (`<= 128 KiB`) contracts (`@meshrix/contracts/endpoint-policy`).
//!
//! Every schema is closed (`deny_unknown_fields` / exact key allowlists):
//! unknown fields, oversized payloads, binary patches, gzip bombs, git bundles,
//! and path traversal headers fail closed.

use std::collections::BTreeSet;
use std::io::Read;

use flate2::read::GzDecoder;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::b64::b64_std_decode_strict;
use crate::envelope::{
    extract_envelope_core, jcs_canonicalize, verify_envelope, EnvelopeSignatureEntry,
    PinnedKeyLookup, VerifiedEnvelope, VerifiedSignatureMatch, VerifyEnvelopeOptions,
    ENVELOPE_VERSION_V2, PQ_CRYPTO_SUITE_MLDSA87_V1,
};
use crate::error::{entry_error, Result};
use crate::keys::sha256_hex;

pub const ENDPOINT_POLICY_PROTOCOL: &str = "meshrix.endpoint-policy/2";
pub const ENDPOINT_POLICY_SIGNING_DOMAIN: &str = "meshrix.policy.v2\0";
pub const ENDPOINT_DISPATCH_SIGNING_DOMAIN: &str = "meshrix.dispatch.v2\0";
pub const WORKFLOW_STEP_READY_SIGNING_DOMAIN: &str = "meshrix.workflow.step.ready.v2\0";
pub const WORKFLOW_VERDICT_SIGNING_DOMAIN: &str = "meshrix.workflow.verdict.v2\0";
pub const WORKFLOW_PATCH_SIGNING_DOMAIN: &str = "meshrix.workflow.patch.v2\0";
pub const ENDPOINT_DISPATCH_MAX_LIFETIME_MS: i64 = 24 * 60 * 60 * 1_000;

pub const ENDPOINT_POLICY_MAX_BYTES: usize = 64 * 1024;
pub const ENDPOINT_DISPATCH_MAX_BYTES: usize = 64 * 1024;
pub const ENDPOINT_DISPATCH_PARAMETERS_MAX_BYTES: usize = 32 * 1024;
pub const ENDPOINT_POLICY_MAX_STAGES: usize = 16;

pub const WORKFLOW_STEP_READY_MAX_BYTES: usize = 4 * 1024;
pub const WORKFLOW_STEP_VERDICT_MAX_BYTES: usize = 64 * 1024;
pub const WORKFLOW_STEP_SUMMARY_MAX_BYTES: usize = 8 * 1024;
pub const WORKFLOW_STEP_MAX_FINDINGS: usize = 128;
pub const WORKFLOW_MAILBOX_PATCH_MAX_BYTES: usize = 128 * 1024;
pub const WORKFLOW_MAILBOX_OUTER_JSON_MAX_BYTES: usize = 256 * 1024;

pub const ENDPOINT_POLICY_CORE_KEYS: &[&str] = &[
    "v",
    "cryptoSuite",
    "policyId",
    "organizationId",
    "pipelineId",
    "issuedAt",
    "expiresAt",
    "repositoryScope",
    "sandboxPosture",
    "stages",
];

pub const ENDPOINT_DISPATCH_CORE_KEYS: &[&str] = &[
    "v",
    "cryptoSuite",
    "dispatchId",
    "taskId",
    "pipelineId",
    "policyId",
    "policyDigest",
    "organizationId",
    "endpointId",
    "workspaceId",
    "capabilityId",
    "repository",
    "baseSha",
    "targetCandidateRef",
    "parameters",
    "issuedAt",
    "expiresAt",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EndpointStageKind {
    Worker,
    Verifier,
    PrivacyGate,
    ApprovalPublish,
}

impl EndpointStageKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Worker => "worker",
            Self::Verifier => "verifier",
            Self::PrivacyGate => "privacy-gate",
            Self::ApprovalPublish => "approval-publish",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EndpointStageSandboxMode {
    IsolatedNoPush,
    Readonly,
    GateIsolated,
    PublishBridge,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EndpointStageNetworkAccess {
    None,
    Restricted,
    CandidatePushOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum OsIsolationLevel {
    Required,
    Preferred,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EndpointRepositoryScope {
    pub allowed_repositories: Vec<String>,
    pub allowed_ref_patterns: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protected_refs: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EndpointSandboxPosture {
    pub os_isolation: OsIsolationLevel,
    pub strip_credentials: bool,
    pub verify_registry_seal: bool,
    pub git_environment_scrub: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EndpointPolicyStage {
    pub stage_seq: u32,
    pub stage_id: String,
    pub kind: EndpointStageKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role_binding: Option<String>,
    pub sandbox_mode: EndpointStageSandboxMode,
    pub network_access: EndpointStageNetworkAccess,
    pub allow_git_push: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hook_rule_pack_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requires_audit_receipt: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EndpointExecutionPolicyCoreV2 {
    pub v: i64,
    pub crypto_suite: String,
    pub policy_id: String,
    pub organization_id: String,
    pub pipeline_id: String,
    pub issued_at: i64,
    pub expires_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repository_scope: Option<EndpointRepositoryScope>,
    pub sandbox_posture: EndpointSandboxPosture,
    pub stages: Vec<EndpointPolicyStage>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignedEndpointExecutionPolicyV2 {
    #[serde(flatten)]
    pub core: EndpointExecutionPolicyCoreV2,
    pub signatures: Vec<EnvelopeSignatureEntry>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EndpointDispatchCoreV2 {
    pub v: i64,
    pub crypto_suite: String,
    pub dispatch_id: String,
    pub task_id: String,
    pub pipeline_id: String,
    pub policy_id: String,
    pub policy_digest: String,
    pub organization_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capability_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repository: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_sha: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_candidate_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parameters: Option<Value>,
    pub issued_at: i64,
    pub expires_at: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignedEndpointDispatchV2 {
    #[serde(flatten)]
    pub core: EndpointDispatchCoreV2,
    pub signatures: Vec<EnvelopeSignatureEntry>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EndpointStageExecutionState {
    Running,
    Succeeded,
    Failed,
    Blocked,
    Cancelled,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EndpointStageCheckpoint {
    pub pipeline_id: String,
    pub task_id: String,
    pub lease_id: String,
    pub stage_seq: u32,
    pub stage_id: String,
    pub state: EndpointStageExecutionState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_sha: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_sha: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tree_sha: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit_receipt_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_receipt_digest: Option<String>,
    pub recorded_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EndpointPipelineReconcileRequest {
    pub pipeline_id: String,
    pub task_id: String,
    pub lease_id: String,
    pub lease_seq: u64,
    pub latest_stage_seq: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_sha: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tree_sha: Option<String>,
    pub checkpoints: Vec<EndpointStageCheckpoint>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WorkflowStepReadyEvent {
    pub kind: String,
    pub workflow_id: String,
    pub step_id: String,
    pub repository: String,
    pub candidate_ref: String,
    pub base_sha: String,
    pub head_sha: String,
    pub tree_sha: String,
    pub issued_at: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum VerdictSeverity {
    Blocking,
    Advisory,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WorkflowVerdictFinding {
    pub code: String,
    pub severity: VerdictSeverity,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum WorkflowVerdictOutcome {
    Pass,
    Rework,
    Blocked,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WorkflowStepVerdictSubmission {
    pub workflow_id: String,
    pub step_id: String,
    pub base_sha: String,
    pub head_sha: String,
    pub verdict: WorkflowVerdictOutcome,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub findings: Option<Vec<WorkflowVerdictFinding>>,
    pub submitted_at: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MailboxPatchEncoding {
    #[serde(rename = "utf8")]
    Utf8,
    #[serde(rename = "gzip+base64")]
    GzipBase64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MailboxTextPatchInput {
    pub encoding: MailboxPatchEncoding,
    pub patch: String,
    pub base_sha: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ValidatedMailboxTextPatch {
    pub encoding: MailboxPatchEncoding,
    pub patch: String,
    pub base_sha: String,
    pub uncompressed_patch_text: String,
    pub wire_bytes: usize,
    pub uncompressed_bytes: usize,
    pub touched_paths: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WorkflowStepPatchSubmission {
    pub workflow_id: String,
    pub step_id: String,
    pub base_sha: String,
    pub encoding: MailboxPatchEncoding,
    pub patch: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    pub submitted_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum WorkflowStepSubmission {
    Verdict(WorkflowStepVerdictSubmission),
    Patch(WorkflowStepPatchSubmission),
}

#[derive(Debug)]
pub struct VerifiedPolicyEnvelope<T> {
    pub payload: T,
    pub canonical_core_json: String,
    pub verified_signatures: Vec<VerifiedSignatureMatch>,
}

/* ------------------------- pattern helpers ------------------------- */

fn has_control_chars(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

pub fn valid_policy_id(s: &str) -> bool {
    let b = s.as_bytes();
    (4..=128).contains(&b.len())
        && b[0].is_ascii_alphanumeric()
        && b[1..]
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b':' | b'-'))
}

pub fn valid_task_id(s: &str) -> bool {
    let b = s.as_bytes();
    (4..=160).contains(&b.len())
        && b[0].is_ascii_alphanumeric()
        && b[1..]
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b':' | b'-'))
}

pub fn valid_managed_lower_id(s: &str) -> bool {
    let b = s.as_bytes();
    (1..=128).contains(&b.len())
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b[1..].iter().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b':' | b'-')
        })
}

pub fn valid_lease_id(s: &str) -> bool {
    let b = s.as_bytes();
    (8..=160).contains(&b.len())
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b':' | b'-'))
}

pub fn valid_stage_id(s: &str) -> bool {
    let b = s.as_bytes();
    (1..=64).contains(&b.len())
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b[1..].iter().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-')
        })
}

pub fn valid_role_binding(s: &str) -> bool {
    let b = s.as_bytes();
    (1..=128).contains(&b.len())
        && b[0].is_ascii_alphanumeric()
        && b[1..]
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b':' | b'/' | b'-'))
}

pub fn valid_hook_rule_pack(s: &str) -> bool {
    let b = s.as_bytes();
    (1..=128).contains(&b.len())
        && b[0].is_ascii_alphanumeric()
        && b[1..]
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b':' | b'-'))
}

pub fn valid_repository_slug(s: &str) -> bool {
    if s.len() > 201 || has_control_chars(s) {
        return false;
    }
    let Some((owner, repo)) = s.split_once('/') else {
        return false;
    };
    if repo.contains('/') {
        return false;
    }
    let ok_part = |part: &str| {
        (1..=100).contains(&part.len())
            && part != "."
            && part != ".."
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    };
    ok_part(owner) && ok_part(repo)
}

pub fn valid_git_object_sha(s: &str) -> bool {
    matches!(s.len(), 40 | 64)
        && s.bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
        && !s.bytes().all(|b| b == b'0')
}

pub fn valid_sha256_digest_ref(s: &str) -> bool {
    let Some(hex) = s.strip_prefix("sha256:") else {
        return false;
    };
    hex.len() == 64
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

pub fn valid_safe_git_ref_path(r: &str) -> bool {
    !r.contains("..")
        && !r.contains("//")
        && !r.ends_with('/')
        && !r.ends_with('.')
        && !r.ends_with(".lock")
        && !r.contains("@{")
        && !r.chars().any(|c| {
            c.is_whitespace()
                || has_control_chars(&c.to_string())
                || matches!(c, '~' | '^' | ':' | '?' | '*' | '[' | '\\')
        })
}

pub fn valid_candidate_branch_ref(s: &str) -> bool {
    let Some(tail) = s.strip_prefix("refs/heads/cand/") else {
        return false;
    };
    let b = tail.as_bytes();
    s.len() <= 160
        && (1..=128).contains(&b.len())
        && b[0].is_ascii_alphanumeric()
        && b[1..]
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'/' | b'-'))
        && valid_safe_git_ref_path(s)
}

fn valid_allowed_ref_glob(s: &str) -> bool {
    let Some(tail) = s.strip_prefix("refs/heads/") else {
        return false;
    };
    (1..=160).contains(&tail.len())
        && !s.contains("..")
        && !s.contains("//")
        && tail
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'/' | b'*' | b'-'))
}

fn valid_protected_ref_pattern(s: &str) -> bool {
    let b = s.as_bytes();
    (1..=160).contains(&b.len())
        && b[0].is_ascii_alphanumeric()
        && b[1..]
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'/' | b'*' | b'-'))
}

/// Simple wildcard glob matcher (`*` matches any substring) used for
/// `allowedRefPatterns` and `protectedRefs`.
pub fn ref_glob_matches(pattern: &str, candidate: &str) -> bool {
    if !pattern.contains('*') {
        return pattern == candidate
            || candidate
                .strip_prefix("refs/heads/")
                .is_some_and(|short| short == pattern);
    }
    let parts: Vec<&str> = pattern.split('*').collect();
    let mut rest = candidate;
    for (idx, part) in parts.iter().enumerate() {
        if part.is_empty() {
            continue;
        }
        if idx == 0 {
            let Some(after) = rest.strip_prefix(part) else {
                return false;
            };
            rest = after;
        } else if idx + 1 == parts.len() {
            return rest.ends_with(part);
        } else if let Some(pos) = rest.find(part) {
            rest = &rest[pos + part.len()..];
        } else {
            return false;
        }
    }
    true
}

/* ------------------------- policy & dispatch validation ------------------------- */

pub fn validate_policy_core_v2(core_value: &Value) -> Result<EndpointExecutionPolicyCoreV2> {
    let code = "endpoint_policy_invalid";
    let parsed: EndpointExecutionPolicyCoreV2 =
        serde_json::from_value(core_value.clone()).map_err(|e| entry_error(code, e.to_string()))?;

    if parsed.v != ENVELOPE_VERSION_V2 {
        return Err(entry_error(
            code,
            "Endpoint execution policy v must equal 2.",
        ));
    }
    if parsed.crypto_suite != PQ_CRYPTO_SUITE_MLDSA87_V1 {
        return Err(entry_error(
            code,
            format!(
                "Endpoint execution policy cryptoSuite must equal {PQ_CRYPTO_SUITE_MLDSA87_V1}."
            ),
        ));
    }
    if !valid_policy_id(&parsed.policy_id) {
        return Err(entry_error(
            code,
            "policyId does not match contract format.",
        ));
    }
    if !valid_managed_lower_id(&parsed.organization_id) {
        return Err(entry_error(
            code,
            "organizationId does not match contract format.",
        ));
    }
    if !valid_policy_id(&parsed.pipeline_id) {
        return Err(entry_error(
            code,
            "pipelineId does not match contract format.",
        ));
    }
    if parsed.issued_at < 0 || parsed.expires_at <= 0 || parsed.expires_at <= parsed.issued_at {
        return Err(entry_error(
            code,
            "expiresAt must be strictly greater than non-negative issuedAt.",
        ));
    }
    if !parsed.sandbox_posture.strip_credentials {
        return Err(entry_error(
            code,
            "sandboxPosture.stripCredentials must be true.",
        ));
    }

    if let Some(scope) = &parsed.repository_scope {
        if !(1..=64).contains(&scope.allowed_repositories.len()) {
            return Err(entry_error(
                code,
                "repositoryScope.allowedRepositories count is out of bounds.",
            ));
        }
        let mut uniq_repos = BTreeSet::new();
        for repo in &scope.allowed_repositories {
            if !valid_repository_slug(repo) || !uniq_repos.insert(repo.as_str()) {
                return Err(entry_error(
                    code,
                    "repositoryScope.allowedRepositories contains invalid or duplicate slug.",
                ));
            }
        }
        if !(1..=32).contains(&scope.allowed_ref_patterns.len()) {
            return Err(entry_error(
                code,
                "repositoryScope.allowedRefPatterns count is out of bounds.",
            ));
        }
        let mut uniq_refs = BTreeSet::new();
        for pat in &scope.allowed_ref_patterns {
            if !valid_allowed_ref_glob(pat) || !uniq_refs.insert(pat.as_str()) {
                return Err(entry_error(
                    code,
                    "repositoryScope.allowedRefPatterns contains invalid or duplicate pattern.",
                ));
            }
        }
        if let Some(protected) = &scope.protected_refs {
            if protected.len() > 32 {
                return Err(entry_error(
                    code,
                    "repositoryScope.protectedRefs exceeds 32 entries.",
                ));
            }
            let mut uniq_prot = BTreeSet::new();
            for pat in protected {
                if !valid_protected_ref_pattern(pat) || !uniq_prot.insert(pat.as_str()) {
                    return Err(entry_error(
                        code,
                        "repositoryScope.protectedRefs contains invalid or duplicate pattern.",
                    ));
                }
            }
        }
    }

    if !(1..=ENDPOINT_POLICY_MAX_STAGES).contains(&parsed.stages.len()) {
        return Err(entry_error(
            code,
            format!("stages must contain between 1 and {ENDPOINT_POLICY_MAX_STAGES} entries."),
        ));
    }
    let mut stage_ids = BTreeSet::new();
    for (idx, stage) in parsed.stages.iter().enumerate() {
        let expected_seq = (idx + 1) as u32;
        if stage.stage_seq != expected_seq {
            return Err(entry_error(
                code,
                format!(
                    "Policy stageSeq must be contiguous starting at 1 (expected {expected_seq})."
                ),
            ));
        }
        if !valid_stage_id(&stage.stage_id) || !stage_ids.insert(stage.stage_id.as_str()) {
            return Err(entry_error(code, "stage.stageId is invalid or duplicated."));
        }
        if let Some(rb) = &stage.role_binding {
            if !valid_role_binding(rb) {
                return Err(entry_error(code, "stage.roleBinding format is invalid."));
            }
        }
        if matches!(
            stage.kind,
            EndpointStageKind::Worker | EndpointStageKind::Verifier
        ) && stage.role_binding.is_none()
        {
            return Err(entry_error(
                code,
                format!(
                    "stage.roleBinding is required for {} stages.",
                    stage.kind.as_str()
                ),
            ));
        }
        if let Some(pack) = &stage.hook_rule_pack_id {
            if !valid_hook_rule_pack(pack) {
                return Err(entry_error(code, "stage.hookRulePackId format is invalid."));
            }
        }

        // Strict stage anti-escalation invariants matching `endpoint-policy.ts`.
        if matches!(
            stage.kind,
            EndpointStageKind::Worker
                | EndpointStageKind::Verifier
                | EndpointStageKind::PrivacyGate
        ) {
            if stage.allow_git_push {
                return Err(entry_error(
                    code,
                    format!(
                        "Stage kind {} must never permit allowGitPush.",
                        stage.kind.as_str()
                    ),
                ));
            }
            if stage.sandbox_mode == EndpointStageSandboxMode::PublishBridge
                || stage.network_access == EndpointStageNetworkAccess::CandidatePushOnly
            {
                return Err(entry_error(
                    code,
                    format!(
                        "Stage kind {} cannot use publish-bridge or candidate-push-only posture.",
                        stage.kind.as_str()
                    ),
                ));
            }
        }
        if stage.kind == EndpointStageKind::Verifier
            && stage.sandbox_mode != EndpointStageSandboxMode::Readonly
        {
            return Err(entry_error(
                code,
                "Verifier stage must run under readonly sandboxMode.",
            ));
        }
        if matches!(
            stage.sandbox_mode,
            EndpointStageSandboxMode::IsolatedNoPush
                | EndpointStageSandboxMode::Readonly
                | EndpointStageSandboxMode::GateIsolated
        ) && stage.allow_git_push
        {
            return Err(entry_error(code, "Stage sandboxMode forbids allowGitPush."));
        }
        if stage.allow_git_push
            && (stage.kind != EndpointStageKind::ApprovalPublish
                || stage.sandbox_mode != EndpointStageSandboxMode::PublishBridge
                || stage.requires_audit_receipt != Some(true))
        {
            return Err(entry_error(
                code,
                "allowGitPush requires kind=approval-publish, sandboxMode=publish-bridge, and requiresAuditReceipt=true.",
            ));
        }
    }

    let jcs_bytes = jcs_canonicalize(core_value)?;
    if jcs_bytes.len() > ENDPOINT_POLICY_MAX_BYTES {
        return Err(entry_error(
            code,
            "Endpoint execution policy core exceeds 64 KiB budget.",
        ));
    }

    Ok(parsed)
}

/// Compute `"sha256:<hex>"` over `UTF-8(RFC8785_JCS(policy_core))`.
pub fn compute_endpoint_policy_digest(policy_or_core: &Value) -> Result<String> {
    let core_map = extract_envelope_core(policy_or_core)?;
    let core_val = Value::Object(core_map);
    let _ = validate_policy_core_v2(&core_val)?;
    let jcs = jcs_canonicalize(&core_val)?;
    Ok(format!("sha256:{}", sha256_hex(jcs.as_bytes())))
}

/// Verify a signed `meshrix.policy.v2\0` multi-stage endpoint execution policy.
pub fn verify_signed_policy_v2<F>(
    envelope: &Value,
    verify_at_ms: Option<i64>,
    resolve_pinned_key: F,
) -> Result<VerifiedPolicyEnvelope<EndpointExecutionPolicyCoreV2>>
where
    F: Fn(&str, &str) -> PinnedKeyLookup,
{
    let mut opts = VerifyEnvelopeOptions::new(ENDPOINT_POLICY_SIGNING_DOMAIN, resolve_pinned_key);
    opts.allowed_core_keys = Some(ENDPOINT_POLICY_CORE_KEYS);
    opts.max_serialized_bytes = ENDPOINT_POLICY_MAX_BYTES;
    let verified: VerifiedEnvelope = verify_envelope(envelope, &opts)?;
    let payload = validate_policy_core_v2(&Value::Object(verified.core))?;
    if let Some(now_ms) = verify_at_ms {
        if now_ms < payload.issued_at || now_ms > payload.expires_at {
            return Err(entry_error(
                "endpoint_policy_expired_or_not_yet_valid",
                "Signed policy is outside its [issuedAt, expiresAt] validity window.",
            ));
        }
    }
    Ok(VerifiedPolicyEnvelope {
        payload,
        canonical_core_json: verified.canonical_core_json,
        verified_signatures: verified.verified_signatures,
    })
}

pub fn validate_dispatch_core_v2(core_value: &Value) -> Result<EndpointDispatchCoreV2> {
    let code = "endpoint_dispatch_invalid";
    let parsed: EndpointDispatchCoreV2 =
        serde_json::from_value(core_value.clone()).map_err(|e| entry_error(code, e.to_string()))?;

    if parsed.v != ENVELOPE_VERSION_V2 {
        return Err(entry_error(code, "Endpoint dispatch v must equal 2."));
    }
    if parsed.crypto_suite != PQ_CRYPTO_SUITE_MLDSA87_V1 {
        return Err(entry_error(
            code,
            format!("Endpoint dispatch cryptoSuite must equal {PQ_CRYPTO_SUITE_MLDSA87_V1}."),
        ));
    }
    if !valid_policy_id(&parsed.dispatch_id)
        || !valid_task_id(&parsed.task_id)
        || !valid_policy_id(&parsed.pipeline_id)
        || !valid_policy_id(&parsed.policy_id)
        || !valid_sha256_digest_ref(&parsed.policy_digest)
        || !valid_managed_lower_id(&parsed.organization_id)
    {
        return Err(entry_error(
            code,
            "Endpoint dispatch identifier or policyDigest format is invalid.",
        ));
    }
    if let Some(ep) = &parsed.endpoint_id {
        if !valid_managed_lower_id(ep) {
            return Err(entry_error(code, "endpointId format is invalid."));
        }
    }
    if let Some(ws) = &parsed.workspace_id {
        if !valid_managed_lower_id(ws) {
            return Err(entry_error(code, "workspaceId format is invalid."));
        }
    }
    if let Some(cap) = &parsed.capability_id {
        if !valid_managed_lower_id(cap) {
            return Err(entry_error(code, "capabilityId format is invalid."));
        }
    }
    if let Some(repo) = &parsed.repository {
        if !valid_repository_slug(repo) {
            return Err(entry_error(code, "repository slug format is invalid."));
        }
    }
    if let Some(base) = &parsed.base_sha {
        if !valid_git_object_sha(base) {
            return Err(entry_error(
                code,
                "baseSha must be a non-zero lowercase hex SHA.",
            ));
        }
    }
    if let Some(cand) = &parsed.target_candidate_ref {
        if !valid_candidate_branch_ref(cand) {
            return Err(entry_error(
                code,
                "targetCandidateRef must target refs/heads/cand/<task-id>.",
            ));
        }
    }
    if let Some(params) = &parsed.parameters {
        let jcs = jcs_canonicalize(params)
            .map_err(|_| entry_error(code, "parameters must be strict JCS safe-integer JSON."))?;
        if jcs.len() > ENDPOINT_DISPATCH_PARAMETERS_MAX_BYTES {
            return Err(entry_error(code, "parameters exceeds 32 KiB byte budget."));
        }
    }
    if parsed.issued_at < 0 || parsed.expires_at <= 0 || parsed.expires_at <= parsed.issued_at {
        return Err(entry_error(
            code,
            "expiresAt must be strictly greater than non-negative issuedAt.",
        ));
    }
    Ok(parsed)
}

pub(super) fn validate_dispatch_at(
    core: &Value,
    now: Option<i64>,
) -> Result<EndpointDispatchCoreV2> {
    let dispatch = validate_dispatch_core_v2(core)?;
    if dispatch.expires_at - dispatch.issued_at > ENDPOINT_DISPATCH_MAX_LIFETIME_MS {
        return Err(entry_error(
            "managed_signature_invalid",
            "Dispatch lifetime exceeds 24 hours.",
        ));
    }
    if let Some(now) = now {
        if now > dispatch.expires_at {
            return Err(entry_error(
                "managed_signature_expired",
                "Dispatch has expired.",
            ));
        }
        if now < dispatch.issued_at {
            return Err(entry_error(
                "managed_signature_invalid",
                "Dispatch is not yet valid.",
            ));
        }
    }
    Ok(dispatch)
}

/// Verify a signed `meshrix.dispatch.v2\0` task dispatch envelope, enforcing
/// optional `expected_policy_digest` binding.
pub fn verify_signed_dispatch_v2<F>(
    envelope: &Value,
    expected_policy_digest: Option<&str>,
    verify_at_ms: Option<i64>,
    resolve_pinned_key: F,
) -> Result<VerifiedPolicyEnvelope<EndpointDispatchCoreV2>>
where
    F: Fn(&str, &str) -> PinnedKeyLookup,
{
    let mut opts = VerifyEnvelopeOptions::new(ENDPOINT_DISPATCH_SIGNING_DOMAIN, resolve_pinned_key);
    opts.allowed_core_keys = Some(ENDPOINT_DISPATCH_CORE_KEYS);
    opts.max_serialized_bytes = ENDPOINT_DISPATCH_MAX_BYTES;
    let verified = verify_envelope(envelope, &opts)?;
    let payload = validate_dispatch_at(&Value::Object(verified.core), verify_at_ms)?;
    if let Some(expected_digest) = expected_policy_digest {
        if payload.policy_digest != expected_digest {
            return Err(entry_error(
                "endpoint_dispatch_policy_digest_mismatch",
                "Dispatch policyDigest does not match the pinned execution policy digest.",
            ));
        }
    }
    Ok(VerifiedPolicyEnvelope {
        payload,
        canonical_core_json: verified.canonical_core_json,
        verified_signatures: verified.verified_signatures,
    })
}

/// Verify that a dispatch's repository and candidate ref satisfy the pinned policy's
/// `repositoryScope` (`allowedRepositories`, `allowedRefPatterns`, and `protectedRefs`).
pub fn check_dispatch_against_policy(
    policy: &EndpointExecutionPolicyCoreV2,
    policy_digest: &str,
    dispatch: &EndpointDispatchCoreV2,
) -> Result<()> {
    if dispatch.policy_digest != policy_digest {
        return Err(entry_error(
            "endpoint_dispatch_policy_digest_mismatch",
            "Dispatch policyDigest does not match the pinned execution policy digest.",
        ));
    }
    if dispatch.policy_id != policy.policy_id
        || dispatch.pipeline_id != policy.pipeline_id
        || dispatch.organization_id != policy.organization_id
    {
        return Err(entry_error(
            "endpoint_dispatch_scope_mismatch",
            "Dispatch policyId, pipelineId, or organizationId disagrees with the policy.",
        ));
    }
    if let Some(scope) = &policy.repository_scope {
        let Some(repo) = &dispatch.repository else {
            return Err(entry_error(
                "endpoint_repository_disallowed",
                "Policy defines repositoryScope, so dispatch must bind an explicit repository.",
            ));
        };
        if !scope.allowed_repositories.iter().any(|r| r == repo) {
            return Err(entry_error(
                "endpoint_repository_disallowed",
                format!("Repository {repo} is outside policy repositoryScope."),
            ));
        }
        if let Some(cand_ref) = &dispatch.target_candidate_ref {
            if !scope
                .allowed_ref_patterns
                .iter()
                .any(|pat| ref_glob_matches(pat, cand_ref))
            {
                return Err(entry_error(
                    "endpoint_ref_disallowed",
                    format!("Candidate ref {cand_ref} is not permitted by allowedRefPatterns."),
                ));
            }
            if let Some(protected) = &scope.protected_refs {
                if protected.iter().any(|pat| ref_glob_matches(pat, cand_ref)) {
                    return Err(entry_error(
                        "endpoint_protected_ref_blocked",
                        format!("Ref {cand_ref} matches a protected ref pattern."),
                    ));
                }
            }
        }
    }
    Ok(())
}

/* ------------------------- checkpoints & reconcile ------------------------- */

pub fn validate_stage_checkpoint(cp: &EndpointStageCheckpoint) -> Result<()> {
    let code = "endpoint_stage_checkpoint_invalid";
    if !valid_policy_id(&cp.pipeline_id)
        || !valid_task_id(&cp.task_id)
        || !valid_lease_id(&cp.lease_id)
        || !(1..=ENDPOINT_POLICY_MAX_STAGES as u32).contains(&cp.stage_seq)
        || !valid_stage_id(&cp.stage_id)
        || cp.recorded_at < 0
    {
        return Err(entry_error(code, "Stage checkpoint fields are invalid."));
    }
    for sha in [&cp.base_sha, &cp.head_sha, &cp.tree_sha]
        .into_iter()
        .flatten()
    {
        if !valid_git_object_sha(sha) {
            return Err(entry_error(code, "Checkpoint SHA is invalid."));
        }
    }
    for dig in [&cp.audit_receipt_digest, &cp.approval_receipt_digest]
        .into_iter()
        .flatten()
    {
        if !valid_sha256_digest_ref(dig) {
            return Err(entry_error(code, "Checkpoint receipt digest is invalid."));
        }
    }
    Ok(())
}

pub fn validate_reconcile_request(req: &EndpointPipelineReconcileRequest) -> Result<()> {
    let code = "endpoint_reconcile_invalid";
    if !valid_policy_id(&req.pipeline_id)
        || !valid_task_id(&req.task_id)
        || !valid_lease_id(&req.lease_id)
        || req.lease_seq < 1
        || req.latest_stage_seq > ENDPOINT_POLICY_MAX_STAGES as u32
        || req.checkpoints.len() > ENDPOINT_POLICY_MAX_STAGES
    {
        return Err(entry_error(code, "Reconcile request bounds are invalid."));
    }
    for sha in [&req.head_sha, &req.tree_sha].into_iter().flatten() {
        if !valid_git_object_sha(sha) {
            return Err(entry_error(code, "Reconcile SHA is invalid."));
        }
    }
    let mut prev_seq = 0u32;
    let mut last_cp_head: Option<&str> = None;
    for cp in &req.checkpoints {
        validate_stage_checkpoint(cp)?;
        if cp.pipeline_id != req.pipeline_id
            || cp.task_id != req.task_id
            || cp.lease_id != req.lease_id
        {
            return Err(entry_error(
                code,
                "All checkpoints must belong to the same (pipelineId, taskId, leaseId) tuple.",
            ));
        }
        if cp.stage_seq <= prev_seq {
            return Err(entry_error(
                code,
                "Checkpoint stageSeq entries must be strictly increasing.",
            ));
        }
        if cp.stage_seq > req.latest_stage_seq {
            return Err(entry_error(
                code,
                "Checkpoint stageSeq cannot exceed latestStageSeq.",
            ));
        }
        prev_seq = cp.stage_seq;
        if let Some(h) = &cp.head_sha {
            last_cp_head = Some(h.as_str());
        }
    }
    if let (Some(cp_head), Some(req_head)) = (last_cp_head, req.head_sha.as_deref()) {
        if cp_head != req_head {
            return Err(entry_error(
                code,
                "Reconcile headSha disagrees with latest commit-bearing stage checkpoint.",
            ));
        }
    }
    Ok(())
}

/* ------------------------- step ready, verdicts & text patches ------------------------- */

pub fn validate_workflow_step_ready(raw: &Value) -> Result<WorkflowStepReadyEvent> {
    let code = "workflow_step_ready_invalid";
    let ev: WorkflowStepReadyEvent =
        serde_json::from_value(raw.clone()).map_err(|e| entry_error(code, e.to_string()))?;
    if ev.kind != "workflow.step.ready"
        || !valid_policy_id(&ev.workflow_id)
        || !valid_policy_id(&ev.step_id)
        || !valid_repository_slug(&ev.repository)
        || !valid_candidate_branch_ref(&ev.candidate_ref)
        || !valid_git_object_sha(&ev.base_sha)
        || !valid_git_object_sha(&ev.head_sha)
        || !valid_git_object_sha(&ev.tree_sha)
        || ev.issued_at < 0
    {
        return Err(entry_error(
            code,
            "workflow.step.ready event violates protocol contract.",
        ));
    }
    let jcs = jcs_canonicalize(raw).map_err(|_| entry_error(code, "Non-JCS step ready event."))?;
    if jcs.len() > WORKFLOW_STEP_READY_MAX_BYTES {
        return Err(entry_error(
            code,
            "workflow.step.ready event exceeds 4 KiB lightweight wake budget.",
        ));
    }
    Ok(ev)
}

fn assert_safe_diff_path(raw_target: &str, code: &str) -> Result<String> {
    let cleaned = raw_target.split('\t').next().unwrap_or("").trim();
    if cleaned == "/dev/null" {
        return Ok(cleaned.to_string());
    }
    let unquoted = if cleaned.starts_with('"') && cleaned.ends_with('"') {
        serde_json::from_str::<String>(cleaned).unwrap_or_default()
    } else {
        cleaned.to_string()
    };
    let relative = unquoted
        .strip_prefix("a/")
        .or_else(|| unquoted.strip_prefix("b/"))
        .ok_or_else(|| {
            entry_error(
                code,
                "Unified git patch file header must use standard a/ or b/ relative prefixes.",
            )
        })?;
    if relative.is_empty()
        || relative.starts_with('/')
        || relative.contains('\\')
        || has_control_chars(relative)
    {
        return Err(entry_error(
            code,
            "Unified git patch contains an invalid relative file path.",
        ));
    }
    for segment in relative.split('/') {
        if segment.is_empty()
            || segment == "."
            || segment == ".."
            || segment.eq_ignore_ascii_case(".git")
            || segment.eq_ignore_ascii_case(".gitmodules")
        {
            return Err(entry_error(
                code,
                "Unified git patch must not traverse parent directories or target .git metadata.",
            ));
        }
        let lower = segment.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            ".claude"
                | ".codex"
                | ".gemini"
                | ".ahe"
                | ".opencode"
                | ".cursor"
                | ".husky"
                | ".mcp.json"
        ) {
            return Err(entry_error(
                code,
                "Unified git patch must not target protected agent hook, MCP, or defense configuration paths.",
            ));
        }
    }
    if orditela_sdk::defense::SelfTamperPolicy::new()
        .check_path(relative)
        .is_some()
    {
        return Err(entry_error(
            code,
            "Unified git patch must not target protected agent hook, MCP, or defense configuration paths.",
        ));
    }
    Ok(relative.to_string())
}

fn split_diff_git_tokens(rest: &str) -> Option<(String, String)> {
    let bytes = rest.trim().as_bytes();
    let mut tokens = Vec::with_capacity(2);
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        if bytes[i] == b'"' {
            let start = i;
            i += 1;
            let mut closed = false;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i += 2;
                    continue;
                }
                if bytes[i] == b'"' {
                    i += 1;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                return None;
            }
            tokens.push(rest.trim()[start..i].to_string());
        } else {
            let start = i;
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            tokens.push(rest.trim()[start..i].to_string());
        }
    }
    if tokens.len() == 2 {
        let b = tokens.pop()?;
        let a = tokens.pop()?;
        Some((a, b))
    } else {
        None
    }
}

fn is_numeric_tail(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

fn is_unified_hunk_header(line: &str) -> bool {
    let Some(rest) = line.strip_prefix("@@ -") else {
        return false;
    };
    let Some((hunk_range, _)) = rest.split_once(" @@") else {
        return false;
    };
    let Some((old_range, new_range)) = hunk_range.split_once(" +") else {
        return false;
    };
    let valid_range = |r: &str| match r.split_once(',') {
        Some((a, b)) => is_numeric_tail(a) && is_numeric_tail(b),
        None => is_numeric_tail(r),
    };
    valid_range(old_range) && valid_range(new_range)
}

fn inspect_unified_git_text_patch(patch_text: &str, code: &str) -> Result<Vec<String>> {
    if patch_text.is_empty() {
        return Err(entry_error(code, "Unified git patch must not be empty."));
    }
    for &b in patch_text.as_bytes() {
        if b == 0 || (b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r')) || b == 0x7f {
            return Err(entry_error(
                code,
                "Binary control bytes are forbidden in mailbox text patches.",
            ));
        }
    }
    let mut lines = patch_text.lines();
    let first_line = lines.next().unwrap_or("");
    if first_line.starts_with("# v2 git bundle") || first_line.starts_with("# v3 git bundle") {
        return Err(entry_error(
            code,
            "Git bundle archives are forbidden; submit bounded unified text patches only.",
        ));
    }

    let mut touched = Vec::new();
    let mut push_unique = |p: String| {
        if !touched.contains(&p) {
            touched.push(p);
        }
    };
    let mut saw_diff_header = false;
    let mut saw_file_change_or_hunk = false;

    for raw_line in patch_text.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line == "GIT binary patch"
            || line.strip_prefix("literal ").is_some_and(is_numeric_tail)
            || line.strip_prefix("delta ").is_some_and(is_numeric_tail)
            || (line.starts_with("Binary files ") && line.ends_with(" differ"))
        {
            return Err(entry_error(
                code,
                "Binary git patches and binary blobs are forbidden in mailbox patch outputs.",
            ));
        }

        if let Some(rest) = line.strip_prefix("diff --git ") {
            saw_diff_header = true;
            let (tok_a, tok_b) = split_diff_git_tokens(rest)
                .ok_or_else(|| entry_error(code, "Malformed diff --git header line."))?;
            let path_a = assert_safe_diff_path(&tok_a, code)?;
            let path_b = assert_safe_diff_path(&tok_b, code)?;
            if path_a != "/dev/null" {
                push_unique(path_a);
            }
            if path_b != "/dev/null" {
                push_unique(path_b);
            }
            continue;
        }

        if let Some(target) = line.strip_prefix("--- ") {
            let resolved = assert_safe_diff_path(target, code)?;
            if resolved != "/dev/null" {
                push_unique(resolved);
            }
            continue;
        }

        if let Some(target) = line.strip_prefix("+++ ") {
            saw_diff_header = true;
            let resolved = assert_safe_diff_path(target, code)?;
            if resolved != "/dev/null" {
                push_unique(resolved);
            }
            continue;
        }

        if is_unified_hunk_header(line)
            || line.starts_with("new file mode ")
            || line.starts_with("deleted file mode ")
            || line.starts_with("rename from ")
            || line.starts_with("rename to ")
        {
            saw_file_change_or_hunk = true;
            if let Some(from) = line.strip_prefix("rename from ") {
                push_unique(assert_safe_diff_path(&format!("a/{}", from.trim()), code)?);
            } else if let Some(to) = line.strip_prefix("rename to ") {
                push_unique(assert_safe_diff_path(&format!("b/{}", to.trim()), code)?);
            }
        }
    }

    if !saw_diff_header || !saw_file_change_or_hunk || touched.is_empty() {
        return Err(entry_error(
            code,
            "Payload is not a valid unified git text patch.",
        ));
    }
    Ok(touched)
}

/// Validate a mailbox unified git text patch (`utf8` or `gzip+base64`), enforcing
/// `<= 128 KiB` wire AND decompressed byte caps, rejecting gzip bombs, binary
/// patches, git bundles, and `../` or `.git/` path traversals.
pub fn validate_mailbox_text_patch(
    input: &MailboxTextPatchInput,
) -> Result<ValidatedMailboxTextPatch> {
    let code = "mailbox_patch_invalid";
    if !valid_git_object_sha(&input.base_sha) {
        return Err(entry_error(
            code,
            "baseSha must be a non-zero 40- or 64-hex Git SHA.",
        ));
    }
    if input.patch.is_empty() {
        return Err(entry_error(
            code,
            "Mailbox patch content must be a non-empty string.",
        ));
    }
    let wire_bytes = input.patch.len();
    if wire_bytes > WORKFLOW_MAILBOX_PATCH_MAX_BYTES {
        return Err(entry_error(
            "mailbox_patch_too_large",
            "Mailbox patch wire payload exceeds 128 KiB maximum.",
        ));
    }

    let (uncompressed_patch_text, uncompressed_bytes) = match input.encoding {
        MailboxPatchEncoding::Utf8 => (input.patch.clone(), wire_bytes),
        MailboxPatchEncoding::GzipBase64 => {
            let compressed = b64_std_decode_strict(&input.patch, None).map_err(|_| {
                entry_error(
                    code,
                    "gzip+base64 patch must be canonical standard Base64 wrapping a GZIP stream.",
                )
            })?;
            if compressed.len() < 10 || compressed[0] != 0x1f || compressed[1] != 0x8b {
                return Err(entry_error(
                    code,
                    "gzip+base64 patch must begin with a valid GZIP header.",
                ));
            }
            let decoder = GzDecoder::new(compressed.as_slice());
            let mut limited = decoder.take((WORKFLOW_MAILBOX_PATCH_MAX_BYTES + 1) as u64);
            let mut decompressed = Vec::new();
            limited.read_to_end(&mut decompressed).map_err(|_| {
                entry_error(code, "Failed to decompress gzip+base64 mailbox patch.")
            })?;
            if decompressed.is_empty() || decompressed.len() > WORKFLOW_MAILBOX_PATCH_MAX_BYTES {
                return Err(entry_error(
                    "mailbox_patch_too_large",
                    "Decompressed gzip+base64 patch exceeds 128 KiB maximum.",
                ));
            }
            let len = decompressed.len();
            let text = String::from_utf8(decompressed).map_err(|_| {
                entry_error(code, "Decompressed gzip+base64 patch is not valid UTF-8.")
            })?;
            (text, len)
        }
    };

    let touched_paths = inspect_unified_git_text_patch(&uncompressed_patch_text, code)?;
    Ok(ValidatedMailboxTextPatch {
        encoding: input.encoding,
        patch: input.patch.clone(),
        base_sha: input.base_sha.clone(),
        uncompressed_patch_text,
        wire_bytes,
        uncompressed_bytes,
        touched_paths,
    })
}

fn validate_verdict_finding(f: &WorkflowVerdictFinding, code: &str) -> Result<()> {
    let b = f.code.as_bytes();
    let code_ok = (1..=96).contains(&b.len())
        && b[0].is_ascii_alphanumeric()
        && b[1..]
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b':' | b'-'));
    if !code_ok || f.message.is_empty() || f.message.len() > 1024 || has_control_chars(&f.message) {
        return Err(entry_error(
            code,
            "Verdict finding code or message is invalid.",
        ));
    }
    if let Some(file) = &f.file {
        if file.is_empty()
            || file.len() > 512
            || has_control_chars(file)
            || file.starts_with('/')
            || file.contains("..")
        {
            return Err(entry_error(
                code,
                "finding.file must be a safe repository-relative path.",
            ));
        }
    }
    if let Some(line) = f.line {
        if !(1..=10_000_000).contains(&line) {
            return Err(entry_error(code, "finding.line is out of bounds."));
        }
    }
    Ok(())
}

/// Validate a `workflow.step.submit` payload (`verdict <= 64 KiB` or `patch <= 128 KiB`,
/// outer serialized JSON `<= 256 KiB`).
pub fn validate_workflow_step_submission(
    raw: &Value,
) -> Result<(WorkflowStepSubmission, Option<ValidatedMailboxTextPatch>)> {
    let code = "workflow_step_submission_invalid";
    let outer_jcs =
        jcs_canonicalize(raw).map_err(|_| entry_error(code, "Non-JCS step submission."))?;
    if outer_jcs.len() > WORKFLOW_MAILBOX_OUTER_JSON_MAX_BYTES {
        return Err(entry_error(
            "mailbox_outer_json_too_large",
            "Workflow step submission outer JSON exceeds 256 KiB maximum.",
        ));
    }

    let obj: &Map<String, Value> = raw
        .as_object()
        .ok_or_else(|| entry_error(code, "Workflow step submission must be an object."))?;
    let kind = obj
        .get("kind")
        .and_then(Value::as_str)
        .ok_or_else(|| entry_error(code, "Workflow step submission kind is missing."))?;

    match kind {
        "verdict" => {
            let mut copy = obj.clone();
            copy.remove("kind");
            let verdict: WorkflowStepVerdictSubmission =
                serde_json::from_value(Value::Object(copy))
                    .map_err(|e| entry_error(code, e.to_string()))?;
            if !valid_policy_id(&verdict.workflow_id)
                || !valid_policy_id(&verdict.step_id)
                || !valid_git_object_sha(&verdict.base_sha)
                || !valid_git_object_sha(&verdict.head_sha)
                || verdict.summary.trim().is_empty()
                || verdict.summary.len() > WORKFLOW_STEP_SUMMARY_MAX_BYTES
                || verdict.submitted_at < 0
            {
                return Err(entry_error(
                    code,
                    "Workflow verdict submission violates contract bounds.",
                ));
            }
            if let Some(findings) = &verdict.findings {
                if findings.len() > WORKFLOW_STEP_MAX_FINDINGS {
                    return Err(entry_error(code, "findings exceeds 128 items."));
                }
                for finding in findings {
                    validate_verdict_finding(finding, code)?;
                }
            }
            if outer_jcs.len() > WORKFLOW_STEP_VERDICT_MAX_BYTES {
                return Err(entry_error(
                    code,
                    "Workflow verdict submission exceeds 64 KiB budget.",
                ));
            }
            Ok((WorkflowStepSubmission::Verdict(verdict), None))
        }
        "patch" => {
            let mut copy = obj.clone();
            copy.remove("kind");
            let patch_sub: WorkflowStepPatchSubmission =
                serde_json::from_value(Value::Object(copy))
                    .map_err(|e| entry_error(code, e.to_string()))?;
            if !valid_policy_id(&patch_sub.workflow_id)
                || !valid_policy_id(&patch_sub.step_id)
                || patch_sub.submitted_at < 0
            {
                return Err(entry_error(
                    code,
                    "Workflow patch submission identifiers are invalid.",
                ));
            }
            if let Some(summary) = &patch_sub.summary {
                if summary.trim().is_empty() || summary.len() > WORKFLOW_STEP_SUMMARY_MAX_BYTES {
                    return Err(entry_error(
                        code,
                        "Workflow patch summary must be non-empty and <= 8 KiB.",
                    ));
                }
            }
            let validated = validate_mailbox_text_patch(&MailboxTextPatchInput {
                encoding: patch_sub.encoding,
                patch: patch_sub.patch.clone(),
                base_sha: patch_sub.base_sha.clone(),
            })?;
            Ok((WorkflowStepSubmission::Patch(patch_sub), Some(validated)))
        }
        _ => Err(entry_error(
            code,
            "Workflow step submission kind must be verdict or patch.",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::b64::b64_std_encode;
    use crate::envelope::{sign_mldsa87_envelope, SIGNATURE_ALG_ML_DSA_87};
    use crate::keys::mldsa87_keypair_from_seed;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use serde_json::json;
    use std::io::Write;

    fn sample_policy_core() -> Value {
        json!({
            "v": 2,
            "cryptoSuite": "pq-mldsa87-v1",
            "policyId": "pol_stage_pipeline_01",
            "organizationId": "org_meshrix_01",
            "pipelineId": "pipe_stage_01",
            "issuedAt": 1_797_746_400_000_i64,
            "expiresAt": 1_797_750_000_000_i64,
            "repositoryScope": {
                "allowedRepositories": ["acme/meshrix-repo"],
                "allowedRefPatterns": ["refs/heads/cand/*"],
                "protectedRefs": ["main", "nightly", "release/*"]
            },
            "sandboxPosture": {
                "osIsolation": "required",
                "stripCredentials": true,
                "verifyRegistrySeal": true,
                "gitEnvironmentScrub": true
            },
            "stages": [
                {
                    "stageSeq": 1,
                    "stageId": "worker",
                    "kind": "worker",
                    "roleBinding": "role.worker.default",
                    "sandboxMode": "isolated-no-push",
                    "networkAccess": "none",
                    "allowGitPush": false,
                    "hookRulePackId": "no-git-push"
                },
                {
                    "stageSeq": 2,
                    "stageId": "verifier",
                    "kind": "verifier",
                    "roleBinding": "role.verifier.readonly",
                    "sandboxMode": "readonly",
                    "networkAccess": "none",
                    "allowGitPush": false,
                    "hookRulePackId": "readonly-verify"
                },
                {
                    "stageSeq": 3,
                    "stageId": "privacy-gate",
                    "kind": "privacy-gate",
                    "sandboxMode": "gate-isolated",
                    "networkAccess": "none",
                    "allowGitPush": false
                },
                {
                    "stageSeq": 4,
                    "stageId": "approval-publish",
                    "kind": "approval-publish",
                    "sandboxMode": "publish-bridge",
                    "networkAccess": "candidate-push-only",
                    "allowGitPush": true,
                    "requiresAuditReceipt": true
                }
            ]
        })
    }

    #[test]
    fn policy_and_dispatch_verify_digest_binding_and_reject_stage_escalation() {
        let kp = mldsa87_keypair_from_seed(&[0x33u8; 32]).unwrap();
        let kid = "k_policy_root_2026_01";
        let policy_core = sample_policy_core();
        let signed_policy = sign_mldsa87_envelope(
            ENDPOINT_POLICY_SIGNING_DOMAIN,
            policy_core.as_object().unwrap().clone(),
            kid,
            &kp,
        )
        .unwrap();

        let verified_pol =
            verify_signed_policy_v2(&signed_policy, Some(1_797_746_500_000), |alg, k| {
                if alg == SIGNATURE_ALG_ML_DSA_87 && k == kid {
                    PinnedKeyLookup::RawBytes(kp.public_key_raw())
                } else {
                    PinnedKeyLookup::Unpinned
                }
            })
            .unwrap();
        assert_eq!(verified_pol.payload.stages.len(), 4);

        let digest = compute_endpoint_policy_digest(&signed_policy).unwrap();
        let dispatch_core = json!({
            "v": 2,
            "cryptoSuite": "pq-mldsa87-v1",
            "dispatchId": "disp_0001",
            "taskId": "task_0001",
            "pipelineId": "pipe_stage_01",
            "policyId": "pol_stage_pipeline_01",
            "policyDigest": digest,
            "organizationId": "org_meshrix_01",
            "repository": "acme/meshrix-repo",
            "baseSha": "0123456789abcdef0123456789abcdef01234567",
            "targetCandidateRef": "refs/heads/cand/task_0001",
            "parameters": { "prompt": "Implement feature cleanly" },
            "issuedAt": 1_797_746_410_000_i64,
            "expiresAt": 1_797_750_000_000_i64
        });
        let signed_dispatch = sign_mldsa87_envelope(
            ENDPOINT_DISPATCH_SIGNING_DOMAIN,
            dispatch_core.as_object().unwrap().clone(),
            kid,
            &kp,
        )
        .unwrap();

        let verified_disp = verify_signed_dispatch_v2(
            &signed_dispatch,
            Some(&digest),
            Some(1_797_746_500_000),
            |_, _| PinnedKeyLookup::RawBytes(kp.public_key_raw()),
        )
        .unwrap();
        check_dispatch_against_policy(&verified_pol.payload, &digest, &verified_disp.payload)
            .unwrap();

        // Wrong policyDigest MUST fail closed!
        let wrong_digest = format!("sha256:{}", "a".repeat(64));
        assert_eq!(
            verify_signed_dispatch_v2(&signed_dispatch, Some(&wrong_digest), None, |_, _| {
                PinnedKeyLookup::RawBytes(kp.public_key_raw())
            },)
            .unwrap_err()
            .code,
            "endpoint_dispatch_policy_digest_mismatch"
        );

        // Escalation checks: worker with allowGitPush: true MUST fail closed!
        let mut escalated_worker = sample_policy_core();
        escalated_worker["stages"][0]["allowGitPush"] = json!(true);
        assert!(validate_policy_core_v2(&escalated_worker).is_err());

        // Verifier without readonly sandboxMode MUST fail closed!
        let mut non_ro_verifier = sample_policy_core();
        non_ro_verifier["stages"][1]["sandboxMode"] = json!("isolated-no-push");
        assert!(validate_policy_core_v2(&non_ro_verifier).is_err());

        // approval-publish without requiresAuditReceipt: true MUST fail closed!
        let mut unguarded_publish = sample_policy_core();
        unguarded_publish["stages"][3]["requiresAuditReceipt"] = json!(false);
        assert!(validate_policy_core_v2(&unguarded_publish).is_err());

        // stripCredentials: false MUST fail closed!
        let mut unstripped = sample_policy_core();
        unstripped["sandboxPosture"]["stripCredentials"] = json!(false);
        assert!(validate_policy_core_v2(&unstripped).is_err());

        // Dispatch targeting refs/heads/main instead of refs/heads/cand/<task-id> MUST fail closed!
        let mut bad_ref_dispatch = dispatch_core;
        bad_ref_dispatch["targetCandidateRef"] = json!("refs/heads/main");
        assert!(validate_dispatch_core_v2(&bad_ref_dispatch).is_err());
    }

    #[test]
    fn mailbox_patch_validator_accepts_unified_diff_and_rejects_bombs_bundles_binaries_and_traversals(
    ) {
        let valid_diff = "\
diff --git a/src/lib.rs b/src/lib.rs
index 1111111..2222222 100644
--- a/src/lib.rs
+++ b/src/lib.rs
@@ -1,2 +1,3 @@
 pub fn ok() -> bool {
+    // verified
     true
 }
";
        let base_sha = "0123456789abcdef0123456789abcdef01234567".to_string();
        let ok_utf8 = validate_mailbox_text_patch(&MailboxTextPatchInput {
            encoding: MailboxPatchEncoding::Utf8,
            patch: valid_diff.to_string(),
            base_sha: base_sha.clone(),
        })
        .unwrap();
        assert_eq!(ok_utf8.touched_paths, vec!["src/lib.rs".to_string()]);

        // Valid gzip+base64 roundtrip
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(valid_diff.as_bytes()).unwrap();
        let gz_b64 = b64_std_encode(&encoder.finish().unwrap());
        let ok_gz = validate_mailbox_text_patch(&MailboxTextPatchInput {
            encoding: MailboxPatchEncoding::GzipBase64,
            patch: gz_b64,
            base_sha: base_sha.clone(),
        })
        .unwrap();
        assert_eq!(ok_gz.uncompressed_patch_text, valid_diff);

        // Gzip bomb (> 128 KiB uncompressed from tiny compressed input) MUST fail closed!
        let mut bomb_enc = GzEncoder::new(Vec::new(), Compression::best());
        let big_line = format!("+{}\n", "a".repeat(120));
        bomb_enc
            .write_all(
                b"diff --git a/a.txt b/a.txt\n--- a/a.txt\n+++ b/a.txt\n@@ -0,0 +1,2000 @@\n",
            )
            .unwrap();
        for _ in 0..2000 {
            bomb_enc.write_all(big_line.as_bytes()).unwrap();
        }
        let bomb_b64 = b64_std_encode(&bomb_enc.finish().unwrap());
        assert!(bomb_b64.len() < WORKFLOW_MAILBOX_PATCH_MAX_BYTES);
        assert_eq!(
            validate_mailbox_text_patch(&MailboxTextPatchInput {
                encoding: MailboxPatchEncoding::GzipBase64,
                patch: bomb_b64,
                base_sha: base_sha.clone(),
            })
            .unwrap_err()
            .code,
            "mailbox_patch_too_large"
        );

        // Git bundle MUST fail closed!
        assert!(validate_mailbox_text_patch(&MailboxTextPatchInput {
            encoding: MailboxPatchEncoding::Utf8,
            patch: "# v2 git bundle\n0123456789abcdef0123456789abcdef01234567 HEAD\n".to_string(),
            base_sha: base_sha.clone(),
        })
        .is_err());

        // Binary patch MUST fail closed!
        assert!(validate_mailbox_text_patch(&MailboxTextPatchInput {
            encoding: MailboxPatchEncoding::Utf8,
            patch: "diff --git a/bin.dat b/bin.dat\nGIT binary patch\nliteral 4\n".to_string(),
            base_sha: base_sha.clone(),
        })
        .is_err());

        // Parent traversal `../`, `.git/` target, and SelfTamperPolicy protected hook/MCP paths MUST fail closed!
        for unsafe_path in [
            "../secret.txt",
            "sub/../../escape.rs",
            ".git/hooks/pre-commit",
            ".claude/settings.json",
            ".claude/settings.local.json",
            ".claude/CLAUDE.md",
            ".codex/hooks.json",
            ".gemini/settings.json",
            ".ahe/bundles/ahe-defense.json",
            ".opencode/plugins/ahe-defense.js",
            ".cursor/hooks.json",
            ".mcp.json",
            "packages/app/.mcp.json",
            "packages/app/.claude/hooks/run.sh",
        ] {
            let bad = format!(
                "diff --git a/{unsafe_path} b/{unsafe_path}\n--- a/{unsafe_path}\n+++ b/{unsafe_path}\n@@ -0,0 +1 @@\n+x\n"
            );
            assert!(
                validate_mailbox_text_patch(&MailboxTextPatchInput {
                    encoding: MailboxPatchEncoding::Utf8,
                    patch: bad,
                    base_sha: base_sha.clone(),
                })
                .is_err(),
                "must reject {unsafe_path}"
            );
        }
    }
}
