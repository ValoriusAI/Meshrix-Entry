//! Durable Cloud→Client Mailbox (`managed/mailbox/`).
//!
//! Stores verified inbound `meshrix.policy.v2` policies, `meshrix.dispatch.v2`
//! dispatches, `workflow.step.ready` notifications, `workflow.step.submit`
//! verdicts (`<= 64 KiB`), unified git text patches (`<= 128 KiB` in `utf8` or
//! `gzip+base64`, `<= 256 KiB` outer JSON), and signed external approval
//! conclusions durably on disk (`0700` owned directories, atomic no-follow writes,
//! serialized under `KernelFileLock`).
//!
//! Supports both runtime wake/poll ingestion and active local Agent scanning
//! (`list`, `read`, `claim`, `ack`) via the CLI.

use std::io::Read;
use std::path::{Path, PathBuf};

use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::b64::b64u_encode;
use crate::custody::lock::KernelFileLock;
use crate::envelope::{
    jcs_canonicalize, verify_envelope, VerifyEnvelopeOptions, ENVELOPE_MAX_SERIALIZED_BYTES,
};
use crate::error::{entry_error, Result};
use crate::keys::sha256_hex;

use super::config::{ensure_managed_root, managed_dir, ApprovalGateSettings, ManagedConfig};
use super::policy_v2::{
    compute_endpoint_policy_digest, valid_candidate_branch_ref, valid_git_object_sha,
    valid_policy_id, validate_workflow_step_ready, validate_workflow_step_submission,
    verify_signed_policy_v2, WorkflowStepSubmission, WORKFLOW_MAILBOX_OUTER_JSON_MAX_BYTES,
    WORKFLOW_PATCH_SIGNING_DOMAIN, WORKFLOW_STEP_READY_MAX_BYTES,
    WORKFLOW_STEP_READY_SIGNING_DOMAIN, WORKFLOW_STEP_VERDICT_MAX_BYTES,
    WORKFLOW_VERDICT_SIGNING_DOMAIN,
};
use super::signature::{
    load_signature_policy_state, resolve_pinned_key_from_slice, DispatchTarget, EffectiveTrust,
    TrustedSigningKey,
};

pub const DEFAULT_MAILBOX_CLAIM_LEASE_MS: u64 = 300_000;
pub const MAX_MAILBOX_CLAIM_LEASE_MS: u64 = 3_600_000;
const MAILBOX_LOCK_NAME: &str = "mailbox.writer.lock";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MailboxItemKind {
    Policy,
    Dispatch,
    StepReady,
    Verdict,
    Patch,
    Approval,
}

impl MailboxItemKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Policy => "policy",
            Self::Dispatch => "dispatch",
            Self::StepReady => "step-ready",
            Self::Verdict => "verdict",
            Self::Patch => "patch",
            Self::Approval => "approval",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "policy" => Some(Self::Policy),
            "dispatch" => Some(Self::Dispatch),
            "step-ready" | "workflow.step.ready" => Some(Self::StepReady),
            "verdict" => Some(Self::Verdict),
            "patch" => Some(Self::Patch),
            "approval" => Some(Self::Approval),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MailboxItemState {
    Pending,
    Claimed,
    Acked,
}

impl MailboxItemState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Claimed => "claimed",
            Self::Acked => "acked",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "pending" => Some(Self::Pending),
            "claimed" => Some(Self::Claimed),
            "acked" => Some(Self::Acked),
            _ => None,
        }
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MailboxClaimInfo {
    pub claimed_by: String,
    pub claim_token: String,
    pub claimed_at_ms: i64,
    pub expires_at_ms: i64,
}

impl std::fmt::Debug for MailboxClaimInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MailboxClaimInfo")
            .field("claimed_by", &self.claimed_by)
            .field("claim_token", &"<redacted>")
            .field("claimed_at_ms", &self.claimed_at_ms)
            .field("expires_at_ms", &self.expires_at_ms)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MailboxAckInfo {
    pub acked_at_ms: i64,
    /// Missing on older records. They remain queued until a successful poll.
    #[serde(default)]
    pub remote_confirmed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acked_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applied_commit_sha: Option<String>,
}

/// Extracted metadata indexed on durable ingestion so scanners and UI views
/// can filter without parsing or decompressing full payloads.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MailboxItemMetadata {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dispatch_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pipeline_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workflow_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repository: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_sha: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_sha: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tree_sha: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verdict: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub touched_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uncompressed_patch_bytes: Option<usize>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub verified_key_ids: Vec<String>,
}

/// Full durable Mailbox record persisted on disk.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MailboxRecord {
    pub item_id: String,
    pub kind: MailboxItemKind,
    pub state: MailboxItemState,
    pub content_digest: String,
    pub received_at_ms: i64,
    pub metadata: MailboxItemMetadata,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim: Option<MailboxClaimInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ack: Option<MailboxAckInfo>,
    pub payload: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decoded_patch_text: Option<String>,
}

/// Compact summary returned by `mailbox list` and GPUI Mailbox views.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MailboxSummary {
    pub item_id: String,
    pub kind: MailboxItemKind,
    pub state: MailboxItemState,
    pub content_digest: String,
    pub received_at_ms: i64,
    pub metadata: MailboxItemMetadata,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim: Option<MailboxClaimInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ack: Option<MailboxAckInfo>,
}

impl From<&MailboxRecord> for MailboxSummary {
    fn from(record: &MailboxRecord) -> Self {
        Self {
            item_id: record.item_id.clone(),
            kind: record.kind,
            state: record.state,
            content_digest: record.content_digest.clone(),
            received_at_ms: record.received_at_ms,
            metadata: record.metadata.clone(),
            claim: record.claim.clone(),
            ack: record.ack.clone(),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct MailboxListFilter {
    pub kind: Option<MailboxItemKind>,
    pub state: Option<MailboxItemState>,
    pub task_id: Option<String>,
    pub workflow_id: Option<String>,
    pub limit: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MailboxPollRequest {
    pub batch_size: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub acknowledged_item_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MailboxWireItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub item_id: Option<String>,
    pub payload: Value,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MailboxPollResponse {
    pub items: Vec<MailboxWireItem>,
}

pub fn now_epoch_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn valid_mailbox_item_id(id: &str) -> bool {
    let b = id.as_bytes();
    (4..=160).contains(&b.len())
        && b[0].is_ascii_alphanumeric()
        && b[1..]
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b':' | b'-'))
}

fn mailbox_root(data_dir: &Path) -> PathBuf {
    managed_dir(data_dir).join("mailbox")
}

fn mailbox_items_dir(data_dir: &Path) -> PathBuf {
    mailbox_root(data_dir).join("items")
}

fn item_file_path(data_dir: &Path, item_id: &str) -> PathBuf {
    mailbox_items_dir(data_dir).join(format!("{}.json", b64u_encode(item_id.as_bytes())))
}

fn refresh_expired_claim(record: &mut MailboxRecord, now_ms: i64) -> bool {
    if record.state == MailboxItemState::Claimed {
        if let Some(ref claim) = record.claim {
            if now_ms >= claim.expires_at_ms {
                record.state = MailboxItemState::Pending;
                record.claim = None;
                return true;
            }
        } else {
            record.state = MailboxItemState::Pending;
            return true;
        }
    }
    false
}

/// Durable file-backed Mailbox store under `managed/mailbox/`.
#[derive(Debug, Clone)]
pub struct MailboxStore {
    data_dir: PathBuf,
}

struct MailboxVerification<'a> {
    trust: &'a EffectiveTrust<'a>,
    config: Option<&'a ManagedConfig>,
    approval_settings: Option<&'a ApprovalGateSettings>,
    verify_at_ms: Option<i64>,
    require_workflow_signatures: bool,
}

impl MailboxStore {
    pub fn open(data_dir: impl Into<PathBuf>) -> Result<Self> {
        let data_dir = data_dir.into();
        ensure_managed_root(&data_dir)?;
        crate::private_fs::ensure_owned_dir(&data_dir, &mailbox_items_dir(&data_dir))?;
        Ok(Self { data_dir })
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    fn acquire_lock(&self) -> Result<KernelFileLock> {
        ensure_managed_root(&self.data_dir)?;
        let root = mailbox_root(&self.data_dir);
        for _ in 0..50 {
            if let Some(lock) = KernelFileLock::try_acquire(&root, MAILBOX_LOCK_NAME)? {
                return Ok(lock);
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        Err(entry_error(
            "mailbox_busy",
            "Another process holds the local mailbox writer lock.",
        ))
    }

    fn load_unlocked(&self, item_id: &str) -> Result<Option<MailboxRecord>> {
        if !valid_mailbox_item_id(item_id) {
            return Err(entry_error(
                "mailbox_item_id_invalid",
                "Mailbox itemId does not match protocol identifier bounds.",
            ));
        }
        let path = item_file_path(&self.data_dir, item_id);
        let raw = match crate::private_fs::open_owned_file(&path) {
            Ok(mut file) => {
                let mut bytes = Vec::new();
                file.read_to_end(&mut bytes).map_err(|e| {
                    entry_error("mailbox_read_failed", "Failed reading mailbox record.")
                        .caused_by(e)
                })?;
                bytes
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                return Err(
                    entry_error("mailbox_read_failed", "Failed opening mailbox record.")
                        .caused_by(e),
                );
            }
        };
        let mut record: MailboxRecord = serde_json::from_slice(&raw).map_err(|e| {
            entry_error("mailbox_corrupt", "Persisted mailbox record is malformed.").caused_by(e)
        })?;
        let _ = refresh_expired_claim(&mut record, now_epoch_ms());
        Ok(Some(record))
    }

    fn save_unlocked(&self, record: &MailboxRecord) -> Result<()> {
        let bytes = serde_json::to_vec_pretty(record).map_err(|e| {
            entry_error(
                "mailbox_serialize_failed",
                "Failed serializing mailbox record.",
            )
            .caused_by(e)
        })?;
        let path = item_file_path(&self.data_dir, &record.item_id);
        crate::private_fs::private_write_atomic(&path, &bytes).map_err(|e| {
            entry_error("mailbox_write_failed", "Failed persisting mailbox record.").caused_by(e)
        })
    }

    /// Ingest a wire item using the device's `ManagedConfig` trust roots.
    pub fn ingest_wire_batch(
        &self,
        items: &[MailboxWireItem],
        config: &ManagedConfig,
    ) -> Result<usize> {
        if items.is_empty() {
            return Ok(0);
        }
        let state = load_signature_policy_state(&self.data_dir)?;
        let trust = EffectiveTrust::resolve(&state, &config.security)?;
        let mut count = 0;
        // Resolve dependencies even if a dispatch precedes its policy in this poll.
        let is_policy = |item: &&MailboxWireItem| item.payload.get("stages").is_some();
        for item in items
            .iter()
            .filter(is_policy)
            .chain(items.iter().filter(|item| !is_policy(item)))
        {
            match self.ingest_trusted_wire(item, config, &trust) {
                Ok(_) => count += 1,
                Err(err)
                    if matches!(
                        err.code.as_str(),
                        "mailbox_corrupt"
                            | "private_path_unsafe"
                            | "mailbox_read_failed"
                            | "mailbox_list_failed"
                            | "mailbox_write_failed"
                            | "mailbox_busy"
                            | "mailbox_lock_failed"
                            | "mailbox_serialize_failed"
                            | "io_error"
                    ) =>
                {
                    return Err(err)
                }
                Err(err) => tracing::warn!(code = %err.code, "rejected mailbox item"),
            }
        }
        Ok(count)
    }

    pub fn ingest_wire_item(
        &self,
        wire: &MailboxWireItem,
        config: &ManagedConfig,
    ) -> Result<MailboxRecord> {
        let state = load_signature_policy_state(&self.data_dir)?;
        let trust = EffectiveTrust::resolve(&state, &config.security)?;
        self.ingest_trusted_wire(wire, config, &trust)
    }

    fn ingest_trusted_wire(
        &self,
        wire: &MailboxWireItem,
        config: &ManagedConfig,
        trust: &EffectiveTrust<'_>,
    ) -> Result<MailboxRecord> {
        self.ingest(
            wire.item_id.as_deref(),
            &wire.payload,
            MailboxVerification {
                trust,
                config: Some(config),
                approval_settings: Some(&config.approval_gate),
                verify_at_ms: Some(now_epoch_ms()),
                require_workflow_signatures: trust.requires_workflow_signature(&config.security),
            },
        )
    }

    /// Validate, cryptographically verify (for signed policy/dispatch/approval
    /// items, and for workflow items whenever `trusted_policy_keys` are supplied
    /// or `signatures` are present), and durably persist an inbound Mailbox payload.
    pub fn ingest_raw(
        &self,
        explicit_item_id: Option<&str>,
        payload: &Value,
        trusted_policy_keys: &[TrustedSigningKey],
        approval_settings: Option<&ApprovalGateSettings>,
        verify_at_ms: Option<i64>,
    ) -> Result<MailboxRecord> {
        self.ingest_raw_checked(
            explicit_item_id,
            payload,
            trusted_policy_keys,
            approval_settings,
            verify_at_ms,
            !trusted_policy_keys.is_empty(),
        )
    }

    pub fn ingest_raw_checked(
        &self,
        explicit_item_id: Option<&str>,
        payload: &Value,
        trusted_policy_keys: &[TrustedSigningKey],
        approval_settings: Option<&ApprovalGateSettings>,
        verify_at_ms: Option<i64>,
        require_workflow_signatures: bool,
    ) -> Result<MailboxRecord> {
        self.ingest(
            explicit_item_id,
            payload,
            MailboxVerification {
                trust: &EffectiveTrust::from_pins(trusted_policy_keys)?,
                config: None,
                approval_settings,
                verify_at_ms,
                require_workflow_signatures,
            },
        )
    }

    fn ingest(
        &self,
        explicit_item_id: Option<&str>,
        payload: &Value,
        verification: MailboxVerification<'_>,
    ) -> Result<MailboxRecord> {
        let MailboxVerification {
            trust,
            config,
            approval_settings,
            verify_at_ms,
            require_workflow_signatures,
        } = verification;
        let obj = payload.as_object().ok_or_else(|| {
            entry_error(
                "mailbox_payload_not_object",
                "Mailbox item payload must be a JSON object.",
            )
        })?;

        let outer_jcs = jcs_canonicalize(payload)?;
        let content_digest = format!("sha256:{}", sha256_hex(outer_jcs.as_bytes()));

        let verify_workflow_envelope = |domain: &str,
                                        max_bytes: usize|
         -> Result<(Value, Vec<String>)> {
            if obj.contains_key("signatures") {
                let mut opts =
                    VerifyEnvelopeOptions::new(domain, |alg, kid| trust.lookup(alg, kid));
                opts.max_serialized_bytes = max_bytes;
                let verified = verify_envelope(payload, &opts)?;
                let mut stripped = verified.core;
                stripped.remove("v");
                stripped.remove("cryptoSuite");
                let key_ids = verified
                    .verified_signatures
                    .iter()
                    .map(|m| m.key_id.clone())
                    .collect();
                Ok((Value::Object(stripped), key_ids))
            } else if require_workflow_signatures {
                Err(entry_error(
                    "mailbox_signature_required",
                    "Signature-enforced endpoints require a verified ML-DSA-87 envelope on inbound workflow mailbox items.",
                ))
            } else {
                Ok((payload.clone(), Vec::new()))
            }
        };

        let (derived_id, kind, metadata, decoded_patch_text) = if obj.contains_key("stages")
            && obj.contains_key("policyId")
        {
            let verified =
                verify_signed_policy_v2(payload, verify_at_ms, |alg, kid| trust.lookup(alg, kid))?;
            let digest = compute_endpoint_policy_digest(payload)?;
            let key_ids = verified
                .verified_signatures
                .iter()
                .map(|m| m.key_id.clone())
                .collect();
            let id = format!("policy.{}", verified.payload.policy_id);
            let meta = MailboxItemMetadata {
                policy_id: Some(verified.payload.policy_id),
                policy_digest: Some(digest),
                pipeline_id: Some(verified.payload.pipeline_id),
                verified_key_ids: key_ids,
                ..Default::default()
            };
            (id, MailboxItemKind::Policy, meta, None)
        } else if obj.contains_key("dispatchId") && obj.contains_key("policyDigest") {
            let (verified, key_ids) = trust.verify_dispatch_envelope(
                payload,
                &self.data_dir,
                verify_at_ms.unwrap_or_else(now_epoch_ms),
                DispatchTarget::Mailbox(config),
            )?;
            let id = format!("dispatch.{}", verified.core.dispatch_id);
            let meta = MailboxItemMetadata {
                policy_id: Some(verified.core.policy_id),
                policy_digest: Some(verified.core.policy_digest),
                dispatch_id: Some(verified.core.dispatch_id),
                pipeline_id: Some(verified.core.pipeline_id),
                task_id: Some(verified.core.task_id),
                repository: verified.core.repository,
                candidate_ref: verified.core.target_candidate_ref,
                base_sha: verified.core.base_sha,
                verified_key_ids: key_ids,
                ..Default::default()
            };
            (id, MailboxItemKind::Dispatch, meta, None)
        } else if obj.get("kind").and_then(Value::as_str) == Some("workflow.step.ready") {
            let (core_payload, verified_key_ids) = verify_workflow_envelope(
                WORKFLOW_STEP_READY_SIGNING_DOMAIN,
                ENVELOPE_MAX_SERIALIZED_BYTES.max(WORKFLOW_STEP_READY_MAX_BYTES),
            )?;
            let ev = validate_workflow_step_ready(&core_payload)?;
            let id = format!("ready.{}.{}", ev.workflow_id, ev.step_id);
            let meta = MailboxItemMetadata {
                workflow_id: Some(ev.workflow_id),
                step_id: Some(ev.step_id),
                repository: Some(ev.repository),
                candidate_ref: Some(ev.candidate_ref),
                base_sha: Some(ev.base_sha),
                head_sha: Some(ev.head_sha),
                tree_sha: Some(ev.tree_sha),
                verified_key_ids,
                ..Default::default()
            };
            (id, MailboxItemKind::StepReady, meta, None)
        } else if matches!(
            obj.get("kind").and_then(Value::as_str),
            Some("verdict" | "patch")
        ) {
            let is_patch = obj.get("kind").and_then(Value::as_str) == Some("patch");
            let (core_payload, verified_key_ids) = if is_patch {
                verify_workflow_envelope(
                    WORKFLOW_PATCH_SIGNING_DOMAIN,
                    WORKFLOW_MAILBOX_OUTER_JSON_MAX_BYTES,
                )?
            } else {
                verify_workflow_envelope(
                    WORKFLOW_VERDICT_SIGNING_DOMAIN,
                    ENVELOPE_MAX_SERIALIZED_BYTES.max(WORKFLOW_STEP_VERDICT_MAX_BYTES),
                )?
            };
            let (submission, validated_patch) = validate_workflow_step_submission(&core_payload)?;
            match submission {
                WorkflowStepSubmission::Verdict(v) => {
                    let verdict_label = match v.verdict {
                        super::policy_v2::WorkflowVerdictOutcome::Pass => "pass",
                        super::policy_v2::WorkflowVerdictOutcome::Rework => "rework",
                        super::policy_v2::WorkflowVerdictOutcome::Blocked => "blocked",
                    };
                    let short_hash = &sha256_hex(outer_jcs.as_bytes())[..16];
                    let id = format!("verdict.{}.{}.{}", v.workflow_id, v.step_id, short_hash);
                    let meta = MailboxItemMetadata {
                        workflow_id: Some(v.workflow_id),
                        step_id: Some(v.step_id),
                        base_sha: Some(v.base_sha),
                        head_sha: Some(v.head_sha),
                        verdict: Some(verdict_label.to_string()),
                        summary: Some(v.summary),
                        verified_key_ids,
                        ..Default::default()
                    };
                    (id, MailboxItemKind::Verdict, meta, None)
                }
                WorkflowStepSubmission::Patch(p) => {
                    let vp = validated_patch.ok_or_else(|| {
                        entry_error(
                            "mailbox_patch_invalid",
                            "Patch submission is missing its validated patch payload.",
                        )
                    })?;
                    let short_hash = &sha256_hex(outer_jcs.as_bytes())[..16];
                    let id = format!("patch.{}.{}.{}", p.workflow_id, p.step_id, short_hash);
                    let meta = MailboxItemMetadata {
                        workflow_id: Some(p.workflow_id),
                        step_id: Some(p.step_id),
                        base_sha: Some(p.base_sha),
                        summary: p.summary,
                        touched_paths: vp.touched_paths,
                        uncompressed_patch_bytes: Some(vp.uncompressed_bytes),
                        verified_key_ids,
                        ..Default::default()
                    };
                    (
                        id,
                        MailboxItemKind::Patch,
                        meta,
                        Some(vp.uncompressed_patch_text),
                    )
                }
            }
        } else if obj.get("kind").and_then(Value::as_str) == Some("approval-conclusion")
            || obj.contains_key("approvalId")
        {
            let settings = approval_settings.ok_or_else(|| {
                entry_error(
                    "mailbox_approval_unconfigured",
                    "Approval gate trust keys are not configured on this device.",
                )
            })?;
            let mut opts = VerifyEnvelopeOptions::new(&settings.signing_domain, |alg, kid| {
                resolve_pinned_key_from_slice(&settings.trusted_keys, alg, kid)
            });
            opts.max_serialized_bytes = ENVELOPE_MAX_SERIALIZED_BYTES;
            let verified = verify_envelope(payload, &opts)?;
            let approval_id = verified
                .core
                .get("approvalId")
                .and_then(Value::as_str)
                .filter(|id| valid_policy_id(id))
                .ok_or_else(|| {
                    entry_error(
                        "mailbox_approval_invalid",
                        "Approval envelope must carry a valid approvalId.",
                    )
                })?;
            let decision = verified
                .core
                .get("decision")
                .and_then(Value::as_str)
                .unwrap_or("");
            if decision != "approved" {
                return Err(entry_error(
                    "mailbox_approval_denied",
                    "Approval envelope decision is not approved.",
                ));
            }
            let task_id = verified
                .core
                .get("taskId")
                .and_then(Value::as_str)
                .filter(|id| super::policy_v2::valid_task_id(id))
                .ok_or_else(|| {
                    entry_error(
                        "mailbox_approval_invalid",
                        "Approval envelope must bind a valid taskId.",
                    )
                })?
                .to_string();
            let head_sha = verified
                .core
                .get("headSha")
                .and_then(Value::as_str)
                .filter(|sha| valid_git_object_sha(sha))
                .ok_or_else(|| {
                    entry_error(
                        "mailbox_approval_invalid",
                        "Approval envelope must bind a valid headSha.",
                    )
                })?
                .to_string();
            let target_ref = verified
                .core
                .get("targetRef")
                .and_then(Value::as_str)
                .filter(|r| valid_candidate_branch_ref(r))
                .ok_or_else(|| {
                    entry_error(
                        "mailbox_approval_invalid",
                        "Approval envelope targetRef must match refs/heads/cand/<task-id>.",
                    )
                })?
                .to_string();
            if let Some(now_ms) = verify_at_ms {
                if let Some(exp) = verified.core.get("expiresAt").and_then(Value::as_i64) {
                    if now_ms > exp {
                        return Err(entry_error(
                            "mailbox_approval_expired",
                            "Approval envelope has expired.",
                        ));
                    }
                }
            }
            let key_ids = verified
                .verified_signatures
                .iter()
                .map(|m| m.key_id.clone())
                .collect();
            let meta = MailboxItemMetadata {
                task_id: Some(task_id),
                pipeline_id: verified
                    .core
                    .get("pipelineId")
                    .and_then(Value::as_str)
                    .map(str::to_string),
                head_sha: Some(head_sha),
                candidate_ref: Some(target_ref),
                verified_key_ids: key_ids,
                ..Default::default()
            };
            (
                format!("approval.{approval_id}"),
                MailboxItemKind::Approval,
                meta,
                None,
            )
        } else {
            return Err(entry_error(
                "mailbox_item_kind_unknown",
                "Unrecognized mailbox item payload shape.",
            ));
        };

        let item_id = match explicit_item_id {
            Some(raw_id) => {
                if !valid_mailbox_item_id(raw_id) {
                    return Err(entry_error(
                        "mailbox_item_id_invalid",
                        "Explicit mailbox itemId violates identifier format.",
                    ));
                }
                raw_id.to_string()
            }
            None => derived_id,
        };

        let _lock = self.acquire_lock()?;
        if let Some(existing) = self.load_unlocked(&item_id)? {
            if existing.content_digest != content_digest {
                return Err(entry_error(
                    "mailbox_item_conflict",
                    "A mailbox item with the same itemId already exists with different content.",
                ));
            }
            return Ok(existing);
        }

        let record = MailboxRecord {
            item_id,
            kind,
            state: MailboxItemState::Pending,
            content_digest,
            received_at_ms: now_epoch_ms(),
            metadata,
            claim: None,
            ack: None,
            payload: payload.clone(),
            decoded_patch_text,
        };
        self.save_unlocked(&record)?;
        Ok(record)
    }

    pub fn read(&self, item_id: &str) -> Result<Option<MailboxRecord>> {
        self.load_unlocked(item_id)
    }

    pub fn list(&self, filter: &MailboxListFilter) -> Result<Vec<MailboxSummary>> {
        let dir = mailbox_items_dir(&self.data_dir);
        let entries = match std::fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => {
                return Err(entry_error(
                    "mailbox_list_failed",
                    "Failed listing mailbox directory.",
                )
                .caused_by(e));
            }
        };

        let now_ms = now_epoch_ms();
        let mut records = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|e| {
                entry_error(
                    "mailbox_list_failed",
                    "Failed reading mailbox directory entry.",
                )
                .caused_by(e)
            })?;
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) != Some("json") {
                continue;
            }
            let mut file = match crate::private_fs::open_owned_file(&path) {
                Ok(file) => file,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => {
                    return Err(entry_error(
                        "mailbox_read_failed",
                        "Failed opening mailbox record.",
                    )
                    .caused_by(e));
                }
            };
            let mut raw = Vec::new();
            file.read_to_end(&mut raw).map_err(|e| {
                entry_error("mailbox_read_failed", "Failed reading mailbox record.").caused_by(e)
            })?;
            let mut record: MailboxRecord = serde_json::from_slice(&raw).map_err(|e| {
                entry_error("mailbox_corrupt", "Persisted mailbox record is malformed.")
                    .caused_by(e)
            })?;
            let _ = refresh_expired_claim(&mut record, now_ms);
            if let Some(kind) = filter.kind {
                if record.kind != kind {
                    continue;
                }
            }
            if let Some(state) = filter.state {
                if record.state != state {
                    continue;
                }
            }
            if let Some(ref tid) = filter.task_id {
                if record.metadata.task_id.as_deref() != Some(tid.as_str()) {
                    continue;
                }
            }
            if let Some(ref wid) = filter.workflow_id {
                if record.metadata.workflow_id.as_deref() != Some(wid.as_str()) {
                    continue;
                }
            }
            records.push(MailboxSummary::from(&record));
        }

        records.sort_by(|a, b| {
            b.received_at_ms
                .cmp(&a.received_at_ms)
                .then_with(|| a.item_id.cmp(&b.item_id))
        });
        if let Some(limit) = filter.limit {
            records.truncate(limit);
        }
        Ok(records)
    }

    /// Look up a verified `meshrix.policy.v2` record by its `sha256:<hex>` digest.
    pub fn find_policy_by_digest(&self, policy_digest: &str) -> Result<Option<MailboxRecord>> {
        let summaries = self.list(&MailboxListFilter {
            kind: Some(MailboxItemKind::Policy),
            ..Default::default()
        })?;
        for s in summaries {
            if s.metadata.policy_digest.as_deref() == Some(policy_digest) {
                return self.read(&s.item_id);
            }
        }
        Ok(None)
    }

    /// Look up a verified approval conclusion record bound to `(taskId, headSha, targetRef)`.
    pub fn find_approval_for_commit(
        &self,
        task_id: &str,
        head_sha: &str,
        target_ref: &str,
    ) -> Result<Option<MailboxRecord>> {
        let summaries = self.list(&MailboxListFilter {
            kind: Some(MailboxItemKind::Approval),
            ..Default::default()
        })?;
        for s in summaries {
            if s.metadata.task_id.as_deref() == Some(task_id)
                && s.metadata.head_sha.as_deref() == Some(head_sha)
                && s.metadata.candidate_ref.as_deref() == Some(target_ref)
            {
                return self.read(&s.item_id);
            }
        }
        Ok(None)
    }

    /// Claim an unacknowledged Mailbox item under a bounded lease for exclusive
    /// processing by a local scheduled Agent or pipeline worker.
    pub fn claim(&self, item_id: &str, claimant: &str, lease_ms: u64) -> Result<MailboxRecord> {
        let claimant = claimant.trim();
        if claimant.is_empty() || claimant.len() > 128 {
            return Err(entry_error(
                "mailbox_claimant_invalid",
                "Mailbox claimant identifier must be 1..=128 characters.",
            ));
        }
        let lease_ms = Self::lease_duration(lease_ms)?;
        let _lock = self.acquire_lock()?;
        let mut record = self
            .load_unlocked(item_id)?
            .ok_or_else(|| entry_error("mailbox_item_not_found", "Mailbox item does not exist."))?;
        let now_ms = now_epoch_ms();
        let _ = refresh_expired_claim(&mut record, now_ms);

        match record.state {
            MailboxItemState::Acked => {
                return Err(entry_error(
                    "mailbox_item_already_acked",
                    "Mailbox item has already been acknowledged.",
                ));
            }
            MailboxItemState::Claimed => {
                return Err(entry_error(
                    "mailbox_item_already_claimed",
                    "Mailbox item already has an active lease.",
                ));
            }
            MailboxItemState::Pending => {}
        }

        let mut token_bytes = [0u8; 16];
        rand::rng().fill_bytes(&mut token_bytes);
        let claim_token = format!("mclaim_{}", b64u_encode(&token_bytes));
        record.state = MailboxItemState::Claimed;
        record.claim = Some(MailboxClaimInfo {
            claimed_by: claimant.to_string(),
            claim_token,
            claimed_at_ms: now_ms,
            expires_at_ms: now_ms.saturating_add(lease_ms),
        });
        self.save_unlocked(&record)?;
        Ok(record)
    }

    fn lease_duration(ms: u64) -> Result<i64> {
        let bounded = if ms == 0 {
            DEFAULT_MAILBOX_CLAIM_LEASE_MS
        } else {
            ms.min(MAX_MAILBOX_CLAIM_LEASE_MS)
        };
        i64::try_from(bounded).map_err(|e| {
            entry_error("mailbox_lease_invalid", "Invalid lease duration").caused_by(e)
        })
    }

    /// Extend an active lease without rotating its token or changing its owner.
    pub fn renew(&self, item_id: &str, claim_token: &str, lease_ms: u64) -> Result<MailboxRecord> {
        let _lock = self.acquire_lock()?;
        let mut record = self
            .load_unlocked(item_id)?
            .ok_or_else(|| entry_error("mailbox_item_not_found", "Mailbox item does not exist."))?;
        let now = now_epoch_ms();
        let claim = record
            .claim
            .as_mut()
            .filter(|c| {
                record.state == MailboxItemState::Claimed
                    && c.expires_at_ms > now
                    && !claim_token.is_empty()
                    && c.claim_token == claim_token
            })
            .ok_or_else(|| {
                entry_error(
                    "mailbox_claim_token_mismatch",
                    "Renewal requires the active lease token.",
                )
            })?;
        claim.expires_at_ms = claim
            .expires_at_ms
            .max(now.saturating_add(Self::lease_duration(lease_ms)?));
        self.save_unlocked(&record)?;
        Ok(record)
    }

    /// Acknowledge completion of a Mailbox item. If the item is currently claimed,
    /// a non-matching `claim_token` or `claimant` is rejected so another Agent
    /// cannot accidentally ack an active lease.
    pub fn ack(
        &self,
        item_id: &str,
        claimant: Option<&str>,
        claim_token: Option<&str>,
        note: Option<&str>,
        applied_commit_sha: Option<&str>,
    ) -> Result<MailboxRecord> {
        if let Some(sha) = applied_commit_sha {
            if !valid_git_object_sha(sha) {
                return Err(entry_error(
                    "mailbox_ack_invalid",
                    "appliedCommitSha must be a valid lowercase hex commit SHA.",
                ));
            }
        }
        if let Some(n) = note {
            if n.len() > 4096 {
                return Err(entry_error(
                    "mailbox_ack_invalid",
                    "Acknowledgement note exceeds 4 KiB.",
                ));
            }
        }

        let _lock = self.acquire_lock()?;
        let mut record = self
            .load_unlocked(item_id)?
            .ok_or_else(|| entry_error("mailbox_item_not_found", "Mailbox item does not exist."))?;
        let now_ms = now_epoch_ms();
        let _ = refresh_expired_claim(&mut record, now_ms);

        if record.state == MailboxItemState::Acked {
            return Ok(record);
        }
        if let Some(ref active_claim) = record.claim {
            if let Some(tok) = claim_token {
                if tok != active_claim.claim_token {
                    return Err(entry_error(
                        "mailbox_claim_token_mismatch",
                        "Provided claimToken does not match the active mailbox claim.",
                    ));
                }
            } else if let Some(who) = claimant {
                if who.trim() != active_claim.claimed_by {
                    return Err(entry_error(
                        "mailbox_claimant_mismatch",
                        "Mailbox item is actively claimed by another claimant.",
                    ));
                }
            }
        }

        let acked_by = claimant
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| record.claim.as_ref().map(|c| c.claimed_by.clone()));
        record.state = MailboxItemState::Acked;
        record.claim = None;
        record.ack = Some(MailboxAckInfo {
            acked_at_ms: now_ms,
            remote_confirmed: false,
            acked_by,
            note: note.map(str::to_string),
            applied_commit_sha: applied_commit_sha.map(str::to_string),
        });
        self.save_unlocked(&record)?;
        Ok(record)
    }

    /// Local ACK is durable before any network request. Filter before bounding
    /// the batch so confirmed records never displace pending ones.
    pub fn acked_item_ids(&self, max_items: usize) -> Result<Vec<String>> {
        let mut items = self.list(&MailboxListFilter {
            state: Some(MailboxItemState::Acked),
            ..Default::default()
        })?;
        items.retain(|item| !item.ack.as_ref().is_some_and(|ack| ack.remote_confirmed));
        items.sort_by_key(|item| {
            (
                item.ack.as_ref().map(|ack| ack.acked_at_ms),
                item.received_at_ms,
            )
        });
        Ok(items
            .into_iter()
            .take(max_items)
            .map(|item| item.item_id)
            .collect())
    }

    fn confirm_acks(&self, ids: &[String]) -> Result<()> {
        if ids.is_empty() {
            return Ok(());
        }
        let _lock = self.acquire_lock()?;
        for id in ids {
            let invalid =
                || entry_error("mailbox_corrupt", "Missing local ACK during confirmation.");
            let mut record = self
                .load_unlocked(id)?
                .filter(|r| r.state == MailboxItemState::Acked)
                .ok_or_else(invalid)?;
            // Legacy Acked records may lack optional audit metadata.
            let ack = record.ack.get_or_insert(MailboxAckInfo {
                acked_at_ms: record.received_at_ms,
                remote_confirmed: false,
                acked_by: None,
                note: None,
                applied_commit_sha: None,
            });
            if !ack.remote_confirmed {
                ack.remote_confirmed = true;
                self.save_unlocked(&record)?;
            }
        }
        Ok(())
    }
}

/// A typed successful poll acknowledges exactly the submitted batch, including
/// an empty inbox. Unsupported endpoints and failed requests leave it pending.
pub(super) async fn sync_mailbox(
    data_dir: &Path,
    transport: &super::transport::ManagedTransport,
    config: &ManagedConfig,
) -> Result<usize> {
    let dir = data_dir.to_owned();
    let (store, acknowledged_item_ids) = tokio::task::spawn_blocking(move || -> Result<_> {
        let store = MailboxStore::open(&dir)?;
        let ids = store.acked_item_ids(128)?;
        Ok((store, ids))
    })
    .await
    .map_err(|e| entry_error("mailbox_sync_failed", "Mailbox scan failed").caused_by(e))??;
    let req = MailboxPollRequest {
        batch_size: 32,
        acknowledged_item_ids,
    };
    let Some(response) = transport.poll_mailbox(&req).await? else {
        return Ok(0);
    };
    if req.acknowledged_item_ids.is_empty() && response.items.is_empty() {
        return Ok(0);
    }
    let config = config.clone();
    tokio::task::spawn_blocking(move || {
        store.confirm_acks(&req.acknowledged_item_ids)?;
        store.ingest_wire_batch(&response.items, &config)
    })
    .await
    .map_err(|e| entry_error("mailbox_sync_failed", "Mailbox persistence failed").caused_by(e))?
}
