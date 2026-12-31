//! Signed `meshrix.policy.v2` multi-stage execution scheduler, append-only
//! stage checkpoint ledger, crash/disconnect `reconcile` builder, and isolated
//! inbound Mailbox unified text-patch applicator (`managed/pipelines/`).
//!
//! Stage order and anti-escalation posture:
//! 1. `worker` (`isolated-no-push`, `stripCredentials: true`, `allowGitPush: false`)
//! 2. `verifier` (`readonly`, `stripCredentials: true`, `allowGitPush: false`)
//! 3. `privacy-gate` (`gate-isolated`, invokes local privacy-audit command &
//!    verifies signed `ML-DSA-87` `auditReceipt` envelope bound to `headSha`)
//! 4. `approval-publish` (`publish-bridge`, verifies signed `ML-DSA-87`
//!    `approvalConclusion` envelope bound to `(taskId, headSha, targetRef)` and
//!    pushes ONLY `<headSha>:refs/heads/cand/<task-id>` with `force: false`).

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::rc::Rc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::io::AsyncReadExt;

use crate::agent::execution::{
    select_sandbox_auto_option, AgentDirectory, AgentExecutionSecurity, ExecutionHandlers,
    ExecutionPermissionPrompt, ExecutionPermissionResolution,
};
#[cfg(feature = "local-agent-runtime")]
use crate::agent::virtual_bridge::verify_virtual_agent_seal;
use crate::b64::b64u_encode;
use crate::custody::lock::KernelFileLock;
use crate::envelope::{
    jcs_canonicalize, verify_envelope, VerifyEnvelopeOptions, ENVELOPE_MAX_SERIALIZED_BYTES,
};
use crate::error::{entry_error, Result};
use crate::keys::sha256_hex;
use crate::sandbox::{SandboxMode, SandboxPlan};

use super::config::{
    ensure_managed_root, managed_dir, ApprovalGateSettings, ManagedConfig, PrivacyGateSettings,
};
use super::mailbox::{now_epoch_ms, MailboxItemKind, MailboxStore};
use super::policy_v2::{
    check_dispatch_against_policy, valid_candidate_branch_ref, valid_git_object_sha,
    valid_lease_id, validate_mailbox_text_patch, validate_reconcile_request,
    validate_stage_checkpoint, EndpointDispatchCoreV2, EndpointExecutionPolicyCoreV2,
    EndpointPipelineReconcileRequest, EndpointPolicyStage, EndpointStageCheckpoint,
    EndpointStageExecutionState, EndpointStageKind, MailboxTextPatchInput, WorkflowStepSubmission,
};
use super::publication::{local_git, MAX_REPLY_BYTES};
use super::signature::{
    load_signature_policy_state, resolve_pinned_key_from_slice, DispatchTarget, EffectiveTrust,
};

const PIPELINE_LOCK_NAME: &str = "pipeline.owner.lock";
const PIPELINE_LEDGER_FILE: &str = "ledger.json";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PipelineRunState {
    Pending,
    Running,
    Blocked,
    Succeeded,
    Failed,
    Cancelled,
}

impl PipelineRunState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Running => "running",
            Self::Blocked => "blocked",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }
}

/// Durable pipeline execution ledger persisted under `managed/pipelines/<b64u(task_id)>/ledger.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PipelineLedgerRecord {
    pub pipeline_id: String,
    pub task_id: String,
    pub dispatch_id: String,
    pub policy_id: String,
    pub policy_digest: String,
    pub lease_id: String,
    pub lease_seq: u64,
    pub state: PipelineRunState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repository: Option<String>,
    pub target_candidate_ref: String,
    pub worktree_dir: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_sha: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_head_sha: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_tree_sha: Option<String>,
    /// Commit SHA attested by the most recent passing `privacy-gate` receipt.
    /// Cleared automatically whenever a new patch or commit changes `current_head_sha`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audited_head_sha: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_audit_receipt_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_head_sha: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_approval_receipt_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published_candidate_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published_head_sha: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_detail: Option<String>,
    /// Append-only history of every stage transition recorded on disk.
    #[serde(default)]
    pub stage_history: Vec<EndpointStageCheckpoint>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub applied_patch_ids: Vec<String>,
    pub updated_at_ms: i64,
}

impl PipelineLedgerRecord {
    /// Build a canonical `EndpointPipelineReconcileRequest` containing the latest
    /// checkpoint per `stageSeq` for the current lease only. Prior leases remain in stage_history.
    pub fn to_reconcile_request(&self) -> Result<EndpointPipelineReconcileRequest> {
        let mut by_seq: BTreeMap<u32, EndpointStageCheckpoint> = BTreeMap::new();
        for cp in &self.stage_history {
            if cp.pipeline_id == self.pipeline_id
                && cp.task_id == self.task_id
                && cp.lease_id == self.lease_id
            {
                by_seq.insert(cp.stage_seq, cp.clone());
            }
        }
        let checkpoints: Vec<EndpointStageCheckpoint> = by_seq.into_values().collect();
        let latest_stage_seq = checkpoints.last().map(|c| c.stage_seq).unwrap_or(0);
        let head_sha = checkpoints
            .iter()
            .rev()
            .find_map(|c| c.head_sha.clone())
            .or_else(|| self.current_head_sha.clone());
        let tree_sha = checkpoints
            .iter()
            .rev()
            .find_map(|c| c.tree_sha.clone())
            .or_else(|| self.current_tree_sha.clone());
        let req = EndpointPipelineReconcileRequest {
            pipeline_id: self.pipeline_id.clone(),
            task_id: self.task_id.clone(),
            lease_id: self.lease_id.clone(),
            lease_seq: self.lease_seq,
            latest_stage_seq,
            head_sha,
            tree_sha,
            checkpoints,
        };
        validate_reconcile_request(&req)?;
        Ok(req)
    }

    /// Reuse success across renewed leases only for this ledger and commit.
    pub fn stage_succeeded_for_current_head(&self, stage: &EndpointPolicyStage) -> bool {
        let Some(latest) = self.stage_history.iter().rev().find(|cp| {
            cp.pipeline_id == self.pipeline_id
                && cp.task_id == self.task_id
                && cp.stage_seq == stage.stage_seq
        }) else {
            return false;
        };
        if latest.state != EndpointStageExecutionState::Succeeded
            || latest.stage_id != stage.stage_id
        {
            return false;
        }
        match stage.kind {
            // A locally committed mailbox patch supersedes the worker output.
            // Downstream stages still require the patched head and fresh receipts.
            EndpointStageKind::Worker => {
                latest.head_sha.is_some()
                    && (latest.head_sha == self.current_head_sha
                        || !self.applied_patch_ids.is_empty())
            }
            EndpointStageKind::Verifier => latest.head_sha == self.current_head_sha,
            EndpointStageKind::PrivacyGate => {
                latest.head_sha == self.current_head_sha
                    && self.audited_head_sha == self.current_head_sha
                    && self.latest_audit_receipt_digest.is_some()
            }
            EndpointStageKind::ApprovalPublish => {
                latest.head_sha == self.current_head_sha
                    && self.published_head_sha == self.current_head_sha
            }
        }
    }
}

fn pipelines_root(data_dir: &Path) -> PathBuf {
    managed_dir(data_dir).join("pipelines")
}

fn pipeline_task_dir(data_dir: &Path, task_id: &str) -> PathBuf {
    pipelines_root(data_dir).join(b64u_encode(task_id.as_bytes()))
}

fn pipeline_ledger_path(data_dir: &Path, task_id: &str) -> PathBuf {
    pipeline_task_dir(data_dir, task_id).join(PIPELINE_LEDGER_FILE)
}

pub fn load_pipeline_ledger(
    data_dir: &Path,
    task_id: &str,
) -> Result<Option<PipelineLedgerRecord>> {
    let path = pipeline_ledger_path(data_dir, task_id);
    let raw = match crate::private_fs::open_owned_file(&path) {
        Ok(mut file) => {
            let mut bytes = Vec::new();
            file.read_to_end(&mut bytes).map_err(|e| {
                entry_error(
                    "pipeline_ledger_read_failed",
                    "Failed reading pipeline ledger.",
                )
                .caused_by(e)
            })?;
            bytes
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(entry_error(
                "pipeline_ledger_read_failed",
                "Failed opening pipeline ledger.",
            )
            .caused_by(e));
        }
    };
    let record: PipelineLedgerRecord = serde_json::from_slice(&raw).map_err(|e| {
        entry_error(
            "pipeline_ledger_corrupt",
            "Persisted pipeline ledger is malformed.",
        )
        .caused_by(e)
    })?;
    Ok(Some(record))
}

pub fn list_pipeline_ledgers(data_dir: &Path) -> Result<Vec<PipelineLedgerRecord>> {
    let root = pipelines_root(data_dir);
    let entries = match std::fs::read_dir(&root) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => {
            return Err(entry_error(
                "pipeline_ledger_list_failed",
                "Failed listing pipeline ledgers.",
            )
            .caused_by(e));
        }
    };
    let mut out = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| {
            entry_error(
                "pipeline_ledger_list_failed",
                "Failed reading pipeline directory entry.",
            )
            .caused_by(e)
        })?;
        let ledger_path = entry.path().join(PIPELINE_LEDGER_FILE);
        let mut file = match crate::private_fs::open_owned_file(&ledger_path) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(entry_error(
                    "pipeline_ledger_read_failed",
                    "Failed opening pipeline ledger.",
                )
                .caused_by(e));
            }
        };
        let mut raw = Vec::new();
        file.read_to_end(&mut raw).map_err(|e| {
            entry_error(
                "pipeline_ledger_read_failed",
                "Failed reading pipeline ledger.",
            )
            .caused_by(e)
        })?;
        let record: PipelineLedgerRecord = serde_json::from_slice(&raw).map_err(|e| {
            entry_error(
                "pipeline_ledger_corrupt",
                "Persisted pipeline ledger is malformed.",
            )
            .caused_by(e)
        })?;
        out.push(record);
    }
    out.sort_by(|a, b| {
        b.updated_at_ms
            .cmp(&a.updated_at_ms)
            .then_with(|| a.task_id.cmp(&b.task_id))
    });
    Ok(out)
}

fn save_pipeline_ledger(data_dir: &Path, record: &PipelineLedgerRecord) -> Result<()> {
    ensure_managed_root(data_dir)?;
    let task_dir = pipeline_task_dir(data_dir, &record.task_id);
    crate::private_fs::ensure_owned_dir(data_dir, &task_dir)?;
    let raw = serde_json::to_vec_pretty(record).map_err(|e| {
        entry_error(
            "pipeline_ledger_serialize_failed",
            "Failed serializing pipeline ledger.",
        )
        .caused_by(e)
    })?;
    crate::private_fs::private_write_atomic(&task_dir.join(PIPELINE_LEDGER_FILE), &raw).map_err(
        |e| {
            entry_error(
                "pipeline_ledger_write_failed",
                "Failed persisting pipeline ledger.",
            )
            .caused_by(e)
        },
    )
}

fn append_checkpoint(
    data_dir: &Path,
    ledger: &mut PipelineLedgerRecord,
    checkpoint: EndpointStageCheckpoint,
) -> Result<()> {
    validate_stage_checkpoint(&checkpoint)?;
    ledger.stage_history.push(checkpoint);
    ledger.updated_at_ms = now_epoch_ms();
    save_pipeline_ledger(data_dir, ledger)
}

/* ------------------------- git worktree helpers ------------------------- */

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorktreeGitSnapshot {
    pub head_sha: String,
    pub tree_sha: String,
    pub clean: bool,
}

pub fn inspect_worktree_git(repo_dir: &Path) -> Result<WorktreeGitSnapshot> {
    let git_out = |args: &[&str]| -> Result<String> {
        let mut cmd = local_git();
        if let Some(parent) = repo_dir.parent() {
            cmd.env("GIT_CEILING_DIRECTORIES", parent);
        }
        let out = cmd
            .arg("-C")
            .arg(repo_dir)
            .args(args)
            .output()
            .map_err(|e| {
                entry_error(
                    "pipeline_git_failed",
                    format!("Failed running git {:?}.", args),
                )
                .caused_by(e)
            })?;
        if !out.status.success() {
            return Err(entry_error(
                "pipeline_git_failed",
                format!("Git command {:?} exited nonzero.", args),
            ));
        }
        let text = String::from_utf8(out.stdout).map_err(|_| {
            entry_error(
                "pipeline_git_failed",
                "Git command output was not valid UTF-8.",
            )
        })?;
        Ok(text.trim_end_matches(['\r', '\n']).to_string())
    };

    let head_sha = git_out(&["rev-parse", "--verify", "HEAD^{commit}"])?;
    let tree_sha = git_out(&["rev-parse", "--verify", "HEAD^{tree}"])?;
    if !valid_git_object_sha(&head_sha) || !valid_git_object_sha(&tree_sha) {
        return Err(entry_error(
            "pipeline_git_invalid_sha",
            "Worktree HEAD or tree SHA is not a valid lowercase hex object ID.",
        ));
    }
    let status = git_out(&["status", "--porcelain", "--untracked-files=normal"])?;
    Ok(WorktreeGitSnapshot {
        head_sha,
        tree_sha,
        clean: status.trim().is_empty(),
    })
}

/// Apply a validated inbound Mailbox unified git text patch (`<= 128 KiB`) inside
/// an isolated worktree at `baseSha`, commit the patched tree locally, and clear
/// any prior `privacy-gate` / `approval-publish` digests on the pipeline ledger
/// so `privacy-gate` MUST re-run before any candidate push.
pub fn apply_mailbox_patch_in_worktree(
    data_dir: &Path,
    mailbox: &MailboxStore,
    patch_item_id: &str,
    worktree_dir: &Path,
    pipeline_task_id: Option<&str>,
) -> Result<WorktreeGitSnapshot> {
    let record = mailbox.read(patch_item_id)?.ok_or_else(|| {
        entry_error(
            "mailbox_patch_not_found",
            "Requested mailbox patch item does not exist.",
        )
    })?;
    if record.kind != MailboxItemKind::Patch {
        return Err(entry_error(
            "mailbox_item_not_patch",
            "Requested mailbox item is not a unified text patch.",
        ));
    }

    let config = super::config::load_managed_config(data_dir)?;
    let state = load_signature_policy_state(data_dir)?;
    let local = config.as_ref().map(|cfg| &cfg.security);
    let trust = match local {
        Some(settings) => EffectiveTrust::resolve(&state, settings)?,
        None => EffectiveTrust::from_pins(&[])?,
    };

    // Recheck the actual stored envelope against current pins, never metadata alone.
    let mut core_payload = record.payload.clone();
    if record.payload.get("signatures").is_some() {
        let mut opts = VerifyEnvelopeOptions::new(
            super::policy_v2::WORKFLOW_PATCH_SIGNING_DOMAIN,
            |alg, kid| trust.lookup(alg, kid),
        );
        opts.max_serialized_bytes = super::policy_v2::WORKFLOW_MAILBOX_OUTER_JSON_MAX_BYTES;
        let mut core = verify_envelope(&record.payload, &opts)?.core;
        core.remove("v");
        core.remove("cryptoSuite");
        core_payload = Value::Object(core);
    } else if local.is_some_and(|settings| trust.requires_workflow_signature(settings))
        || !record.metadata.verified_key_ids.is_empty()
    {
        return Err(entry_error(
            "mailbox_patch_signature_required",
            "This mailbox patch requires a signed envelope.",
        ));
    }
    let (submission, validated_opt) =
        super::policy_v2::validate_workflow_step_submission(&core_payload)?;
    let WorkflowStepSubmission::Patch(patch_sub) = submission else {
        return Err(entry_error(
            "mailbox_item_not_patch",
            "Stored mailbox submission is not a patch.",
        ));
    };
    let validated = match validated_opt {
        Some(v) => v,
        None => validate_mailbox_text_patch(&MailboxTextPatchInput {
            encoding: patch_sub.encoding,
            patch: patch_sub.patch,
            base_sha: patch_sub.base_sha,
        })?,
    };

    let tamper_policy = orditela_sdk::defense::SelfTamperPolicy::from_env()
        .with_workspace_root(worktree_dir)
        .with_path_resolver(|path| {
            let mut cursor = path;
            let mut tail = Vec::new();
            loop {
                if let Ok(canon) = std::fs::canonicalize(cursor) {
                    let mut full = canon;
                    for seg in tail.into_iter().rev() {
                        full.push(seg);
                    }
                    return Some(full);
                }
                let name = cursor.file_name()?;
                tail.push(name.to_os_string());
                cursor = cursor.parent()?;
            }
        });
    for rel in &validated.touched_paths {
        if tamper_policy.check_path(rel).is_some() {
            return Err(entry_error(
                "mailbox_patch_invalid",
                "Mailbox patch targets a protected hook, MCP, or defense configuration path.",
            ));
        }
    }

    let before = inspect_worktree_git(worktree_dir)?;
    if !before.clean {
        return Err(entry_error(
            "pipeline_worktree_dirty",
            "Refusing to apply mailbox patch onto a dirty worktree.",
        ));
    }
    if before.head_sha != validated.base_sha {
        // Verify base_sha exists locally as a commit and check it out cleanly
        // without fetching or touching remote branches.
        let verify_base = local_git()
            .arg("-C")
            .arg(worktree_dir)
            .args(["cat-file", "-t", &validated.base_sha])
            .output()
            .map_err(|e| entry_error("pipeline_git_failed", "git cat-file failed.").caused_by(e))?;
        if !verify_base.status.success()
            || String::from_utf8_lossy(&verify_base.stdout).trim() != "commit"
        {
            return Err(entry_error(
                "mailbox_patch_base_sha_mismatch",
                format!(
                    "Worktree HEAD {} does not match patch baseSha {} and baseSha is absent locally.",
                    before.head_sha, validated.base_sha
                ),
            ));
        }
        let checkout = local_git()
            .arg("-C")
            .arg(worktree_dir)
            .args(["checkout", "-q", "--detach", &validated.base_sha])
            .output()
            .map_err(|e| entry_error("pipeline_git_failed", "git checkout failed.").caused_by(e))?;
        if !checkout.status.success() {
            return Err(entry_error(
                "mailbox_patch_base_checkout_failed",
                "Could not detach worktree at patch baseSha.",
            ));
        }
    }

    let mut patch_bytes = validated.uncompressed_patch_text.into_bytes();
    if !patch_bytes.ends_with(b"\n") {
        patch_bytes.push(b'\n');
    }

    for check_only in [true, false] {
        let mut cmd = local_git();
        cmd.arg("-C")
            .arg(worktree_dir)
            .arg("apply")
            .arg("--index")
            .arg("--whitespace=nowarn");
        if check_only {
            cmd.arg("--check");
        }
        cmd.arg("-")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn().map_err(|e| {
            entry_error("mailbox_patch_apply_failed", "Failed spawning git apply.").caused_by(e)
        })?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(&patch_bytes).map_err(|e| {
                entry_error(
                    "mailbox_patch_apply_failed",
                    "Failed writing patch bytes to git apply.",
                )
                .caused_by(e)
            })?;
        }
        let out = child.wait_with_output().map_err(|e| {
            entry_error("mailbox_patch_apply_failed", "Failed waiting on git apply.").caused_by(e)
        })?;
        if !out.status.success() {
            return Err(entry_error(
                "mailbox_patch_apply_failed",
                format!(
                    "git apply {} rejected the mailbox text patch.",
                    if check_only { "--check" } else { "--index" }
                ),
            ));
        }
    }

    let commit_out = local_git()
        .arg("-C")
        .arg(worktree_dir)
        .args([
            "-c",
            "user.name=Meshrix Pipeline",
            "-c",
            "user.email=pipeline@meshrix.local",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-q",
            "-m",
            &format!("Apply validated mailbox patch {patch_item_id}"),
        ])
        .output()
        .map_err(|e| {
            entry_error("mailbox_patch_commit_failed", "git commit failed.").caused_by(e)
        })?;
    if !commit_out.status.success() {
        return Err(entry_error(
            "mailbox_patch_commit_failed",
            "git commit failed after applying mailbox patch.",
        ));
    }

    let after = inspect_worktree_git(worktree_dir)?;
    if !after.clean {
        return Err(entry_error(
            "pipeline_worktree_dirty",
            "Worktree remained dirty after committing mailbox patch.",
        ));
    }

    // Invalidate prior audit & approval receipts on the pipeline ledger so
    // `privacy-gate` MUST re-run on the new `head_sha` before any push.
    if let Some(task_id) = pipeline_task_id {
        if let Some(mut ledger) = load_pipeline_ledger(data_dir, task_id)? {
            ledger.current_head_sha = Some(after.head_sha.clone());
            ledger.current_tree_sha = Some(after.tree_sha.clone());
            ledger.audited_head_sha = None;
            ledger.latest_audit_receipt_digest = None;
            ledger.approved_head_sha = None;
            ledger.latest_approval_receipt_digest = None;
            ledger.published_head_sha = None;
            if !ledger
                .applied_patch_ids
                .iter()
                .any(|id| id == patch_item_id)
            {
                ledger.applied_patch_ids.push(patch_item_id.to_string());
            }
            ledger.updated_at_ms = now_epoch_ms();
            save_pipeline_ledger(data_dir, &ledger)?;
        }
    }

    Ok(after)
}

/* ------------------------- pipeline execution engine ------------------------- */

pub struct PipelineExecutionParams<'a> {
    pub data_dir: &'a Path,
    pub config: &'a ManagedConfig,
    pub agents: &'a Rc<dyn AgentDirectory>,
    pub mailbox: &'a MailboxStore,
    pub signed_policy: &'a Value,
    pub signed_dispatch: &'a Value,
    pub lease_id: &'a str,
    pub lease_seq: u64,
    pub worktree_dir: &'a Path,
    pub explicit_approval_envelope: Option<&'a Value>,
}

#[cfg(feature = "local-agent-runtime")]
impl PipelineExecutionParams<'_> {
    fn virtual_agent_home(&self) -> PathBuf {
        self.config
            .virtual_agent_home
            .as_deref()
            .map(PathBuf::from)
            .unwrap_or_else(virtual_agent::Store::default_root)
    }
}

/// Verify `meshrix.policy.v2` + `meshrix.dispatch.v2` envelopes and execute
/// (or resume from durable checkpoints without re-executing completed stages)
/// the ordered stage pipeline.
pub async fn execute_or_resume_pipeline(
    params: PipelineExecutionParams<'_>,
) -> Result<PipelineLedgerRecord> {
    ensure_managed_root(params.data_dir)?;
    let now_ms = now_epoch_ms();

    let state = load_signature_policy_state(params.data_dir)?;
    let trust = EffectiveTrust::resolve(&state, &params.config.security)?;
    let (verified, _) = trust.verify_dispatch_envelope(
        params.signed_dispatch,
        params.data_dir,
        now_ms,
        DispatchTarget::Pipeline(params.config, params.signed_policy),
    )?;
    let policy = verified.policy;
    let dispatch = verified.core;
    let policy_digest = dispatch.policy_digest.clone();
    if !valid_lease_id(params.lease_id) || params.lease_seq == 0 {
        return Err(entry_error(
            "pipeline_lease_invalid",
            "A valid execution lease is required.",
        ));
    }

    let target_candidate_ref = dispatch
        .target_candidate_ref
        .as_deref()
        .filter(|candidate| valid_candidate_branch_ref(candidate))
        .ok_or_else(|| {
            entry_error(
                "endpoint_ref_disallowed",
                "Pipeline targetCandidateRef must match refs/heads/cand/<task-id>.",
            )
        })?;

    if let Some(payload) = &dispatch.parameters {
        super::defense::enforce(super::defense::evaluate_json(
            &params.config.security.command_defense,
            super::defense::DefenseContext::InboundCloud,
            payload,
        ))?;
    }
    // Fail closed on Virtual-Agent registry seal tampering before any local stage runs.
    #[cfg(feature = "local-agent-runtime")]
    let va_home = params.virtual_agent_home();
    #[cfg(feature = "local-agent-runtime")]
    if policy.sandbox_posture.verify_registry_seal {
        verify_virtual_agent_seal(&va_home)?;
    }

    let task_dir = pipeline_task_dir(params.data_dir, &dispatch.task_id);
    crate::private_fs::ensure_owned_dir(params.data_dir, &task_dir)?;
    let _owner = KernelFileLock::try_acquire(&task_dir, PIPELINE_LOCK_NAME)?.ok_or_else(|| {
        entry_error(
            "pipeline_busy",
            "Another worker already owns this pipeline execution.",
        )
    })?;

    let initial_git = inspect_worktree_git(params.worktree_dir)?;
    if !initial_git.clean {
        return Err(entry_error(
            "pipeline_worktree_dirty",
            "A clean pipeline worktree is required.",
        ));
    }
    let mut ledger = match load_pipeline_ledger(params.data_dir, &dispatch.task_id)? {
        Some(mut existing) => {
            if existing.policy_digest != policy_digest || existing.pipeline_id != policy.pipeline_id
            {
                return Err(entry_error(
                    "pipeline_policy_mismatch_on_resume",
                    "Existing pipeline ledger was bound to a different policyDigest or pipelineId.",
                ));
            }
            if existing.task_id != dispatch.task_id
                || existing.dispatch_id != dispatch.dispatch_id
                || existing.policy_id != dispatch.policy_id
                || existing.repository != dispatch.repository
                || existing.target_candidate_ref != target_candidate_ref
                || Path::new(&existing.worktree_dir) != params.worktree_dir
                || dispatch
                    .base_sha
                    .as_ref()
                    .is_some_and(|sha| Some(sha) != existing.base_sha.as_ref())
                || existing.current_head_sha.as_ref() != Some(&initial_git.head_sha)
                || existing.current_tree_sha.as_ref() != Some(&initial_git.tree_sha)
            {
                return Err(entry_error(
                    "pipeline_resume_mismatch",
                    "Dispatch or worktree differs from the checkpoint ledger.",
                ));
            }
            if params.lease_seq < existing.lease_seq
                || (params.lease_seq == existing.lease_seq && params.lease_id != existing.lease_id)
            {
                return Err(entry_error(
                    "pipeline_lease_invalid",
                    "Cannot resume under a stale or conflicting lease.",
                ));
            }
            existing.lease_id = params.lease_id.to_string();
            existing.lease_seq = params.lease_seq;
            existing.state = PipelineRunState::Running;
            existing.error_code = None;
            existing.error_detail = None;
            existing.updated_at_ms = now_epoch_ms();
            existing
        }
        None if dispatch
            .base_sha
            .as_ref()
            .is_some_and(|sha| sha != &initial_git.head_sha) =>
        {
            return Err(entry_error(
                "pipeline_resume_mismatch",
                "Worktree does not match dispatch baseSha.",
            ))
        }
        None => PipelineLedgerRecord {
            pipeline_id: policy.pipeline_id.clone(),
            task_id: dispatch.task_id.clone(),
            dispatch_id: dispatch.dispatch_id.clone(),
            policy_id: policy.policy_id.clone(),
            policy_digest: policy_digest.clone(),
            lease_id: params.lease_id.to_string(),
            lease_seq: params.lease_seq,
            state: PipelineRunState::Running,
            repository: dispatch.repository.clone(),
            target_candidate_ref: target_candidate_ref.to_owned(),
            worktree_dir: params.worktree_dir.display().to_string(),
            base_sha: Some(initial_git.head_sha.clone()),
            current_head_sha: Some(initial_git.head_sha),
            current_tree_sha: Some(initial_git.tree_sha),
            audited_head_sha: None,
            latest_audit_receipt_digest: None,
            approved_head_sha: None,
            latest_approval_receipt_digest: None,
            published_candidate_ref: None,
            published_head_sha: None,
            error_code: None,
            error_detail: None,
            stage_history: Vec::new(),
            applied_patch_ids: Vec::new(),
            updated_at_ms: now_epoch_ms(),
        },
    };
    save_pipeline_ledger(params.data_dir, &ledger)?;

    for stage in &policy.stages {
        if ledger.stage_succeeded_for_current_head(stage) {
            continue;
        }

        // Re-verify Virtual-Agent custody seal before EVERY local stage execution.
        #[cfg(feature = "local-agent-runtime")]
        if policy.sandbox_posture.verify_registry_seal
            || matches!(
                stage.kind,
                EndpointStageKind::Worker | EndpointStageKind::Verifier
            )
        {
            if let Err(err) = verify_virtual_agent_seal(&va_home) {
                return fail_stage(
                    params.data_dir,
                    &mut ledger,
                    stage,
                    EndpointStageExecutionState::Failed,
                    err,
                );
            }
        }

        let running_cp = EndpointStageCheckpoint {
            pipeline_id: ledger.pipeline_id.clone(),
            task_id: ledger.task_id.clone(),
            lease_id: ledger.lease_id.clone(),
            stage_seq: stage.stage_seq,
            stage_id: stage.stage_id.clone(),
            state: EndpointStageExecutionState::Running,
            base_sha: ledger.base_sha.clone(),
            head_sha: ledger.current_head_sha.clone(),
            tree_sha: ledger.current_tree_sha.clone(),
            audit_receipt_digest: ledger.latest_audit_receipt_digest.clone(),
            approval_receipt_digest: ledger.latest_approval_receipt_digest.clone(),
            recorded_at: now_epoch_ms(),
        };
        append_checkpoint(params.data_dir, &mut ledger, running_cp)?;

        let stage_res = match stage.kind {
            EndpointStageKind::Worker => {
                run_agent_stage(&params, &policy, &dispatch, stage, &mut ledger, false).await
            }
            EndpointStageKind::Verifier => {
                run_agent_stage(&params, &policy, &dispatch, stage, &mut ledger, true).await
            }
            EndpointStageKind::PrivacyGate => {
                run_privacy_gate_stage(&params, &dispatch, stage, &mut ledger).await
            }
            EndpointStageKind::ApprovalPublish => {
                run_approval_publish_stage(
                    &params,
                    &policy,
                    &dispatch,
                    stage,
                    target_candidate_ref,
                    &mut ledger,
                )
                .await
            }
        };

        if let Err(err) = stage_res {
            let terminal_cp_state = if is_blocked_stage_error_code(err.code()) {
                EndpointStageExecutionState::Blocked
            } else {
                EndpointStageExecutionState::Failed
            };
            return fail_stage(params.data_dir, &mut ledger, stage, terminal_cp_state, err);
        }

        let succeeded_cp = EndpointStageCheckpoint {
            pipeline_id: ledger.pipeline_id.clone(),
            task_id: ledger.task_id.clone(),
            lease_id: ledger.lease_id.clone(),
            stage_seq: stage.stage_seq,
            stage_id: stage.stage_id.clone(),
            state: EndpointStageExecutionState::Succeeded,
            base_sha: ledger.base_sha.clone(),
            head_sha: ledger.current_head_sha.clone(),
            tree_sha: ledger.current_tree_sha.clone(),
            audit_receipt_digest: ledger.latest_audit_receipt_digest.clone(),
            approval_receipt_digest: ledger.latest_approval_receipt_digest.clone(),
            recorded_at: now_epoch_ms(),
        };
        append_checkpoint(params.data_dir, &mut ledger, succeeded_cp)?;
    }

    ledger.state = PipelineRunState::Succeeded;
    ledger.updated_at_ms = now_epoch_ms();
    save_pipeline_ledger(params.data_dir, &ledger)?;
    Ok(ledger)
}

/// Canonical classification of stage error codes shared by the durable ledger
/// and host collaboration projections so both agree on blocked vs failed.
#[must_use]
pub fn is_blocked_stage_error_code(code: &str) -> bool {
    code.contains("blocked") || code.contains("missing_approval") || code.contains("denied")
}

fn fail_stage<T>(
    data_dir: &Path,
    ledger: &mut PipelineLedgerRecord,
    stage: &EndpointPolicyStage,
    cp_state: EndpointStageExecutionState,
    err: crate::error::EntryError,
) -> Result<T> {
    ledger.state = if cp_state == EndpointStageExecutionState::Blocked {
        PipelineRunState::Blocked
    } else {
        PipelineRunState::Failed
    };
    ledger.error_code = Some(err.code().to_owned());
    ledger.error_detail = Some(err.message().to_owned());
    let failed_cp = EndpointStageCheckpoint {
        pipeline_id: ledger.pipeline_id.clone(),
        task_id: ledger.task_id.clone(),
        lease_id: ledger.lease_id.clone(),
        stage_seq: stage.stage_seq,
        stage_id: stage.stage_id.clone(),
        state: cp_state,
        base_sha: ledger.base_sha.clone(),
        head_sha: ledger.current_head_sha.clone(),
        tree_sha: ledger.current_tree_sha.clone(),
        audit_receipt_digest: ledger.latest_audit_receipt_digest.clone(),
        approval_receipt_digest: ledger.latest_approval_receipt_digest.clone(),
        recorded_at: now_epoch_ms(),
    };
    if let Err(cp_err) = append_checkpoint(data_dir, ledger, failed_cp) {
        tracing::warn!(
            pipeline_id = %ledger.pipeline_id,
            stage_id = %stage.stage_id,
            code = %cp_err.code(),
            "failed to append failure stage checkpoint"
        );
    }
    Err(err)
}

async fn run_agent_stage(
    params: &PipelineExecutionParams<'_>,
    policy: &EndpointExecutionPolicyCoreV2,
    dispatch: &EndpointDispatchCoreV2,
    stage: &EndpointPolicyStage,
    ledger: &mut PipelineLedgerRecord,
    readonly: bool,
) -> Result<()> {
    if stage.allow_git_push {
        return Err(entry_error(
            "endpoint_policy_escalation_blocked",
            "Agent worker and verifier stages must never permit allowGitPush.",
        ));
    }
    let role_binding = stage.role_binding.as_deref().ok_or_else(|| {
        entry_error(
            "endpoint_policy_missing_role_binding",
            "Agent stage requires a non-empty roleBinding.",
        )
    })?;

    let pre_git = inspect_worktree_git(params.worktree_dir)?;
    if !pre_git.clean {
        return Err(entry_error(
            "pipeline_worktree_dirty",
            "Worktree must be clean before launching an Agent stage.",
        ));
    }
    if ledger.base_sha.is_none() {
        ledger.base_sha = Some(pre_git.head_sha.clone());
    }

    let prompt_text = build_stage_prompt(policy, dispatch, stage, ledger, readonly);

    let executor = params.agents.get(role_binding).ok_or_else(|| {
        entry_error(
            "virtual_agent_binding_unavailable",
            format!("Virtual-Agent roleBinding '{role_binding}' could not be resolved."),
        )
    })?;
    let stage_spool = pipeline_task_dir(params.data_dir, &dispatch.task_id)
        .join(format!("stage-{}-{}", stage.stage_seq, stage.stage_id));
    crate::private_fs::ensure_owned_dir(params.data_dir, &stage_spool)?;

    let sandbox_mode = if readonly {
        SandboxMode::ReadOnly
    } else {
        SandboxMode::WorkspaceWrite
    };
    let mut shielded: Vec<PathBuf> = params
        .config
        .security
        .shielded_read_paths
        .iter()
        .map(PathBuf::from)
        .collect();
    if let Some(ref va_home) = params.config.virtual_agent_home {
        shielded.push(PathBuf::from(va_home));
    }
    let active_ws_canon = std::fs::canonicalize(params.worktree_dir)
        .unwrap_or_else(|_| params.worktree_dir.to_path_buf());
    for ws in &params.config.workspaces {
        let ws_path = PathBuf::from(&ws.path);
        let ws_canon = std::fs::canonicalize(&ws_path).unwrap_or_else(|_| ws_path.clone());
        if ws_canon != active_ws_canon && !active_ws_canon.starts_with(&ws_canon) {
            shielded.push(ws_path);
        }
    }
    let mut sandbox_plan = SandboxPlan {
        overlay_work_dir: None,
        bound_read_roots: Vec::new(),
        data_dir: params.data_dir.to_path_buf(),
        spool_dir: stage_spool.clone(),
        writable_root: Some(params.worktree_dir.to_path_buf()),
        mode: sandbox_mode,
        allow_agent_session_dirs: true,
        shielded_read_paths: shielded,
        build_cache_dir: None,
    };

    let runner = sandbox_plan.runner(PathBuf::new())?;
    let result = async {
        sandbox_plan.provision(&runner, false)?;
        let work = sandbox_plan.scratch_work_dir();
        if inspect_worktree_git(&work)? != pre_git {
            return Err(entry_error(
                "pipeline_worktree_dirty",
                "LayerFS base differs from the checked worktree.",
            ));
        }
        let handlers = ExecutionHandlers {
            before_prompt: Box::new(|| Box::pin(async { Ok(()) })),
            on_progress: Box::new(|_, _| Box::pin(async { Ok(()) })),
            request_permission: Box::new(move |prompt: ExecutionPermissionPrompt| {
                Box::pin(async move {
                    if readonly {
                        Ok(ExecutionPermissionResolution::Cancelled)
                    } else {
                        Ok(select_sandbox_auto_option(&prompt.options))
                    }
                })
            }),
            security: AgentExecutionSecurity {
                defense: params.config.security.command_defense.clone(),
                sandbox_plan: Some(sandbox_plan),
                prompt_envelope: true,
                strip_credentials: policy.sandbox_posture.strip_credentials,
                verify_registry_seal: policy.sandbox_posture.verify_registry_seal,
                git_environment_scrub: policy.sandbox_posture.git_environment_scrub,
                allow_git_push: false,
                hook_rule_pack_id: stage.hook_rule_pack_id.clone(),
            },
        };

        let stage_exec_id = format!("{}:{}", dispatch.task_id, stage.stage_id);
        let execution = executor.start(
            &stage_exec_id,
            &prompt_text,
            None,
            None,
            Some(work.clone()),
            None,
            handlers,
        );
        let turn = execution.result.await.map_err(|_| {
            entry_error(
                "pipeline_stage_execution_lost",
                "Agent stage ended without returning an execution result.",
            )
        })??;

        if turn.stop_reason != "end_turn" {
            return Err(entry_error(
                "pipeline_stage_incomplete",
                format!(
                    "Stage '{}' ended with stopReason '{}'.",
                    stage.stage_id, turn.stop_reason
                ),
            ));
        }

        let post_git = inspect_worktree_git(&work)?;
        if !post_git.clean {
            return Err(entry_error(
                "pipeline_worktree_dirty",
                format!(
                    "Stage '{}' left uncommitted changes in the worktree.",
                    stage.stage_id
                ),
            ));
        }
        if readonly
            && (post_git.head_sha != pre_git.head_sha || post_git.tree_sha != pre_git.tree_sha)
        {
            return Err(entry_error(
                "pipeline_readonly_violation",
                "Readonly verifier stage mutated worktree HEAD or tree SHA.",
            ));
        }

        if post_git.head_sha != pre_git.head_sha {
            import_overlay_commit(params.worktree_dir, &work, &pre_git, &post_git)?;
        }
        Ok(post_git)
    }
    .await;
    super::gc::finish_runner(params.data_dir, &stage_spool, result.is_ok(), false)?;
    let post_git = result?;
    if ledger.current_head_sha.as_deref() != Some(post_git.head_sha.as_str()) {
        ledger.audited_head_sha = None;
        ledger.latest_audit_receipt_digest = None;
        ledger.approved_head_sha = None;
        ledger.latest_approval_receipt_digest = None;
    }
    ledger.current_head_sha = Some(post_git.head_sha);
    ledger.current_tree_sha = Some(post_git.tree_sha);
    Ok(())
}

/// Transfer a pinned local commit without exposing a remote, credentials or a push capability.
fn import_overlay_commit(
    source: &Path,
    work: &Path,
    base: &WorktreeGitSnapshot,
    head: &WorktreeGitSnapshot,
) -> Result<()> {
    let failure = || {
        entry_error(
            "pipeline_overlay_conflict",
            "Could not fast-forward the checked workspace to the isolated commit.",
        )
    };
    if !head.clean || !base.clean || inspect_worktree_git(source)? != *base {
        return Err(failure());
    }
    let git = |path: &Path| {
        let mut cmd = local_git();
        cmd.arg("-C").arg(path);
        cmd
    };
    let range = format!("{}..{}", base.head_sha, head.head_sha);
    let bundle = work.parent().ok_or_else(failure)?.join("candidate.bundle");
    if !git(work)
        .args([
            "merge-base",
            "--is-ancestor",
            &base.head_sha,
            &head.head_sha,
        ])
        .output()?
        .status
        .success()
        || !git(work)
            .args([
                "diff",
                "--quiet",
                &range,
                "--",
                ".claude",
                ".codex",
                ".cursor",
                ".gemini",
                ".opencode",
                ".ahe",
            ])
            .output()?
            .status
            .success()
        || !git(work)
            .args(["bundle", "create"])
            .arg(&bundle)
            .arg(format!("{}..HEAD", base.head_sha))
            .output()?
            .status
            .success()
        || !git(source)
            .args(["bundle", "unbundle"])
            .arg(&bundle)
            .output()?
            .status
            .success()
        || inspect_worktree_git(source)? != *base
        || !git(source)
            .args([
                "merge",
                "--ff-only",
                "--no-edit",
                "--no-overwrite-ignore",
                &head.head_sha,
            ])
            .output()?
            .status
            .success()
        || inspect_worktree_git(source)? != *head
    {
        return Err(failure());
    }
    Ok(())
}

fn build_stage_prompt(
    policy: &EndpointExecutionPolicyCoreV2,
    dispatch: &EndpointDispatchCoreV2,
    stage: &EndpointPolicyStage,
    ledger: &PipelineLedgerRecord,
    readonly: bool,
) -> String {
    let custom_prompt = dispatch
        .parameters
        .as_ref()
        .and_then(|p| p.get("prompt"))
        .and_then(Value::as_str)
        .unwrap_or("Execute assigned pipeline stage.");
    let context = json!({
        "pipelineId": policy.pipeline_id,
        "policyId": policy.policy_id,
        "taskId": dispatch.task_id,
        "stageSeq": stage.stage_seq,
        "stageId": stage.stage_id,
        "kind": stage.kind.as_str(),
        "readonly": readonly,
        "allowGitPush": false,
        "baseSha": ledger.base_sha,
        "headSha": ledger.current_head_sha,
        "targetCandidateRef": ledger.target_candidate_ref,
    });
    if readonly {
        format!(
            "Read-only verification stage. Inspect HEAD without modifying files, creating commits, or pushing.\nStage metadata:\n{context}\n\nTask:\n{custom_prompt}"
        )
    } else {
        format!(
            "Isolated worker stage. Commit changes locally inside the bound worktree and leave `git status` clean. Never run `git push`.\nStage metadata:\n{context}\n\nTask:\n{custom_prompt}"
        )
    }
}

async fn invoke_gate_helper(
    policy: &super::defense::CommandDefensePolicy,
    executable: &str,
    args: &[String],
    extra_env: &BTreeMap<String, String>,
    gate_env: &[(&str, &str)],
    timeout_secs: Option<u64>,
    error_prefix: &str,
) -> Result<Value> {
    super::defense::check_launch(policy, executable, args)?;
    let mut cmd = tokio::process::Command::new(executable);
    #[cfg(windows)]
    cmd.creation_flags(0x0800_0000);
    cmd.env_clear();
    for key in ["PATH", "HOME", "TMPDIR", "SystemRoot", "WINDIR", "PATHEXT"] {
        if let Some(val) = std::env::var_os(key) {
            cmd.env(key, val);
        }
    }
    cmd.args(args)
        .envs(extra_env)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    for &(k, v) in gate_env {
        cmd.env(k, v);
    }

    let mut child = cmd.spawn().map_err(|e| {
        entry_error(
            format!("{error_prefix}_spawn_failed"),
            "Could not launch configured local gate helper command.",
        )
        .caused_by(e)
    })?;

    let read_fut = async {
        let mut stdout = Vec::new();
        let Some(child_stdout) = child.stdout.take() else {
            return Err(std::io::Error::other("gate helper stdout pipe unavailable"));
        };
        child_stdout
            .take(MAX_REPLY_BYTES + 1)
            .read_to_end(&mut stdout)
            .await?;
        if stdout.len() as u64 > MAX_REPLY_BYTES {
            return Ok(None);
        }
        let status = child.wait().await?;
        Ok::<_, std::io::Error>(Some((status.success(), stdout)))
    };

    let outcome = match timeout_secs {
        Some(secs) => tokio::time::timeout(Duration::from_secs(secs), read_fut)
            .await
            .map_err(|_| {
                entry_error(
                    format!("{error_prefix}_timed_out"),
                    "Configured local gate helper exceeded its timeout.",
                )
            })?,
        None => read_fut.await,
    }
    .map_err(|e| {
        entry_error(
            format!("{error_prefix}_io_failed"),
            "Failed reading local gate helper output.",
        )
        .caused_by(e)
    })?;

    let Some((success, stdout)) = outcome else {
        return Err(entry_error(
            format!("{error_prefix}_reply_too_large"),
            "Local gate helper output exceeded the 64 KiB envelope bound.",
        ));
    };
    if !success {
        return Err(entry_error(
            format!("{error_prefix}_rejected"),
            "Local gate helper exited nonzero.",
        ));
    }
    serde_json::from_slice::<Value>(&stdout).map_err(|e| {
        entry_error(
            format!("{error_prefix}_invalid_json"),
            "Local gate helper stdout was not valid JSON.",
        )
        .caused_by(e)
    })
}

async fn run_privacy_gate_stage(
    params: &PipelineExecutionParams<'_>,
    dispatch: &EndpointDispatchCoreV2,
    stage: &EndpointPolicyStage,
    ledger: &mut PipelineLedgerRecord,
) -> Result<()> {
    if stage.allow_git_push {
        return Err(entry_error(
            "endpoint_policy_escalation_blocked",
            "privacy-gate stage must never permit allowGitPush.",
        ));
    }
    let settings: &PrivacyGateSettings = &params.config.privacy_gate;
    if !settings.enabled {
        return Err(entry_error(
            "privacy_gate_disabled",
            "Policy requires a privacy-gate stage, but privacyGate is not enabled on this device.",
        ));
    }
    let executable = settings.command.as_deref().ok_or_else(|| {
        entry_error(
            "privacy_gate_unconfigured",
            "privacyGate command path is not configured.",
        )
    })?;
    if settings.trusted_keys.is_empty() {
        return Err(entry_error(
            "privacy_gate_untrusted",
            "privacyGate requires at least one pinned ML-DSA-87 audit receipt verifying key.",
        ));
    }

    let snap = inspect_worktree_git(params.worktree_dir)?;
    if !snap.clean {
        return Err(entry_error(
            "pipeline_worktree_dirty",
            "Refusing to run privacy-gate on a dirty worktree.",
        ));
    }
    ledger.current_head_sha = Some(snap.head_sha.clone());
    ledger.current_tree_sha = Some(snap.tree_sha.clone());
    let base_sha = ledger
        .base_sha
        .clone()
        .unwrap_or_else(|| snap.head_sha.clone());
    let repo_dir_str = params.worktree_dir.to_string_lossy().into_owned();

    let receipt_envelope = invoke_gate_helper(
        &params.config.security.command_defense,
        executable,
        &settings.args,
        &settings.env,
        &[
            ("MESHRIX_GATE_REPO_DIR", &repo_dir_str),
            ("MESHRIX_GATE_TASK_ID", &dispatch.task_id),
            ("MESHRIX_GATE_PIPELINE_ID", &ledger.pipeline_id),
            ("MESHRIX_GATE_BASE_SHA", &base_sha),
            ("MESHRIX_GATE_HEAD_SHA", &snap.head_sha),
            ("MESHRIX_GATE_TREE_SHA", &snap.tree_sha),
        ],
        settings.timeout_secs,
        "privacy_gate",
    )
    .await?;

    let mut opts = VerifyEnvelopeOptions::new(&settings.signing_domain, |alg, kid| {
        resolve_pinned_key_from_slice(&settings.trusted_keys, alg, kid)
    });
    opts.max_serialized_bytes = ENVELOPE_MAX_SERIALIZED_BYTES;
    let verified = verify_envelope(&receipt_envelope, &opts)?;

    let verdict = verified
        .core
        .get("verdict")
        .or_else(|| verified.core.get("status"))
        .and_then(Value::as_str)
        .unwrap_or("");
    if !matches!(verdict, "pass" | "passed" | "approved" | "clean") {
        return Err(entry_error(
            "privacy_gate_rejected",
            format!("Signed audit receipt verdict '{verdict}' did not pass."),
        ));
    }

    let receipt_head = verified
        .core
        .get("headSha")
        .or_else(|| verified.core.get("commitSha"))
        .and_then(Value::as_str)
        .ok_or_else(|| {
            entry_error(
                "privacy_gate_receipt_unbound",
                "Signed audit receipt must commit to headSha.",
            )
        })?;
    if receipt_head != snap.head_sha {
        return Err(entry_error(
            "privacy_gate_head_mismatch",
            "Signed audit receipt headSha does not match worktree HEAD.",
        ));
    }
    if let Some(receipt_tree) = verified.core.get("treeSha").and_then(Value::as_str) {
        if receipt_tree != snap.tree_sha {
            return Err(entry_error(
                "privacy_gate_tree_mismatch",
                "Signed audit receipt treeSha does not match worktree HEAD tree.",
            ));
        }
    }
    if let Some(receipt_task) = verified.core.get("taskId").and_then(Value::as_str) {
        if receipt_task != dispatch.task_id {
            return Err(entry_error(
                "privacy_gate_task_mismatch",
                "Signed audit receipt taskId does not match pipeline taskId.",
            ));
        }
    }
    if let Some(exp) = verified.core.get("expiresAt").and_then(Value::as_i64) {
        if now_epoch_ms() > exp {
            return Err(entry_error(
                "privacy_gate_receipt_expired",
                "Signed audit receipt has expired.",
            ));
        }
    }

    let jcs_full = jcs_canonicalize(&receipt_envelope)?;
    let receipt_digest = format!("sha256:{}", sha256_hex(jcs_full.as_bytes()));
    ledger.audited_head_sha = Some(snap.head_sha);
    ledger.latest_audit_receipt_digest = Some(receipt_digest);
    Ok(())
}

async fn run_approval_publish_stage(
    params: &PipelineExecutionParams<'_>,
    policy: &EndpointExecutionPolicyCoreV2,
    dispatch: &EndpointDispatchCoreV2,
    stage: &EndpointPolicyStage,
    target_candidate_ref: &str,
    ledger: &mut PipelineLedgerRecord,
) -> Result<()> {
    if !stage.allow_git_push || stage.requires_audit_receipt != Some(true) {
        return Err(entry_error(
            "approval_publish_policy_invalid",
            "approval-publish stage requires allowGitPush=true and requiresAuditReceipt=true.",
        ));
    }
    if !valid_candidate_branch_ref(target_candidate_ref) {
        return Err(entry_error(
            "endpoint_ref_disallowed",
            "Candidate publication is restricted strictly to refs/heads/cand/<task-id>.",
        ));
    }

    // Re-check repositoryScope before touching git push.
    check_dispatch_against_policy(policy, &ledger.policy_digest, dispatch)?;

    let snap = inspect_worktree_git(params.worktree_dir)?;
    if !snap.clean {
        return Err(entry_error(
            "pipeline_worktree_dirty",
            "Refusing to publish candidate ref from a dirty worktree.",
        ));
    }
    ledger.current_head_sha = Some(snap.head_sha.clone());
    ledger.current_tree_sha = Some(snap.tree_sha.clone());

    let Some(audit_digest) = ledger.latest_audit_receipt_digest.clone() else {
        return Err(entry_error(
            "approval_publish_missing_audit_receipt",
            "Candidate publication requires a passing privacy-gate audit receipt for the exact current HEAD commit.",
        ));
    };
    if ledger.audited_head_sha.as_deref() != Some(snap.head_sha.as_str()) {
        return Err(entry_error(
            "approval_publish_missing_audit_receipt",
            "Candidate publication requires a passing privacy-gate audit receipt for the exact current HEAD commit.",
        ));
    }

    let settings: &ApprovalGateSettings = &params.config.approval_gate;
    if !settings.enabled || settings.trusted_keys.is_empty() {
        return Err(entry_error(
            "approval_publish_unconfigured",
            "approvalGate must be enabled with pinned ML-DSA-87 trust keys before candidate push.",
        ));
    }

    let approval_envelope: Value = if let Some(explicit) = params.explicit_approval_envelope {
        explicit.clone()
    } else if let Some(record) = params.mailbox.find_approval_for_commit(
        &dispatch.task_id,
        &snap.head_sha,
        target_candidate_ref,
    )? {
        record.payload
    } else if let Some(ref executable) = settings.command {
        let repo_dir_str = params.worktree_dir.to_string_lossy().into_owned();
        invoke_gate_helper(
            &params.config.security.command_defense,
            executable,
            &settings.args,
            &settings.env,
            &[
                ("MESHRIX_APPROVAL_REPO_DIR", &repo_dir_str),
                ("MESHRIX_APPROVAL_TASK_ID", &dispatch.task_id),
                ("MESHRIX_APPROVAL_PIPELINE_ID", &ledger.pipeline_id),
                ("MESHRIX_APPROVAL_HEAD_SHA", &snap.head_sha),
                ("MESHRIX_APPROVAL_TREE_SHA", &snap.tree_sha),
                ("MESHRIX_APPROVAL_TARGET_REF", target_candidate_ref),
                ("MESHRIX_APPROVAL_AUDIT_DIGEST", &audit_digest),
            ],
            settings.timeout_secs,
            "approval_gate",
        )
        .await?
    } else {
        return Err(entry_error(
            "approval_publish_missing_approval",
            "No signed approvalConclusion envelope is present for this candidate commit.",
        ));
    };

    let mut opts = VerifyEnvelopeOptions::new(&settings.signing_domain, |alg, kid| {
        resolve_pinned_key_from_slice(&settings.trusted_keys, alg, kid)
    });
    opts.max_serialized_bytes = ENVELOPE_MAX_SERIALIZED_BYTES;
    let verified = verify_envelope(&approval_envelope, &opts)?;

    let decision = verified
        .core
        .get("decision")
        .and_then(Value::as_str)
        .unwrap_or("");
    if decision != "approved" {
        return Err(entry_error(
            "approval_publish_denied",
            format!("Approval conclusion decision '{decision}' is not approved."),
        ));
    }
    if verified.core.get("force").and_then(Value::as_bool) == Some(true) {
        return Err(entry_error(
            "approval_publish_force_forbidden",
            "Force-pushing candidate branches is forbidden by protocol.",
        ));
    }
    if verified.core.get("taskId").and_then(Value::as_str) != Some(dispatch.task_id.as_str()) {
        return Err(entry_error(
            "approval_publish_task_mismatch",
            "Approval conclusion taskId does not match pipeline taskId.",
        ));
    }
    if verified.core.get("headSha").and_then(Value::as_str) != Some(snap.head_sha.as_str()) {
        return Err(entry_error(
            "approval_publish_head_mismatch",
            "Approval conclusion headSha does not match current worktree HEAD.",
        ));
    }
    if verified.core.get("targetRef").and_then(Value::as_str) != Some(target_candidate_ref) {
        return Err(entry_error(
            "approval_publish_ref_mismatch",
            "Approval conclusion targetRef does not match targetCandidateRef.",
        ));
    }
    if let Some(bound_audit) = verified
        .core
        .get("auditReceiptDigest")
        .and_then(Value::as_str)
    {
        if bound_audit != audit_digest {
            return Err(entry_error(
                "approval_publish_audit_digest_mismatch",
                "Approval conclusion auditReceiptDigest does not match the privacy-gate receipt.",
            ));
        }
    }
    if let Some(exp) = verified.core.get("expiresAt").and_then(Value::as_i64) {
        if now_epoch_ms() > exp {
            return Err(entry_error(
                "approval_publish_expired",
                "Approval conclusion envelope has expired.",
            ));
        }
    }

    let jcs_approval = jcs_canonicalize(&approval_envelope)?;
    let approval_digest = format!("sha256:{}", sha256_hex(jcs_approval.as_bytes()));

    // Non-force (`force: false`, no `+` prefix) push to `refs/heads/cand/<task-id>` ONLY.
    let refspec = format!("{}:{target_candidate_ref}", snap.head_sha);
    let mut push_cmd = local_git();
    push_cmd
        .env("GIT_ALLOW_PROTOCOL", "https:ssh:file")
        .arg("-C")
        .arg(params.worktree_dir)
        .args([
            "push",
            "--no-verify",
            "--porcelain",
            "--atomic",
            "origin",
            &refspec,
        ]);
    let push_out = push_cmd.output().map_err(|e| {
        entry_error("approval_publish_push_failed", "Failed invoking git push.").caused_by(e)
    })?;
    if !push_out.status.success() {
        return Err(entry_error(
            "approval_publish_push_failed",
            "Non-force git push to candidate ref failed (fast-forward required).",
        ));
    }

    ledger.approved_head_sha = Some(snap.head_sha.clone());
    ledger.latest_approval_receipt_digest = Some(approval_digest);
    ledger.published_candidate_ref = Some(target_candidate_ref.to_string());
    ledger.published_head_sha = Some(snap.head_sha);
    Ok(())
}
