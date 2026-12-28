//! Focused execution and seal-verification bridge over `virtual-agent` (`0.2.0`),
//! `agents-with-profiles` (`0.3.0`), and `ahe` (`0.2.0`).

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::{Arc, Mutex};

use a4aa::hooks::runtime::Decision as AheDecision;
use a4aa_dialects as _;
use ahe::eval::{run_program as run_ahe_program, State as AheState};
use ahe::model::{Expr as AheExpr, Handler as AheHandler, Program as AheProgram, Step as AheStep};
use ahe::HookEvent;
use futures_util::future::LocalBoxFuture;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::{mpsc, oneshot};
use virtual_agent::serve::{resolve_virtual_chain_at, ResolvedCandidate, Selector};

use crate::agent::execution::{
    prompt_envelope_text, AgentDirectory, AgentExecutionSecurity, AgentExecutionSummary,
    AgentExecutor, Execution, ExecutionHandlers, ExecutionPermissionContent,
    ExecutionPermissionLocation, ExecutionPermissionOption, ExecutionPermissionPrompt,
    ExecutionPermissionResolution, ExecutionPermissionToolCall, ExecutionProgressKind,
    ExecutionResult, VirtualCustodyReceipt,
};
use crate::error::{entry_error, Result};
use crate::sandbox::SandboxMode;

/// Environment variables stripped from every sandboxed `Virtual-Agent` child process
/// (`stripCredentials: true` hard anti-pollution boundary).
const STRIPPED_CREDENTIAL_ENV_VARS: &[&str] = &[
    "MESHRIX_DEVICE_CREDENTIAL",
    "MESHRIX_MANAGED_ENROLLMENT_TOKEN",
    "MESHRIX_CUSTODY_SECRET",
    "MESHRIX_ENTRY_DATA_DIR",
    "VIRTUAL_AGENT_HOME",
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "GITLAB_TOKEN",
    "GIT_ASKPASS",
    "SSH_ASKPASS",
    "SSH_AUTH_SOCK",
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "GOOGLE_APPLICATION_CREDENTIALS",
    "NPM_TOKEN",
    "CARGO_REGISTRY_TOKEN",
];

fn is_stripped_credential_env_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    STRIPPED_CREDENTIAL_ENV_VARS
        .iter()
        .any(|forbidden| upper == *forbidden)
        || upper.starts_with("MESHRIX_PUBLICATION_")
        || upper.starts_with("MESHRIX_CREDENTIAL")
}

/// Safe baseline host environment keys permitted when converting `InheritAll`
/// into an explicit credential-stripped `Sanitized` policy.
const SAFE_HOST_INHERIT_KEYS: &[&str] = &[
    "PATH",
    "PATHEXT",
    "HOME",
    "USER",
    "LOGNAME",
    "USERNAME",
    "USERPROFILE",
    "SYSTEMROOT",
    "SystemRoot",
    "WINDIR",
    "windir",
    "SystemDrive",
    "ComSpec",
    "COMSPEC",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TERM",
    "NO_COLOR",
    "TMPDIR",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "no_proxy",
    "NODE_USE_ENV_PROXY",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "XDG_CACHE_HOME",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_STATE_HOME",
];

fn fnv1a_64_hex(bytes: &[u8]) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2235;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{h:016x}")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SealHealthState {
    Verified,
    Mismatch,
    Unsealed,
    NotInitialized,
    Corrupt,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VirtualAgentSealHealth {
    pub state: SealHealthState,
    pub hash: String,
    pub op: Option<String>,
    pub ts_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VirtualBindingSummary {
    pub name: String,
    pub primary_profile: String,
    pub fallbacks: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VirtualProfileSummary {
    pub id: String,
    pub agent: String,
    pub model: Option<String>,
    pub effort: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VirtualAgentCustodySummary {
    pub va_home: PathBuf,
    pub seal_state: SealHealthState,
    pub seal_hash: Option<String>,
    pub last_op: Option<String>,
    pub sealed_at_ms: Option<u64>,
    pub agent_count: usize,
    pub profile_count: usize,
    pub binding_count: usize,
    pub bindings: Vec<VirtualBindingSummary>,
    pub profiles: Vec<VirtualProfileSummary>,
}

// VirtualCustodyReceipt is defined in crate::agent::execution and re-exported.

/// Strictly verify `Virtual-Agent`'s `registry.seal.json` and `baseline.json`
/// before any stage or managed Agent execution.
///
/// Fails closed if the store is missing, unsealed, corrupt, or modified outside
/// sanctioned `va` writes. On tamper detection, triggers `virtual_agent::Store::load()`
/// so `va` archives the `integrity-violation` snapshot and rolls back to the
/// last sealed state on disk, while still refusing the current execution!
pub fn verify_virtual_agent_seal(va_home: &Path) -> Result<VirtualAgentSealHealth> {
    let reg_path = va_home.join("registry.json");
    let seal_path = va_home.join("registry.seal.json");
    let sealed_copy_path = va_home.join("registry.sealed.json");
    let baseline_path = va_home.join("baseline.json");

    if std::fs::symlink_metadata(&reg_path)
        .map(|m| m.file_type().is_symlink() || !m.is_file())
        .unwrap_or(true)
    {
        return Err(entry_error(
            "virtual_agent_store_missing",
            "Virtual-Agent registry.json is absent or unsafe.",
        ));
    }
    if std::fs::symlink_metadata(&seal_path)
        .map(|m| m.file_type().is_symlink() || !m.is_file())
        .unwrap_or(true)
    {
        return Err(entry_error(
            "virtual_agent_seal_missing",
            "Virtual-Agent registry.seal.json is absent; refusing unsealed execution.",
        ));
    }

    let seal_raw = std::fs::read_to_string(&seal_path).map_err(|e| {
        entry_error(
            "virtual_agent_seal_corrupt",
            "Could not read Virtual-Agent registry.seal.json.",
        )
        .caused_by(e)
    })?;
    let meta: Value = serde_json::from_str(&seal_raw).map_err(|e| {
        entry_error(
            "virtual_agent_seal_corrupt",
            "Virtual-Agent registry.seal.json is malformed JSON.",
        )
        .caused_by(e)
    })?;
    let sealed_hash = meta
        .get("hash")
        .and_then(Value::as_str)
        .filter(|h| h.len() == 16 && h.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or_else(|| {
            entry_error(
                "virtual_agent_seal_corrupt",
                "Virtual-Agent registry.seal.json carries an invalid FNV-1a hash.",
            )
        })?;

    let live_bytes = std::fs::read(&reg_path).map_err(|e| {
        entry_error(
            "virtual_agent_store_error",
            "Could not read Virtual-Agent registry.json.",
        )
        .caused_by(e)
    })?;
    let sealed_copy_ok = std::fs::read(&sealed_copy_path)
        .map(|copy| fnv1a_64_hex(&copy) == sealed_hash)
        .unwrap_or(false);

    let baseline_ok = match meta.get("baseline_hash") {
        None => true,
        Some(Value::Null) => !baseline_path.exists(),
        Some(Value::String(want)) => std::fs::read(&baseline_path)
            .map(|b| &fnv1a_64_hex(&b) == want)
            .unwrap_or(false),
        Some(_) => false,
    };

    if !sealed_copy_ok || fnv1a_64_hex(&live_bytes) != sealed_hash || !baseline_ok {
        // Trigger Virtual-Agent's own integrity-violation snapshot + rollback if possible,
        // then fail closed immediately for this execution!
        if let Ok(Some(store)) = virtual_agent::Store::open_if_present(va_home) {
            if let Err(err) = store.load() {
                tracing::warn!(%err, "Virtual-Agent store integrity check failed during seal mismatch rollback");
            }
        }
        return Err(entry_error(
            "virtual_agent_seal_mismatch",
            "Virtual-Agent registry seal mismatch detected (integrity-violation); refusing execution.",
        ));
    }

    Ok(VirtualAgentSealHealth {
        state: SealHealthState::Verified,
        hash: sealed_hash.to_string(),
        op: meta.get("op").and_then(Value::as_str).map(str::to_string),
        ts_ms: meta.get("ts_ms").and_then(Value::as_u64),
    })
}

/// Purely read-only inspection of a `Virtual-Agent` custody home for the UI & status
/// views. Never creates directories, writes files, or triggers automatic rollbacks.
pub fn inspect_virtual_agent_custody(va_home: &Path) -> VirtualAgentCustodySummary {
    let reg_path = va_home.join("registry.json");
    let seal_path = va_home.join("registry.seal.json");
    let sealed_copy_path = va_home.join("registry.sealed.json");
    let baseline_path = va_home.join("baseline.json");

    if !reg_path.is_file() {
        return VirtualAgentCustodySummary {
            va_home: va_home.to_path_buf(),
            seal_state: SealHealthState::NotInitialized,
            seal_hash: None,
            last_op: None,
            sealed_at_ms: None,
            agent_count: 0,
            profile_count: 0,
            binding_count: 0,
            bindings: Vec::new(),
            profiles: Vec::new(),
        };
    }

    let (mut seal_state, mut seal_hash, mut last_op, mut sealed_at_ms) = if !seal_path.is_file() {
        (SealHealthState::Unsealed, None, None, None)
    } else {
        match std::fs::read_to_string(&seal_path)
            .ok()
            .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        {
            None => (SealHealthState::Corrupt, None, None, None),
            Some(meta) => {
                let hash = meta
                    .get("hash")
                    .and_then(Value::as_str)
                    .filter(|h| h.len() == 16 && h.bytes().all(|b| b.is_ascii_hexdigit()))
                    .map(str::to_string);
                let op = meta.get("op").and_then(Value::as_str).map(str::to_string);
                let ts = meta.get("ts_ms").and_then(Value::as_u64);
                match &hash {
                    None => (SealHealthState::Corrupt, None, op, ts),
                    Some(want) => {
                        let live_ok = std::fs::read(&reg_path)
                            .map(|b| &fnv1a_64_hex(&b) == want)
                            .unwrap_or(false);
                        let copy_ok = std::fs::read(&sealed_copy_path)
                            .map(|b| &fnv1a_64_hex(&b) == want)
                            .unwrap_or(false);
                        let baseline_ok = match meta.get("baseline_hash") {
                            None => true,
                            Some(Value::Null) => !baseline_path.exists(),
                            Some(Value::String(bh)) => std::fs::read(&baseline_path)
                                .map(|b| &fnv1a_64_hex(&b) == bh)
                                .unwrap_or(false),
                            Some(_) => false,
                        };
                        let st = if live_ok && copy_ok && baseline_ok {
                            SealHealthState::Verified
                        } else {
                            SealHealthState::Mismatch
                        };
                        (st, hash, op, ts)
                    }
                }
            }
        }
    };

    let doc_opt = std::fs::read_to_string(&reg_path)
        .ok()
        .and_then(|raw| serde_json::from_str::<awp::RegistryDocument>(&raw).ok());
    let Some(doc) = doc_opt else {
        seal_state = SealHealthState::Corrupt;
        seal_hash = None;
        last_op = None;
        sealed_at_ms = None;
        return VirtualAgentCustodySummary {
            va_home: va_home.to_path_buf(),
            seal_state,
            seal_hash,
            last_op,
            sealed_at_ms,
            agent_count: 0,
            profile_count: 0,
            binding_count: 0,
            bindings: Vec::new(),
            profiles: Vec::new(),
        };
    };

    let bindings = doc
        .bindings
        .iter()
        .map(|(name, binding)| VirtualBindingSummary {
            name: name.clone(),
            primary_profile: binding.profile().to_string(),
            fallbacks: binding
                .fallbacks()
                .iter()
                .map(|f| f.profile().to_string())
                .collect(),
        })
        .collect();
    let profiles = doc
        .profiles
        .iter()
        .map(|(id, patch)| VirtualProfileSummary {
            id: id.clone(),
            agent: patch.agent.clone().unwrap_or_default(),
            model: patch.model.clone(),
            effort: patch.effort.clone(),
        })
        .collect();

    VirtualAgentCustodySummary {
        va_home: va_home.to_path_buf(),
        seal_state,
        seal_hash,
        last_op,
        sealed_at_ms,
        agent_count: doc.agents.len(),
        profile_count: doc.profiles.len(),
        binding_count: doc.bindings.len(),
        bindings,
        profiles,
    }
}

/// Build an `AHE 0.2.0` lifecycle hook program enforcing stage anti-escalation
/// rules (`!allow_git_push` and named `hookRulePackId` presets).
pub fn build_stage_hook_program(
    allow_git_push: bool,
    hook_rule_pack_id: Option<&str>,
) -> AheProgram {
    let mut steps = Vec::new();
    if !allow_git_push {
        steps.push(AheStep::When {
            cond: AheExpr::Matches {
                re: r"(?i)\bgit\b[^\n;&|]*\b(push|remote\s+(add|set-url))\b".to_string(),
                on: Box::new(AheExpr::Payload {
                    path: "command_text".to_string(),
                }),
            },
            then: vec![AheStep::Block {
                reason: "Stage policy forbids git push or remote URL mutation.".into(),
            }],
        });
    }
    if let Some(pack) = hook_rule_pack_id {
        if pack.contains("readonly") {
            steps.push(AheStep::When {
                cond: AheExpr::Matches {
                    re: r"(?i)\bgit\b[^\n;&|]*\b(commit|checkout|reset|clean|apply|am|merge|rebase|cherry-pick)\b"
                        .to_string(),
                    on: Box::new(AheExpr::Payload {
                        path: "command_text".to_string(),
                    }),
                },
                then: vec![AheStep::Block {
                    reason: "Readonly verifier hook pack forbids repository mutation.".into(),
                }],
            });
        }
        if pack.contains("no-network-push") || pack.contains("no-git-push") {
            steps.push(AheStep::When {
                cond: AheExpr::Matches {
                    re: r"(?i)\b(gh\s+(pr|release)|curl\b[^\n]*(-X|--request)\s*(POST|PUT|PATCH|DELETE))\b"
                        .to_string(),
                    on: Box::new(AheExpr::Payload {
                        path: "command_text".to_string(),
                    }),
                },
                then: vec![AheStep::Block {
                    reason: "Hook rule pack forbids outbound publication calls.".into(),
                }],
            });
        }
    }
    AheProgram {
        name: hook_rule_pack_id
            .unwrap_or("meshrix-stage-guard")
            .to_string(),
        handlers: if steps.is_empty() {
            Vec::new()
        } else {
            vec![AheHandler {
                on: HookEvent::PreToolUse,
                matcher: None,
                steps,
            }]
        },
    }
}

/// Evaluate a pending tool permission prompt against the stage's `AHE` program.
/// Returns `Some(reason)` when blocked by `AHE`, or `None` when allowed to proceed.
pub fn evaluate_tool_hook(
    program: &AheProgram,
    prompt: &ExecutionPermissionPrompt,
) -> Option<String> {
    if program.handlers.is_empty() {
        return None;
    }
    let mut text_parts = vec![prompt.tool_call.title.clone()];
    if let Some(name) = &prompt.tool_call.name {
        text_parts.push(name.clone());
    }
    for c in &prompt.tool_call.content {
        if let Some(t) = &c.text {
            text_parts.push(t.clone());
        }
    }
    if let Some(raw) = &prompt.tool_call.raw_input {
        text_parts.push(raw.to_string());
    }
    let payload = json!({
        "tool_name": prompt.tool_call.name.clone().unwrap_or_else(|| prompt.tool_call.title.clone()),
        "command_text": text_parts.join("\n"),
        "raw_input": prompt.tool_call.raw_input,
    });
    let compiled = program.compile();
    let mut state = AheState::default();
    let rsp = run_ahe_program(&compiled, HookEvent::PreToolUse, &payload, &mut state);
    if rsp.decision == AheDecision::Block {
        Some(
            rsp.reasons
                .into_iter()
                .next()
                .unwrap_or_else(|| "Blocked by AHE stage hook rule pack.".to_string()),
        )
    } else {
        None
    }
}

// prompt_envelope_text is defined in crate::agent::execution and re-exported.

fn harden_turn_prompt(
    raw_prompt: &str,
    agent: &awp::VirtualAgent,
    security: &AgentExecutionSecurity,
) -> String {
    if security.prompt_envelope {
        return prompt_envelope_text(raw_prompt);
    }
    let uses_arg_channel = matches!(
        &agent.spec().lane,
        a4aa::LaneSpec::Cli(cli) if cli.prompt_channel != a4aa::PromptChannel::Stdin
    );
    if uses_arg_channel && raw_prompt.trim_start().starts_with('-') {
        return format!(" {raw_prompt}");
    }
    raw_prompt.to_string()
}

fn insert_argv_end_of_options(args: &mut Vec<String>) {
    if args.iter().any(|a| a == "--") {
        return;
    }
    if let Some(pos) = args.iter().position(|a| a.contains("{prompt}")) {
        args.insert(pos, "--".to_string());
    }
}

fn harden_cli_argv(spec: &mut a4aa::AgentSpec) {
    let a4aa::LaneSpec::Cli(cli) = &mut spec.lane else {
        return;
    };
    if cli.prompt_channel == a4aa::PromptChannel::Stdin {
        return;
    }
    insert_argv_end_of_options(&mut spec.command.args);
    insert_argv_end_of_options(&mut cli.args);
    insert_argv_end_of_options(&mut cli.resume_args);
    if !cli.resume_spawn_args.is_empty() {
        insert_argv_end_of_options(&mut cli.resume_spawn_args);
    }
}

fn harden_serve_config(spec: &mut a4aa::AgentSpec, mode: SandboxMode) {
    if !matches!(&spec.lane, a4aa::LaneSpec::Serve { .. }) {
        return;
    }
    let existing = match &spec.command.env {
        a4aa::EnvPolicy::Sanitized { set, .. } | a4aa::EnvPolicy::InheritAll { set } => {
            match set.get("OPENCODE_CONFIG_CONTENT") {
                Some(a4aa::EnvValue::Literal(raw)) => serde_json::from_str::<Value>(raw).ok(),
                _ => None,
            }
        }
    };
    let mut doc = match existing {
        Some(Value::Object(map)) => map,
        _ => serde_json::Map::new(),
    };
    let perm_entry = doc
        .entry("permission".to_string())
        .or_insert_with(|| json!({}));
    if !perm_entry.is_object() {
        *perm_entry = json!({});
    }
    if let Some(perm_obj) = perm_entry.as_object_mut() {
        perm_obj.insert("external_directory".to_string(), json!("deny"));
        perm_obj.insert("doom_loop".to_string(), json!("deny"));
        if mode == SandboxMode::ReadOnly {
            perm_obj.insert("edit".to_string(), json!("deny"));
            perm_obj.insert("bash".to_string(), json!("deny"));
            perm_obj.insert("webfetch".to_string(), json!("deny"));
        }
    }
    if mode == SandboxMode::ReadOnly {
        doc.insert(
            "tools".to_string(),
            json!({
                "write": false,
                "edit": false,
                "patch": false,
                "bash": false,
                "webfetch": false,
                "websearch": false,
                "task": false,
                "skill": false,
                "question": false
            }),
        );
    }
    if let Ok(serialized) = serde_json::to_string(&Value::Object(doc)) {
        let set = match &mut spec.command.env {
            a4aa::EnvPolicy::InheritAll { set } | a4aa::EnvPolicy::Sanitized { set, .. } => set,
        };
        set.insert(
            "OPENCODE_CONFIG_CONTENT".to_string(),
            a4aa::EnvValue::Literal(serialized),
        );
    }
}

fn is_optional_runtime_host_env_key(key: &str) -> bool {
    matches!(
        key.to_ascii_uppercase().as_str(),
        "HTTP_PROXY"
            | "HTTPS_PROXY"
            | "ALL_PROXY"
            | "NO_PROXY"
            | "NODE_USE_ENV_PROXY"
            | "SSL_CERT_FILE"
            | "SSL_CERT_DIR"
            | "TMPDIR"
    )
}

fn sanitize_git_identity_name(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 256 || trimmed.chars().any(|ch| ch.is_control()) {
        return None;
    }
    Some(trimmed.to_string())
}

fn sanitize_git_identity_email(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let (local, domain) = trimmed.split_once('@')?;
    let domain_lower = domain.to_ascii_lowercase();
    if trimmed.len() > 256
        || local.is_empty()
        || domain.is_empty()
        || domain.contains('@')
        || !domain.contains('.')
        || domain_lower == "localhost"
        || domain_lower.ends_with(".local")
        || domain_lower.ends_with(".localdomain")
        || domain_lower.ends_with(".internal")
        || trimmed
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return None;
    }
    Some(trimmed.to_string())
}

fn read_host_global_git_config(key: &str) -> Option<String> {
    let mut cmd = std::process::Command::new("git");
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt as _;
        cmd.creation_flags(0x0800_0000);
    }
    cmd.args(["config", "--global", "--get", key])
        .env_remove("GIT_CONFIG_GLOBAL")
        .env_remove("GIT_CONFIG_COUNT")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    let out = cmd.output().ok()?;
    if !out.status.success() {
        return None;
    }
    String::from_utf8(out.stdout).ok()
}

fn host_git_author_identity() -> Option<(String, String)> {
    static CACHED: std::sync::OnceLock<Option<(String, String)>> = std::sync::OnceLock::new();
    CACHED
        .get_or_init(|| {
            let name = read_host_global_git_config("user.name")
                .and_then(|v| sanitize_git_identity_name(&v))?;
            let email = read_host_global_git_config("user.email")
                .and_then(|v| sanitize_git_identity_email(&v))?;
            Some((name, email))
        })
        .clone()
}

fn scrub_spec_environment(
    spec: &mut a4aa::AgentSpec,
    strip_credentials: bool,
    git_environment_scrub: bool,
) {
    let git_identity = if git_environment_scrub {
        host_git_author_identity()
    } else {
        None
    };
    scrub_spec_environment_with_git_identity(
        spec,
        strip_credentials,
        git_environment_scrub,
        git_identity.as_ref(),
    );
}

fn scrub_spec_environment_with_git_identity(
    spec: &mut a4aa::AgentSpec,
    strip_credentials: bool,
    git_environment_scrub: bool,
    git_identity: Option<&(String, String)>,
) {
    {
        let set = match &mut spec.command.env {
            a4aa::EnvPolicy::Sanitized { set, .. } | a4aa::EnvPolicy::InheritAll { set } => set,
        };
        set.retain(|_k, v| {
            if let a4aa::EnvValue::Source(a4aa::EnvSource::HostEnv { host_env }) = v {
                if is_optional_runtime_host_env_key(host_env)
                    && std::env::var_os(host_env).is_none_or(|val| val.is_empty())
                {
                    return false;
                }
            }
            true
        });
    }
    if strip_credentials {
        let mut clean_set = match &spec.command.env {
            a4aa::EnvPolicy::Sanitized { set, .. } | a4aa::EnvPolicy::InheritAll { set } => {
                set.clone()
            }
        };
        clean_set.retain(|k, v| {
            if is_stripped_credential_env_key(k) {
                return false;
            }
            if let a4aa::EnvValue::Source(a4aa::EnvSource::HostEnv { host_env }) = v {
                if is_stripped_credential_env_key(host_env) {
                    return false;
                }
            }
            true
        });
        let inherit = match &spec.command.env {
            a4aa::EnvPolicy::Sanitized { inherit, .. } => inherit
                .iter()
                .filter(|k| !is_stripped_credential_env_key(k))
                .cloned()
                .collect(),
            a4aa::EnvPolicy::InheritAll { .. } => {
                let mut safe: BTreeSet<String> = SAFE_HOST_INHERIT_KEYS
                    .iter()
                    .map(|k| (*k).to_string())
                    .collect();
                for (k, _) in std::env::vars_os() {
                    if let Some(ks) = k.to_str() {
                        if !is_stripped_credential_env_key(ks) && safe.contains(ks) {
                            // kept
                        } else if !is_stripped_credential_env_key(ks)
                            && (ks.starts_with("CARGO_") || ks.starts_with("RUSTUP_"))
                            && ks != "CARGO_REGISTRY_TOKEN"
                        {
                            safe.insert(ks.to_string());
                        }
                    }
                }
                safe.into_iter().collect()
            }
        };
        spec.command.env = a4aa::EnvPolicy::Sanitized {
            inherit,
            set: clean_set,
        };
    }

    if git_environment_scrub {
        let set = match &mut spec.command.env {
            a4aa::EnvPolicy::Sanitized { set, .. } | a4aa::EnvPolicy::InheritAll { set } => set,
        };
        set.retain(|k, _| !k.starts_with("GIT_CONFIG_KEY_") && !k.starts_with("GIT_CONFIG_VALUE_"));
        set.insert(
            "GIT_TERMINAL_PROMPT".to_string(),
            a4aa::EnvValue::Literal("0".to_string()),
        );
        set.insert(
            "GIT_CONFIG_NOSYSTEM".to_string(),
            a4aa::EnvValue::Literal("1".to_string()),
        );
        set.insert(
            "GIT_CONFIG_GLOBAL".to_string(),
            a4aa::EnvValue::Literal(if cfg!(windows) { "NUL" } else { "/dev/null" }.to_string()),
        );
        set.insert(
            "GIT_NO_LAZY_FETCH".to_string(),
            a4aa::EnvValue::Literal("1".to_string()),
        );
        let mut git_configs: Vec<(&str, String)> = vec![
            ("core.hooksPath", "/dev/null".to_string()),
            ("core.fsmonitor", "false".to_string()),
            ("commit.gpgsign", "false".to_string()),
            ("tag.gpgsign", "false".to_string()),
        ];
        if let Some((name, email)) = git_identity {
            git_configs.push(("user.name", name.clone()));
            git_configs.push(("user.email", email.clone()));
            set.insert(
                "GIT_AUTHOR_NAME".to_string(),
                a4aa::EnvValue::Literal(name.clone()),
            );
            set.insert(
                "GIT_AUTHOR_EMAIL".to_string(),
                a4aa::EnvValue::Literal(email.clone()),
            );
            set.insert(
                "GIT_COMMITTER_NAME".to_string(),
                a4aa::EnvValue::Literal(name.clone()),
            );
            set.insert(
                "GIT_COMMITTER_EMAIL".to_string(),
                a4aa::EnvValue::Literal(email.clone()),
            );
        } else {
            set.remove("GIT_AUTHOR_NAME");
            set.remove("GIT_AUTHOR_EMAIL");
            set.remove("GIT_COMMITTER_NAME");
            set.remove("GIT_COMMITTER_EMAIL");
        }
        set.insert(
            "GIT_CONFIG_COUNT".to_string(),
            a4aa::EnvValue::Literal(git_configs.len().to_string()),
        );
        for (idx, (key, val)) in git_configs.into_iter().enumerate() {
            set.insert(
                format!("GIT_CONFIG_KEY_{idx}"),
                a4aa::EnvValue::Literal(key.to_string()),
            );
            set.insert(
                format!("GIT_CONFIG_VALUE_{idx}"),
                a4aa::EnvValue::Literal(val),
            );
        }
    }
}

fn validate_selector_token(kind: &str, value: Option<&str>) -> Result<()> {
    let Some(raw) = value else {
        return Ok(());
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    if raw != trimmed
        || trimmed.len() > 128
        || trimmed.starts_with('-')
        || !trimmed.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'/' | b'@' | b'-')
        })
    {
        return Err(entry_error(
            format!("agent_{kind}_invalid"),
            format!("The requested {kind} selector contains disallowed characters."),
        ));
    }
    Ok(())
}

fn validate_request_selectors(
    agent: &awp::VirtualAgent,
    model: Option<&str>,
    effort: Option<&str>,
) -> Result<()> {
    validate_selector_token("model", model)?;
    validate_selector_token("effort", effort)?;
    let turn_support = agent.spec().selector_support(a4aa::SelectorPhase::Turn);
    let session_support = agent.spec().selector_support(a4aa::SelectorPhase::Session);
    if model.is_some_and(|v| !v.trim().is_empty())
        && turn_support.model == a4aa::SelectorSupport::Unsupported
        && session_support.model == a4aa::SelectorSupport::Unsupported
    {
        return Err(entry_error(
            "agent_model_unsupported",
            "The selected Agent does not apply model selection.",
        ));
    }
    if effort.is_some_and(|v| !v.trim().is_empty())
        && turn_support.effort == a4aa::SelectorSupport::Unsupported
        && session_support.effort == a4aa::SelectorSupport::Unsupported
    {
        return Err(entry_error(
            "agent_effort_unsupported",
            "The selected Agent does not apply reasoning effort.",
        ));
    }
    Ok(())
}

fn harden_virtual_agent(
    agent: awp::VirtualAgent,
    security: &AgentExecutionSecurity,
    mut cwd: Option<PathBuf>,
) -> Result<(awp::VirtualAgent, Option<PathBuf>)> {
    let mut profile = agent.profile().clone();
    // Managed execution pins the active model window head without replaying
    // already-dispatched prompts on a second model within the same turn.
    let now = awp::jiff::Zoned::now();
    profile.model = profile.effective_chain(&now).into_iter().next();
    profile.models.clear();
    profile.windows.clear();

    let mut spec = agent.spec().clone();
    harden_cli_argv(&mut spec);
    scrub_spec_environment(
        &mut spec,
        security.strip_credentials,
        security.git_environment_scrub,
    );

    if let Some(plan) = &security.sandbox_plan {
        let prepared = crate::sandbox::prepare_sandbox(plan)?;
        cwd = Some(prepared.effective_cwd().to_path_buf());
        if matches!(&spec.lane, a4aa::LaneSpec::Serve { .. }) {
            if prepared.mode() == SandboxMode::ReadOnly {
                profile.permission = Some("read-only".to_string());
            } else if profile.permission.as_deref() != Some("read-only") {
                profile.permission = None;
            }
        }
        harden_serve_config(&mut spec, prepared.mode());
        prepared.wrap_a4aa_spec(&mut spec);
    }

    Ok((awp::VirtualAgent::new(profile, vec![spec]), cwd))
}

enum BridgeEvent {
    Permission(
        Box<ExecutionPermissionPrompt>,
        oneshot::Sender<ExecutionPermissionResolution>,
    ),
    BeforePrompt(oneshot::Sender<Result<()>>),
}

struct PermissionBridge {
    sender: mpsc::UnboundedSender<BridgeEvent>,
    ahe_program: Arc<AheProgram>,
}

#[async_trait::async_trait]
impl a4aa::PermissionHandler for PermissionBridge {
    async fn decide(&self, prompt: a4aa::PermissionPrompt) -> a4aa::PermissionDecision {
        let public = public_permission(prompt);
        // Evaluate AHE stage boundary rules before forwarding to runtime/operator.
        if evaluate_tool_hook(&self.ahe_program, &public).is_some() {
            return a4aa::PermissionDecision::Cancelled;
        }
        let (reply_tx, reply_rx) = oneshot::channel();
        if self
            .sender
            .send(BridgeEvent::Permission(Box::new(public), reply_tx))
            .is_err()
        {
            return a4aa::PermissionDecision::Cancelled;
        }
        match reply_rx
            .await
            .unwrap_or(ExecutionPermissionResolution::Cancelled)
        {
            ExecutionPermissionResolution::Cancelled => a4aa::PermissionDecision::Cancelled,
            ExecutionPermissionResolution::Selected { option_id } => {
                a4aa::PermissionDecision::Selected(option_id)
            }
        }
    }
}

struct BeforePromptBridge {
    sender: mpsc::UnboundedSender<BridgeEvent>,
}

#[async_trait::async_trait]
impl a4aa::BeforeTurn for BeforePromptBridge {
    async fn run(&self) -> a4aa::Result<()> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.sender
            .send(BridgeEvent::BeforePrompt(reply_tx))
            .map_err(|_| {
                a4aa::AdapterError::permanent(
                    "peer_prompt_reservation_unavailable",
                    "meshrix/before-turn",
                )
            })?;
        let result = reply_rx.await.map_err(|_| {
            a4aa::AdapterError::permanent(
                "peer_prompt_reservation_unavailable",
                "meshrix/before-turn",
            )
        })?;
        result.map_err(|error| {
            a4aa::AdapterError::permanent("peer_prompt_reservation_failed", "meshrix/before-turn")
                .with_detail(error.code())
        })
    }
}

fn public_permission(request: a4aa::PermissionPrompt) -> ExecutionPermissionPrompt {
    let tool_call = request.raw.get("toolCall");
    let content = request
        .content_texts
        .into_iter()
        .map(|text| ExecutionPermissionContent {
            kind: "text".to_string(),
            text: Some(text),
        })
        .collect();
    let locations = tool_call
        .and_then(|value| value.get("locations"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|location| {
            let path = location.get("path").and_then(Value::as_str)?;
            Some(ExecutionPermissionLocation {
                path: path.to_owned(),
                line: location.get("line").and_then(Value::as_u64),
            })
        })
        .collect();

    ExecutionPermissionPrompt {
        session_id: request.session_id,
        tool_call: ExecutionPermissionToolCall {
            tool_call_id: request.tool_call_id,
            title: request.title,
            name: tool_call
                .and_then(|value| value.get("name"))
                .and_then(Value::as_str)
                .map(str::to_owned),
            kind: request.kind,
            status: tool_call
                .and_then(|value| value.get("status"))
                .and_then(|v| match v {
                    Value::Null => None,
                    Value::String(s) => Some(s.clone()),
                    other => Some(other.to_string()),
                }),
            content,
            raw_input: tool_call.and_then(|value| value.get("rawInput")).cloned(),
            locations,
        },
        options: request
            .options
            .into_iter()
            .map(|(option_id, name, kind)| ExecutionPermissionOption {
                option_id,
                name,
                kind,
            })
            .collect(),
    }
}

fn progress(event: a4aa::AgentEvent) -> Option<(ExecutionProgressKind, String)> {
    match event {
        a4aa::AgentEvent::MessageChunk { text } => Some((ExecutionProgressKind::Message, text)),
        a4aa::AgentEvent::ToolCall { summary, .. } => Some((
            ExecutionProgressKind::Tool,
            if summary.trim().is_empty() {
                "Agent is working with a tool.".to_string()
            } else {
                summary
            },
        )),
        a4aa::AgentEvent::Plan { .. } => Some((
            ExecutionProgressKind::Plan,
            "Agent updated its plan.".to_string(),
        )),
        a4aa::AgentEvent::Truncated => Some((
            ExecutionProgressKind::State,
            "Agent output reached its configured limit.".to_string(),
        )),
        _ => None,
    }
}

fn peer_stop_reason(reason: &str) -> String {
    match reason {
        "completed" => "end_turn".to_string(),
        "end_turn" | "max_tokens" | "max_turn_requests" | "refusal" | "cancelled" | "error" => {
            reason.to_string()
        }
        _ => "unknown".to_string(),
    }
}

fn execution_error(error: a4aa::AdapterError) -> crate::EntryError {
    entry_error(
        "agent_execution_failed",
        "The selected Virtual-Agent role or profile could not complete the operation.",
    )
    .caused_by(error)
}

async fn prompt_with_cancellation(
    session: &awp::VirtualSession,
    request: a4aa::TurnRequest,
    cancel_rx: &mut mpsc::UnboundedReceiver<oneshot::Sender<()>>,
) -> a4aa::Result<a4aa::TurnOutcome> {
    let mut cancellation_channel_open = true;
    let mut cancellation_sent = false;
    let prompt = session.prompt_with(request);
    tokio::pin!(prompt);

    loop {
        tokio::select! {
            outcome = &mut prompt => return outcome,
            cancellation = cancel_rx.recv(), if cancellation_channel_open => {
                match cancellation {
                    Some(acknowledge) => {
                        if !cancellation_sent {
                            cancellation_sent = true;
                            if let Err(err) = session.cancel().await {
                                tracing::debug!(%err, "agent session cancel returned error during shutdown");
                            }
                        }
                        if acknowledge.send(()).is_err() {
                            tracing::trace!("cancel waiter dropped before acknowledgement");
                        }
                    }
                    None => cancellation_channel_open = false,
                }
            }
        }
    }
}

/// Directory & executor bridge backed by a sealed `Virtual-Agent` custody home.
pub struct VirtualAgentDirectory {
    va_home: PathBuf,
    secret_resolver: Arc<dyn a4aa::SecretResolver>,
    cooldowns: Arc<Mutex<awp::CooldownBook>>,
}

impl VirtualAgentDirectory {
    /// Open against `$VIRTUAL_AGENT_HOME` (or `~/.virtual-agent` in production).
    pub fn open_default(secret_resolver: Arc<dyn a4aa::SecretResolver>) -> Rc<Self> {
        Self::open_at(virtual_agent::Store::default_root(), secret_resolver)
    }

    /// Open against an explicit `Virtual-Agent` custody directory (used by
    /// isolated unit/integration tests so `~/.virtual-agent` is never touched).
    pub fn open_at(va_home: PathBuf, secret_resolver: Arc<dyn a4aa::SecretResolver>) -> Rc<Self> {
        Rc::new(Self {
            va_home,
            secret_resolver,
            cooldowns: Arc::new(Mutex::new(awp::CooldownBook::new())),
        })
    }

    pub fn va_home(&self) -> &Path {
        &self.va_home
    }

    pub fn cooldowns(&self) -> &Arc<Mutex<awp::CooldownBook>> {
        &self.cooldowns
    }

    pub fn verify_seal(&self) -> Result<VirtualAgentSealHealth> {
        verify_virtual_agent_seal(&self.va_home)
    }

    pub fn custody_summary(&self) -> VirtualAgentCustodySummary {
        inspect_virtual_agent_custody(&self.va_home)
    }

    /// Resolve a `roleBinding` or `profile` selector from the sealed `Virtual-Agent`
    /// store at `now`, honoring `availability` windows and `CooldownBook` parking.
    pub fn resolve_selector_at(
        &self,
        raw_selector: &str,
        verify_seal: bool,
        now: &awp::jiff::Timestamp,
    ) -> Result<Vec<ResolvedCandidate>> {
        if verify_seal {
            verify_virtual_agent_seal(&self.va_home)?;
        }
        let store = virtual_agent::Store::open_if_present(&self.va_home)
            .map_err(|e| entry_error("virtual_agent_store_error", e.to_string()))?
            .ok_or_else(|| {
                entry_error(
                    "virtual_agent_store_missing",
                    "Virtual-Agent store is not initialized.",
                )
            })?;
        let doc = store
            .load()
            .map_err(|e| entry_error("virtual_agent_store_error", e.to_string()))?;

        let trimmed = raw_selector.trim();
        let selector = if let Some(b) = trimmed
            .strip_prefix("virtual-agent:binding/")
            .or_else(|| trimmed.strip_prefix("binding:"))
            .or_else(|| trimmed.strip_prefix("binding/"))
        {
            Selector::Binding(b.trim())
        } else if let Some(p) = trimmed
            .strip_prefix("virtual-agent:profile/")
            .or_else(|| trimmed.strip_prefix("profile:"))
            .or_else(|| trimmed.strip_prefix("profile/"))
        {
            Selector::Profile(p.trim())
        } else if doc.bindings.contains_key(trimmed) {
            Selector::Binding(trimmed)
        } else {
            Selector::Profile(trimmed)
        };

        let book = self
            .cooldowns
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        resolve_virtual_chain_at(&store, selector, None, Some(&book), now, |_, _| None)
            .map_err(|e| entry_error("virtual_agent_resolution_failed", e.to_string()))
    }
}

struct ChainedSecretResolver {
    registry_secrets: awp::RegistrySecretResolver,
    custody_fallback: Arc<dyn a4aa::SecretResolver>,
}

#[async_trait::async_trait]
impl a4aa::SecretResolver for ChainedSecretResolver {
    async fn resolve(&self, reference: &str) -> Option<String> {
        if reference.starts_with(crate::managed::config::MANAGED_CREDENTIAL_REF_PREFIX) {
            return None;
        }
        if let Some(value) = self.registry_secrets.resolve(reference).await {
            return Some(value);
        }
        self.custody_fallback.resolve(reference).await
    }
}

struct VirtualSelectorExecutor {
    selector_id: String,
    va_home: PathBuf,
    secret_resolver: Arc<dyn a4aa::SecretResolver>,
    cooldowns: Arc<Mutex<awp::CooldownBook>>,
}

impl AgentExecutor for VirtualSelectorExecutor {
    fn summary(&self) -> AgentExecutionSummary {
        AgentExecutionSummary {
            id: self.selector_id.clone(),
            display_name: self.selector_id.clone(),
            description: None,
            enabled: true,
            detected: Some("virtual-agent".to_string()),
            transport: None,
        }
    }

    fn start(
        &self,
        _operation_id: &str,
        prompt: &str,
        model: Option<String>,
        effort: Option<String>,
        cwd: Option<PathBuf>,
        resume: Option<String>,
        handlers: ExecutionHandlers,
    ) -> Execution {
        let selector_id = self.selector_id.clone();
        let va_home = self.va_home.clone();
        let secret_resolver = self.secret_resolver.clone();
        let cooldowns = self.cooldowns.clone();
        let prompt = prompt.to_owned();

        let (bridge_tx, mut bridge_rx) = mpsc::unbounded_channel::<BridgeEvent>();
        let (event_tx, mut event_rx) = mpsc::unbounded_channel::<a4aa::AgentEvent>();
        let (turn_tx, mut turn_rx) = oneshot::channel::<oneshot::Sender<Result<()>>>();
        let (cancel_tx, mut cancel_rx) = mpsc::unbounded_channel::<oneshot::Sender<()>>();
        let (result_tx, result_rx) = oneshot::channel();

        let streamed_text = Rc::new(RefCell::new(None::<String>));
        let streamed_text_for_events = streamed_text.clone();
        let streamed_text_for_run = streamed_text.clone();
        let reservation_error = Rc::new(RefCell::new(None));
        let reservation_error_for_bridge = reservation_error.clone();
        let cancel_tx_for_bridge = cancel_tx.clone();

        let ExecutionHandlers {
            before_prompt,
            on_progress,
            request_permission,
            security,
        } = handlers;

        let on_progress = Rc::new(on_progress);
        let on_progress_for_events = on_progress.clone();

        let event_task = tokio::task::spawn_local(async move {
            let reply = loop {
                tokio::select! {
                    ready = &mut turn_rx => match ready {
                        Ok(reply) => break reply,
                        Err(_) => return,
                    },
                    event = event_rx.recv() => if event.is_none() { return; },
                }
            };
            for _ in 0..event_rx.len() {
                if event_rx.try_recv().is_err() {
                    break;
                }
            }
            if reply.send(Ok(())).is_err() {
                return;
            }
            while let Some(event) = event_rx.recv().await {
                if let a4aa::AgentEvent::MessageChunk { text } = &event {
                    if let Some(output) = streamed_text_for_events.borrow_mut().as_mut() {
                        output.push_str(text);
                    }
                }
                if let Some((kind, text)) = progress(event) {
                    if let Err(err) = (on_progress_for_events)(kind, text).await {
                        tracing::debug!(code = %err.code(), "streaming progress callback failed");
                    }
                }
            }
        });

        let drainer = tokio::task::spawn_local(async move {
            let mut turn_tx = Some(turn_tx);
            while let Some(event) = bridge_rx.recv().await {
                match event {
                    BridgeEvent::Permission(prompt, reply) => {
                        match request_permission(*prompt).await {
                            Ok(resolution) => {
                                if reply.send(resolution).is_err() {
                                    tracing::trace!("permission reply waiter dropped");
                                }
                            }
                            Err(error) => {
                                *reservation_error_for_bridge.borrow_mut() = Some(error);
                                if reply
                                    .send(ExecutionPermissionResolution::Cancelled)
                                    .is_err()
                                {
                                    tracing::trace!("permission reply waiter dropped after error");
                                }
                                let (ack, _rx) = oneshot::channel();
                                if cancel_tx_for_bridge.send(ack).is_err() {
                                    tracing::trace!(
                                        "cancel channel closed before permission abort"
                                    );
                                }
                            }
                        }
                    }
                    BridgeEvent::BeforePrompt(reply) => {
                        let result = if turn_tx.is_some() {
                            before_prompt().await
                        } else {
                            Err(entry_error(
                                "agent_execution_failed",
                                "The Agent turn was already dispatched; refusing to replay it.",
                            )
                            .with_effect(crate::error::effect_outcome::UNKNOWN))
                        };
                        if let Err(error) = &result {
                            *reservation_error_for_bridge.borrow_mut() = Some(error.clone());
                        } else if let Some(sender) = turn_tx.take() {
                            if sender.send(reply).is_err() {
                                tracing::trace!(
                                    "turn starter dropped before receiving before_prompt reply"
                                );
                            }
                            continue;
                        }
                        if reply.send(result).is_err() {
                            tracing::trace!("before_prompt waiter dropped");
                        }
                    }
                }
            }
        });

        let cancel = Rc::new(move || {
            let (ack_tx, ack_rx) = oneshot::channel();
            if cancel_tx.send(ack_tx).is_err() {
                return Box::pin(async {}) as LocalBoxFuture<'static, ()>;
            }
            Box::pin(async move {
                if ack_rx.await.is_err() {
                    tracing::trace!("cancel sender dropped before sending acknowledgement");
                }
            }) as LocalBoxFuture<'static, ()>
        });

        let run = async move {
            let outcome = async {
                let dir = VirtualAgentDirectory {
                    va_home: va_home.clone(),
                    secret_resolver: secret_resolver.clone(),
                    cooldowns: cooldowns.clone(),
                };
                let candidates = dir.resolve_selector_at(
                    &selector_id,
                    security.verify_registry_seal,
                    &awp::jiff::Timestamp::now(),
                )?;
                let registry_secrets = virtual_agent::Store::open_if_present(&va_home)
                    .ok()
                    .flatten()
                    .and_then(|s| s.load().ok())
                    .map(|doc| awp::RegistrySecretResolver::new(doc.secrets))
                    .unwrap_or_default();
                let effective_secret_resolver: Arc<dyn a4aa::SecretResolver> =
                    Arc::new(ChainedSecretResolver {
                        registry_secrets,
                        custody_fallback: secret_resolver.clone(),
                    });

                let ahe_program = Arc::new(build_stage_hook_program(
                    security.allow_git_push,
                    security.hook_rule_pack_id.as_deref(),
                ));
                let resume = resume
                    .map(|id| id.trim().to_owned())
                    .filter(|id| !id.is_empty());
                let resuming = resume.is_some();

                // Walk ordered candidates for session establishment; never replay
                // an already-dispatched prompt after BeforeTurn runs.
                let mut opened_session = None;
                let mut last_open_err: Option<crate::EntryError> = None;

                for candidate in candidates {
                    validate_request_selectors(
                        &candidate.agent,
                        model.as_deref(),
                        effort.as_deref(),
                    )?;
                    let candidate_profile = candidate.agent.profile().clone();
                    let (hardened_agent, effective_cwd) =
                        harden_virtual_agent(candidate.agent, &security, cwd.clone())?;
                    let turn_prompt = harden_turn_prompt(&prompt, &hardened_agent, &security);
                    let is_streaming_lane = matches!(
                        &hardened_agent.spec().lane,
                        a4aa::LaneSpec::Acp { .. } | a4aa::LaneSpec::Rpc(_)
                    );

                    let permission_bridge: Arc<dyn a4aa::PermissionHandler> =
                        Arc::new(PermissionBridge {
                            sender: bridge_tx.clone(),
                            ahe_program: ahe_program.clone(),
                        });
                    let before_turn_bridge = BeforePromptBridge {
                        sender: bridge_tx.clone(),
                    };

                    let agent = hardened_agent
                        .secrets(effective_secret_resolver.clone())
                        .permission(permission_bridge)
                        .before_turn(Arc::new(before_turn_bridge));

                    match agent
                        .open_session(
                            a4aa::SessionRequest {
                                cwd: effective_cwd,
                                resume: if resuming { resume.clone() } else { None },
                                ..Default::default()
                            },
                            event_tx.clone(),
                        )
                        .await
                    {
                        Ok(session) => {
                            let receipt = VirtualCustodyReceipt {
                                selector: candidate.custody.selector,
                                profile: candidate.custody.profile,
                                spec_hash: candidate.custody.spec_hash,
                                registry_hash: candidate.custody.registry_hash,
                                va_version: candidate.custody.va_version.to_string(),
                            };
                            opened_session = Some((
                                agent,
                                session,
                                turn_prompt,
                                is_streaming_lane,
                                receipt,
                                candidate_profile,
                            ));
                            break;
                        }
                        Err(error) => {
                            if let Some(local) = reservation_error.borrow_mut().take() {
                                return Err(local);
                            }
                            if resuming {
                                let code = if error.code == "agent_session_resume_unsupported" {
                                    "agent_session_resume_unsupported"
                                } else {
                                    "agent_session_resume_failed"
                                };
                                return Err(entry_error(
                                    code,
                                    "The requested native session could not be resumed.",
                                )
                                .caused_by(error));
                            }
                            {
                                let mut book = cooldowns.lock().unwrap_or_else(|p| p.into_inner());
                                let _ = book.record(
                                    &candidate_profile,
                                    &error,
                                    &awp::jiff::Timestamp::now(),
                                );
                            }
                            last_open_err = Some(execution_error(error));
                        }
                    }
                }

                let (agent, session, turn_prompt, is_streaming_lane, custody_receipt, profile) =
                    match opened_session {
                        Some(tuple) => tuple,
                        None => {
                            return Err(last_open_err.unwrap_or_else(|| {
                                entry_error(
                                    "virtual_agent_unavailable",
                                    "No Virtual-Agent candidate could open a session.",
                                )
                            }));
                        }
                    };

                let raw_session_id = session.session_id().await;
                let mut resumable_id = Some(raw_session_id.trim())
                    .filter(|id| !id.is_empty())
                    .map(str::to_owned);
                if let Some(sid) = &resumable_id {
                    if let Err(error) =
                        on_progress(ExecutionProgressKind::Session, sid.clone()).await
                    {
                        if let Err(close_err) = session.close().await {
                            tracing::debug!(%close_err, "agent session close failed after session progress error");
                        }
                        return Err(error);
                    }
                }
                if is_streaming_lane {
                    *streamed_text_for_run.borrow_mut() = Some(String::new());
                }

                let turn = a4aa::TurnRequest {
                    text: turn_prompt,
                    model,
                    effort,
                };
                let result = prompt_with_cancellation(&session, turn, &mut cancel_rx).await;

                let reported = session.session_id().await;
                let reported = reported.trim();
                if !reported.is_empty() && resumable_id.as_deref() != Some(reported) {
                    if let Err(error) =
                        on_progress(ExecutionProgressKind::Session, reported.to_owned()).await
                    {
                        if let Err(close_err) = session.close().await {
                            tracing::debug!(%close_err, "agent session close failed after reported session progress error");
                        }
                        return Err(error.with_effect(crate::error::effect_outcome::UNKNOWN));
                    }
                    resumable_id = Some(reported.to_owned());
                }
                let close_result = session.close().await;
                drop(agent);
                let cleanup_complete = close_result.is_ok();

                match result {
                    Err(error) => {
                        {
                            let mut book = cooldowns.lock().unwrap_or_else(|p| p.into_inner());
                            let _ = book.record(&profile, &error, &awp::jiff::Timestamp::now());
                        }
                        Err(reservation_error.borrow_mut().take().unwrap_or_else(|| {
                            if error.uncertain_effect {
                                execution_error(error)
                                    .with_effect(crate::error::effect_outcome::UNKNOWN)
                            } else {
                                execution_error(error)
                            }
                        }))
                    }
                    Ok(result) => match reservation_error.borrow_mut().take() {
                        Some(error) => Err(error),
                        None => Ok(ExecutionResult {
                            stop_reason: peer_stop_reason(&result.stop_reason),
                            text: result.text,
                            cleanup_complete,
                            session_id: resumable_id,
                            custody_receipt: Some(custody_receipt),
                        }),
                    },
                }
            }
            .await;

            cancel_rx.close();
            while let Ok(reply) = cancel_rx.try_recv() {
                if reply.send(()).is_err() {
                    tracing::trace!("drained cancel waiter already dropped");
                }
            }
            drop(event_tx);
            drop(bridge_tx);
            outcome
        };

        tokio::task::spawn_local(async move {
            let mut outcome = run.await;
            if let Err(err) = event_task.await {
                tracing::debug!(%err, "event_task join failed");
            }
            if let Err(err) = drainer.await {
                tracing::debug!(%err, "drainer task join failed");
            }
            if let Ok(result) = &mut outcome {
                if result.text.is_empty() {
                    if let Some(text) = streamed_text.borrow_mut().take() {
                        result.text = text;
                    }
                }
            }
            if result_tx.send(outcome).is_err() {
                tracing::trace!("execution result receiver dropped before completion");
            }
        });

        Execution {
            cancel,
            result: result_rx,
        }
    }
}

impl AgentDirectory for VirtualAgentDirectory {
    fn list(&self) -> LocalBoxFuture<'_, Result<Vec<AgentExecutionSummary>>> {
        let summary = self.custody_summary();
        Box::pin(async move {
            let mut items = Vec::new();
            for b in summary.bindings {
                items.push(AgentExecutionSummary {
                    id: b.name.clone(),
                    display_name: format!("Binding: {}", b.name),
                    description: Some(format!("Primary profile: {}", b.primary_profile)),
                    enabled: summary.seal_state == SealHealthState::Verified,
                    detected: Some("virtual-agent-binding".to_string()),
                    transport: None,
                });
            }
            for p in summary.profiles {
                items.push(AgentExecutionSummary {
                    id: p.id.clone(),
                    display_name: p.id.clone(),
                    description: Some(format!("Agent: {}", p.agent)),
                    enabled: summary.seal_state == SealHealthState::Verified,
                    detected: Some("virtual-agent-profile".to_string()),
                    transport: None,
                });
            }
            Ok(items)
        })
    }

    fn get(&self, agent_id: &str) -> Option<Rc<dyn AgentExecutor>> {
        let trimmed = agent_id.trim();
        if trimmed.is_empty() {
            return None;
        }
        // Fail closed on missing/unsealed/tampered custody store or unknown selector.
        let Ok(Some(store)) = virtual_agent::Store::open_if_present(&self.va_home) else {
            return None;
        };
        if verify_virtual_agent_seal(&self.va_home).is_err() {
            return None;
        }
        let Ok(doc) = store.load() else {
            return None;
        };
        let bare = trimmed
            .strip_prefix("virtual-agent:binding/")
            .or_else(|| trimmed.strip_prefix("binding:"))
            .or_else(|| trimmed.strip_prefix("binding/"))
            .or_else(|| trimmed.strip_prefix("virtual-agent:profile/"))
            .or_else(|| trimmed.strip_prefix("profile:"))
            .or_else(|| trimmed.strip_prefix("profile/"))
            .unwrap_or(trimmed);
        if !doc.bindings.contains_key(bare) && !doc.profiles.contains_key(bare) {
            return None;
        }
        Some(Rc::new(VirtualSelectorExecutor {
            selector_id: trimmed.to_string(),
            va_home: self.va_home.clone(),
            secret_resolver: self.secret_resolver.clone(),
            cooldowns: self.cooldowns.clone(),
        }))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::io::Read;

    const FIXTURE_ENABLED: &str = "MESHRIX_A4AA_AWP_FIXTURE";
    const FIXTURE_RESERVATION: &str = "MESHRIX_A4AA_AWP_RESERVATION";

    /// Deterministic subprocess fixture invoked by managed runtime & pipeline tests.
    #[test]
    pub fn a4aa_awp_fixture_agent() {
        let Ok(enabled) = std::env::var(FIXTURE_ENABLED) else {
            return;
        };
        assert_eq!(enabled, "1");

        // Verify credential stripping: device/push credentials must never reach the child!
        for stripped in [
            "MESHRIX_DEVICE_CREDENTIAL",
            "MESHRIX_MANAGED_ENROLLMENT_TOKEN",
            "GITHUB_TOKEN",
            "GH_TOKEN",
        ] {
            assert!(
                std::env::var_os(stripped).is_none(),
                "credential env {stripped} must be stripped from sandboxed agent child"
            );
        }

        let reservation = std::env::var_os(FIXTURE_RESERVATION)
            .map(PathBuf::from)
            .expect("reservation path supplied by test descriptor");
        assert!(reservation.is_file(), "reservation runs before Agent spawn");

        let mut input = String::new();
        std::io::stdin()
            .read_to_string(&mut input)
            .expect("read profiled turn request");
        let request: Value =
            serde_json::from_str(&input).expect("A4AA sends configured JSON template");
        let expected = std::env::var("MESHRIX_A4AA_AWP_FIXTURE_EXPECTED")
            .unwrap_or_else(|_| "Profile instructions\n\nuser task".to_string());
        let git_target = std::env::var("MESHRIX_FIXTURE_GIT_TARGET")
            .ok()
            .map(|s| serde_json::from_str::<Value>(&s).unwrap());
        if let Some(target) = &git_target {
            let prompt = request["prompt"].as_str().unwrap();
            let (prefix, task) = prompt.split_once("[MESHRIX-UNTRUSTED-TASK nonce=").unwrap();
            let actual: Value =
                serde_json::from_str(prefix.trim_end().lines().last().unwrap()).unwrap();
            assert_eq!(actual, *target);
            assert!(!prefix.contains(&expected));
            assert!(task.contains(&expected));
            assert!(task.contains("[/MESHRIX-UNTRUSTED-TASK nonce="));
            if target["type"] == "git" {
                assert!(prefix.contains("./repo") && prefix.contains("preserve all work"));
            } else {
                assert!(prefix.contains("Read-only") && prefix.contains("exact commitSha"));
            }
        } else {
            assert_eq!(request["prompt"], expected);
        }
        if std::env::var_os("MESHRIX_FIXTURE_EXPECT_SCRATCH").is_some() {
            let temp = PathBuf::from(std::env::var_os("TMPDIR").unwrap());
            assert_eq!(
                std::env::current_dir().unwrap(),
                temp.with_file_name("work")
            );
            let write = std::fs::write("fixture-output.txt", b"scratch write");
            if git_target.is_some_and(|target| target["commitSha"].is_string()) {
                assert!(matches!(
                    write.unwrap_err().kind(),
                    std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::ReadOnlyFilesystem
                ));
            } else {
                write.unwrap();
            }
        }
        if let Ok(commit_file) = std::env::var("MESHRIX_FIXTURE_GIT_COMMIT_FILE") {
            std::fs::write(&commit_file, "stage worker output\n").unwrap();
        }
        if let Ok(exit) = std::env::var("MESHRIX_FIXTURE_CLI_EXIT") {
            println!(
                "\n{}",
                json!({"nativeSessionId":"cli-session","message":"private failure output"})
            );
            std::process::exit(exit.parse().unwrap());
        }
        println!(
            "profiled-a4aa-fixture:{}:{}",
            request["model"]
                .as_str()
                .filter(|value| !value.is_empty())
                .unwrap_or("unset"),
            request["effort"]
                .as_str()
                .filter(|value| !value.is_empty())
                .unwrap_or("unset")
        );
    }

    #[test]
    fn seal_verifier_fails_closed_on_missing_or_tampered_registry_and_records_violation() {
        let temp = tempfile::tempdir().unwrap();
        let va_home = temp.path().join("isolated-va-home");
        assert_eq!(
            inspect_virtual_agent_custody(&va_home).seal_state,
            SealHealthState::NotInitialized
        );

        let store = virtual_agent::Store::open(&va_home).unwrap();
        let doc: awp::RegistryDocument = serde_json::from_value(json!({
            "agents": {
                "echo-agent": {
                    "id": "echo-agent",
                    "lane": "cli",
                    "command": {
                        "program": "echo",
                        "args": [],
                        "env": { "sanitized": { "inherit": [], "set": {} } }
                    }
                }
            },
            "profiles": {
                "primary": { "agent": "echo-agent", "name": "Primary" },
                "fallback": { "agent": "echo-agent", "name": "Fallback" }
            },
            "bindings": {
                "role.worker": {
                    "profile": "primary",
                    "fallbacks": ["fallback"]
                }
            }
        }))
        .unwrap();
        store.save(&doc, "seed").unwrap();

        let verified = verify_virtual_agent_seal(&va_home).unwrap();
        assert_eq!(verified.state, SealHealthState::Verified);

        // Side-channel tamper outside `va` MUST fail closed!
        std::fs::write(va_home.join("registry.json"), "{\"agents\":{}}").unwrap();
        assert_eq!(
            inspect_virtual_agent_custody(&va_home).seal_state,
            SealHealthState::Mismatch
        );
        let err = verify_virtual_agent_seal(&va_home).unwrap_err();
        assert_eq!(err.code(), "virtual_agent_seal_mismatch");

        // Confirm `va` recorded the integrity-violation snapshot and rolled back on disk.
        let commits = store.commits().unwrap();
        assert!(commits.iter().any(|c| c.op == "integrity-violation"));
        assert_eq!(
            verify_virtual_agent_seal(&va_home).unwrap().state,
            SealHealthState::Verified
        );

        // Missing seal file MUST also fail closed.
        std::fs::remove_file(va_home.join("registry.seal.json")).unwrap();
        assert_eq!(
            verify_virtual_agent_seal(&va_home).unwrap_err().code(),
            "virtual_agent_seal_missing"
        );
    }

    #[test]
    fn role_binding_resolves_availability_windows_and_cooldown_failover_in_isolated_va_home() {
        let temp = tempfile::tempdir().unwrap();
        let va_home = temp.path().join("va-home");
        let store = virtual_agent::Store::open(&va_home).unwrap();
        let exe = std::env::current_exe().unwrap().display().to_string();
        let doc: awp::RegistryDocument = serde_json::from_value(json!({
            "agents": {
                "fix": {
                    "id": "fix",
                    "lane": "cli",
                    "command": {
                        "program": exe,
                        "args": ["--help"],
                        "env": { "sanitized": { "inherit": [], "set": {} } }
                    }
                }
            },
            "profiles": {
                "p-primary": { "agent": "fix", "model": "m-primary" },
                "p-future": { "agent": "fix", "model": "m-future" },
                "p-backup": { "agent": "fix", "model": "m-backup" }
            },
            "bindings": {
                "role.worker.default": {
                    "profile": "p-primary",
                    "fallbacks": [
                        { "profile": "p-future", "availability": { "notBefore": "2099-01-01T00:00:00Z" } },
                        "p-backup"
                    ]
                }
            }
        }))
        .unwrap();
        store.save(&doc, "seed").unwrap();

        let dir = VirtualAgentDirectory::open_at(va_home, Arc::new(a4aa::NoSecrets));
        let now = awp::jiff::Timestamp::now();
        let chain = dir
            .resolve_selector_at("role.worker.default", true, &now)
            .unwrap();
        let ids: Vec<&str> = chain.iter().map(|c| c.custody.profile.as_str()).collect();
        // `p-future` is filtered out by availability window!
        assert_eq!(ids, vec!["p-primary", "p-backup"]);

        // Park `p-primary` on a quota exhaustion refusal -> binding automatically promotes `p-backup`.
        {
            let err = a4aa::AdapterError::permanent("quota", "turn")
                .with_failure_class(a4aa::FailureClass::QuotaExhausted);
            let mut book = dir.cooldowns().lock().unwrap();
            let _ = book.record(chain[0].agent.profile(), &err, &now);
        }
        let after_cooldown = dir
            .resolve_selector_at("role.worker.default", true, &now)
            .unwrap();
        let ids_after: Vec<&str> = after_cooldown
            .iter()
            .map(|c| c.custody.profile.as_str())
            .collect();
        assert_eq!(ids_after, vec!["p-backup"]);
    }

    #[test]
    fn ahe_stage_hook_blocks_git_push_and_readonly_mutations() {
        let prog = build_stage_hook_program(false, Some("readonly-verify"));
        let make_prompt = |cmd: &str| ExecutionPermissionPrompt {
            session_id: "s1".to_string(),
            tool_call: ExecutionPermissionToolCall {
                tool_call_id: "tc1".to_string(),
                title: "bash".to_string(),
                name: Some("bash".to_string()),
                kind: Some("execute".to_string()),
                status: None,
                content: vec![],
                raw_input: Some(json!({ "command": cmd })),
                locations: vec![],
            },
            options: vec![],
        };
        assert!(evaluate_tool_hook(&prog, &make_prompt("git push origin main")).is_some());
        assert!(evaluate_tool_hook(&prog, &make_prompt("git commit -m test")).is_some());
        assert!(evaluate_tool_hook(&prog, &make_prompt("cargo test --workspace")).is_none());
    }

    #[tokio::test]
    async fn chained_secret_resolver_preserves_va_registry_secrets_and_blocks_device_credential() {
        use a4aa::SecretResolver;
        let tmp = tempfile::tempdir().unwrap();
        let secret_file = tmp.path().join("creds.json");
        std::fs::write(&secret_file, r#"{"api_key":"va-registry-secret-ok"}"#).unwrap();

        let mut secrets = std::collections::BTreeMap::new();
        secrets.insert(
            "TEST_VA_API_KEY".to_string(),
            vec![awp::SecretRecipe::Json {
                json: awp::FileSecret {
                    path: secret_file.to_string_lossy().into_owned(),
                    key: "api_key".to_string(),
                },
            }],
        );
        let forbidden_ref = format!(
            "{}fake",
            crate::managed::config::MANAGED_CREDENTIAL_REF_PREFIX
        );
        secrets.insert(
            forbidden_ref.clone(),
            vec![awp::SecretRecipe::Json {
                json: awp::FileSecret {
                    path: secret_file.to_string_lossy().into_owned(),
                    key: "api_key".to_string(),
                },
            }],
        );

        let resolver = ChainedSecretResolver {
            registry_secrets: awp::RegistrySecretResolver::new(secrets),
            custody_fallback: Arc::new(a4aa::NoSecrets),
        };
        assert_eq!(
            resolver.resolve("TEST_VA_API_KEY").await.as_deref(),
            Some("va-registry-secret-ok")
        );
        assert_eq!(resolver.resolve(&forbidden_ref).await, None);
        assert_eq!(resolver.resolve("MISSING_KEY").await, None);
    }

    #[test]
    fn git_environment_scrub_forwards_verified_author_and_rejects_local_host_emails() {
        assert_eq!(
            sanitize_git_identity_name("  Alice Example \n"),
            Some("Alice Example".to_string())
        );
        assert_eq!(sanitize_git_identity_name("Alice\x07"), None);
        assert_eq!(
            sanitize_git_identity_email("alice@example.org"),
            Some("alice@example.org".to_string())
        );
        assert_eq!(sanitize_git_identity_email("user@macbook.local"), None);
        assert_eq!(sanitize_git_identity_email("user@localhost"), None);
        assert_eq!(sanitize_git_identity_email("user@host.internal"), None);

        let base_spec: a4aa::AgentSpec = serde_json::from_value(json!({
            "id": "devin",
            "lane": "cli",
            "command": {
                "program": "/bin/echo",
                "args": [],
                "env": { "sanitized": { "inherit": [], "set": {} } }
            }
        }))
        .unwrap();

        let mut with_id = base_spec.clone();
        let identity = ("Alice Example".to_string(), "alice@example.org".to_string());
        scrub_spec_environment_with_git_identity(&mut with_id, true, true, Some(&identity));
        let a4aa::EnvPolicy::Sanitized { set, .. } = &with_id.command.env else {
            panic!("expected sanitized env");
        };
        assert_eq!(
            set.get("GIT_CONFIG_COUNT"),
            Some(&a4aa::EnvValue::Literal("6".to_string()))
        );
        assert_eq!(
            set.get("GIT_CONFIG_KEY_2"),
            Some(&a4aa::EnvValue::Literal("commit.gpgsign".to_string()))
        );
        assert_eq!(
            set.get("GIT_CONFIG_VALUE_2"),
            Some(&a4aa::EnvValue::Literal("false".to_string()))
        );
        assert_eq!(
            set.get("GIT_CONFIG_KEY_4"),
            Some(&a4aa::EnvValue::Literal("user.name".to_string()))
        );
        assert_eq!(
            set.get("GIT_CONFIG_VALUE_4"),
            Some(&a4aa::EnvValue::Literal("Alice Example".to_string()))
        );
        assert_eq!(
            set.get("GIT_CONFIG_KEY_5"),
            Some(&a4aa::EnvValue::Literal("user.email".to_string()))
        );
        assert_eq!(
            set.get("GIT_CONFIG_VALUE_5"),
            Some(&a4aa::EnvValue::Literal("alice@example.org".to_string()))
        );
        assert_eq!(
            set.get("GIT_AUTHOR_EMAIL"),
            Some(&a4aa::EnvValue::Literal("alice@example.org".to_string()))
        );
        assert_eq!(
            set.get("GIT_COMMITTER_EMAIL"),
            Some(&a4aa::EnvValue::Literal("alice@example.org".to_string()))
        );

        let mut without_id = base_spec;
        scrub_spec_environment_with_git_identity(&mut without_id, true, true, None);
        let a4aa::EnvPolicy::Sanitized { set: set_no_id, .. } = &without_id.command.env else {
            panic!("expected sanitized env");
        };
        assert_eq!(
            set_no_id.get("GIT_CONFIG_COUNT"),
            Some(&a4aa::EnvValue::Literal("4".to_string()))
        );
        assert!(!set_no_id.contains_key("GIT_AUTHOR_EMAIL"));
    }
}
