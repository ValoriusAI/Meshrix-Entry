//! Focused execution and seal-verification bridge over `virtual-agent` (`0.2.0`),
//! `agents-with-profiles` (`0.3.0`), and `ahe` (`0.2.0`).

use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::{Arc, Mutex};

use crate::managed::defense::{self, runner_error};
use a4aa_dialects as _;
use ahe::model::Program as AheProgram;
use futures_util::future::LocalBoxFuture;
use orditela_sdk::runner::{self, build_stage_ahe_program, CoreRunner, RunnerLaunchOptions};
pub use orditela_sdk::runner::{
    inspect_virtual_agent_custody, SealHealthState, VirtualAgentCustodySummary,
    VirtualAgentSealHealth, VirtualBindingSummary, VirtualProfileSummary,
};

use serde_json::{json, Value};
use tokio::sync::{mpsc, oneshot};

use crate::agent::execution::{
    prompt_envelope_text, AgentDirectory, AgentExecutionSecurity, AgentExecutionSummary,
    AgentExecutor, Execution, ExecutionHandlers, ExecutionPermissionContent,
    ExecutionPermissionLocation, ExecutionPermissionOption, ExecutionPermissionPrompt,
    ExecutionPermissionResolution, ExecutionPermissionToolCall, ExecutionProgressKind,
    ExecutionResult,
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

pub fn verify_virtual_agent_seal(va_home: &Path) -> Result<VirtualAgentSealHealth> {
    runner::verify_virtual_agent_seal(va_home).map_err(runner_error)
}

pub fn build_stage_hook_program(
    allow_git_push: bool,
    hook_rule_pack_id: Option<&str>,
) -> AheProgram {
    let pack = hook_rule_pack_id.unwrap_or("meshrix-stage-guard");
    build_stage_ahe_program(
        pack,
        allow_git_push,
        pack.contains("readonly"),
        pack.contains("no-network-push") || pack.contains("no-git-push"),
    )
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
    runner::evaluate_ahe_pre_tool_use(
        program,
        prompt
            .tool_call
            .name
            .as_deref()
            .unwrap_or(&prompt.tool_call.title),
        &text_parts.join("\n"),
        prompt.tool_call.raw_input.as_ref(),
    )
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

fn stripped_keys(spec: &a4aa::AgentSpec) -> Vec<String> {
    let mut keys: Vec<String> = STRIPPED_CREDENTIAL_ENV_VARS
        .iter()
        .map(|s| s.to_string())
        .collect();
    keys.extend(
        std::env::vars_os()
            .filter_map(|(k, _)| k.into_string().ok())
            .filter(|k| is_stripped_credential_env_key(k)),
    );
    let set = match &spec.command.env {
        a4aa::EnvPolicy::Sanitized { set, .. } | a4aa::EnvPolicy::InheritAll { set } => set,
    };
    for (key, value) in set {
        if is_stripped_credential_env_key(key) {
            keys.push(key.clone())
        }
        if let a4aa::EnvValue::Source(a4aa::EnvSource::HostEnv { host_env }) = value {
            if is_stripped_credential_env_key(host_env) {
                keys.push(host_env.clone())
            }
        }
    }
    keys
}

fn scrub_spec_environment_with_git_identity(
    spec: &mut a4aa::AgentSpec,
    git_environment_scrub: bool,
    git_identity: Option<&(String, String)>,
) {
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
    candidate: &mut virtual_agent::serve::ResolvedCandidate,
    security: &AgentExecutionSecurity,
    prepared: &crate::sandbox::PreparedSandbox,
    resuming: bool,
) -> Result<()> {
    let mut profile = candidate.agent.profile().clone();
    let mut spec = candidate.agent.spec().clone();
    harden_cli_argv(&mut spec);
    let command = &spec.command;
    defense::check_launch(&security.defense, &command.program, &command.args)?;
    if let a4aa::LaneSpec::Cli(cli) = &spec.lane {
        let mut args = if resuming && !cli.resume_spawn_args.is_empty() {
            cli.resume_spawn_args.clone()
        } else {
            command.args.clone()
        };
        args.extend_from_slice(if resuming {
            &cli.resume_args
        } else {
            &cli.args
        });
        defense::check_launch(&security.defense, &command.program, &args)?;
    }
    let identity = security
        .git_environment_scrub
        .then(host_git_author_identity)
        .flatten();
    scrub_spec_environment_with_git_identity(
        &mut spec,
        security.git_environment_scrub,
        identity.as_ref(),
    );
    if matches!(&spec.lane, a4aa::LaneSpec::Serve { .. }) {
        if prepared.mode() == SandboxMode::ReadOnly {
            profile.permission = Some("read-only".into());
        } else if profile.permission.as_deref() != Some("read-only") {
            profile.permission = None;
        }
    }
    harden_serve_config(&mut spec, prepared.mode());
    prepared.wrap_a4aa_spec(&mut spec);
    candidate.agent = awp::VirtualAgent::new(profile, vec![spec]);
    Ok(())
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
}

#[async_trait::async_trait]
impl a4aa::PermissionHandler for PermissionBridge {
    async fn decide(&self, prompt: a4aa::PermissionPrompt) -> a4aa::PermissionDecision {
        let public = public_permission(prompt);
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
        _cwd: Option<PathBuf>,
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
                let plan = security.sandbox_plan.as_ref().ok_or_else(|| {
                    entry_error("managed_sandbox_unavailable", "Agent launch requires a sandbox.")
                })?;
                let mut runner: CoreRunner = plan.runner(va_home.clone())?;
                runner.set_defense_policy(security.defense.clone());
                let current = cooldowns.lock().unwrap_or_else(|p| p.into_inner()).clone();
                *runner.cooldowns().lock().unwrap_or_else(|p| p.into_inner()) = current;
                let candidates = runner.resolve_candidates_at(
                    &selector_id, security.verify_registry_seal, &awp::jiff::Timestamp::now(),
                ).map_err(runner_error)?;
                let exe = std::env::current_exe()?;
                runner.install_path_shims(&exe, "defense-shim").map_err(runner_error)?;
                let runner_dir = plan.spool_dir.join("runner");
                crate::private_fs::ensure_owned_dir(&plan.data_dir, &runner_dir)?;
                let policy_file = runner_dir.join("defense-policy.json");
                let policy_bytes = serde_json::to_vec(&security.defense).map_err(|e| {
                    entry_error("managed_defense_failed", "Cannot serialize defense policy")
                        .caused_by(e)
                })?;
                crate::private_fs::private_write_atomic(&policy_file, &policy_bytes)?;
                let work = plan.scratch_work_dir();
                let spool_home = plan.spool_dir.join("home");
                crate::private_fs::ensure_owned_dir(&plan.data_dir, &work)?;
                crate::private_fs::ensure_owned_dir(&plan.data_dir, &spool_home)?;
                let hooks = defense::mount_all_defense_hooks(
                    &work,
                    Some(&spool_home),
                    &exe,
                    Some(&policy_file),
                )?;
                let prepared = crate::sandbox::prepare_sandbox(plan)?;
                let root = prepared.effective_cwd();
                let store = virtual_agent::Store::open_if_present(&va_home)
                    .map_err(|e| entry_error("virtual_agent_store_error", "Cannot open registry").caused_by(e))?
                    .ok_or_else(|| entry_error("virtual_agent_store_missing", "Missing registry"))?;
                let doc = store.load().map_err(|e| {
                    entry_error("virtual_agent_store_error", "Cannot load registry").caused_by(e)
                })?;
                let registry_secrets = awp::RegistrySecretResolver::new(doc.secrets);
                let effective_secret_resolver: Arc<dyn a4aa::SecretResolver> =
                    Arc::new(ChainedSecretResolver {
                        registry_secrets,
                        custody_fallback: secret_resolver.clone(),
                    });

                let pack = security.hook_rule_pack_id.as_deref().unwrap_or("meshrix-stage-guard");
                let program = Arc::new(build_stage_ahe_program(pack, security.allow_git_push,
                    prepared.mode() == SandboxMode::ReadOnly || pack.contains("readonly"),
                    pack.contains("no-network-push") || pack.contains("no-git-push")));
                let downstream = Arc::new(PermissionBridge { sender: bridge_tx.clone() });
                let resume = resume
                    .map(|id| id.trim().to_owned())
                    .filter(|id| !id.is_empty());
                let resuming = resume.is_some();

                // Walk ordered candidates for session establishment; never replay
                // an already-dispatched prompt after BeforeTurn runs.
                let mut opened_session = None;
                let mut last_open_err: Option<crate::EntryError> = None;

                for mut candidate in candidates {
                    validate_request_selectors(
                        &candidate.agent,
                        model.as_deref(),
                        effort.as_deref(),
                    )?;
                    let candidate_profile = candidate.agent.profile().clone();
                    harden_virtual_agent(&mut candidate, &security, &prepared, resuming)?;
                    let options = RunnerLaunchOptions {
                        stripped_env_keys: stripped_keys(candidate.agent.spec()),
                        ahe_program: Some(program.clone()),
                        downstream_permission: Some(downstream.clone()),
                        ..Default::default()
                    };
                    // prepare_candidate installs DefensePermissionGate and the shimmed user
                    // environment. Replacing the permission handler here would bypass the gate.
                    let (hardened_agent, receipt, rejections) = runner.prepare_candidate(candidate, &options);
                    let turn_prompt = harden_turn_prompt(&prompt, &hardened_agent, &security);
                    let is_streaming_lane = matches!(
                        &hardened_agent.spec().lane,
                        a4aa::LaneSpec::Acp { .. } | a4aa::LaneSpec::Rpc(_)
                    );
                    let agent = hardened_agent.secrets(effective_secret_resolver.clone())
                        .before_turn(Arc::new(BeforePromptBridge { sender: bridge_tx.clone() }));

                    match agent
                        .open_session(
                            a4aa::SessionRequest {
                                cwd: Some(root.to_owned()),
                                resume: if resuming { resume.clone() } else { None },
                                ..Default::default()
                            },
                            event_tx.clone(),
                        )
                        .await
                    {
                        Ok(session) => {
                            opened_session = Some((
                                agent,
                                session,
                                turn_prompt,
                                is_streaming_lane,
                                receipt,
                                candidate_profile, rejections,
                            ));
                            break;
                        }
                        Err(error) => {
                            if let Some(verdict) = rejections.lock().unwrap_or_else(|p| p.into_inner()).take() {
                                defense::enforce(verdict)?;
                            }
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

                let (agent, session, turn_prompt, is_streaming_lane, custody_receipt, profile, rejections) =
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
                // The isolated Git tree must contain only the agent's output.
                hooks.restore()?;
                let cleanup_complete = close_result.is_ok();

                if let Some(verdict) = rejections.lock().unwrap_or_else(|p| p.into_inner()).take() {
                    defense::enforce(verdict)?;
                }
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

        let shim = PathBuf::from(std::env::var_os("ORDITELA_DEFENSE_SHIM_DIR").unwrap());
        assert_eq!(
            std::env::split_paths(&std::env::var_os("PATH").unwrap()).next(),
            Some(shim.clone())
        );
        assert!(shim.join("rm").is_file());
        assert!(Path::new(".claude/settings.json").is_file());
        assert!(Path::new(".codex/hooks.json").is_file());
        assert!(std::fs::write(shim.join("rm"), "tamper").is_err());
        assert!(std::fs::write(".claude/settings.json", "tamper").is_err());
        assert!(std::fs::write(".codex/hooks.json", "tamper").is_err());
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
                temp.with_file_name("runner").join("cow/turn/workspace")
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

        let dir = CoreRunner::open(temp.path().join("runner"), va_home).unwrap();
        let now = awp::jiff::Timestamp::now();
        let chain = dir
            .resolve_candidates_at("role.worker.default", true, &now)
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
            .resolve_candidates_at("role.worker.default", true, &now)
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
        scrub_spec_environment_with_git_identity(&mut with_id, true, Some(&identity));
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
        scrub_spec_environment_with_git_identity(&mut without_id, true, None);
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
