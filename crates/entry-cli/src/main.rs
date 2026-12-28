//! Meshrix Entry — managed-device CLI on `entry-core`.
//!
//! Command families:
//! - `managed`  organization-governed device lifecycle: configure the Meshrix
//!   server origin, enroll with an organization token, run the canonical managed
//!   runtime, and read durable task records and spooled output.
//! - `mailbox`  active local scanner and stdio JSON-RPC / MCP server over the
//!   durable Endpoint Mailbox (`list`, `read`, `claim`, `ack`, `apply-patch`,
//!   `mcp` / `serve-stdio`).

use std::path::PathBuf;

use clap::{Parser, Subcommand};
use meshrix_entry_core::bootstrap::Bootstrap;

#[derive(Parser)]
#[command(
    name = "meshrix-entry",
    version,
    about = "Meshrix Entry managed-device client — native binary"
)]
struct Cli {
    #[command(flatten)]
    bootstrap: Bootstrap,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Managed Endpoint lifecycle: organization-governed enrollment,
    /// configuration status and the canonical local managed runtime.
    Managed {
        #[command(subcommand)]
        command: ManagedCommand,
    },
    /// Durable Endpoint Mailbox active scanner and stdio JSON-RPC / MCP server
    /// for scheduled local Agents.
    Mailbox {
        #[command(subcommand)]
        command: MailboxCommand,
    },
    /// Unified coordination settings and smooth handoff with the LicoUp plugin.
    Coordination {
        #[command(subcommand)]
        command: CoordinationCommand,
    },
}

#[derive(Subcommand, Debug)]
enum CoordinationCommand {
    /// Show canonical coordination settings and live peer discovery state.
    Status,
    /// Atomically update canonical coordination settings and notify any online peer.
    Set {
        #[arg(long)]
        auto_takeover: Option<bool>,
        #[arg(long)]
        auto_forward: Option<bool>,
    },
    /// Smoothly hand off active /wake ownership to the target peer.
    Handoff {
        #[arg(long, value_parser = ["standalone", "licoup-plugin"])]
        to: String,
    },
}

#[derive(Subcommand)]
enum ManagedCommand {
    /// Report managed configuration and enrollment state.
    Status,
    /// Configure the managed server origin (self-hosted HTTPS; loopback
    /// HTTP only with --allow-loopback-http for development).
    Init {
        #[arg(long)]
        origin: String,
        #[arg(long)]
        allow_loopback_http: bool,
        /// Optional PEM file of a private CA for self-hosted TLS.
        #[arg(long)]
        private_ca_pem_file: Option<PathBuf>,
    },
    /// Pair this device through the account portal (or direct token enrollment on token-only servers) after managed init --origin.
    Login {
        #[arg(long)]
        organization: String,
        #[arg(long)]
        capability: String,
        #[arg(long)]
        label: String,
        /// Optional enrollment token for token-only JS servers (prefer --token-stdin).
        #[arg(long)]
        token: Option<String>,
        /// Read enrollment token from stdin for token-only JS servers.
        #[arg(long)]
        token_stdin: bool,
    },
    /// Recover a confirmed registration using the one-time completion code from the website (stdin).
    Finish,
    /// Enroll with a token piped on stdin. Interactive terminals are refused.
    Enroll,
    /// Run the canonical managed device runtime (headless unattended form).
    /// A second concurrent launch refuses to start a competing owner.
    Run,
    /// List durable managed task records (journal view — safe while the
    /// service runs elsewhere).
    Tasks,
    /// Read one bounded chunk of a task's spooled output.
    Output {
        #[arg(long)]
        task_id: String,
        #[arg(long, default_value = "stdout")]
        stream: String,
        #[arg(long, default_value_t = 0)]
        offset: u64,
    },
    /// Gracefully drain in-flight tasks without accepting new work.
    Drain {
        /// Optional path to `managed.config.json`, its `managed/` directory, or profile data dir.
        #[arg(long)]
        config: Option<PathBuf>,
        /// Exit 0 cleanly once in-flight tasks and uploads settle so launchd/systemd respawns the updated binary.
        #[arg(long, conflicts_with_all = ["cancel", "status"])]
        restart: bool,
        /// Cancel an active drain and resume claiming new tasks without restarting.
        #[arg(long, conflicts_with_all = ["restart", "status"])]
        cancel: bool,
        /// Inspect current drain state, in-flight tasks, and pending uploads.
        #[arg(long, conflicts_with_all = ["restart", "cancel"])]
        status: bool,
        /// Optional operator reason recorded in `drain.json`.
        #[arg(long)]
        reason: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
enum MailboxCommand {
    /// List durable Mailbox items (`policy`, `dispatch`, `step-ready`, `verdict`, `patch`, `approval`).
    List {
        #[arg(long)]
        kind: Option<String>,
        #[arg(long)]
        state: Option<String>,
        #[arg(long)]
        task_id: Option<String>,
        #[arg(long)]
        workflow_id: Option<String>,
        #[arg(long)]
        limit: Option<usize>,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Read a durable Mailbox item by `itemId` (including decoded UTF-8 patch text).
    Read {
        #[arg(long)]
        item_id: String,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Claim an unacknowledged Mailbox item under a bounded lease token.
    Claim {
        #[arg(long)]
        item_id: String,
        #[arg(long, default_value = "local-agent")]
        claimant: String,
        #[arg(long, default_value_t = 300_000)]
        lease_ms: u64,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Acknowledge completion of a Mailbox item.
    Ack {
        #[arg(long)]
        item_id: String,
        #[arg(long)]
        claimant: Option<String>,
        #[arg(long)]
        claim_token: Option<String>,
        #[arg(long)]
        note: Option<String>,
        #[arg(long)]
        applied_commit_sha: Option<String>,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Apply a validated `<= 128 KiB` unified git text patch from the Mailbox in an isolated worktree.
    ApplyPatch {
        #[arg(long)]
        item_id: String,
        #[arg(long)]
        worktree: PathBuf,
        #[arg(long)]
        task_id: Option<String>,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Serve the local stdio JSON-RPC 2.0 / MCP active Mailbox scanner (`serve-stdio` alias).
    #[command(visible_alias = "serve-stdio")]
    Mcp,
}

#[tokio::main(flavor = "multi_thread")]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .init();
    let cli = Cli::parse();

    let data_dir = cli.bootstrap.data_dir()?;
    match &cli.command {
        Command::Managed { command } => {
            managed_ops::run(&data_dir, cli.bootstrap.wrap_secret()?, command).await
        }
        Command::Mailbox { command } => mailbox_ops::run(&data_dir, command),
        Command::Coordination { command } => coordination_ops::run(&data_dir, command).await,
    }
}

/* --------------------------- coordination ops --------------------------- */

mod coordination_ops {
    use std::path::Path;

    use anyhow::bail;
    use meshrix_entry_core::managed::coordination::{
        load_coordination, probe_peer, request_handoff, update_and_notify_coordination,
        CoordinationPeerKind,
    };
    use serde_json::json;

    use super::CoordinationCommand;

    pub async fn run(data_dir: &Path, command: &CoordinationCommand) -> anyhow::Result<()> {
        match command {
            CoordinationCommand::Status => {
                let coord = load_coordination(data_dir)?;
                let standalone = probe_peer(data_dir, CoordinationPeerKind::Standalone).await;
                let licoup_plugin = probe_peer(data_dir, CoordinationPeerKind::LicoupPlugin).await;
                let carrier_owner = if standalone.as_ref().is_some_and(|p| p.carrier_active) {
                    "standalone"
                } else if licoup_plugin.as_ref().is_some_and(|p| p.carrier_active) {
                    "licoup-plugin"
                } else {
                    "none"
                };
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "coordination": coord,
                        "carrierOwner": carrier_owner,
                        "standalonePeer": standalone,
                        "licoupPluginPeer": licoup_plugin,
                    }))?
                );
                Ok(())
            }
            CoordinationCommand::Set {
                auto_takeover,
                auto_forward,
            } => {
                if auto_takeover.is_none() && auto_forward.is_none() {
                    bail!("pass at least one of --auto-takeover or --auto-forward");
                }
                let updated = update_and_notify_coordination(
                    data_dir,
                    CoordinationPeerKind::Standalone,
                    None,
                    *auto_takeover,
                    *auto_forward,
                )
                .await?;
                // Also notify standalone peer if CLI is invoking externally while GUI/daemon runs.
                if let Err(err) =
                    meshrix_entry_core::managed::coordination::notify_coordination_changed(
                        data_dir,
                        CoordinationPeerKind::Standalone,
                        updated.revision,
                    )
                    .await
                {
                    tracing::debug!(code = %err.code(), "standalone peer coordination notification skipped");
                }
                println!("{}", serde_json::to_string_pretty(&updated)?);
                Ok(())
            }
            CoordinationCommand::Handoff { to } => {
                let target = CoordinationPeerKind::parse(to)
                    .ok_or_else(|| anyhow::anyhow!("unknown handoff target '{to}'"))?;
                let from = target.other();
                let ready = request_handoff(data_dir, from, target, true).await?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "from": from.as_str(),
                        "to": target.as_str(),
                        "handoffReady": ready,
                    }))?
                );
                Ok(())
            }
        }
    }
}

/* --------------------------- mailbox scanner --------------------------- */

mod mailbox_ops {
    use std::io::BufReader;
    use std::path::Path;

    use anyhow::bail;
    use serde_json::json;

    use meshrix_entry_core::managed::mailbox::{
        MailboxItemKind, MailboxItemState, MailboxListFilter, MailboxStore,
    };
    use meshrix_entry_core::managed::mailbox_rpc::serve_mailbox_stdio;
    use meshrix_entry_core::managed::pipeline::apply_mailbox_patch_in_worktree;

    use super::MailboxCommand;

    pub fn run(data_dir: &Path, command: &MailboxCommand) -> anyhow::Result<()> {
        if matches!(command, MailboxCommand::Mcp) {
            let stdin = std::io::stdin();
            let stdout = std::io::stdout();
            let reader = BufReader::new(stdin.lock());
            let writer = stdout.lock();
            serve_mailbox_stdio(data_dir, reader, writer)?;
            return Ok(());
        }

        let output = execute_to_value(data_dir, command)?;
        println!("{}", serde_json::to_string_pretty(&output)?);
        Ok(())
    }

    pub fn execute_to_value(
        data_dir: &Path,
        command: &MailboxCommand,
    ) -> anyhow::Result<serde_json::Value> {
        let store = MailboxStore::open(data_dir)?;
        match command {
            MailboxCommand::List {
                kind,
                state,
                task_id,
                workflow_id,
                limit,
                json: _,
            } => {
                let parsed_kind = match kind.as_deref() {
                    Some(raw) => Some(
                        MailboxItemKind::parse(raw)
                            .ok_or_else(|| anyhow::anyhow!("unknown mailbox kind '{raw}'"))?,
                    ),
                    None => None,
                };
                let parsed_state = match state.as_deref() {
                    Some(raw) => Some(
                        MailboxItemState::parse(raw)
                            .ok_or_else(|| anyhow::anyhow!("unknown mailbox state '{raw}'"))?,
                    ),
                    None => None,
                };
                let items = store.list(&MailboxListFilter {
                    kind: parsed_kind,
                    state: parsed_state,
                    task_id: task_id.clone(),
                    workflow_id: workflow_id.clone(),
                    limit: *limit,
                })?;
                Ok(json!({ "items": items }))
            }
            MailboxCommand::Read { item_id, json: _ } => {
                let Some(item) = store.read(item_id)? else {
                    bail!("mailbox_item_not_found: {item_id}");
                };
                Ok(json!({ "item": item }))
            }
            MailboxCommand::Claim {
                item_id,
                claimant,
                lease_ms,
                json: _,
            } => {
                let item = store.claim(item_id, claimant, *lease_ms)?;
                Ok(json!({ "item": item }))
            }
            MailboxCommand::Ack {
                item_id,
                claimant,
                claim_token,
                note,
                applied_commit_sha,
                json: _,
            } => {
                let item = store.ack(
                    item_id,
                    claimant.as_deref(),
                    claim_token.as_deref(),
                    note.as_deref(),
                    applied_commit_sha.as_deref(),
                )?;
                Ok(json!({ "item": item }))
            }
            MailboxCommand::ApplyPatch {
                item_id,
                worktree,
                task_id,
                json: _,
            } => {
                if !worktree.is_absolute() {
                    bail!("--worktree must be an absolute directory path");
                }
                let snap = apply_mailbox_patch_in_worktree(
                    data_dir,
                    &store,
                    item_id,
                    worktree,
                    task_id.as_deref(),
                )?;
                Ok(json!({
                    "itemId": item_id,
                    "headSha": snap.head_sha,
                    "treeSha": snap.tree_sha,
                    "clean": snap.clean,
                    "requiresPrivacyGateReaudit": true,
                }))
            }
            MailboxCommand::Mcp => Ok(json!({})),
        }
    }
}

/* --------------------------- managed lifecycle --------------------------- */

mod managed_ops {
    use std::io::{IsTerminal, Read};
    use std::path::{Path, PathBuf};

    use anyhow::{bail, Context};
    use serde_json::{json, Value};

    use meshrix_entry_core::managed::config::{
        device_credential, load_managed_config, save_managed_config, select_managed_custody,
        set_server_origin, ManagedConfig,
    };
    use meshrix_entry_core::managed::drain::{
        clear_drain_state, drain_path, read_drain_state, signal_running_daemon, write_drain_state,
        DrainMode,
    };
    use meshrix_entry_core::managed::journal;
    use meshrix_entry_core::managed::runtime::{
        published_capabilities, ManagedRunOutcome, ManagedRuntime,
    };
    use meshrix_entry_core::managed::service::ManagedService;
    use meshrix_entry_core::managed::transport::ManagedTransport;

    /// Resolve the on-disk executable path from startup `argv[0]` (absolute
    /// path, relative path against startup `CWD`, or `$PATH` lookup) without
    /// consulting `/proc/self/exe`, which can point to a deleted inode after an
    /// in-place binary upgrade.
    #[cfg(unix)]
    pub(super) fn resolve_reexec_executable(
        argv0: Option<&std::ffi::OsStr>,
        cwd: Option<&Path>,
        path_env: Option<&std::ffi::OsStr>,
    ) -> Option<PathBuf> {
        let raw = argv0.filter(|s| !s.is_empty())?;
        let path = PathBuf::from(raw);
        if path.is_absolute() {
            return Some(path);
        }
        if raw.to_string_lossy().contains(std::path::MAIN_SEPARATOR) {
            return cwd.map(|dir| dir.join(&path));
        }
        if let Some(paths) = path_env {
            for dir in std::env::split_paths(paths) {
                let candidate = dir.join(&path);
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
        None
    }

    fn resolve_drain_data_dir(default_data_dir: &Path, config_arg: Option<&Path>) -> PathBuf {
        let Some(path) = config_arg else {
            return default_data_dir.to_path_buf();
        };
        if path.file_name().and_then(|n| n.to_str()) == Some("managed.config.json") {
            if let Some(managed_parent) = path.parent() {
                if managed_parent.file_name().and_then(|n| n.to_str()) == Some("managed") {
                    if let Some(root) = managed_parent.parent() {
                        return root.to_path_buf();
                    }
                }
                return managed_parent.to_path_buf();
            }
        }
        if path.file_name().and_then(|n| n.to_str()) == Some("managed") {
            if let Some(root) = path.parent() {
                return root.to_path_buf();
            }
        }
        path.to_path_buf()
    }

    use super::ManagedCommand;

    fn enrollment_token(mut input: impl Read, terminal: bool) -> anyhow::Result<String> {
        if terminal {
            bail!("pipe the enrollment token on stdin");
        }
        let mut buffer = String::new();
        input.read_to_string(&mut buffer)?;
        let token = buffer.trim().to_string();
        if token.is_empty() {
            bail!("an enrollment token is required");
        }
        Ok(token)
    }

    #[test]
    fn enrollment_requires_nonempty_nonterminal_input() {
        assert!(enrollment_token(&b"fixture"[..], true).is_err());
        assert!(enrollment_token(&b""[..], false).is_err());
        assert!(enrollment_token(&b"  \r\n"[..], false).is_err());
        assert_eq!(
            enrollment_token(&b"fixture\n"[..], false).unwrap(),
            "fixture"
        );
    }

    fn transport_for(
        config: &ManagedConfig,
        credential: Option<&str>,
    ) -> anyhow::Result<ManagedTransport> {
        Ok(if config.allow_insecure_loopback_http {
            ManagedTransport::new_development(
                &config.server_origin,
                credential,
                config.private_ca_pem.as_deref(),
            )?
        } else {
            ManagedTransport::new(
                &config.server_origin,
                credential,
                config.private_ca_pem.as_deref(),
            )?
        })
    }

    pub async fn run(
        data_dir: &Path,
        wrap_secret: Option<[u8; 32]>,
        command: &ManagedCommand,
    ) -> anyhow::Result<()> {
        match command {
            ManagedCommand::Status => {
                let service = ManagedService::open(data_dir.to_path_buf());
                let va_custody = service.virtual_agent_custody_status().ok();
                match load_managed_config(data_dir)? {
                    None => println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "state": "unconfigured",
                            "virtualAgent": va_custody,
                        }))?
                    ),
                    Some(config) => println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "state": if config.configured() { "enrolled" } else { "configured" },
                            "serverOrigin": config.server_origin,
                            "endpointId": config.endpoint_id,
                            "organizationId": config.organization_id,
                            "capabilities": published_capabilities(&config)
                                .iter()
                                .map(|cap| cap.capability_id.clone())
                                .collect::<Vec<_>>(),
                            "virtualAgent": va_custody,
                        }))?
                    ),
                }
                Ok(())
            }
            ManagedCommand::Init {
                origin,
                allow_loopback_http,
                private_ca_pem_file,
            } => {
                let _owner = ManagedService::open(data_dir.to_path_buf()).registration_lock()?;
                let mut config = load_managed_config(data_dir)?.unwrap_or_default();
                config.allow_insecure_loopback_http = *allow_loopback_http;
                set_server_origin(&mut config, origin)?;
                if let Some(path) = private_ca_pem_file {
                    config.private_ca_pem = Some(std::fs::read_to_string(path)?);
                }
                save_managed_config(data_dir, &config)?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "state": "configured",
                        "serverOrigin": config.server_origin,
                    }))?
                );
                Ok(())
            }
            ManagedCommand::Login {
                organization,
                capability,
                label,
                token,
                token_stdin,
            } => {
                let service = ManagedService::open(data_dir.to_path_buf());
                let custody = select_managed_custody(data_dir, wrap_secret)?;
                if token.is_some() && *token_stdin {
                    bail!("specify either --token or --token-stdin, not both");
                }
                if token.is_some() || *token_stdin {
                    let _owner = service.registration_lock()?;
                    let mut config = load_managed_config(data_dir)?
                        .context("run `managed init --origin <https://...>` first")?;
                    let raw_token = if let Some(t) = token {
                        t.clone()
                    } else {
                        let mut buf = String::new();
                        std::io::stdin().read_to_string(&mut buf)?;
                        buf
                    };
                    let trimmed = raw_token.trim();
                    if trimmed.is_empty() {
                        bail!("enrollment token must not be empty");
                    }
                    let credential = device_credential(&config, custody.as_ref())?;
                    let transport = transport_for(&config, None)?;
                    let response = transport
                        .enroll(trimmed, &credential, &published_capabilities(&config))
                        .await?;
                    config.endpoint_id = Some(response.device.endpoint_id.clone());
                    config.organization_id = Some(response.device.organization_id.clone());
                    config.tenant_id = Some(response.device.tenant_id.clone());
                    save_managed_config(data_dir, &config)?;
                    println!(
                        "{}",
                        serde_json::to_string(&json!({
                            "state": "enrolled",
                            "endpointId": response.endpoint.endpoint_id,
                            "organizationId": response.endpoint.organization_id,
                        }))?
                    );
                    return Ok(());
                }
                let result = service
                    .login(custody.as_ref(), organization, capability, label, |prompt| {
                        eprintln!(
                            "Open {} in your own browser.\nOne-time device code: {}\nConfirm the device, organization and operation. Waiting for approval...",
                            prompt.url, prompt.code
                        );
                    })
                    .await?;
                println!(
                    "{}",
                    serde_json::to_string(&json!({
                        "state": "enrolled",
                        "organizationId": result.organization_id,
                        "endpointId": result.endpoint_id,
                    }))?
                );
                Ok(())
            }
            ManagedCommand::Finish => {
                let service = ManagedService::open(data_dir.to_path_buf());
                let custody = select_managed_custody(data_dir, wrap_secret)?;
                eprintln!("Enter the completion code shown on the account website:");
                let mut code = String::new();
                std::io::stdin().read_line(&mut code)?;
                let receipt = service.finish_login(custody.as_ref(), code.trim()).await?;
                println!(
                    "{}",
                    serde_json::to_string(&json!({
                        "state": "enrolled",
                        "organizationId": receipt.organization_id,
                        "endpointId": receipt.endpoint_id,
                    }))?
                );
                Ok(())
            }
            ManagedCommand::Enroll => {
                let _owner = ManagedService::open(data_dir.to_path_buf()).registration_lock()?;
                let mut config = load_managed_config(data_dir)?
                    .context("run `managed init --origin <https://...>` first")?;
                let stdin = std::io::stdin();
                let token = enrollment_token(stdin.lock(), stdin.is_terminal())?;
                let custody = select_managed_custody(data_dir, wrap_secret)?;
                let credential = device_credential(&config, custody.as_ref())?;
                let transport = transport_for(&config, None)?;
                let response = transport
                    .enroll(&token, &credential, &published_capabilities(&config))
                    .await?;
                config.endpoint_id = Some(response.device.endpoint_id.clone());
                config.organization_id = Some(response.device.organization_id.clone());
                config.tenant_id = Some(response.device.tenant_id.clone());
                save_managed_config(data_dir, &config)?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "endpointId": response.endpoint.endpoint_id,
                        "organizationId": response.endpoint.organization_id,
                        "state": response.endpoint.state,
                    }))?
                );
                Ok(())
            }
            ManagedCommand::Tasks => {
                let service = ManagedService::open(data_dir.to_path_buf());
                let records = service.tasks()?;
                let rows: Vec<Value> = records
                    .iter()
                    .map(|r| {
                        json!({
                            "taskId": r.task_id,
                            "capabilityId": r.capability_id,
                            "state": r.state,
                            "outcome": r.outcome.as_ref().map(|o| serde_json::to_value(o.state).unwrap_or(Value::Null)),
                            "errorCode": r.outcome.as_ref().and_then(|o| o.error_code.clone()),
                        })
                    })
                    .collect();
                println!("{}", serde_json::to_string_pretty(&json!(rows))?);
                Ok(())
            }
            ManagedCommand::Output {
                task_id,
                stream,
                offset,
            } => {
                let stream = match stream.as_str() {
                    "stdout" => meshrix_entry_core::managed::runtime::ManagedOutputStream::Stdout,
                    "stderr" => meshrix_entry_core::managed::runtime::ManagedOutputStream::Stderr,
                    other => bail!("unknown stream {other} — stdout|stderr"),
                };
                let chunk = meshrix_entry_core::managed::runtime::read_task_output(
                    data_dir, task_id, stream, *offset, 65_536,
                )?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "offset": chunk.offset,
                        "nextOffset": chunk.next_offset,
                        "totalBytes": chunk.total_bytes,
                        "bytes": String::from_utf8_lossy(&chunk.bytes),
                    }))?
                );
                Ok(())
            }
            ManagedCommand::Drain {
                config,
                restart,
                cancel,
                status,
                reason,
            } => {
                let effective_dir = resolve_drain_data_dir(data_dir, config.as_deref());
                let mut signalled_pid: Option<u32> = None;
                let state = if *status {
                    read_drain_state(&effective_dir)?
                } else if *cancel {
                    let _ = clear_drain_state(&effective_dir)?;
                    signalled_pid = signal_running_daemon(&effective_dir).await;
                    None
                } else {
                    let mode = if *restart {
                        DrainMode::RestartOnce
                    } else {
                        DrainMode::Pause
                    };
                    let written = write_drain_state(&effective_dir, mode, reason.clone())?;
                    signalled_pid = signal_running_daemon(&effective_dir).await;
                    Some(written)
                };
                let records = journal::list_records(&effective_dir).unwrap_or_default();
                let in_flight = records
                    .iter()
                    .filter(|r| matches!(r.state.as_str(), "accepted" | "launched"))
                    .count();
                let pending_uploads = records
                    .iter()
                    .filter(|r| {
                        r.state == "resolved" || (r.state == "quarantined" && !r.upload_complete)
                    })
                    .count();
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "draining": state.is_some(),
                        "mode": state.as_ref().map(|s| s.mode),
                        "requestedAt": state.as_ref().map(|s| s.requested_at.as_str()),
                        "reason": state.as_ref().and_then(|s| s.reason.as_deref()),
                        "drainFile": drain_path(&effective_dir),
                        "inFlightTasks": in_flight,
                        "pendingUploads": pending_uploads,
                        "signalledDaemonPid": signalled_pid,
                    }))?
                );
                Ok(())
            }
            ManagedCommand::Run => {
                #[cfg(unix)]
                let (reexec_executable, reexec_args) = {
                    let mut args_os = std::env::args_os();
                    let argv0 = args_os.next();
                    let rest: Vec<std::ffi::OsString> = args_os.collect();
                    let cwd = std::env::current_dir().ok();
                    let path_env = std::env::var_os("PATH");
                    let resolved = resolve_reexec_executable(
                        argv0.as_deref(),
                        cwd.as_deref(),
                        path_env.as_deref(),
                    );
                    (resolved, rest)
                };
                let config = load_managed_config(data_dir)?
                    .context("run `managed init --origin <https://...>` first")?;
                if !config.configured() {
                    bail!("this device is not enrolled; run `managed enroll` first");
                }
                let custody = select_managed_custody(data_dir, wrap_secret)?;
                let credential = device_credential(&config, custody.as_ref())?;
                let secret_resolver = std::sync::Arc::new(
                    meshrix_entry_core::agent::secrets::CustodySecretResolver {
                        custody: std::sync::Arc::from(custody),
                    },
                );
                let registry = match config.virtual_agent_home.as_deref() {
                    Some(explicit) => meshrix_entry_core::agent::VirtualAgentDirectory::open_at(
                        PathBuf::from(explicit),
                        secret_resolver,
                    ),
                    None => meshrix_entry_core::agent::VirtualAgentDirectory::open_default(
                        secret_resolver,
                    ),
                };
                let runtime = if config.allow_insecure_loopback_http {
                    ManagedRuntime::new_development(data_dir, config, &credential)?
                } else {
                    ManagedRuntime::new(data_dir, config, &credential)?
                }
                .with_agent_directory(registry);
                #[cfg(unix)]
                let reload = {
                    use tokio::signal::unix::{signal, SignalKind};
                    let mut hangup = signal(SignalKind::hangup())?;
                    let mut usr1 = signal(SignalKind::user_defined1())?;
                    let control = runtime.control_handle();
                    let dd_usr1 = data_dir.to_path_buf();
                    tokio::spawn(async move {
                        loop {
                            tokio::select! {
                                Some(_) = hangup.recv() => {
                                    control.reload_config();
                                }
                                Some(_) = usr1.recv() => {
                                    if let Err(err) = write_drain_state(
                                        &dd_usr1,
                                        DrainMode::RestartOnce,
                                        Some("SIGUSR1".to_string()),
                                    ) {
                                        tracing::warn!(code = %err.code(), "failed writing drain.json on SIGUSR1");
                                    }
                                    control.reload_config();
                                }
                                else => break,
                            }
                        }
                    })
                };
                let stop = runtime.stop_handle();
                let control_for_peer = runtime.control_handle();
                let stop_for_peer = stop.clone();
                let dd_for_peer = data_dir.to_path_buf();
                let endpoint_id_for_peer = load_managed_config(data_dir)
                    .ok()
                    .flatten()
                    .and_then(|c| c.endpoint_id);
                let (handoff_done_tx, handoff_done_rx) = tokio::sync::watch::channel(false);
                let peer_handler: std::sync::Arc<
                    dyn meshrix_entry_core::managed::coordination::PeerControlHandler,
                > = std::sync::Arc::new(CliStandalonePeerHandler {
                    data_dir: dd_for_peer,
                    endpoint_id: endpoint_id_for_peer,
                    control: control_for_peer,
                    stop: stop_for_peer,
                    drained_rx: handoff_done_rx,
                });
                let peer_guard = meshrix_entry_core::managed::coordination::start_peer_server(
                    data_dir,
                    meshrix_entry_core::managed::coordination::CoordinationPeerKind::Standalone,
                    peer_handler,
                )
                .await
                .ok();
                let control_for_ctrl_c = runtime.control_handle();
                let ctrl_c_task = tokio::spawn(async move {
                    if let Err(err) = tokio::signal::ctrl_c().await {
                        tracing::warn!(%err, "ctrl_c signal listener failed; initiating graceful stop");
                    }
                    stop.store(true, std::sync::atomic::Ordering::SeqCst);
                    control_for_ctrl_c.reload_config();
                });
                let result = runtime.run_with_outcome().await;
                if handoff_done_tx.send(true).is_err() {
                    tracing::trace!("handoff completion waiter already dropped");
                }
                ctrl_c_task.abort();
                #[cfg(unix)]
                reload.abort();
                drop(peer_guard);
                drop(runtime);
                let outcome = result?;
                if outcome == ManagedRunOutcome::RestartRequested {
                    #[cfg(unix)]
                    {
                        use std::os::unix::process::CommandExt;
                        let exec_path = reexec_executable.context(
                            "managed drain restart requested, but could not resolve on-disk executable path from argv[0]",
                        )?;
                        eprintln!(
                            "meshrix-entry: graceful drain complete; re-executing {} in place",
                            exec_path.display()
                        );
                        let err = std::process::Command::new(&exec_path)
                            .args(&reexec_args)
                            .exec();
                        return Err(anyhow::Error::new(err).context(format!(
                            "failed to re-execute {} after graceful drain",
                            exec_path.display()
                        )));
                    }
                }
                Ok(())
            }
        }
    }

    struct CliStandalonePeerHandler {
        data_dir: PathBuf,
        endpoint_id: Option<String>,
        control: meshrix_entry_core::managed::runtime::ManagedRuntimeControl,
        stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
        drained_rx: tokio::sync::watch::Receiver<bool>,
    }

    #[async_trait::async_trait]
    impl meshrix_entry_core::managed::coordination::PeerControlHandler for CliStandalonePeerHandler {
        async fn describe(&self) -> meshrix_entry_core::managed::coordination::PeerDescribeResult {
            let coord =
                meshrix_entry_core::managed::coordination::load_coordination(&self.data_dir)
                    .unwrap_or_default();
            let forwarding = coord.auto_forward_to_licoup
                && meshrix_entry_core::managed::coordination::probe_peer(
                    &self.data_dir,
                    meshrix_entry_core::managed::coordination::CoordinationPeerKind::LicoupPlugin,
                )
                .await
                .is_some();
            meshrix_entry_core::managed::coordination::PeerDescribeResult {
                peer: meshrix_entry_core::managed::coordination::CoordinationPeerKind::Standalone,
                pid: std::process::id(),
                carrier_active: !*self.drained_rx.borrow(),
                forwarding_to_licoup: forwarding,
                in_flight_stage: None,
                reload_on_sighup: Some(cfg!(unix)),
                coordination_revision: coord.revision,
                last_checkpoint_seq:
                    meshrix_entry_core::managed::coordination::latest_checkpoint_seq(&self.data_dir),
                endpoint_id: self.endpoint_id.clone(),
            }
        }

        async fn on_coordination_changed(&self, _revision: u64) {
            self.control.reload_config();
        }

        async fn on_handoff_request(
            &self,
            _target: meshrix_entry_core::managed::coordination::CoordinationPeerKind,
            drain_current_stage: bool,
        ) -> meshrix_entry_core::Result<meshrix_entry_core::managed::coordination::HandoffReadyResult>
        {
            self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
            self.control.reload_config();
            if drain_current_stage {
                let mut rx = self.drained_rx.clone();
                while !*rx.borrow() {
                    if rx.changed().await.is_err() {
                        break;
                    }
                }
            }
            Ok(
                meshrix_entry_core::managed::coordination::HandoffReadyResult {
                    endpoint_id: self.endpoint_id.clone(),
                    last_checkpoint_seq:
                        meshrix_entry_core::managed::coordination::latest_checkpoint_seq(
                            &self.data_dir,
                        ),
                    drained: true,
                    transition: "shutdown".to_string(),
                },
            )
        }
    }
}

#[cfg(test)]
mod managed_cli_tests {
    use clap::Parser;
    use meshrix_entry_core::custody::lock::KernelFileLock;
    use meshrix_entry_core::managed::config::managed_dir;
    use meshrix_entry_core::managed::mailbox::MailboxStore;
    use serde_json::json;

    use super::{mailbox_ops, Cli, Command, MailboxCommand};

    #[test]
    fn managed_init_refuses_held_runtime_lock() {
        let dir =
            std::env::temp_dir().join(format!("meshrix-cli-lock-test-{}", std::process::id()));
        if std::fs::remove_dir_all(&dir).is_err() {
            // Best-effort test directory cleanup.
        }
        std::fs::create_dir_all(&dir).unwrap();
        let lock_dir = managed_dir(&dir);
        let _owner = KernelFileLock::try_acquire(&lock_dir, "runtime.owner.lock")
            .unwrap()
            .expect("the fixture lock must be held");
        let result = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(super::managed_ops::run(
                &dir,
                None,
                &super::ManagedCommand::Init {
                    origin: "https://example.invalid".to_string(),
                    allow_loopback_http: false,
                    private_ca_pem_file: None,
                },
            ));
        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("managed_runtime_busy"));
        if std::fs::remove_dir_all(&dir).is_err() {
            // Best-effort test directory cleanup.
        }
    }

    #[test]
    fn mailbox_cli_list_read_claim_ack_and_mcp_subcommands() {
        let mcp_cli = Cli::try_parse_from(["meshrix-entry", "mailbox", "mcp"]).unwrap();
        assert!(matches!(
            mcp_cli.command,
            Command::Mailbox {
                command: MailboxCommand::Mcp
            }
        ));
        let alias_cli = Cli::try_parse_from(["meshrix-entry", "mailbox", "serve-stdio"]).unwrap();
        assert!(matches!(
            alias_cli.command,
            Command::Mailbox {
                command: MailboxCommand::Mcp
            }
        ));

        let dir =
            std::env::temp_dir().join(format!("meshrix-cli-mailbox-test-{}", std::process::id()));
        if std::fs::remove_dir_all(&dir).is_err() {
            // Best-effort test directory cleanup.
        }
        std::fs::create_dir_all(&dir).unwrap();

        let store = MailboxStore::open(&dir).unwrap();
        let ready = store
            .ingest_raw(
                Some("item.ready.cli01"),
                &json!({
                    "kind": "workflow.step.ready",
                    "workflowId": "wf_cli_01",
                    "stepId": "step_verify_01",
                    "repository": "meshrix/client",
                    "candidateRef": "refs/heads/cand/task-cli-01",
                    "baseSha": "1".repeat(40),
                    "headSha": "2".repeat(40),
                    "treeSha": "3".repeat(40),
                    "issuedAt": 1700000000000i64
                }),
                &[],
                None,
                None,
            )
            .unwrap();
        assert_eq!(ready.item_id, "item.ready.cli01");

        let listed = mailbox_ops::execute_to_value(
            &dir,
            &MailboxCommand::List {
                kind: Some("step-ready".to_string()),
                state: Some("pending".to_string()),
                task_id: None,
                workflow_id: Some("wf_cli_01".to_string()),
                limit: Some(10),
                json: true,
            },
        )
        .unwrap();
        assert_eq!(listed["items"].as_array().unwrap().len(), 1);

        let claimed = mailbox_ops::execute_to_value(
            &dir,
            &MailboxCommand::Claim {
                item_id: "item.ready.cli01".to_string(),
                claimant: "scheduled-reviewer".to_string(),
                lease_ms: 60_000,
                json: true,
            },
        )
        .unwrap();
        let token = claimed["item"]["claim"]["claimToken"]
            .as_str()
            .unwrap()
            .to_string();
        assert_eq!(claimed["item"]["state"], "claimed");

        let read_res = mailbox_ops::execute_to_value(
            &dir,
            &MailboxCommand::Read {
                item_id: "item.ready.cli01".to_string(),
                json: true,
            },
        )
        .unwrap();
        assert_eq!(
            read_res["item"]["metadata"]["candidateRef"],
            "refs/heads/cand/task-cli-01"
        );

        let acked = mailbox_ops::execute_to_value(
            &dir,
            &MailboxCommand::Ack {
                item_id: "item.ready.cli01".to_string(),
                claimant: Some("scheduled-reviewer".to_string()),
                claim_token: Some(token),
                note: Some("reviewed candidate".to_string()),
                applied_commit_sha: None,
                json: true,
            },
        )
        .unwrap();
        assert_eq!(acked["item"]["state"], "acked");

        if std::fs::remove_dir_all(&dir).is_err() {
            // Best-effort test directory cleanup.
        }
    }

    #[test]
    fn coordination_cli_parses_and_updates_canonical_store() {
        let status_cli = Cli::try_parse_from(["meshrix-entry", "coordination", "status"]).unwrap();
        assert!(matches!(
            status_cli.command,
            Command::Coordination {
                command: super::CoordinationCommand::Status
            }
        ));

        let set_cli = Cli::try_parse_from([
            "meshrix-entry",
            "coordination",
            "set",
            "--auto-takeover",
            "true",
            "--auto-forward",
            "false",
        ])
        .unwrap();
        assert!(matches!(
            set_cli.command,
            Command::Coordination {
                command: super::CoordinationCommand::Set {
                    auto_takeover: Some(true),
                    auto_forward: Some(false)
                }
            }
        ));

        let handoff_cli = Cli::try_parse_from([
            "meshrix-entry",
            "coordination",
            "handoff",
            "--to",
            "licoup-plugin",
        ])
        .unwrap();
        assert!(matches!(
            handoff_cli.command,
            Command::Coordination {
                command: super::CoordinationCommand::Handoff { .. }
            }
        ));

        let dir =
            std::env::temp_dir().join(format!("meshrix-cli-coord-test-{}", std::process::id()));
        if std::fs::remove_dir_all(&dir).is_err() {
            // Best-effort test directory cleanup.
        }
        std::fs::create_dir_all(&dir).unwrap();

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(super::coordination_ops::run(
            &dir,
            &super::CoordinationCommand::Set {
                auto_takeover: Some(true),
                auto_forward: Some(true),
            },
        ))
        .unwrap();
        let coord = meshrix_entry_core::managed::coordination::load_coordination(&dir).unwrap();
        assert_eq!(coord.revision, 1);
        assert!(coord.auto_takeover_by_licoup);
        assert!(coord.auto_forward_to_licoup);
        if std::fs::remove_dir_all(&dir).is_err() {
            // Best-effort test directory cleanup.
        }
    }

    #[cfg(unix)]
    #[test]
    fn reexec_executable_resolves_from_argv0_cwd_and_path() {
        use std::ffi::OsStr;
        use std::path::{Path, PathBuf};

        // Absolute argv[0] is returned verbatim as the on-disk path.
        assert_eq!(
            super::managed_ops::resolve_reexec_executable(
                Some(OsStr::new("/opt/meshrix/bin/meshrix-entry")),
                Some(Path::new("/tmp")),
                None,
            ),
            Some(PathBuf::from("/opt/meshrix/bin/meshrix-entry"))
        );

        // Relative argv[0] with path separator resolves against startup CWD.
        assert_eq!(
            super::managed_ops::resolve_reexec_executable(
                Some(OsStr::new("./target/release/meshrix-entry")),
                Some(Path::new("/workspace/Meshrix-Client")),
                None,
            ),
            Some(PathBuf::from(
                "/workspace/Meshrix-Client/./target/release/meshrix-entry"
            ))
        );

        // Bare argv[0] resolves through PATH without consulting /proc/self/exe.
        let dir =
            std::env::temp_dir().join(format!("meshrix-cli-reexec-test-{}", std::process::id()));
        if std::fs::remove_dir_all(&dir).is_err() {
            // Best-effort test directory cleanup.
        }
        std::fs::create_dir_all(&dir).unwrap();
        let fake_bin = dir.join("meshrix-entry-fixture");
        std::fs::write(&fake_bin, "#!/bin/sh\n").unwrap();
        let path_env = std::env::join_paths([&dir]).unwrap();
        assert_eq!(
            super::managed_ops::resolve_reexec_executable(
                Some(OsStr::new("meshrix-entry-fixture")),
                Some(Path::new("/tmp")),
                Some(path_env.as_os_str()),
            ),
            Some(fake_bin)
        );
        assert_eq!(
            super::managed_ops::resolve_reexec_executable(Some(OsStr::new("")), None, None),
            None
        );
        if std::fs::remove_dir_all(&dir).is_err() {
            // Best-effort test directory cleanup.
        }
    }
}
