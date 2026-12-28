//! Bidirectional `C14 (host-bridge)` JSON-RPC 2.0 runtime, `/wake` carrier,
//! `licoup-plugin.sock` peer server, and `HostBridgeAgentDirectory` for the
//! `io.meshrix.entry` thin-shell plugin.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use async_trait::async_trait;
use meshrix_entry_core::agent::execution::{
    AgentDirectory, AgentExecutionSummary, AgentExecutor, Execution, ExecutionHandlers,
    ExecutionResult, LocalBoxFuture,
};
use meshrix_entry_core::custody::CustodyAdapter;
use meshrix_entry_core::error::{entry_error, EntryError};
use meshrix_entry_core::managed::config::{device_credential, load_managed_config, ManagedConfig};
use meshrix_entry_core::managed::coordination::{
    latest_checkpoint_seq, load_coordination, probe_peer, request_handoff, start_peer_server,
    update_and_notify_coordination, CoordinationPeerKind, ForwardStageRequest, ForwardStageResult,
    HandoffReadyResult, InFlightStageInfo, PeerControlHandler, PeerDescribeResult, PeerServerGuard,
};
use meshrix_entry_core::managed::mailbox::{
    now_epoch_ms, MailboxItemKind, MailboxStore, DEFAULT_MAILBOX_CLAIM_LEASE_MS,
};
use meshrix_entry_core::managed::pipeline::{
    apply_mailbox_patch_in_worktree, execute_or_resume_pipeline_direct, inspect_worktree_git,
    PipelineExecutionParams,
};
use meshrix_entry_core::managed::policy_v2::{
    validate_dispatch_core_v2, validate_policy_core_v2, EndpointDispatchCoreV2,
    EndpointExecutionPolicyCoreV2, EndpointStageKind,
};
use meshrix_entry_core::managed::transport::ManagedTransport;
use meshrix_entry_core::managed::wake::WakeWaitOutcome;
use serde_json::{json, Value};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::{oneshot, Mutex};

use crate::pack::PLUGIN_ID;
use crate::page::{build_page_resource, project_collaboration_snapshot, PageBuildContext};

const DEFAULT_MAX_FRAME_BYTES: usize = 64 * 1024;
const MIN_MAX_FRAME_BYTES: usize = 4 * 1024;
const MAX_MAX_FRAME_BYTES: usize = 8 * 1024 * 1024;
const HOST_CALL_TIMEOUT: Duration = Duration::from_secs(120);

const ADVERTISED_METHODS: &[&str] = &[
    "extension.initialize",
    "extension.ready",
    "extension.shutdown",
    "ui.describe",
    "ui.action",
];

type PendingResponseMap =
    Arc<Mutex<HashMap<u64, oneshot::Sender<std::result::Result<Value, EntryError>>>>>;

/// Bidirectional line-delimited JSON-RPC 2.0 writer & host-call multiplexer.
#[derive(Clone)]
pub struct HostRpcClient {
    writer: Arc<Mutex<Box<dyn AsyncWrite + Send + Unpin>>>,
    next_id: Arc<AtomicU64>,
    pending: PendingResponseMap,
}

impl HostRpcClient {
    pub fn new<W>(writer: W) -> Self
    where
        W: AsyncWrite + Send + Unpin + 'static,
    {
        Self {
            writer: Arc::new(Mutex::new(Box::new(writer))),
            next_id: Arc::new(AtomicU64::new(1)),
            pending: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub async fn write_frame(&self, frame: &Value) -> std::io::Result<()> {
        let mut bytes = serde_json::to_vec(frame)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        bytes.push(b'\n');
        let mut guard = self.writer.lock().await;
        guard.write_all(&bytes).await?;
        guard.flush().await
    }

    pub async fn notify(&self, method: &str, params: Value) {
        let frame = json!({
            "jsonrpc": "2.0",
            "method": method,
            "params": params,
        });
        if self.write_frame(&frame).await.is_err() {
            tracing::debug!("host RPC delivery failed");
        }
    }

    pub async fn request(
        &self,
        method: &str,
        params: Value,
    ) -> std::result::Result<Value, EntryError> {
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        let (tx, rx) = oneshot::channel();
        self.pending.lock().await.insert(id, tx);
        let frame = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        if let Err(e) = self.write_frame(&frame).await {
            self.pending.lock().await.remove(&id);
            return Err(entry_error(
                "host_rpc_write_failed",
                format!("Failed writing '{method}': {e}"),
            ));
        }
        match tokio::time::timeout(HOST_CALL_TIMEOUT, rx).await {
            Ok(Ok(res)) => res,
            Ok(Err(_)) => Err(entry_error(
                "host_rpc_closed",
                "Host RPC response channel closed.",
            )),
            Err(_) => {
                self.pending.lock().await.remove(&id);
                Err(entry_error(
                    "host_rpc_timeout",
                    format!("Host RPC '{method}' timed out."),
                ))
            }
        }
    }

    pub async fn resolve_response(&self, frame: &Value) {
        let Some(id) = frame.get("id").and_then(Value::as_u64) else {
            return;
        };
        let Some(tx) = self.pending.lock().await.remove(&id) else {
            return;
        };
        if let Some(err) = frame.get("error") {
            let code = err
                .get("data")
                .and_then(|d| d.get("reasonCode").or_else(|| d.get("code")))
                .and_then(Value::as_str)
                .unwrap_or("host_rpc_error");
            let msg = err
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("Host returned JSON-RPC error.");
            if tx.send(Err(entry_error(code, msg))).is_err() {
                tracing::debug!("receiver closed");
            }
        } else {
            let result = frame.get("result").cloned().unwrap_or(Value::Null);
            if tx.send(Ok(result)).is_err() {
                tracing::debug!("receiver closed");
            }
        }
    }
}

struct WakeCarrierHandle {
    stop: Arc<AtomicBool>,
    wake_signal: Option<Arc<meshrix_entry_core::managed::wake::WakeSignal>>,
    task: tokio::task::JoinHandle<()>,
}

struct HostAgentExecuteParams<'a> {
    invocation_ref: &'a str,
    role_profile: &'a str,
    workspace_path: &'a Path,
    prompt: &'a str,
    readonly: bool,
    stage_id: &'a str,
    stage_seq: u32,
    policy_digest: Option<&'a str>,
    base_sha: Option<&'a str>,
}

#[derive(Default)]
pub(super) struct StageTracker {
    /// Active handoff drain guard count; cleared automatically when handoff completes.
    handoff_draining: usize,
    /// Permanent shutdown fence set by `extension.shutdown`.
    shutting_down: bool,
    next_id: u64,
    active: Vec<(u64, InFlightStageInfo)>,
}

pub(super) struct HandoffDrainGuard {
    state: Arc<BridgeState>,
}

impl Drop for HandoffDrainGuard {
    fn drop(&mut self) {
        let mut tracker = self
            .state
            .stage_tracker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        tracker.handoff_draining = tracker.handoff_draining.saturating_sub(1);
    }
}

pub(super) struct ActiveStageGuard {
    state: Arc<BridgeState>,
    id: u64,
}

impl Drop for ActiveStageGuard {
    fn drop(&mut self) {
        let now_empty = {
            let mut tracker = self
                .state
                .stage_tracker
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            tracker.active.retain(|(id, _)| *id != self.id);
            tracker.active.is_empty()
        };
        if now_empty {
            self.state.stage_drain_notify.notify_waiters();
        }
    }
}

pub struct BridgeState {
    data_dir: PathBuf,
    custody: Arc<dyn CustodyAdapter>,
    rpc: HostRpcClient,
    generation: AtomicU64,
    initialized: AtomicBool,
    carrier_active: AtomicBool,
    standby: AtomicBool,
    max_frame_bytes: AtomicU64,
    stage_tracker: std::sync::Mutex<StageTracker>,
    stage_drain_notify: tokio::sync::Notify,
    wake_carrier: Mutex<Option<WakeCarrierHandle>>,
    peer_guard: std::sync::Mutex<Option<Arc<tokio::sync::OnceCell<PeerServerGuard>>>>,
    last_valid_page: Mutex<Option<Value>>,
}

impl BridgeState {
    pub fn new(
        data_dir: PathBuf,
        custody: Arc<dyn CustodyAdapter>,
        rpc: HostRpcClient,
    ) -> Arc<Self> {
        Arc::new(Self {
            data_dir,
            custody,
            rpc,
            generation: AtomicU64::new(1),
            initialized: AtomicBool::new(false),
            carrier_active: AtomicBool::new(false),
            standby: AtomicBool::new(false),
            max_frame_bytes: AtomicU64::new(DEFAULT_MAX_FRAME_BYTES as u64),
            stage_tracker: Default::default(),
            stage_drain_notify: tokio::sync::Notify::new(),
            wake_carrier: Mutex::new(None),
            peer_guard: std::sync::Mutex::new(Some(Arc::default())),
            last_valid_page: Mutex::new(None),
        })
    }

    async fn build_current_page(&self) -> Value {
        let standalone = probe_peer(&self.data_dir, CoordinationPeerKind::Standalone).await;
        let mut cache = self.last_valid_page.lock().await;
        let gen = self.generation.fetch_add(1, Ordering::SeqCst);
        match build_page_resource(&PageBuildContext {
            data_dir: &self.data_dir,
            generation: gen,
            carrier_active: self.carrier_active.load(Ordering::SeqCst),
            standby: self.standby.load(Ordering::SeqCst),
            standalone_peer: standalone.as_ref(),
        }) {
            Ok(page) => {
                *cache = Some(page.clone());
                page
            }
            Err(error) => {
                tracing::warn!(code = %error.code, "page storage read failed");
                let mut page = cache.clone().unwrap_or_else(|| {
                    json!({
                    "schema":crate::page::PAGE_RESOURCE_SCHEMA, "pluginId":PLUGIN_ID,
                    "title":"Meshrix Entry", "sections":[]})
                });
                page["generation"] = json!(gen);
                page["banner"] = json!({"tone":"danger","detail":"Local store unavailable"});
                page
            }
        }
    }

    async fn publish_page_to_host(&self) -> Value {
        let page = self.build_current_page().await;
        let badge_count = page.get("badgeCount").and_then(Value::as_u64).unwrap_or(0);
        let generation = page.get("generation").and_then(Value::as_u64).unwrap_or(1);
        if self
            .rpc
            .request(
                "host.ui.publish",
                json!({
                    "pluginId": PLUGIN_ID,
                    "generation": generation,
                    "badgeCount": badge_count,
                    "page": page,
                }),
            )
            .await
            .is_err()
        {
            tracing::debug!("host RPC delivery failed");
        }
        page
    }

    async fn start_peer_listener(self: &Arc<Self>) {
        // Cancelled initializers leave the cell retryable. A retired cell
        // cannot publish a guard into a later listener generation.
        let slot = self
            .peer_guard
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let Some(slot) = slot else { return };
        if let Err(error) = slot
            .get_or_try_init(|| async {
                let handler: Arc<dyn PeerControlHandler> = Arc::new(PluginPeerHandler {
                    state: Arc::clone(self),
                });
                start_peer_server(&self.data_dir, CoordinationPeerKind::LicoupPlugin, handler).await
            })
            .await
        {
            tracing::warn!(code=%error.code,"listener start failed");
        }
    }

    fn shutdown_peer_listener(&self) {
        let retired = self
            .peer_guard
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        drop(retired);
    }

    async fn start_wake_carrier(self: &Arc<Self>) {
        let mut slot = self.wake_carrier.lock().await;
        if self
            .stage_tracker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .shutting_down
        {
            return;
        }
        if slot.is_some() {
            return;
        }
        let Ok(Some(config)) = load_managed_config(&self.data_dir) else {
            return;
        };
        if !config.configured() {
            return;
        }
        let Ok(credential) = device_credential(&config, self.custody.as_ref()) else {
            return;
        };
        let transport = if config.allow_insecure_loopback_http {
            ManagedTransport::new_development(
                &config.server_origin,
                Some(&credential),
                config.private_ca_pem.as_deref(),
            )
        } else {
            ManagedTransport::new(
                &config.server_origin,
                Some(&credential),
                config.private_ca_pem.as_deref(),
            )
        };
        let Ok(transport) = transport else {
            return;
        };

        self.standby.store(false, Ordering::SeqCst);
        self.carrier_active.store(true, Ordering::SeqCst);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_clone = Arc::clone(&stop);
        let wake_signal = meshrix_entry_core::managed::wake::WakeSignal::new()
            .ok()
            .map(Arc::new);
        let wake_signal_clone = wake_signal.clone();
        let state = Arc::clone(self);

        let task = tokio::spawn(async move {
            // Reconcile persisted pipeline checkpoints upon taking carrier ownership.
            if let Ok(ledgers) =
                meshrix_entry_core::managed::pipeline::list_pipeline_ledgers(&state.data_dir)
            {
                for ledger in ledgers {
                    if let Ok(req) = ledger.to_reconcile_request() {
                        if transport.reconcile_pipeline(&req).await.is_err() {
                            tracing::debug!("pipeline reconciliation failed");
                        }
                    }
                }
            }
            while !stop_clone.load(Ordering::SeqCst) {
                let wait_result = match &wake_signal_clone {
                    Some(sig) => {
                        transport
                            .wait_for_wake_signaled(&stop_clone, Arc::clone(sig))
                            .await
                    }
                    None => transport.wait_for_wake(&stop_clone).await,
                };
                match wait_result {
                    Ok(WakeWaitOutcome::Woken) => {
                        if state
                            .sync_mailbox_with_transport(&transport, &config)
                            .await
                            .is_err()
                        {
                            tracing::debug!("mailbox synchronization failed");
                        }
                        let _ = state.publish_page_to_host().await;
                    }
                    Ok(WakeWaitOutcome::Stopped) | Ok(WakeWaitOutcome::Unsupported) => break,
                    Ok(WakeWaitOutcome::Disconnected) | Err(_) => {
                        if stop_clone.load(Ordering::SeqCst) {
                            break;
                        }
                        tokio::time::sleep(Duration::from_secs(2)).await;
                    }
                }
            }
            state.carrier_active.store(false, Ordering::SeqCst);
        });

        *slot = Some(WakeCarrierHandle {
            stop,
            wake_signal,
            task,
        });
    }

    async fn stop_wake_carrier(&self) {
        let handle = self.wake_carrier.lock().await.take();
        if let Some(h) = handle {
            h.stop.store(true, Ordering::SeqCst);
            if let Some(sig) = &h.wake_signal {
                sig.wake();
            }
            let mut task = h.task;
            match tokio::time::timeout(Duration::from_secs(3), &mut task).await {
                Ok(Ok(())) => {}
                Ok(Err(_)) => tracing::warn!("wake carrier failed"),
                Err(_) => {
                    task.abort();
                    if task.await.is_err() {
                        tracing::debug!("wake carrier cancelled");
                    }
                }
            }
        }
        self.carrier_active.store(false, Ordering::SeqCst);
    }

    async fn sync_mailbox_with_transport(
        &self,
        transport: &ManagedTransport,
        config: &ManagedConfig,
    ) -> Result<()> {
        let store = MailboxStore::open(&self.data_dir)?;
        let acked = store.acked_item_ids(128)?;
        let req = meshrix_entry_core::managed::mailbox::MailboxPollRequest {
            batch_size: 32,
            acknowledged_item_ids: acked,
        };
        if let Some(resp) = transport.poll_mailbox(&req).await? {
            let ingested = store.ingest_wire_batch(&resp.items, config)?;
            if ingested > 0
                && self
                    .rpc
                    .request(
                        "host.notify.post",
                        json!({
                            "pluginId": PLUGIN_ID,
                            "title": "Meshrix Entry 收到新信箱投递",
                            "body": format!("已验签落盘 {ingested} 条新消息"),
                        }),
                    )
                    .await
                    .is_err()
            {
                tracing::debug!("host RPC delivery failed");
            }
        }
        Ok(())
    }

    async fn maybe_auto_takeover(self: &Arc<Self>) {
        self.start_peer_listener().await;
        let Ok(coord) = load_coordination(&self.data_dir) else {
            tracing::warn!("coordination unavailable; takeover paused");
            return;
        };
        if coord.auto_takeover_by_licoup {
            if let Some(standalone) =
                probe_peer(&self.data_dir, CoordinationPeerKind::Standalone).await
            {
                if standalone.carrier_active {
                    if request_handoff(
                        &self.data_dir,
                        CoordinationPeerKind::Standalone,
                        CoordinationPeerKind::LicoupPlugin,
                        true,
                    )
                    .await
                    .is_err()
                    {
                        tracing::warn!("handoff failed");
                        return;
                    }
                    self.start_wake_carrier().await;
                    let _ = self.publish_page_to_host().await;
                    return;
                }
            }
            self.start_wake_carrier().await;
        }
    }

    pub(super) fn begin_handoff_drain(self: &Arc<Self>) -> HandoffDrainGuard {
        let mut tracker = self
            .stage_tracker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        tracker.handoff_draining = tracker.handoff_draining.saturating_add(1);
        HandoffDrainGuard {
            state: Arc::clone(self),
        }
    }

    pub(super) fn begin_shutdown_drain(&self) {
        self.stage_tracker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .shutting_down = true;
    }

    pub(super) fn try_admit_forwarded_stage(
        self: &Arc<Self>,
        info: InFlightStageInfo,
    ) -> std::result::Result<ActiveStageGuard, EntryError> {
        let mut tracker = self
            .stage_tracker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if tracker.handoff_draining > 0 || tracker.shutting_down {
            return Err(entry_error(
                "peer_draining",
                "Plugin is draining or shutting down and cannot accept new stages.",
            ));
        }
        tracker.next_id = tracker.next_id.wrapping_add(1);
        let id = tracker.next_id;
        tracker.active.push((id, info));
        Ok(ActiveStageGuard {
            state: Arc::clone(self),
            id,
        })
    }

    pub(super) fn current_in_flight_stage(&self) -> Option<InFlightStageInfo> {
        self.stage_tracker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .active
            .first()
            .map(|(_, info)| info.clone())
    }

    pub(super) async fn wait_for_in_flight_stage_drain(&self) {
        loop {
            let notified = self.stage_drain_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let is_empty = self
                .stage_tracker
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .active
                .is_empty();
            if is_empty {
                break;
            }
            notified.await;
        }
    }

    async fn execute_agent_via_host(
        &self,
        req: HostAgentExecuteParams<'_>,
    ) -> std::result::Result<ExecutionResult, EntryError> {
        let params = json!({
            "invocationRef": req.invocation_ref,
            "roleProfile": req.role_profile,
            "workspacePath": req.workspace_path.to_string_lossy(),
            "prompt": req.prompt,
            "sandboxMode": if req.readonly { "read-only" } else { "workspace-write" },
            "readonly": req.readonly,
            "allowGitPush": false,
            "stageId": req.stage_id,
            "stageSeq": req.stage_seq,
            "policyDigest": req.policy_digest,
            "baseSha": req.base_sha,
        });
        let res = self.rpc.request("host.agent.execute", params).await?;
        let exit_code = res.get("exitCode").and_then(Value::as_i64).ok_or_else(|| {
            entry_error(
                "host_agent_execute_invalid_result",
                "LicoUp host.agent.execute response missing integer exitCode.",
            )
        })?;
        let output_summary = res
            .get("outputSummary")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let session_id = res
            .get("sessionId")
            .and_then(Value::as_str)
            .map(str::to_string);
        let _head_sha = res.get("headSha").and_then(Value::as_str);
        let _tree_sha = res.get("treeSha").and_then(Value::as_str);
        let _fallback_from_agent = res.get("fallbackFromAgent").and_then(Value::as_str);
        let _fallback_to_agent = res.get("fallbackToAgent").and_then(Value::as_str);
        let stop_reason = res
            .get("stopReason")
            .and_then(Value::as_str)
            .unwrap_or("end_turn")
            .to_string();
        if exit_code != 0 {
            let detail = if output_summary.trim().is_empty() {
                format!("LicoUp host.agent.execute exited with code {exit_code}.")
            } else {
                format!("LicoUp host.agent.execute exited with code {exit_code}: {output_summary}")
            };
            return Err(entry_error("host_agent_execute_failed", detail));
        }
        Ok(ExecutionResult {
            stop_reason,
            text: output_summary,
            cleanup_complete: true,
            session_id,
            custody_receipt: None,
        })
    }

    async fn handle_ui_action(
        self: &Arc<Self>,
        params: &Value,
    ) -> std::result::Result<Value, EntryError> {
        let action_id = params
            .get("actionId")
            .or_else(|| params.get("action"))
            .and_then(Value::as_str)
            .ok_or_else(|| entry_error("ui_action_invalid", "Missing actionId."))?;
        let target_id = params
            .get("targetId")
            .and_then(Value::as_str)
            .map(str::to_string);
        let values = params
            .get("values")
            .or_else(|| params.get("payload"))
            .cloned()
            .unwrap_or_else(|| json!({}));

        match action_id {
            "settings.update" | "plugin.settings.update" => {
                let auto_takeover = values.get("autoTakeoverByLicoup").and_then(Value::as_bool);
                let auto_forward = values.get("autoForwardToLicoup").and_then(Value::as_bool);
                let updated = update_and_notify_coordination(
                    &self.data_dir,
                    CoordinationPeerKind::LicoupPlugin,
                    None,
                    auto_takeover,
                    auto_forward,
                )
                .await?;
                if updated.auto_takeover_by_licoup {
                    if let Some(standalone) =
                        probe_peer(&self.data_dir, CoordinationPeerKind::Standalone).await
                    {
                        if standalone.carrier_active {
                            let _ = request_handoff(
                                &self.data_dir,
                                CoordinationPeerKind::Standalone,
                                CoordinationPeerKind::LicoupPlugin,
                                true,
                            )
                            .await?;
                        }
                    }
                    self.start_wake_carrier().await;
                }
                Ok(self.publish_page_to_host().await)
            }
            "handoff.takeover" => {
                if let Some(standalone) =
                    probe_peer(&self.data_dir, CoordinationPeerKind::Standalone).await
                {
                    if standalone.carrier_active {
                        let _ = request_handoff(
                            &self.data_dir,
                            CoordinationPeerKind::Standalone,
                            CoordinationPeerKind::LicoupPlugin,
                            true,
                        )
                        .await?;
                    }
                }
                self.start_wake_carrier().await;
                Ok(self.publish_page_to_host().await)
            }
            "handoff.yield" => {
                let _drain = self.begin_handoff_drain();
                self.wait_for_in_flight_stage_drain().await;
                self.stop_wake_carrier().await;
                self.standby.store(true, Ordering::SeqCst);
                Ok(self.publish_page_to_host().await)
            }
            "mailbox.ack" => {
                let item_id = target_id
                    .as_deref()
                    .or_else(|| values.get("itemId").and_then(Value::as_str))
                    .ok_or_else(|| entry_error("mailbox_item_id_missing", "Missing targetId."))?;
                let store = MailboxStore::open(&self.data_dir)?;
                store.ack(
                    item_id,
                    Some("licoup-plugin"),
                    None,
                    Some("acked via LicoUp"),
                    None,
                )?;
                Ok(self.publish_page_to_host().await)
            }
            "mailbox.apply_patch" => {
                let item_id = target_id
                    .as_deref()
                    .or_else(|| values.get("itemId").and_then(Value::as_str))
                    .ok_or_else(|| entry_error("mailbox_item_id_missing", "Missing targetId."))?;
                let store = MailboxStore::open(&self.data_dir)?;
                let record = store.read(item_id)?.ok_or_else(|| {
                    entry_error(
                        "mailbox_patch_not_found",
                        "Requested mailbox patch does not exist.",
                    )
                })?;
                let worktree_dir = self.resolve_worktree_dir(
                    values.get("workspacePath").and_then(Value::as_str),
                    None,
                )?;
                let snap = apply_mailbox_patch_in_worktree(
                    &self.data_dir,
                    &store,
                    item_id,
                    &worktree_dir,
                    record.metadata.task_id.as_deref(),
                )?;
                store.ack(
                    item_id,
                    Some("licoup-plugin"),
                    None,
                    Some("patch verified and applied"),
                    Some(&snap.head_sha),
                )?;
                Ok(self.publish_page_to_host().await)
            }
            "mailbox.claim_execute" => {
                let item_id = target_id
                    .as_deref()
                    .or_else(|| values.get("itemId").and_then(Value::as_str))
                    .ok_or_else(|| entry_error("mailbox_item_id_missing", "Missing targetId."))?;
                let worktree_override = values.get("workspacePath").and_then(Value::as_str);
                self.claim_and_execute_dispatch(item_id, worktree_override)
                    .await?;
                Ok(self.publish_page_to_host().await)
            }
            other => Err(entry_error(
                "ui_action_unknown",
                format!("Unsupported ui.action '{other}'."),
            )),
        }
    }

    fn resolve_worktree_dir(
        &self,
        explicit_path: Option<&str>,
        workspace_id: Option<&str>,
    ) -> std::result::Result<PathBuf, EntryError> {
        if let Some(raw) = explicit_path {
            let p = PathBuf::from(raw);
            if p.is_absolute() {
                return Ok(p);
            }
        }
        if let Ok(Some(cfg)) = load_managed_config(&self.data_dir) {
            if let Some(ws_id) = workspace_id {
                if let Some(ws) = cfg.workspaces.iter().find(|w| w.workspace_id == ws_id) {
                    return Ok(PathBuf::from(&ws.path));
                }
            }
            if let Some(first) = cfg.workspaces.first() {
                return Ok(PathBuf::from(&first.path));
            }
        }
        Err(entry_error(
            "managed_workspace_unavailable",
            "No absolute workspacePath provided or configured for pipeline execution.",
        ))
    }

    async fn claim_and_execute_dispatch(
        self: &Arc<Self>,
        item_id: &str,
        workspace_override: Option<&str>,
    ) -> std::result::Result<(), EntryError> {
        let store = MailboxStore::open(&self.data_dir)?;
        let claimed = store.claim(item_id, "licoup-plugin", DEFAULT_MAILBOX_CLAIM_LEASE_MS)?;
        if claimed.kind != MailboxItemKind::Dispatch {
            return Err(entry_error(
                "mailbox_item_not_dispatch",
                "Only verified meshrix.dispatch.v2 items can be executed.",
            ));
        }

        let mut dispatch_core = claimed.payload.clone();
        if let Some(obj) = dispatch_core.as_object_mut() {
            obj.remove("signatures");
        }
        let dispatch: EndpointDispatchCoreV2 = validate_dispatch_core_v2(&dispatch_core)?;
        let policy_record = store
            .find_policy_by_digest(&dispatch.policy_digest)?
            .ok_or_else(|| {
                entry_error(
                    "pipeline_policy_missing",
                    "Referenced meshrix.policy.v2 envelope was not found in Mailbox.",
                )
            })?;
        let mut policy_core = policy_record.payload.clone();
        if let Some(obj) = policy_core.as_object_mut() {
            obj.remove("signatures");
        }
        let policy: EndpointExecutionPolicyCoreV2 = validate_policy_core_v2(&policy_core)?;

        let config = load_managed_config(&self.data_dir)?.ok_or_else(|| {
            entry_error(
                "managed_not_configured",
                "Managed configuration must exist before executing signed dispatches.",
            )
        })?;
        let worktree_dir =
            self.resolve_worktree_dir(workspace_override, dispatch.workspace_id.as_deref())?;

        let run_id = format!("meshrix-pipeline:{}", dispatch.task_id);
        let conversation_id = dispatch.pipeline_id.clone();
        let started_at_ms = now_epoch_ms();
        let mut stage_statuses: BTreeMap<String, &'static str> = policy
            .stages
            .iter()
            .map(|s| (s.stage_id.clone(), "pending"))
            .collect();

        let initial_snap = project_collaboration_snapshot(
            &run_id,
            &conversation_id,
            &policy,
            &dispatch.policy_digest,
            &stage_statuses,
            "running",
            started_at_ms,
        );
        if self
            .rpc
            .request("host.collaboration.upsert", initial_snap)
            .await
            .is_err()
        {
            tracing::debug!("host RPC delivery failed");
        }

        let state_for_agents = Arc::clone(self);
        let data_dir_for_pipeline = self.data_dir.clone();
        let config_for_pipeline = config.clone();
        let policy_payload = policy_record.payload.clone();
        let dispatch_payload = claimed.payload.clone();
        let policy_ref = policy.clone();
        let dispatch_ref = dispatch.clone();
        let run_id_clone = run_id.clone();
        let conv_id_clone = conversation_id.clone();
        let store_for_pipeline = store.clone();

        let pipeline_res =
            tokio::task::spawn_blocking(move || -> std::result::Result<_, EntryError> {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|e| {
                        entry_error(
                            "pipeline_runtime_init_failed",
                            format!("Failed initializing pipeline LocalSet runtime: {e}"),
                        )
                    })?;
                let local = tokio::task::LocalSet::new();
                rt.block_on(local.run_until(async move {
                    let agents: Rc<dyn AgentDirectory> = Rc::new(HostBridgeAgentDirectory {
                        state: state_for_agents,
                        run_id: run_id_clone,
                        conversation_id: conv_id_clone,
                        policy: policy_ref,
                        policy_digest: dispatch_ref.policy_digest.clone(),
                        base_sha: dispatch_ref.base_sha.clone(),
                        started_at_ms,
                    });
                    let lease_id = format!("licoup_lease_{}", dispatch_ref.task_id);
                    execute_or_resume_pipeline_direct(PipelineExecutionParams {
                        data_dir: &data_dir_for_pipeline,
                        config: &config_for_pipeline,
                        agents: &agents,
                        mailbox: &store_for_pipeline,
                        signed_policy: &policy_payload,
                        signed_dispatch: &dispatch_payload,
                        lease_id: &lease_id,
                        lease_seq: 1,
                        worktree_dir: &worktree_dir,
                        explicit_approval_envelope: None,
                    })
                    .await
                }))
            })
            .await
            .map_err(|e| {
                entry_error(
                    "pipeline_worker_panicked",
                    format!("Pipeline execution worker panicked: {e}"),
                )
            })?;

        match pipeline_res {
            Ok(ledger) => {
                for cp in &ledger.stage_history {
                    let st = match cp.state {
                        meshrix_entry_core::managed::policy_v2::EndpointStageExecutionState::Succeeded => "succeeded",
                        meshrix_entry_core::managed::policy_v2::EndpointStageExecutionState::Running => "running",
                        meshrix_entry_core::managed::policy_v2::EndpointStageExecutionState::Failed => "failed",
                        meshrix_entry_core::managed::policy_v2::EndpointStageExecutionState::Blocked => "waiting_user",
                        meshrix_entry_core::managed::policy_v2::EndpointStageExecutionState::Cancelled => "cancelled",
                    };
                    stage_statuses.insert(cp.stage_id.clone(), st);
                }
                let final_snap = project_collaboration_snapshot(
                    &run_id,
                    &conversation_id,
                    &policy,
                    &dispatch.policy_digest,
                    &stage_statuses,
                    "completed",
                    started_at_ms,
                );
                if self
                    .rpc
                    .request("host.collaboration.upsert", final_snap)
                    .await
                    .is_err()
                {
                    tracing::debug!("host RPC delivery failed");
                }
                store.ack(
                    item_id,
                    Some("licoup-plugin"),
                    claimed.claim.as_ref().map(|c| c.claim_token.as_str()),
                    Some("pipeline completed via LicoUp host.agent.execute"),
                    ledger.current_head_sha.as_deref(),
                )?;
                if self
                    .rpc
                    .request(
                        "host.notify.post",
                        json!({
                            "pluginId": PLUGIN_ID,
                            "title": "Meshrix Entry 任务执行完成",
                            "body": format!("任务 {} 四阶段流水线已完成", dispatch.task_id),
                        }),
                    )
                    .await
                    .is_err()
                {
                    tracing::debug!("host RPC delivery failed");
                }
                Ok(())
            }
            Err(err) => {
                if let Ok(Some(ledger)) =
                    meshrix_entry_core::managed::pipeline::load_pipeline_ledger(
                        &self.data_dir,
                        &dispatch.task_id,
                    )
                {
                    for cp in &ledger.stage_history {
                        let st = match cp.state {
                            meshrix_entry_core::managed::policy_v2::EndpointStageExecutionState::Succeeded => "succeeded",
                            meshrix_entry_core::managed::policy_v2::EndpointStageExecutionState::Running => "running",
                            meshrix_entry_core::managed::policy_v2::EndpointStageExecutionState::Failed => "failed",
                            meshrix_entry_core::managed::policy_v2::EndpointStageExecutionState::Blocked => "waiting_user",
                            meshrix_entry_core::managed::policy_v2::EndpointStageExecutionState::Cancelled => "cancelled",
                        };
                        stage_statuses.insert(cp.stage_id.clone(), st);
                    }
                }
                let overall =
                    if err.code.contains("blocked") || err.code.contains("missing_approval") {
                        "blocked"
                    } else {
                        "failed"
                    };
                let failed_snap = project_collaboration_snapshot(
                    &run_id,
                    &conversation_id,
                    &policy,
                    &dispatch.policy_digest,
                    &stage_statuses,
                    overall,
                    started_at_ms,
                );
                if self
                    .rpc
                    .request("host.collaboration.upsert", failed_snap)
                    .await
                    .is_err()
                {
                    tracing::debug!("host RPC delivery failed");
                }
                Err(err)
            }
        }
    }
}

struct HostBridgeAgentDirectory {
    state: Arc<BridgeState>,
    run_id: String,
    conversation_id: String,
    policy: EndpointExecutionPolicyCoreV2,
    policy_digest: String,
    base_sha: Option<String>,
    started_at_ms: i64,
}

impl AgentDirectory for HostBridgeAgentDirectory {
    fn list(&self) -> LocalBoxFuture<'_, meshrix_entry_core::Result<Vec<AgentExecutionSummary>>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn get(&self, agent_id: &str) -> Option<Rc<dyn AgentExecutor>> {
        Some(Rc::new(HostBridgeAgentExecutor {
            role_binding: agent_id.to_string(),
            state: Arc::clone(&self.state),
            run_id: self.run_id.clone(),
            conversation_id: self.conversation_id.clone(),
            policy: self.policy.clone(),
            policy_digest: self.policy_digest.clone(),
            base_sha: self.base_sha.clone(),
            started_at_ms: self.started_at_ms,
        }))
    }
}

struct HostBridgeAgentExecutor {
    role_binding: String,
    state: Arc<BridgeState>,
    run_id: String,
    conversation_id: String,
    policy: EndpointExecutionPolicyCoreV2,
    policy_digest: String,
    base_sha: Option<String>,
    started_at_ms: i64,
}

impl AgentExecutor for HostBridgeAgentExecutor {
    fn summary(&self) -> AgentExecutionSummary {
        AgentExecutionSummary {
            id: self.role_binding.clone(),
            display_name: format!("LicoUp Host ({})", self.role_binding),
            description: Some("Delegated via C14 host.agent.execute".to_string()),
            enabled: true,
            detected: Some("licoup-host".to_string()),
            transport: Some("host-bridge".to_string()),
        }
    }

    fn start(
        &self,
        operation_id: &str,
        prompt: &str,
        _model: Option<String>,
        _effort: Option<String>,
        cwd: Option<PathBuf>,
        _resume: Option<String>,
        handlers: ExecutionHandlers,
    ) -> Execution {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let state = Arc::clone(&self.state);
        let role_binding = self.role_binding.clone();
        let op_id = operation_id.to_string();
        let prompt_str = prompt.to_string();
        let workspace = cwd.unwrap_or_else(|| PathBuf::from("."));
        let readonly = handlers
            .security
            .sandbox_plan
            .as_ref()
            .is_some_and(|p| p.mode == meshrix_entry_core::sandbox::SandboxMode::ReadOnly);

        let stage_info = op_id
            .split_once(':')
            .and_then(|(task_id, stage_id)| {
                self.policy
                    .stages
                    .iter()
                    .find(|s| s.stage_id == stage_id)
                    .map(|s| (task_id.to_string(), stage_id.to_string(), s.stage_seq))
            })
            .unwrap_or_else(|| (op_id.clone(), "worker".to_string(), 1));

        let run_id = self.run_id.clone();
        let conv_id = self.conversation_id.clone();
        let policy = self.policy.clone();
        let policy_digest = self.policy_digest.clone();
        let base_sha = self.base_sha.clone();
        let started_at_ms = self.started_at_ms;

        let admission = state.try_admit_forwarded_stage(InFlightStageInfo {
            task_id: stage_info.0.clone(),
            stage_id: stage_info.1.clone(),
            stage_seq: stage_info.2,
        });
        tokio::task::spawn_local(async move {
            let _stage = match admission {
                Ok(guard) => guard,
                Err(error) => {
                    if tx.send(Err(error)).is_err() {
                        tracing::trace!("execution cancelled");
                    }
                    return;
                }
            };
            let mut statuses: BTreeMap<String, &'static str> = BTreeMap::new();
            for s in &policy.stages {
                let st = if s.stage_seq < stage_info.2 {
                    "succeeded"
                } else if s.stage_id == stage_info.1 {
                    "running"
                } else {
                    "pending"
                };
                statuses.insert(s.stage_id.clone(), st);
            }
            let running_snap = project_collaboration_snapshot(
                &run_id,
                &conv_id,
                &policy,
                &policy_digest,
                &statuses,
                "running",
                started_at_ms,
            );
            if state
                .rpc
                .request("host.collaboration.upsert", running_snap)
                .await
                .is_err()
            {
                tracing::debug!("host RPC delivery failed");
            }

            let exec_res = state
                .execute_agent_via_host(HostAgentExecuteParams {
                    invocation_ref: &op_id,
                    role_profile: &role_binding,
                    workspace_path: &workspace,
                    prompt: &prompt_str,
                    readonly,
                    stage_id: &stage_info.1,
                    stage_seq: stage_info.2,
                    policy_digest: Some(&policy_digest),
                    base_sha: base_sha.as_deref(),
                })
                .await;

            let updated_st = if exec_res.is_ok() {
                "succeeded"
            } else {
                "failed"
            };
            statuses.insert(stage_info.1.clone(), updated_st);
            let after_snap = project_collaboration_snapshot(
                &run_id,
                &conv_id,
                &policy,
                &policy_digest,
                &statuses,
                if exec_res.is_ok() {
                    "running"
                } else {
                    "failed"
                },
                started_at_ms,
            );
            if state
                .rpc
                .request("host.collaboration.upsert", after_snap)
                .await
                .is_err()
            {
                tracing::debug!("host RPC delivery failed");
            }

            drop(_stage);
            if tx.send(exec_res).is_err() {
                tracing::debug!("receiver closed");
            }
        });

        Execution {
            cancel: Rc::new(|| Box::pin(async {})),
            result: rx,
        }
    }
}

struct PluginPeerHandler {
    state: Arc<BridgeState>,
}

#[async_trait]
impl PeerControlHandler for PluginPeerHandler {
    async fn describe(&self) -> PeerDescribeResult {
        let coord = load_coordination(&self.state.data_dir).unwrap_or_default();
        let endpoint_id = load_managed_config(&self.state.data_dir)
            .ok()
            .flatten()
            .and_then(|c| c.endpoint_id);
        PeerDescribeResult {
            peer: CoordinationPeerKind::LicoupPlugin,
            pid: std::process::id(),
            carrier_active: self.state.carrier_active.load(Ordering::SeqCst),
            forwarding_to_licoup: false,
            in_flight_stage: self.state.current_in_flight_stage(),
            reload_on_sighup: Some(false),
            coordination_revision: coord.revision,
            last_checkpoint_seq: latest_checkpoint_seq(&self.state.data_dir),
            endpoint_id,
        }
    }

    async fn on_coordination_changed(&self, _revision: u64) {
        let _ = self.state.publish_page_to_host().await;
    }

    async fn on_handoff_request(
        &self,
        _target: CoordinationPeerKind,
        drain_current_stage: bool,
    ) -> meshrix_entry_core::Result<HandoffReadyResult> {
        let _drain = self.state.begin_handoff_drain();
        if drain_current_stage {
            self.state.wait_for_in_flight_stage_drain().await;
        }
        self.state.stop_wake_carrier().await;
        self.state.standby.store(true, Ordering::SeqCst);
        let endpoint_id = load_managed_config(&self.state.data_dir)
            .ok()
            .flatten()
            .and_then(|c| c.endpoint_id);
        let last_checkpoint_seq = latest_checkpoint_seq(&self.state.data_dir);
        let _ = self.state.publish_page_to_host().await;
        Ok(HandoffReadyResult {
            endpoint_id,
            last_checkpoint_seq,
            drained: true,
            transition: "standby".to_string(),
        })
    }

    async fn on_forward_stage(
        &self,
        req: ForwardStageRequest,
    ) -> meshrix_entry_core::Result<ForwardStageResult> {
        if req.stage.allow_git_push {
            return Err(entry_error(
                "endpoint_policy_escalation_blocked",
                "Forwarded agent stage must never permit allowGitPush.",
            ));
        }
        let ws_path = PathBuf::from(&req.workspace_path);
        let pre_git = inspect_worktree_git(&ws_path)?;
        if !pre_git.clean {
            return Err(entry_error(
                "pipeline_worktree_dirty",
                "Worktree must be clean before launching forwarded stage.",
            ));
        }
        let readonly = req.stage.kind == EndpointStageKind::Verifier;
        let role_binding = req
            .stage
            .role_binding
            .as_deref()
            .unwrap_or("virtual-agent:binding/worker.default");
        let invocation_ref = format!("{}:{}", req.task_id, req.stage.stage_id);
        let prompt = req.prompt.clone().unwrap_or_else(|| {
            format!(
                "Execute stage '{}' for task '{}'.",
                req.stage.stage_id, req.task_id
            )
        });

        let _stage = self.state.try_admit_forwarded_stage(InFlightStageInfo {
            task_id: req.task_id.clone(),
            stage_id: req.stage.stage_id.clone(),
            stage_seq: req.stage.stage_seq,
        })?;

        let exec_res = self
            .state
            .execute_agent_via_host(HostAgentExecuteParams {
                invocation_ref: &invocation_ref,
                role_profile: role_binding,
                workspace_path: &ws_path,
                prompt: &prompt,
                readonly,
                stage_id: &req.stage.stage_id,
                stage_seq: req.stage.stage_seq,
                policy_digest: Some(&req.policy_digest),
                base_sha: req.base_sha.as_deref(),
            })
            .await;

        let exec = exec_res?;
        let post_git = inspect_worktree_git(&ws_path)?;
        if !post_git.clean {
            return Err(entry_error(
                "pipeline_worktree_dirty",
                format!(
                    "Forwarded stage '{}' left uncommitted changes in worktree.",
                    req.stage.stage_id
                ),
            ));
        }
        if readonly
            && (post_git.head_sha != pre_git.head_sha || post_git.tree_sha != pre_git.tree_sha)
        {
            return Err(entry_error(
                "pipeline_readonly_violation",
                "Forwarded readonly verifier stage mutated worktree HEAD or tree SHA.",
            ));
        }
        Ok(ForwardStageResult {
            stop_reason: exec.stop_reason,
            text: exec.text,
            session_id: exec.session_id,
            head_sha: post_git.head_sha,
            tree_sha: post_git.tree_sha,
        })
    }
}

/// Run the bidirectional line-delimited JSON-RPC 2.0 `C14 (host-bridge)` session
/// loop until `extension.shutdown` or EOF.
pub async fn serve_host_bridge<R, W>(
    data_dir: PathBuf,
    custody: Arc<dyn CustodyAdapter>,
    reader: R,
    writer: W,
) -> Result<()>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Send + Unpin + 'static,
{
    let rpc = HostRpcClient::new(writer);
    let state = BridgeState::new(data_dir, custody, rpc.clone());
    let mut lines = BufReader::new(reader).lines();
    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();
    let shutdown_tx = Arc::new(Mutex::new(Some(shutdown_tx)));

    loop {
        tokio::select! {
            _ = &mut shutdown_rx => break,
            next_line = lines.next_line() => {
                let Ok(Some(line)) = next_line else {
                    break;
                };
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let frame: Value = match serde_json::from_str(trimmed) {
                    Ok(v) => v,
                    Err(e) => {
                        let err_frame = json!({
                            "jsonrpc": "2.0",
                            "id": Value::Null,
                            "error": { "code": -32700, "message": format!("Parse error: {e}") }
                        });
                        if rpc.write_frame(&err_frame).await.is_err() { tracing::debug!("host RPC delivery failed"); }
                        continue;
                    }
                };

                // Response from host to a pending plugin -> host request.
                if frame.get("method").is_none() && frame.get("id").is_some() {
                    rpc.resolve_response(&frame).await;
                    continue;
                }

                let state = Arc::clone(&state);
                let rpc = rpc.clone();
                let shutdown_tx = Arc::clone(&shutdown_tx);
                tokio::spawn(async move {
                    let has_id = frame.get("id").is_some();
                    let id = frame.get("id").cloned().unwrap_or(Value::Null);
                    let Some(method) = frame.get("method").and_then(Value::as_str) else {
                        if has_id && rpc.write_frame(&json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "error": { "code": -32600, "message": "Invalid Request: missing method" }
                            })).await.is_err() { tracing::debug!("host RPC delivery failed"); }
                        return;
                    };
                    let params = frame.get("params").cloned().unwrap_or_else(|| json!({}));

                    match method {
                        "extension.initialize" => {
                            let requested_max = params
                                .get("maxFrameBytes")
                                .and_then(Value::as_u64)
                                .unwrap_or(DEFAULT_MAX_FRAME_BYTES as u64);
                            let negotiated = requested_max
                                .clamp(MIN_MAX_FRAME_BYTES as u64, MAX_MAX_FRAME_BYTES as u64);
                            state.max_frame_bytes.store(negotiated, Ordering::SeqCst);
                            state.initialized.store(true, Ordering::SeqCst);
                            if has_id && rpc.write_frame(&json!({
                                    "jsonrpc": "2.0",
                                    "id": id,
                                    "result": {
                                        "protocol": { "major": 1, "minimumMinor": 0 },
                                        "maxFrameBytes": negotiated,
                                        "profiles": ["host-bridge", "declarative-ui"],
                                        "methods": ADVERTISED_METHODS,
                                    }
                                })).await.is_err() { tracing::debug!("host RPC delivery failed"); }
                            rpc.notify("extension.ready", json!({
                                "profiles": ["host-bridge", "declarative-ui"]
                            })).await;
                            state.maybe_auto_takeover().await;
                        }
                        "extension.ready" => {
                            state.maybe_auto_takeover().await;
                            if has_id && rpc.write_frame(&json!({
                                    "jsonrpc": "2.0",
                                    "id": id,
                                    "result": { "ready": true }
                                })).await.is_err() { tracing::debug!("host RPC delivery failed"); }
                        }
                        "extension.shutdown" => {
                            state.begin_shutdown_drain();
                            state.wait_for_in_flight_stage_drain().await;
                            state.stop_wake_carrier().await;
                            state.shutdown_peer_listener();
                            if has_id && rpc.write_frame(&json!({
                                    "jsonrpc": "2.0",
                                    "id": id,
                                    "result": { "outcome": "stopped" }
                                })).await.is_err() { tracing::debug!("host RPC delivery failed"); }
                            if let Some(tx) = shutdown_tx.lock().await.take() {
                                if tx.send(()).is_err() { tracing::debug!("receiver closed"); }
                            }
                        }
                        "ui.describe" => {
                            if !state.initialized.load(Ordering::SeqCst) {
                                if has_id && rpc.write_frame(&json!({
                                        "jsonrpc": "2.0",
                                        "id": id,
                                        "error": {
                                            "code": -32002,
                                            "message": "not_initialized",
                                            "data": { "reasonCode": "not_initialized" }
                                        }
                                    })).await.is_err() { tracing::debug!("host RPC delivery failed"); }
                                return;
                            }
                            state.start_peer_listener().await;
                            let page = state.build_current_page().await;
                            if has_id && rpc.write_frame(&json!({
                                    "jsonrpc": "2.0",
                                    "id": id,
                                    "result": page
                                })).await.is_err() { tracing::debug!("host RPC delivery failed"); }
                        }
                        "ui.action" => {
                            if !state.initialized.load(Ordering::SeqCst) {
                                if has_id && rpc.write_frame(&json!({
                                        "jsonrpc": "2.0",
                                        "id": id,
                                        "error": {
                                            "code": -32002,
                                            "message": "not_initialized",
                                            "data": { "reasonCode": "not_initialized" }
                                        }
                                    })).await.is_err() { tracing::debug!("host RPC delivery failed"); }
                                return;
                            }
                            state.start_peer_listener().await;
                            let reply = match state.handle_ui_action(&params).await {
                                Ok(page) => json!({
                                    "jsonrpc": "2.0",
                                    "id": id,
                                    "result": page
                                }),
                                Err(err) => {
                                    let reason_code = normalize_reason_code(&err.code);
                                    json!({
                                        "jsonrpc": "2.0",
                                        "id": id,
                                        "error": {
                                            "code": -32000,
                                            "message": err.message,
                                            "data": {
                                                "reasonCode": reason_code,
                                                "code": err.code
                                            }
                                        }
                                    })
                                }
                            };
                            if has_id && rpc.write_frame(&reply).await.is_err() { tracing::debug!("host RPC delivery failed"); }
                        }
                        other => {
                            if has_id && rpc.write_frame(&json!({
                                    "jsonrpc": "2.0",
                                    "id": id,
                                    "error": { "code": -32601, "message": format!("Method not found: {other}") }
                                })).await.is_err() { tracing::debug!("host RPC delivery failed"); }
                        }
                    }
                });
            }
        }
    }

    state.begin_shutdown_drain();
    state.stop_wake_carrier().await;
    state.shutdown_peer_listener();
    Ok(())
}

/// Normalize an error code into `^[a-z][a-z0-9_]{0,63}$` for JSON-RPC `error.data.reasonCode`.
fn normalize_reason_code(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(64));
    for ch in raw.chars() {
        if out.len() >= 64 {
            break;
        }
        let mapped = match ch {
            'a'..='z' | '0'..='9' | '_' => ch,
            'A'..='Z' => ch.to_ascii_lowercase(),
            '-' | '.' | ' ' => '_',
            _ => continue,
        };
        if out.is_empty() && !mapped.is_ascii_lowercase() {
            continue;
        }
        out.push(mapped);
    }
    if out.is_empty() {
        "plugin_action_failed".to_string()
    } else {
        out
    }
}

#[cfg(test)]
mod lifecycle_tests {
    use super::*;
    #[tokio::test]
    async fn overlapping_stages_and_shutdown() {
        let dir = tempfile::tempdir().unwrap();
        let custody = Arc::new(
            meshrix_entry_core::custody::FileCustodyAdapter::new(
                dir.path().join("custody"),
                [7u8; 32],
            )
            .unwrap(),
        );
        let (writer, _reader) = tokio::io::duplex(4096);
        let state = BridgeState::new(dir.path().to_owned(), custody, HostRpcClient::new(writer));
        let create = || {
            state.try_admit_forwarded_stage(InFlightStageInfo {
                task_id: "t".into(),
                stage_id: "s".into(),
                stage_seq: 1,
            })
        };
        let first = state.build_current_page().await;
        assert!(first["sections"]
            .as_array()
            .is_some_and(|rows| !rows.is_empty()));
        std::fs::write(dir.path().join("managed/mailbox/items/corrupt.json"), b"{").unwrap();
        let stale = state.build_current_page().await;
        assert_eq!(stale["sections"], first["sections"]);
        assert_eq!(stale["banner"]["tone"], "danger");
        let a = create().unwrap();
        let b = create().unwrap();
        let drain = state.begin_handoff_drain();
        drop(a);
        assert!(state.current_in_flight_stage().is_some());
        assert!(create().is_err());
        drop(b);
        state.wait_for_in_flight_stage_drain().await;
        drop(drain);
        assert!(create().is_ok());
        tokio::join!(state.start_peer_listener(), state.start_peer_listener());
        assert!(state
            .peer_guard
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .initialized());
        state.begin_shutdown_drain();
        state.shutdown_peer_listener();
        state.start_peer_listener().await;
        assert!(state.peer_guard.lock().unwrap().is_none());
        assert!(create().is_err());
    }
}
