//! Backend worker driving `ManagedService`, `VirtualAgentDirectory`,
//! durable `MailboxStore`, `meshrix.policy.v2` pipeline ledgers, OS
//! `CustodyAdapter`, and the single-owner `ManagedRuntime` on a dedicated
//! Tokio `LocalSet` thread.

use std::path::PathBuf;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use meshrix_entry_core::agent::execution::{AgentDirectory, ExecutionPermissionResolution};
use meshrix_entry_core::agent::secrets::CustodySecretResolver;
use meshrix_entry_core::agent::{VirtualAgentCustodySummary, VirtualAgentDirectory};
use meshrix_entry_core::custody::CustodyAdapter;
use meshrix_entry_core::managed::config::{
    device_credential, select_managed_custody, set_server_origin, ExecutionSecurityPolicy,
    ManagedAgentSpec, ManagedConfig, ManagedWorkspaceSpec,
};
use meshrix_entry_core::managed::coordination::{
    latest_checkpoint_seq, load_coordination, probe_peer, start_peer_server,
    update_and_notify_coordination, CoordinationConfig, CoordinationPeerKind, HandoffReadyResult,
    PeerControlHandler, PeerDescribeResult,
};
use meshrix_entry_core::managed::journal::ManagedJournalRecord;
use meshrix_entry_core::managed::mailbox::{
    MailboxListFilter, MailboxRecord, MailboxSummary, DEFAULT_MAILBOX_CLAIM_LEASE_MS,
};
use meshrix_entry_core::managed::pipeline::PipelineLedgerRecord;
use meshrix_entry_core::managed::runtime::{
    LivePermissionRequest, ManagedOutputChunk, ManagedOutputStream, ManagedRuntimeControl,
    ManagedRuntimeEvent,
};
use meshrix_entry_core::managed::service::{ManagedService, ManagedServiceStatus};
use meshrix_entry_core::managed::signature::TrustedSigningKey;
use meshrix_entry_core::sandbox::SandboxPostureReport;
use tokio::sync::{mpsc, oneshot};

#[derive(Clone, Debug)]
pub struct BackendSnapshot {
    pub data_dir: PathBuf,
    pub custody_kind: String,
    pub custody_available: bool,
    pub status: ManagedServiceStatus,
    pub gui_owns_runtime: bool,
    pub stopping_runtime: bool,
    pub config: ManagedConfig,
    pub coordination: CoordinationConfig,
    pub licoup_peer: Option<PeerDescribeResult>,
    pub sandbox_posture: SandboxPostureReport,
    pub tasks: Vec<ManagedJournalRecord>,
    pub active_task_ids: Vec<String>,
    pub pending_permissions: Vec<LivePermissionRequest>,
    pub mailbox_items: Vec<MailboxSummary>,
    pub selected_mailbox_record: Option<MailboxRecord>,
    pub pipelines: Vec<PipelineLedgerRecord>,
    pub virtual_agent_custody: VirtualAgentCustodySummary,
}

pub enum WorkerCommand {
    FinishLogin {
        code: String,
    },
    PortalLogin {
        organization: String,
        capability: String,
        label: String,
    },
    RefreshAll,
    SyncMailbox,
    SelectMailboxItem {
        item_id: Option<String>,
    },
    ClaimMailboxItem {
        item_id: String,
    },
    AckMailboxItem {
        item_id: String,
    },
    InitOrigin {
        origin: String,
        allow_loopback: bool,
        private_ca_pem_path: Option<String>,
    },
    Enroll {
        token: String,
    },
    SyncSignaturePolicy,
    StartRuntime,
    StopRuntime,
    SelectWatchedTask {
        task_id: Option<String>,
        stream: ManagedOutputStream,
        offset: u64,
    },
    KillTask {
        task_id: String,
    },
    ResolvePermission {
        permission_id: String,
        resolution: ExecutionPermissionResolution,
    },
    SaveAgentCapability {
        capability_id: String,
        profile_id: String,
        label: String,
        enabled: bool,
        policy: ExecutionSecurityPolicy,
    },
    SetAgentCapabilityEnabled {
        capability_id: String,
        enabled: bool,
    },
    RemoveAgentCapability {
        capability_id: String,
    },
    SaveWorkspace {
        workspace_id: String,
        label: String,
        path: String,
    },
    RemoveWorkspace {
        workspace_id: String,
    },
    SetGlobalRequireSignature {
        required: bool,
    },
    AddTrustedKey {
        key: TrustedSigningKey,
    },
    RemoveTrustedKey {
        key_id: String,
    },
    UpdateRuntimeTuning {
        concurrency: Option<u32>,
        poll_wait_ms: Option<u64>,
        heartbeat_ms: Option<u64>,
    },
    SetCoordinationFlags {
        auto_takeover_by_licoup: Option<bool>,
        auto_forward_to_licoup: Option<bool>,
    },
    HandoffToLicoup,
}

#[derive(Clone, Debug)]
pub enum NoticeTone {
    Info,
    Success,
    Warn,
    Error,
}

#[derive(Clone, Debug)]
pub enum WorkerEvent {
    OpenAccountPortal(String),
    EnrollmentConfirmed,
    ShutdownRequested,
    Snapshot(Box<BackendSnapshot>),
    TaskOutput {
        task_id: String,
        stream: ManagedOutputStream,
        chunk: ManagedOutputChunk,
    },
    RuntimeEvent(ManagedRuntimeEvent),
    Notice {
        tone: NoticeTone,
        message: String,
    },
    Log(String),
}

pub struct WorkerBridge {
    pub cmd_tx: mpsc::UnboundedSender<WorkerCommand>,
    pub event_rx: mpsc::UnboundedReceiver<WorkerEvent>,
}

pub fn spawn_worker(
    data_dir: PathBuf,
    wrap_secret: Option<[u8; 32]>,
) -> anyhow::Result<WorkerBridge> {
    let custody_box: Box<dyn CustodyAdapter> = select_managed_custody(&data_dir, wrap_secret)?;
    let custody: Arc<dyn CustodyAdapter> = Arc::from(custody_box);
    let service = ManagedService::open(data_dir);

    let (cmd_tx, cmd_rx) = mpsc::unbounded_channel::<WorkerCommand>();
    let (event_tx, event_rx) = mpsc::unbounded_channel::<WorkerEvent>();

    std::thread::Builder::new()
        .name("meshrix-entry-worker".to_string())
        .spawn(move || {
            let rt = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(err) => {
                    tracing::error!(%err, "failed to build entry-gui worker tokio runtime");
                    if event_tx
                        .send(WorkerEvent::Notice {
                            tone: NoticeTone::Error,
                            message: format!("后台运行环境初始化失败：{err}"),
                        })
                        .is_err()
                    {
                        tracing::trace!(
                            "worker event channel closed before reporting runtime init failure"
                        );
                    }
                    return;
                }
            };
            rt.block_on(worker_main(service, custody, cmd_rx, event_tx));
        })?;

    Ok(WorkerBridge { cmd_tx, event_rx })
}

struct ActiveRuntimeSlot {
    handle: tokio::task::JoinHandle<meshrix_entry_core::Result<()>>,
    stop: Arc<AtomicBool>,
    control: ManagedRuntimeControl,
    forwarder: tokio::task::JoinHandle<()>,
    stopping: bool,
}

struct WatchedStream {
    task_id: String,
    stream: ManagedOutputStream,
    next_offset: u64,
}

fn send_notice(
    event_tx: &mpsc::UnboundedSender<WorkerEvent>,
    tone: NoticeTone,
    msg: impl Into<String>,
) {
    let message = msg.into();
    if event_tx.send(WorkerEvent::Log(message.clone())).is_err() {
        tracing::trace!("worker event receiver dropped");
    }
    if event_tx
        .send(WorkerEvent::Notice { tone, message })
        .is_err()
    {
        tracing::trace!("worker event receiver dropped");
    }
}

enum PeerSignal {
    Describe(oneshot::Sender<PeerDescribeResult>),
    CoordinationChanged,
    HandoffRequest(oneshot::Sender<meshrix_entry_core::Result<HandoffReadyResult>>),
}

struct GuiPeerHandler {
    signal_tx: mpsc::UnboundedSender<PeerSignal>,
    data_dir: PathBuf,
}

#[async_trait::async_trait]
impl PeerControlHandler for GuiPeerHandler {
    async fn describe(&self) -> PeerDescribeResult {
        let (tx, rx) = oneshot::channel();
        if self.signal_tx.send(PeerSignal::Describe(tx)).is_ok() {
            if let Ok(Ok(res)) =
                tokio::time::timeout(std::time::Duration::from_millis(250), rx).await
            {
                return res;
            }
        }
        let coord = load_coordination(&self.data_dir).unwrap_or_default();
        PeerDescribeResult {
            peer: CoordinationPeerKind::Standalone,
            pid: std::process::id(),
            carrier_active: false,
            forwarding_to_licoup: false,
            in_flight_stage: None,
            reload_on_sighup: Some(false),
            coordination_revision: coord.revision,
            last_checkpoint_seq: latest_checkpoint_seq(&self.data_dir),
            endpoint_id: None,
        }
    }

    async fn on_coordination_changed(&self, _revision: u64) {
        if self
            .signal_tx
            .send(PeerSignal::CoordinationChanged)
            .is_err()
        {
            tracing::trace!("peer signal channel closed");
        }
    }

    async fn on_handoff_request(
        &self,
        _target: CoordinationPeerKind,
        _drain_current_stage: bool,
    ) -> meshrix_entry_core::Result<HandoffReadyResult> {
        let (tx, rx) = oneshot::channel();
        self.signal_tx
            .send(PeerSignal::HandoffRequest(tx))
            .map_err(|_| {
                meshrix_entry_core::error::entry_error(
                    "peer_handoff_unavailable",
                    "GUI worker channel closed.",
                )
            })?;
        rx.await.map_err(|_| {
            meshrix_entry_core::error::entry_error(
                "peer_handoff_aborted",
                "GUI worker aborted handoff.",
            )
        })?
    }
}

async fn worker_main(
    service: ManagedService,
    custody: Arc<dyn CustodyAdapter>,
    mut cmd_rx: mpsc::UnboundedReceiver<WorkerCommand>,
    event_tx: mpsc::UnboundedSender<WorkerEvent>,
) {
    tokio::task::LocalSet::new()
        .run_until(async move {
            let push = |ev: WorkerEvent| {
                if event_tx.send(ev).is_err() {
                    tracing::trace!("worker event receiver dropped");
                }
            };
            let push_log = |msg: String| {
                if event_tx.send(WorkerEvent::Log(msg)).is_err() {
                    tracing::trace!("worker event receiver dropped");
                }
            };

            let mut runtime_slot: Option<ActiveRuntimeSlot> = None;
            let mut watched: Option<WatchedStream> = None;
            let mut selected_mailbox_id: Option<String> = None;
            let mut login: Option<DesktopLoginTask> = None;
            let mut licoup_peer: Option<PeerDescribeResult> =
                probe_peer(service.data_dir(), CoordinationPeerKind::LicoupPlugin).await;
            let mut pending_handoff_replies: Vec<
                oneshot::Sender<meshrix_entry_core::Result<HandoffReadyResult>>,
            > = Vec::new();

            let (peer_sig_tx, mut peer_sig_rx) = mpsc::unbounded_channel::<PeerSignal>();
            let peer_handler: Arc<dyn PeerControlHandler> = Arc::new(GuiPeerHandler {
                signal_tx: peer_sig_tx,
                data_dir: service.data_dir().to_path_buf(),
            });
            let _peer_guard = match start_peer_server(
                service.data_dir(),
                CoordinationPeerKind::Standalone,
                peer_handler,
            )
            .await
            {
                Ok(g) => Some(g),
                Err(e) => {
                    push_log(format!("对等控制通道启动跳过: {e}"));
                    None
                }
            };

            let emit_snapshot = |runtime_slot: &Option<ActiveRuntimeSlot>,
                                 selected_mailbox_id: &Option<String>,
                                 licoup_peer: &Option<PeerDescribeResult>| {
                match collect_snapshot(
                    &service,
                    custody.as_ref(),
                    runtime_slot,
                    selected_mailbox_id.as_deref(),
                    licoup_peer.clone(),
                ) {
                    Ok(snap) => push(WorkerEvent::Snapshot(Box::new(snap))),
                    Err(e) => push_log(format!("状态快照读取失败: {e}")),
                }
            };

            emit_snapshot(&runtime_slot, &selected_mailbox_id, &licoup_peer);

            let mut live_tail_interval =
                tokio::time::interval(std::time::Duration::from_millis(750));
            live_tail_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut peer_probe_interval =
                tokio::time::interval(std::time::Duration::from_secs(3));
            peer_probe_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            loop {
                let should_poll_tail = runtime_slot
                    .as_ref()
                    .is_some_and(|s| !s.control.active_task_ids().is_empty())
                    || (runtime_slot.is_none() && watched.is_some());

                tokio::select! {
                    _ = live_tail_interval.tick(), if should_poll_tail => {
                        if let Some(w) = watched.as_mut() {
                            drain_spool_into_ui(&service, w, &event_tx);
                        }
                        if runtime_slot.is_none()
                            && service.runtime_running().unwrap_or(false)
                        {
                            emit_snapshot(&runtime_slot, &selected_mailbox_id, &licoup_peer);
                        }
                    }
                    _ = peer_probe_interval.tick() => {
                        let probed = probe_peer(service.data_dir(), CoordinationPeerKind::LicoupPlugin).await;
                        if probed != licoup_peer {
                            licoup_peer = probed;
                            emit_snapshot(&runtime_slot, &selected_mailbox_id, &licoup_peer);
                        }
                    }
                    Some(sig) = peer_sig_rx.recv() => {
                        match sig {
                            PeerSignal::Describe(reply) => {
                                let coord = load_coordination(service.data_dir()).unwrap_or_default();
                                let endpoint_id = service.config().ok().flatten().and_then(|c| c.endpoint_id);
                                let carrier_active = runtime_slot.is_some();
                                if reply.send(PeerDescribeResult {
                                    peer: CoordinationPeerKind::Standalone,
                                    pid: std::process::id(),
                                    carrier_active,
                                    forwarding_to_licoup: carrier_active
                                        && coord.auto_forward_to_licoup
                                        && licoup_peer.is_some(),
                                    in_flight_stage: None,
reload_on_sighup: Some(false),
                                    coordination_revision: coord.revision,
                                    last_checkpoint_seq: latest_checkpoint_seq(service.data_dir()),
                                    endpoint_id,
                                }).is_err() { tracing::debug!("peer query cancelled"); }
                            }
                            PeerSignal::CoordinationChanged => {
                                licoup_peer = probe_peer(service.data_dir(), CoordinationPeerKind::LicoupPlugin).await;
                                send_notice(&event_tx, NoticeTone::Info, "已同步 LicoUp 插件协同配置变更");
                                emit_snapshot(&runtime_slot, &selected_mailbox_id, &licoup_peer);
                            }
                            PeerSignal::HandoffRequest(reply) => {
                                if let Some(slot) = runtime_slot.as_mut() {
                                    slot.stopping = true;
                                    slot.stop.store(true, Ordering::SeqCst);
                                    slot.control.reload_config();
                                    pending_handoff_replies.push(reply);
                                    send_notice(
                                        &event_tx,
                                        NoticeTone::Info,
                                        "收到 LicoUp 平滑接管请求，正在排空执行并移交连接…",
                                    );
                                    emit_snapshot(&runtime_slot, &selected_mailbox_id, &licoup_peer);
                                } else {
                                    let endpoint_id = service.config().ok().flatten().and_then(|c| c.endpoint_id);
                                    if reply.send(Ok(HandoffReadyResult {
                                        endpoint_id,
                                        last_checkpoint_seq: latest_checkpoint_seq(service.data_dir()),
                                        drained: true,
                                        transition: "shutdown".to_string(),
                                    })).is_err() {
                                        tracing::trace!("handoff reply waiter dropped");
                                    }
                                    if event_tx.send(WorkerEvent::ShutdownRequested).is_err() {
    tracing::trace!("worker event receiver dropped");
}
                                }
                            }
                        }
                    }
                    result = async {
                        match login.as_mut() {
                            Some(job) => job.await,
                            None => std::future::pending().await,
                        }
                    } => {
                        login = None;
                        match result {
                            Ok(Ok(receipt)) => {
                                if event_tx.send(WorkerEvent::EnrollmentConfirmed).is_err() {
                                    tracing::trace!("worker event receiver dropped");
                                }
                                if let Err(err) = service.sync_signature_policy(custody.as_ref()).await {
                                    tracing::debug!(code = %err.code(), "post-enrollment signature policy sync failed");
                                }
                                send_notice(&event_tx, NoticeTone::Success, format!("登录成功，设备已登记：{}", receipt.endpoint_id));
                            }
                            Ok(Err(e)) => send_notice(&event_tx, NoticeTone::Error, format!("桌面登录失败：{e}")),
                            Err(_) => send_notice(&event_tx, NoticeTone::Error, "桌面登录任务中断"),
                        }
                        emit_snapshot(&runtime_slot, &selected_mailbox_id, &licoup_peer);
                    }
                    finished = async {
                        match runtime_slot.as_mut() {
                            Some(slot) => Some((&mut slot.handle).await),
                            None => std::future::pending().await,
                        }
                    } => {
                        if let Some(slot) = runtime_slot.take() {
                            slot.control.set_ui_attached(false);
                            slot.forwarder.abort();
                        }
                        match finished {
                            Some(Ok(Ok(()))) => send_notice(&event_tx, NoticeTone::Success, "受管执行服务已停止"),
                            Some(Ok(Err(e))) => send_notice(&event_tx, NoticeTone::Error, format!("执行服务异常退出: {e}")),
                            Some(Err(join_err)) => send_notice(&event_tx, NoticeTone::Error, format!("执行服务协程中断: {join_err}")),
                            None => {}
                        }
                        if let Some(w) = watched.as_mut() {
                            drain_spool_into_ui(&service, w, &event_tx);
                        }
                        if !pending_handoff_replies.is_empty() {
                            let endpoint_id = service.config().ok().flatten().and_then(|c| c.endpoint_id);
                            let seq = latest_checkpoint_seq(service.data_dir());
                            for tx in pending_handoff_replies.drain(..) {
                                if tx.send(Ok(HandoffReadyResult {
                                    endpoint_id: endpoint_id.clone(),
                                    last_checkpoint_seq: seq,
                                    drained: true,
                                    transition: "shutdown".to_string(),
                                })).is_err() {
                                    tracing::trace!("handoff reply waiter dropped");
                                }
                            }
                            if event_tx.send(WorkerEvent::ShutdownRequested).is_err() {
    tracing::trace!("worker event receiver dropped");
}
                        }
                        emit_snapshot(&runtime_slot, &selected_mailbox_id, &licoup_peer);
                    }
                    cmd = cmd_rx.recv() => {
                        let Some(cmd) = cmd else {
                            if let Some(slot) = runtime_slot.as_ref() {
                                slot.control.set_ui_attached(false);
                                slot.stop.store(true, Ordering::SeqCst);
                            }
                            break;
                        };

                        handle_command(
                            cmd,
                            &service,
                            &custody,
                            &mut login,
                            &mut runtime_slot,
                            &mut watched,
                            &mut selected_mailbox_id,
                            &mut licoup_peer,
                            &event_tx,
                        ).await;
                    }
                }
            }
        })
        .await;
}

fn start_runtime_slot(
    service: &ManagedService,
    custody_handle: &Arc<dyn CustodyAdapter>,
    event_tx: &mpsc::UnboundedSender<WorkerEvent>,
) -> anyhow::Result<ActiveRuntimeSlot> {
    let config = service
        .config()?
        .ok_or_else(|| anyhow::anyhow!("请先在「接入与边界」页配置服务端地址并完成注册"))?;
    if !config.configured() {
        anyhow::bail!("设备尚未完成组织注册，请先提交注册令牌");
    }
    let credential = device_credential(&config, custody_handle.as_ref())?;
    let secret_resolver = Arc::new(CustodySecretResolver {
        custody: custody_handle.clone(),
    });
    let agents_dir: Rc<dyn AgentDirectory> = match config.virtual_agent_home.as_deref() {
        Some(explicit) => VirtualAgentDirectory::open_at(PathBuf::from(explicit), secret_resolver),
        None => VirtualAgentDirectory::open_default(secret_resolver),
    };
    let runtime = service
        .runtime(&config, &credential)?
        .with_agent_directory(agents_dir);
    let stop = runtime.stop_handle();
    let control = runtime.control_handle();
    control.set_ui_attached(true);
    let mut rx = control.subscribe();
    let tx_clone = event_tx.clone();
    let forwarder = tokio::task::spawn_local(async move {
        loop {
            match rx.recv().await {
                Ok(rt_ev) => {
                    if tx_clone.send(WorkerEvent::RuntimeEvent(rt_ev)).is_err() {
                        tracing::trace!("worker event receiver dropped");
                    }
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            }
        }
    });
    let handle = tokio::task::spawn_local(async move { runtime.run().await });
    Ok(ActiveRuntimeSlot {
        handle,
        stop,
        control,
        forwarder,
        stopping: false,
    })
}

fn mutate_managed_config(
    service: &ManagedService,
    runtime_slot: &Option<ActiveRuntimeSlot>,
    f: impl FnOnce(&mut ManagedConfig) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    let mut config = service.config()?.unwrap_or_default();
    f(&mut config)?;
    service.save_config(&config)?;
    if let Some(slot) = runtime_slot {
        slot.control.reload_config();
    }
    Ok(())
}

type DesktopLoginTask = tokio::task::JoinHandle<
    meshrix_entry_core::Result<meshrix_entry_core::managed::service::ManagedEnrollReceipt>,
>;

#[allow(clippy::too_many_arguments)]
async fn handle_command(
    cmd: WorkerCommand,
    service: &ManagedService,
    custody_handle: &Arc<dyn CustodyAdapter>,
    login: &mut Option<DesktopLoginTask>,
    runtime_slot: &mut Option<ActiveRuntimeSlot>,
    watched: &mut Option<WatchedStream>,
    selected_mailbox_id: &mut Option<String>,
    licoup_peer: &mut Option<PeerDescribeResult>,
    event_tx: &mpsc::UnboundedSender<WorkerEvent>,
) {
    let custody = custody_handle.as_ref();
    let mut need_snapshot = true;

    match cmd {
        WorkerCommand::PortalLogin {
            organization,
            capability,
            label,
        } => {
            if login.is_some() {
                send_notice(event_tx, NoticeTone::Warn, "请完成已打开的浏览器登录。");
            } else if runtime_slot.is_some() {
                send_notice(
                    event_tx,
                    NoticeTone::Warn,
                    "设备运行中，请先核对当前登记状态。",
                );
            } else if organization.trim().is_empty()
                || capability.trim().is_empty()
                || label.trim().is_empty()
            {
                send_notice(
                    event_tx,
                    NoticeTone::Warn,
                    "请填写组织 ID、设备名称和允许的操作 ID。",
                );
            } else {
                let service = ManagedService::open(service.data_dir().to_owned());
                let custody = custody_handle.clone();
                let tx = event_tx.clone();
                *login = Some(tokio::task::spawn_local(async move {
                    service
                        .login(
                            custody.as_ref(),
                            organization.trim(),
                            capability.trim(),
                            label.trim(),
                            |prompt| {
                                if tx.send(WorkerEvent::OpenAccountPortal(prompt.url)).is_err() {
                                    tracing::trace!("worker event receiver dropped");
                                }
                            },
                        )
                        .await
                }));
            }
        }
        WorkerCommand::FinishLogin { code } => {
            if runtime_slot.is_some() {
                send_notice(event_tx, NoticeTone::Warn, "请先核对正在运行的设备。");
            } else {
                if let Some(job) = login.take() {
                    job.abort();
                    if let Err(err) = job.await {
                        tracing::debug!(%err, "background worker job join failed");
                    }
                }
                let service = ManagedService::open(service.data_dir().to_owned());
                let custody = custody_handle.clone();
                *login = Some(tokio::task::spawn_local(async move {
                    service.finish_login(custody.as_ref(), &code).await
                }));
            }
        }
        WorkerCommand::RefreshAll => {
            if let Some(w) = watched.as_mut() {
                drain_spool_into_ui(service, w, event_tx);
            }
        }
        WorkerCommand::SyncMailbox => match service.sync_mailbox(custody).await {
            Ok(n) => send_notice(
                event_tx,
                NoticeTone::Success,
                format!("信箱同步完成，新入库 {n} 条记录"),
            ),
            Err(e) => send_notice(event_tx, NoticeTone::Error, format!("信箱同步失败: {e}")),
        },
        WorkerCommand::SelectMailboxItem { item_id } => {
            *selected_mailbox_id = item_id;
        }
        WorkerCommand::ClaimMailboxItem { item_id } => match service.mailbox().and_then(|store| {
            store.claim(
                &item_id,
                "entry-gui-operator",
                DEFAULT_MAILBOX_CLAIM_LEASE_MS,
            )
        }) {
            Ok(_) => {
                *selected_mailbox_id = Some(item_id.clone());
                send_notice(
                    event_tx,
                    NoticeTone::Success,
                    format!("已认领信箱条目 {item_id}"),
                );
            }
            Err(e) => send_notice(
                event_tx,
                NoticeTone::Error,
                format!("认领信箱条目失败: {e}"),
            ),
        },
        WorkerCommand::AckMailboxItem { item_id } => match service
            .mailbox()
            .and_then(|store| store.ack(&item_id, Some("entry-gui-operator"), None, None, None))
        {
            Ok(_) => {
                *selected_mailbox_id = Some(item_id.clone());
                send_notice(
                    event_tx,
                    NoticeTone::Success,
                    format!("已确认完成信箱条目 {item_id}"),
                );
            }
            Err(e) => send_notice(
                event_tx,
                NoticeTone::Error,
                format!("确认信箱条目失败: {e}"),
            ),
        },
        WorkerCommand::InitOrigin {
            origin,
            allow_loopback,
            private_ca_pem_path,
        } => {
            let res = mutate_managed_config(service, runtime_slot, |config| {
                config.allow_insecure_loopback_http = allow_loopback;
                set_server_origin(config, origin.trim())?;
                if let Some(ca_path) = private_ca_pem_path
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                {
                    let pem = std::fs::read_to_string(&ca_path)?;
                    config.private_ca_pem = Some(pem);
                }
                Ok(())
            });
            match res {
                Ok(()) => send_notice(event_tx, NoticeTone::Success, "服务端地址已保存"),
                Err(e) => send_notice(
                    event_tx,
                    NoticeTone::Error,
                    format!("保存服务端地址失败: {e}"),
                ),
            }
        }
        WorkerCommand::Enroll { token } => {
            let trimmed = token.trim().to_string();
            if trimmed.is_empty() {
                send_notice(event_tx, NoticeTone::Warn, "请输入组织注册令牌");
            } else if runtime_slot.is_some() {
                send_notice(event_tx, NoticeTone::Warn, "请先停止运行服务后再重新注册");
            } else {
                match service.enroll(custody, &trimmed).await {
                    Ok(receipt) => {
                        if let Err(err) = service.sync_signature_policy(custody).await {
                            tracing::debug!(code = %err.code(), "signature policy sync failed");
                        }
                        send_notice(
                            event_tx,
                            NoticeTone::Success,
                            format!(
                                "设备已接入端点 {} ({:?})",
                                receipt.endpoint_id, receipt.state
                            ),
                        );
                    }
                    Err(e) => {
                        send_notice(event_tx, NoticeTone::Error, format!("设备注册失败: {e}"))
                    }
                }
            }
        }
        WorkerCommand::SyncSignaturePolicy => match service.sync_signature_policy(custody).await {
            Ok(Some(_)) => send_notice(event_tx, NoticeTone::Success, "组织签名策略已同步并落盘"),
            Ok(None) => send_notice(
                event_tx,
                NoticeTone::Success,
                "服务端未配置组织签名策略，已清空缓存",
            ),
            Err(e) => send_notice(
                event_tx,
                NoticeTone::Error,
                format!("同步签名策略失败: {e}"),
            ),
        },
        WorkerCommand::StartRuntime => {
            if runtime_slot.is_some() {
                send_notice(event_tx, NoticeTone::Warn, "受管执行服务已在运行中");
            } else {
                match start_runtime_slot(service, custody_handle, event_tx) {
                    Ok(slot) => {
                        *runtime_slot = Some(slot);
                        send_notice(event_tx, NoticeTone::Success, "受管执行服务已启动");
                    }
                    Err(e) => {
                        send_notice(event_tx, NoticeTone::Error, format!("启动服务失败: {e}"))
                    }
                }
            }
        }
        WorkerCommand::StopRuntime => {
            if let Some(slot) = runtime_slot.as_mut() {
                slot.stopping = true;
                slot.stop.store(true, Ordering::SeqCst);
                send_notice(
                    event_tx,
                    NoticeTone::Success,
                    "已关闭新任务准入，正在排空执行队列",
                );
            }
        }
        WorkerCommand::SelectWatchedTask {
            task_id,
            stream,
            offset,
        } => {
            need_snapshot = false;
            match task_id {
                Some(tid) => {
                    let mut w = WatchedStream {
                        task_id: tid,
                        stream,
                        next_offset: offset,
                    };
                    drain_spool_into_ui(service, &mut w, event_tx);
                    *watched = Some(w);
                }
                None => {
                    *watched = None;
                }
            }
        }
        WorkerCommand::KillTask { task_id } => {
            let killed = runtime_slot
                .as_ref()
                .is_some_and(|slot| slot.control.kill_task(&task_id));
            if killed {
                send_notice(
                    event_tx,
                    NoticeTone::Warn,
                    format!("已触发终止信号，正在回收任务 {task_id} 进程树"),
                );
            } else {
                send_notice(
                    event_tx,
                    NoticeTone::Warn,
                    "该任务当前不在本实例活跃进程表中",
                );
            }
        }
        WorkerCommand::ResolvePermission {
            permission_id,
            resolution,
        } => {
            if let Some(slot) = runtime_slot.as_ref() {
                match slot.control.resolve_permission(&permission_id, resolution) {
                    Ok(true) => {
                        send_notice(event_tx, NoticeTone::Success, "本地审批决定已记录并下发")
                    }
                    Ok(false) => {
                        send_notice(event_tx, NoticeTone::Warn, "该审批请求已失效或已处理")
                    }
                    Err(e) => {
                        send_notice(event_tx, NoticeTone::Error, format!("审批提交失败: {e}"))
                    }
                }
            } else {
                send_notice(event_tx, NoticeTone::Warn, "本地运行实例未启动");
            }
        }
        WorkerCommand::SaveAgentCapability {
            capability_id,
            profile_id,
            label,
            enabled,
            policy,
        } => {
            let cid = capability_id.trim().to_string();
            let pid = profile_id.trim().to_string();
            let lbl = if label.trim().is_empty() {
                cid.clone()
            } else {
                label.trim().to_string()
            };
            if cid.is_empty() || pid.is_empty() {
                send_notice(
                    event_tx,
                    NoticeTone::Warn,
                    "请填写能力 ID 与 Virtual-Agent 绑定/配置选择器",
                );
            } else {
                let res = mutate_managed_config(service, runtime_slot, |config| {
                    if let Some(existing) = config
                        .agent_profiles
                        .iter_mut()
                        .find(|c| c.capability_id == cid)
                    {
                        existing.profile_id = pid;
                        existing.label = lbl;
                        existing.enabled = enabled;
                        existing.revision = existing.revision.saturating_add(1);
                    } else {
                        config.agent_profiles.push(ManagedAgentSpec {
                            capability_id: cid.clone(),
                            profile_id: pid,
                            label: lbl,
                            revision: 1,
                            enabled,
                        });
                    }
                    config
                        .security
                        .capability_policies
                        .insert(cid.clone(), policy);
                    Ok(())
                });
                match res {
                    Ok(()) => send_notice(
                        event_tx,
                        NoticeTone::Success,
                        format!("已保存代理能力映射 {cid}"),
                    ),
                    Err(e) => send_notice(
                        event_tx,
                        NoticeTone::Error,
                        format!("保存代理能力映射失败: {e}"),
                    ),
                }
            }
        }
        WorkerCommand::SetAgentCapabilityEnabled {
            capability_id,
            enabled,
        } => {
            let res = mutate_managed_config(service, runtime_slot, |config| {
                if let Some(cap) = config
                    .agent_profiles
                    .iter_mut()
                    .find(|c| c.capability_id == capability_id)
                {
                    cap.enabled = enabled;
                }
                Ok(())
            });
            if let Err(e) = res {
                send_notice(
                    event_tx,
                    NoticeTone::Error,
                    format!("更新能力状态失败: {e}"),
                );
            }
        }
        WorkerCommand::RemoveAgentCapability { capability_id } => {
            let res = mutate_managed_config(service, runtime_slot, |config| {
                config
                    .agent_profiles
                    .retain(|c| c.capability_id != capability_id);
                config.security.capability_policies.remove(&capability_id);
                Ok(())
            });
            match res {
                Ok(()) => send_notice(
                    event_tx,
                    NoticeTone::Success,
                    format!("已移除能力 {capability_id}"),
                ),
                Err(e) => send_notice(event_tx, NoticeTone::Error, format!("移除能力失败: {e}")),
            }
        }
        WorkerCommand::SaveWorkspace {
            workspace_id,
            label,
            path,
        } => {
            let wid = workspace_id.trim().to_string();
            let p = path.trim().to_string();
            let lbl = if label.trim().is_empty() {
                wid.clone()
            } else {
                label.trim().to_string()
            };
            if wid.is_empty() || p.is_empty() {
                send_notice(event_tx, NoticeTone::Warn, "请填写工作区 ID 与本地绝对目录");
            } else {
                let res = mutate_managed_config(service, runtime_slot, |config| {
                    if let Some(existing) =
                        config.workspaces.iter_mut().find(|w| w.workspace_id == wid)
                    {
                        existing.label = lbl;
                        existing.path = p;
                    } else {
                        config.workspaces.push(ManagedWorkspaceSpec {
                            workspace_id: wid.clone(),
                            label: lbl,
                            path: p,
                            hint: None,
                        });
                    }
                    Ok(())
                });
                match res {
                    Ok(()) => send_notice(
                        event_tx,
                        NoticeTone::Success,
                        format!("已保存工作区映射 {wid}"),
                    ),
                    Err(e) => {
                        send_notice(event_tx, NoticeTone::Error, format!("保存工作区失败: {e}"))
                    }
                }
            }
        }
        WorkerCommand::RemoveWorkspace { workspace_id } => {
            let res = mutate_managed_config(service, runtime_slot, |config| {
                config.workspaces.retain(|w| w.workspace_id != workspace_id);
                Ok(())
            });
            match res {
                Ok(()) => send_notice(
                    event_tx,
                    NoticeTone::Success,
                    format!("已移除工作区 {workspace_id}"),
                ),
                Err(e) => send_notice(event_tx, NoticeTone::Error, format!("移除工作区失败: {e}")),
            }
        }
        WorkerCommand::SetGlobalRequireSignature { required } => {
            let res = mutate_managed_config(service, runtime_slot, |config| {
                config.security.require_signature = required;
                Ok(())
            });
            match res {
                Ok(()) => send_notice(
                    event_tx,
                    NoticeTone::Success,
                    if required {
                        "已开启全局强制 ML-DSA-87 验签"
                    } else {
                        "已调整全局验签策略"
                    },
                ),
                Err(e) => send_notice(
                    event_tx,
                    NoticeTone::Error,
                    format!("更新验签策略失败: {e}"),
                ),
            }
        }
        WorkerCommand::AddTrustedKey { key } => {
            let kid = key.key_id.trim().to_string();
            if kid.is_empty() || key.public_key.trim().is_empty() {
                send_notice(
                    event_tx,
                    NoticeTone::Warn,
                    "请填写密钥 ID 与 ML-DSA-87 公钥",
                );
            } else {
                let res = mutate_managed_config(service, runtime_slot, |config| {
                    let clean_key = TrustedSigningKey {
                        key_id: kid.clone(),
                        alg: "ml-dsa-87".to_string(),
                        public_key: key.public_key.trim().to_string(),
                        label: clean_opt(key.label),
                    };
                    if let Some(existing) = config
                        .security
                        .trusted_keys
                        .iter_mut()
                        .find(|k| k.key_id == kid)
                    {
                        *existing = clean_key;
                    } else {
                        config.security.trusted_keys.push(clean_key);
                    }
                    Ok(())
                });
                match res {
                    Ok(()) => send_notice(
                        event_tx,
                        NoticeTone::Success,
                        format!("已固定 ML-DSA-87 信任密钥 {kid}"),
                    ),
                    Err(e) => send_notice(
                        event_tx,
                        NoticeTone::Error,
                        format!("添加信任密钥失败: {e}"),
                    ),
                }
            }
        }
        WorkerCommand::RemoveTrustedKey { key_id } => {
            let res = mutate_managed_config(service, runtime_slot, |config| {
                config.security.trusted_keys.retain(|k| k.key_id != key_id);
                Ok(())
            });
            match res {
                Ok(()) => send_notice(
                    event_tx,
                    NoticeTone::Success,
                    format!("已移除信任密钥 {key_id}"),
                ),
                Err(e) => send_notice(event_tx, NoticeTone::Error, format!("移除密钥失败: {e}")),
            }
        }
        WorkerCommand::UpdateRuntimeTuning {
            concurrency,
            poll_wait_ms,
            heartbeat_ms,
        } => {
            let res = mutate_managed_config(service, runtime_slot, |config| {
                config.max_concurrent_tasks = None;
                config.concurrency = concurrency;
                config.poll_wait_ms = poll_wait_ms;
                config.heartbeat_ms = heartbeat_ms;
                Ok(())
            });
            match res {
                Ok(()) => send_notice(event_tx, NoticeTone::Success, "执行调度参数已生效"),
                Err(e) => send_notice(event_tx, NoticeTone::Error, format!("调度参数不合法: {e}")),
            }
        }
        WorkerCommand::SetCoordinationFlags {
            auto_takeover_by_licoup,
            auto_forward_to_licoup,
        } => {
            match update_and_notify_coordination(
                service.data_dir(),
                CoordinationPeerKind::Standalone,
                None,
                auto_takeover_by_licoup,
                auto_forward_to_licoup,
            )
            .await
            {
                Ok(updated) => {
                    *licoup_peer =
                        probe_peer(service.data_dir(), CoordinationPeerKind::LicoupPlugin).await;
                    send_notice(
                        event_tx,
                        NoticeTone::Success,
                        format!("已同步 LicoUp 协同设置 (rev {})", updated.revision),
                    );
                }
                Err(e) => send_notice(
                    event_tx,
                    NoticeTone::Error,
                    format!("更新协同设置失败: {e}"),
                ),
            }
        }
        WorkerCommand::HandoffToLicoup => {
            if let Some(slot) = runtime_slot.as_mut() {
                slot.stopping = true;
                slot.stop.store(true, Ordering::SeqCst);
                slot.control.reload_config();
                send_notice(
                    event_tx,
                    NoticeTone::Info,
                    "正在排空在途阶段并平滑移交连接给 LicoUp…",
                );
            } else {
                send_notice(event_tx, NoticeTone::Info, "当前未持有运行中连接");
            }
        }
    }

    if need_snapshot {
        *licoup_peer = probe_peer(service.data_dir(), CoordinationPeerKind::LicoupPlugin).await;
        match collect_snapshot(
            service,
            custody,
            runtime_slot,
            selected_mailbox_id.as_deref(),
            licoup_peer.clone(),
        ) {
            Ok(snap) => {
                if event_tx
                    .send(WorkerEvent::Snapshot(Box::new(snap)))
                    .is_err()
                {
                    tracing::trace!("worker event receiver dropped");
                }
            }
            Err(e) => {
                if event_tx
                    .send(WorkerEvent::Log(format!("状态快照刷新失败: {e}")))
                    .is_err()
                {
                    tracing::trace!("worker event receiver dropped");
                }
            }
        }
    }
}

fn drain_spool_into_ui(
    service: &ManagedService,
    watched: &mut WatchedStream,
    event_tx: &mpsc::UnboundedSender<WorkerEvent>,
) {
    while let Ok(chunk) = service.task_output(
        &watched.task_id,
        watched.stream,
        watched.next_offset,
        16_384,
    ) {
        let progressed = chunk.next_offset > watched.next_offset;
        let first_empty = watched.next_offset == 0 && chunk.bytes.is_empty();
        watched.next_offset = chunk.next_offset;
        if (progressed || first_empty)
            && event_tx
                .send(WorkerEvent::TaskOutput {
                    task_id: watched.task_id.clone(),
                    stream: watched.stream,
                    chunk: chunk.clone(),
                })
                .is_err()
        {
            tracing::trace!("worker event receiver dropped");
        }
        if !progressed || chunk.next_offset >= chunk.total_bytes {
            break;
        }
    }
}

fn collect_snapshot(
    service: &ManagedService,
    custody: &dyn CustodyAdapter,
    runtime_slot: &Option<ActiveRuntimeSlot>,
    selected_mailbox_id: Option<&str>,
    licoup_peer: Option<PeerDescribeResult>,
) -> anyhow::Result<BackendSnapshot> {
    let mut status = service.status()?;
    let gui_owns_runtime = runtime_slot.is_some();
    if gui_owns_runtime {
        status.running = true;
    }
    let stopping_runtime = runtime_slot.as_ref().is_some_and(|s| s.stopping);
    let config = service.config()?.unwrap_or_default();
    let coordination = load_coordination(service.data_dir()).unwrap_or_default();
    let sandbox_posture = service.sandbox_posture();
    let tasks = service.tasks().unwrap_or_default();
    let (active_task_ids, pending_permissions) = match runtime_slot {
        Some(slot) => (
            slot.control.active_task_ids(),
            slot.control.pending_permissions(),
        ),
        None => (Vec::new(), Vec::new()),
    };

    let mailbox_store = service.mailbox().ok();
    let mailbox_items = mailbox_store
        .as_ref()
        .and_then(|s| s.list(&MailboxListFilter::default()).ok())
        .unwrap_or_default();
    let effective_mailbox_id = selected_mailbox_id
        .map(str::to_string)
        .or_else(|| mailbox_items.first().map(|m| m.item_id.clone()));
    let selected_mailbox_record = match (&mailbox_store, effective_mailbox_id.as_deref()) {
        (Some(store), Some(id)) => store.read(id).ok().flatten(),
        _ => None,
    };

    let pipelines = service.pipelines().unwrap_or_default();
    let virtual_agent_custody = service.virtual_agent_custody_status()?;

    Ok(BackendSnapshot {
        data_dir: service.data_dir().to_path_buf(),
        custody_kind: custody.kind().to_string(),
        custody_available: custody.available(),
        status,
        gui_owns_runtime,
        stopping_runtime,
        config,
        coordination,
        licoup_peer,
        sandbox_posture,
        tasks,
        active_task_ids,
        pending_permissions,
        mailbox_items,
        selected_mailbox_record,
        pipelines,
        virtual_agent_custody,
    })
}

fn clean_opt(val: Option<String>) -> Option<String> {
    val.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}
