//! Root GPUI workspace shell (`EntryWorkspace`): top status/action chrome,
//! narrowed 3-view left sidebar rail (`信箱`, `流水线与终端`, `接入与边界`),
//! master–detail main area, and reflowing right-hand settings side panel.

use std::collections::HashMap;
use std::path::PathBuf;

use gpui::{
    div, prelude::*, px, AnyElement, App, Context, CursorStyle, Entity, FontWeight, Render,
    ScrollHandle, Task, Window,
};
use meshrix_entry_core::agent::{SealHealthState, VirtualAgentCustodySummary};
use meshrix_entry_core::managed::config::{ApprovalMode, ManagedConfig};
use meshrix_entry_core::managed::coordination::CoordinationConfig;
use meshrix_entry_core::managed::mailbox::MailboxItemState;
use meshrix_entry_core::managed::runtime::{ManagedOutputStream, ManagedRuntimeEvent};
use meshrix_entry_core::managed::service::ManagedServiceStatus;
use meshrix_entry_core::sandbox::{probe_sandbox_posture, SandboxMode};
use meshrix_entry_core::terminal::{TerminalLine, TerminalSanitizer};
use tokio::sync::mpsc;

use crate::assets::icons;
use crate::text_input::TextInput;
use crate::theme::{
    chrome_icon_button, icon, resolve_theme, status_capsule, ui_font_family, CapsuleTone,
    ThemePreference, ThemeTokens,
};
use crate::views::endpoint_boundary::backend_short_label;
use crate::views::{endpoint_boundary, mailbox, pipeline, settings};
use crate::worker::{BackendSnapshot, NoticeTone, WorkerBridge, WorkerCommand, WorkerEvent};

/// Narrowed 3-view navigation tabs (`403` §1.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NavTab {
    Mailbox,
    Pipeline,
    EndpointBoundary,
}

impl NavTab {
    pub fn label(self) -> &'static str {
        match self {
            Self::Mailbox => "信箱",
            Self::Pipeline => "流水线与终端",
            Self::EndpointBoundary => "接入与边界",
        }
    }

    #[cfg(test)]
    pub fn english_key(self) -> &'static str {
        match self {
            Self::Mailbox => "Mailbox",
            Self::Pipeline => "Pipeline & Terminal",
            Self::EndpointBoundary => "Endpoint & Boundary",
        }
    }

    pub fn icon(self) -> &'static str {
        match self {
            Self::Mailbox => icons::MAILBOX,
            Self::Pipeline => icons::PIPELINE,
            Self::EndpointBoundary => icons::SHIELD,
        }
    }

    pub fn all() -> [Self; 3] {
        [Self::Mailbox, Self::Pipeline, Self::EndpointBoundary]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MailboxFilterState {
    All,
    Pending,
    Claimed,
    Acked,
}

impl MailboxFilterState {
    pub fn label(self) -> &'static str {
        match self {
            Self::All => "全部",
            Self::Pending => "待处理",
            Self::Claimed => "已认领",
            Self::Acked => "已确认",
        }
    }

    pub fn matches(self, state: MailboxItemState) -> bool {
        match self {
            Self::All => true,
            Self::Pending => state == MailboxItemState::Pending,
            Self::Claimed => state == MailboxItemState::Claimed,
            Self::Acked => state == MailboxItemState::Acked,
        }
    }

    pub fn all() -> [Self; 4] {
        [Self::All, Self::Pending, Self::Claimed, Self::Acked]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TaskDetailViewMode {
    Stdout,
    Stderr,
    Audit,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EndpointBoundarySection {
    OriginAndEnroll,
    TrustKeys(Option<String>),
    SandboxAndWorkspaces(Option<String>),
    VirtualAgentCustody,
}

pub struct WorkspaceInputs {
    pub cap_id: Entity<TextInput>,
    pub cap_profile_selector: Entity<TextInput>,
    pub cap_label: Entity<TextInput>,

    pub cmd_id: Entity<TextInput>,
    pub cmd_label: Entity<TextInput>,
    pub cmd_exe: Entity<TextInput>,
    pub cmd_argv: Entity<TextInput>,
    pub cmd_cwd: Entity<TextInput>,

    pub ws_id: Entity<TextInput>,
    pub ws_label: Entity<TextInput>,
    pub ws_path: Entity<TextInput>,

    pub origin_url: Entity<TextInput>,
    pub private_ca_path: Entity<TextInput>,
    pub enroll_token: Entity<TextInput>,
    pub completion_code: Entity<TextInput>,
    pub login_org: Entity<TextInput>,
    pub login_cap: Entity<TextInput>,
    pub login_label: Entity<TextInput>,

    pub key_id: Entity<TextInput>,
    pub key_pub: Entity<TextInput>,
    pub key_label: Entity<TextInput>,

    pub tune_concurrency: Entity<TextInput>,
    pub tune_poll_ms: Entity<TextInput>,
    pub tune_heartbeat_ms: Entity<TextInput>,
}

impl WorkspaceInputs {
    fn new(cx: &mut App) -> Self {
        let defaults = ManagedConfig::default();
        let tuning_input = |cx: &mut App, value: String| {
            let placeholder = format!("默认 {value}");
            TextInput::new(cx, value, placeholder, true, false)
        };
        Self {
            cap_id: TextInput::new(cx, "", "例如 agent.task.dispatch", true, false),
            cap_profile_selector: TextInput::new(
                cx,
                "",
                "例如 virtual-agent:binding/worker.default",
                true,
                false,
            ),
            cap_label: TextInput::new(cx, "", "例如 隔离执行工作代理", false, false),

            cmd_id: TextInput::new(cx, "", "例如 cmd.cargo_test", true, false),
            cmd_label: TextInput::new(cx, "", "例如 运行工作区测试", false, false),
            cmd_exe: TextInput::new(cx, "", "/usr/bin/cargo", true, false),
            cmd_argv: TextInput::new(cx, "", "test --workspace --locked", true, false),
            cmd_cwd: TextInput::new(cx, "", "留空则使用任务绑定的工作区", true, false),

            ws_id: TextInput::new(cx, "", "例如 repo.main", true, false),
            ws_label: TextInput::new(cx, "", "例如 主仓库目录", false, false),
            ws_path: TextInput::new(cx, "", "/abs/path/to/workspace", true, false),

            origin_url: TextInput::new(cx, "", "https://meshrix.example.org", true, false),
            private_ca_path: TextInput::new(cx, "", "/optional/path/to/ca.pem", true, false),
            completion_code: TextInput::new(cx, "", "XXXX-XXXX", true, true),
            login_org: TextInput::new(cx, "", "org_…", true, false),
            login_cap: TextInput::new(cx, "", "例如 agent.task.review", true, false),
            login_label: TextInput::new(cx, "", "此设备的显示名称", false, false),
            enroll_token: TextInput::new(cx, "", "met_...", true, true),

            key_id: TextInput::new(cx, "", "例如 policy.signer:0123456789abcdef", true, false),
            key_pub: TextInput::new(
                cx,
                "",
                "3,456 字符标准 Base64 编码的 ML-DSA-87 公钥",
                true,
                false,
            ),
            key_label: TextInput::new(cx, "", "例如 组织策略与派发根密钥", false, false),

            tune_concurrency: tuning_input(cx, defaults.concurrency().to_string()),
            tune_poll_ms: tuning_input(cx, defaults.poll_wait_ms().to_string()),
            tune_heartbeat_ms: tuning_input(cx, defaults.heartbeat_ms().to_string()),
        }
    }

    fn apply_theme(&self, pref: ThemePreference, cx: &mut App) {
        let all = [
            &self.cap_id,
            &self.cap_profile_selector,
            &self.cap_label,
            &self.cmd_id,
            &self.cmd_label,
            &self.cmd_exe,
            &self.cmd_argv,
            &self.cmd_cwd,
            &self.ws_id,
            &self.ws_label,
            &self.ws_path,
            &self.origin_url,
            &self.private_ca_path,
            &self.enroll_token,
            &self.completion_code,
            &self.login_org,
            &self.login_cap,
            &self.login_label,
            &self.key_id,
            &self.key_pub,
            &self.key_label,
            &self.tune_concurrency,
            &self.tune_poll_ms,
            &self.tune_heartbeat_ms,
        ];
        for input in all {
            input.update(cx, |inp, cx| inp.set_theme(pref, cx));
        }
    }
}

struct TaskTerminalBuffer {
    task_id: String,
    stream: ManagedOutputStream,
    sanitizer: TerminalSanitizer,
    next_offset: u64,
    total_bytes: u64,
}

impl TaskTerminalBuffer {
    fn new(task_id: String, stream: ManagedOutputStream) -> Self {
        Self {
            task_id,
            stream,
            sanitizer: TerminalSanitizer::default(),
            next_offset: 0,
            total_bytes: 0,
        }
    }
}

pub struct EntryWorkspace {
    cmd_tx: mpsc::UnboundedSender<WorkerCommand>,
    _event_task: Task<()>,

    pub nav_tab: NavTab,
    pub theme_pref: ThemePreference,
    pub settings_open: bool,

    pub snapshot: BackendSnapshot,
    pub notice: Option<(NoticeTone, String)>,
    pub logs: Vec<String>,

    pub mailbox_filter: MailboxFilterState,
    pub selected_mailbox_id: Option<String>,

    pub selected_task_id: Option<String>,
    pub selected_pipeline_task_id: Option<String>,
    pub task_detail_mode: TaskDetailViewMode,
    pub terminal_follow: bool,
    pub terminal_scroll: ScrollHandle,
    terminal_buf: Option<TaskTerminalBuffer>,
    pub live_progress_by_task: HashMap<String, Vec<String>>,

    pub cap_sandbox_mode: SandboxMode,
    pub cap_approval_mode: ApprovalMode,
    pub cap_require_signature: bool,
    pub cap_prompt_envelope: bool,

    pub boundary_section: EndpointBoundarySection,
    pub allow_loopback_http: bool,

    synced_initial_forms: bool,
    pub inputs: WorkspaceInputs,
}

impl EntryWorkspace {
    pub fn new(data_dir: PathBuf, bridge: WorkerBridge, cx: &mut Context<Self>) -> Self {
        let WorkerBridge {
            cmd_tx,
            mut event_rx,
        } = bridge;
        let inputs = WorkspaceInputs::new(cx);

        let event_task = cx.spawn(async move |this, cx| {
            while let Some(ev) = event_rx.recv().await {
                if this
                    .update(cx, |ws, cx| {
                        ws.apply_worker_event(ev, cx);
                    })
                    .is_err()
                {
                    break;
                }
            }
        });

        let initial_snapshot = BackendSnapshot {
            data_dir: data_dir.clone(),
            custody_kind: "initializing".to_string(),
            custody_available: true,
            status: ManagedServiceStatus {
                state: "unconfigured".to_string(),
                server_origin: String::new(),
                endpoint_id: None,
                organization_id: None,
                tenant_id: None,
                running: false,
                published_capabilities: Vec::new(),
                tasks_accepted: 0,
                tasks_launched: 0,
                tasks_resolved: 0,
                tasks_uploaded: 0,
            },
            gui_owns_runtime: false,
            stopping_runtime: false,
            config: ManagedConfig::default(),
            coordination: CoordinationConfig::default(),
            licoup_peer: None,
            sandbox_posture: probe_sandbox_posture(),
            tasks: Vec::new(),
            active_task_ids: Vec::new(),
            pending_permissions: Vec::new(),
            mailbox_items: Vec::new(),
            selected_mailbox_record: None,
            pipelines: Vec::new(),
            virtual_agent_custody: VirtualAgentCustodySummary {
                va_home: data_dir,
                seal_state: SealHealthState::NotInitialized,
                seal_hash: None,
                last_op: None,
                sealed_at_ms: None,
                agent_count: 0,
                profile_count: 0,
                binding_count: 0,
                bindings: Vec::new(),
                profiles: Vec::new(),
            },
        };

        Self {
            cmd_tx,
            _event_task: event_task,
            nav_tab: NavTab::Mailbox,
            theme_pref: ThemePreference::System,
            settings_open: false,
            snapshot: initial_snapshot,
            notice: None,
            logs: Vec::new(),
            mailbox_filter: MailboxFilterState::All,
            selected_mailbox_id: None,
            selected_task_id: None,
            selected_pipeline_task_id: None,
            task_detail_mode: TaskDetailViewMode::Stdout,
            terminal_follow: true,
            terminal_scroll: ScrollHandle::new(),
            terminal_buf: None,
            live_progress_by_task: HashMap::new(),
            cap_sandbox_mode: SandboxMode::WorkspaceWrite,
            cap_approval_mode: ApprovalMode::SandboxGuarded,
            cap_require_signature: true,
            cap_prompt_envelope: true,
            boundary_section: EndpointBoundarySection::OriginAndEnroll,
            allow_loopback_http: false,
            synced_initial_forms: false,
            inputs,
        }
    }

    pub fn send_cmd(&self, cmd: WorkerCommand) {
        if self.cmd_tx.send(cmd).is_err() {
            tracing::debug!("worker command channel closed");
        }
    }

    pub fn set_theme_preference(&mut self, pref: ThemePreference, cx: &mut Context<Self>) {
        self.theme_pref = pref;
        self.inputs.apply_theme(pref, cx);
        cx.notify();
    }

    pub fn select_mailbox_item(&mut self, item_id: String, cx: &mut Context<Self>) {
        self.selected_mailbox_id = Some(item_id.clone());
        self.send_cmd(WorkerCommand::SelectMailboxItem {
            item_id: Some(item_id),
        });
        cx.notify();
    }

    pub fn select_task(&mut self, task_id: String, cx: &mut Context<Self>) {
        let stream = match self.task_detail_mode {
            TaskDetailViewMode::Stderr => ManagedOutputStream::Stderr,
            _ => ManagedOutputStream::Stdout,
        };
        self.selected_task_id = Some(task_id.clone());
        if self.snapshot.pipelines.iter().any(|p| p.task_id == task_id) {
            self.selected_pipeline_task_id = Some(task_id.clone());
        }
        self.terminal_buf = Some(TaskTerminalBuffer::new(task_id.clone(), stream));
        self.send_cmd(WorkerCommand::SelectWatchedTask {
            task_id: Some(task_id),
            stream,
            offset: 0,
        });
        cx.notify();
    }

    pub fn set_task_detail_mode(&mut self, mode: TaskDetailViewMode, cx: &mut Context<Self>) {
        if self.task_detail_mode == mode {
            return;
        }
        self.task_detail_mode = mode;
        if let Some(tid) = self.selected_task_id.clone() {
            match mode {
                TaskDetailViewMode::Stdout | TaskDetailViewMode::Stderr => {
                    let stream = if mode == TaskDetailViewMode::Stderr {
                        ManagedOutputStream::Stderr
                    } else {
                        ManagedOutputStream::Stdout
                    };
                    self.terminal_buf = Some(TaskTerminalBuffer::new(tid.clone(), stream));
                    self.send_cmd(WorkerCommand::SelectWatchedTask {
                        task_id: Some(tid),
                        stream,
                        offset: 0,
                    });
                }
                TaskDetailViewMode::Audit => {}
            }
        }
        cx.notify();
    }

    pub fn current_terminal_lines(&self) -> Vec<TerminalLine> {
        self.terminal_buf
            .as_ref()
            .map(|b| b.sanitizer.rendered_lines())
            .unwrap_or_default()
    }

    pub fn current_terminal_total_bytes(&self) -> u64 {
        self.terminal_buf.as_ref().map_or(0, |b| b.total_bytes)
    }

    pub fn current_terminal_plain_text(&self) -> String {
        self.current_terminal_lines()
            .into_iter()
            .map(|l| l.plain_text())
            .collect::<Vec<_>>()
            .join("\n")
    }

    pub fn select_workspace_editor(&mut self, ws_id: Option<&str>, cx: &mut Context<Self>) {
        self.boundary_section =
            EndpointBoundarySection::SandboxAndWorkspaces(ws_id.map(str::to_string));
        if let Some(w) = ws_id.and_then(|wid| {
            self.snapshot
                .config
                .workspaces
                .iter()
                .find(|w| w.workspace_id == wid)
                .cloned()
        }) {
            self.inputs
                .ws_id
                .update(cx, |i, cx| i.set_text(w.workspace_id, cx));
            self.inputs
                .ws_label
                .update(cx, |i, cx| i.set_text(w.label, cx));
            self.inputs
                .ws_path
                .update(cx, |i, cx| i.set_text(w.path, cx));
        } else {
            self.inputs.ws_id.update(cx, |i, cx| i.set_text("", cx));
            self.inputs.ws_label.update(cx, |i, cx| i.set_text("", cx));
            self.inputs.ws_path.update(cx, |i, cx| i.set_text("", cx));
        }
        cx.notify();
    }

    pub fn select_trusted_key_editor(&mut self, key_id: Option<&str>, cx: &mut Context<Self>) {
        self.boundary_section = EndpointBoundarySection::TrustKeys(key_id.map(str::to_string));
        if let Some(k) = key_id.and_then(|kid| {
            self.snapshot
                .config
                .security
                .trusted_keys
                .iter()
                .find(|k| k.key_id == kid)
                .cloned()
        }) {
            self.inputs
                .key_id
                .update(cx, |i, cx| i.set_text(k.key_id, cx));
            self.inputs
                .key_pub
                .update(cx, |i, cx| i.set_text(k.public_key, cx));
            self.inputs
                .key_label
                .update(cx, |i, cx| i.set_text(k.label.unwrap_or_default(), cx));
        } else {
            self.inputs.key_id.update(cx, |i, cx| i.set_text("", cx));
            self.inputs.key_pub.update(cx, |i, cx| i.set_text("", cx));
            self.inputs.key_label.update(cx, |i, cx| i.set_text("", cx));
        }
        cx.notify();
    }

    fn apply_worker_event(&mut self, ev: WorkerEvent, cx: &mut Context<Self>) {
        match ev {
            WorkerEvent::EnrollmentConfirmed => cx.activate(true),
            WorkerEvent::ShutdownRequested => cx.quit(),
            WorkerEvent::OpenAccountPortal(url) => {
                cx.open_url(&url);
                self.notice = Some((
                    NoticeTone::Info,
                    "请在 Meshrix 网页登录并确认设备，本窗口会自动更新。".into(),
                ));
            }
            WorkerEvent::Snapshot(snap) => {
                let first_sync = !self.synced_initial_forms;
                self.synced_initial_forms = true;
                self.snapshot = *snap;

                if first_sync {
                    if !self.snapshot.config.server_origin.is_empty() {
                        let orig = self.snapshot.config.server_origin.clone();
                        self.inputs
                            .origin_url
                            .update(cx, |i, cx| i.set_text(orig, cx));
                    }
                    self.allow_loopback_http = self.snapshot.config.allow_insecure_loopback_http;
                    let conc = self.snapshot.config.concurrency().to_string();
                    let poll = self.snapshot.config.poll_wait_ms().to_string();
                    let hb = self.snapshot.config.heartbeat_ms().to_string();
                    self.inputs
                        .tune_concurrency
                        .update(cx, |i, cx| i.set_text(conc, cx));
                    self.inputs
                        .tune_poll_ms
                        .update(cx, |i, cx| i.set_text(poll, cx));
                    self.inputs
                        .tune_heartbeat_ms
                        .update(cx, |i, cx| i.set_text(hb, cx));

                    if self.snapshot.status.state == "unconfigured" {
                        self.nav_tab = NavTab::EndpointBoundary;
                    }
                }

                if self.selected_mailbox_id.is_none() {
                    if let Some(first_item) = self.snapshot.mailbox_items.first() {
                        self.selected_mailbox_id = Some(first_item.item_id.clone());
                    }
                }

                if self.selected_task_id.is_none() {
                    if let Some(first_task) = self.snapshot.tasks.first() {
                        let tid = first_task.task_id.clone();
                        self.select_task(tid, cx);
                    }
                }
                if self.selected_pipeline_task_id.is_none() {
                    if let Some(first_pipe) = self.snapshot.pipelines.first() {
                        self.selected_pipeline_task_id = Some(first_pipe.task_id.clone());
                    }
                }
            }
            WorkerEvent::TaskOutput {
                task_id,
                stream,
                chunk,
            } => {
                if let Some(buf) = self
                    .terminal_buf
                    .as_mut()
                    .filter(|b| b.task_id == task_id && b.stream == stream)
                {
                    if chunk.offset == 0 && buf.next_offset > 0 {
                        buf.sanitizer.clear();
                        buf.next_offset = 0;
                    }
                    if chunk.offset == buf.next_offset && !chunk.bytes.is_empty() {
                        buf.sanitizer.push_bytes(&chunk.bytes);
                        buf.next_offset = chunk.next_offset;
                    }
                    buf.total_bytes = chunk.total_bytes;
                    if self.terminal_follow {
                        self.terminal_scroll.scroll_to_bottom();
                    }
                }
            }
            WorkerEvent::RuntimeEvent(rt_ev) => match rt_ev {
                ManagedRuntimeEvent::TaskStarted {
                    task_id,
                    capability_id,
                    ..
                } => {
                    self.push_log(format!("任务开始: {capability_id} ({task_id})"));
                    let auto_select = self.selected_task_id.is_none()
                        || self.selected_task_id.as_ref().is_some_and(|cur| {
                            !self.snapshot.active_task_ids.iter().any(|a| a == cur)
                        });
                    self.send_cmd(WorkerCommand::RefreshAll);
                    if auto_select {
                        self.select_task(task_id, cx);
                    }
                }
                ManagedRuntimeEvent::TaskProgress {
                    task_id,
                    kind,
                    text,
                } => {
                    let slot = self
                        .live_progress_by_task
                        .entry(task_id.clone())
                        .or_default();
                    for line in text.lines() {
                        if !line.trim().is_empty() {
                            slot.push(format!("[{kind}] {line}"));
                        }
                    }
                    if slot.len() > 600 {
                        let drop_n = slot.len() - 600;
                        slot.drain(..drop_n);
                    }
                    if self.selected_task_id.as_deref() == Some(task_id.as_str())
                        && self.terminal_follow
                    {
                        self.terminal_scroll.scroll_to_bottom();
                    }
                }
                ManagedRuntimeEvent::TaskFinished { task_id, state } => {
                    self.push_log(format!("任务结束: {task_id} ({state:?})"));
                    self.send_cmd(WorkerCommand::RefreshAll);
                }
                ManagedRuntimeEvent::TaskQuarantined {
                    task_id,
                    capability_id,
                    reasons,
                } => {
                    self.push_log(format!(
                        "任务已隔离: {capability_id} ({task_id}) — {}",
                        reasons.join("; ")
                    ));
                    self.send_cmd(WorkerCommand::RefreshAll);
                }
                ManagedRuntimeEvent::PermissionPending(req) => {
                    self.push_log(format!(
                        "本地审批挂起: {} · {}",
                        req.task_id, req.prompt.tool_call.title
                    ));
                    let tid = req.task_id.clone();
                    if !self
                        .snapshot
                        .pending_permissions
                        .iter()
                        .any(|p| p.permission_id == req.permission_id)
                    {
                        self.snapshot.pending_permissions.push(*req);
                    }
                    self.nav_tab = NavTab::Pipeline;
                    if self.selected_task_id.as_deref() != Some(tid.as_str()) {
                        self.select_task(tid, cx);
                    }
                }
                ManagedRuntimeEvent::PermissionResolved { permission_id, .. } => {
                    self.snapshot
                        .pending_permissions
                        .retain(|p| p.permission_id != permission_id);
                }
                ManagedRuntimeEvent::PolicySynced { .. }
                | ManagedRuntimeEvent::MailboxSynced { .. }
                | ManagedRuntimeEvent::PipelineUpdated { .. } => {
                    self.send_cmd(WorkerCommand::RefreshAll);
                }
            },
            WorkerEvent::Notice { tone, message } => {
                self.notice = Some((tone, message));
            }
            WorkerEvent::Log(line) => {
                self.push_log(line);
            }
        }
        cx.notify();
    }

    fn push_log(&mut self, line: String) {
        self.logs.push(line);
        if self.logs.len() > 200 {
            let excess = self.logs.len() - 200;
            self.logs.drain(..excess);
        }
    }

    fn render_chrome_bar(&self, t: &ThemeTokens, cx: &mut Context<Self>) -> AnyElement {
        let status = &self.snapshot.status;
        let posture = &self.snapshot.sandbox_posture;
        let va_seal = self.snapshot.virtual_agent_custody.seal_state;

        let (enroll_tone, enroll_txt) = match status.state.as_str() {
            "enrolled" => (CapsuleTone::Active, "已注册"),
            "configured" => (CapsuleTone::Warn, "待注册"),
            _ => (CapsuleTone::Neutral, "未配置"),
        };

        let (sb_tone, sb_txt) = if posture.available {
            (CapsuleTone::Accent, backend_short_label(posture.backend))
        } else {
            (CapsuleTone::Danger, "沙盒缺失")
        };

        let (va_tone, va_txt) = match va_seal {
            SealHealthState::Verified => (CapsuleTone::Active, "VA 封印完好"),
            SealHealthState::Mismatch | SealHealthState::Corrupt => {
                (CapsuleTone::Danger, "VA 封印失配")
            }
            SealHealthState::Unsealed => (CapsuleTone::Warn, "VA 未封印"),
            SealHealthState::NotInitialized => (CapsuleTone::Neutral, "VA 未初始化"),
        };

        let (run_tone, run_txt) = if self.snapshot.stopping_runtime {
            (CapsuleTone::Warn, "排空停止中")
        } else if status.running {
            (
                CapsuleTone::Active,
                if self.snapshot.gui_owns_runtime {
                    "唤醒通道运行中"
                } else {
                    "外部进程运行中"
                },
            )
        } else {
            (CapsuleTone::Neutral, "服务已停止")
        };

        let runtime_btn = if self.snapshot.gui_owns_runtime {
            chrome_icon_button("chrome-stop-runtime", t, icons::STOP, false, true).on_click(
                cx.listener(|this, _, _, _cx| {
                    this.send_cmd(WorkerCommand::StopRuntime);
                }),
            )
        } else {
            chrome_icon_button("chrome-start-runtime", t, icons::PLAY, false, false).on_click(
                cx.listener(|this, _, _, _cx| {
                    this.send_cmd(WorkerCommand::StartRuntime);
                }),
            )
        };

        div()
            .h(px(42.0))
            .w_full()
            .px(px(12.0))
            .flex_shrink_0()
            .bg(t.chrome_bg)
            .border_b_1()
            .border_color(t.hairline)
            .flex()
            .flex_row()
            .items_center()
            .justify_between()
            .gap(px(12.0))
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap(px(8.0))
                    .child(gpui::img(icons::BRAND_LOGO).size(px(20.0)).flex_shrink_0())
                    .child(status_capsule(t, enroll_tone, enroll_txt))
                    .child(status_capsule(t, sb_tone, sb_txt))
                    .child(status_capsule(t, va_tone, va_txt))
                    .child(status_capsule(t, run_tone, run_txt)),
            )
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap(px(6.0))
                    .child(runtime_btn)
                    .child(
                        chrome_icon_button("chrome-refresh", t, icons::REFRESH, false, false)
                            .on_click(cx.listener(|this, _, _, _cx| {
                                this.send_cmd(WorkerCommand::RefreshAll);
                            })),
                    )
                    .child(
                        chrome_icon_button(
                            "chrome-settings-toggle",
                            t,
                            icons::SETTINGS,
                            self.settings_open,
                            false,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.settings_open = !this.settings_open;
                            cx.notify();
                        })),
                    ),
            )
            .into_any_element()
    }

    fn render_sidebar(&self, t: &ThemeTokens, cx: &mut Context<Self>) -> AnyElement {
        let pending_perm_count = self.snapshot.pending_permissions.len();
        let active_task_count = self.snapshot.active_task_ids.len();
        let pending_mail_count = self
            .snapshot
            .mailbox_items
            .iter()
            .filter(|m| m.state == MailboxItemState::Pending)
            .count();
        let hover_bg = t.hover_bg;

        let nav_items: Vec<AnyElement> = NavTab::all()
            .into_iter()
            .enumerate()
            .map(|(idx, tab)| {
                let active = self.nav_tab == tab;
                let fg = if active { t.accent } else { t.fg_muted };
                let bg = if active {
                    t.selected_bg
                } else {
                    gpui::rgba(0x00000000).into()
                };

                let badge: Option<AnyElement> = if tab == NavTab::Mailbox && pending_mail_count > 0
                {
                    Some(
                        div()
                            .px(px(5.0))
                            .py(px(1.0))
                            .rounded(px(6.0))
                            .bg(t.accent_soft)
                            .text_size(px(10.0))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(t.accent)
                            .child(pending_mail_count.to_string())
                            .into_any_element(),
                    )
                } else if tab == NavTab::Pipeline && pending_perm_count > 0 {
                    Some(
                        div()
                            .px(px(5.0))
                            .py(px(1.0))
                            .rounded(px(6.0))
                            .bg(t.red)
                            .text_size(px(10.0))
                            .font_weight(FontWeight::BOLD)
                            .text_color(gpui::rgb(0xffffff))
                            .child(pending_perm_count.to_string())
                            .into_any_element(),
                    )
                } else if tab == NavTab::Pipeline && active_task_count > 0 {
                    Some(
                        div()
                            .px(px(5.0))
                            .py(px(1.0))
                            .rounded(px(6.0))
                            .bg(t.green_soft)
                            .text_size(px(10.0))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(t.green)
                            .child(active_task_count.to_string())
                            .into_any_element(),
                    )
                } else {
                    None
                };

                let mut btn = div()
                    .id(("sidebar-tab", idx))
                    .w_full()
                    .h(px(36.0))
                    .px(px(10.0))
                    .rounded(px(6.0))
                    .bg(bg)
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .cursor(CursorStyle::PointingHand)
                    .hover(move |s| if active { s } else { s.bg(hover_bg) })
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.nav_tab = tab;
                        cx.notify();
                    }))
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap(px(8.0))
                            .child(icon(tab.icon(), fg))
                            .child(
                                div()
                                    .text_size(px(12.5))
                                    .font_weight(if active {
                                        FontWeight::SEMIBOLD
                                    } else {
                                        FontWeight::MEDIUM
                                    })
                                    .text_color(fg)
                                    .child(tab.label()),
                            ),
                    );
                if let Some(b) = badge {
                    btn = btn.child(b);
                }
                btn.into_any_element()
            })
            .collect();

        div()
            .w(px(138.0))
            .flex_shrink_0()
            .h_full()
            .bg(t.sidebar_bg)
            .border_r_1()
            .border_color(t.hairline)
            .p(px(8.0))
            .flex()
            .flex_col()
            .gap(px(4.0))
            .children(nav_items)
            .into_any_element()
    }

    fn render_notice_bar(&self, t: &ThemeTokens, cx: &mut Context<Self>) -> Option<AnyElement> {
        let (tone, msg) = self.notice.as_ref()?;
        let (fg, bg, border) = match tone {
            NoticeTone::Info => (t.accent, t.accent_soft, t.accent.opacity(0.45)),
            NoticeTone::Success => (t.green, t.green_soft, t.green.opacity(0.45)),
            NoticeTone::Warn => (t.amber, t.amber_soft, t.amber.opacity(0.45)),
            NoticeTone::Error => (t.red, t.red_soft, t.red.opacity(0.45)),
        };
        Some(
            div()
                .w_full()
                .h(px(30.0))
                .px(px(12.0))
                .flex_shrink_0()
                .bg(bg)
                .border_b_1()
                .border_color(border)
                .flex()
                .flex_row()
                .items_center()
                .justify_between()
                .gap(px(8.0))
                .child(
                    div()
                        .text_size(px(11.5))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(fg)
                        .min_w_0()
                        .overflow_hidden()
                        .child(msg.clone()),
                )
                .child(
                    chrome_icon_button("dismiss-notice-btn", t, icons::CLOSE, false, false)
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.notice = None;
                            cx.notify();
                        })),
                )
                .into_any_element(),
        )
    }
}

impl Render for EntryWorkspace {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = resolve_theme(self.theme_pref, window.appearance());

        let chrome = self.render_chrome_bar(&t, cx);
        let notice = self.render_notice_bar(&t, cx);
        let sidebar = self.render_sidebar(&t, cx);

        let main_surface = match self.nav_tab {
            NavTab::Mailbox => mailbox::render_mailbox_view(self, &t, cx),
            NavTab::Pipeline => pipeline::render_pipeline_view(self, &t, cx),
            NavTab::EndpointBoundary => {
                endpoint_boundary::render_endpoint_boundary_view(self, &t, cx)
            }
        };

        let settings_side = self
            .settings_open
            .then(|| settings::render_settings_panel(self, &t, cx));

        let mut body_row = div()
            .flex_1()
            .min_h_0()
            .min_w_0()
            .w_full()
            .flex()
            .flex_row()
            .overflow_hidden()
            .child(sidebar)
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .h_full()
                    .min_h_0()
                    .overflow_hidden()
                    .child(main_surface),
            );
        if let Some(panel) = settings_side {
            body_row = body_row.child(panel);
        }

        let mut root = div()
            .size_full()
            .bg(t.app_bg)
            .text_color(t.fg)
            .font_family(ui_font_family())
            .flex()
            .flex_col()
            .overflow_hidden()
            .child(chrome);
        if let Some(nb) = notice {
            root = root.child(nb);
        }
        root.child(body_row)
    }
}

#[cfg(test)]
mod nav_tests {
    use super::*;

    #[test]
    fn narrowed_desktop_shell_exposes_exactly_three_focused_views() {
        let tabs = NavTab::all();
        assert_eq!(tabs.len(), 3);
        assert_eq!(tabs[0].english_key(), "Mailbox");
        assert_eq!(tabs[1].english_key(), "Pipeline & Terminal");
        assert_eq!(tabs[2].english_key(), "Endpoint & Boundary");
        assert_eq!(tabs[0].label(), "信箱");
        assert_eq!(tabs[1].label(), "流水线与终端");
        assert_eq!(tabs[2].label(), "接入与边界");
    }
}
