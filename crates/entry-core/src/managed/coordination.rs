//! Canonical coordination store (`managed/coordination.json`), mutual local
//! peer discovery (`managed/peers/`), live settings sync, smooth stage-boundary
//! handoff, and stage-forwarding IPC between standalone Meshrix Entry and the
//! LicoUp thin-shell plugin.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::oneshot;

use crate::custody::lock::KernelFileLock;
use crate::error::{entry_error, EntryError, Result};
use crate::private_fs::{ensure_owned_dir, open_owned_file, private_write_atomic};

use super::config::{ensure_managed_root, managed_dir};
use super::mailbox::now_epoch_ms;
use super::policy_v2::EndpointPolicyStage;

pub const COORDINATION_SCHEMA: &str = "meshrix-coordination-1";
pub const COORDINATION_FILE_NAME: &str = "coordination.json";
const COORDINATION_LOCK_NAME: &str = "coordination.writer.lock";
pub const PEERS_DIR_NAME: &str = "peers";
const MAX_PEER_RPC_BYTES: usize = 512 * 1024;
const PEER_PROBE_TIMEOUT: Duration = Duration::from_millis(350);
const PEER_HANDOFF_TIMEOUT: Duration = Duration::from_secs(30);
const PEER_FORWARD_TIMEOUT: Duration = Duration::from_secs(300);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CoordinationPeerKind {
    Standalone,
    LicoupPlugin,
}

impl CoordinationPeerKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Standalone => "standalone",
            Self::LicoupPlugin => "licoup-plugin",
        }
    }

    pub const fn socket_file_name(self) -> &'static str {
        match self {
            Self::Standalone => "standalone.sock",
            Self::LicoupPlugin => "licoup-plugin.sock",
        }
    }

    pub const fn other(self) -> Self {
        match self {
            Self::Standalone => Self::LicoupPlugin,
            Self::LicoupPlugin => Self::Standalone,
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "standalone" => Some(Self::Standalone),
            "licoup-plugin" | "licoup_plugin" => Some(Self::LicoupPlugin),
            _ => None,
        }
    }
}

/// Single canonical coordination settings stored at `<data_dir>/managed/coordination.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CoordinationConfig {
    pub schema: String,
    pub revision: u64,
    pub updated_at_ms: u64,
    pub updated_by: CoordinationPeerKind,
    pub auto_takeover_by_licoup: bool,
    pub auto_forward_to_licoup: bool,
}

impl Default for CoordinationConfig {
    fn default() -> Self {
        Self {
            schema: COORDINATION_SCHEMA.to_string(),
            revision: 0,
            updated_at_ms: 0,
            updated_by: CoordinationPeerKind::Standalone,
            auto_takeover_by_licoup: false,
            auto_forward_to_licoup: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InFlightStageInfo {
    pub task_id: String,
    pub stage_id: String,
    pub stage_seq: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PeerDescribeResult {
    pub peer: CoordinationPeerKind,
    pub pid: u32,
    pub carrier_active: bool,
    pub forwarding_to_licoup: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub in_flight_stage: Option<InFlightStageInfo>,
    pub coordination_revision: u64,
    pub last_checkpoint_seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint_id: Option<String>,
    /// True only when this peer installs a `SIGHUP` reload handler (the CLI
    /// daemon). Defaults to absent so older/GUI peers are never killed by a
    /// default `SIGHUP` disposition.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reload_on_sighup: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HandoffReadyResult {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint_id: Option<String>,
    pub last_checkpoint_seq: u64,
    pub drained: bool,
    pub transition: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ForwardStageRequest {
    pub task_id: String,
    pub stage: EndpointPolicyStage,
    pub workspace_path: String,
    pub policy_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_sha: Option<String>,
    #[serde(default)]
    pub allowed_repositories: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pipeline_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dispatch_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_sha: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_candidate_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ForwardStageResult {
    pub stop_reason: String,
    pub text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    pub head_sha: String,
    pub tree_sha: String,
}

pub fn coordination_path(data_dir: &Path) -> PathBuf {
    managed_dir(data_dir).join(COORDINATION_FILE_NAME)
}

const MAX_UNIX_SOCKET_PATH_BYTES: usize = 96;

#[cfg(unix)]
fn short_peers_root_and_dir(data_dir: &Path) -> (PathBuf, PathBuf) {
    use sha2::{Digest, Sha256};
    let canonical = std::fs::canonicalize(data_dir).unwrap_or_else(|_| data_dir.to_path_buf());
    let digest = Sha256::digest(canonical.as_os_str().as_encoded_bytes());
    let mut hex16 = String::with_capacity(16);
    for b in &digest[..8] {
        hex16.push_str(&format!("{b:02x}"));
    }
    let root = PathBuf::from(format!("/tmp/me-peers-{}", current_euid()));
    let dir = root.join(hex16);
    (root, dir)
}

pub fn peers_dir(data_dir: &Path) -> PathBuf {
    let direct = managed_dir(data_dir).join(PEERS_DIR_NAME);
    #[cfg(unix)]
    {
        let longest = direct.join(CoordinationPeerKind::LicoupPlugin.socket_file_name());
        if longest.as_os_str().len() > MAX_UNIX_SOCKET_PATH_BYTES {
            return short_peers_root_and_dir(data_dir).1;
        }
    }
    direct
}

#[cfg(unix)]
fn ensure_short_root(short_root: &Path) -> Result<()> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
    match std::fs::symlink_metadata(short_root) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(entry_error(
                    "private_path_unsafe",
                    "Short peer socket root is not a regular directory.",
                ));
            }
            if meta.uid() != current_euid() {
                return Err(entry_error(
                    "private_path_unsafe",
                    "Short peer socket root is owned by a different user.",
                ));
            }
            if meta.permissions().mode() & 0o077 != 0 {
                std::fs::set_permissions(short_root, std::fs::Permissions::from_mode(0o700))
                    .map_err(|e| {
                        entry_error(
                            "private_path_unsafe",
                            "Failed hardening permissions on short peer socket root.",
                        )
                        .caused_by(e)
                    })?;
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(short_root)
                .map_err(|err| {
                    entry_error(
                        "private_path_unsafe",
                        "Failed creating short peer socket root.",
                    )
                    .caused_by(err)
                })?;
        }
        Err(e) => {
            return Err(entry_error(
                "private_path_unsafe",
                "Failed inspecting short peer socket root.",
            )
            .caused_by(e));
        }
    }
    Ok(())
}

fn ensure_peers_dir(data_dir: &Path) -> Result<PathBuf> {
    let direct = managed_dir(data_dir).join(PEERS_DIR_NAME);
    #[cfg(unix)]
    {
        let longest = direct.join(CoordinationPeerKind::LicoupPlugin.socket_file_name());
        if longest.as_os_str().len() > MAX_UNIX_SOCKET_PATH_BYTES {
            let (short_root, short_dir) = short_peers_root_and_dir(data_dir);
            ensure_short_root(&short_root)?;
            ensure_owned_dir(&short_root, &short_dir)?;
            return Ok(short_dir);
        }
    }
    ensure_owned_dir(data_dir, &direct)?;
    Ok(direct)
}

pub fn peer_socket_path(data_dir: &Path, kind: CoordinationPeerKind) -> PathBuf {
    peers_dir(data_dir).join(kind.socket_file_name())
}

pub fn load_coordination(data_dir: &Path) -> Result<CoordinationConfig> {
    use std::io::Read;
    let path = coordination_path(data_dir);
    let raw = match open_owned_file(&path) {
        Ok(mut file) => {
            let mut buf = Vec::new();
            file.read_to_end(&mut buf).map_err(|e| {
                entry_error(
                    "coordination_read_failed",
                    "Failed reading coordination configuration.",
                )
                .caused_by(e)
            })?;
            buf
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(CoordinationConfig::default());
        }
        Err(e) => {
            return Err(entry_error(
                "coordination_read_failed",
                "Failed opening coordination configuration.",
            )
            .caused_by(e));
        }
    };
    let parsed: CoordinationConfig = serde_json::from_slice(&raw).map_err(|e| {
        entry_error(
            "coordination_invalid",
            "Persisted coordination configuration is malformed.",
        )
        .caused_by(e)
    })?;
    if parsed.schema != COORDINATION_SCHEMA {
        return Err(entry_error(
            "coordination_invalid",
            "Coordination configuration schema mismatch.",
        ));
    }
    Ok(parsed)
}

fn acquire_coordination_lock(data_dir: &Path) -> Result<KernelFileLock> {
    ensure_managed_root(data_dir)?;
    let root = managed_dir(data_dir);
    for _ in 0..50 {
        if let Some(lock) = KernelFileLock::try_acquire(&root, COORDINATION_LOCK_NAME)? {
            return Ok(lock);
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    Err(entry_error(
        "coordination_busy",
        "Another process holds the coordination lock.",
    ))
}

/// Atomically update `<data_dir>/managed/coordination.json` with `0600` permissions
/// and optional CAS revision check so concurrent writes never silently overwrite.
pub fn update_coordination(
    data_dir: &Path,
    updated_by: CoordinationPeerKind,
    expected_revision: Option<u64>,
    auto_takeover_by_licoup: Option<bool>,
    auto_forward_to_licoup: Option<bool>,
) -> Result<CoordinationConfig> {
    let _lock = acquire_coordination_lock(data_dir)?;
    let mut current = load_coordination(data_dir)?;
    if let Some(expected) = expected_revision {
        if current.revision != expected {
            return Err(entry_error(
                "coordination_revision_conflict",
                format!(
                    "Coordination revision conflict: expected {expected}, found {}.",
                    current.revision
                ),
            ));
        }
    }
    current.revision = current.revision.saturating_add(1);
    current.updated_at_ms = now_epoch_ms().max(0) as u64;
    current.updated_by = updated_by;
    if let Some(v) = auto_takeover_by_licoup {
        current.auto_takeover_by_licoup = v;
    }
    if let Some(v) = auto_forward_to_licoup {
        current.auto_forward_to_licoup = v;
    }
    let body = serde_json::to_vec_pretty(&current).map_err(|e| {
        entry_error(
            "coordination_serialize_failed",
            "Failed serializing coordination configuration.",
        )
        .caused_by(e)
    })?;
    private_write_atomic(&coordination_path(data_dir), &body).map_err(|e| {
        entry_error(
            "coordination_write_failed",
            "Failed writing coordination configuration.",
        )
        .caused_by(e)
    })?;
    Ok(current)
}

/// Update `coordination.json` and immediately notify the remote peer socket (if online).
pub async fn update_and_notify_coordination(
    data_dir: &Path,
    updated_by: CoordinationPeerKind,
    expected_revision: Option<u64>,
    auto_takeover_by_licoup: Option<bool>,
    auto_forward_to_licoup: Option<bool>,
) -> Result<CoordinationConfig> {
    let dd = data_dir.to_path_buf();
    let updated = tokio::task::spawn_blocking(move || {
        update_coordination(
            &dd,
            updated_by,
            expected_revision,
            auto_takeover_by_licoup,
            auto_forward_to_licoup,
        )
    })
    .await
    .map_err(|e| {
        entry_error(
            "coordination_update_failed",
            "Coordination update task failed.",
        )
        .caused_by(e)
    })??;
    if let Err(err) =
        notify_coordination_changed(data_dir, updated_by.other(), updated.revision).await
    {
        tracing::trace!(revision = updated.revision, code = %err.code(), "peer coordination change notification skipped");
    }
    Ok(updated)
}

/// Latest recorded `stageSeq` across local `meshrix.policy.v2` pipeline ledgers.
pub fn latest_checkpoint_seq(data_dir: &Path) -> u64 {
    super::pipeline::list_pipeline_ledgers(data_dir)
        .ok()
        .and_then(|ledgers| {
            ledgers
                .into_iter()
                .filter_map(|l| l.stage_history.last().map(|cp| u64::from(cp.stage_seq)))
                .max()
        })
        .unwrap_or(0)
}

#[async_trait]
pub trait PeerControlHandler: Send + Sync {
    async fn describe(&self) -> PeerDescribeResult;
    async fn on_coordination_changed(&self, revision: u64);
    async fn on_handoff_request(
        &self,
        target: CoordinationPeerKind,
        drain_current_stage: bool,
    ) -> Result<HandoffReadyResult>;
    async fn on_forward_stage(&self, _req: ForwardStageRequest) -> Result<ForwardStageResult> {
        Err(entry_error(
            "peer_method_unsupported",
            "This peer does not handle forwarded stage execution.",
        ))
    }
}

pub struct PeerServerGuard {
    shutdown_tx: Option<oneshot::Sender<()>>,
    join_handle: Option<tokio::task::JoinHandle<()>>,
    #[cfg(unix)]
    socket_path: PathBuf,
    #[cfg(unix)]
    bound_inode: u64,
    #[cfg(not(unix))]
    addr_path: PathBuf,
    #[cfg(not(unix))]
    token_path: PathBuf,
}

impl Drop for PeerServerGuard {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            // Best-effort shutdown signal; the task may have already exited.
            if tx.send(()).is_err() {
                tracing::trace!("peer server shutdown receiver already closed");
            }
        }
        if let Some(handle) = self.join_handle.take() {
            handle.abort();
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if let Ok(meta) = std::fs::symlink_metadata(&self.socket_path) {
                if meta.ino() == self.bound_inode {
                    if let Err(err) = std::fs::remove_file(&self.socket_path) {
                        tracing::debug!(path = %self.socket_path.display(), %err, "failed removing peer socket on drop");
                    }
                }
            }
        }
        #[cfg(not(unix))]
        {
            let _ = std::fs::remove_file(&self.addr_path);
            let _ = std::fs::remove_file(&self.token_path);
        }
    }
}

#[cfg(unix)]
fn current_euid() -> u32 {
    // SAFETY: `geteuid` is thread-safe and takes no pointers.
    #[allow(unsafe_code)]
    unsafe {
        libc::geteuid()
    }
}

pub async fn start_peer_server(
    data_dir: &Path,
    kind: CoordinationPeerKind,
    handler: Arc<dyn PeerControlHandler>,
) -> Result<PeerServerGuard> {
    ensure_managed_root(data_dir)?;
    #[cfg_attr(unix, allow(unused_variables))]
    let peers = ensure_peers_dir(data_dir)?;

    // Check if an already-alive peer owns this endpoint; clean up stale artifacts.
    if probe_peer(data_dir, kind).await.is_some() {
        return Err(entry_error(
            "peer_socket_in_use",
            format!("Peer socket for '{}' is already active.", kind.as_str()),
        ));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let sock_path = peer_socket_path(data_dir, kind);
        match std::fs::symlink_metadata(&sock_path) {
            Ok(_) => {
                if let Err(err) = std::fs::remove_file(&sock_path) {
                    tracing::debug!(path = %sock_path.display(), %err, "failed removing stale peer socket");
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(entry_error(
                    "peer_socket_bind_failed",
                    "Failed inspecting stale peer socket.",
                )
                .caused_by(e));
            }
        }

        let listener = tokio::net::UnixListener::bind(&sock_path).map_err(|e| {
            entry_error(
                "peer_socket_bind_failed",
                format!("Failed binding peer socket '{}'.", sock_path.display()),
            )
            .caused_by(e)
        })?;
        std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600)).map_err(
            |e| {
                entry_error(
                    "peer_socket_bind_failed",
                    "Failed setting 0600 permissions on peer socket.",
                )
                .caused_by(e)
            },
        )?;
        let bound_inode = std::fs::symlink_metadata(&sock_path)
            .map(|m| m.ino())
            .unwrap_or(0);

        let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();
        let expected_uid = current_euid();
        let join_handle = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    accepted = listener.accept() => {
                        let Ok((stream, _addr)) = accepted else {
                            continue;
                        };
                        let Ok(cred) = stream.peer_cred() else {
                            continue;
                        };
                        if cred.uid() != expected_uid {
                            continue;
                        }
                        let h = Arc::clone(&handler);
                        tokio::spawn(async move {
                            let (read_half, write_half) = stream.into_split();
                            serve_peer_stream(read_half, write_half, h, None).await;
                        });
                    }
                }
            }
        });

        Ok(PeerServerGuard {
            shutdown_tx: Some(shutdown_tx),
            join_handle: Some(join_handle),
            socket_path: sock_path,
            bound_inode,
        })
    }

    #[cfg(not(unix))]
    {
        use rand::RngCore;
        let addr_path = peers.join(format!("{}.addr", kind.as_str()));
        let token_path = peers.join(format!("{}.token", kind.as_str()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| {
                entry_error(
                    "peer_socket_bind_failed",
                    "Failed binding local peer TCP socket.",
                )
                .caused_by(e)
            })?;
        let local_addr = listener.local_addr().map_err(|e| {
            entry_error(
                "peer_socket_bind_failed",
                "Failed inspecting local peer TCP address.",
            )
            .caused_by(e)
        })?;
        let mut raw_token = [0u8; 32];
        rand::rng().fill_bytes(&mut raw_token);
        let token_hex: String = raw_token.iter().map(|b| format!("{b:02x}")).collect();
        private_write_atomic(&addr_path, local_addr.to_string().as_bytes())?;
        private_write_atomic(&token_path, token_hex.as_bytes())?;

        let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();
        let token = Arc::new(token_hex);
        let join_handle = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    accepted = listener.accept() => {
                        let Ok((stream, _)) = accepted else {
                            continue;
                        };
                        let h = Arc::clone(&handler);
                        let tok = Arc::clone(&token);
                        tokio::spawn(async move {
                            let (read_half, write_half) = stream.into_split();
                            serve_peer_stream(read_half, write_half, h, Some(tok)).await;
                        });
                    }
                }
            }
        });

        Ok(PeerServerGuard {
            shutdown_tx: Some(shutdown_tx),
            join_handle: Some(join_handle),
            addr_path,
            token_path,
        })
    }
}

async fn serve_peer_stream<R, W>(
    read_half: R,
    mut write_half: W,
    handler: Arc<dyn PeerControlHandler>,
    expected_token: Option<Arc<String>>,
) where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    let mut reader = BufReader::new(read_half);
    let mut line = String::new();
    loop {
        line.clear();
        let Ok(n) = reader.read_line(&mut line).await else {
            break;
        };
        if n == 0 {
            break;
        }
        if line.len() > MAX_PEER_RPC_BYTES {
            let err = json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": { "code": -32600, "message": "Peer RPC frame exceeds limit." }
            });
            if let Err(werr) = write_ndjson_line(&mut write_half, &err).await {
                tracing::debug!(%werr, "failed writing error response to peer");
            }
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let req: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(_) => {
                let err = json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32700, "message": "Invalid JSON." }
                });
                if let Err(werr) = write_ndjson_line(&mut write_half, &err).await {
                    tracing::debug!(%werr, "failed writing error response to peer");
                }
                continue;
            }
        };

        let id = req.get("id").cloned();
        if let Some(ref tok) = expected_token {
            let provided = req.get("authToken").and_then(Value::as_str);
            if provided != Some(tok.as_str()) {
                if let Some(req_id) = id {
                    let err = json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": { "code": -32001, "message": "Unauthorized peer token." }
                    });
                    if let Err(werr) = write_ndjson_line(&mut write_half, &err).await {
                        tracing::debug!(%werr, "failed writing error response to peer");
                    }
                }
                break;
            }
        }

        let Some(method) = req.get("method").and_then(Value::as_str) else {
            if let Some(req_id) = id {
                let err = json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": { "code": -32600, "message": "Missing method." }
                });
                if let Err(werr) = write_ndjson_line(&mut write_half, &err).await {
                    tracing::debug!(%werr, "failed writing error response to peer");
                }
            }
            continue;
        };
        let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

        let reply: std::result::Result<Value, EntryError> = match method {
            "peer.describe" => {
                Ok(serde_json::to_value(handler.describe().await).unwrap_or(Value::Null))
            }
            "peer.coordination_changed" => {
                let revision = params.get("revision").and_then(Value::as_u64).unwrap_or(0);
                handler.on_coordination_changed(revision).await;
                Ok(json!({ "ok": true, "revision": revision }))
            }
            "peer.handoff_request" => {
                let target_raw = params.get("target").and_then(Value::as_str).unwrap_or("");
                let drain = params
                    .get("drainCurrentStage")
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                match CoordinationPeerKind::parse(target_raw) {
                    Some(target) => handler
                        .on_handoff_request(target, drain)
                        .await
                        .map(|res| serde_json::to_value(res).unwrap_or(Value::Null)),
                    None => Err(entry_error(
                        "peer_handoff_invalid_target",
                        "Unknown handoff target peer.",
                    )),
                }
            }
            "peer.forward_stage" => match serde_json::from_value::<ForwardStageRequest>(params) {
                Ok(forward_req) => handler
                    .on_forward_stage(forward_req)
                    .await
                    .map(|res| serde_json::to_value(res).unwrap_or(Value::Null)),
                Err(e) => Err(entry_error(
                    "peer_forward_stage_invalid",
                    format!("Malformed peer.forward_stage params: {e}"),
                )),
            },
            _ => Err(entry_error(
                "peer_method_not_found",
                format!("Unknown peer method '{method}'."),
            )),
        };

        if let Some(req_id) = id {
            let frame = match reply {
                Ok(result) => json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": result,
                }),
                Err(err) => json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {
                        "code": -32000,
                        "message": err.message(),
                        "data": { "code": err.code() }
                    }
                }),
            };
            if write_ndjson_line(&mut write_half, &frame).await.is_err() {
                break;
            }
        }
    }
}

async fn write_ndjson_line<W: tokio::io::AsyncWrite + Unpin>(
    writer: &mut W,
    value: &Value,
) -> std::io::Result<()> {
    let mut bytes = serde_json::to_vec(value)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    bytes.push(b'\n');
    writer.write_all(&bytes).await?;
    writer.flush().await
}

async fn call_peer_rpc(
    data_dir: &Path,
    target: CoordinationPeerKind,
    method: &str,
    params: Value,
    timeout: Duration,
) -> Result<Value> {
    #[cfg_attr(unix, allow(unused_mut))]
    let mut payload = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": params,
    });

    let fut = async {
        #[cfg(unix)]
        {
            let sock_path = peer_socket_path(data_dir, target);
            let stream = tokio::net::UnixStream::connect(&sock_path)
                .await
                .map_err(|e| {
                    entry_error(
                        "peer_unreachable",
                        format!("Peer '{}' is not reachable.", target.as_str()),
                    )
                    .caused_by(e)
                })?;
            let (read_half, mut write_half) = stream.into_split();
            write_ndjson_line(&mut write_half, &payload)
                .await
                .map_err(|e| {
                    entry_error("peer_write_failed", "Failed sending peer RPC request.")
                        .caused_by(e)
                })?;
            let mut reader = BufReader::new(read_half);
            let mut resp_line = String::new();
            let n = reader.read_line(&mut resp_line).await.map_err(|e| {
                entry_error("peer_read_failed", "Failed reading peer RPC response.").caused_by(e)
            })?;
            if n == 0 {
                return Err(entry_error(
                    "peer_disconnected",
                    "Peer closed connection before replying.",
                ));
            }
            parse_peer_rpc_response(&resp_line)
        }

        #[cfg(not(unix))]
        {
            let peers = peers_dir(data_dir);
            let addr_raw = std::fs::read_to_string(peers.join(format!("{}.addr", target.as_str())))
                .map_err(|e| {
                    entry_error("peer_unreachable", "Peer TCP address is unavailable.").caused_by(e)
                })?;
            let token_raw = std::fs::read_to_string(
                peers.join(format!("{}.token", target.as_str())),
            )
            .map_err(|e| {
                entry_error("peer_unreachable", "Peer TCP token is unavailable.").caused_by(e)
            })?;
            if let Some(obj) = payload.as_object_mut() {
                obj.insert(
                    "authToken".to_string(),
                    Value::String(token_raw.trim().to_string()),
                );
            }
            let stream = tokio::net::TcpStream::connect(addr_raw.trim())
                .await
                .map_err(|e| {
                    entry_error(
                        "peer_unreachable",
                        format!("Peer '{}' is not reachable.", target.as_str()),
                    )
                    .caused_by(e)
                })?;
            let (read_half, mut write_half) = stream.into_split();
            write_ndjson_line(&mut write_half, &payload)
                .await
                .map_err(|e| {
                    entry_error("peer_write_failed", "Failed sending peer RPC request.")
                        .caused_by(e)
                })?;
            let mut reader = BufReader::new(read_half);
            let mut resp_line = String::new();
            let n = reader.read_line(&mut resp_line).await.map_err(|e| {
                entry_error("peer_read_failed", "Failed reading peer RPC response.").caused_by(e)
            })?;
            if n == 0 {
                return Err(entry_error(
                    "peer_disconnected",
                    "Peer closed connection before replying.",
                ));
            }
            parse_peer_rpc_response(&resp_line)
        }
    };

    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| entry_error("peer_timeout", format!("Peer RPC '{method}' timed out.")))?
}

fn parse_peer_rpc_response(resp_line: &str) -> Result<Value> {
    let parsed: Value = serde_json::from_str(resp_line.trim()).map_err(|e| {
        entry_error("peer_invalid_response", "Peer returned malformed JSON.").caused_by(e)
    })?;
    if let Some(err) = parsed.get("error") {
        let code = err
            .get("data")
            .and_then(|d| d.get("code"))
            .and_then(Value::as_str)
            .unwrap_or("peer_rpc_error");
        let msg = err
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("Peer RPC returned an error.");
        return Err(entry_error(code, msg));
    }
    Ok(parsed.get("result").cloned().unwrap_or(Value::Null))
}

pub async fn probe_peer(
    data_dir: &Path,
    target: CoordinationPeerKind,
) -> Option<PeerDescribeResult> {
    let val = call_peer_rpc(
        data_dir,
        target,
        "peer.describe",
        json!({}),
        PEER_PROBE_TIMEOUT,
    )
    .await
    .ok()?;
    serde_json::from_value(val).ok()
}

pub async fn notify_coordination_changed(
    data_dir: &Path,
    target: CoordinationPeerKind,
    revision: u64,
) -> Result<()> {
    let _ = call_peer_rpc(
        data_dir,
        target,
        "peer.coordination_changed",
        json!({ "revision": revision }),
        PEER_PROBE_TIMEOUT,
    )
    .await?;
    Ok(())
}

pub async fn request_handoff(
    data_dir: &Path,
    from_peer: CoordinationPeerKind,
    to_peer: CoordinationPeerKind,
    drain_current_stage: bool,
) -> Result<HandoffReadyResult> {
    let val = call_peer_rpc(
        data_dir,
        from_peer,
        "peer.handoff_request",
        json!({
            "target": to_peer.as_str(),
            "drainCurrentStage": drain_current_stage,
        }),
        PEER_HANDOFF_TIMEOUT,
    )
    .await?;
    serde_json::from_value(val).map_err(|e| {
        entry_error(
            "peer_invalid_response",
            "Malformed peer.handoff_ready payload.",
        )
        .caused_by(e)
    })
}

pub async fn forward_stage_to_peer(
    data_dir: &Path,
    target: CoordinationPeerKind,
    req: &ForwardStageRequest,
) -> Result<ForwardStageResult> {
    let params = serde_json::to_value(req).map_err(|e| {
        entry_error(
            "peer_forward_stage_invalid",
            "Failed serializing forwarded stage request.",
        )
        .caused_by(e)
    })?;
    let val = call_peer_rpc(
        data_dir,
        target,
        "peer.forward_stage",
        params,
        PEER_FORWARD_TIMEOUT,
    )
    .await?;
    serde_json::from_value(val).map_err(|e| {
        entry_error(
            "peer_invalid_response",
            "Malformed peer.forward_stage result.",
        )
        .caused_by(e)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use tokio::sync::Mutex;

    struct DummyHandler {
        kind: CoordinationPeerKind,
        carrier_active: Mutex<bool>,
        last_seen_revision: AtomicU64,
    }

    #[async_trait]
    impl PeerControlHandler for DummyHandler {
        async fn describe(&self) -> PeerDescribeResult {
            PeerDescribeResult {
                peer: self.kind,
                pid: std::process::id(),
                carrier_active: *self.carrier_active.lock().await,
                forwarding_to_licoup: false,
                in_flight_stage: None,
                coordination_revision: self.last_seen_revision.load(Ordering::SeqCst),
                last_checkpoint_seq: 2,
                endpoint_id: Some("ep_test_01".to_string()),
                reload_on_sighup: Some(false),
            }
        }

        async fn on_coordination_changed(&self, revision: u64) {
            self.last_seen_revision.store(revision, Ordering::SeqCst);
        }

        async fn on_handoff_request(
            &self,
            _target: CoordinationPeerKind,
            _drain_current_stage: bool,
        ) -> Result<HandoffReadyResult> {
            *self.carrier_active.lock().await = false;
            Ok(HandoffReadyResult {
                endpoint_id: Some("ep_test_01".to_string()),
                last_checkpoint_seq: 2,
                drained: true,
                transition: "shutdown".to_string(),
            })
        }
    }

    #[tokio::test]
    async fn coordination_cas_and_peer_sync_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let initial = load_coordination(dir.path()).unwrap();
        assert_eq!(initial.revision, 0);
        assert!(!initial.auto_takeover_by_licoup);
        assert!(!initial.auto_forward_to_licoup);

        let r1 = update_coordination(
            dir.path(),
            CoordinationPeerKind::Standalone,
            Some(0),
            Some(true),
            None,
        )
        .unwrap();
        assert_eq!(r1.revision, 1);
        assert!(r1.auto_takeover_by_licoup);

        // Stale CAS revision must fail cleanly.
        let conflict = update_coordination(
            dir.path(),
            CoordinationPeerKind::LicoupPlugin,
            Some(0),
            Some(false),
            None,
        )
        .unwrap_err();
        assert_eq!(conflict.code(), "coordination_revision_conflict");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(coordination_path(dir.path()))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Stale socket file is cleaned automatically before bind.
        #[cfg(unix)]
        {
            ensure_owned_dir(dir.path(), &peers_dir(dir.path())).unwrap();
            std::fs::write(
                peer_socket_path(dir.path(), CoordinationPeerKind::Standalone),
                b"stale",
            )
            .unwrap();
        }

        let handler = Arc::new(DummyHandler {
            kind: CoordinationPeerKind::Standalone,
            carrier_active: Mutex::new(true),
            last_seen_revision: AtomicU64::new(1),
        });
        let _guard = start_peer_server(
            dir.path(),
            CoordinationPeerKind::Standalone,
            handler.clone(),
        )
        .await
        .unwrap();

        let desc = probe_peer(dir.path(), CoordinationPeerKind::Standalone)
            .await
            .expect("peer should respond");
        assert!(desc.carrier_active);
        assert_eq!(desc.endpoint_id.as_deref(), Some("ep_test_01"));

        let r2 = update_and_notify_coordination(
            dir.path(),
            CoordinationPeerKind::LicoupPlugin,
            Some(1),
            None,
            Some(true),
        )
        .await
        .unwrap();
        assert_eq!(r2.revision, 2);
        assert_eq!(handler.last_seen_revision.load(Ordering::SeqCst), 2);

        let handoff = request_handoff(
            dir.path(),
            CoordinationPeerKind::Standalone,
            CoordinationPeerKind::LicoupPlugin,
            true,
        )
        .await
        .unwrap();
        assert!(handoff.drained);
        assert_eq!(handoff.last_checkpoint_seq, 2);
        let desc_after = probe_peer(dir.path(), CoordinationPeerKind::Standalone)
            .await
            .unwrap();
        assert!(!desc_after.carrier_active);
    }
}
