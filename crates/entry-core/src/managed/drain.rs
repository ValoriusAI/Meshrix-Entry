//! Graceful drain control state (`<managed_root>/drain.json`) for
//! zero-interruption hot upgrades and maintenance pauses.
//!
//! While `drain.json` is present:
//! - The managed runtime stops claiming new assignments (`batchSize = 0`),
//!   while keeping control polling, lease heartbeats, post-turn harvest /
//!   branch realignment / publication, and durable outcome uploads active.
//! - In `RestartOnce` mode, once `in_flight == 0` and all pending outcomes are
//!   durably uploaded & acknowledged, the runtime atomically removes
//!   `drain.json` and exits `0` so `launchd` / `systemd` immediately respawns
//!   the updated binary at full concurrency.
//! - In `Pause` mode, the runtime stays parked at `0` in-flight tasks until
//!   `drain.json` is cancelled (`clear_drain_state`), immediately resuming
//!   normal task admission without restarting.

use std::io::Read;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{entry_error, Result};

use super::config::{managed_dir, now_iso8601_utc};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DrainMode {
    Pause,
    RestartOnce,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DrainState {
    pub mode: DrainMode,
    pub requested_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

pub fn drain_path(data_dir: &Path) -> PathBuf {
    managed_dir(data_dir).join("drain.json")
}

/// Read `<managed_root>/drain.json`. Returns `Ok(None)` when absent; fails
/// closed on symlinks or corrupt JSON so a damaged drain file never silently
/// resumes task admission.
pub fn read_drain_state(data_dir: &Path) -> Result<Option<DrainState>> {
    let path = drain_path(data_dir);
    match std::fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(entry_error(
                "managed_drain_unsafe",
                "The managed drain control file is an unsafe symlink.",
            ));
        }
        Err(e) => {
            return Err(entry_error(
                "managed_drain_read_failed",
                "Could not inspect the managed drain control file.",
            )
            .caused_by(e));
        }
        _ => {}
    }
    let mut file = crate::private_fs::open_owned_file(&path).map_err(|e| {
        entry_error(
            "managed_drain_read_failed",
            "Could not open the managed drain control file.",
        )
        .caused_by(e)
    })?;
    let mut raw = Vec::new();
    file.read_to_end(&mut raw).map_err(|e| {
        entry_error(
            "managed_drain_read_failed",
            "Could not read the managed drain control file.",
        )
        .caused_by(e)
    })?;
    serde_json::from_slice(&raw).map(Some).map_err(|e| {
        entry_error(
            "managed_drain_invalid",
            "The managed drain control file is invalid JSON.",
        )
        .caused_by(e)
    })
}

/// Atomically persist `<managed_root>/drain.json` (`0600`).
pub fn write_drain_state(
    data_dir: &Path,
    mode: DrainMode,
    reason: Option<String>,
) -> Result<DrainState> {
    let dir = managed_dir(data_dir);
    crate::private_fs::ensure_owned_dir(data_dir, &dir)?;
    let state = DrainState {
        mode,
        requested_at: now_iso8601_utc(),
        reason: reason
            .map(|r| r.trim().to_owned())
            .filter(|r| !r.is_empty()),
    };
    let encoded = serde_json::to_vec_pretty(&state).map_err(|e| {
        entry_error(
            "managed_drain_write_failed",
            "Could not serialize the managed drain control file.",
        )
        .caused_by(e)
    })?;
    crate::private_fs::private_write_atomic(&drain_path(data_dir), &encoded)?;
    Ok(state)
}

/// Atomically remove `<managed_root>/drain.json` if present. Returns `Ok(true)`
/// if a drain file existed and was cleared.
pub fn clear_drain_state(data_dir: &Path) -> Result<bool> {
    let path = drain_path(data_dir);
    match std::fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Ok(meta) if meta.file_type().is_symlink() => Err(entry_error(
            "managed_drain_unsafe",
            "The managed drain control file is an unsafe symlink.",
        )),
        Ok(_) => {
            std::fs::remove_file(&path).map_err(|e| {
                entry_error(
                    "managed_drain_write_failed",
                    "Could not remove the managed drain control file.",
                )
                .caused_by(e)
            })?;
            Ok(true)
        }
        Err(e) => Err(entry_error(
            "managed_drain_read_failed",
            "Could not inspect the managed drain control file.",
        )
        .caused_by(e)),
    }
}

/// Signal the running standalone daemon for `data_dir` (via `SIGHUP` on Unix)
/// so it wakes immediately from an idle `/wake` wait or poll sleep to observe
/// updated `drain.json` state.
pub async fn signal_running_daemon(data_dir: &Path) -> Option<u32> {
    signal_running_daemon_with_sighup(data_dir, cfg!(unix)).await
}

async fn signal_running_daemon_with_sighup(data_dir: &Path, use_sighup: bool) -> Option<u32> {
    let peer = super::coordination::probe_peer(
        data_dir,
        super::coordination::CoordinationPeerKind::Standalone,
    )
    .await?;
    #[cfg(unix)]
    if use_sighup && peer.reload_on_sighup == Some(true) {
        let pid = peer_pid(peer.pid)?;
        if peer.pid != std::process::id() {
            // SAFETY: `peer_pid` guarantees `pid` is strictly in `2..=i32::MAX`,
            // so `libc::kill` targets a single non-init process and can never wrap to `-1`
            // or `0` (process group broadcast).
            #[allow(unsafe_code)]
            let rc = unsafe { libc::kill(pid, libc::SIGHUP) };
            if rc == 0 {
                return Some(peer.pid);
            }
        }
        return None;
    }
    if peer.reload_on_sighup.is_none() || !use_sighup {
        if let Err(err) = super::coordination::notify_coordination_changed(
            data_dir,
            super::coordination::CoordinationPeerKind::Standalone,
            peer.coordination_revision,
        )
        .await
        {
            tracing::debug!(
                pid = peer.pid,
                code = %err.code(),
                "failed notifying standalone peer of drain change"
            );
        }
    }
    None
}

#[cfg(unix)]
pub(super) fn peer_pid(raw: u32) -> Option<libc::pid_t> {
    libc::pid_t::try_from(raw).ok().filter(|pid| *pid > 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(unix)]
    fn pid_is_checked_before_conversion() {
        for id in [0, 1, u32::MAX, i32::MAX as u32 + 1] {
            assert!(peer_pid(id).is_none());
        }
        assert_eq!(peer_pid(2), Some(2));
        assert_eq!(peer_pid(i32::MAX as u32), Some(i32::MAX));
    }

    #[test]
    fn drain_state_roundtrips_and_clears_cleanly() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(read_drain_state(dir.path()).unwrap(), None);
        assert!(!clear_drain_state(dir.path()).unwrap());

        let written =
            write_drain_state(dir.path(), DrainMode::RestartOnce, Some("upgrade".into())).unwrap();
        assert_eq!(written.mode, DrainMode::RestartOnce);
        assert_eq!(written.reason.as_deref(), Some("upgrade"));
        assert_eq!(read_drain_state(dir.path()).unwrap(), Some(written));

        let paused = write_drain_state(dir.path(), DrainMode::Pause, None).unwrap();
        assert_eq!(paused.mode, DrainMode::Pause);
        assert_eq!(read_drain_state(dir.path()).unwrap(), Some(paused));

        assert!(clear_drain_state(dir.path()).unwrap());
        assert_eq!(read_drain_state(dir.path()).unwrap(), None);
    }
}
