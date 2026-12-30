//! Automatic terminal spool cleanup and bounded LRU/TTL garbage collection for
//! host bare Git mirrors and recoverable commit bundles.
//!
//! Safety invariants:
//! - Never deletes `agent.stdout`, `agent.stderr`, `stdout`, `stderr`, or
//!   `journal/<task>.json` — audit logs and journal state stay intact.
//! - Never touches any spool whose journal record is not durably `uploaded`
//!   (or `quarantined` with `upload_complete == true`).
//! - Preserves `work/` when `outcome.state == Failed` with `bundleSaved == true`
//!   or when `outcome.state == Unknown`, or when an unpublished `Succeeded`
//!   session is still referenced by a recent `work-sessions` pointer.
//! - Never evicts any mirror whose per-mirror `flock` is held or any
//!   recoverable bundle with an active `publication.pending` fence or active
//!   `work-sessions` lock.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use serde_json::Value;

use crate::b64::b64u_encode;
use crate::custody::KernelFileLock;

use super::config::managed_dir;
use super::journal;
use super::prestage::git_mirrors_dir;
use super::wire::ManagedTaskOutcomeState;

pub const DEFAULT_MAX_GIT_MIRRORS: usize = 32;
pub const DEFAULT_GIT_MIRROR_TTL: Duration = Duration::from_secs(7 * 24 * 3600);
pub const DEFAULT_MAX_RECOVERABLE_BUNDLES: usize = 32;
pub const DEFAULT_RECOVERABLE_TTL: Duration = Duration::from_secs(7 * 24 * 3600);
const ACTIVE_WORK_SESSION_TTL: Duration = Duration::from_secs(6 * 3600);

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct GcReport {
    pub removed: usize,
    pub skipped_locked: usize,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct GcSweepReport {
    pub mirrors: GcReport,
    pub recoverable: GcReport,
}

fn task_spool_dir(data_dir: &Path, task_id: &str) -> PathBuf {
    managed_dir(data_dir)
        .join("spool")
        .join(b64u_encode(task_id.as_bytes()))
}

fn remove_owned_subdir_if_present(path: &Path) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return false;
    }
    std::fs::remove_dir_all(path).is_ok()
}

/// Returns true if `task_id` is still referenced by a recent (unexpired)
/// native resume pointer under `<managed_dir>/work-sessions/*/*`.
fn task_referenced_by_recent_work_session(data_dir: &Path, task_id: &str) -> bool {
    let root = managed_dir(data_dir).join("work-sessions");
    let Ok(contexts) = std::fs::read_dir(&root) else {
        return false;
    };
    let now = SystemTime::now();
    for ctx_entry in contexts.flatten() {
        let ctx_path = ctx_entry.path();
        let Ok(ctx_meta) = std::fs::symlink_metadata(&ctx_path) else {
            continue;
        };
        if ctx_meta.file_type().is_symlink() || !ctx_meta.is_dir() {
            continue;
        }
        let Ok(files) = std::fs::read_dir(&ctx_path) else {
            continue;
        };
        for file_entry in files.flatten() {
            let path = file_entry.path();
            if path.file_name().and_then(|n| n.to_str()) == Some("active.lock") {
                continue;
            }
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_file() {
                continue;
            }
            let age_ok = meta
                .modified()
                .ok()
                .and_then(|m| now.duration_since(m).ok())
                .is_none_or(|age| age <= ACTIVE_WORK_SESSION_TTL);
            if !age_ok {
                continue;
            }
            if let Ok(content) = std::fs::read_to_string(&path) {
                if content.trim() == task_id {
                    return true;
                }
            }
        }
    }
    false
}

/// Delete `<spool>/<task>/work`, `<spool>/<task>/tmp`, `<spool>/<task>/home`,
/// and `<spool>/<task>/ro-stubs` once a task is durably `uploaded` and
/// terminal (`Succeeded`, `Failed` without `bundleSaved`, or `Cancelled`).
/// Preserves `agent.stdout`, `agent.stderr`, `stdout`, `stderr`, and
/// `journal/<task>.json`.
///
/// Returns `true` if any scratch directory was removed.
pub fn cleanup_terminal_task_spool(data_dir: &Path, task_id: &str) -> bool {
    let Ok(Some(record)) = journal::load_record(data_dir, task_id) else {
        return false;
    };
    let uploaded =
        record.state == "uploaded" || (record.state == "quarantined" && record.upload_complete);
    if !uploaded {
        return false;
    }
    let Some(outcome) = record.outcome.as_ref() else {
        return false;
    };

    let bundle_saved = outcome
        .result
        .get("bundleSaved")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let published = outcome
        .result
        .pointer("/publication/status")
        .and_then(Value::as_str)
        == Some("published");

    let remove_work = match outcome.state {
        ManagedTaskOutcomeState::Cancelled => true,
        ManagedTaskOutcomeState::Failed => !bundle_saved,
        ManagedTaskOutcomeState::Succeeded => {
            published || !task_referenced_by_recent_work_session(data_dir, task_id)
        }
        ManagedTaskOutcomeState::Unknown => false,
    };

    if !remove_work {
        return false;
    }

    let spool = task_spool_dir(data_dir, task_id);
    if let Err(e) = finish_runner(
        data_dir,
        &spool,
        outcome.state == ManagedTaskOutcomeState::Succeeded,
        record.workspace_id.is_some(),
    ) {
        tracing::warn!(code=%e.code(),"runner cleanup failed");
        return false;
    }
    let mut removed_any = false;
    for sub in ["work", "tmp", "home", "ro-stubs"] {
        removed_any |= remove_owned_subdir_if_present(&spool.join(sub));
    }
    removed_any
}

/// Release the private per-turn LayerFS store only after publication and replay fences clear.
pub(super) fn finish_runner(
    data_dir: &Path,
    spool: &Path,
    succeeded: bool,
    bound: bool,
) -> crate::Result<()> {
    use orditela_sdk::{layerfs::GcPolicy, runner::CoreRunner};
    let home = spool.join("runner");
    if !home.try_exists()? {
        return Ok(());
    }
    crate::private_fs::ensure_owned_dir(data_dir, &home)?;
    orditela_sdk::defense::cleanup_protected_path_shims(&home.join("defense-shims")).map_err(
        |e| {
            crate::error::entry_error("managed_defense_failed", "Cannot release shims").caused_by(e)
        },
    )?;
    if home.join("layers/index.sqlite").is_file() {
        let runner =
            CoreRunner::open(&home, PathBuf::new()).map_err(super::defense::runner_error)?;
        // A bound Agent has no publication bridge. Keep its private snapshot with
        // the terminal record, without writing back into the user's live checkout.
        let retain = bound && succeeded;
        if retain {
            let mut store = orditela_sdk::layerfs::LayerStore::open(&home)
                .map_err(|e| super::defense::runner_error(e.into()))?;
            let work = home.join("cow/turn/workspace");
            if home.join("base-head").is_file() {
                let base = std::fs::read_to_string(home.join("base-head"))?;
                let head = super::pipeline::inspect_worktree_git(&work)?;
                if head.head_sha != base {
                    let output = super::publication::local_git()
                        .arg("-C")
                        .arg(&work)
                        .args(["bundle", "create"])
                        .arg(spool.join("result.bundle"))
                        .arg(format!("{base}..HEAD"))
                        .output()?;
                    if !output.status.success() {
                        return Err(crate::error::entry_error(
                            "managed_workspace_unavailable",
                            "Cannot retain bound Git output",
                        ));
                    }
                }
            }
            store
                .commit_checkpoint("turn", "bound task output")
                .map_err(|e| super::defense::runner_error(e.into()))?;
        }
        let checkpoint = runner
            .finish_layerfs_workspace("turn", succeeded, GcPolicy::immediate())
            .map_err(super::defense::runner_error)?;
        if retain {
            if checkpoint.is_none() {
                return Err(crate::error::entry_error(
                    "managed_workspace_unavailable",
                    "Missing final snapshot",
                ));
            }
            return Ok(());
        }
    }
    std::fs::remove_dir_all(home)?;
    Ok(())
}

fn entry_mtime(path: &Path) -> SystemTime {
    std::fs::symlink_metadata(path)
        .and_then(|m| m.modified())
        .unwrap_or(SystemTime::UNIX_EPOCH)
}

/// Evict stale or excess bare Git mirrors under `<managed_dir>/cache/git-mirrors`
/// by TTL and LRU while skipping any mirror currently locked by an in-flight
/// task.
pub fn gc_git_mirrors(data_dir: &Path, max_mirrors: usize, max_age: Duration) -> GcReport {
    let mut report = GcReport::default();
    let mirrors_dir = git_mirrors_dir(data_dir);
    let Ok(entries) = std::fs::read_dir(&mirrors_dir) else {
        return report;
    };

    let now = SystemTime::now();
    let mut candidates: Vec<(String, PathBuf, SystemTime)> = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let Some(key) = name.strip_suffix(".git") else {
            continue;
        };
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            continue;
        }
        let marker = mirrors_dir.join(format!("{key}.last-used"));
        let last_used = if marker.is_file() {
            entry_mtime(&marker)
        } else {
            entry_mtime(&path)
        };
        candidates.push((key.to_owned(), path, last_used));
    }

    // Oldest first for deterministic TTL and LRU eviction.
    candidates.sort_by(|a, b| a.2.cmp(&b.2).then_with(|| a.0.cmp(&b.0)));

    let mut survivors = Vec::new();
    for (key, path, last_used) in candidates {
        let expired = now.duration_since(last_used).is_ok_and(|age| age > max_age);
        if expired {
            match KernelFileLock::try_acquire(&mirrors_dir, &format!("{key}.lock")) {
                Ok(Some(_lock)) => {
                    if std::fs::remove_dir_all(&path).is_ok() {
                        if let Err(err) =
                            std::fs::remove_file(mirrors_dir.join(format!("{key}.last-used")))
                        {
                            tracing::debug!(key, %err, "failed removing expired mirror timestamp");
                        }
                        report.removed += 1;
                    }
                }
                _ => {
                    report.skipped_locked += 1;
                    survivors.push((key, path, last_used));
                }
            }
        } else {
            survivors.push((key, path, last_used));
        }
    }

    let mut remaining = survivors.len();
    for (key, path, _) in survivors {
        if remaining <= max_mirrors {
            break;
        }
        match KernelFileLock::try_acquire(&mirrors_dir, &format!("{key}.lock")) {
            Ok(Some(_lock)) => {
                if std::fs::remove_dir_all(&path).is_ok() {
                    if let Err(err) =
                        std::fs::remove_file(mirrors_dir.join(format!("{key}.last-used")))
                    {
                        tracing::debug!(key, %err, "failed removing evicted mirror timestamp");
                    }
                    report.removed += 1;
                    remaining -= 1;
                }
            }
            _ => {
                report.skipped_locked += 1;
            }
        }
    }

    report
}

/// Evict stale or excess recoverable commit bundles under
/// `<managed_dir>/recoverable` by TTL and LRU, skipping any entry with an
/// active `publication.pending` fence or an active `work-sessions` lock.
pub fn gc_recoverable_bundles(data_dir: &Path, max_entries: usize, max_age: Duration) -> GcReport {
    let mut report = GcReport::default();
    let recoverable_dir = managed_dir(data_dir).join("recoverable");
    let work_sessions_dir = managed_dir(data_dir).join("work-sessions");
    let Ok(entries) = std::fs::read_dir(&recoverable_dir) else {
        return report;
    };

    let now = SystemTime::now();
    let mut candidates: Vec<(String, PathBuf, SystemTime)> = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        // Skip retired directories from `clear_recoverable_commit`.
        if name.contains(".settled-") {
            continue;
        }
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            continue;
        }
        let ts = if path.join("meta.json").is_file() {
            entry_mtime(&path.join("meta.json"))
        } else {
            entry_mtime(&path)
        };
        candidates.push((name.to_owned(), path, ts));
    }

    candidates.sort_by(|a, b| a.2.cmp(&b.2).then_with(|| a.0.cmp(&b.0)));

    let try_evict = |key: &str, path: &Path, report: &mut GcReport| -> bool {
        if path.join("publication.pending").symlink_metadata().is_ok() {
            report.skipped_locked += 1;
            return false;
        }
        let session_dir = work_sessions_dir.join(key);
        let _guard = if session_dir.is_dir() {
            match KernelFileLock::try_acquire(&session_dir, "active.lock") {
                Ok(Some(lock)) => Some(lock),
                _ => {
                    report.skipped_locked += 1;
                    return false;
                }
            }
        } else {
            None
        };
        if std::fs::remove_dir_all(path).is_ok() {
            report.removed += 1;
            true
        } else {
            false
        }
    };

    let mut survivors = Vec::new();
    for (key, path, ts) in candidates {
        let expired = now.duration_since(ts).is_ok_and(|age| age > max_age);
        if expired {
            if !try_evict(&key, &path, &mut report) {
                survivors.push((key, path));
            }
        } else {
            survivors.push((key, path));
        }
    }

    let mut remaining = survivors.len();
    for (key, path) in survivors {
        if remaining <= max_entries {
            break;
        }
        if try_evict(&key, &path, &mut report) {
            remaining -= 1;
        }
    }

    report
}

pub fn sweep_caches(data_dir: &Path) -> GcSweepReport {
    GcSweepReport {
        mirrors: gc_git_mirrors(data_dir, DEFAULT_MAX_GIT_MIRRORS, DEFAULT_GIT_MIRROR_TTL),
        recoverable: gc_recoverable_bundles(
            data_dir,
            DEFAULT_MAX_RECOVERABLE_BUNDLES,
            DEFAULT_RECOVERABLE_TTL,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::managed::wire::{
        ManagedTaskAssignment, ManagedTaskOutcome, MANAGED_ENDPOINT_PROTOCOL,
    };
    use serde_json::json;

    fn make_assignment(task_id: &str) -> ManagedTaskAssignment {
        ManagedTaskAssignment {
            protocol: MANAGED_ENDPOINT_PROTOCOL.to_owned(),
            task_id: task_id.to_owned(),
            endpoint_id: "ep_1".to_owned(),
            organization_id: "org_1".to_owned(),
            capability_id: "agent.task.dispatch".to_owned(),
            capability_revision: 1,
            workspace_id: None,
            input: json!({"prompt": "test"}),
            lease_id: "lease_1".to_owned(),
            lease_seq: 1,
            signature: None,
        }
    }

    fn populate_spool(data_dir: &Path, task_id: &str) -> PathBuf {
        let spool = task_spool_dir(data_dir, task_id);
        std::fs::create_dir_all(spool.join("work/repo")).unwrap();
        std::fs::create_dir_all(spool.join("tmp")).unwrap();
        std::fs::create_dir_all(spool.join("home")).unwrap();
        std::fs::write(spool.join("work/repo/file.rs"), "fn main() {}\n").unwrap();
        std::fs::write(spool.join("tmp/scratch.tmp"), "tmp").unwrap();
        std::fs::write(spool.join("agent.stdout"), "agent output").unwrap();
        std::fs::write(spool.join("agent.stderr"), "agent stderr").unwrap();
        spool
    }

    #[test]
    fn cleanup_terminal_spool_deletes_work_and_tmp_only_after_uploaded_and_keeps_logs_and_journal()
    {
        let dir = tempfile::tempdir().unwrap();

        // 1. Launched (in-flight) task must NEVER be cleaned up.
        let a_live = make_assignment("task_live");
        journal::accept(dir.path(), &a_live).unwrap();
        journal::mark_launched(dir.path(), "task_live").unwrap();
        let spool_live = populate_spool(dir.path(), "task_live");
        assert!(!cleanup_terminal_task_spool(dir.path(), "task_live"));
        assert!(spool_live.join("work/repo/file.rs").exists());
        assert!(spool_live.join("tmp/scratch.tmp").exists());

        // 2. Uploaded Succeeded task removes work/tmp/home while keeping stdout/stderr/journal.
        let a_ok = make_assignment("task_ok");
        journal::accept(dir.path(), &a_ok).unwrap();
        journal::record_outcome(
            dir.path(),
            "task_ok",
            ManagedTaskOutcome {
                task_id: "task_ok".to_owned(),
                lease_id: "lease_1".to_owned(),
                lease_seq: 1,
                state: ManagedTaskOutcomeState::Succeeded,
                result: json!({"stopReason": "end_turn"}),
                error_code: None,
            },
        )
        .unwrap();
        let spool_ok = populate_spool(dir.path(), "task_ok");
        // Still `resolved` (not uploaded yet) -> must not delete!
        assert!(!cleanup_terminal_task_spool(dir.path(), "task_ok"));
        assert!(spool_ok.join("work").exists());
        // Now mark uploaded -> cleans work/tmp/home and keeps agent.stdout/agent.stderr/journal.
        journal::mark_uploaded(dir.path(), "task_ok").unwrap();
        assert!(cleanup_terminal_task_spool(dir.path(), "task_ok"));
        assert!(!spool_ok.join("work").exists());
        assert!(!spool_ok.join("tmp").exists());
        assert!(!spool_ok.join("home").exists());
        assert_eq!(
            std::fs::read_to_string(spool_ok.join("agent.stdout")).unwrap(),
            "agent output"
        );
        assert_eq!(
            std::fs::read_to_string(spool_ok.join("agent.stderr")).unwrap(),
            "agent stderr"
        );
        assert!(journal::load_record(dir.path(), "task_ok")
            .unwrap()
            .is_some());

        // 3. Uploaded Failed task WITH bundleSaved preserves work; WITHOUT bundleSaved cleans it.
        let a_bundle = make_assignment("task_bundle");
        journal::accept(dir.path(), &a_bundle).unwrap();
        journal::record_outcome(
            dir.path(),
            "task_bundle",
            ManagedTaskOutcome {
                task_id: "task_bundle".to_owned(),
                lease_id: "lease_1".to_owned(),
                lease_seq: 1,
                state: ManagedTaskOutcomeState::Failed,
                result: json!({"bundleSaved": true}),
                error_code: Some("publication_audit_refused".to_owned()),
            },
        )
        .unwrap();
        journal::mark_uploaded(dir.path(), "task_bundle").unwrap();
        let spool_bundle = populate_spool(dir.path(), "task_bundle");
        assert!(!cleanup_terminal_task_spool(dir.path(), "task_bundle"));
        assert!(spool_bundle.join("work").exists());

        let a_fail = make_assignment("task_fail");
        journal::accept(dir.path(), &a_fail).unwrap();
        journal::record_outcome(
            dir.path(),
            "task_fail",
            ManagedTaskOutcome {
                task_id: "task_fail".to_owned(),
                lease_id: "lease_1".to_owned(),
                lease_seq: 1,
                state: ManagedTaskOutcomeState::Failed,
                result: json!({"stopReason": "error"}),
                error_code: Some("agent_execution_failed".to_owned()),
            },
        )
        .unwrap();
        journal::mark_uploaded(dir.path(), "task_fail").unwrap();
        let spool_fail = populate_spool(dir.path(), "task_fail");
        assert!(cleanup_terminal_task_spool(dir.path(), "task_fail"));
        assert!(!spool_fail.join("work").exists());
        assert!(!spool_fail.join("tmp").exists());
    }

    #[test]
    fn gc_git_mirrors_and_recoverable_evict_lru_and_skip_locked_entries() {
        let dir = tempfile::tempdir().unwrap();
        let mirrors = git_mirrors_dir(dir.path());
        std::fs::create_dir_all(&mirrors).unwrap();
        for name in ["aaa", "bbb", "ccc"] {
            std::fs::create_dir_all(mirrors.join(format!("{name}.git"))).unwrap();
            std::fs::write(mirrors.join(format!("{name}.last-used")), name).unwrap();
            std::thread::sleep(Duration::from_millis(15));
        }

        // Hold lock on `aaa` (oldest) so LRU eviction skips it and evicts `bbb`.
        let _lock = KernelFileLock::acquire(&mirrors, "aaa.lock").unwrap();
        let report = gc_git_mirrors(dir.path(), 2, Duration::from_secs(3600));
        assert_eq!(report.removed, 1);
        assert_eq!(report.skipped_locked, 1);
        assert!(mirrors.join("aaa.git").exists());
        assert!(!mirrors.join("bbb.git").exists());
        assert!(mirrors.join("ccc.git").exists());
        drop(_lock);

        // Recoverable bundles: pending fence must be skipped.
        let rec = managed_dir(dir.path()).join("recoverable");
        for name in ["ctx_pending", "ctx_old", "ctx_new"] {
            let entry = rec.join(name);
            std::fs::create_dir_all(&entry).unwrap();
            std::fs::write(entry.join("meta.json"), "{}").unwrap();
            if name == "ctx_pending" {
                std::fs::write(entry.join("publication.pending"), "").unwrap();
            }
            std::thread::sleep(Duration::from_millis(15));
        }
        let rec_report = gc_recoverable_bundles(dir.path(), 2, Duration::from_secs(3600));
        assert_eq!(rec_report.removed, 1);
        assert_eq!(rec_report.skipped_locked, 1);
        assert!(rec.join("ctx_pending").exists());
        assert!(!rec.join("ctx_old").exists());
        assert!(rec.join("ctx_new").exists());
    }
}
