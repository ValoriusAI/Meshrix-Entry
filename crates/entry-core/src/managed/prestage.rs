//! Host-side Git pre-stage checkout, private bare-mirror cache, and bounded
//! slot-shared build caches.
//!
//! All network Git operations happen on the host *before* the sandboxed Agent
//! spawns:
//! - Bare mirrors live under `<managed_dir>/cache/git-mirrors/<sha256>.git`
//!   (`0700`, invisible to the sandbox) and serialize concurrent updates on the
//!   same repository via a per-mirror kernel `flock`.
//! - Anonymous HTTPS fetch runs first for public repositories; on an auth /
//!   private-repo error, the host requests a short-lived, task-bound fetch
//!   header via `/api/endpoints/worker/git-lease` and passes it in memory only
//!   via `GIT_CONFIG_COUNT` (never written to `.git/config` or any disk file).
//! - `<spool>/work/repo` is materialized via `git clone --no-hardlinks` into a
//!   standalone repository with `remote.origin.url` set to the exact signed
//!   URL, `core.hooksPath=/dev/null`, `core.fsmonitor=false`, zero alternates,
//!   and verified against `publication::standalone_scratch_repo`.
//! - Bounded build cache slots under `<managed_dir>/cache/build-slots/slot-N`
//!   are leased via non-blocking `flock` so concurrent Rust tasks reuse
//!   incremental Cargo artifacts without ballooning per-spool `target/` dirs.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::custody::KernelFileLock;
use crate::error::{entry_error, Result};

use super::config::managed_dir;
use super::publication::{
    local_git, standalone_scratch_repo, valid_git_branch_name, valid_remote_repo_url,
    DispatchRepoHeader,
};
use super::transport::ManagedTransport;
use super::wire::ManagedTaskAssignment;

pub const MAX_BUILD_CACHE_SLOTS: usize = 8;

/// Non-blocking exclusive lease on one bounded build-cache slot under
/// `<managed_dir>/cache/build-slots/slot-<N>`. Released automatically on drop
/// (and by the kernel on process crash).
pub struct BuildCacheSlotLease {
    _lock: KernelFileLock,
    slot_index: usize,
    slot_dir: PathBuf,
    cargo_target_dir: PathBuf,
    cargo_home_dir: PathBuf,
    npm_cache_dir: PathBuf,
    go_cache_dir: PathBuf,
    go_mod_cache_dir: PathBuf,
}

impl BuildCacheSlotLease {
    pub fn slot_index(&self) -> usize {
        self.slot_index
    }

    pub fn slot_dir(&self) -> &Path {
        &self.slot_dir
    }

    pub fn cargo_target_dir(&self) -> &Path {
        &self.cargo_target_dir
    }

    pub fn cargo_home_dir(&self) -> &Path {
        &self.cargo_home_dir
    }

    pub fn npm_cache_dir(&self) -> &Path {
        &self.npm_cache_dir
    }

    pub fn go_cache_dir(&self) -> &Path {
        &self.go_cache_dir
    }

    pub fn go_mod_cache_dir(&self) -> &Path {
        &self.go_mod_cache_dir
    }
}

pub fn build_slots_dir(data_dir: &Path) -> PathBuf {
    managed_dir(data_dir).join("cache").join("build-slots")
}

pub fn git_mirrors_dir(data_dir: &Path) -> PathBuf {
    managed_dir(data_dir).join("cache").join("git-mirrors")
}

/// Acquire the first free build-cache slot in `0..max_slots` using a
/// non-blocking `flock`. Returns `Ok(None)` if every slot is currently held.
pub fn acquire_build_cache_slot(
    data_dir: &Path,
    max_slots: usize,
) -> Result<Option<BuildCacheSlotLease>> {
    let slots_root = build_slots_dir(data_dir);
    crate::private_fs::ensure_owned_dir(data_dir, &slots_root)?;
    let count = max_slots.clamp(1, MAX_BUILD_CACHE_SLOTS);
    for idx in 0..count {
        let lock_name = format!("slot-{idx}.lock");
        if let Some(lock) = KernelFileLock::try_acquire(&slots_root, &lock_name)? {
            let slot_dir = slots_root.join(format!("slot-{idx}"));
            let cargo_target_dir = slot_dir.join("cargo-target");
            let cargo_home_dir = slot_dir.join("cargo-home");
            let npm_cache_dir = slot_dir.join("npm-cache");
            let go_cache_dir = slot_dir.join("go-build");
            let go_mod_cache_dir = slot_dir.join("go-mod");
            for dir in [
                &slot_dir,
                &cargo_target_dir,
                &cargo_home_dir,
                &npm_cache_dir,
                &go_cache_dir,
                &go_mod_cache_dir,
            ] {
                crate::private_fs::ensure_owned_dir(data_dir, dir)?;
            }
            return Ok(Some(BuildCacheSlotLease {
                _lock: lock,
                slot_index: idx,
                slot_dir,
                cargo_target_dir,
                cargo_home_dir,
                npm_cache_dir,
                go_cache_dir,
                go_mod_cache_dir,
            }));
        }
    }
    Ok(None)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrestageTarget {
    Worker {
        repo_url: String,
        target_branch: String,
        base_commit: Option<String>,
    },
    Evaluator {
        repo_url: String,
        commit_sha: String,
        pull_request_number: Option<u64>,
    },
}

impl PrestageTarget {
    pub fn repo_url(&self) -> &str {
        match self {
            Self::Worker { repo_url, .. } | Self::Evaluator { repo_url, .. } => repo_url,
        }
    }

    pub fn from_worker_input(input: &Value, header: &DispatchRepoHeader) -> Self {
        let candidate_branch = input
            .pointer("/workContext/resource/candidateRef")
            .and_then(Value::as_str)
            .map(|r| r.strip_prefix("refs/heads/").unwrap_or(r).trim())
            .filter(|b| !b.is_empty() && valid_git_branch_name(b))
            .map(str::to_owned);
        Self::Worker {
            repo_url: header.repo_url.clone(),
            target_branch: candidate_branch.unwrap_or_else(|| header.plan_branch.clone()),
            base_commit: header.base_commit.clone(),
        }
    }

    pub fn from_evaluator_candidate(candidate: &Value) -> Option<Self> {
        let commit_sha = candidate.get("commitSha")?.as_str()?.trim();
        if !valid_commit_sha(commit_sha) {
            return None;
        }
        let pr_url = candidate.get("pullRequestUrl").and_then(Value::as_str);
        let pull_request_number = pr_url.and_then(extract_pr_number);
        let repo_url = match candidate.get("repositoryUrl").and_then(Value::as_str) {
            Some(url) if valid_remote_repo_url(url) => url.to_owned(),
            _ => pr_url.and_then(derive_repo_url_from_pr)?,
        };
        Some(Self::Evaluator {
            repo_url,
            commit_sha: commit_sha.to_owned(),
            pull_request_number,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrestageOutcome {
    ReusedExisting,
    PreStaged {
        repo_dir: PathBuf,
        head_sha: String,
        used_git_lease: bool,
    },
}

fn valid_commit_sha(sha: &str) -> bool {
    matches!(sha.len(), 40 | 64)
        && sha
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

fn extract_pr_number(pr_url: &str) -> Option<u64> {
    let parsed = url::Url::parse(pr_url).ok()?;
    let segments: Vec<&str> = parsed.path_segments()?.collect();
    // Matches /<owner>/<repo>/pull/<number>(/.*)?
    if segments.len() >= 4 && segments[2] == "pull" {
        return segments[3].parse::<u64>().ok().filter(|n| *n > 0);
    }
    None
}

fn derive_repo_url_from_pr(pr_url: &str) -> Option<String> {
    let parsed = url::Url::parse(pr_url).ok()?;
    let host = parsed.host_str()?;
    if !matches!(parsed.scheme(), "https" | "http")
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        return None;
    }
    let segments: Vec<&str> = parsed.path_segments()?.filter(|s| !s.is_empty()).collect();
    if segments.len() < 2 {
        return None;
    }
    let authority = match parsed.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_owned(),
    };
    let repo = segments[1].strip_suffix(".git").unwrap_or(segments[1]);
    let derived = format!(
        "{}://{}/{}/{}.git",
        parsed.scheme(),
        authority,
        segments[0],
        repo
    );
    valid_remote_repo_url(&derived).then_some(derived)
}

/// Canonical cache key (`sha256` hex) for a remote repository URL.
pub fn canonical_mirror_key(repo_url: &str) -> String {
    let canonical = match url::Url::parse(repo_url) {
        Ok(parsed) => {
            let scheme = parsed.scheme().to_ascii_lowercase();
            let host = parsed.host_str().unwrap_or_default().to_ascii_lowercase();
            let authority = match parsed.port() {
                Some(port) => format!("{host}:{port}"),
                None => host,
            };
            let path = parsed.path().trim_end_matches('/');
            let path = path.strip_suffix(".git").unwrap_or(path);
            let path = if authority == "github.com" {
                path.to_ascii_lowercase()
            } else {
                path.to_owned()
            };
            format!("{scheme}://{authority}{path}")
        }
        Err(_) => repo_url
            .trim()
            .trim_end_matches('/')
            .trim_end_matches(".git")
            .to_owned(),
    };
    format!("{:x}", Sha256::digest(canonical.as_bytes()))
}

fn is_loopback_http(parsed: &url::Url) -> bool {
    parsed.scheme() == "http"
        && matches!(
            parsed.host(),
            Some(url::Host::Ipv4(ip)) if ip.is_loopback()
        )
        || (parsed.scheme() == "http"
            && matches!(parsed.host(), Some(url::Host::Ipv6(ip)) if ip.is_loopback()))
}

fn origin_prefix_for_extraheader(url_str: &str, allow_loopback_http: bool) -> Result<String> {
    let parsed = url::Url::parse(url_str).map_err(|e| {
        entry_error(
            "managed_prestage_url_invalid",
            "The repository URL for pre-stage checkout is invalid.",
        )
        .caused_by(e)
    })?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(entry_error(
            "managed_prestage_url_invalid",
            "Repository URLs must not contain embedded credentials.",
        ));
    }
    let scheme_ok =
        parsed.scheme() == "https" || (allow_loopback_http && is_loopback_http(&parsed));
    if !scheme_ok {
        return Err(entry_error(
            "managed_prestage_url_invalid",
            "Pre-stage checkout only permits HTTPS URLs.",
        ));
    }
    let host = parsed.host_str().ok_or_else(|| {
        entry_error(
            "managed_prestage_url_invalid",
            "The repository URL has no host.",
        )
    })?;
    let authority = match parsed.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_owned(),
    };
    Ok(format!("{}://{}/", parsed.scheme(), authority))
}

fn same_origin(a: &str, b: &str) -> bool {
    match (url::Url::parse(a), url::Url::parse(b)) {
        (Ok(ua), Ok(ub)) => {
            ua.scheme() == ub.scheme()
                && ua.host_str().map(str::to_ascii_lowercase)
                    == ub.host_str().map(str::to_ascii_lowercase)
                && ua.port_or_known_default() == ub.port_or_known_default()
        }
        _ => false,
    }
}

/// Clean host Git command for network mirror fetches: preserves OS proxy and
/// TLS CA env vars without loading user `.gitconfig`/`.netrc` or credential
/// helpers. Optional `extra_header` is injected strictly in-memory via
/// `GIT_CONFIG_COUNT` and never written to disk or argv.
fn network_git(
    allow_loopback_http: bool,
    target_url: &str,
    extra_header: Option<(&str, &str)>,
) -> Result<Command> {
    let parsed = url::Url::parse(target_url).map_err(|e| {
        entry_error(
            "managed_prestage_url_invalid",
            "The repository URL for pre-stage fetch is invalid.",
        )
        .caused_by(e)
    })?;
    let allow_http = allow_loopback_http && is_loopback_http(&parsed);
    if parsed.scheme() != "https" && !allow_http {
        return Err(entry_error(
            "managed_prestage_url_invalid",
            "Pre-stage Git fetch only allows HTTPS transport.",
        ));
    }

    let mut cmd = Command::new("git");
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt as _;
        cmd.creation_flags(0x0800_0000);
    }
    cmd.env_clear();
    for key in [
        "PATH",
        "SystemRoot",
        "WINDIR",
        "PATHEXT",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "NO_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
        "no_proxy",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "CURL_CA_BUNDLE",
    ] {
        if let Some(value) = std::env::var_os(key) {
            if !value.is_empty() {
                cmd.env(key, value);
            }
        }
    }
    cmd.args([
        "--no-optional-locks",
        "--no-replace-objects",
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "credential.helper=",
        "-c",
        "http.followRedirects=false",
    ])
    .env("GIT_CONFIG_NOSYSTEM", "1")
    .env(
        "GIT_CONFIG_GLOBAL",
        if cfg!(windows) { "NUL" } else { "/dev/null" },
    )
    .env(
        "GIT_ALLOW_PROTOCOL",
        if allow_http { "https:http" } else { "https" },
    )
    .env("GIT_NO_LAZY_FETCH", "1")
    .env("GIT_TERMINAL_PROMPT", "0")
    .stdin(Stdio::null());

    if let Some((origin_prefix, header_value)) = extra_header {
        if header_value.is_empty()
            || header_value
                .chars()
                .any(|ch| ch == '\n' || ch == '\r' || ch == '\0')
        {
            return Err(entry_error(
                "managed_prestage_lease_invalid",
                "The leased Git fetch header is malformed.",
            ));
        }
        cmd.env("GIT_CONFIG_COUNT", "1")
            .env(
                "GIT_CONFIG_KEY_0",
                format!("http.{origin_prefix}.extraheader"),
            )
            .env("GIT_CONFIG_VALUE_0", header_value);
    }

    Ok(cmd)
}

/// Local-only Git command that permits `file` protocol strictly for cloning a
/// host-owned bare mirror into `<spool>/work/repo`.
fn local_mirror_clone_git() -> Command {
    let mut cmd = local_git();
    cmd.env("GIT_ALLOW_PROTOCOL", "file");
    cmd
}

pub(crate) fn is_auth_failure(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    [
        "401",
        "403",
        "404",
        "authentication failed",
        "could not read username",
        "could not read password",
        "terminal prompts disabled",
        "repository not found",
        "not authorized",
        "unauthorized",
        "access denied",
        "permission denied",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

fn ensure_bare_mirror(data_dir: &Path, mirror_dir: &Path) -> Result<()> {
    if mirror_dir.join("HEAD").is_file() && mirror_dir.join("objects").is_dir() {
        return Ok(());
    }
    if mirror_dir.symlink_metadata().is_ok() {
        if let Err(err) = std::fs::remove_dir_all(mirror_dir) {
            tracing::debug!(path = %mirror_dir.display(), %err, "failed removing stale mirror dir");
        }
    }
    crate::private_fs::ensure_owned_dir(data_dir, mirror_dir)?;
    let out = local_git()
        .args(["init", "--bare", "-q"])
        .arg(mirror_dir)
        .output()
        .map_err(|e| {
            entry_error(
                "managed_prestage_mirror_failed",
                "Could not initialize bare Git mirror cache.",
            )
            .caused_by(e)
        })?;
    if !out.status.success() {
        if let Err(err) = std::fs::remove_dir_all(mirror_dir) {
            tracing::debug!(path = %mirror_dir.display(), %err, "failed removing stale mirror dir");
        }
        return Err(entry_error(
            "managed_prestage_mirror_failed",
            "Failed to initialize bare Git mirror cache.",
        ));
    }
    Ok(())
}

fn mirror_has_commit(mirror_dir: &Path, sha: &str) -> bool {
    local_git()
        .arg("-C")
        .arg(mirror_dir)
        .args(["cat-file", "-e", &format!("{sha}^{{commit}}")])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn touch_last_used(mirrors_dir: &Path, key: &str) {
    let marker = mirrors_dir.join(format!("{key}.last-used"));
    if let Err(err) = crate::private_fs::private_write_atomic(
        &marker,
        super::config::now_iso8601_utc().as_bytes(),
    ) {
        tracing::debug!(path = %marker.display(), code = %err.code(), "failed updating mirror last-used marker");
    }
}

enum MirrorFetchOutcome {
    Fetched { default_branch: Option<String> },
    AuthFailed,
    Failed(String),
}

fn fetch_into_mirror_blocking(
    data_dir: &Path,
    mirror_dir: &Path,
    clone_url: &str,
    target: &PrestageTarget,
    allow_loopback_http: bool,
    extra_header: Option<(&str, &str)>,
) -> Result<MirrorFetchOutcome> {
    ensure_bare_mirror(data_dir, mirror_dir)?;

    let out = network_git(allow_loopback_http, clone_url, extra_header)?
        .arg("-C")
        .arg(mirror_dir)
        .args([
            "fetch",
            "--prune",
            "--no-tags",
            clone_url,
            "+refs/heads/*:refs/heads/*",
        ])
        .output()
        .map_err(|e| {
            entry_error(
                "managed_prestage_fetch_failed",
                "Could not execute host Git fetch.",
            )
            .caused_by(e)
        })?;

    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        if is_auth_failure(&stderr) {
            return Ok(MirrorFetchOutcome::AuthFailed);
        }
        return Ok(MirrorFetchOutcome::Failed(
            stderr.trim().chars().take(512).collect(),
        ));
    }

    // Ensure the specifically required commit is present in the bare mirror
    // (handles unbranched PR commits or historical base commits).
    let required_sha = match target {
        PrestageTarget::Worker { base_commit, .. } => base_commit.as_deref(),
        PrestageTarget::Evaluator { commit_sha, .. } => Some(commit_sha.as_str()),
    };
    if let Some(sha) = required_sha {
        if !mirror_has_commit(mirror_dir, sha) {
            if let PrestageTarget::Evaluator {
                pull_request_number: Some(pr_num),
                ..
            } = target
            {
                let pr_ref = format!("+refs/pull/{pr_num}/head:refs/pull/{pr_num}/head");
                if let Err(err) = network_git(allow_loopback_http, clone_url, extra_header)?
                    .arg("-C")
                    .arg(mirror_dir)
                    .args(["fetch", "--no-tags", clone_url, &pr_ref])
                    .output()
                {
                    tracing::debug!(%err, "best-effort mirror fetch of pr ref failed");
                }
            }
            if !mirror_has_commit(mirror_dir, sha) {
                let target_ref = format!("+{sha}:refs/meshrix-commits/{sha}");
                if let Err(err) = network_git(allow_loopback_http, clone_url, extra_header)?
                    .arg("-C")
                    .arg(mirror_dir)
                    .args(["fetch", "--no-tags", clone_url, &target_ref])
                    .output()
                {
                    tracing::debug!(%err, "best-effort mirror fetch of target ref failed");
                }
            }
        }
    }

    // Resolve remote HEAD symref so the mirror's HEAD matches the remote's
    // default branch (important for `refs/remotes/origin/HEAD` in clones).
    let default_branch =
        probe_remote_default_branch(mirror_dir, clone_url, allow_loopback_http, extra_header);
    if let Some(branch) = &default_branch {
        if let Err(err) = local_git()
            .arg("-C")
            .arg(mirror_dir)
            .args(["symbolic-ref", "HEAD", &format!("refs/heads/{branch}")])
            .output()
        {
            tracing::debug!(%err, "failed updating mirror HEAD symbolic ref");
        }
    }

    Ok(MirrorFetchOutcome::Fetched { default_branch })
}

fn probe_remote_default_branch(
    mirror_dir: &Path,
    clone_url: &str,
    allow_loopback_http: bool,
    extra_header: Option<(&str, &str)>,
) -> Option<String> {
    if let Ok(mut cmd) = network_git(allow_loopback_http, clone_url, extra_header) {
        if let Ok(out) = cmd
            .args(["ls-remote", "--symref", clone_url, "HEAD"])
            .output()
        {
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout);
                for line in text.lines() {
                    if let Some(rest) = line.strip_prefix("ref: refs/heads/") {
                        if let Some((branch, target)) = rest.split_once('\t') {
                            if target.trim() == "HEAD" && valid_git_branch_name(branch) {
                                return Some(branch.to_owned());
                            }
                        }
                    }
                }
            }
        }
    }
    for candidate in ["main", "master", "release", "stable", "nightly"] {
        if local_git()
            .arg("-C")
            .arg(mirror_dir)
            .args([
                "rev-parse",
                "--verify",
                "--quiet",
                &format!("refs/heads/{candidate}^{{commit}}"),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
        {
            return Some(candidate.to_owned());
        }
    }
    None
}

fn git_trim_local(repo: &Path, args: &[&str]) -> Option<String> {
    let out = local_git().arg("-C").arg(repo).args(args).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let mut s = String::from_utf8(out.stdout).ok()?;
    if s.ends_with('\n') {
        s.pop();
    }
    Some(s)
}

fn materialize_from_mirror_blocking(
    data_dir: &Path,
    mirror_dir: &Path,
    work_dir: &Path,
    target: &PrestageTarget,
    default_branch: Option<&str>,
) -> Result<(PathBuf, String)> {
    crate::private_fs::ensure_owned_dir(data_dir, work_dir)?;
    let repo_dst = work_dir.join("repo");
    if repo_dst.symlink_metadata().is_ok() {
        return Err(entry_error(
            "managed_prestage_exists",
            "Target scratch repository already exists.",
        ));
    }

    let staging_name = format!(
        ".repo.prestage.{}.{:016x}",
        std::process::id(),
        rand::random::<u64>()
    );
    let staging = work_dir.join(staging_name);

    let materialize = (|| -> Result<String> {
        let clone_out = local_mirror_clone_git()
            .args(["clone", "--no-hardlinks", "--no-checkout", "-q"])
            .arg(mirror_dir)
            .arg(&staging)
            .output()
            .map_err(|e| {
                entry_error(
                    "managed_prestage_clone_failed",
                    "Could not clone local Git mirror into scratch repository.",
                )
                .caused_by(e)
            })?;
        if !clone_out.status.success() {
            return Err(entry_error(
                "managed_prestage_clone_failed",
                "Local Git mirror clone failed.",
            ));
        }

        // Point `origin` at the exact signed URL and lock repository-local
        // hook/fsmonitor config cleanly while passing `standalone_scratch_repo`.
        for args in [
            vec!["remote", "set-url", "origin", target.repo_url()],
            vec!["config", "core.hooksPath", "/dev/null"],
            vec!["config", "core.fsmonitor", "false"],
        ] {
            let st = local_git()
                .arg("-C")
                .arg(&staging)
                .args(&args)
                .status()
                .map_err(|e| {
                    entry_error(
                        "managed_prestage_config_failed",
                        "Could not configure pre-staged scratch repository.",
                    )
                    .caused_by(e)
                })?;
            if !st.success() {
                return Err(entry_error(
                    "managed_prestage_config_failed",
                    "Failed to configure pre-staged scratch repository.",
                ));
            }
        }

        if let Some(def) = default_branch {
            let origin_def = format!("refs/remotes/origin/{def}");
            if git_trim_local(&staging, &["rev-parse", "--verify", "--quiet", &origin_def])
                .is_some()
            {
                if let Err(err) = local_git()
                    .arg("-C")
                    .arg(&staging)
                    .args(["symbolic-ref", "refs/remotes/origin/HEAD", &origin_def])
                    .status()
                {
                    tracing::debug!(%err, "failed setting staging origin/HEAD symbolic ref");
                }
            }
        }

        // Pull any unbranched commit directly from the local mirror if absent.
        let required_sha = match target {
            PrestageTarget::Worker { base_commit, .. } => base_commit.as_deref(),
            PrestageTarget::Evaluator { commit_sha, .. } => Some(commit_sha.as_str()),
        };
        if let Some(sha) = required_sha {
            let has =
                git_trim_local(&staging, &["cat-file", "-t", sha]).as_deref() == Some("commit");
            if !has {
                if let Err(err) = local_mirror_clone_git()
                    .arg("-C")
                    .arg(&staging)
                    .args(["fetch", "--no-tags"])
                    .arg(mirror_dir)
                    .arg(sha)
                    .output()
                {
                    tracing::debug!(%err, sha, "best-effort staging fetch from mirror failed");
                }
            }
        }

        match target {
            PrestageTarget::Worker {
                target_branch,
                base_commit,
                ..
            } => {
                let start_ref = resolve_worker_start_ref(
                    &staging,
                    target_branch,
                    base_commit.as_deref(),
                    default_branch,
                )
                .ok_or_else(|| {
                    entry_error(
                        "managed_prestage_ref_missing",
                        "Could not resolve a starting revision for worker pre-stage checkout.",
                    )
                })?;
                let checkout = local_git()
                    .arg("-C")
                    .arg(&staging)
                    .args(["checkout", "-q", "-B", target_branch, &start_ref])
                    .output()
                    .map_err(|e| {
                        entry_error(
                            "managed_prestage_checkout_failed",
                            "Could not check out target branch in scratch repository.",
                        )
                        .caused_by(e)
                    })?;
                if !checkout.status.success() {
                    return Err(entry_error(
                        "managed_prestage_checkout_failed",
                        "Target branch checkout failed in scratch repository.",
                    ));
                }
            }
            PrestageTarget::Evaluator { commit_sha, .. } => {
                let checkout = local_git()
                    .arg("-C")
                    .arg(&staging)
                    .args(["checkout", "-q", "--detach", commit_sha])
                    .output()
                    .map_err(|e| {
                        entry_error(
                            "managed_prestage_checkout_failed",
                            "Could not check out candidate commit in scratch repository.",
                        )
                        .caused_by(e)
                    })?;
                if !checkout.status.success() {
                    return Err(entry_error(
                        "managed_prestage_checkout_failed",
                        "Candidate commit checkout failed in scratch repository.",
                    ));
                }
                let actual = git_trim_local(&staging, &["rev-parse", "--verify", "HEAD^{commit}"])
                    .ok_or_else(|| {
                        entry_error(
                            "managed_prestage_verify_failed",
                            "Could not verify checked-out evaluator HEAD.",
                        )
                    })?;
                if actual != *commit_sha {
                    return Err(entry_error(
                        "managed_prestage_verify_failed",
                        "Checked-out HEAD does not match signed candidate commitSha.",
                    ));
                }
            }
        }

        // Security invariant: materialized repo must be standalone, clean of
        // alternates, and free of any credentials or forbidden git config keys.
        if !standalone_scratch_repo(&staging) {
            return Err(entry_error(
                "managed_prestage_verify_failed",
                "Materialized scratch repository failed standalone repository validation.",
            ));
        }
        let config_bytes = std::fs::read(staging.join(".git/config")).map_err(|e| {
            entry_error(
                "managed_prestage_verify_failed",
                "Could not inspect scratch repository git config.",
            )
            .caused_by(e)
        })?;
        let config_lower = String::from_utf8_lossy(&config_bytes).to_ascii_lowercase();
        if config_lower.contains("extraheader") || config_lower.contains("authorization:") {
            return Err(entry_error(
                "managed_prestage_verify_failed",
                "Scratch repository git config unexpectedly contained auth headers.",
            ));
        }

        let head_sha = git_trim_local(&staging, &["rev-parse", "--verify", "HEAD^{commit}"])
            .filter(|sha| valid_commit_sha(sha))
            .ok_or_else(|| {
                entry_error(
                    "managed_prestage_verify_failed",
                    "Materialized scratch repository does not have a valid HEAD commit.",
                )
            })?;
        Ok(head_sha)
    })();

    let head_sha = match materialize {
        Ok(sha) => sha,
        Err(err) => {
            if let Err(err) = std::fs::remove_dir_all(&staging) {
                tracing::debug!(path = %staging.display(), %err, "failed removing staging checkout dir");
            }
            return Err(err);
        }
    };

    if let Err(err) = std::fs::rename(&staging, &repo_dst) {
        if let Err(err) = std::fs::remove_dir_all(&staging) {
            tracing::debug!(path = %staging.display(), %err, "failed removing staging checkout dir");
        }
        return Err(entry_error(
            "managed_prestage_clone_failed",
            "Could not finalize pre-staged scratch repository.",
        )
        .caused_by(err));
    }

    Ok((repo_dst, head_sha))
}

fn resolve_worker_start_ref(
    repo: &Path,
    target_branch: &str,
    base_commit: Option<&str>,
    default_branch: Option<&str>,
) -> Option<String> {
    let origin_target = format!("refs/remotes/origin/{target_branch}");
    let has_origin_target = git_trim_local(
        repo,
        &[
            "rev-parse",
            "--verify",
            "--quiet",
            &format!("{origin_target}^{{commit}}"),
        ],
    )
    .is_some();

    if has_origin_target {
        let base_ok = match base_commit {
            Some(base) => {
                git_trim_local(repo, &["merge-base", "--is-ancestor", base, &origin_target])
                    .is_some()
            }
            None => true,
        };
        if base_ok {
            return Some(origin_target);
        }
    }

    if let Some(base) = base_commit {
        if git_trim_local(repo, &["cat-file", "-t", base]).as_deref() == Some("commit") {
            return Some(base.to_owned());
        }
    }

    let origin_nightly = "refs/remotes/origin/nightly";
    if git_trim_local(
        repo,
        &[
            "rev-parse",
            "--verify",
            "--quiet",
            &format!("{origin_nightly}^{{commit}}"),
        ],
    )
    .is_some()
    {
        return Some(origin_nightly.to_owned());
    }

    if let Some(def) = default_branch {
        let origin_def = format!("refs/remotes/origin/{def}");
        if git_trim_local(
            repo,
            &[
                "rev-parse",
                "--verify",
                "--quiet",
                &format!("{origin_def}^{{commit}}"),
            ],
        )
        .is_some()
        {
            return Some(origin_def);
        }
    }

    if let Some(sym) = git_trim_local(
        repo,
        &["symbolic-ref", "--quiet", "refs/remotes/origin/HEAD"],
    ) {
        if git_trim_local(
            repo,
            &[
                "rev-parse",
                "--verify",
                "--quiet",
                &format!("{sym}^{{commit}}"),
            ],
        )
        .is_some()
        {
            return Some(sym);
        }
    }

    for candidate in ["main", "master", "release", "stable"] {
        let r = format!("refs/remotes/origin/{candidate}");
        if git_trim_local(
            repo,
            &[
                "rev-parse",
                "--verify",
                "--quiet",
                &format!("{r}^{{commit}}"),
            ],
        )
        .is_some()
        {
            return Some(r);
        }
    }

    None
}

/// Pre-stage `<work_dir>/repo` on the host before spawning the sandboxed Agent.
pub async fn prestage_git_repo(
    data_dir: &Path,
    transport: &ManagedTransport,
    assignment: &ManagedTaskAssignment,
    work_dir: &Path,
    target: &PrestageTarget,
) -> Result<PrestageOutcome> {
    let existing = work_dir.join("repo");
    if let Ok(meta) = std::fs::symlink_metadata(&existing) {
        if meta.file_type().is_symlink() {
            return Err(entry_error(
                "managed_prestage_unsafe",
                "Existing scratch repository path is an unsafe symlink.",
            ));
        }
        return Ok(PrestageOutcome::ReusedExisting);
    }

    let repo_url = target.repo_url().to_owned();
    let allow_loopback = transport.allows_loopback_http();
    // Validate the signed URL up front before touching the mirror cache.
    let _ = origin_prefix_for_extraheader(&repo_url, allow_loopback)?;

    let key = canonical_mirror_key(&repo_url);
    let mirrors_dir = git_mirrors_dir(data_dir);
    let mirror_dir = mirrors_dir.join(format!("{key}.git"));

    // Step 1: Try anonymous fetch first (fast path for public repos).
    let anon_result = {
        let dd = data_dir.to_path_buf();
        let mdir_root = mirrors_dir.clone();
        let mdir = mirror_dir.clone();
        let wdir = work_dir.to_path_buf();
        let url = repo_url.clone();
        let tgt = target.clone();
        let k = key.clone();
        tokio::task::spawn_blocking(move || -> Result<Option<(PathBuf, String)>> {
            crate::private_fs::ensure_owned_dir(&dd, &mdir_root)?;
            let _lock = KernelFileLock::acquire(&mdir_root, &format!("{k}.lock"))?;
            match fetch_into_mirror_blocking(&dd, &mdir, &url, &tgt, allow_loopback, None)? {
                MirrorFetchOutcome::Fetched { default_branch } => {
                    touch_last_used(&mdir_root, &k);
                    let materialized = materialize_from_mirror_blocking(
                        &dd,
                        &mdir,
                        &wdir,
                        &tgt,
                        default_branch.as_deref(),
                    )?;
                    Ok(Some(materialized))
                }
                MirrorFetchOutcome::AuthFailed => Ok(None),
                MirrorFetchOutcome::Failed(detail) => Err(entry_error(
                    "managed_prestage_fetch_failed",
                    format!("Host pre-stage fetch failed: {detail}"),
                )),
            }
        })
        .await
        .map_err(|e| {
            entry_error(
                "managed_prestage_fetch_failed",
                "Host pre-stage task failed unexpectedly.",
            )
            .caused_by(e)
        })??
    };

    if let Some((repo_dir, head_sha)) = anon_result {
        return Ok(PrestageOutcome::PreStaged {
            repo_dir,
            head_sha,
            used_git_lease: false,
        });
    }

    // Step 2: Request a short-lived task-bound fetch header from the control
    // plane and retry strictly in memory.
    let lease = transport.git_lease(assignment, &repo_url).await?;
    if !valid_remote_repo_url(&lease.clone_url) || !same_origin(&repo_url, &lease.clone_url) {
        return Err(entry_error(
            "managed_prestage_lease_invalid",
            "The leased Git clone URL does not match the signed repository origin.",
        ));
    }
    let origin_prefix = origin_prefix_for_extraheader(&lease.clone_url, allow_loopback)?;

    let (repo_dir, head_sha) = {
        let dd = data_dir.to_path_buf();
        let mdir_root = mirrors_dir;
        let mdir = mirror_dir;
        let wdir = work_dir.to_path_buf();
        let tgt = target.clone();
        let k = key;
        tokio::task::spawn_blocking(move || -> Result<(PathBuf, String)> {
            crate::private_fs::ensure_owned_dir(&dd, &mdir_root)?;
            let _lock = KernelFileLock::acquire(&mdir_root, &format!("{k}.lock"))?;
            let fetch = fetch_into_mirror_blocking(
                &dd,
                &mdir,
                &lease.clone_url,
                &tgt,
                allow_loopback,
                Some((&origin_prefix, &lease.extra_header)),
            )?;
            // Explicitly drop `lease` (zeroizing `extra_header`) before materializing.
            drop(lease);
            match fetch {
                MirrorFetchOutcome::Fetched { default_branch } => {
                    touch_last_used(&mdir_root, &k);
                    materialize_from_mirror_blocking(
                        &dd,
                        &mdir,
                        &wdir,
                        &tgt,
                        default_branch.as_deref(),
                    )
                }
                MirrorFetchOutcome::AuthFailed => Err(entry_error(
                    "managed_prestage_auth_failed",
                    "Authenticated Git pre-stage fetch was denied.",
                )),
                MirrorFetchOutcome::Failed(detail) => Err(entry_error(
                    "managed_prestage_fetch_failed",
                    format!("Authenticated host pre-stage fetch failed: {detail}"),
                )),
            }
        })
        .await
        .map_err(|e| {
            entry_error(
                "managed_prestage_fetch_failed",
                "Authenticated host pre-stage task failed unexpectedly.",
            )
            .caused_by(e)
        })??
    };

    Ok(PrestageOutcome::PreStaged {
        repo_dir,
        head_sha,
        used_git_lease: true,
    })
}

#[cfg(test)]
#[cfg(all(unix, feature = "local-agent-runtime"))]
#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::thread;

    fn run_git(dir: &Path, args: &[&str]) -> String {
        let out = local_git().arg("-C").arg(dir).args(args).output().unwrap();
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    }

    /// Create a bare repo populated with `main`, `nightly`, and an optional
    /// feature branch, then run `git update-server-info` so it can be served
    /// over dumb HTTP by a pure-Rust loopback test server.
    fn make_bare_http_repo(
        dir: &Path,
        extra_branch: Option<&str>,
    ) -> (PathBuf, String, String, Option<String>) {
        let src = dir.join("src");
        let bare = dir.join("remote.git");
        std::fs::create_dir_all(&src).unwrap();
        run_git(&src, &["init", "-q", "-b", "main"]);
        run_git(&src, &["config", "user.name", "Test"]);
        run_git(&src, &["config", "user.email", "test@example.org"]);
        run_git(&src, &["config", "commit.gpgsign", "false"]);
        std::fs::write(src.join("README.md"), "main base\n").unwrap();
        run_git(&src, &["add", "README.md"]);
        run_git(&src, &["commit", "-qm", "main base"]);
        let main_sha = run_git(&src, &["rev-parse", "HEAD"]);

        run_git(&src, &["checkout", "-qb", "nightly"]);
        std::fs::write(src.join("README.md"), "nightly base\n").unwrap();
        run_git(&src, &["commit", "-qam", "nightly base"]);
        let nightly_sha = run_git(&src, &["rev-parse", "HEAD"]);

        let extra_sha = extra_branch.map(|branch| {
            run_git(&src, &["checkout", "-qb", branch]);
            std::fs::write(src.join("feature.txt"), "branch tip\n").unwrap();
            run_git(&src, &["add", "feature.txt"]);
            run_git(&src, &["commit", "-qm", "feature tip"]);
            run_git(&src, &["rev-parse", "HEAD"])
        });

        std::fs::create_dir_all(&bare).unwrap();
        run_git(&bare, &["init", "--bare", "-q"]);
        local_mirror_clone_git()
            .arg("-C")
            .arg(&src)
            .args(["push", "-q", "--all"])
            .arg(&bare)
            .status()
            .unwrap();
        run_git(&bare, &["symbolic-ref", "HEAD", "refs/heads/main"]);
        run_git(&bare, &["update-server-info"]);
        (bare, main_sha, nightly_sha, extra_sha)
    }

    struct DumbGitHttpServer {
        origin: String,
        stop: Arc<AtomicBool>,
        auth_hits: Arc<AtomicUsize>,
        handle: Option<thread::JoinHandle<()>>,
    }

    impl DumbGitHttpServer {
        fn start(bare_root: PathBuf, required_auth_header: Option<String>) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            let addr = listener.local_addr().unwrap();
            let stop = Arc::new(AtomicBool::new(false));
            let stop_c = stop.clone();
            let auth_hits = Arc::new(AtomicUsize::new(0));
            let auth_hits_c = auth_hits.clone();

            let handle = thread::spawn(move || {
                while !stop_c.load(Ordering::Relaxed) {
                    let Ok((mut stream, _)) = listener.accept() else {
                        thread::sleep(std::time::Duration::from_millis(5));
                        continue;
                    };
                    if (stream.set_nonblocking(false)).is_err() {
                        // Best-effort test harness cleanup or closed-channel send.
                    }
                    if (stream.set_read_timeout(Some(std::time::Duration::from_secs(2)))).is_err() {
                        // Best-effort test harness cleanup or closed-channel send.
                    }
                    let mut buf = [0u8; 8192];
                    let Ok(n) = stream.read(&mut buf) else {
                        continue;
                    };
                    if n == 0 {
                        continue;
                    }
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let mut lines = req.lines();
                    let first = lines.next().unwrap_or_default();
                    let raw_path = first.split_whitespace().nth(1).unwrap_or("/");
                    let path_only = raw_path.split('?').next().unwrap_or("/");

                    if let Some(expected) = &required_auth_header {
                        let expected_lower = expected.to_ascii_lowercase();
                        let authorized = lines
                            .clone()
                            .any(|line| line.trim().to_ascii_lowercase() == expected_lower);
                        if !authorized {
                            let resp = "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"test\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                            if (stream.write_all(resp.as_bytes())).is_err() {
                                // Best-effort test harness cleanup or closed-channel send.
                            }
                            continue;
                        }
                        auth_hits_c.fetch_add(1, Ordering::Relaxed);
                    }

                    // Route `/org/repo.git/<rel>` to `<bare_root>/<rel>`
                    let rel = path_only.strip_prefix("/org/repo.git/").unwrap_or("");
                    if rel.is_empty() || rel.contains("..") {
                        if (stream.write_all(
                            b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )).is_err() {
                            // Best-effort test harness cleanup or closed-channel send.
                        }
                        continue;
                    }
                    let file_path = bare_root.join(rel);
                    match std::fs::read(&file_path) {
                        Ok(body) => {
                            let header = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                body.len()
                            );
                            if (stream.write_all(header.as_bytes())).is_err() {
                                // Best-effort test harness cleanup or closed-channel send.
                            }
                            if (stream.write_all(&body)).is_err() {
                                // Best-effort test harness cleanup or closed-channel send.
                            }
                        }
                        Err(_) => {
                            if (stream.write_all(
                                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            )).is_err() {
                                // Best-effort test harness cleanup or closed-channel send.
                            }
                        }
                    }
                }
            });

            Self {
                origin: format!("http://127.0.0.1:{}", addr.port()),
                stop,
                auth_hits,
                handle: Some(handle),
            }
        }
    }

    impl Drop for DumbGitHttpServer {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
            if let Some(h) = self.handle.take() {
                if (h.join()).is_err() {
                    // Best-effort test harness cleanup or closed-channel send.
                }
            }
        }
    }

    fn dummy_assignment() -> ManagedTaskAssignment {
        ManagedTaskAssignment {
            protocol: super::super::wire::MANAGED_ENDPOINT_PROTOCOL.to_owned(),
            task_id: "task_prestage_01".to_owned(),
            endpoint_id: "ep_01".to_owned(),
            organization_id: "org_01".to_owned(),
            capability_id: "agent.task.dispatch".to_owned(),
            capability_revision: 1,
            workspace_id: None,
            input: serde_json::json!({"prompt": "work"}),
            lease_id: "lease_01".to_owned(),
            lease_seq: 1,
            signature: None,
        }
    }

    #[test]
    fn build_cache_slot_leasing_is_nonblocking_bounded_and_releases_on_drop() {
        let dir = tempfile::tempdir().unwrap();
        let s0 = acquire_build_cache_slot(dir.path(), 2).unwrap().unwrap();
        let s1 = acquire_build_cache_slot(dir.path(), 2).unwrap().unwrap();
        assert_eq!(s0.slot_index(), 0);
        assert_eq!(s1.slot_index(), 1);
        assert!(s0.cargo_target_dir().is_dir());
        assert!(s1.cargo_target_dir().is_dir());
        // All 2 slots are held — third request returns None without blocking.
        assert!(acquire_build_cache_slot(dir.path(), 2).unwrap().is_none());

        drop(s0);
        let reused = acquire_build_cache_slot(dir.path(), 2).unwrap().unwrap();
        assert_eq!(reused.slot_index(), 0);
    }

    #[tokio::test]
    async fn prestage_anonymous_public_repo_checks_out_target_branch_and_evaluator_commit() {
        let dir = tempfile::tempdir().unwrap();
        let (bare, _main_sha, nightly_sha, feat_sha) =
            make_bare_http_repo(dir.path(), Some("cand/plan_123"));
        let feat_sha = feat_sha.unwrap();
        let git_server = DumbGitHttpServer::start(bare, None);
        let repo_url = format!("{}/org/repo.git", git_server.origin);

        let transport = ManagedTransport::new_development(
            &git_server.origin,
            Some("mdc_0123456789abcdef0123456789abcdef"),
            None,
        )
        .unwrap();
        let assignment = dummy_assignment();

        // 1. Worker targeting existing remote branch `cand/plan_123`
        let work1 = dir.path().join("managed/spool/t1/work");
        let outcome1 = prestage_git_repo(
            dir.path(),
            &transport,
            &assignment,
            &work1,
            &PrestageTarget::Worker {
                repo_url: repo_url.clone(),
                target_branch: "cand/plan_123".to_owned(),
                base_commit: None,
            },
        )
        .await
        .unwrap();
        match outcome1 {
            PrestageOutcome::PreStaged {
                repo_dir,
                head_sha,
                used_git_lease,
            } => {
                assert!(!used_git_lease);
                assert_eq!(head_sha, feat_sha);
                assert!(standalone_scratch_repo(&repo_dir));
                assert!(!repo_dir.join(".git/objects/info/alternates").exists());
                assert_eq!(
                    run_git(&repo_dir, &["remote", "get-url", "origin"]),
                    repo_url
                );
                assert_eq!(
                    run_git(&repo_dir, &["symbolic-ref", "--short", "HEAD"]),
                    "cand/plan_123"
                );
                assert_eq!(
                    run_git(&repo_dir, &["config", "--get", "core.hooksPath"]),
                    "/dev/null"
                );
                assert_eq!(
                    run_git(&repo_dir, &["config", "--get", "core.fsmonitor"]),
                    "false"
                );
            }
            other => panic!("expected PreStaged, got {other:?}"),
        }

        // Re-running prestage on existing ./repo preserves it without overwriting.
        std::fs::write(work1.join("repo/wip.txt"), "keep me").unwrap();
        let reused = prestage_git_repo(
            dir.path(),
            &transport,
            &assignment,
            &work1,
            &PrestageTarget::Worker {
                repo_url: repo_url.clone(),
                target_branch: "cand/plan_123".to_owned(),
                base_commit: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(reused, PrestageOutcome::ReusedExisting);
        assert_eq!(
            std::fs::read_to_string(work1.join("repo/wip.txt")).unwrap(),
            "keep me"
        );

        // 2. Worker targeting brand-new branch falls back to origin/nightly.
        let work2 = dir.path().join("managed/spool/t2/work");
        let outcome2 = prestage_git_repo(
            dir.path(),
            &transport,
            &assignment,
            &work2,
            &PrestageTarget::Worker {
                repo_url: repo_url.clone(),
                target_branch: "cand/new_branch".to_owned(),
                base_commit: None,
            },
        )
        .await
        .unwrap();
        match outcome2 {
            PrestageOutcome::PreStaged {
                repo_dir, head_sha, ..
            } => {
                assert_eq!(head_sha, nightly_sha);
                assert_eq!(
                    run_git(&repo_dir, &["symbolic-ref", "--short", "HEAD"]),
                    "cand/new_branch"
                );
            }
            other => panic!("expected PreStaged, got {other:?}"),
        }

        // 3. Evaluator checks out detached HEAD at exact signed commitSha.
        let work3 = dir.path().join("managed/spool/t3/work");
        let outcome3 = prestage_git_repo(
            dir.path(),
            &transport,
            &assignment,
            &work3,
            &PrestageTarget::Evaluator {
                repo_url: repo_url.clone(),
                commit_sha: feat_sha.clone(),
                pull_request_number: None,
            },
        )
        .await
        .unwrap();
        match outcome3 {
            PrestageOutcome::PreStaged {
                repo_dir, head_sha, ..
            } => {
                assert_eq!(head_sha, feat_sha);
                assert_eq!(run_git(&repo_dir, &["rev-parse", "HEAD"]), feat_sha);
                assert!(
                    local_git()
                        .arg("-C")
                        .arg(&repo_dir)
                        .args(["symbolic-ref", "--quiet", "HEAD"])
                        .status()
                        .unwrap()
                        .code()
                        != Some(0)
                );
            }
            other => panic!("expected PreStaged, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn prestage_private_repo_falls_back_to_git_lease_without_persisting_credentials() {
        let dir = tempfile::tempdir().unwrap();
        let (bare, _main_sha, nightly_sha, _) = make_bare_http_repo(dir.path(), None);
        let secret_header =
            "AUTHORIZATION: basic eC1hY2Nlc3MtdG9rZW46c3ludGhldGljLXRlc3Q=".to_owned();
        let git_server = DumbGitHttpServer::start(bare, Some(secret_header.clone()));
        let repo_url = format!("{}/org/repo.git", git_server.origin);

        // Minimal loopback control-plane server implementing /api/endpoints/worker/git-lease.
        let lease_hits = Arc::new(AtomicUsize::new(0));
        let lease_hits_c = lease_hits.clone();
        let repo_url_c = repo_url.clone();
        let secret_header_c = secret_header.clone();
        let cp_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        cp_listener.set_nonblocking(true).unwrap();
        let cp_addr = cp_listener.local_addr().unwrap();
        let cp_stop = Arc::new(AtomicBool::new(false));
        let cp_stop_c = cp_stop.clone();
        let cp_thread = thread::spawn(move || {
            while !cp_stop_c.load(Ordering::Relaxed) {
                let Ok((mut stream, _)) = cp_listener.accept() else {
                    thread::sleep(std::time::Duration::from_millis(5));
                    continue;
                };
                if (stream.set_nonblocking(false)).is_err() {
                    // Best-effort test harness cleanup or closed-channel send.
                }
                let mut buf = [0u8; 4096];
                let Ok(n) = stream.read(&mut buf) else {
                    continue;
                };
                let req = String::from_utf8_lossy(&buf[..n]);
                if req.starts_with("POST /api/endpoints/worker/git-lease ") {
                    lease_hits_c.fetch_add(1, Ordering::Relaxed);
                    let body = serde_json::json!({
                        "ok": true,
                        "repoSlug": "org/repo",
                        "cloneUrl": repo_url_c,
                        "extraHeader": secret_header_c,
                        "expiresAtMs": 4_102_444_800_000u64,
                    })
                    .to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    if (stream.write_all(resp.as_bytes())).is_err() {
                        // Best-effort test harness cleanup or closed-channel send.
                    }
                } else {
                    if (stream.write_all(
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    ))
                    .is_err()
                    {
                        // Best-effort test harness cleanup or closed-channel send.
                    }
                }
            }
        });

        let transport = ManagedTransport::new_development(
            &format!("http://127.0.0.1:{}", cp_addr.port()),
            Some("mdc_0123456789abcdef0123456789abcdef"),
            None,
        )
        .unwrap();
        let assignment = dummy_assignment();
        let work = dir.path().join("managed/spool/t_priv/work");

        let outcome = prestage_git_repo(
            dir.path(),
            &transport,
            &assignment,
            &work,
            &PrestageTarget::Worker {
                repo_url: repo_url.clone(),
                target_branch: "cand/private_task".to_owned(),
                base_commit: None,
            },
        )
        .await
        .unwrap();

        cp_stop.store(true, Ordering::Relaxed);
        if (cp_thread.join()).is_err() {
            // Best-effort test harness cleanup or closed-channel send.
        }

        assert_eq!(lease_hits.load(Ordering::Relaxed), 1);
        assert!(git_server.auth_hits.load(Ordering::Relaxed) >= 1);

        let PrestageOutcome::PreStaged {
            repo_dir,
            head_sha,
            used_git_lease,
        } = outcome
        else {
            panic!("expected PreStaged");
        };
        assert!(used_git_lease);
        assert_eq!(head_sha, nightly_sha);
        assert!(standalone_scratch_repo(&repo_dir));

        // Verify ZERO credentials or extraHeader touched ANY config on disk
        // (neither scratch repo nor bare mirror!).
        let scratch_cfg = std::fs::read_to_string(repo_dir.join(".git/config")).unwrap();
        assert!(!scratch_cfg.to_ascii_lowercase().contains("extraheader"));
        assert!(!scratch_cfg.to_ascii_lowercase().contains("authorization"));
        assert!(!scratch_cfg.contains("eC1hY2Nlc3MtdG9rZW4"));

        let mirror_cfg_path = git_mirrors_dir(dir.path())
            .join(format!("{}.git", canonical_mirror_key(&repo_url)))
            .join("config");
        let mirror_cfg = std::fs::read_to_string(mirror_cfg_path).unwrap();
        assert!(!mirror_cfg.to_ascii_lowercase().contains("extraheader"));
        assert!(!mirror_cfg.to_ascii_lowercase().contains("authorization"));
        assert!(!mirror_cfg.contains("eC1hY2Nlc3MtdG9rZW4"));
    }
}
