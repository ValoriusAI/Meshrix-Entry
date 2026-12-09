//! Opt-in post-task publication for workspace-unbound repository tasks.
//!
//! The locally configured executable is trusted with the publication credential.
//! It receives fixed configured arguments (no shell interpolation) and repository
//! metadata in the `MESHRIX_PUBLICATION_*` environment variables below. Treat
//! that metadata and the scratch repository as untrusted input in the publisher.
//! Only the child's environment carries the selected credential.
//!
//! Stdout must contain exactly one JSON object: `status` is `published` or
//! `failed`, with optional camelCase `commitSha`, `prNumber`, `prUrl`,
//! `errorCode`, and `detail`. Only exit zero with a valid `published` object
//! counts as publication. Structured fields are sent upstream, so the publisher
//! must not put secrets or local diagnostics in them. Stderr is discarded.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::AsyncReadExt;

use crate::custody::{select_custody_adapter, CustodyOptions, CustodyPreference};

use super::config::{PublicationBridgeSettings, DEFAULT_PUBLICATION_CREDENTIAL_ENV};

const PROTECTED_BRANCHES: &[&str] = &["main", "master", "release", "stable"];
const MAX_REPLY_BYTES: u64 = 16 * 1024;
const REPO_DIR_ENV: &str = "MESHRIX_PUBLICATION_REPO_DIR";
const BRANCH_ENV: &str = "MESHRIX_PUBLICATION_BRANCH";
const COMMIT_SHA_ENV: &str = "MESHRIX_PUBLICATION_COMMIT_SHA";
const BASE_BRANCH_ENV: &str = "MESHRIX_PUBLICATION_BASE_BRANCH";
const BASE_SHA_ENV: &str = "MESHRIX_PUBLICATION_BASE_SHA";
const REPO_ENV_KEYS: &[&str] = &[
    REPO_DIR_ENV,
    BRANCH_ENV,
    COMMIT_SHA_ENV,
    BASE_BRANCH_ENV,
    BASE_SHA_ENV,
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScratchRepoState {
    pub repo_dir: PathBuf,
    pub commit_sha: String,
    pub branch: String,
    pub default_branch: Option<String>,
    pub base_sha: Option<String>,
    pub dirty: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicationOutcome {
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_branch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_sha: Option<String>,
    pub commit_sha: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub branch: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pr_number: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pr_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

fn is_protected_branch(branch: &str) -> bool {
    PROTECTED_BRANCHES.contains(&branch)
}

fn git_trim(repo: &Path, args: &[&str]) -> Option<String> {
    let out = Command::new("git")
        .args(["--no-optional-locks", "-c", "core.fsmonitor=false", "-C"])
        .arg(repo)
        .args(args)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn is_hex40(sha: &str) -> bool {
    sha.len() == 40 && sha.bytes().all(|b| b.is_ascii_hexdigit())
}

fn resolve_default_branch(repo: &Path, current_branch: &str) -> Option<String> {
    if let Some(sym) = git_trim(
        repo,
        &["symbolic-ref", "--quiet", "refs/remotes/origin/HEAD"],
    ) {
        if let Some(name) = sym.strip_prefix("refs/remotes/origin/") {
            if !name.is_empty() {
                return Some(name.to_owned());
            }
        }
    }
    for candidate in ["main", "master", "release", "stable", "nightly"] {
        if git_trim(
            repo,
            &[
                "rev-parse",
                "--verify",
                "--quiet",
                &format!("refs/remotes/origin/{candidate}^{{commit}}"),
            ],
        )
        .is_some()
        {
            return Some(candidate.to_owned());
        }
    }
    let refs = git_trim(
        repo,
        &["for-each-ref", "--format=%(refname:short)", "refs/remotes/origin"],
    )?;
    let current_remote = (!current_branch.is_empty()).then(|| format!("origin/{current_branch}"));
    let mut remaining = Vec::new();
    for line in refs.lines().map(str::trim).filter(|l| !l.is_empty()) {
        if line == "origin" || line == "origin/HEAD" {
            continue;
        }
        if current_remote.as_deref() == Some(line) {
            continue;
        }
        if let Some(name) = line.strip_prefix("origin/") {
            if !name.is_empty() {
                remaining.push(name.to_owned());
            }
        }
    }
    if remaining.len() == 1 {
        remaining.pop()
    } else {
        None
    }
}

/// Inspect a workspace-unbound task's scratch work directory for a single Git
/// repository and capture its HEAD commit, branch, base commit, and cleanliness.
/// Never touches host checkouts or credentials; returns `None` if absent or ambiguous.
pub fn inspect_scratch_repo(work_dir: &Path) -> Option<ScratchRepoState> {
    let repo_dir = if work_dir.join(".git").exists() {
        work_dir.to_path_buf()
    } else {
        let mut found = Vec::new();
        for entry in std::fs::read_dir(work_dir).ok()?.flatten() {
            let path = entry.path();
            if path.is_dir() && path.join(".git").exists() {
                found.push(path);
            }
        }
        if found.len() != 1 {
            return None;
        }
        found.pop()?
    };

    let sha = git_trim(&repo_dir, &["rev-parse", "HEAD"])?;
    if !is_hex40(&sha) {
        return None;
    }
    let commit_sha = sha.to_ascii_lowercase();
    let branch = git_trim(&repo_dir, &["rev-parse", "--abbrev-ref", "HEAD"])
        .filter(|s| !s.is_empty() && s != "HEAD")
        .unwrap_or_default();
    let dirty = git_trim(
        &repo_dir,
        &["status", "--porcelain", "--untracked-files=normal"],
    )
    .map(|s| !s.is_empty())
    .unwrap_or(true);
    let default_branch = resolve_default_branch(&repo_dir, &branch);
    let base_sha = default_branch.as_deref().and_then(|def| {
        let remote_ref = format!("refs/remotes/origin/{def}");
        let base = git_trim(&repo_dir, &["merge-base", &remote_ref, &commit_sha])?;
        if !is_hex40(&base) {
            return None;
        }
        let base = base.to_ascii_lowercase();
        (base != commit_sha).then_some(base)
    });

    Some(ScratchRepoState {
        repo_dir,
        commit_sha,
        branch,
        default_branch,
        base_sha,
        dirty,
    })
}

fn failed(repo: &ScratchRepoState, code: &str, detail: impl Into<String>) -> PublicationOutcome {
    PublicationOutcome {
        status: "failed".to_owned(),
        base_branch: repo.default_branch.clone(),
        base_sha: repo.base_sha.clone(),
        commit_sha: repo.commit_sha.clone(),
        branch: repo.branch.clone(),
        pr_number: None,
        pr_url: None,
        error_code: Some(code.to_owned()),
        detail: Some(detail.into()),
    }
}

fn skipped(repo: &ScratchRepoState, detail: impl Into<String>) -> PublicationOutcome {
    PublicationOutcome {
        status: "skipped".to_owned(),
        base_branch: repo.default_branch.clone(),
        base_sha: repo.base_sha.clone(),
        commit_sha: repo.commit_sha.clone(),
        branch: repo.branch.clone(),
        pr_number: None,
        pr_url: None,
        error_code: None,
        detail: Some(detail.into()),
    }
}

fn valid_env_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    bytes
        .next()
        .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

pub(super) fn validate_settings(settings: &PublicationBridgeSettings) -> Result<(), &'static str> {
    if !settings
        .command
        .as_deref()
        .is_some_and(|command| Path::new(command).is_absolute() && !command.contains('\0'))
    {
        return Err("enabled publication requires an absolute command path without NUL");
    }
    let reserved = |name: &str| REPO_ENV_KEYS.iter().any(|k| name.eq_ignore_ascii_case(k));
    let credential_env = settings.credential_env();
    if !valid_env_name(credential_env) || reserved(credential_env) {
        return Err("publication credentialEnv must be a valid, nonreserved variable name");
    }
    if settings.env.keys().any(|k| {
        !valid_env_name(k)
            || reserved(k)
            || k.eq_ignore_ascii_case(credential_env)
            || k.eq_ignore_ascii_case(DEFAULT_PUBLICATION_CREDENTIAL_ENV)
    }) || settings
        .args
        .iter()
        .chain(settings.env.values())
        .any(|v| v.contains('\0'))
    {
        return Err("publication args and env must be valid and not override reserved variables");
    }
    if settings
        .credential_custody_ref
        .as_deref()
        .is_some_and(|reference| reference.trim().is_empty() || reference.contains('\0'))
    {
        return Err("publication credentialCustodyRef must be nonblank and without NUL");
    }
    if settings.timeout_secs == Some(0) {
        return Err("publication timeoutSecs must be positive when specified");
    }
    Ok(())
}

async fn load_publication_credential(reference: String) -> Option<String> {
    tokio::task::spawn_blocking(move || {
        let adapter = select_custody_adapter(CustodyOptions {
            preference: CustodyPreference::Os,
            file: None,
        })
        .ok()?;
        let credential = String::from_utf8(adapter.load_secret(reference.trim()).ok()??).ok()?;
        (!credential.trim().is_empty() && !credential.contains('\0')).then_some(credential)
    })
    .await
    .ok()
    .flatten()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PublisherReply {
    status: String,
    commit_sha: Option<String>,
    pr_number: Option<u64>,
    pr_url: Option<String>,
    error_code: Option<String>,
    detail: Option<String>,
}

fn decode_reply(
    repo: &ScratchRepoState,
    success: bool,
    stdout: &[u8],
    credential: Option<&str>,
    device_credential: Option<&str>,
) -> PublicationOutcome {
    let invalid = || {
        failed(
            repo,
            "publication_invalid_result",
            "publisher returned an invalid result",
        )
    };
    let command_failed = || {
        failed(
            repo,
            "publication_command_failed",
            "publisher did not exit successfully",
        )
    };
    let Ok(reply) = serde_json::from_slice::<PublisherReply>(stdout) else {
        return if success { invalid() } else { command_failed() };
    };
    let contains_credential = |value: &str| {
        [credential, device_credential]
            .into_iter()
            .flatten()
            .any(|secret| !secret.is_empty() && value.contains(secret))
    };
    if reply
        .commit_sha
        .as_deref()
        .is_some_and(|sha| !sha.eq_ignore_ascii_case(&repo.commit_sha))
    {
        return invalid();
    }
    let detail = reply.detail.filter(|value| !contains_credential(value));
    match reply.status.as_str() {
        "published" if success => {
            if reply.pr_number == Some(0)
                || reply.pr_url.as_deref().is_some_and(|value| {
                    contains_credential(value)
                        || !url::Url::parse(value).is_ok_and(|url| {
                            url.scheme() == "https"
                                && url.host().is_some()
                                && url.username().is_empty()
                                && url.password().is_none()
                                && url.query().is_none()
                                && url.fragment().is_none()
                        })
                })
            {
                return invalid();
            }
            PublicationOutcome {
                status: reply.status,
                base_branch: repo.default_branch.clone(),
                base_sha: repo.base_sha.clone(),
                commit_sha: repo.commit_sha.clone(),
                branch: repo.branch.clone(),
                pr_number: reply.pr_number,
                pr_url: reply.pr_url,
                error_code: None,
                detail,
            }
        }
        "failed" => {
            let mut outcome = command_failed();
            if let Some(code) = reply.error_code.filter(|value| {
                !contains_credential(value)
                    && !value.is_empty()
                    && value.len() <= 128
                    && value
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
            }) {
                outcome.error_code = Some(code);
            }
            if detail.is_some() {
                outcome.detail = detail;
            }
            outcome
        }
        _ if !success => command_failed(),
        _ => invalid(),
    }
}

/// Run the operator's publisher once, only for eligible local commits.
pub async fn publish_scratch_repo(
    settings: &PublicationBridgeSettings,
    repo: &ScratchRepoState,
    device_credential: Option<&str>,
) -> PublicationOutcome {
    if repo.dirty {
        return failed(
            repo,
            "publication_dirty_tree",
            "scratch repository has uncommitted changes",
        );
    }
    let (Some(base_sha), Some(base_branch)) = (&repo.base_sha, &repo.default_branch) else {
        return skipped(repo, "no local commits ahead of origin base branch");
    };
    if repo.branch.is_empty() {
        return failed(repo, "publication_detached_head", "HEAD is detached");
    }
    if is_protected_branch(&repo.branch) || &repo.branch == base_branch {
        return failed(
            repo,
            "publication_protected_branch",
            "refusing publication from protected branch",
        );
    }
    if !settings.enabled {
        return skipped(repo, "local publication is disabled");
    }
    if let Err(reason) = validate_settings(settings) {
        return failed(repo, "publication_config_invalid", reason);
    }
    let Some(executable) = settings.command.as_deref() else {
        return failed(
            repo,
            "publication_config_invalid",
            "no publisher configured",
        );
    };
    let custody_credential = if let Some(reference) = &settings.credential_custody_ref {
        let Some(credential) = load_publication_credential(reference.clone()).await else {
            return failed(
                repo,
                "publication_credential_unavailable",
                "publication credential unavailable from OS custody",
            );
        };
        Some(credential)
    } else {
        None
    };
    let credential = custody_credential
        .as_deref()
        .or(device_credential)
        .filter(|value| !value.trim().is_empty());
    let mut command = tokio::process::Command::new(executable);
    command
        .args(&settings.args)
        .envs(&settings.env)
        .env(REPO_DIR_ENV, &repo.repo_dir)
        .env(BRANCH_ENV, &repo.branch)
        .env(COMMIT_SHA_ENV, &repo.commit_sha)
        .env(BASE_BRANCH_ENV, base_branch)
        .env(BASE_SHA_ENV, base_sha)
        .env_remove(DEFAULT_PUBLICATION_CREDENTIAL_ENV)
        .env_remove(settings.credential_env())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    if let Some(credential) = credential {
        command.env(settings.credential_env(), credential);
    }
    let run = async {
        let mut child = command.spawn()?;
        let mut stdout = Vec::new();
        child
            .stdout
            .take()
            .expect("publisher stdout was piped")
            .take(MAX_REPLY_BYTES + 1)
            .read_to_end(&mut stdout)
            .await?;
        if stdout.len() as u64 > MAX_REPLY_BYTES {
            return Ok(None); // Stop the child instead of buffering unbounded output.
        }
        let status = child.wait().await?;
        Ok::<_, std::io::Error>(Some((status.success(), stdout)))
    };
    let output = if let Some(seconds) = settings.timeout_secs {
        match tokio::time::timeout(Duration::from_secs(seconds), run).await {
            Ok(output) => output,
            Err(_) => {
                return failed(
                    repo,
                    "publication_timed_out",
                    "publisher exceeded its configured deadline",
                )
            }
        }
    } else {
        run.await
    };
    match output {
        Ok(Some((success, stdout))) => {
            decode_reply(repo, success, &stdout, credential, device_credential)
        }
        Ok(None) => failed(
            repo,
            "publication_invalid_result",
            "publisher result exceeded the size limit",
        ),
        Err(_) => failed(
            repo,
            "publication_command_failed",
            "could not run publisher or read its result",
        ),
    }
}

/* --------------------- clean-commit recovery cache ---------------------- */

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DispatchRepoHeader {
    pub repo_url: String,
    pub plan_branch: String,
    pub is_repair: bool,
    pub task_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoverableCommitMeta {
    pub repo_url: String,
    pub branch: String,
    pub default_branch: String,
    pub base_sha: String,
    pub commit_sha: String,
    pub task_ids: Vec<String>,
    pub last_error_code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error_detail: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_branch_sha: Option<String>,
    pub saved_at: String,
}

fn recoverable_cache_key(repo_url: &str, branch: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(repo_url.as_bytes());
    hasher.update([0u8]);
    hasher.update(branch.as_bytes());
    let digest = hasher.finalize();
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn recoverable_entry_dir(data_dir: &Path, header: &DispatchRepoHeader) -> PathBuf {
    super::config::managed_dir(data_dir)
        .join("recoverable")
        .join(recoverable_cache_key(&header.repo_url, &header.plan_branch))
}

fn valid_git_branch_name(branch: &str) -> bool {
    !branch.is_empty()
        && !branch.starts_with('-')
        && !branch.starts_with('/')
        && !branch.ends_with('/')
        && !branch.contains("..")
        && !branch.contains("//")
        && !branch.contains('\0')
        && !branch.bytes().any(|b| b <= 0x20 || b == 0x7f)
}

fn valid_remote_repo_url(url: &str) -> bool {
    url::Url::parse(url).is_ok_and(|parsed| {
        matches!(parsed.scheme(), "https" | "http")
            && parsed.host().is_some()
            && parsed.username().is_empty()
            && parsed.password().is_none()
    })
}

/// Extract repository URL, target Plan branch, repair marker, and sorted task IDs
/// from a workspace-unbound PA repository dispatch prompt.
pub fn parse_dispatch_repo_header(prompt: &str) -> Option<DispatchRepoHeader> {
    let mut repo_url: Option<String> = None;
    let mut plan_branch: Option<String> = None;
    let mut is_repair = false;
    let mut task_ids: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();

    for raw in prompt.lines() {
        let line = raw.trim();
        if let Some(rest) = line.strip_prefix("Repository:") {
            let candidate = rest.trim();
            if !valid_remote_repo_url(candidate) {
                return None;
            }
            repo_url = Some(candidate.to_owned());
        } else if let Some(rest) = line.strip_prefix("Plan branch:") {
            let candidate = rest.trim();
            if !valid_git_branch_name(candidate) {
                return None;
            }
            plan_branch = Some(candidate.to_owned());
        } else if line.starts_with("Verification Batch:") {
            return None;
        } else if line.starts_with("Repair Batch:") {
            is_repair = true;
        } else if let Some(rest) = line.strip_prefix("[task_") {
            if let Some((suffix, _)) = rest.split_once(']') {
                if !suffix.is_empty()
                    && suffix
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                {
                    task_ids.insert(format!("task_{suffix}"));
                }
            }
        }
    }

    let (Some(repo_url), Some(plan_branch)) = (repo_url, plan_branch) else {
        return None;
    };
    Some(DispatchRepoHeader {
        repo_url,
        plan_branch,
        is_repair,
        task_ids: task_ids.into_iter().collect(),
    })
}

/// Extract the repository dispatch header from structured `input.dispatch` when
/// present, falling back to the legacy prompt header only when it is absent.
pub fn parse_dispatch_repo_header_from_input(input: &serde_json::Value) -> Option<DispatchRepoHeader> {
    let Some(dispatch) = input.get("dispatch") else {
        return input
            .get("prompt")
            .and_then(serde_json::Value::as_str)
            .and_then(parse_dispatch_repo_header);
    };
    let object = dispatch.as_object()?;
    match object.get("kind").and_then(serde_json::Value::as_str) {
        Some("worker") => {}
        Some("repair") => {}
        Some("verifier") | Some("observation") => return None,
        _ => return None,
    }
    let is_repair = object.get("kind").and_then(serde_json::Value::as_str) == Some("repair");
    let repo_url = object
        .get("repositories")
        .and_then(serde_json::Value::as_array)
        .and_then(|repos| repos.first())
        .and_then(|repo| repo.get("url"))
        .and_then(serde_json::Value::as_str)?;
    if !valid_remote_repo_url(repo_url) {
        return None;
    }
    let plan_branch = object.get("branch").and_then(serde_json::Value::as_str)?;
    if !valid_git_branch_name(plan_branch) {
        return None;
    }
    let mut task_ids: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    if let Some(tasks) = object.get("tasks").and_then(serde_json::Value::as_array) {
        for task in tasks {
            if let Some(id) = task.get("id").and_then(serde_json::Value::as_str) {
                if !id.is_empty()
                    && id
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                {
                    task_ids.insert(id.to_owned());
                }
            }
        }
    }
    Some(DispatchRepoHeader {
        repo_url: repo_url.to_owned(),
        plan_branch: plan_branch.to_owned(),
        is_repair,
        task_ids: task_ids.into_iter().collect(),
    })
}

pub fn is_wait_or_transport_publication_error(code: &str) -> bool {
    matches!(
        code,
        "publication_push_failed"
            | "publication_pr_failed"
            | "publication_expired"
            | "publication_timed_out"
            | "publication_command_failed"
    )
}

fn bundle_git(args: &[&str]) -> Command {
    let mut cmd = Command::new("git");
    cmd.args(["-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false"])
        .args(args)
        .env("GIT_TERMINAL_PROMPT", "0");
    cmd
}

/// Persist a verified clean local commit bundle inside `<managed_dir>/recoverable/`
/// so retry attempts survive publication wait/transport failures or audit refusals.
pub fn save_recoverable_commit(
    data_dir: &Path,
    header: &DispatchRepoHeader,
    repo: &ScratchRepoState,
    error_code: &str,
    error_detail: Option<&str>,
) -> crate::error::Result<bool> {
    if repo.dirty
        || !is_hex40(&repo.commit_sha)
        || !valid_git_branch_name(&repo.branch)
        || repo.branch != header.plan_branch
        || is_protected_branch(&repo.branch)
    {
        return Ok(false);
    }
    let (Some(base_sha), Some(default_branch)) = (&repo.base_sha, &repo.default_branch) else {
        return Ok(false);
    };
    if !is_hex40(base_sha) || !valid_git_branch_name(default_branch) {
        return Ok(false);
    }

    let entry_dir = recoverable_entry_dir(data_dir, header);
    crate::private_fs::ensure_owned_dir(data_dir, &entry_dir)?;

    let remote_branch_sha = git_trim(
        &repo.repo_dir,
        &[
            "rev-parse",
            "--verify",
            "--quiet",
            &format!("refs/remotes/origin/{}^{{commit}}", repo.branch),
        ],
    )
    .filter(|sha| is_hex40(sha))
    .map(|sha| sha.to_ascii_lowercase());

    let bundle_tmp = entry_dir.join(format!(
        "repo.bundle.tmp.{}",
        std::process::id()
    ));
    let bundle_path = entry_dir.join("repo.bundle");
    let out = bundle_git(&["-C"])
        .arg(&repo.repo_dir)
        .arg("bundle")
        .arg("create")
        .arg("-q")
        .arg(&bundle_tmp)
        .arg("--all")
        .output()
        .map_err(|e| {
            crate::error::entry_error(
                "recoverable_bundle_failed",
                "Could not execute git bundle create.",
            )
            .caused_by(e)
        })?;
    if !out.status.success() {
        let _ = std::fs::remove_file(&bundle_tmp);
        return Ok(false);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&bundle_tmp, std::fs::Permissions::from_mode(0o600)).map_err(
            |e| {
                let _ = std::fs::remove_file(&bundle_tmp);
                crate::error::entry_error(
                    "recoverable_bundle_failed",
                    "Could not restrict bundle file permissions.",
                )
                .caused_by(e)
            },
        )?;
    }
    std::fs::rename(&bundle_tmp, &bundle_path).map_err(|e| {
        let _ = std::fs::remove_file(&bundle_tmp);
        crate::error::entry_error(
            "recoverable_bundle_failed",
            "Could not finalize recoverable bundle.",
        )
        .caused_by(e)
    })?;

    let detail = error_detail
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.chars().take(1024).collect::<String>());
    let meta = RecoverableCommitMeta {
        repo_url: header.repo_url.clone(),
        branch: repo.branch.clone(),
        default_branch: default_branch.clone(),
        base_sha: base_sha.clone(),
        commit_sha: repo.commit_sha.clone(),
        task_ids: header.task_ids.clone(),
        last_error_code: error_code.to_owned(),
        last_error_detail: detail,
        remote_branch_sha,
        saved_at: super::runtime::now_iso8601_utc(),
    };
    let encoded = serde_json::to_vec_pretty(&meta).map_err(|e| {
        crate::error::entry_error(
            "recoverable_meta_encode_failed",
            "Could not encode recoverable commit metadata.",
        )
        .caused_by(e)
    })?;
    crate::private_fs::private_write_atomic(&entry_dir.join("meta.json"), &encoded)?;
    Ok(true)
}

/// Remove a recoverable bundle entry once the commit publishes cleanly.
pub fn clear_recoverable_commit(data_dir: &Path, header: &DispatchRepoHeader) {
    let entry_dir = recoverable_entry_dir(data_dir, header);
    match std::fs::symlink_metadata(&entry_dir) {
        Ok(meta) if !meta.file_type().is_symlink() && meta.is_dir() => {
            let _ = std::fs::remove_dir_all(&entry_dir);
        }
        _ => {}
    }
}

/// Materialize a saved recoverable bundle into `<work_dir>/repo`, restoring `origin`
/// URL, `refs/remotes/origin/<defaultBranch>`, and checking out `<branch>` at `<commitSha>`.
pub fn materialize_recoverable_commit(
    data_dir: &Path,
    header: &DispatchRepoHeader,
    work_dir: &Path,
) -> Option<RecoverableCommitMeta> {
    use std::io::Read as _;

    let entry_dir = recoverable_entry_dir(data_dir, header);
    let mut meta_file = crate::private_fs::open_owned_file(&entry_dir.join("meta.json")).ok()?;
    let mut raw = Vec::new();
    meta_file.read_to_end(&mut raw).ok()?;
    let meta: RecoverableCommitMeta = serde_json::from_slice(&raw).ok()?;

    if meta.repo_url != header.repo_url
        || meta.branch != header.plan_branch
        || !valid_remote_repo_url(&meta.repo_url)
        || !valid_git_branch_name(&meta.branch)
        || !valid_git_branch_name(&meta.default_branch)
        || !is_hex40(&meta.base_sha)
        || !is_hex40(&meta.commit_sha)
    {
        return None;
    }
    let bundle_path = entry_dir.join("repo.bundle");
    let bundle_meta = std::fs::symlink_metadata(&bundle_path).ok()?;
    if bundle_meta.file_type().is_symlink() || !bundle_meta.is_file() {
        return None;
    }

    crate::private_fs::ensure_owned_dir(data_dir, work_dir).ok()?;
    let repo_dst = work_dir.join("repo");
    if repo_dst.exists() {
        std::fs::remove_dir_all(&repo_dst).ok()?;
    }

    let cloned = bundle_git(&["clone", "-q"])
        .arg(&bundle_path)
        .arg(&repo_dst)
        .output()
        .ok()?;
    if !cloned.status.success() {
        let _ = std::fs::remove_dir_all(&repo_dst);
        return None;
    }

    let preserved_default = format!("refs/remotes/origin/{}", meta.default_branch);
    if let Some(remote_refs) = git_trim(
        &repo_dst,
        &[
            "for-each-ref",
            "--format=%(refname)",
            "refs/remotes/origin",
        ],
    ) {
        for remote_ref in remote_refs.lines().map(str::trim).filter(|line| !line.is_empty()) {
            if remote_ref != "refs/remotes/origin/HEAD" && remote_ref != preserved_default {
                let ok = bundle_git(&["-C"])
                    .arg(&repo_dst)
                    .args(["update-ref", "-d", remote_ref])
                    .output()
                    .is_ok_and(|o| o.status.success());
                if !ok {
                    let _ = std::fs::remove_dir_all(&repo_dst);
                    return None;
                }
            }
        }
    }

    let origin_ref = format!("refs/remotes/origin/{}", meta.default_branch);
    let head_symref = format!("refs/remotes/origin/{}", meta.default_branch);
    let steps: [&[&str]; 4] = [
        &["remote", "set-url", "origin", &meta.repo_url],
        &["update-ref", &origin_ref, &meta.base_sha],
        &["symbolic-ref", "refs/remotes/origin/HEAD", &head_symref],
        &["checkout", "-q", "-B", &meta.branch, &meta.commit_sha],
    ];
    for args in steps {
        let ok = bundle_git(&["-C"])
            .arg(&repo_dst)
            .args(args)
            .output()
            .is_ok_and(|o| o.status.success());
        if !ok {
            let _ = std::fs::remove_dir_all(&repo_dst);
            return None;
        }
    }
    if let Some(remote_branch_sha) = meta.remote_branch_sha.as_deref() {
        if is_hex40(remote_branch_sha) && meta.branch != meta.default_branch {
            let branch_ref = format!("refs/remotes/origin/{}", meta.branch);
            let ok = bundle_git(&["-C"])
                .arg(&repo_dst)
                .args(["update-ref", &branch_ref, remote_branch_sha])
                .output()
                .is_ok_and(|o| o.status.success());
            if !ok {
                let _ = std::fs::remove_dir_all(&repo_dst);
                return None;
            }
        }
    }

    let head = git_trim(&repo_dst, &["rev-parse", "HEAD"])?;
    if !head.eq_ignore_ascii_case(&meta.commit_sha) {
        let _ = std::fs::remove_dir_all(&repo_dst);
        return None;
    }
    Some(meta)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    fn run_git(dir: &Path, args: &[&str]) {
        assert!(Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .status()
            .unwrap()
            .success());
    }

    fn make_scratch_repo(branch: &str, add_commit: bool) -> (tempfile::TempDir, PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo");
        fs::create_dir(&repo).unwrap();
        run_git(&repo, &["init", "-q", "-b", "main"]);
        run_git(&repo, &["config", "user.email", "dev@example.com"]);
        run_git(&repo, &["config", "user.name", "dev"]);
        run_git(&repo, &["config", "commit.gpgsign", "false"]);
        fs::write(repo.join("README.md"), "base\n").unwrap();
        run_git(&repo, &["add", "README.md"]);
        run_git(&repo, &["commit", "-qm", "base"]);
        let base = git_trim(&repo, &["rev-parse", "HEAD"]).unwrap();
        run_git(&repo, &["update-ref", "refs/remotes/origin/main", &base]);
        run_git(
            &repo,
            &[
                "symbolic-ref",
                "refs/remotes/origin/HEAD",
                "refs/remotes/origin/main",
            ],
        );
        if branch != "main" {
            run_git(&repo, &["checkout", "-qb", branch]);
        }
        if add_commit {
            fs::write(repo.join("README.md"), "updated\n").unwrap();
            run_git(&repo, &["commit", "-qam", "work"]);
        }
        (tmp, repo)
    }

    fn stub_publisher(dir: &Path, body: &str) -> PublicationBridgeSettings {
        let path = dir.join("publisher stub");
        fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        PublicationBridgeSettings {
            enabled: true,
            command: Some(path.to_str().unwrap().to_owned()),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn publisher_receives_metadata_fixed_args_and_configured_credential() {
        let (tmp, repo) = make_scratch_repo("feature/bridge-test", true);
        let state = inspect_scratch_repo(tmp.path()).unwrap();
        assert_eq!(state.branch, "feature/bridge-test");
        assert_eq!(state.default_branch.as_deref(), Some("main"));
        assert!(state.base_sha.is_some());
        assert!(!state.dirty);
        assert_eq!(state.repo_dir, repo);
        let mut settings = stub_publisher(
            tmp.path(),
            r#"
test "$#" = 1 && test "$1" = "a literal \$argument" || exit 1
test "$PUBLISHER_MODE" = "test" && test "$PUBLISHER_CREDENTIAL" = "fixture only" || exit 2
test -z "${MESHRIX_DEVICE_CREDENTIAL+x}" || exit 3
test -d "$MESHRIX_PUBLICATION_REPO_DIR/.git" || exit 4
test "$MESHRIX_PUBLICATION_BRANCH" = feature/bridge-test || exit 5
test "$MESHRIX_PUBLICATION_BASE_BRANCH" = main || exit 6
test "$MESHRIX_PUBLICATION_BASE_SHA" = "$(git -C "$MESHRIX_PUBLICATION_REPO_DIR" rev-parse main)" || exit 7
printf '{"status":"published","commitSha":"%s","prNumber":77,"prUrl":"https://example.org/project/pulls/77"}\n' "$MESHRIX_PUBLICATION_COMMIT_SHA"
"#,
        );
        settings.args.push("a literal $argument".into());
        settings.env.insert("PUBLISHER_MODE".into(), "test".into());
        settings.credential_env = Some("PUBLISHER_CREDENTIAL".into());
        let outcome = publish_scratch_repo(&settings, &state, Some("fixture only")).await;
        assert_eq!(outcome.status, "published", "{outcome:?}");
        assert_eq!(outcome.commit_sha, state.commit_sha);
        assert_eq!(outcome.pr_number, Some(77));
        assert_eq!(
            outcome.pr_url.as_deref(),
            Some("https://example.org/project/pulls/77")
        );
    }

    #[tokio::test]
    async fn skips_unpublishable_scratch_repositories_without_launching_command() {
        let (tmp, _) = make_scratch_repo("main", false);
        let state = inspect_scratch_repo(tmp.path()).unwrap();
        assert!(state.base_sha.is_none());
        let settings = PublicationBridgeSettings::default();
        assert_eq!(
            publish_scratch_repo(&settings, &state, None).await.status,
            "skipped"
        );

        let (tmp, repo) = make_scratch_repo("feature/dirty", true);
        fs::write(repo.join("untracked.txt"), "x").unwrap();
        let state = inspect_scratch_repo(tmp.path()).unwrap();
        assert_eq!(
            publish_scratch_repo(&settings, &state, None)
                .await
                .error_code
                .as_deref(),
            Some("publication_dirty_tree")
        );

        let (tmp, _) = make_scratch_repo("main", true);
        let state = inspect_scratch_repo(tmp.path()).unwrap();
        assert_eq!(
            publish_scratch_repo(&settings, &state, None)
                .await
                .error_code
                .as_deref(),
            Some("publication_protected_branch")
        );
    }

    #[tokio::test]
    async fn dirty_feature_without_commits_fails_closed_instead_of_skipping() {
        let (tmp, repo) = make_scratch_repo("feature/uncommitted", false);
        fs::write(repo.join("untracked.txt"), "uncommitted\n").unwrap();
        let state = inspect_scratch_repo(tmp.path()).unwrap();
        assert!(state.base_sha.is_none());
        assert!(state.dirty);
        let settings = PublicationBridgeSettings::default();
        let outcome = publish_scratch_repo(&settings, &state, None).await;
        assert_eq!(outcome.status, "failed");
        assert_eq!(
            outcome.error_code.as_deref(),
            Some("publication_dirty_tree")
        );
    }

    #[tokio::test]
    async fn publisher_fails_closed_without_exposing_credentials() {
        let (tmp, _) = make_scratch_repo("feature/work", true);
        let state = inspect_scratch_repo(tmp.path()).unwrap();
        for (script, expected) in [
            ("printf 'not json'", "publication_invalid_result"),
            (
                r#"echo '{"status":"published"}'; exit 1"#,
                "publication_command_failed",
            ),
            (
                r#"echo '{"status":"published","commitSha":"wrong"}'"#,
                "publication_invalid_result",
            ),
            (
                r#"printf '{"status":"failed","errorCode":"publisher_refused","detail":"%s"}' "$MESHRIX_DEVICE_CREDENTIAL"; exit 1"#,
                "publisher_refused",
            ),
        ] {
            let settings = stub_publisher(tmp.path(), script);
            let outcome = publish_scratch_repo(&settings, &state, Some("fixture-secret")).await;
            assert_eq!(outcome.status, "failed", "{outcome:?}");
            assert_eq!(outcome.error_code.as_deref(), Some(expected));
            assert!(!serde_json::to_string(&outcome)
                .unwrap()
                .contains("fixture-secret"));
        }
    }

    #[tokio::test]
    async fn optional_deadline_applies_to_the_publisher() {
        let (tmp, _) = make_scratch_repo("feature/work", true);
        let state = inspect_scratch_repo(tmp.path()).unwrap();
        let mut settings = stub_publisher(tmp.path(), "exec sleep 60");
        settings.timeout_secs = Some(1);
        let outcome = publish_scratch_repo(&settings, &state, None).await;
        assert_eq!(outcome.error_code.as_deref(), Some("publication_timed_out"));
    }

    #[test]
    fn config_requires_an_explicit_command_and_reserves_metadata_and_credential_env() {
        let mut settings: PublicationBridgeSettings = serde_json::from_value(serde_json::json!({
            "enabled": true,
            "credentialEnv": "CUSTOM_CREDENTIAL",
            "args": ["--publish"],
            "env": {},
            "timeoutSecs": 60,
        }))
        .unwrap();
        assert!(validate_settings(&settings).is_err());
        settings.command = Some(
            std::env::current_exe()
                .unwrap()
                .to_str()
                .unwrap()
                .to_owned(),
        );
        assert!(validate_settings(&settings).is_ok());
        for name in [
            COMMIT_SHA_ENV,
            "CUSTOM_CREDENTIAL",
            DEFAULT_PUBLICATION_CREDENTIAL_ENV,
        ] {
            settings.env.insert(name.into(), "test".into());
            assert!(validate_settings(&settings).is_err());
            settings.env.clear();
        }
    }

    #[test]
    fn resolves_release_default_branch_and_single_origin_ref_without_head() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo");
        fs::create_dir(&repo).unwrap();
        run_git(&repo, &["init", "-q", "-b", "release"]);
        run_git(&repo, &["config", "user.email", "dev@example.com"]);
        run_git(&repo, &["config", "user.name", "dev"]);
        run_git(&repo, &["config", "commit.gpgsign", "false"]);
        fs::write(repo.join("README.md"), "base\n").unwrap();
        run_git(&repo, &["add", "README.md"]);
        run_git(&repo, &["commit", "-qm", "base"]);
        let base = git_trim(&repo, &["rev-parse", "HEAD"]).unwrap();
        run_git(&repo, &["update-ref", "refs/remotes/origin/release", &base]);
        run_git(&repo, &["checkout", "-qb", "feat/release-fix"]);
        fs::write(repo.join("README.md"), "next\n").unwrap();
        run_git(&repo, &["commit", "-qam", "work"]);

        let state = inspect_scratch_repo(tmp.path()).unwrap();
        assert_eq!(state.default_branch.as_deref(), Some("release"));
        assert_eq!(state.base_sha.as_deref(), Some(base.as_str()));

        // Also test a custom default branch name when only one remote ref exists.
        let tmp2 = tempfile::tempdir().unwrap();
        let repo2 = tmp2.path().join("repo");
        fs::create_dir(&repo2).unwrap();
        run_git(&repo2, &["init", "-q", "-b", "trunk"]);
        run_git(&repo2, &["config", "user.email", "dev@example.com"]);
        run_git(&repo2, &["config", "user.name", "dev"]);
        run_git(&repo2, &["config", "commit.gpgsign", "false"]);
        fs::write(repo2.join("README.md"), "base\n").unwrap();
        run_git(&repo2, &["add", "README.md"]);
        run_git(&repo2, &["commit", "-qm", "base"]);
        let base2 = git_trim(&repo2, &["rev-parse", "HEAD"]).unwrap();
        run_git(&repo2, &["update-ref", "refs/remotes/origin/trunk", &base2]);
        run_git(&repo2, &["checkout", "-qb", "feat/trunk-fix"]);
        fs::write(repo2.join("README.md"), "next\n").unwrap();
        run_git(&repo2, &["commit", "-qam", "work"]);

        let state2 = inspect_scratch_repo(tmp2.path()).unwrap();
        assert_eq!(state2.default_branch.as_deref(), Some("trunk"));
        assert_eq!(state2.base_sha.as_deref(), Some(base2.as_str()));
    }

    #[test]
    fn parse_and_roundtrip_recoverable_commit_bundle() {
        let prompt = "Repository: https://github.com/example-org/sample-repo.git\n\
Plan branch: refactor/hot-reload-singleton-config\n\
Batch: batch_123\n\
\n\
[task_3edc9bd93e69] Hot reload singleton\n";
        let header = parse_dispatch_repo_header(prompt).unwrap();
        assert_eq!(header.repo_url, "https://github.com/example-org/sample-repo.git");
        assert_eq!(header.plan_branch, "refactor/hot-reload-singleton-config");
        assert!(!header.is_repair);
        assert_eq!(header.task_ids, vec!["task_3edc9bd93e69"]);

        // Verification prompts must never trigger recovery cache.
        assert!(parse_dispatch_repo_header(&format!(
            "Repository: https://github.com/example-org/sample-repo.git\nPlan branch: feat/x\nVerification Batch: b1\n"
        ))
        .is_none());

        let data_dir = tempfile::tempdir().unwrap();
        let src = tempfile::tempdir().unwrap();
        let src_repo = src.path().join("repo");
        fs::create_dir(&src_repo).unwrap();
        run_git(&src_repo, &["init", "-q", "-b", "release"]);
        run_git(&src_repo, &["config", "user.email", "dev@example.com"]);
        run_git(&src_repo, &["config", "user.name", "dev"]);
        run_git(&src_repo, &["config", "commit.gpgsign", "false"]);
        fs::write(src_repo.join("README.md"), "base\n").unwrap();
        run_git(&src_repo, &["add", "README.md"]);
        run_git(&src_repo, &["commit", "-qm", "base"]);
        let base = git_trim(&src_repo, &["rev-parse", "HEAD"]).unwrap();
        run_git(&src_repo, &["update-ref", "refs/remotes/origin/release", &base]);
        run_git(&src_repo, &["checkout", "-qb", &header.plan_branch]);
        fs::write(src_repo.join("README.md"), "work\n").unwrap();
        run_git(&src_repo, &["commit", "-qam", "work"]);
        let state = inspect_scratch_repo(src.path()).unwrap();

        assert!(save_recoverable_commit(
            data_dir.path(),
            &header,
            &state,
            "publication_push_failed",
            Some("ssh denied"),
        )
        .unwrap());

        let restore_work = data_dir.path().join("managed/spool/t_restore/work");
        let meta = materialize_recoverable_commit(data_dir.path(), &header, &restore_work)
            .expect("materialized");
        assert_eq!(meta.commit_sha, state.commit_sha);
        assert_eq!(meta.base_sha, base);
        assert_eq!(meta.default_branch, "release");
        assert_eq!(meta.last_error_code, "publication_push_failed");
        assert_eq!(meta.remote_branch_sha, None);

        let restored_repo = restore_work.join("repo");
        assert!(git_trim(
            &restored_repo,
            &[
                "rev-parse",
                "--verify",
                "--quiet",
                &format!("refs/remotes/origin/{}^{{commit}}", header.plan_branch),
            ],
        )
        .is_none());
        assert_eq!(
            git_trim(
                &restored_repo,
                &["rev-parse", "refs/remotes/origin/release"],
            )
            .as_deref(),
            Some(base.as_str())
        );

        let restored = inspect_scratch_repo(&restore_work).unwrap();
        assert_eq!(restored.commit_sha, state.commit_sha);
        assert_eq!(restored.branch, header.plan_branch);
        assert_eq!(restored.default_branch.as_deref(), Some("release"));
        assert_eq!(restored.base_sha.as_deref(), Some(base.as_str()));
        assert!(!restored.dirty);

        clear_recoverable_commit(data_dir.path(), &header);
        assert!(materialize_recoverable_commit(data_dir.path(), &header, &restore_work).is_none());
    }
    #[test]
    fn recoverable_commit_restores_existing_remote_branch_sha() {
        let header = DispatchRepoHeader {
            repo_url: "https://github.com/example-org/sample-repo.git".to_owned(),
            plan_branch: "feature/existing-remote".to_owned(),
            is_repair: false,
            task_ids: vec!["task_existing".to_owned()],
        };
        let data_dir = tempfile::tempdir().unwrap();
        let (src, _repo) = make_scratch_repo(&header.plan_branch, true);
        let state = inspect_scratch_repo(src.path()).unwrap();
        let base = state.base_sha.clone().unwrap();
        run_git(
            &state.repo_dir,
            &[
                "update-ref",
                &format!("refs/remotes/origin/{}", header.plan_branch),
                &base,
            ],
        );

        assert!(save_recoverable_commit(
            data_dir.path(),
            &header,
            &state,
            "publication_push_failed",
            None,
        )
        .unwrap());

        let restore_work = data_dir.path().join("managed/spool/t_restore_existing/work");
        let meta = materialize_recoverable_commit(data_dir.path(), &header, &restore_work)
            .expect("materialized");
        assert_eq!(meta.remote_branch_sha.as_deref(), Some(base.as_str()));
        let restored_repo = restore_work.join("repo");
        assert_eq!(
            git_trim(
                &restored_repo,
                &[
                    "rev-parse",
                    &format!("refs/remotes/origin/{}", header.plan_branch),
                ],
            )
            .as_deref(),
            Some(base.as_str())
        );
        assert_eq!(
            git_trim(&restored_repo, &["rev-parse", "HEAD"]).as_deref(),
            Some(state.commit_sha.as_str())
        );
    }

    #[test]
    fn parses_structured_dispatch_input_before_legacy_prompt_header() {
        let input = serde_json::json!({
            "prompt": "Repository: https://github.com/example-org/legacy.git\nPlan branch: feature/legacy\n",
            "dispatch": {
                "schemaVersion": 1,
                "kind": "repair",
                "projectKey": "example",
                "branch": "feature/structured",
                "attempt": 2,
                "repairAttempt": 1,
                "repositories": [{
                    "provider": "github",
                    "owner": "example-org",
                    "name": "sample-repo",
                    "slug": "example-org/sample-repo",
                    "url": "https://github.com/example-org/sample-repo.git"
                }],
                "tasks": [
                    { "id": "task_b", "title": "B" },
                    { "id": "task_a", "title": "A" }
                ],
                "executionPolicy": {
                    "readOnly": false,
                    "pushPolicy": "endpoint_gate",
                    "sandboxScope": "scratch_repo"
                }
            }
        });
        let header = parse_dispatch_repo_header_from_input(&input).unwrap();
        assert_eq!(header.repo_url, "https://github.com/example-org/sample-repo.git");
        assert_eq!(header.plan_branch, "feature/structured");
        assert!(header.is_repair);
        assert_eq!(header.task_ids, vec!["task_a", "task_b"]);

        let legacy = serde_json::json!({
            "prompt": "Repository: https://github.com/example-org/legacy.git\nPlan branch: feature/legacy\n[task_1] Legacy\n"
        });
        let header = parse_dispatch_repo_header_from_input(&legacy).unwrap();
        assert_eq!(header.repo_url, "https://github.com/example-org/legacy.git");
        assert_eq!(header.plan_branch, "feature/legacy");
        assert!(!header.is_repair);
        assert_eq!(header.task_ids, vec!["task_1"]);

        let mut verifier = input.clone();
        verifier["dispatch"]["kind"] = serde_json::json!("verifier");
        assert!(parse_dispatch_repo_header_from_input(&verifier).is_none());
        let mut observation = input.clone();
        observation["dispatch"]["kind"] = serde_json::json!("observation");
        assert!(parse_dispatch_repo_header_from_input(&observation).is_none());
    }

}
