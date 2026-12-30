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
//! `publication_not_applied` asserts that no remote write took effect;
//! `publication_audit_refused` is pre-write only without `publishedSha`.
//! A failed PR or audit after a push must report the exact pushed HEAD in
//! `publishedSha`, even on nonzero exit. This requires reconciliation.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::AsyncReadExt;

use crate::custody::{select_custody_adapter, CustodyOptions, CustodyPreference};

use super::config::{PublicationBridgeSettings, DEFAULT_PUBLICATION_CREDENTIAL_ENV};
use super::defense::{self, CommandDefensePolicy};

const PROTECTED_BRANCHES: &[&str] = &["main", "master", "release", "stable", "nightly"];
pub const MAX_REPLY_BYTES: u64 = 64 * 1024;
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
    pub tree_sha: Option<String>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tree_sha: Option<String>,
    pub commit_sha: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published_sha: Option<String>,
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

// Inspection and bundle recovery are strictly local. In particular a missing
// object in a partial clone must never trigger a fetch using host credentials.
pub(crate) fn local_git() -> Command {
    let mut cmd = Command::new("git");
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt as _;
        cmd.creation_flags(0x0800_0000);
    }
    cmd.env_clear();
    for key in ["PATH", "SystemRoot", "WINDIR", "PATHEXT"] {
        if let Some(value) = std::env::var_os(key) {
            cmd.env(key, value);
        }
    }
    cmd.args([
        "--no-optional-locks",
        "--no-replace-objects",
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "core.fsmonitor=false",
    ])
    .env("GIT_CONFIG_NOSYSTEM", "1")
    .env(
        "GIT_CONFIG_GLOBAL",
        if cfg!(windows) { "NUL" } else { "/dev/null" },
    )
    .env("GIT_ALLOW_PROTOCOL", "")
    .env("GIT_NO_LAZY_FETCH", "1")
    .env("GIT_TERMINAL_PROMPT", "0")
    .stdin(Stdio::null());
    cmd
}

fn git_trim(repo: &Path, args: &[&str]) -> Option<String> {
    let out = local_git()
        .env("GIT_CEILING_DIRECTORIES", repo.parent()?)
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let mut value = String::from_utf8(out.stdout).ok()?;
    if value.ends_with('\n') {
        value.pop();
    }
    Some(value)
}

pub(super) fn standalone_scratch_repo(repo: &Path) -> bool {
    let git = repo.join(".git");
    if !git.symlink_metadata().is_ok_and(|m| m.is_dir())
        || !git.join("config").symlink_metadata().is_ok_and(|m| m.is_file())
        || ["commondir", "info/grafts", "objects/info/alternates", "config.worktree", "refs/replace"]
            .iter()
            .any(|name| !matches!(git.join(name).symlink_metadata(), Err(e) if e.kind() == std::io::ErrorKind::NotFound))
    {
        return false;
    }
    // Read the standalone file without evaluating includes before asking Git
    // to walk the worktree. Even `status` can otherwise run a clean filter.
    let Ok(output) = local_git()
        .args(["config", "--no-includes", "--null", "--list", "--file"])
        .arg(git.join("config"))
        .output()
    else {
        return false;
    };
    output.status.success()
        && output.stdout.split(|b| *b == 0).all(|entry| {
            let Ok(entry) = std::str::from_utf8(entry) else {
                return false;
            };
            let (key, value) = entry.split_once('\n').unwrap_or((entry, ""));
            if key == "core.hookspath" {
                return value == "/dev/null";
            }
            if key == "core.fsmonitor" {
                return value.eq_ignore_ascii_case("false");
            }
            !matches!(
                key,
                "core.worktree"
                    | "core.sshcommand"
                    | "core.gitproxy"
                    | "core.alternaterefscommand"
                    | "remote.origin.push"
                    | "remote.origin.mirror"
                    | "remote.origin.receivepack"
                    | "remote.origin.uploadpack"
                    | "remote.origin.vcs"
                    | "remote.pushdefault"
            ) && ![
                "include.",
                "includeif.",
                "filter.",
                "credential.",
                "url.",
                "http.",
                "submodule.",
            ]
            .iter()
            .any(|prefix| key.starts_with(prefix))
                && !key.ends_with(".pushremote")
        })
}

fn valid_commit_id(sha: &str) -> bool {
    matches!(sha.len(), 40 | 64)
        && sha
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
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
        &[
            "for-each-ref",
            "--format=%(refname:short)",
            "refs/remotes/origin",
        ],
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
    inspect_scratch_repo_for_header(work_dir, None)
}

/// Inspect a workspace-unbound task's scratch work directory, preferring the
/// pre-staged `./repo` checkout when a signed Git resource header is known and
/// `./repo`'s origin matches that resource so sibling reference checkouts
/// (e.g. `work/Meshrix.js`) never trigger a false `publication_target_mismatch`.
pub fn inspect_scratch_repo_for_header(
    work_dir: &Path,
    header: Option<&DispatchRepoHeader>,
) -> Option<ScratchRepoState> {
    if !work_dir.symlink_metadata().ok()?.is_dir() {
        return None;
    }
    let repo_dir = if work_dir.join(".git").try_exists().ok()? {
        work_dir.to_path_buf()
    } else if header.is_some_and(|h| {
        let candidate = work_dir.join("repo");
        candidate.symlink_metadata().is_ok_and(|m| m.is_dir())
            && candidate.join(".git").try_exists().ok().unwrap_or(false)
            && standalone_scratch_repo(&candidate)
            && origin_matches_header(&candidate, h)
    }) {
        work_dir.join("repo")
    } else {
        let mut found = Vec::new();
        for entry in std::fs::read_dir(work_dir).ok()? {
            let entry = entry.ok()?;
            let path = entry.path();
            if entry.file_type().ok()?.is_dir() && path.join(".git").try_exists().ok()? {
                found.push(path);
            }
        }
        if found.len() != 1 {
            return None;
        }
        found.pop()?
    };

    if !standalone_scratch_repo(&repo_dir) {
        return None;
    }
    let commit_sha = git_trim(&repo_dir, &["rev-parse", "--verify", "HEAD^{commit}"])
        .filter(|sha| valid_commit_id(sha))?;
    let tree_sha = git_trim(&repo_dir, &["rev-parse", "--verify", "HEAD^{tree}"])
        .filter(|sha| valid_commit_id(sha));
    let branch = git_trim(&repo_dir, &["symbolic-ref", "--quiet", "HEAD"])
        .and_then(|s| s.strip_prefix("refs/heads/").map(str::to_owned))
        .unwrap_or_default();
    let dirty = git_trim(
        &repo_dir,
        &["status", "--porcelain", "--untracked-files=normal"],
    )
    .map(|s| !s.is_empty())
    .unwrap_or(true);
    let default_branch = resolve_default_branch(&repo_dir, &branch);
    let base_sha = {
        let mut candidates = Vec::new();
        if !branch.is_empty() && !is_protected_branch(&branch) {
            candidates.push(branch.clone());
        }
        if default_branch.as_deref() != Some("nightly") {
            candidates.push("nightly".to_owned());
        }
        if let Some(def) = &default_branch {
            candidates.push(def.clone());
        }
        candidates.into_iter().find_map(|cand| {
            let remote_ref = format!("refs/remotes/origin/{cand}");
            let base = git_trim(&repo_dir, &["merge-base", &remote_ref, &commit_sha])?;
            (valid_commit_id(&base) && base != commit_sha).then_some(base)
        })
    };

    Some(ScratchRepoState {
        repo_dir,
        commit_sha,
        branch,
        default_branch,
        base_sha,
        tree_sha,
        dirty,
    })
}

pub const HARVEST_COMMIT_MESSAGE: &str = "chore(harvest): automated post-turn worktree snapshot";
const DEFAULT_HARVEST_AUTHOR_NAME: &str = "Meshrix Sandbox";
const DEFAULT_HARVEST_AUTHOR_EMAIL: &str = "sandbox@meshrix.local";

fn is_protected_harvest_path(rel: &str) -> bool {
    let trimmed = rel.trim_start_matches("./").trim_end_matches('/');
    if trimmed.is_empty() {
        return true;
    }
    // Inside a disposable scratch repo, only block `.git`, `.gitmodules`, and
    // path traversals — allow legitimate repo files like `.env*`, `.mcp.json`,
    // `.agents`, `.claude`, `.codex`, etc.
    trimmed
        .split('/')
        .any(|part| part == ".git" || part == ".gitmodules" || part == "..")
}

fn is_injected_defense_hook_artifact(rel: &str, full_path: &Path) -> bool {
    let norm = rel.trim_start_matches("./").replace('\\', "/");
    if norm == ".opencode/plugins/ahe-defense.js" {
        return std::fs::read_to_string(full_path).is_ok_and(|text| {
            text.contains("@ahe-defense-managed") && text.contains("defense-hook")
        });
    }
    if matches!(
        norm.as_str(),
        ".claude/settings.json"
            | ".claude/settings.local.json"
            | ".codex/hooks.json"
            | ".gemini/settings.json"
            | ".gemini/config/hooks.json"
            | ".cursor/hooks.json"
    ) {
        if let Ok(text) = std::fs::read_to_string(full_path) {
            return text.contains("defense-hook") && text.contains("--policy-file");
        }
    }
    false
}

fn is_ignorable_untracked_junk(rel: &str, full_path: &Path) -> bool {
    let file_name = Path::new(rel)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default();
    if file_name == ".DS_Store" || is_injected_defense_hook_artifact(rel, full_path) {
        return true;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        if let Ok(meta) = std::fs::symlink_metadata(full_path) {
            let ft = meta.file_type();
            if ft.is_socket() || ft.is_fifo() || ft.is_char_device() || ft.is_block_device() {
                return true;
            }
        }
    }
    let _ = full_path;
    false
}

fn symlink_stays_within_repo(canonical_repo: &Path, link_path: &Path) -> bool {
    let Ok(target) = std::fs::read_link(link_path) else {
        return false;
    };
    if target.is_absolute() {
        return false;
    }
    let Some(parent) = link_path.parent() else {
        return false;
    };
    // Lexically normalize `parent / target` and ensure it never steps above
    // `canonical_repo` or into `.git`.
    let joined = parent.join(&target);
    let mut normalized = PathBuf::new();
    for comp in joined.components() {
        match comp {
            std::path::Component::Prefix(p) => normalized.push(p.as_os_str()),
            std::path::Component::RootDir => normalized.push(comp.as_os_str()),
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                if !normalized.pop() {
                    return false;
                }
            }
            std::path::Component::Normal(name) => normalized.push(name),
        }
    }
    let Ok(rel) = normalized.strip_prefix(canonical_repo) else {
        return false;
    };
    let rel_str = rel.to_string_lossy().replace('\\', "/");
    if is_protected_harvest_path(&rel_str) {
        return false;
    }
    // If the target exists, verify its canonical path also stays inside repo.
    if let Ok(canon_target) = std::fs::canonicalize(&joined) {
        if !canon_target.starts_with(canonical_repo) {
            return false;
        }
        if let Ok(canon_rel) = canon_target.strip_prefix(canonical_repo) {
            let canon_rel_str = canon_rel.to_string_lossy().replace('\\', "/");
            if is_protected_harvest_path(&canon_rel_str) {
                return false;
            }
        }
    }
    true
}

fn contains_nested_git_dir(dir: &Path) -> bool {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        if name == ".git" || name == ".gitmodules" {
            return true;
        }
        if let Ok(meta) = std::fs::symlink_metadata(&path) {
            if meta.is_dir() && !meta.file_type().is_symlink() && contains_nested_git_dir(&path) {
                return true;
            }
        }
    }
    false
}

fn index_has_gitlink(repo_dir: &Path) -> bool {
    let Ok(out) = local_git()
        .arg("-C")
        .arg(repo_dir)
        .args(["ls-files", "--stage"])
        .output()
    else {
        return true;
    };
    if !out.status.success() {
        return true;
    }
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .any(|line| line.starts_with("160000 "))
}

fn verified_host_git_identity() -> Option<(String, String)> {
    let read_cfg = |key: &str| -> Option<String> {
        let mut cmd = Command::new("git");
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt as _;
            cmd.creation_flags(0x0800_0000);
        }
        let out = cmd
            .args(["config", "--global", "--get", key])
            .env_remove("GIT_CONFIG_GLOBAL")
            .env_remove("GIT_CONFIG_COUNT")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_TERMINAL_PROMPT", "0")
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let val = String::from_utf8(out.stdout).ok()?.trim().to_owned();
        (!val.is_empty() && val.len() <= 256 && !val.chars().any(char::is_control)).then_some(val)
    };
    let name = read_cfg("user.name")?;
    let email = read_cfg("user.email")?;
    if is_nonstandard_git_identity(&name, &email) {
        return None;
    }
    Some((name, email))
}

fn harvest_author_identity() -> (String, String) {
    verified_host_git_identity().unwrap_or_else(|| {
        (
            DEFAULT_HARVEST_AUTHOR_NAME.to_owned(),
            DEFAULT_HARVEST_AUTHOR_EMAIL.to_owned(),
        )
    })
}

fn is_ai_attribution_line(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    for prefix in [
        "co-authored-by:",
        "generated-by:",
        "assisted-by:",
        "ai-assisted:",
        "made-with:",
    ] {
        if lower.starts_with(prefix) {
            return true;
        }
    }
    if lower.starts_with("signed-off-by:")
        && [
            "[bot]",
            "claude",
            "codex",
            "devin",
            "cursor",
            "copilot",
            "gemini",
            "anthropic",
            "openai",
            "cognition",
            "sandbox@meshrix.local",
        ]
        .iter()
        .any(|needle| lower.contains(needle))
    {
        return true;
    }
    // Common AI footer banners (e.g. "🤖 Generated with [Claude Code](...)",
    // "Generated with Devin", "Generated by Codex").
    let stripped_emoji = lower
        .trim_start_matches(|c: char| !c.is_ascii_alphanumeric())
        .trim_start();
    stripped_emoji.starts_with("generated with ")
        || stripped_emoji.starts_with("generated by ")
        || stripped_emoji.starts_with("assisted by ")
}

/// Strip AI attribution trailers and banners from a commit message while
/// preserving all engineering content and formatting.
pub fn sanitize_commit_message(message: &str) -> String {
    let kept: Vec<&str> = message
        .lines()
        .filter(|line| !is_ai_attribution_line(line))
        .collect();
    let mut end = kept.len();
    while end > 0 && kept[end - 1].trim().is_empty() {
        end -= 1;
    }
    let joined = kept[..end].join("\n");
    if joined.trim().is_empty() {
        "chore: apply task changes\n".to_owned()
    } else {
        format!("{joined}\n")
    }
}

fn is_nonstandard_git_identity(name: &str, email: &str) -> bool {
    let name_trimmed = name.trim();
    let email_trimmed = email.trim();
    let name_lower = name_trimmed.to_ascii_lowercase();
    let email_lower = email_trimmed.to_ascii_lowercase();

    if name_trimmed.is_empty()
        || email_trimmed.is_empty()
        || name_trimmed.chars().any(char::is_control)
        || email_trimmed
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
    {
        return true;
    }

    let Some((local, domain)) = email_lower.split_once('@') else {
        return true;
    };
    if local.is_empty()
        || domain.is_empty()
        || domain.contains('@')
        || !domain.contains('.')
        || domain == "localhost"
        || domain.ends_with(".local")
        || domain.ends_with(".localdomain")
        || domain.ends_with(".internal")
    {
        return true;
    }

    const AGENT_NAME_PATTERNS: &[&str] = &[
        "[bot]",
        "meshrix sandbox",
        "claude",
        "codex",
        "chatgpt",
        "cursoragent",
        "cursor agent",
        "devin",
        "commandcode",
        "command code",
        "copilot",
        "gemini cli",
        "gemini code assist",
        "gemini-cli",
        "amazon q",
        "cline",
        "antigravity",
        "openai",
        "anthropic",
    ];
    if AGENT_NAME_PATTERNS
        .iter()
        .any(|needle| name_lower.contains(needle))
        || name_lower
            .split(|c: char| !c.is_ascii_alphanumeric())
            .any(|tok| tok == "agent")
    {
        return true;
    }

    const AGENT_EMAIL_PATTERNS: &[&str] = &[
        "[bot]",
        "noreply@anthropic.com",
        "cursoragent@cursor.com",
        "devin-ai-integration",
        "codex@users.noreply.github.com",
        "chatgpt-codex-connector",
        "commandcodebot@",
        "copilot@users.noreply.github.com",
        "copilot@github.com",
        "gemini-cli@",
        "gemini-code-assist@",
        "gemini@google.com",
        "jules@google.com",
        "q-developer@amazon.com",
        "amazonq@amazon.com",
        "amazon-q@amazon.com",
        "sandbox@meshrix.local",
        "cognition.ai",
    ];
    AGENT_EMAIL_PATTERNS
        .iter()
        .any(|needle| email_lower.contains(needle))
        || local
            .split(|c: char| !c.is_ascii_alphanumeric())
            .any(|tok| tok == "agent")
}

/// Automatically sanitize local unpushed commits in `base_sha..HEAD`:
/// strips AI attribution trailers (`Co-authored-by:`, `Generated-by:`,
/// `Assisted-by:`, `Generated with ...`) and normalizes non-standard or
/// agent/bot author & committer headers using pure `local_git commit-tree`
/// without mutating the working tree or touching `base_sha`.
///
/// Returns `Some(state)` (unchanged if already clean, or refreshed with the
/// rewritten tip SHA when commits were sanitized).
pub fn sanitize_unpushed_commits(
    work_dir: &Path,
    header: Option<&DispatchRepoHeader>,
) -> Option<ScratchRepoState> {
    let replacement = verified_host_git_identity();
    sanitize_unpushed_commits_with_identity(work_dir, header, replacement.as_ref())
}

pub(crate) fn sanitize_unpushed_commits_with_identity(
    work_dir: &Path,
    header: Option<&DispatchRepoHeader>,
    replacement_identity: Option<&(String, String)>,
) -> Option<ScratchRepoState> {
    let state = inspect_scratch_repo_for_header(work_dir, header)?;
    if state.dirty
        || state.branch.is_empty()
        || is_protected_branch(&state.branch)
        || state.default_branch.as_deref() == Some(state.branch.as_str())
    {
        return Some(state);
    }
    if let Some(hdr) = header {
        if !matches_resource(&state, hdr) {
            return Some(state);
        }
    }
    let Some(base_sha) = state.base_sha.as_deref() else {
        return Some(state);
    };
    if base_sha == state.commit_sha {
        return Some(state);
    }

    let repo_dir = &state.repo_dir;
    if !standalone_scratch_repo(repo_dir) {
        return Some(state);
    }

    let range = format!("{base_sha}..HEAD");
    let list_raw = git_trim(repo_dir, &["rev-list", "--reverse", &range])?;
    let commits: Vec<&str> = list_raw
        .lines()
        .map(str::trim)
        .filter(|l| valid_commit_id(l))
        .collect();
    if commits.is_empty() {
        return Some(state);
    }

    // Only rewrite linear unpushed histories (skip merge commits conservatively).
    for sha in &commits {
        let parents = git_trim(repo_dir, &["rev-list", "--parents", "-n", "1", sha])?;
        if parents.split_whitespace().count() != 2 {
            return Some(state);
        }
    }

    struct CommitPlan {
        tree_sha: String,
        author_name: String,
        author_email: String,
        author_date: String,
        committer_name: String,
        committer_email: String,
        committer_date: String,
        message: String,
    }

    let mut needs_rewrite = false;
    let mut plans = Vec::with_capacity(commits.len());
    for sha in &commits {
        let tree_sha = git_trim(
            repo_dir,
            &["rev-parse", "--verify", &format!("{sha}^{{tree}}")],
        )?;
        let author_name = git_trim(repo_dir, &["show", "-s", "--format=%an", sha])?;
        let author_email = git_trim(repo_dir, &["show", "-s", "--format=%ae", sha])?;
        let author_date = git_trim(repo_dir, &["show", "-s", "--format=%aI", sha])?;
        let committer_name = git_trim(repo_dir, &["show", "-s", "--format=%cn", sha])?;
        let committer_email = git_trim(repo_dir, &["show", "-s", "--format=%ce", sha])?;
        let committer_date = git_trim(repo_dir, &["show", "-s", "--format=%cI", sha])?;
        let raw_msg_out = local_git()
            .env("GIT_CEILING_DIRECTORIES", repo_dir.parent()?)
            .arg("-C")
            .arg(repo_dir)
            .args(["show", "-s", "--format=%B", sha])
            .output()
            .ok()?;
        if !raw_msg_out.status.success() {
            return Some(state);
        }
        let raw_msg = String::from_utf8(raw_msg_out.stdout).ok()?;
        let clean_msg = sanitize_commit_message(&raw_msg);
        if clean_msg.trim_end() != raw_msg.trim_end() {
            needs_rewrite = true;
        }

        let (final_an, final_ae) = if is_nonstandard_git_identity(&author_name, &author_email) {
            if let Some((rn, re)) = replacement_identity {
                needs_rewrite = true;
                (rn.clone(), re.clone())
            } else {
                (author_name, author_email)
            }
        } else {
            (author_name, author_email)
        };
        let (final_cn, final_ce) = if is_nonstandard_git_identity(&committer_name, &committer_email)
        {
            if let Some((rn, re)) = replacement_identity {
                needs_rewrite = true;
                (rn.clone(), re.clone())
            } else {
                (committer_name, committer_email)
            }
        } else {
            (committer_name, committer_email)
        };

        plans.push(CommitPlan {
            tree_sha,
            author_name: final_an,
            author_email: final_ae,
            author_date,
            committer_name: final_cn,
            committer_email: final_ce,
            committer_date,
            message: clean_msg,
        });
    }

    if !needs_rewrite {
        return Some(state);
    }

    let original_tree = state.tree_sha.clone();
    let mut parent = base_sha.to_owned();
    for plan in plans {
        let mut child = local_git()
            .env("GIT_CEILING_DIRECTORIES", repo_dir.parent()?)
            .env("GIT_AUTHOR_NAME", &plan.author_name)
            .env("GIT_AUTHOR_EMAIL", &plan.author_email)
            .env("GIT_AUTHOR_DATE", &plan.author_date)
            .env("GIT_COMMITTER_NAME", &plan.committer_name)
            .env("GIT_COMMITTER_EMAIL", &plan.committer_email)
            .env("GIT_COMMITTER_DATE", &plan.committer_date)
            .arg("-C")
            .arg(repo_dir)
            .args([
                "-c",
                "commit.gpgsign=false",
                "commit-tree",
                &plan.tree_sha,
                "-p",
                &parent,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        {
            use std::io::Write as _;
            let mut stdin = child.stdin.take()?;
            stdin.write_all(plan.message.as_bytes()).ok()?;
        }
        let out = child.wait_with_output().ok()?;
        if !out.status.success() {
            return Some(state);
        }
        let new_sha = String::from_utf8(out.stdout).ok()?.trim().to_owned();
        if !valid_commit_id(&new_sha) {
            return Some(state);
        }
        parent = new_sha;
    }

    // Verify byte-identical tree before updating the branch ref.
    let new_tree = git_trim(
        repo_dir,
        &["rev-parse", "--verify", &format!("{parent}^{{tree}}")],
    )?;
    if original_tree
        .as_deref()
        .is_some_and(|orig| orig != new_tree)
    {
        return Some(state);
    }

    let branch_ref = format!("refs/heads/{}", state.branch);
    let updated = local_git()
        .env("GIT_CEILING_DIRECTORIES", repo_dir.parent()?)
        .arg("-C")
        .arg(repo_dir)
        .args(["update-ref", &branch_ref, &parent, &state.commit_sha])
        .status()
        .ok()?
        .success();
    if !updated {
        return Some(state);
    }

    inspect_scratch_repo_for_header(work_dir, header)
}

/// Automatically stage and commit safe uncommitted worktree edits left behind
/// when a Worker finishes with `stopReason == "end_turn"`.
///
/// Fails closed (returns `None` so publication rejects with
/// `publication_dirty_tree`) if the repository is not standalone, is detached
/// or on a protected branch, mismatches `header`, or contains any escaping
/// symlink, protected self-escalation path (`.git/hooks`, `.git/config`,
/// `.codex`, `.claude`, `.env*`, etc.), or nested `.git`/submodule escape.
pub fn harvest_dirty_scratch_repo(
    work_dir: &Path,
    header: Option<&DispatchRepoHeader>,
) -> Option<ScratchRepoState> {
    harvest_dirty_scratch_repo_with_reason(work_dir, header).ok()
}

pub(super) fn harvest_dirty_scratch_repo_with_reason(
    work_dir: &Path,
    header: Option<&DispatchRepoHeader>,
) -> std::result::Result<ScratchRepoState, String> {
    let state = inspect_scratch_repo_for_header(work_dir, header).ok_or_else(|| {
        "auto-harvest skipped: scratch repository could not be verified".to_owned()
    })?;
    if !state.dirty {
        return Ok(state);
    }
    if state.branch.is_empty() {
        return Err("auto-harvest refused: HEAD is detached".to_owned());
    }
    if is_protected_branch(&state.branch)
        || state.default_branch.as_deref() == Some(state.branch.as_str())
    {
        return Err(format!(
            "auto-harvest refused: protected branch {}",
            state.branch
        ));
    }
    if let Some(hdr) = header {
        if !matches_resource(&state, hdr) {
            return Err(
                "auto-harvest refused: checkout does not match signed Git resource".to_owned(),
            );
        }
    }
    let repo_dir = &state.repo_dir;
    if !standalone_scratch_repo(repo_dir) {
        return Err("auto-harvest refused: repository is not standalone".to_owned());
    }
    if index_has_gitlink(repo_dir) {
        return Err("auto-harvest refused: index contains gitlink/submodule entry".to_owned());
    }
    let canonical_repo = std::fs::canonicalize(repo_dir)
        .map_err(|_| "auto-harvest failed: could not canonicalize repository path".to_owned())?;

    let status_out = local_git()
        .env(
            "GIT_CEILING_DIRECTORIES",
            repo_dir
                .parent()
                .ok_or_else(|| "auto-harvest failed: missing repo parent".to_owned())?,
        )
        .arg("-C")
        .arg(repo_dir)
        .args(["status", "--porcelain=v1", "-z", "--untracked-files=all"])
        .output()
        .map_err(|_| "auto-harvest failed: could not inspect git status".to_owned())?;
    if !status_out.status.success() {
        return Err("auto-harvest failed: git status exited nonzero".to_owned());
    }

    let mut entries = status_out.stdout.split(|b| *b == 0).peekable();
    let mut junk_to_unlink: Vec<PathBuf> = Vec::new();
    let safe_label = |rel: &str| -> String {
        let first = rel
            .trim_start_matches("./")
            .split('/')
            .next()
            .unwrap_or("entry");
        first
            .chars()
            .filter(|c| !c.is_control() && !c.is_whitespace())
            .take(64)
            .collect()
    };
    while let Some(raw) = entries.next() {
        if raw.is_empty() {
            continue;
        }
        let line = std::str::from_utf8(raw)
            .map_err(|_| "auto-harvest refused: non-UTF-8 status path".to_owned())?;
        if line.len() < 4 {
            return Err("auto-harvest refused: malformed git status entry".to_owned());
        }
        let status_code = &line[..2];
        let rel = &line[3..];
        let is_rename_or_copy = status_code.as_bytes()[0] == b'R'
            || status_code.as_bytes()[0] == b'C'
            || status_code.as_bytes()[1] == b'R'
            || status_code.as_bytes()[1] == b'C';
        let orig_rel = if is_rename_or_copy {
            let orig_raw = entries
                .next()
                .ok_or_else(|| "auto-harvest refused: truncated rename entry".to_owned())?;
            Some(
                std::str::from_utf8(orig_raw)
                    .map_err(|_| "auto-harvest refused: non-UTF-8 rename path".to_owned())?,
            )
        } else {
            None
        };

        if is_protected_harvest_path(rel) || orig_rel.is_some_and(is_protected_harvest_path) {
            return Err(format!(
                "auto-harvest refused: protected path {}",
                safe_label(rel)
            ));
        }

        let full_path = canonical_repo.join(rel);
        // Check ancestor components within repo for symlink escapes.
        let mut cursor = canonical_repo.clone();
        let rel_path = Path::new(rel);
        let components: Vec<_> = rel_path.components().collect();
        for (i, comp) in components.iter().enumerate() {
            let std::path::Component::Normal(part) = comp else {
                return Err(format!(
                    "auto-harvest refused: unsafe path component in {}",
                    safe_label(rel)
                ));
            };
            cursor.push(part);
            if i + 1 < components.len() {
                if let Ok(meta) = std::fs::symlink_metadata(&cursor) {
                    if meta.file_type().is_symlink() {
                        return Err(format!(
                            "auto-harvest refused: symlink ancestor in {}",
                            safe_label(rel)
                        ));
                    }
                }
            }
        }

        if let Ok(meta) = std::fs::symlink_metadata(&full_path) {
            if meta.file_type().is_symlink() {
                if !symlink_stays_within_repo(&canonical_repo, &full_path) {
                    return Err(format!(
                        "auto-harvest refused: escaping symlink {}",
                        safe_label(rel)
                    ));
                }
            } else if meta.is_dir() {
                if contains_nested_git_dir(&full_path) {
                    return Err(format!(
                        "auto-harvest refused: nested .git repository in {}",
                        safe_label(rel)
                    ));
                }
            } else if status_code == "??" && is_ignorable_untracked_junk(rel, &full_path) {
                junk_to_unlink.push(full_path);
                continue;
            } else {
                // Untracked files inside a nested `.git` checkout are reported
                // individually by `--untracked-files=all`; surface the top dir.
                if status_code == "??" {
                    if let Some(first_comp) = rel.trim_start_matches("./").split('/').next() {
                        if first_comp != rel
                            && contains_nested_git_dir(&canonical_repo.join(first_comp))
                        {
                            return Err(format!(
                                "auto-harvest refused: nested .git repository in {}",
                                safe_label(rel)
                            ));
                        }
                    }
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::FileTypeExt;
                    let ft = meta.file_type();
                    if ft.is_socket() || ft.is_fifo() || ft.is_char_device() || ft.is_block_device()
                    {
                        if status_code == "??" {
                            junk_to_unlink.push(full_path);
                            continue;
                        }
                        return Err(format!(
                            "auto-harvest refused: special file {}",
                            safe_label(rel)
                        ));
                    }
                }
            }
        }
    }

    for junk in junk_to_unlink {
        if let Err(err) = std::fs::remove_file(&junk) {
            tracing::debug!(path = %junk.display(), %err, "failed removing junk file during harvest");
        }
    }

    let add_out = local_git()
        .env(
            "GIT_CEILING_DIRECTORIES",
            repo_dir
                .parent()
                .ok_or_else(|| "auto-harvest failed: missing repo parent".to_owned())?,
        )
        .arg("-C")
        .arg(repo_dir)
        .args(["add", "-A", "--", ".", ":!**/.DS_Store"])
        .output()
        .map_err(|_| "auto-harvest failed: could not execute git add".to_owned())?;
    if !add_out.status.success() {
        return Err("auto-harvest failed: git add exited nonzero".to_owned());
    }

    if index_has_gitlink(repo_dir) {
        if let Err(err) = local_git()
            .arg("-C")
            .arg(repo_dir)
            .args(["reset", "-q"])
            .output()
        {
            tracing::debug!(%err, "failed resetting staged gitlink entry");
        }
        return Err("auto-harvest refused: staged gitlink/submodule entry".to_owned());
    }

    let has_staged = !local_git()
        .env(
            "GIT_CEILING_DIRECTORIES",
            repo_dir
                .parent()
                .ok_or_else(|| "auto-harvest failed: missing repo parent".to_owned())?,
        )
        .arg("-C")
        .arg(repo_dir)
        .args(["diff", "--cached", "--quiet"])
        .status()
        .map_err(|_| "auto-harvest failed: could not inspect staged diff".to_owned())?
        .success();

    if has_staged {
        let (author_name, author_email) = harvest_author_identity();
        let commit_out = local_git()
            .env(
                "GIT_CEILING_DIRECTORIES",
                repo_dir
                    .parent()
                    .ok_or_else(|| "auto-harvest failed: missing repo parent".to_owned())?,
            )
            .env("GIT_AUTHOR_NAME", &author_name)
            .env("GIT_AUTHOR_EMAIL", &author_email)
            .env("GIT_COMMITTER_NAME", &author_name)
            .env("GIT_COMMITTER_EMAIL", &author_email)
            .arg("-C")
            .arg(repo_dir)
            .args([
                "-c",
                "commit.gpgsign=false",
                "commit",
                "-q",
                "--no-verify",
                "-m",
                HARVEST_COMMIT_MESSAGE,
            ])
            .output()
            .map_err(|_| "auto-harvest failed: could not execute git commit".to_owned())?;
        if !commit_out.status.success() {
            return Err("auto-harvest failed: git commit exited nonzero".to_owned());
        }
    }

    let refreshed = inspect_scratch_repo_for_header(work_dir, header)
        .ok_or_else(|| "auto-harvest failed: could not re-inspect scratch repository".to_owned())?;
    if refreshed.dirty {
        Err("auto-harvest incomplete: repository still has uncommitted changes".to_owned())
    } else {
        Ok(refreshed)
    }
}

fn is_candidate_realign_branch(branch: &str) -> bool {
    (branch.starts_with("cand/plan_") || branch.starts_with("cand/task_"))
        && valid_git_branch_name(branch)
        && !is_protected_branch(branch)
}

fn origin_matches_header(repo_dir: &Path, header: &DispatchRepoHeader) -> bool {
    let expected = Some(header.repo_url.as_str());
    git_trim(repo_dir, &["remote", "get-url", "--all", "origin"]).as_deref() == expected
        && git_trim(
            repo_dir,
            &["remote", "get-url", "--push", "--all", "origin"],
        )
        .as_deref()
            == expected
}

/// Auto-realign a disposable scratch repository onto the expected managed
/// candidate branch (`cand/plan_*` or `cand/task_*`) when an Agent switched
/// local branches (e.g. `main` or `fix/...`) or detached `HEAD` while coding:
///
/// - Case (a): `target_base` is an ancestor of `HEAD` → re-point
///   `<target_branch>` to `HEAD` (`git checkout -q -B <target_branch>`),
///   preserving uncommitted edits if any.
/// - Case (b): `HEAD` diverged from `target_base` (e.g. Agent branched from
///   `main` while `cand/plan_*` already carried prior plan commits) and tree is
///   clean → detach and run a non-interactive
///   `git rebase --onto <target_base> <merge_base> HEAD`, then point
///   `<target_branch>` to the rebased `HEAD`. On any conflict, runs
///   `git rebase --abort` and restores the original `HEAD` untouched so
///   `publication_target_mismatch` reports accurately.
pub fn realign_scratch_branch(
    work_dir: &Path,
    header: &DispatchRepoHeader,
) -> Option<ScratchRepoState> {
    realign_scratch_branch_with_reason(work_dir, header).0
}

pub(super) fn realign_scratch_branch_with_reason(
    work_dir: &Path,
    header: &DispatchRepoHeader,
) -> (Option<ScratchRepoState>, Option<String>) {
    let Some(state) = inspect_scratch_repo_for_header(work_dir, Some(header)) else {
        return (
            None,
            Some("scratch repository could not be verified".to_owned()),
        );
    };
    let target_branch = &header.plan_branch;
    if !is_candidate_realign_branch(target_branch) || state.branch == *target_branch {
        return (Some(state), None);
    }

    let repo_dir = &state.repo_dir;
    if !standalone_scratch_repo(repo_dir) {
        return (Some(state), Some("repository is not standalone".to_owned()));
    }
    if !origin_matches_header(repo_dir, header) {
        return (
            Some(state),
            Some("origin remote URL does not match signed Git resource".to_owned()),
        );
    }

    let target_base = if let Some(base) = header.base_commit.as_deref() {
        if !valid_commit_id(base)
            || git_trim(repo_dir, &["cat-file", "-t", base]).as_deref() != Some("commit")
        {
            return (
                Some(state),
                Some("signed baseCommit is missing from scratch repository".to_owned()),
            );
        }
        base.to_owned()
    } else if let Some(remote_tip) = git_trim(
        repo_dir,
        &[
            "rev-parse",
            "--verify",
            "--quiet",
            &format!("refs/remotes/origin/{target_branch}^{{commit}}"),
        ],
    )
    .filter(|sha| valid_commit_id(sha))
    {
        remote_tip
    } else if let Some(base) = state.base_sha.as_deref() {
        base.to_owned()
    } else if let Some(def) = state.default_branch.as_deref() {
        match git_trim(
            repo_dir,
            &[
                "rev-parse",
                "--verify",
                "--quiet",
                &format!("refs/remotes/origin/{def}^{{commit}}"),
            ],
        )
        .filter(|sha| valid_commit_id(sha))
        {
            Some(sha) => sha,
            None => {
                let reason = format!("origin/{def} ref is unavailable");
                return (Some(state), Some(reason));
            }
        }
    } else {
        return (
            Some(state),
            Some("no base commit available to realign candidate branch".to_owned()),
        );
    };

    // Case (a): target_base is an ancestor of HEAD (and either HEAD advanced or
    // the tree has dirty edits ready to harvest onto target_branch).
    let base_is_ancestor = git_trim(
        repo_dir,
        &["merge-base", "--is-ancestor", &target_base, "HEAD"],
    )
    .is_some();
    if base_is_ancestor {
        if state.commit_sha == target_base && !state.dirty {
            return (Some(state), None);
        }
        let ok = repo_dir
            .parent()
            .and_then(|parent| {
                local_git()
                    .env("GIT_CEILING_DIRECTORIES", parent)
                    .arg("-C")
                    .arg(repo_dir)
                    .args(["checkout", "-q", "-B", target_branch])
                    .status()
                    .ok()
            })
            .is_some_and(|s| s.success());
        if !ok {
            return (
                Some(state),
                Some(format!(
                    "failed to checkout candidate branch {target_branch}"
                )),
            );
        }
        return (
            inspect_scratch_repo_for_header(work_dir, Some(header)),
            None,
        );
    }

    // Case (b): HEAD diverged from target_base (e.g. Agent checked out `main`
    // while `cand/plan_*` already had prior plan commits). Only rebase a clean
    // working tree with real new commits above `merge_base`.
    if state.dirty {
        let reason = format!(
            "branch {} diverged from {target_branch} with uncommitted changes",
            state.branch
        );
        return (Some(state), Some(reason));
    }
    let Some(merge_base) = git_trim(repo_dir, &["merge-base", &target_base, "HEAD"])
        .filter(|sha| valid_commit_id(sha))
    else {
        let reason = format!(
            "branch {} shares no merge-base with {target_branch}",
            state.branch
        );
        return (Some(state), Some(reason));
    };
    if merge_base == state.commit_sha {
        // Agent is strictly behind target_base with zero new commits.
        let reason = format!(
            "branch {} is behind {target_branch} with no new commits",
            state.branch
        );
        return (Some(state), Some(reason));
    }

    let orig_branch = state.branch.clone();
    let orig_head = state.commit_sha.clone();

    let restore_original = |repo_dir: &Path| {
        if !orig_branch.is_empty() {
            if let Err(err) = local_git()
                .arg("-C")
                .arg(repo_dir)
                .args(["checkout", "-q", &orig_branch])
                .status()
            {
                tracing::debug!(%err, branch = %orig_branch, "failed restoring original branch");
            }
        } else {
            if let Err(err) = local_git()
                .arg("-C")
                .arg(repo_dir)
                .args(["checkout", "-q", "--detach", &orig_head])
                .status()
            {
                tracing::debug!(%err, head = %orig_head, "failed restoring original detached HEAD");
            }
        }
    };

    // Detach before rebasing so we never rewrite local `main` or other refs.
    let detached = repo_dir
        .parent()
        .and_then(|parent| {
            local_git()
                .env("GIT_CEILING_DIRECTORIES", parent)
                .arg("-C")
                .arg(repo_dir)
                .args(["checkout", "-q", "--detach", &orig_head])
                .status()
                .ok()
        })
        .is_some_and(|s| s.success());
    if !detached {
        return (
            Some(state),
            Some("failed to detach HEAD before branch realignment rebase".to_owned()),
        );
    }

    let (committer_name, committer_email) = harvest_author_identity();
    let rebase_ok = repo_dir
        .parent()
        .and_then(|parent| {
            local_git()
                .env("GIT_CEILING_DIRECTORIES", parent)
                .env("GIT_EDITOR", "true")
                .env("GIT_SEQUENCE_EDITOR", "true")
                .env("GIT_COMMITTER_NAME", &committer_name)
                .env("GIT_COMMITTER_EMAIL", &committer_email)
                .arg("-C")
                .arg(repo_dir)
                .args([
                    "-c",
                    "commit.gpgsign=false",
                    "-c",
                    "rerere.enabled=false",
                    "rebase",
                    "-q",
                    "--empty=drop",
                    "--onto",
                    &target_base,
                    &merge_base,
                    "HEAD",
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .ok()
        })
        .is_some_and(|s| s.success());

    if !rebase_ok {
        if let Err(err) = local_git()
            .arg("-C")
            .arg(repo_dir)
            .args(["rebase", "--abort"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
        {
            tracing::debug!(%err, "failed aborting conflicted rebase");
        }
        restore_original(repo_dir);
        return (
            inspect_scratch_repo_for_header(work_dir, Some(header)),
            Some(format!(
                "rebase conflict realigning {} onto origin/{target_branch}",
                if orig_branch.is_empty() {
                    "detached HEAD"
                } else {
                    orig_branch.as_str()
                }
            )),
        );
    }

    let rebased_head = match git_trim(repo_dir, &["rev-parse", "--verify", "HEAD^{commit}"])
        .filter(|sha| valid_commit_id(sha))
    {
        Some(sha)
            if sha != target_base
                && git_trim(
                    repo_dir,
                    &["merge-base", "--is-ancestor", &target_base, &sha],
                )
                .is_some() =>
        {
            sha
        }
        _ => {
            restore_original(repo_dir);
            return (
                inspect_scratch_repo_for_header(work_dir, Some(header)),
                Some(format!(
                    "rebased branch did not advance beyond {target_branch}"
                )),
            );
        }
    };

    let checked_out = repo_dir
        .parent()
        .and_then(|parent| {
            local_git()
                .env("GIT_CEILING_DIRECTORIES", parent)
                .arg("-C")
                .arg(repo_dir)
                .args(["checkout", "-q", "-B", target_branch, &rebased_head])
                .status()
                .ok()
        })
        .is_some_and(|s| s.success());
    if !checked_out {
        restore_original(repo_dir);
        return (
            inspect_scratch_repo_for_header(work_dir, Some(header)),
            Some(format!("failed to update {target_branch} to rebased HEAD")),
        );
    }

    (
        inspect_scratch_repo_for_header(work_dir, Some(header)),
        None,
    )
}

pub(super) fn matches_resource(repo: &ScratchRepoState, header: &DispatchRepoHeader) -> bool {
    let origin = Some(header.repo_url.as_str());
    repo.branch == header.plan_branch
        && git_trim(&repo.repo_dir, &["remote", "get-url", "--all", "origin"]).as_deref() == origin
        && git_trim(
            &repo.repo_dir,
            &["remote", "get-url", "--push", "--all", "origin"],
        )
        .as_deref()
            == origin
        && header.base_commit.as_deref().is_none_or(|base| {
            valid_commit_id(base)
                && git_trim(&repo.repo_dir, &["cat-file", "-t", base]).as_deref() == Some("commit")
                && git_trim(
                    &repo.repo_dir,
                    &["merge-base", "--is-ancestor", base, &repo.commit_sha],
                )
                .is_some()
        })
}

pub(super) fn failed(
    repo: &ScratchRepoState,
    code: &str,
    detail: impl Into<String>,
) -> PublicationOutcome {
    PublicationOutcome {
        status: "failed".to_owned(),
        base_branch: repo.default_branch.clone(),
        base_sha: repo.base_sha.clone(),
        tree_sha: repo.tree_sha.clone(),
        commit_sha: repo.commit_sha.clone(),
        published_sha: None,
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
        tree_sha: repo.tree_sha.clone(),
        commit_sha: repo.commit_sha.clone(),
        published_sha: None,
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
    if settings.health_check_interval_secs == Some(0) {
        return Err("publication healthCheckIntervalSecs must be positive when specified");
    }
    if settings.max_stall_strikes == Some(0) {
        return Err("publication maxStallStrikes must be positive when specified");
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
    base_sha: Option<String>,
    tree_sha: Option<String>,
    commit_sha: Option<String>,
    #[serde(default, deserialize_with = "explicit_published_sha")]
    published_sha: Option<String>,
    pr_number: Option<u64>,
    pr_url: Option<String>,
    error_code: Option<String>,
    detail: Option<String>,
}

// Explicit null is malformed evidence, not an omitted pre-write claim.
fn explicit_published_sha<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<String>, D::Error> {
    String::deserialize(deserializer).map(Some)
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
    let non_zero_commit = |sha: &str| {
        valid_commit_id(sha) && sha.bytes().any(|b| b != b'0') && !contains_credential(sha)
    };
    if reply
        .commit_sha
        .as_deref()
        .is_some_and(|sha| !non_zero_commit(sha))
        || reply
            .base_sha
            .as_deref()
            .is_some_and(|sha| !non_zero_commit(sha))
        || reply
            .tree_sha
            .as_deref()
            .is_some_and(|sha| !non_zero_commit(sha))
        || reply
            .published_sha
            .as_deref()
            .is_some_and(|sha| !non_zero_commit(sha))
    {
        return invalid();
    }
    let detail = reply.detail.filter(|value| !contains_credential(value));
    match reply.status.as_str() {
        "published" if success => {
            if reply.error_code.is_some()
                || reply.published_sha.is_some()
                || reply.pr_number == Some(0)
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
                base_sha: reply.base_sha.or_else(|| repo.base_sha.clone()),
                tree_sha: reply.tree_sha.or_else(|| repo.tree_sha.clone()),
                commit_sha: reply.commit_sha.unwrap_or_else(|| repo.commit_sha.clone()),
                published_sha: None,
                branch: repo.branch.clone(),
                pr_number: reply.pr_number,
                pr_url: reply.pr_url,
                error_code: None,
                detail,
            }
        }
        "failed" => {
            if reply.pr_number.is_some() || reply.pr_url.is_some() {
                return invalid();
            }
            let mut outcome = command_failed();
            if let Some(code) = reply.error_code.filter(|value| {
                !contains_credential(value)
                    && !value.is_empty()
                    && value.len() <= 128
                    && value
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
            }) {
                // The child cannot attest to failures that only occur before its launch.
                if matches!(
                    code.as_str(),
                    "publication_not_applied" | "publication_audit_refused"
                ) || recovery_action(&code) == RecoveryAction::Reconcile
                {
                    outcome.error_code = Some(code);
                }
            }
            if detail.is_some() {
                outcome.detail = detail;
            }
            if let Some(sha) = reply.published_sha {
                if !matches!(
                    outcome.error_code.as_deref(),
                    Some("publication_pr_failed" | "publication_audit_refused")
                ) {
                    return invalid();
                }
                outcome.published_sha = Some(sha);
            }
            outcome
        }
        _ if !success => command_failed(),
        _ => invalid(),
    }
}

/// Configuration for the health-checked publisher liveness watchdog.
#[derive(Debug, Clone)]
pub(crate) struct WatchdogConfig {
    pub probe_interval: Duration,
    pub max_stall_strikes: u32,
    pub watch_host_dirs: bool,
    pub extra_watch_dirs: Vec<PathBuf>,
}

impl WatchdogConfig {
    pub(crate) fn from_settings(settings: &PublicationBridgeSettings) -> Self {
        Self {
            probe_interval: Duration::from_secs(settings.health_check_interval_secs()),
            max_stall_strikes: settings.max_stall_strikes(),
            watch_host_dirs: true,
            extra_watch_dirs: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct LivenessSnapshot {
    io_bytes: u64,
    descendant_pids: Vec<u32>,
    cumulative_cpu_centisecs: u64,
    activity_digest: u64,
}

impl LivenessSnapshot {
    fn advanced_from(&self, prev: &Self) -> bool {
        self.io_bytes > prev.io_bytes
            || self.cumulative_cpu_centisecs > prev.cumulative_cpu_centisecs
            || self.descendant_pids != prev.descendant_pids
            || self.activity_digest != prev.activity_digest
    }
}

fn parse_ps_cputime_centisecs(raw: &str) -> u64 {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return 0;
    }
    let (days, rest) = match trimmed.split_once('-') {
        Some((d, r)) => (d.parse::<u64>().unwrap_or(0), r),
        None => (0, trimmed),
    };
    let parts: Vec<&str> = rest.split(':').collect();
    let (hours, mins, secs_raw) = match parts.as_slice() {
        [m, s] => (0u64, m.parse::<u64>().unwrap_or(0), *s),
        [h, m, s] => (
            h.parse::<u64>().unwrap_or(0),
            m.parse::<u64>().unwrap_or(0),
            *s,
        ),
        _ => return 0,
    };
    let (secs, centis) = match secs_raw.split_once('.') {
        Some((s, frac)) => {
            let sec_val = s.parse::<u64>().unwrap_or(0);
            let frac_digits: String = frac.chars().take(2).collect();
            let frac_val = match frac_digits.len() {
                0 => 0,
                1 => frac_digits.parse::<u64>().unwrap_or(0) * 10,
                _ => frac_digits.parse::<u64>().unwrap_or(0),
            };
            (sec_val, frac_val)
        }
        None => (secs_raw.parse::<u64>().unwrap_or(0), 0),
    };
    let total_secs = days
        .saturating_mul(86_400)
        .saturating_add(hours.saturating_mul(3_600))
        .saturating_add(mins.saturating_mul(60))
        .saturating_add(secs);
    total_secs.saturating_mul(100).saturating_add(centis)
}

#[cfg(unix)]
fn sample_process_tree(root_pid: u32) -> (Vec<u32>, u64) {
    let Ok(out) = Command::new("ps")
        .args(["-Ao", "pid=,ppid=,pgid=,cputime="])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
    else {
        return (Vec::new(), 0);
    };
    if !out.status.success() {
        return (Vec::new(), 0);
    }
    let mut rows: Vec<(u32, u32, u32, u64)> = Vec::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let mut iter = line.split_whitespace();
        let (Some(p), Some(pp), Some(pg), Some(cpu)) =
            (iter.next(), iter.next(), iter.next(), iter.next())
        else {
            continue;
        };
        if let (Ok(pid), Ok(ppid), Ok(pgid)) =
            (p.parse::<u32>(), pp.parse::<u32>(), pg.parse::<u32>())
        {
            rows.push((pid, ppid, pgid, parse_ps_cputime_centisecs(cpu)));
        }
    }
    let mut visited = std::collections::BTreeSet::new();
    let mut queue = std::collections::VecDeque::new();
    visited.insert(root_pid);
    queue.push_back(root_pid);
    // Include any process sharing the publisher's process group.
    for &(pid, _, pgid, _) in &rows {
        if pgid == root_pid && visited.insert(pid) {
            queue.push_back(pid);
        }
    }
    while let Some(parent) = queue.pop_front() {
        for &(pid, ppid, _, _) in &rows {
            if ppid == parent && visited.insert(pid) {
                queue.push_back(pid);
            }
        }
    }
    let mut pids = Vec::with_capacity(visited.len());
    let mut total_cpu = 0u64;
    for &(pid, _, _, cpu) in &rows {
        if visited.contains(&pid) {
            pids.push(pid);
            total_cpu = total_cpu.saturating_add(cpu);
        }
    }
    pids.sort_unstable();
    (pids, total_cpu)
}

#[cfg(not(unix))]
fn sample_process_tree(_root_pid: u32) -> (Vec<u32>, u64) {
    (Vec::new(), 0)
}

#[cfg(unix)]
fn collect_descendant_pids_and_pgids(root_pid: u32) -> Vec<(u32, u32)> {
    let Ok(out) = Command::new("ps")
        .args(["-Ao", "pid=,ppid=,pgid="])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    let mut rows: Vec<(u32, u32, u32)> = Vec::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let mut iter = line.split_whitespace();
        let (Some(p), Some(pp), Some(pg)) = (iter.next(), iter.next(), iter.next()) else {
            continue;
        };
        if let (Ok(pid), Ok(ppid), Ok(pgid)) =
            (p.parse::<u32>(), pp.parse::<u32>(), pg.parse::<u32>())
        {
            rows.push((pid, ppid, pgid));
        }
    }
    let mut visited = std::collections::BTreeSet::new();
    let mut queue = std::collections::VecDeque::new();
    visited.insert(root_pid);
    queue.push_back(root_pid);
    for &(pid, _, pgid) in &rows {
        if pgid == root_pid && visited.insert(pid) {
            queue.push_back(pid);
        }
    }
    while let Some(parent) = queue.pop_front() {
        for &(pid, ppid, _) in &rows {
            if ppid == parent && visited.insert(pid) {
                queue.push_back(pid);
            }
        }
    }
    rows.into_iter()
        .filter(|(pid, _, _)| visited.contains(pid))
        .map(|(pid, _, pgid)| (pid, pgid))
        .collect()
}

#[cfg(unix)]
fn send_signal_to_tree(root_pid: u32, members: &[(u32, u32)], sig: libc::c_int) {
    use super::drain::peer_pid;

    // SAFETY: `getpgrp` is a thread-safe POSIX query taking no pointers.
    #[allow(unsafe_code)]
    let self_pgid = unsafe { libc::getpgrp() };
    // SAFETY: `getpid` is a thread-safe POSIX query taking no pointers.
    #[allow(unsafe_code)]
    let self_pid = unsafe { libc::getpid() };
    let mut pgids = std::collections::BTreeSet::new();
    if let Some(root) = peer_pid(root_pid) {
        pgids.insert(root);
    }
    for &(_, pgid) in members {
        if let Some(pg) = peer_pid(pgid) {
            let raw = pg;
            if raw != self_pgid {
                pgids.insert(raw);
            }
        }
    }
    for pg in pgids {
        // SAFETY: `pg` comes from `peer_pid: as_raw()` so `pg >= 2` and `-pg <= -2`,
        // targeting only that specific descendant process group (never `-1` broadcast).
        #[allow(unsafe_code)]
        let _ = unsafe { libc::kill(-pg, sig) };
    }
    for &(pid, _) in members {
        if let Some(p) = peer_pid(pid) {
            let raw = p;
            if raw != self_pid {
                // SAFETY: `raw` comes from `peer_pid: as_raw()` so `raw >= 2`,
                // targeting only that single descendant process.
                #[allow(unsafe_code)]
                let _ = unsafe { libc::kill(raw, sig) };
            }
        }
    }
}

async fn terminate_publisher_tree(child: &mut tokio::process::Child) {
    #[cfg(unix)]
    if let Some(root_pid) = child.id() {
        let initial =
            tokio::task::spawn_blocking(move || collect_descendant_pids_and_pgids(root_pid))
                .await
                .unwrap_or_default();
        send_signal_to_tree(root_pid, &initial, libc::SIGTERM);
        if tokio::time::timeout(Duration::from_millis(500), child.wait())
            .await
            .is_ok()
        {
            let leftover =
                tokio::task::spawn_blocking(move || collect_descendant_pids_and_pgids(root_pid))
                    .await
                    .unwrap_or_default();
            if !leftover.is_empty() {
                send_signal_to_tree(root_pid, &leftover, libc::SIGKILL);
            }
            return;
        }
        let leftover =
            tokio::task::spawn_blocking(move || collect_descendant_pids_and_pgids(root_pid))
                .await
                .unwrap_or_default();
        send_signal_to_tree(root_pid, &leftover, libc::SIGKILL);
    }
    if let Err(err) = child.kill().await {
        tracing::debug!(%err, "publisher kill returned error during termination");
    }
    if let Err(err) = child.wait().await {
        tracing::debug!(%err, "publisher wait returned error during termination");
    }
}

fn fnv1a_mix(hash: &mut u64, bytes: &[u8]) {
    for &b in bytes {
        *hash ^= u64::from(b);
        *hash = hash.wrapping_mul(0x0000_0100_0000_01B3);
    }
}

fn hash_file_metadata(hash: &mut u64, path: &Path, meta: &std::fs::Metadata) {
    fnv1a_mix(hash, path.to_string_lossy().as_bytes());
    fnv1a_mix(hash, &meta.len().to_le_bytes());
    if let Ok(modified) = meta.modified() {
        if let Ok(dur) = modified.duration_since(std::time::UNIX_EPOCH) {
            fnv1a_mix(hash, &dur.as_nanos().to_le_bytes());
        }
    }
}

fn scan_activity_dir_bounded(hash: &mut u64, dir: &Path, depth: usize, recent_window: Duration) {
    if depth == 0 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();
    let now = std::time::SystemTime::now();
    for path in paths.into_iter().take(128) {
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        let is_recent = meta
            .modified()
            .ok()
            .and_then(|m| now.duration_since(m).ok())
            .is_none_or(|age| age <= recent_window);
        if !is_recent {
            continue;
        }
        hash_file_metadata(hash, &path, &meta);
        if meta.is_dir() {
            scan_activity_dir_bounded(hash, &path, depth - 1, recent_window);
        }
    }
}

fn review_dir_pid(dir_name: &str) -> Option<u32> {
    let rest = dir_name.strip_prefix("review-")?;
    let pid_str = rest.split('-').next()?;
    pid_str.parse::<u32>().ok()
}

fn sample_activity_digest(
    watch_host_dirs: bool,
    descendant_pids: &[u32],
    extra_watch_dirs: &[PathBuf],
) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    let recent_window = Duration::from_secs(3600);

    for extra in extra_watch_dirs {
        scan_activity_dir_bounded(&mut hash, extra, 3, recent_window);
    }

    if watch_host_dirs && !descendant_pids.is_empty() {
        if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
            // Active Probator run directories (`~/.probator/profiles/*/*-runs/review-<pid>-*`)
            // strictly scoped to PIDs belonging to THIS publisher's descendant tree
            // so concurrent tasks never mask each other's stalls.
            let profiles = home.join(".probator/profiles");
            if let Ok(profile_entries) = std::fs::read_dir(&profiles) {
                let mut profile_dirs: Vec<PathBuf> =
                    profile_entries.flatten().map(|e| e.path()).collect();
                profile_dirs.sort();
                for profile_dir in profile_dirs {
                    let Ok(run_roots) = std::fs::read_dir(&profile_dir) else {
                        continue;
                    };
                    let mut run_root_paths: Vec<PathBuf> = run_roots
                        .flatten()
                        .map(|e| e.path())
                        .filter(|p| {
                            p.file_name()
                                .and_then(|n| n.to_str())
                                .is_some_and(|n| n.ends_with("-runs"))
                        })
                        .collect();
                    run_root_paths.sort();
                    for run_root in run_root_paths {
                        let Ok(reviews) = std::fs::read_dir(&run_root) else {
                            continue;
                        };
                        let mut review_paths: Vec<PathBuf> = reviews
                            .flatten()
                            .map(|e| e.path())
                            .filter(|p| {
                                p.file_name()
                                    .and_then(|n| n.to_str())
                                    .and_then(review_dir_pid)
                                    .is_some_and(|pid| descendant_pids.binary_search(&pid).is_ok())
                            })
                            .collect();
                        review_paths.sort();
                        for review_dir in review_paths {
                            let Ok(meta) = std::fs::symlink_metadata(&review_dir) else {
                                continue;
                            };
                            if meta.file_type().is_symlink() || !meta.is_dir() {
                                continue;
                            }
                            for rel in ["progress.jsonl", "report.json"] {
                                let p = review_dir.join(rel);
                                if let Ok(fmeta) = std::fs::symlink_metadata(&p) {
                                    hash_file_metadata(&mut hash, &p, &fmeta);
                                }
                            }
                            if let Ok(children) = std::fs::read_dir(&review_dir) {
                                let mut va_paths: Vec<PathBuf> = children
                                    .flatten()
                                    .map(|e| e.path())
                                    .filter(|p| {
                                        p.file_name()
                                            .and_then(|n| n.to_str())
                                            .is_some_and(|n| n.starts_with("va-data"))
                                    })
                                    .collect();
                                va_paths.sort();
                                for vp in va_paths {
                                    scan_activity_dir_bounded(&mut hash, &vp, 2, recent_window);
                                }
                            }
                        }
                    }
                }
            }

            // Active `release-engine` handoff temp directories (`~/.config/release-engine/tmp*`),
            // scanned only when the publisher has active child processes.
            if descendant_pids.len() > 1 {
                let re_dir = home.join(".config/release-engine");
                if let Ok(entries) = std::fs::read_dir(&re_dir) {
                    let mut tmp_paths: Vec<PathBuf> = entries
                        .flatten()
                        .map(|e| e.path())
                        .filter(|p| {
                            p.file_name()
                                .and_then(|n| n.to_str())
                                .is_some_and(|n| n.starts_with("tmp"))
                        })
                        .collect();
                    tmp_paths.sort();
                    for tmp in tmp_paths {
                        if let Ok(meta) = std::fs::symlink_metadata(&tmp) {
                            hash_file_metadata(&mut hash, &tmp, &meta);
                            if meta.is_dir() {
                                scan_activity_dir_bounded(&mut hash, &tmp, 2, recent_window);
                            }
                        }
                    }
                }
            }
        }
    }

    hash
}

async fn sample_liveness(
    root_pid: Option<u32>,
    stdout_bytes: &std::sync::Arc<std::sync::atomic::AtomicU64>,
    stderr_bytes: &std::sync::Arc<std::sync::atomic::AtomicU64>,
    watchdog: &WatchdogConfig,
) -> LivenessSnapshot {
    use std::sync::atomic::Ordering;
    let io_bytes = stdout_bytes
        .load(Ordering::Relaxed)
        .saturating_add(stderr_bytes.load(Ordering::Relaxed));
    let watch_host_dirs = watchdog.watch_host_dirs;
    let extra = watchdog.extra_watch_dirs.clone();
    let (descendant_pids, cumulative_cpu_centisecs, activity_digest) =
        tokio::task::spawn_blocking(move || {
            let (pids, cpu) = root_pid.map(sample_process_tree).unwrap_or_default();
            let digest = sample_activity_digest(watch_host_dirs, &pids, &extra);
            (pids, cpu, digest)
        })
        .await
        .unwrap_or_default();
    LivenessSnapshot {
        io_bytes,
        descendant_pids,
        cumulative_cpu_centisecs,
        activity_digest,
    }
}

/// Run the operator's publisher once, only for eligible local commits.
pub async fn publish_scratch_repo(
    settings: &PublicationBridgeSettings,
    repo: &ScratchRepoState,
    device_credential: Option<&str>,
) -> PublicationOutcome {
    let local = match defense::load_configured_policy(None, None) {
        Ok(local) => local,
        Err(_) => return failed(repo, "managed_defense_failed", "Invalid defense policy"),
    };
    publish_with_deadline(
        settings,
        &local.policy,
        repo,
        device_credential,
        || settings.timeout_secs,
        || false,
    )
    .await
}

pub(super) async fn publish_with_deadline(
    settings: &PublicationBridgeSettings,
    policy: &CommandDefensePolicy,
    repo: &ScratchRepoState,
    device_credential: Option<&str>,
    timeout_secs: impl FnOnce() -> Option<u64>,
    cancelled: impl Fn() -> bool,
) -> PublicationOutcome {
    publish_with_watchdog(
        settings,
        policy,
        repo,
        device_credential,
        timeout_secs,
        WatchdogConfig::from_settings(settings),
        cancelled,
    )
    .await
}

pub(crate) async fn publish_with_watchdog(
    settings: &PublicationBridgeSettings,
    policy: &CommandDefensePolicy,
    repo: &ScratchRepoState,
    device_credential: Option<&str>,
    timeout_secs: impl FnOnce() -> Option<u64>,
    watchdog: WatchdogConfig,
    cancelled: impl Fn() -> bool,
) -> PublicationOutcome {
    let cancelled_before_launch = || PublicationOutcome {
        status: "cancelled".into(),
        ..skipped(repo, "publication cancelled before launch")
    };
    if cancelled() {
        return cancelled_before_launch();
    }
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
    if defense::check_launch(policy, executable, &settings.args).is_err() {
        return failed(
            repo,
            "managed_task_quarantined",
            "Publisher rejected by local defense",
        );
    }
    let custody_credential = if let Some(reference) = &settings.credential_custody_ref {
        let Some(credential) = load_publication_credential(reference.clone()).await else {
            return failed(
                repo,
                "publication_auth_required",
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
    #[cfg(windows)]
    command.creation_flags(0x0800_0000);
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
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(unix)]
    command.process_group(0);
    if let Some(credential) = credential {
        command.env(settings.credential_env(), credential);
    }
    // Custody lookup can suspend. Recheck live cancellation after all
    // preparation, without abandoning an already launched publisher.
    let timeout_secs = timeout_secs();
    if cancelled() {
        return cancelled_before_launch();
    }
    let Ok(mut child) = command.spawn() else {
        return failed(
            repo,
            "publication_spawn_failed",
            "could not start publisher",
        );
    };

    let stdout_bytes = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    let stderr_bytes = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    let (Some(mut stdout_pipe), Some(mut stderr_pipe)) = (child.stdout.take(), child.stderr.take())
    else {
        return failed(
            repo,
            "publication_spawn_failed",
            "publisher stdio pipes were unavailable",
        );
    };

    let stdout_counter = std::sync::Arc::clone(&stdout_bytes);
    let stdout_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            match stdout_pipe.read(&mut chunk).await {
                Ok(0) => return Ok::<Option<Vec<u8>>, std::io::Error>(Some(buf)),
                Ok(n) => {
                    stdout_counter.fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
                    if (buf.len() + n) as u64 > MAX_REPLY_BYTES {
                        return Ok(None);
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }
                Err(e) => return Err(e),
            }
        }
    });

    // Drain stderr continuously so the child never blocks on a full pipe and
    // any stderr progress counts toward liveness without retaining stderr data.
    let stderr_counter = std::sync::Arc::clone(&stderr_bytes);
    let stderr_task = tokio::spawn(async move {
        let mut chunk = [0u8; 4096];
        while let Ok(n) = stderr_pipe.read(&mut chunk).await {
            if n == 0 {
                break;
            }
            stderr_counter.fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
        }
    });

    if let Some(seconds) = timeout_secs {
        // Explicit hard deadline configured by operator/test.
        let wait_result = tokio::time::timeout(Duration::from_secs(seconds), child.wait()).await;
        match wait_result {
            Ok(Ok(status)) => {
                stderr_task.abort();
                match stdout_task.await {
                    Ok(Ok(Some(stdout))) => decode_reply(
                        repo,
                        status.success(),
                        &stdout,
                        credential,
                        device_credential,
                    ),
                    Ok(Ok(None)) => failed(
                        repo,
                        "publication_invalid_result",
                        "publisher result exceeded the size limit",
                    ),
                    _ => failed(
                        repo,
                        "publication_command_failed",
                        "could not read publisher result",
                    ),
                }
            }
            Ok(Err(_)) => {
                stderr_task.abort();
                stdout_task.abort();
                failed(
                    repo,
                    "publication_command_failed",
                    "could not wait for publisher process",
                )
            }
            Err(_) => {
                terminate_publisher_tree(&mut child).await;
                stderr_task.abort();
                stdout_task.abort();
                failed(
                    repo,
                    "publication_timed_out",
                    "publisher exceeded its configured deadline",
                )
            }
        }
    } else {
        // Health-checked liveness watchdog: zero blind wall-clock timeout!
        let root_pid = child.id();
        let mut previous = sample_liveness(root_pid, &stdout_bytes, &stderr_bytes, &watchdog).await;
        let mut stall_strikes: u32 = 0;
        let probe_interval = watchdog.probe_interval.max(Duration::from_millis(10));
        let max_strikes = watchdog.max_stall_strikes.max(1);

        loop {
            tokio::select! {
                status = child.wait() => {
                    stderr_task.abort();
                    return match status {
                        Ok(exit) => match stdout_task.await {
                            Ok(Ok(Some(stdout))) => decode_reply(
                                repo,
                                exit.success(),
                                &stdout,
                                credential,
                                device_credential,
                            ),
                            Ok(Ok(None)) => failed(
                                repo,
                                "publication_invalid_result",
                                "publisher result exceeded the size limit",
                            ),
                            _ => failed(
                                repo,
                                "publication_command_failed",
                                "could not read publisher result",
                            ),
                        },
                        Err(_) => {
                            stdout_task.abort();
                            failed(
                                repo,
                                "publication_command_failed",
                                "could not wait for publisher process",
                            )
                        }
                    };
                }
                _ = tokio::time::sleep(probe_interval) => {
                    let current =
                        sample_liveness(root_pid, &stdout_bytes, &stderr_bytes, &watchdog).await;
                    if current.advanced_from(&previous) {
                        stall_strikes = 0;
                        previous = current;
                        continue;
                    }
                    stall_strikes += 1;
                    if stall_strikes >= max_strikes {
                        terminate_publisher_tree(&mut child).await;
                        stderr_task.abort();
                        // Check if any authoritative receipt (published / publishedSha) was
                        // already emitted to stdout before the publisher wedged.
                        if let Ok(Ok(Ok(Some(partial_stdout)))) =
                            tokio::time::timeout(Duration::from_millis(250), stdout_task).await
                        {
                            if !partial_stdout.is_empty() {
                                if let Ok(reply) = serde_json::from_slice::<PublisherReply>(&partial_stdout) {
                                    if reply.published_sha.is_some() || reply.status == "published" {
                                        return decode_reply(
                                            repo,
                                            reply.status == "published",
                                            &partial_stdout,
                                            credential,
                                            device_credential,
                                        );
                                    }
                                }
                            }
                        }
                        return failed(
                            repo,
                            "publication_stalled",
                            format!(
                                "publisher made no observable progress across {stall_strikes} consecutive health checks (interval_ms={}, io_bytes={}, descendants={}, cpu_cs={})",
                                probe_interval.as_millis(),
                                current.io_bytes,
                                current.descendant_pids.len(),
                                current.cumulative_cpu_centisecs
                            ),
                        );
                    }
                }
            }
        }
    }
}

/* --------------------- clean-commit recovery cache ---------------------- */

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DispatchRepoHeader {
    pub binding_id: String,
    pub generation: u64,
    pub repo_url: String,
    #[serde(rename = "branch")]
    pub plan_branch: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base_commit: Option<String>,
    pub task_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoverableCommitMeta {
    #[serde(flatten)]
    pub context: DispatchRepoHeader,
    pub default_branch: String,
    pub base_sha: String,
    pub commit_sha: String,
    pub last_error_code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error_detail: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_branch_sha: Option<String>,
    pub saved_at: String,
}

pub(super) fn context_key(header: &DispatchRepoHeader) -> String {
    // A branch can serve multiple bindings or generations, including concurrent retries.
    // Serialize field-by-field into a deterministic hasher rather than panicking via `.expect()`.
    let mut hasher = Sha256::new();
    match serde_json::to_vec(header) {
        Ok(key) => hasher.update(&key),
        Err(_) => {
            hasher.update(header.binding_id.as_bytes());
            hasher.update(b"\0");
            hasher.update(header.generation.to_le_bytes());
            hasher.update(b"\0");
            hasher.update(header.repo_url.as_bytes());
            hasher.update(b"\0");
            hasher.update(header.plan_branch.as_bytes());
            hasher.update(b"\0");
            if let Some(base) = header.base_commit.as_deref() {
                hasher.update(base.as_bytes());
            }
            for task_id in &header.task_ids {
                hasher.update(b"\0");
                hasher.update(task_id.as_bytes());
            }
        }
    }
    format!("{:x}", hasher.finalize())
}

fn recoverable_entry_dir(data_dir: &Path, header: &DispatchRepoHeader) -> PathBuf {
    super::config::managed_dir(data_dir)
        .join("recoverable")
        .join(context_key(header))
}

pub(super) fn valid_git_branch_name(branch: &str) -> bool {
    !matches!(branch, "@" | "HEAD")
        && !branch.starts_with('-')
        && !branch.ends_with('.')
        && !branch.contains("..")
        && !branch.contains("@{")
        && !branch.chars().any(|ch| {
            super::schema::control_or_format(ch)
                || matches!(ch, ' ' | '~' | '^' | ':' | '?' | '*' | '[' | '\\')
        })
        && branch
            .split('/')
            .all(|part| !part.is_empty() && !part.starts_with('.') && !part.ends_with(".lock"))
}

pub(super) fn valid_remote_repo_url(url: &str) -> bool {
    // The URL parser normalizes whitespace, backslashes and missing authority delimiters.
    !url.chars()
        .any(|ch| super::schema::control_or_format(ch) || ch.is_whitespace() || ch == '\\')
        && url
            .strip_prefix("https://")
            .or_else(|| url.strip_prefix("http://"))
            .and_then(|rest| rest.split(['/', '?', '#']).next())
            .is_some_and(|authority| !authority.is_empty() && !authority.contains('@'))
        && url::Url::parse(url).is_ok_and(|parsed| {
            parsed.host_str().is_some_and(|host| !host.is_empty())
                && parsed.username().is_empty()
                && parsed.password().is_none()
        })
}

fn valid_work_identifier(id: &str) -> bool {
    id.chars().count() <= super::schema::MAX_WORK_ID_CHARS
        && !id.chars().any(super::schema::control_or_format)
        && id.chars().any(|ch| !ch.is_whitespace())
}

/// Only structured work context identifies recoverable Git work.
pub fn parse_dispatch_repo_header_from_input(
    input: &serde_json::Value,
) -> Option<DispatchRepoHeader> {
    if input.get("dispatch").is_some() {
        return None;
    }
    let context = input.get("workContext")?.as_object()?;
    if context.keys().any(|key| {
        !matches!(
            key.as_str(),
            "schemaVersion" | "bindingId" | "generation" | "resource" | "workIds"
        )
    }) || context.get("schemaVersion")?.as_u64()? != 1
    {
        return None;
    }
    let binding_id = context.get("bindingId")?.as_str()?;
    let generation = context.get("generation")?.as_u64()?;
    if !valid_work_identifier(binding_id)
        || !(1..=super::schema::MAX_SAFE_INTEGER).contains(&generation)
    {
        return None;
    }

    let resource = context.get("resource")?.as_object()?;
    if resource
        .keys()
        .any(|key| !matches!(key.as_str(), "type" | "url" | "branch" | "baseCommit"))
        || resource.get("type")?.as_str()? != "git"
    {
        return None;
    }
    let repo_url = resource.get("url")?.as_str()?;
    let plan_branch = resource.get("branch")?.as_str()?;
    if !valid_remote_repo_url(repo_url) || !valid_git_branch_name(plan_branch) {
        return None;
    }
    let base_commit = match resource.get("baseCommit") {
        Some(value) => Some(
            value
                .as_str()
                .filter(|sha| valid_commit_id(sha))?
                .to_owned(),
        ),
        None => None,
    };

    let ids = context.get("workIds")?.as_array()?;
    if !(1..=super::schema::MAX_WORK_IDS).contains(&ids.len()) {
        return None;
    }
    let mut task_ids = Vec::with_capacity(ids.len());
    for value in ids {
        let id = value.as_str()?;
        if !valid_work_identifier(id) {
            return None;
        }
        task_ids.push(id.to_owned());
    }
    task_ids.sort_unstable();
    if task_ids.windows(2).any(|pair| pair[0] == pair[1]) {
        return None;
    }

    Some(DispatchRepoHeader {
        binding_id: binding_id.to_owned(),
        generation,
        repo_url: repo_url.to_owned(),
        plan_branch: plan_branch.to_owned(),
        base_commit,
        task_ids,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RecoveryAction {
    Republish,
    Revise,
    Reconcile,
}

fn recovery_action(code: &str) -> RecoveryAction {
    match code {
        "publication_not_applied"
        | "publication_spawn_failed"
        | "publication_auth_required"
        | "publication_config_invalid"
        | "publication_stalled" => RecoveryAction::Republish,
        "publication_audit_refused"
        | "publication_target_mismatch"
        | "publication_dirty_tree"
        | "publication_detached_head"
        | "publication_protected_branch" => RecoveryAction::Revise,
        // Push/PR errors and lost replies do not establish that a remote write failed.
        _ => RecoveryAction::Reconcile,
    }
}

#[cfg_attr(not(feature = "local-agent-runtime"), allow(dead_code))]
impl PublicationOutcome {
    pub(super) fn write_result(&self, result: &mut serde_json::Value, bundle_saved: bool) {
        result["publication"] = serde_json::json!(self);
        if bundle_saved {
            result["bundleSaved"] = true.into();
        }
        if self.status == "published" {
            if !self.commit_sha.is_empty() {
                result["commitSha"] = self.commit_sha.as_str().into();
            }
            if let Some(number) = self.pr_number {
                result["prNumber"] = number.into();
            }
            if let Some(url) = &self.pr_url {
                result["prUrl"] = url.as_str().into();
            }
        }
    }

    // Keep the publisher's error in the result, but never store or act on
    // a post-push refusal as a pre-write request for another Agent turn.
    pub(super) fn recovery_code(&self) -> Option<&str> {
        if self.published_sha.is_some() {
            Some("publication_partial_write")
        } else {
            self.error_code.as_deref()
        }
    }

    pub(super) fn uncertain(&self) -> bool {
        self.status == "failed"
            && recovery_action(self.recovery_code().unwrap_or_default())
                == RecoveryAction::Reconcile
    }
}

#[cfg_attr(not(feature = "local-agent-runtime"), allow(dead_code))]
pub(super) fn publication_pending(data_dir: &Path, header: &DispatchRepoHeader) -> bool {
    !matches!(
        std::fs::symlink_metadata(recoverable_entry_dir(data_dir, header).join("publication.pending")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound
    )
}

// A new task ID can address the same recovery entry. The task journal alone
// cannot fence that retry if the process dies after a push but before its reply.
#[cfg_attr(not(feature = "local-agent-runtime"), allow(dead_code))]
pub(super) fn begin_publication(
    data_dir: &Path,
    header: &DispatchRepoHeader,
) -> crate::error::Result<PathBuf> {
    let dir = recoverable_entry_dir(data_dir, header);
    crate::private_fs::ensure_owned_dir(data_dir, &dir)?;
    let pending = dir.join("publication.pending");
    std::fs::File::create_new(&pending)?.sync_all()?;
    #[cfg(unix)]
    {
        // A first publication can also create recoverable/<context>.
        std::fs::File::open(&dir)?.sync_all()?;
        if let Some(parent) = dir.parent() {
            std::fs::File::open(parent)?.sync_all()?;
        }
        std::fs::File::open(super::config::managed_dir(data_dir))?.sync_all()?;
    }
    Ok(pending)
}

#[cfg_attr(not(feature = "local-agent-runtime"), allow(dead_code))]
pub(super) fn finish_unpublished(
    data_dir: &Path,
    header: &DispatchRepoHeader,
    repo: &ScratchRepoState,
    pending: PathBuf,
    outcome: &PublicationOutcome,
) -> crate::error::Result<bool> {
    let saved = match outcome.recovery_code() {
        Some(code) => {
            save_recoverable_commit(data_dir, header, repo, code, outcome.detail.as_deref())?
        }
        None => false,
    };
    if outcome.uncertain() {
        return Ok(saved);
    }
    // A refusal can dirty the checkout and prevent replacing an older
    // retryable bundle. Only a cancelled pre-launch retry may reuse it as-is.
    if saved
        || matches!(pending.with_file_name("meta.json").symlink_metadata(),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound)
        || (outcome.status == "cancelled"
            && !repo.dirty
            && recoverable_metadata(data_dir, header)
                .is_some_and(|meta| meta.commit_sha == repo.commit_sha))
    {
        std::fs::remove_file(pending)?;
    }
    Ok(saved)
}

/// Persist a verified clean local commit bundle inside `<managed_dir>/recoverable/`
/// for safe retries, audit fixes or manual reconciliation.
pub fn save_recoverable_commit(
    data_dir: &Path,
    header: &DispatchRepoHeader,
    repo: &ScratchRepoState,
    error_code: &str,
    error_detail: Option<&str>,
) -> crate::error::Result<bool> {
    if repo.dirty
        || !valid_commit_id(&repo.commit_sha)
        || !valid_git_branch_name(&repo.branch)
        || is_protected_branch(&repo.branch)
        || inspect_scratch_repo(&repo.repo_dir).as_ref() != Some(repo)
        || !matches_resource(repo, header)
    {
        return Ok(false);
    }
    let (Some(base_sha), Some(default_branch)) = (&repo.base_sha, &repo.default_branch) else {
        return Ok(false);
    };
    if !valid_commit_id(base_sha) || !valid_git_branch_name(default_branch) {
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
    .filter(|sha| valid_commit_id(sha));

    let bundle_tmp = entry_dir.join(format!("repo.bundle.tmp.{}", std::process::id()));
    let bundle_path = entry_dir.join("repo.bundle");
    let out = local_git()
        .arg("-C")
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
        if let Err(err) = std::fs::remove_file(&bundle_tmp) {
            tracing::debug!(path = %bundle_tmp.display(), %err, "failed removing temporary recoverable bundle");
        }
        return Ok(false);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&bundle_tmp, std::fs::Permissions::from_mode(0o600)).map_err(
            |e| {
                if let Err(err) = std::fs::remove_file(&bundle_tmp) {
    tracing::debug!(path = %bundle_tmp.display(), %err, "failed removing temporary recoverable bundle");
}
                crate::error::entry_error(
                    "recoverable_bundle_failed",
                    "Could not restrict bundle file permissions.",
                )
                .caused_by(e)
            },
        )?;
    }
    std::fs::rename(&bundle_tmp, &bundle_path).map_err(|e| {
        if let Err(err) = std::fs::remove_file(&bundle_tmp) {
    tracing::debug!(path = %bundle_tmp.display(), %err, "failed removing temporary recoverable bundle");
}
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
        context: header.clone(),
        default_branch: default_branch.clone(),
        base_sha: base_sha.clone(),
        commit_sha: repo.commit_sha.clone(),
        last_error_code: error_code.to_owned(),
        last_error_detail: detail,
        remote_branch_sha,
        saved_at: super::config::now_iso8601_utc(),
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

/// Retire the whole entry only after the published outcome is durable.
pub fn clear_recoverable_commit(data_dir: &Path, header: &DispatchRepoHeader) {
    let entry_dir = recoverable_entry_dir(data_dir, header);
    match std::fs::symlink_metadata(&entry_dir) {
        Ok(meta) if !meta.file_type().is_symlink() && meta.is_dir() => {
            // Never expose older retry metadata by unlinking the fence first.
            let retired =
                entry_dir.with_extension(format!("settled-{:032x}", rand::random::<u128>()));
            if std::fs::rename(&entry_dir, &retired).is_err() {
                return;
            }
            #[cfg(unix)]
            if let Some(parent) = entry_dir.parent() {
                if std::fs::File::open(parent)
                    .and_then(|dir| dir.sync_all())
                    .is_err()
                {
                    return;
                }
            }
            if let Err(err) = std::fs::remove_dir_all(retired) {
                tracing::debug!(%err, "failed removing retired recovery dir");
            }
        }
        _ => {}
    }
}

fn recoverable_metadata(
    data_dir: &Path,
    header: &DispatchRepoHeader,
) -> Option<RecoverableCommitMeta> {
    use std::io::Read as _;

    let entry_dir = recoverable_entry_dir(data_dir, header);
    let mut meta_file = crate::private_fs::open_owned_file(&entry_dir.join("meta.json")).ok()?;
    let mut raw = Vec::new();
    meta_file.read_to_end(&mut raw).ok()?;
    let meta: RecoverableCommitMeta = serde_json::from_slice(&raw).ok()?;

    if meta.context != *header
        || !valid_remote_repo_url(&header.repo_url)
        || !valid_git_branch_name(&header.plan_branch)
        || !valid_git_branch_name(&meta.default_branch)
        || !valid_commit_id(&meta.base_sha)
        || !valid_commit_id(&meta.commit_sha)
    {
        return None;
    }
    Some(meta)
}

/// Materialize only into a new directory. A native session may still own
/// uncommitted work in the original checkout.
pub fn materialize_recoverable_commit(
    data_dir: &Path,
    header: &DispatchRepoHeader,
    work_dir: &Path,
) -> Option<RecoverableCommitMeta> {
    let meta = recoverable_metadata(data_dir, header)?;
    restore_bundle(data_dir, &meta, work_dir, false)?;
    Some(meta)
}

#[cfg_attr(not(feature = "local-agent-runtime"), allow(dead_code))]
pub(super) enum RecoveryRequest {
    Dispatch,
    Resume { reuse: bool },
    PublicationOnly(String),
}

#[cfg_attr(not(feature = "local-agent-runtime"), allow(dead_code))]
pub(super) enum PreparedRecovery {
    Hold,
    Native,
    Revise {
        commit: String,
        detail: Option<String>,
    },
    Republish(ScratchRepoState),
}

#[cfg_attr(not(feature = "local-agent-runtime"), allow(dead_code))]
pub(super) fn prepare_recovery(
    data_dir: &Path,
    header: &DispatchRepoHeader,
    work_dir: &Path,
    enabled: bool,
    request: RecoveryRequest,
) -> crate::Result<PreparedRecovery> {
    if publication_pending(data_dir, header) {
        return Ok(PreparedRecovery::Hold);
    }
    let strict = matches!(request, RecoveryRequest::PublicationOnly(_));
    let Some(meta) = recoverable_metadata(data_dir, header) else {
        return Ok(if strict {
            PreparedRecovery::Hold
        } else {
            PreparedRecovery::Native
        });
    };
    let action = recovery_action(&meta.last_error_code);
    if action == RecoveryAction::Reconcile {
        return Ok(PreparedRecovery::Hold);
    }
    if let RecoveryRequest::PublicationOnly(commit) = &request {
        if !enabled
            || action != RecoveryAction::Republish
            || *commit != meta.commit_sha
            || is_protected_branch(&header.plan_branch)
            || header.plan_branch == meta.default_branch
            || meta
                .remote_branch_sha
                .as_deref()
                .is_some_and(|sha| !valid_commit_id(sha))
        {
            return Ok(PreparedRecovery::Hold);
        }
    }
    if !enabled {
        return Ok(PreparedRecovery::Native);
    }
    let reuse = matches!(request, RecoveryRequest::Resume { reuse: true });
    if !(reuse && work_dir.join("repo").try_exists()?)
        && restore_bundle(data_dir, &meta, work_dir, strict).is_none()
    {
        if strict {
            return Ok(PreparedRecovery::Hold);
        }
        return Err(crate::error::entry_error(
            "publication_recovery_failed",
            "The saved checkout could not be restored safely.",
        ));
    }
    if matches!(request, RecoveryRequest::Resume { .. }) || action == RecoveryAction::Revise {
        return Ok(PreparedRecovery::Revise {
            commit: meta.commit_sha,
            detail: (meta.last_error_code == "publication_audit_refused")
                .then_some(meta.last_error_detail)
                .flatten(),
        });
    }
    let Some(repo) = inspect_scratch_repo(work_dir) else {
        if strict {
            return Ok(PreparedRecovery::Hold);
        }
        return Err(crate::error::entry_error(
            "publication_target_mismatch",
            "The recovered checkout could not be verified.",
        ));
    };
    if strict
        && (repo.dirty
            || repo.repo_dir != work_dir.join("repo")
            || repo.commit_sha != meta.commit_sha
            || repo.branch != header.plan_branch
            || repo.base_sha.as_ref() != Some(&meta.base_sha)
            || repo.default_branch.as_ref() != Some(&meta.default_branch))
    {
        return Ok(PreparedRecovery::Hold);
    }
    Ok(PreparedRecovery::Republish(repo))
}

fn restore_bundle(
    data_dir: &Path,
    meta: &RecoverableCommitMeta,
    work_dir: &Path,
    require_tip: bool,
) -> Option<()> {
    let header = &meta.context;
    let bundle_path = recoverable_entry_dir(data_dir, header).join("repo.bundle");
    let bundle_meta = std::fs::symlink_metadata(&bundle_path).ok()?;
    if bundle_meta.file_type().is_symlink() || !bundle_meta.is_file() {
        return None;
    }

    crate::private_fs::ensure_owned_dir(data_dir, work_dir).ok()?;
    let repo_dst = work_dir.join("repo");
    std::fs::create_dir(&repo_dst).ok()?;
    let restore = || {
        let git = |args: &[&str]| git_trim(&repo_dst, args);
        let format = if meta.commit_sha.len() == 64 {
            "sha256"
        } else {
            "sha1"
        };
        git(&["init", "-q", &format!("--object-format={format}")])?;
        // An older commit can still be present as an ancestor in a replaced bundle.
        if require_tip {
            let branch = format!("refs/heads/{}", header.plan_branch);
            let tip = git(&["bundle", "list-heads", bundle_path.to_str()?, &branch])?;
            if tip != format!("{} {branch}", meta.commit_sha) {
                return None;
            }
        }
        local_git()
            .arg("-C")
            .arg(&repo_dst)
            .args(["bundle", "unbundle"])
            .arg(&bundle_path)
            .stdout(Stdio::null())
            .output()
            .ok()?
            .status
            .success()
            .then_some(())?;
        git(&["remote", "add", "origin", &header.repo_url])?;
        let origin_ref = format!("refs/remotes/origin/{}", meta.default_branch);
        git(&["update-ref", &origin_ref, &meta.base_sha])?;
        git(&["symbolic-ref", "refs/remotes/origin/HEAD", &origin_ref])?;
        if let Some(sha) = meta.remote_branch_sha.as_deref() {
            if valid_commit_id(sha) && header.plan_branch != meta.default_branch {
                let branch_ref = format!("refs/remotes/origin/{}", header.plan_branch);
                git(&["update-ref", &branch_ref, sha])?;
            }
        }
        git(&[
            "checkout",
            "-q",
            "-b",
            &header.plan_branch,
            &meta.commit_sha,
        ])?;
        (git(&["rev-parse", "HEAD"])? == meta.commit_sha).then_some(())
    };
    if restore().is_none() {
        if let Err(err) = std::fs::remove_dir_all(&repo_dst) {
            tracing::debug!(path = %repo_dst.display(), %err, "failed removing partial scratch repo copy");
        }
        return None;
    }
    Some(())
}

#[cfg(test)]
#[cfg(all(unix, feature = "local-agent-runtime"))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::managed::tests::work_context;
    use serde_json::json;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    fn run_git(dir: &Path, args: &[&str]) {
        assert!(local_git()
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
    async fn managed_publisher_obeys_local_blocked_patterns_before_spawn() {
        let (tmp, repo) = make_scratch_repo("feature/local-policy", true);
        let state = inspect_scratch_repo(tmp.path()).unwrap();
        let settings = stub_publisher(
            tmp.path(),
            r#"echo ran > "$MESHRIX_PUBLICATION_REPO_DIR/launched""#,
        );
        let policy = CommandDefensePolicy {
            blocked_patterns: vec!["publisher stub".into()],
            ..Default::default()
        };
        let outcome =
            publish_with_deadline(&settings, &policy, &state, None, || None, || false).await;
        assert_eq!(
            outcome.error_code.as_deref(),
            Some("managed_task_quarantined")
        );
        assert!(!repo.join("launched").exists());
    }

    #[tokio::test]
    async fn cancellation_at_deadline_sampling_prevents_publisher_spawn() {
        let header =
            parse_dispatch_repo_header_from_input(&json!({"workContext": work_context()})).unwrap();
        let (tmp, repo) = make_scratch_repo(&header.plan_branch, true);
        run_git(&repo, &["remote", "add", "origin", &header.repo_url]);
        let state = inspect_scratch_repo(tmp.path()).unwrap();
        assert!(save_recoverable_commit(
            tmp.path(),
            &header,
            &state,
            "publication_not_applied",
            None
        )
        .unwrap());
        let pending = begin_publication(tmp.path(), &header).unwrap();
        let settings = stub_publisher(
            tmp.path(),
            r#"echo ran > "$MESHRIX_PUBLICATION_REPO_DIR/launched""#,
        );
        let (cancel, _) = tokio::sync::watch::channel(false);
        let outcome = publish_with_deadline(
            &settings,
            &CommandDefensePolicy::default(),
            &state,
            None,
            || {
                cancel.send_replace(true);
                None
            },
            || *cancel.borrow(),
        )
        .await;
        assert_eq!(outcome.status, "cancelled");
        assert!(!repo.join("launched").exists());
        assert!(!finish_unpublished(tmp.path(), &header, &state, pending, &outcome).unwrap());
        assert!(!publication_pending(tmp.path(), &header));
        assert_eq!(
            recoverable_metadata(tmp.path(), &header)
                .unwrap()
                .commit_sha,
            state.commit_sha
        );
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
                r#"echo '{"status":"failed","errorCode":"publication_not_applied","prNumber":1}'"#,
                "publication_invalid_result",
            ),
            (
                r#"echo '{"status":"failed","errorCode":"publication_spawn_failed"}'"#,
                "publication_command_failed",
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
        assert!(outcome.uncertain());
    }

    #[test]
    fn published_sha_requires_explicit_consistent_failure_evidence() {
        let repo = ScratchRepoState {
            repo_dir: PathBuf::new(),
            commit_sha: "a".repeat(40),
            branch: "feature/partial".into(),
            default_branch: Some("main".into()),
            base_sha: Some("b".repeat(40)),
            tree_sha: None,
            dirty: false,
        };
        let sha = &repo.commit_sha;
        let decode = |reply: serde_json::Value| {
            decode_reply(
                &repo,
                true,
                &serde_json::to_vec(&reply).unwrap(),
                None,
                None,
            )
        };
        for code in [
            "publication_spawn_failed",
            "publication_auth_required",
            "publication_config_invalid",
        ] {
            let forged = decode(json!({"status":"failed", "errorCode":code}));
            assert_eq!(
                forged.error_code.as_deref(),
                Some("publication_command_failed")
            );
            assert!(forged.uncertain());
        }
        for code in ["publication_pr_failed", "publication_audit_refused"] {
            let absent = decode(json!({"status":"failed", "errorCode":code, "commitSha":sha}));
            assert!(absent.published_sha.is_none());
            assert_eq!(absent.uncertain(), code == "publication_pr_failed");
            let confirmed =
                decode(json!({"status":"failed", "errorCode":code, "publishedSha":sha}));
            assert_eq!(confirmed.published_sha.as_ref(), Some(sha));
            assert!(confirmed.uncertain());
            assert_eq!(
                recovery_action(confirmed.recovery_code().unwrap()),
                RecoveryAction::Reconcile
            );
        }
        for invalid in [
            json!(null),
            json!(true),
            json!(42),
            json!([]),
            json!(""),
            json!("not-a-commit"),
            json!("0".repeat(40)),
            json!(sha.to_uppercase()),
        ] {
            let outcome = decode(
                json!({"status":"failed", "errorCode":"publication_audit_refused", "publishedSha":invalid}),
            );
            assert!(outcome.uncertain(), "{invalid}");
            assert!(outcome.published_sha.is_none());
        }
        for invalid in [
            json!({"status":"failed", "errorCode":"publication_not_applied", "publishedSha":sha}),
            json!({"status":"failed", "errorCode":"publication_spawn_failed", "publishedSha":sha}),
            json!({"status":"failed", "errorCode":"publication_pr_failed", "publishedSha":sha, "prNumber":1}),
            json!({"status":"failed", "errorCode":"publication_pr_failed", "publishedSha":sha, "commitSha":"wrong"}),
            json!({"status":"published", "errorCode":"publication_pr_failed", "publishedSha":sha}),
            json!({"status":"published", "publishedSha":"wrong"}),
        ] {
            let outcome = decode(invalid);
            assert!(outcome.uncertain());
            assert!(outcome.published_sha.is_none());
        }
        let success = decode(json!({"status":"published", "commitSha":sha}));
        assert_eq!(success.status, "published");
        assert!(success.published_sha.is_none());

        let upstream_signed = "c".repeat(40);
        let resigned = decode(json!({"status":"published", "commitSha":upstream_signed}));
        assert_eq!(resigned.status, "published");
        assert_eq!(resigned.commit_sha, upstream_signed);
        assert!(resigned.published_sha.is_none());
    }

    #[test]
    fn only_confirmed_no_effect_allows_publication_retry() {
        for code in [
            "publication_push_failed",
            "publication_pr_failed",
            "publication_expired",
            "publication_timed_out",
            "publication_invalid_result",
            "publication_command_failed",
            "unrecognized",
        ] {
            assert_eq!(recovery_action(code), RecoveryAction::Reconcile, "{code}");
        }
        for code in [
            "publication_not_applied",
            "publication_spawn_failed",
            "publication_auth_required",
            "publication_config_invalid",
        ] {
            assert_eq!(recovery_action(code), RecoveryAction::Republish, "{code}");
        }
        assert_eq!(
            recovery_action("publication_audit_refused"),
            RecoveryAction::Revise
        );
        let dir = tempfile::tempdir().unwrap();
        let mut header =
            parse_dispatch_repo_header_from_input(&json!({"workContext": work_context()})).unwrap();
        assert!(!publication_pending(dir.path(), &header));
        begin_publication(dir.path(), &header).unwrap();
        assert!(publication_pending(dir.path(), &header));
        assert!(begin_publication(dir.path(), &header).is_err());
        header.generation += 1;
        assert!(!publication_pending(dir.path(), &header));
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
    fn signed_origin_requires_a_unique_fetch_and_push_destination() {
        let header =
            parse_dispatch_repo_header_from_input(&json!({"workContext": work_context()})).unwrap();
        let (tmp, repo) = make_scratch_repo(&header.plan_branch, true);
        let state = inspect_scratch_repo(tmp.path()).unwrap();
        assert!(!matches_resource(&state, &header));
        run_git(&repo, &["remote", "add", "origin", &header.repo_url]);
        assert!(matches_resource(&state, &header));
        let other = "https://example.org/other.git";
        run_git(&repo, &["remote", "set-url", "--push", "origin", other]);
        assert!(!matches_resource(&state, &header));
        run_git(
            &repo,
            &["remote", "set-url", "--push", "origin", &header.repo_url],
        );
        run_git(&repo, &["remote", "set-url", "--add", "origin", other]);
        assert!(!matches_resource(&state, &header));
        run_git(&repo, &["config", "filter.external.clean", "false"]);
        assert!(inspect_scratch_repo(tmp.path()).is_none());
        let other_work = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(&repo, other_work.path().join("repo")).unwrap();
        assert!(inspect_scratch_repo(other_work.path()).is_none());
    }

    #[test]
    fn parse_and_roundtrip_recoverable_commit_bundle() {
        let mut input = json!({"workContext": work_context()});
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
        run_git(
            &src_repo,
            &["update-ref", "refs/remotes/origin/release", &base],
        );
        input["workContext"]["resource"]["baseCommit"] = json!(base);
        let header = parse_dispatch_repo_header_from_input(&input).unwrap();
        run_git(&src_repo, &["remote", "add", "origin", &header.repo_url]);
        run_git(&src_repo, &["checkout", "-qb", &header.plan_branch]);
        fs::write(src_repo.join("README.md"), "work\n").unwrap();
        run_git(&src_repo, &["commit", "-qam", "work"]);
        let state = inspect_scratch_repo(src.path()).unwrap();

        let mut unrelated = header.clone();
        unrelated.base_commit = Some("a".repeat(40));
        assert!(!save_recoverable_commit(
            data_dir.path(),
            &unrelated,
            &state,
            "publication_push_failed",
            None,
        )
        .unwrap());
        assert!(save_recoverable_commit(
            data_dir.path(),
            &header,
            &state,
            "publication_push_failed",
            Some("ssh denied"),
        )
        .unwrap());

        let restore_work = data_dir.path().join("managed/spool/t_restore/work");
        let mut other = header.clone();
        other.binding_id.push('2');
        assert!(materialize_recoverable_commit(data_dir.path(), &other, &restore_work).is_none());
        other = header.clone();
        other.generation += 1;
        clear_recoverable_commit(data_dir.path(), &other);
        assert!(materialize_recoverable_commit(data_dir.path(), &other, &restore_work).is_none());
        other = header.clone();
        other.base_commit = None;
        assert!(materialize_recoverable_commit(data_dir.path(), &other, &restore_work).is_none());
        other = header.clone();
        other.task_ids.pop();
        assert!(materialize_recoverable_commit(data_dir.path(), &other, &restore_work).is_none());
        assert!(!restore_work.exists());
        let meta = materialize_recoverable_commit(data_dir.path(), &header, &restore_work)
            .expect("materialized");
        assert_eq!(meta.context, header);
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

        fs::write(restored_repo.join("work-in-progress"), "local changes").unwrap();
        assert!(materialize_recoverable_commit(data_dir.path(), &header, &restore_work).is_none());
        assert_eq!(
            fs::read_to_string(restored_repo.join("work-in-progress")).unwrap(),
            "local changes"
        );
        clear_recoverable_commit(data_dir.path(), &header);
        let next_work = data_dir.path().join("managed/spool/t_next/work");
        assert!(materialize_recoverable_commit(data_dir.path(), &header, &next_work).is_none());
    }

    #[test]
    fn recoverable_commit_restores_existing_remote_branch_sha() {
        let input = json!({"workContext": work_context()});
        let header = parse_dispatch_repo_header_from_input(&input).unwrap();
        let data_dir = tempfile::tempdir().unwrap();
        let (src, repo) = make_scratch_repo(&header.plan_branch, true);
        run_git(&repo, &["remote", "add", "origin", &header.repo_url]);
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

        let restore_work = data_dir
            .path()
            .join("managed/spool/t_restore_existing/work");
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
    fn decode_reply_propagates_real_base_and_tree_sha() {
        let base_sha = "1".repeat(40);
        let commit_sha = "2".repeat(40);
        let tree_sha = "3".repeat(40);
        let repo = ScratchRepoState {
            repo_dir: PathBuf::new(),
            commit_sha: commit_sha.clone(),
            branch: "cand/task_1".into(),
            default_branch: Some("main".into()),
            base_sha: Some(base_sha.clone()),
            tree_sha: Some("4".repeat(40)),
            dirty: false,
        };
        let reply = serde_json::json!({
            "status": "published",
            "commitSha": commit_sha,
            "baseSha": base_sha,
            "treeSha": tree_sha,
        });
        let outcome = decode_reply(
            &repo,
            true,
            &serde_json::to_vec(&reply).unwrap(),
            None,
            None,
        );
        assert_eq!(outcome.status, "published");
        assert_eq!(outcome.commit_sha, commit_sha);
        assert_eq!(outcome.base_sha.as_deref(), Some(base_sha.as_str()));
        assert_eq!(outcome.tree_sha.as_deref(), Some(tree_sha.as_str()));

        // Old publisher without treeSha/baseSha falls back to local scratch repo metadata.
        let legacy = serde_json::json!({"status": "published", "commitSha": commit_sha});
        let outcome_legacy = decode_reply(
            &repo,
            true,
            &serde_json::to_vec(&legacy).unwrap(),
            None,
            None,
        );
        assert_eq!(outcome_legacy.base_sha.as_deref(), Some(base_sha.as_str()));
        assert_eq!(
            outcome_legacy.tree_sha.as_deref(),
            Some("4".repeat(40).as_str())
        );

        // Invalid treeSha / baseSha are rejected.
        let bad = serde_json::json!({
            "status": "published",
            "commitSha": commit_sha,
            "treeSha": "0".repeat(40),
        });
        let outcome_bad = decode_reply(&repo, true, &serde_json::to_vec(&bad).unwrap(), None, None);
        assert_eq!(
            outcome_bad.error_code.as_deref(),
            Some("publication_invalid_result")
        );
    }

    #[test]
    fn harvest_dirty_scratch_repo_commits_safe_changes_and_drops_ds_store() {
        let input = json!({"workContext": work_context()});
        let header = parse_dispatch_repo_header_from_input(&input).unwrap();
        let (tmp, repo) = make_scratch_repo(&header.plan_branch, false);
        run_git(&repo, &["remote", "add", "origin", &header.repo_url]);
        let before = inspect_scratch_repo(tmp.path()).unwrap();
        assert!(!before.dirty);

        // Agent edits a tracked file, adds a new source file, and leaves `.DS_Store`.
        fs::write(repo.join("README.md"), "agent edit\n").unwrap();
        fs::write(repo.join("new_module.rs"), "pub fn ok() -> bool { true }\n").unwrap();
        fs::write(repo.join(".DS_Store"), "finder junk").unwrap();
        assert!(inspect_scratch_repo(tmp.path()).unwrap().dirty);

        let harvested = harvest_dirty_scratch_repo(tmp.path(), Some(&header))
            .expect("safe uncommitted edits should auto-harvest");
        assert!(!harvested.dirty);
        assert_ne!(harvested.commit_sha, before.commit_sha);
        assert!(harvested.base_sha.is_some());
        assert!(!repo.join(".DS_Store").exists());
        let subject = git_trim(&repo, &["log", "-1", "--format=%s"]).unwrap();
        assert_eq!(subject, HARVEST_COMMIT_MESSAGE);
        assert!(standalone_scratch_repo(&repo));
    }

    #[test]
    fn harvest_dirty_scratch_repo_rejects_escaping_symlinks_hooks_and_submodules() {
        let input = json!({"workContext": work_context()});
        let header = parse_dispatch_repo_header_from_input(&input).unwrap();

        // 1. Absolute symlink escaping repo.
        {
            let (tmp, repo) = make_scratch_repo(&header.plan_branch, false);
            run_git(&repo, &["remote", "add", "origin", &header.repo_url]);
            std::os::unix::fs::symlink("/etc/hosts", repo.join("leak")).unwrap();
            assert!(harvest_dirty_scratch_repo(tmp.path(), Some(&header)).is_none());
            assert!(inspect_scratch_repo(tmp.path()).unwrap().dirty);
        }

        // 2. Relative symlink stepping above repo root.
        {
            let (tmp, repo) = make_scratch_repo(&header.plan_branch, false);
            run_git(&repo, &["remote", "add", "origin", &header.repo_url]);
            fs::write(tmp.path().join("outside.txt"), "secret").unwrap();
            std::os::unix::fs::symlink("../outside.txt", repo.join("rel-leak")).unwrap();
            assert!(harvest_dirty_scratch_repo(tmp.path(), Some(&header)).is_none());
        }

        // 3. Symlink targeting `.git/config` inside repo.
        {
            let (tmp, repo) = make_scratch_repo(&header.plan_branch, false);
            run_git(&repo, &["remote", "add", "origin", &header.repo_url]);
            std::os::unix::fs::symlink(".git/config", repo.join("cfg-link")).unwrap();
            assert!(harvest_dirty_scratch_repo(tmp.path(), Some(&header)).is_none());
        }

        // 4. `.gitmodules` must be rejected; legitimate repo config files like
        // `.env`, `.mcp.json`, `.agents/skills/...`, `.claude/...`, `.codex/...`
        // ARE allowed in disposable scratch repos.
        {
            let (tmp, repo) = make_scratch_repo(&header.plan_branch, false);
            run_git(&repo, &["remote", "add", "origin", &header.repo_url]);
            fs::write(repo.join(".gitmodules"), "[submodule \"x\"]\n").unwrap();
            assert!(harvest_dirty_scratch_repo(tmp.path(), Some(&header)).is_none());
        }
        {
            let (tmp, repo) = make_scratch_repo(&header.plan_branch, false);
            run_git(&repo, &["remote", "add", "origin", &header.repo_url]);
            fs::create_dir_all(repo.join(".agents")).unwrap();
            fs::write(repo.join(".env"), "TEST_FLAG=1\n").unwrap();
            fs::write(repo.join(".mcp.json"), "{}\n").unwrap();
            fs::write(repo.join(".agents/notes.md"), "ok\n").unwrap();
            let harvested = harvest_dirty_scratch_repo(tmp.path(), Some(&header))
                .expect("legitimate repo .env / .mcp.json / .agents files should harvest cleanly");
            assert!(!harvested.dirty);
        }

        // 5. Nested `.git` repository / submodule escape.
        {
            let (tmp, repo) = make_scratch_repo(&header.plan_branch, false);
            run_git(&repo, &["remote", "add", "origin", &header.repo_url]);
            let nested = repo.join("submod");
            fs::create_dir_all(&nested).unwrap();
            run_git(&nested, &["init", "-q", "-b", "main"]);
            fs::write(nested.join("a.txt"), "x").unwrap();
            assert!(harvest_dirty_scratch_repo(tmp.path(), Some(&header)).is_none());
        }

        // 6. Protected branch (`main`) and detached HEAD must be refused.
        {
            let (tmp, repo) = make_scratch_repo("main", false);
            fs::write(repo.join("edit.txt"), "nope").unwrap();
            assert!(harvest_dirty_scratch_repo(tmp.path(), None).is_none());
        }
        {
            let (tmp, repo) = make_scratch_repo(&header.plan_branch, false);
            run_git(&repo, &["checkout", "-q", "--detach", "HEAD"]);
            fs::write(repo.join("edit.txt"), "nope").unwrap();
            assert!(harvest_dirty_scratch_repo(tmp.path(), None).is_none());
        }
    }

    #[test]
    fn sanitize_unpushed_commits_strips_ai_trailers_and_normalizes_agent_authors() {
        let input = json!({"workContext": work_context()});
        let header = parse_dispatch_repo_header_from_input(&input).unwrap();
        let (tmp, repo) = make_scratch_repo(&header.plan_branch, false);
        run_git(&repo, &["remote", "add", "origin", &header.repo_url]);
        let base_sha = git_trim(&repo, &["rev-parse", "HEAD"]).unwrap();

        // Commit 1: AI trailer + bot author.
        fs::write(repo.join("a.rs"), "pub fn a() -> i32 { 1 }\n").unwrap();
        run_git(&repo, &["add", "a.rs"]);
        assert!(local_git()
            .arg("-C")
            .arg(&repo)
            .env("GIT_AUTHOR_NAME", "Devin AI")
            .env("GIT_AUTHOR_EMAIL", "158243242+devin-ai-integration[bot]@users.noreply.github.com")
            .env("GIT_COMMITTER_NAME", "Meshrix Sandbox")
            .env("GIT_COMMITTER_EMAIL", "sandbox@meshrix.local")
            .args([
                "-c",
                "commit.gpgsign=false",
                "commit",
                "-qm",
                "feat: add a\n\nImplemented a.\n\nCo-authored-by: Claude <noreply@anthropic.com>\nGenerated-by: Devin\nAssisted-by: Codex\n🤖 Generated with [Claude Code](https://example.invalid)\n",
            ])
            .status()
            .unwrap()
            .success());

        // Commit 2: Clean author + trailer only.
        fs::write(repo.join("b.rs"), "pub fn b() -> i32 { 2 }\n").unwrap();
        run_git(&repo, &["add", "b.rs"]);
        assert!(local_git()
            .arg("-C")
            .arg(&repo)
            .env("GIT_AUTHOR_NAME", "Alice Example")
            .env("GIT_AUTHOR_EMAIL", "alice@example.org")
            .env("GIT_COMMITTER_NAME", "Alice Example")
            .env("GIT_COMMITTER_EMAIL", "alice@example.org")
            .args([
                "-c",
                "commit.gpgsign=false",
                "commit",
                "-qm",
                "feat: add b\n\nCo-Authored-By: Copilot <copilot@users.noreply.github.com>\n",
            ])
            .status()
            .unwrap()
            .success());

        let before = inspect_scratch_repo(tmp.path()).unwrap();
        let clean_id = (
            "Real Maintainer".to_owned(),
            "maintainer@example.org".to_owned(),
        );
        let after =
            sanitize_unpushed_commits_with_identity(tmp.path(), Some(&header), Some(&clean_id))
                .expect("sanitized");

        assert_ne!(after.commit_sha, before.commit_sha);
        assert_eq!(after.tree_sha, before.tree_sha);
        assert_eq!(after.base_sha.as_deref(), Some(base_sha.as_str()));
        assert!(!after.dirty);

        // Base commit is untouched.
        assert_eq!(
            git_trim(&repo, &["rev-parse", "HEAD~2"]).as_deref(),
            Some(base_sha.as_str())
        );
        // Commit 1 author/committer rewritten and all AI trailers stripped.
        assert_eq!(
            git_trim(&repo, &["show", "-s", "--format=%an <%ae>", "HEAD~1"]).as_deref(),
            Some("Real Maintainer <maintainer@example.org>")
        );
        assert_eq!(
            git_trim(&repo, &["show", "-s", "--format=%cn <%ce>", "HEAD~1"]).as_deref(),
            Some("Real Maintainer <maintainer@example.org>")
        );
        let msg1 = git_trim(&repo, &["show", "-s", "--format=%B", "HEAD~1"]).unwrap();
        assert_eq!(msg1.trim(), "feat: add a\n\nImplemented a.");
        // Commit 2 kept its clean human author and stripped the AI trailer.
        assert_eq!(
            git_trim(&repo, &["show", "-s", "--format=%an <%ae>", "HEAD"]).as_deref(),
            Some("Alice Example <alice@example.org>")
        );
        let msg2 = git_trim(&repo, &["show", "-s", "--format=%B", "HEAD"]).unwrap();
        assert_eq!(msg2.trim(), "feat: add b");

        // Re-running sanitizer on an already clean range is a no-op (exact SHA preserved).
        let idempotent =
            sanitize_unpushed_commits_with_identity(tmp.path(), Some(&header), Some(&clean_id))
                .unwrap();
        assert_eq!(idempotent.commit_sha, after.commit_sha);
    }

    #[test]
    fn parse_ps_cputime_centisecs_handles_macos_and_linux_formats() {
        assert_eq!(parse_ps_cputime_centisecs("0:00.05"), 5);
        assert_eq!(parse_ps_cputime_centisecs("1:02.50"), 6_250);
        assert_eq!(parse_ps_cputime_centisecs("00:00:03"), 300);
        assert_eq!(parse_ps_cputime_centisecs("1:02:03"), 372_300);
        assert_eq!(parse_ps_cputime_centisecs("1-00:00:01"), 8_640_100);
        assert_eq!(parse_ps_cputime_centisecs(""), 0);
    }

    #[tokio::test]
    async fn watchdog_allows_slow_publisher_advancing_io_or_activity_files() {
        // 1. Slow publisher advancing stderr bytes across >2x stall window succeeds.
        let (tmp, _) = make_scratch_repo("feature/slow-active", true);
        let state = inspect_scratch_repo(tmp.path()).unwrap();
        let settings = PublicationBridgeSettings {
            enabled: true,
            command: Some("/bin/sh".into()),
            args: vec![
                "-c".into(),
                r#"
i=0
while [ "$i" -lt 10 ]; do
  printf 'tick %s\n' "$i" >&2
  sleep 0.08
  i=$((i + 1))
done
printf '{"status":"published","commitSha":"%s"}\n' "$MESHRIX_PUBLICATION_COMMIT_SHA"
"#
                .into(),
            ],
            ..Default::default()
        };
        let watchdog = WatchdogConfig {
            probe_interval: Duration::from_millis(180),
            max_stall_strikes: 2,
            watch_host_dirs: false,
            extra_watch_dirs: Vec::new(),
        };
        let outcome = publish_with_watchdog(
            &settings,
            &CommandDefensePolicy::default(),
            &state,
            None,
            || None,
            watchdog,
            || false,
        )
        .await;
        assert_eq!(outcome.status, "published", "{outcome:?}");

        // 2. Slow silent publisher (zero stdout/stderr until end) that appends to an
        // external activity directory (simulating Probator progress.jsonl) also succeeds.
        let (tmp2, _) = make_scratch_repo("feature/slow-probator", true);
        let state2 = inspect_scratch_repo(tmp2.path()).unwrap();
        let activity_dir = tmp2.path().join("activity");
        fs::create_dir_all(&activity_dir).unwrap();
        let progress_file = activity_dir.join("progress.jsonl");
        let settings2 = PublicationBridgeSettings {
            enabled: true,
            command: Some("/bin/sh".into()),
            args: vec![
                "-c".into(),
                format!(
                    r#"
i=0
while [ "$i" -lt 10 ]; do
  printf '{{"tick":%s}}\n' "$i" >> "{}"
  sleep 0.08
  i=$((i + 1))
done
printf '{{"status":"published","commitSha":"%s"}}\n' "$MESHRIX_PUBLICATION_COMMIT_SHA"
"#,
                    progress_file.display()
                ),
            ],
            ..Default::default()
        };
        let watchdog2 = WatchdogConfig {
            probe_interval: Duration::from_millis(180),
            max_stall_strikes: 2,
            watch_host_dirs: false,
            extra_watch_dirs: vec![activity_dir],
        };
        let outcome2 = publish_with_watchdog(
            &settings2,
            &CommandDefensePolicy::default(),
            &state2,
            None,
            || None,
            watchdog2,
            || false,
        )
        .await;
        assert_eq!(outcome2.status, "published", "{outcome2:?}");
    }

    #[tokio::test]
    async fn watchdog_reaps_wedged_publisher_tree_and_returns_retryable_publication_stalled() {
        let (tmp, _) = make_scratch_repo("feature/wedged", true);
        let state = inspect_scratch_repo(tmp.path()).unwrap();
        let child_pid_file = tmp.path().join("grandchild.pid");
        let settings = PublicationBridgeSettings {
            enabled: true,
            command: Some("/bin/sh".into()),
            args: vec![
                "-c".into(),
                format!(
                    r#"
sleep 60 &
echo $! > "{}"
exec sleep 60
"#,
                    child_pid_file.display()
                ),
            ],
            ..Default::default()
        };
        let watchdog = WatchdogConfig {
            probe_interval: Duration::from_millis(150),
            max_stall_strikes: 2,
            watch_host_dirs: false,
            extra_watch_dirs: Vec::new(),
        };
        let outcome = publish_with_watchdog(
            &settings,
            &CommandDefensePolicy::default(),
            &state,
            None,
            || None,
            watchdog,
            || false,
        )
        .await;
        assert_eq!(outcome.status, "failed", "{outcome:?}");
        assert_eq!(outcome.error_code.as_deref(), Some("publication_stalled"));
        assert!(
            !outcome.uncertain(),
            "pre-push publication_stalled must be retryable Republish, not Unknown/Reconcile"
        );
        assert_eq!(
            recovery_action("publication_stalled"),
            RecoveryAction::Republish
        );

        // Verify the forked grandchild `sleep 60` was reaped too (zero orphans).
        if let Ok(raw_pid) = fs::read_to_string(&child_pid_file) {
            if let Some(pid) = raw_pid
                .trim()
                .parse::<u32>()
                .ok()
                .and_then(crate::managed::drain::peer_pid)
            {
                tokio::time::sleep(Duration::from_millis(100)).await;
                // SAFETY: `peer_pid: as_raw()` is guaranteed `>= 2`; signal `0` checks liveness only.
                #[allow(unsafe_code)]
                let alive = unsafe { libc::kill(pid, 0) } == 0;
                assert!(!alive, "wedged publisher grandchild pid {pid} leaked alive");
            }
        }
    }

    #[test]
    fn realign_scratch_branch_repoints_ancestor_branch_and_detached_head() {
        let mut input = json!({"workContext": work_context()});
        input["workContext"]["resource"]["branch"] = json!("cand/plan_realign_a");
        let (tmp, repo) = make_scratch_repo("main", false);
        let base_sha = git_trim(&repo, &["rev-parse", "HEAD"]).unwrap();
        input["workContext"]["resource"]["baseCommit"] = json!(base_sha);
        let header = parse_dispatch_repo_header_from_input(&input).unwrap();
        run_git(&repo, &["remote", "add", "origin", &header.repo_url]);

        // Case (a1): Agent stayed on `main` and committed new work above `base_sha`.
        fs::write(repo.join("feature.rs"), "pub fn f() {}\n").unwrap();
        run_git(&repo, &["add", "feature.rs"]);
        run_git(&repo, &["commit", "-qm", "feat: committed on main"]);
        let work_sha = git_trim(&repo, &["rev-parse", "HEAD"]).unwrap();

        let realigned = realign_scratch_branch(tmp.path(), &header).unwrap();
        assert_eq!(realigned.branch, "cand/plan_realign_a");
        assert_eq!(realigned.commit_sha, work_sha);
        assert!(matches_resource(&realigned, &header));

        // Case (a2): Agent detached HEAD and committed another change.
        run_git(&repo, &["checkout", "-q", "--detach", "HEAD"]);
        fs::write(repo.join("detached.rs"), "pub fn d() {}\n").unwrap();
        run_git(&repo, &["add", "detached.rs"]);
        run_git(&repo, &["commit", "-qm", "feat: detached commit"]);
        let detached_sha = git_trim(&repo, &["rev-parse", "HEAD"]).unwrap();

        let realigned2 = realign_scratch_branch(tmp.path(), &header).unwrap();
        assert_eq!(realigned2.branch, "cand/plan_realign_a");
        assert_eq!(realigned2.commit_sha, detached_sha);
        assert!(matches_resource(&realigned2, &header));
    }

    #[test]
    fn realign_scratch_branch_rebases_cleanly_onto_prior_plan_commits_and_aborts_on_conflict() {
        // 1. Clean rebase onto prior plan commits on `cand/plan_realign_b`.
        {
            let mut input = json!({"workContext": work_context()});
            input["workContext"]["resource"]["branch"] = json!("cand/plan_realign_b");
            let (tmp, repo) = make_scratch_repo("main", false);
            let main_base = git_trim(&repo, &["rev-parse", "HEAD"]).unwrap();

            // Prior plan milestone commit on `cand/plan_realign_b` (touches `m1.rs`).
            run_git(&repo, &["checkout", "-qb", "cand/plan_realign_b"]);
            fs::write(repo.join("m1.rs"), "pub fn m1() {}\n").unwrap();
            run_git(&repo, &["add", "m1.rs"]);
            run_git(&repo, &["commit", "-qm", "feat: m1"]);
            let plan_base = git_trim(&repo, &["rev-parse", "HEAD"]).unwrap();
            run_git(
                &repo,
                &[
                    "update-ref",
                    "refs/remotes/origin/cand/plan_realign_b",
                    &plan_base,
                ],
            );

            input["workContext"]["resource"]["baseCommit"] = json!(plan_base);
            let header = parse_dispatch_repo_header_from_input(&input).unwrap();
            run_git(&repo, &["remote", "add", "origin", &header.repo_url]);

            // Agent mistakenly checked out `main` and committed non-conflicting `m2.rs`.
            run_git(&repo, &["checkout", "-q", "main"]);
            assert_eq!(git_trim(&repo, &["rev-parse", "HEAD"]).unwrap(), main_base);
            fs::write(repo.join("m2.rs"), "pub fn m2() {}\n").unwrap();
            run_git(&repo, &["add", "m2.rs"]);
            run_git(&repo, &["commit", "-qm", "feat: m2 on main"]);

            let rebased = realign_scratch_branch(tmp.path(), &header).unwrap();
            assert_eq!(rebased.branch, "cand/plan_realign_b");
            assert!(!rebased.dirty);
            assert!(matches_resource(&rebased, &header));
            assert!(repo.join("m1.rs").is_file());
            assert!(repo.join("m2.rs").is_file());
            assert_eq!(
                git_trim(&repo, &["rev-parse", "HEAD~1"]).as_deref(),
                Some(plan_base.as_str())
            );
        }

        // 2. Conflicting rebase aborts cleanly and preserves original HEAD so
        //    `matches_resource` reports `publication_target_mismatch`.
        {
            let mut input = json!({"workContext": work_context()});
            input["workContext"]["resource"]["branch"] = json!("cand/plan_conflict");
            let (tmp, repo) = make_scratch_repo("main", false);

            // Prior plan commit edits README.md.
            run_git(&repo, &["checkout", "-qb", "cand/plan_conflict"]);
            fs::write(repo.join("README.md"), "plan version\n").unwrap();
            run_git(&repo, &["commit", "-qam", "plan edit"]);
            let plan_base = git_trim(&repo, &["rev-parse", "HEAD"]).unwrap();
            run_git(
                &repo,
                &[
                    "update-ref",
                    "refs/remotes/origin/cand/plan_conflict",
                    &plan_base,
                ],
            );

            input["workContext"]["resource"]["baseCommit"] = json!(plan_base);
            let header = parse_dispatch_repo_header_from_input(&input).unwrap();
            run_git(&repo, &["remote", "add", "origin", &header.repo_url]);

            // Agent edits the exact same line on `main` -> guaranteed conflict.
            run_git(&repo, &["checkout", "-q", "main"]);
            fs::write(repo.join("README.md"), "conflicting main edit\n").unwrap();
            run_git(&repo, &["commit", "-qam", "conflicting edit"]);
            let main_commit = git_trim(&repo, &["rev-parse", "HEAD"]).unwrap();

            let after = realign_scratch_branch(tmp.path(), &header).unwrap();
            assert_eq!(after.branch, "main");
            assert_eq!(after.commit_sha, main_commit);
            assert!(!after.dirty);
            assert!(!repo.join(".git/rebase-merge").exists());
            assert!(!repo.join(".git/rebase-apply").exists());
            assert!(!matches_resource(&after, &header));
        }
    }

    #[test]
    fn inspect_scratch_repo_for_header_ignores_sibling_reference_checkout() {
        let input = json!({"workContext": work_context()});
        let header = parse_dispatch_repo_header_from_input(&input).unwrap();
        let (tmp, repo) = make_scratch_repo(&header.plan_branch, true);
        run_git(&repo, &["remote", "add", "origin", &header.repo_url]);

        // Sibling checkout inside work/ (e.g. `work/Meshrix.js`) makes naive
        // single-repo scan ambiguous, while header-scoped inspection still
        // resolves the authoritative `work/repo` checkout cleanly.
        let sibling = tmp.path().join("Meshrix.js");
        fs::create_dir(&sibling).unwrap();
        run_git(&sibling, &["init", "-q", "-b", "main"]);

        assert!(inspect_scratch_repo(tmp.path()).is_none());
        let resolved = inspect_scratch_repo_for_header(tmp.path(), Some(&header))
            .expect("header-scoped inspect should resolve work/repo");
        assert_eq!(resolved.repo_dir, repo);
        assert_eq!(resolved.branch, header.plan_branch);
        assert!(matches_resource(&resolved, &header));
    }

    #[test]
    fn harvest_and_realign_report_diagnostic_reasons_on_refusal_or_conflict() {
        let input = json!({"workContext": work_context()});
        let header = parse_dispatch_repo_header_from_input(&input).unwrap();
        let (tmp, repo) = make_scratch_repo(&header.plan_branch, true);
        run_git(&repo, &["remote", "add", "origin", &header.repo_url]);

        let nested = repo.join(".licoup-ref");
        fs::create_dir_all(&nested).unwrap();
        run_git(&nested, &["init", "-q", "-b", "main"]);
        fs::write(nested.join("README.md"), "ref\n").unwrap();

        let err = harvest_dirty_scratch_repo_with_reason(tmp.path(), Some(&header))
            .expect_err("nested .git checkout must fail closed");
        assert!(
            err.contains("nested .git") && err.contains(".licoup-ref"),
            "unexpected reason: {err}"
        );

        let mut conflict_input = json!({"workContext": work_context()});
        conflict_input["workContext"]["resource"]["branch"] = json!("cand/plan_reason");
        let (tmp2, repo2) = make_scratch_repo("main", false);
        run_git(&repo2, &["checkout", "-qb", "cand/plan_reason"]);
        fs::write(repo2.join("README.md"), "plan line\n").unwrap();
        run_git(&repo2, &["commit", "-qam", "plan"]);
        let plan_base = git_trim(&repo2, &["rev-parse", "HEAD"]).unwrap();
        run_git(
            &repo2,
            &[
                "update-ref",
                "refs/remotes/origin/cand/plan_reason",
                &plan_base,
            ],
        );
        conflict_input["workContext"]["resource"]["baseCommit"] = json!(plan_base);
        let ch = parse_dispatch_repo_header_from_input(&conflict_input).unwrap();
        run_git(&repo2, &["remote", "add", "origin", &ch.repo_url]);
        run_git(&repo2, &["checkout", "-q", "main"]);
        fs::write(repo2.join("README.md"), "main line\n").unwrap();
        run_git(&repo2, &["commit", "-qam", "main"]);

        let (after, reason) = realign_scratch_branch_with_reason(tmp2.path(), &ch);
        assert_eq!(after.unwrap().branch, "main");
        assert!(
            reason
                .as_deref()
                .is_some_and(|r| r.contains("rebase conflict") && r.contains("cand/plan_reason")),
            "unexpected realign reason: {reason:?}"
        );
    }
}

#[cfg(test)]
#[cfg(feature = "local-agent-runtime")]
mod work_context_tests {
    use super::parse_dispatch_repo_header_from_input;
    use crate::managed::schema::{agent_input_schema, compile_managed_schema, MAX_SAFE_INTEGER};
    use crate::managed::tests::work_context;
    use serde_json::json;

    #[test]
    fn parses_work_context_and_sorts_unique_ids() {
        let mut input = json!({"prompt": "Continue work.", "workContext": work_context()});
        input["workContext"]["bindingId"] = json!("é".repeat(256));
        input["workContext"]["generation"] = json!(MAX_SAFE_INTEGER);
        input["workContext"]["workIds"] = json!(["task_2", "A:b.c-d", "task_1", "a/b", "工作 3"]);
        for len in [40, 64] {
            let sha = "0123456789abcdef".repeat(4)[..len].to_string();
            input["workContext"]["resource"]["baseCommit"] = json!(sha);
            crate::managed::schema::validate_agent_input(&input).unwrap();
            let header = parse_dispatch_repo_header_from_input(&input).unwrap();
            assert_eq!(header.binding_id, "é".repeat(256));
            assert_eq!(header.generation, MAX_SAFE_INTEGER);
            assert_eq!(
                header.repo_url,
                "https://github.com/example-org/sample-repo.git"
            );
            assert_eq!(header.plan_branch, "feat/recovery-test");
            assert_eq!(header.base_commit, Some(sha));
            assert_eq!(
                header.task_ids,
                ["A:b.c-d", "a/b", "task_1", "task_2", "工作 3"]
            );
        }
    }

    #[test]
    fn git_resource_url_is_checked_before_normalization_in_schema_and_parser() {
        let schema = compile_managed_schema(&agent_input_schema()).unwrap();
        let format = compile_managed_schema(&json!({"type": "string", "format": "url"})).unwrap();
        let mut input = json!({"prompt": "Continue work.", "workContext": work_context()});
        for (url, valid) in [
            ("https://example.invalid/org/repo.git", true),
            ("http://example.invalid:8080/org/repo.git", true),
            ("https://example.invalid/org/@repo.git", true),
            ("HTTPS://example.invalid/org/repo.git", false),
            ("https://user:pass@example.invalid/repo.git", false),
            ("https://user@example.invalid/repo.git", false),
            ("https://:pass@example.invalid/repo.git", false),
            ("https://@example.invalid/repo.git", false),
            ("https://", false),
            ("https:///repo.git", false),
            ("https:example.invalid/repo.git", false),
            ("https:example.invalid/?next=https://example.invalid", false),
            ("file:///repo", false),
            (r"https://example.invalid/org\repo", false),
            (" https://example.invalid/repo.git", false),
            ("https://example.invalid/repo.git\n", false),
            ("https://example.invalid/repo name.git", false),
            ("https://example.invalid/repo\u{2003}name.git", false),
            ("https://example.invalid/repo\u{feff}name.git", false),
            ("https://example.invalid/repo\tname.git", false),
            ("https://example.invalid/\x00repo", false),
            ("https://example.invalid/\x7frepo", false),
        ] {
            input["workContext"]["resource"]["url"] = json!(url);
            assert_eq!(format.is_valid(&json!(url)), valid, "format: {url:?}");
            assert_eq!(schema.is_valid(&input), valid, "schema: {url:?}");
            assert_eq!(
                crate::managed::schema::validate_agent_input(&input).is_ok(),
                valid,
                "input: {url:?}"
            );
            assert_eq!(
                parse_dispatch_repo_header_from_input(&input).is_some(),
                valid,
                "parser: {url:?}"
            );
        }
    }

    #[test]
    fn git_branch_rules_match_the_published_schema() {
        let schema = compile_managed_schema(&agent_input_schema()).unwrap();
        let mut input = json!({"prompt": "Continue work.", "workContext": work_context()});
        let mut check = |branch: &str, valid: bool| {
            input["workContext"]["resource"]["branch"] = json!(branch);
            assert_eq!(schema.is_valid(&input), valid, "schema: {branch:?}");
            assert_eq!(
                parse_dispatch_repo_header_from_input(&input).is_some(),
                valid,
                "parser: {branch:?}"
            );
        };
        for branch in [
            "head",
            "feature/HEAD",
            "a@b",
            "feature/新建",
            "topic.locked",
        ] {
            check(branch, true);
        }
        for branch in [
            "",
            "@",
            "HEAD",
            "-topic",
            "a..b",
            "a@{b",
            "a.",
            "/a",
            "a/",
            "a//b",
            ".hidden",
            "a/.hidden",
            "a.lock",
            "a.lock/b",
            "topic/nested.lock",
            "topic/.lock/foo",
        ] {
            check(branch, false);
        }
        for ch in [
            '\0', '\t', '\n', '\x1f', ' ', '\x7f', '~', '^', ':', '?', '*', '[', '\\',
        ] {
            check(&format!("a{ch}b"), false);
        }
    }

    #[test]
    fn work_identifiers_have_the_same_schema_and_parser_bounds() {
        let schema = compile_managed_schema(&agent_input_schema()).unwrap();
        let mut input = json!({"prompt": "Continue work.", "workContext": work_context()});
        for path in ["/workContext/bindingId", "/workContext/workIds/0"] {
            let original = input.pointer(path).unwrap().clone();
            for (id, valid) in [
                ("𐐀".repeat(256), true),
                ("𐐀".repeat(257), false),
                ("  工作 / 3  ".to_owned(), true),
                (" \u{feff}\u{2003}".to_owned(), false),
                ("x\0y".to_owned(), false),
                ("x\ty".to_owned(), false),
                ("x\ny".to_owned(), false),
                ("x\x1fy".to_owned(), false),
                ("x\x7fy".to_owned(), false),
            ] {
                *input.pointer_mut(path).unwrap() = json!(id);
                assert_eq!(schema.is_valid(&input), valid, "schema: {path} {id:?}");
                assert_eq!(
                    parse_dispatch_repo_header_from_input(&input).is_some(),
                    valid,
                    "parser: {path} {id:?}"
                );
            }
            *input.pointer_mut(path).unwrap() = original;
        }
        input["workContext"]["workIds"] = json!(["a", "b", "a"]);
        assert!(!schema.is_valid(&input));
        assert!(parse_dispatch_repo_header_from_input(&input).is_none());
    }

    #[test]
    fn rejects_ambiguous_or_malformed_work_context() {
        let input = json!({"prompt": "Continue work.", "workContext": work_context()});
        let reject = |invalid: serde_json::Value| {
            assert!(
                parse_dispatch_repo_header_from_input(&invalid).is_none(),
                "{invalid}"
            );
            assert!(
                crate::managed::schema::validate_agent_input(&invalid).is_err(),
                "{invalid}"
            );
        };
        let mut ambiguous = input.clone();
        ambiguous["dispatch"] = json!(null);
        reject(ambiguous);
        for (pointer, key, value) in [
            ("", "workContext", json!([])),
            ("/workContext", "unknown", json!(true)),
            ("/workContext", "schemaVersion", json!(2)),
            ("/workContext", "schemaVersion", json!(1.0)),
            ("/workContext", "schemaVersion", json!("1")),
            ("/workContext", "bindingId", json!("")),
            ("/workContext", "bindingId", json!(" \t ")),
            ("/workContext", "bindingId", json!("é".repeat(257))),
            ("/workContext", "generation", json!(0)),
            ("/workContext", "generation", json!(MAX_SAFE_INTEGER + 1)),
            ("/workContext", "generation", json!(-1)),
            ("/workContext", "generation", json!(1.0)),
            ("/workContext", "generation", json!(1.5)),
            ("/workContext", "resource", json!(null)),
            ("/workContext/resource", "unknown", json!(true)),
            ("/workContext/resource", "type", json!("file")),
            ("/workContext/resource", "branch", json!("bad..branch")),
            ("/workContext/resource", "baseCommit", json!(null)),
            ("/workContext/resource", "baseCommit", json!("A".repeat(40))),
            ("/workContext/resource", "baseCommit", json!("a".repeat(41))),
            ("/workContext/resource", "baseCommit", json!("g".repeat(64))),
            ("/workContext", "workIds", json!([])),
            ("/workContext", "workIds", json!(["a", "b", "a"])),
            ("/workContext", "workIds", json!(["a", ""])),
            ("/workContext", "workIds", json!(["a", 5])),
            ("/workContext", "workIds", json!(["   "])),
            ("/workContext", "workIds", json!(["a\u{007f}b"])),
            ("/workContext", "workIds", json!(["\u{0000}"])),
            ("/workContext", "workIds", json!(["a\n"])),
        ] {
            let mut invalid = input.clone();
            invalid.pointer_mut(pointer).unwrap()[key] = value;
            reject(invalid);
        }
        for pointer in ["/workContext", "/workContext/resource"] {
            for key in input.pointer(pointer).unwrap().as_object().unwrap().keys() {
                let mut invalid = input.clone();
                invalid
                    .pointer_mut(pointer)
                    .unwrap()
                    .as_object_mut()
                    .unwrap()
                    .remove(key);
                reject(invalid);
            }
        }
    }
}
