use orditela_sdk::defense::{
    cleanup_protected_path_shims, install_protected_path_shims, ORDITELA_DEFENSE_SHIM_DIR_ENV,
};
use serde_json::{json, Value};
use std::{
    io::Write,
    process::{Command, Stdio},
};

const BIN: &str = env!("CARGO_BIN_EXE_meshrix-entry");

#[test]
fn hook_abstains_and_blocks_without_bootstrap() {
    let dir = tempfile::tempdir().unwrap();
    let run = |harness: &str, payload: Value| {
        let mut child = Command::new(BIN)
            .env_clear()
            .env("HOME", dir.path())
            .current_dir(dir.path())
            .args(["defense-hook", "--harness", harness, "--workspace-root"])
            .arg(dir.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(payload.to_string().as_bytes())
            .unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success());
        serde_json::from_slice::<Value>(&output.stdout).unwrap()
    };
    let clean = json!({"tool_name":"Bash","tool_input":{"command":"git status"}});
    assert_eq!(run("claude", clean.clone()), json!({}));
    assert_eq!(
        run("cursor", clean),
        json!({"continue":true,"permission":"allow"})
    );
    for payload in [
        json!({"tool_name":"Bash","tool_input":{"command":"rm -rf /"}}),
        json!({"toolName":"Write","tool_input":{"file_path":".claude/settings.json"}}),
        json!({"toolCall":{"name":"Edit","rawInput":{"filePath":".codex/hooks.json"}}}),
    ] {
        assert_eq!(
            run("codex", payload)["hookSpecificOutput"]["permissionDecision"],
            "deny"
        );
    }
    for op in [">!", ">>!", "&>!", "&>>!"] {
        let payload = json!({"tool_name":"Bash","tool_input":{"command":format!("echo x {op}.claude/settings.json")}});
        assert_eq!(run("claude", payload)["decision"], "block");
    }
    assert_eq!(dir.path().read_dir().unwrap().count(), 0);
}

#[test]
fn hook_uses_explicit_then_environment_then_managed_policy() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let config = root.join("managed/managed.config.json");
    std::fs::create_dir(root.join("managed")).unwrap();
    let policy = root.join("policy.json");
    let run = |env: bool, explicit: bool, command: &str| {
        let mut cmd = Command::new(BIN);
        cmd.env_clear()
            .env("HOME", root)
            .arg("--data-dir")
            .arg(root)
            .args(["defense-hook", "--harness", "claude"]);
        if env {
            cmd.env("ORDITELA_DEFENSE_POLICY_PATH", &policy);
        }
        if explicit {
            cmd.arg("--policy-file").arg(&config);
        }
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let input = json!({"tool_name":"Bash","tool_input":{"command":command}});
        serde_json::to_writer(child.stdin.take().unwrap(), &input).unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success());
        serde_json::from_slice::<Value>(&output.stdout).unwrap()
    };
    assert_eq!(run(false, false, "rm scratch")["decision"], "block");
    std::fs::write(
        &config,
        br#"{"security":{"commandDefense":{"requireTrashForDeletes":false}}}"#,
    )
    .unwrap();
    assert_eq!(run(false, false, "rm scratch"), json!({}));
    assert_eq!(run(true, false, "git status")["decision"], "block");
    std::fs::write(&policy, br#"{"requireTrashForDeletes":true}"#).unwrap();
    assert_eq!(run(true, false, "rm scratch")["decision"], "block");
    assert_eq!(run(true, true, "rm scratch"), json!({}));
    assert_eq!(run(true, true, "rm -rf /")["decision"], "block");
    std::fs::write(
        &config,
        br#"{"security":{"commandDefense":{"enabled":"no"}}}"#,
    )
    .unwrap();
    assert_eq!(run(false, false, "git status")["decision"], "block");
}

#[cfg(unix)]
#[test]
fn protected_shims_refuse_wipes_and_delegate_safe_argv() {
    use std::{os::unix::fs::PermissionsExt, path::Path};
    let dir = tempfile::tempdir().unwrap();
    let shims =
        install_protected_path_shims(&dir.path().join("shims"), Path::new(BIN), "defense-shim")
            .unwrap();
    for path in [&shims, &shims.join("rm")] {
        assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o555);
    }
    // A harmless sentinel is the only possible delegate for the destructive test vector.
    let sentinel = dir.path().join("rm");
    std::fs::write(&sentinel, b"#!/bin/sh\nexit 91\n").unwrap();
    std::fs::set_permissions(&sentinel, std::fs::Permissions::from_mode(0o700)).unwrap();
    let policy_file = dir.path().join("policy.json");
    let run = |policy: &str, args: &[&str]| {
        std::fs::write(&policy_file, policy).unwrap();
        Command::new(shims.join("rm"))
            .args(args)
            .current_dir(dir.path())
            .env_clear()
            .env("HOME", dir.path())
            .env(ORDITELA_DEFENSE_SHIM_DIR_ENV, &shims)
            .env("ORDITELA_DEFENSE_POLICY_PATH", &policy_file)
            .env(
                "PATH",
                std::env::join_paths([shims.as_path(), dir.path()]).unwrap(),
            )
            .output()
            .unwrap()
            .status
            .code()
    };
    let relaxed = r#"{"requireTrashForDeletes":false,"blockedPatterns":["keep.txt"]}"#;
    assert_eq!(run(relaxed, &["scratch"]), Some(91));
    assert_eq!(run(relaxed, &["keep.txt"]), Some(126));
    assert_eq!(run(relaxed, &["-rf", "/"]), Some(126));
    assert_eq!(
        run(r#"{"requireTrashForDeletes":true}"#, &["scratch"]),
        Some(126)
    );
    assert_eq!(run("invalid", &["scratch"]), Some(126));
    let safe = Command::new(shims.join("dd"))
        .arg("count=0")
        .env_clear()
        .env("HOME", dir.path())
        .env(
            "PATH",
            std::env::join_paths([shims.as_path(), Path::new("/bin"), Path::new("/usr/bin")])
                .unwrap(),
        )
        .env(ORDITELA_DEFENSE_SHIM_DIR_ENV, &shims)
        .current_dir(dir.path())
        .output()
        .unwrap();
    assert!(
        safe.status.success(),
        "{}",
        String::from_utf8_lossy(&safe.stderr)
    );
    cleanup_protected_path_shims(&shims).unwrap();
}
