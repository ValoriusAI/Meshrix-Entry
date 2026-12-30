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
    let output = Command::new(shims.join("rm"))
        .args(["-rf", "/"])
        .current_dir(dir.path())
        .env_clear()
        .env("HOME", dir.path())
        .env(ORDITELA_DEFENSE_SHIM_DIR_ENV, &shims)
        .env(
            "PATH",
            std::env::join_paths([shims.as_path(), dir.path()]).unwrap(),
        )
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(126));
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
