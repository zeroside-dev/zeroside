use serde_json::Value;
use std::ffi::OsStr;
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use tempfile::TempDir;

fn zeroside_bin() -> &'static str {
    env!("CARGO_BIN_EXE_zeroside")
}

fn run_cli(
    args: &[&str],
    cwd: &Path,
    envs: &[(&str, &OsStr)],
    stdin_data: Option<&str>,
) -> Output {
    let mut cmd = Command::new(zeroside_bin());
    cmd.args(args)
        .current_dir(cwd)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in envs {
        cmd.env(k, v);
    }
    if stdin_data.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }

    let mut child = cmd.spawn().expect("spawn zeroside binary");
    if let Some(input) = stdin_data
        && let Some(mut stdin) = child.stdin.take()
    {
        stdin
            .write_all(input.as_bytes())
            .expect("write hook stdin");
    }
    child.wait_with_output().expect("wait for zeroside binary")
}

fn assert_success(out: &Output, context: &str) -> String {
    assert!(
        out.status.success(),
        "{context} failed (exit={:?}):\nstdout:\n{}\nstderr:\n{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn hook_payload(session_id: &str, tool_use_id: Option<&str>, cwd: &Path, command: Option<&str>) -> String {
    let mut obj = serde_json::json!({
        "session_id": session_id,
        "cwd": cwd,
    });
    if let Some(tuid) = tool_use_id {
        obj["tool_use_id"] = Value::String(tuid.to_string());
    }
    if let Some(cmd) = command {
        obj["tool_name"] = Value::String("Bash".to_string());
        obj["tool_input"] = serde_json::json!({ "command": cmd });
    }
    obj.to_string()
}

#[test]
fn concurrent_hook_active_session_downgrades_confidence_to_medium() {
    let tmp = TempDir::new().expect("temp dir");
    let fake_home = tmp.path().join("home");
    let state_dir = tmp.path().join("state");
    let bin_dir = tmp.path().join("bin");
    let cwd = tmp.path().join("project");
    let npm_root = fake_home.join(".npm-global");
    for d in [&fake_home, &state_dir, &bin_dir, &cwd, &npm_root] {
        fs::create_dir_all(d).expect("create test subdir");
    }

    // Disable ephemeral_prefix so global npm installs rely on HookDiff confidence.
    fs::write(state_dir.join("config.toml"), "ephemeral_prefix = false\n")
        .expect("write config.toml");

    let npm_state = npm_root.join("installed.json");
    fs::write(
        &npm_state,
        r#"{"dependencies":{"typescript":{"version":"5.6.0"}}}"#,
    )
    .expect("write initial npm state");

    let npm_shim = bin_dir.join("npm");
    fs::write(
        &npm_shim,
        format!(
            r#"#!/bin/sh
STATE="{}"
case "$1" in
  list)
    cat "$STATE"
    ;;
  install)
    PKG="$3"
    python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); d["dependencies"][sys.argv[2]]={{"version":"1.0.0"}}; json.dump(d,open(sys.argv[1],"w"))' "$STATE" "$PKG"
    ;;
  uninstall)
    PKG="$3"
    python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); d["dependencies"].pop(sys.argv[2],None); json.dump(d,open(sys.argv[1],"w"))' "$STATE" "$PKG"
    ;;
esac
"#,
            npm_state.display()
        ),
    )
    .expect("write npm shim");
    let mut perms = fs::metadata(&npm_shim).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&npm_shim, perms).unwrap();

    let isolated_path = format!("{}:/usr/bin:/bin", bin_dir.display());
    let state_str = state_dir.to_string_lossy().into_owned();
    let envs: Vec<(&str, &OsStr)> = vec![
        ("HOME", fake_home.as_os_str()),
        ("PATH", OsStr::new(&isolated_path)),
    ];

    // Both sessions start concurrently and are active in `gc_roots`.
    for sid in ["sess-a", "sess-b"] {
        assert_success(
            &run_cli(
                &["--state-dir", &state_str, "hook", "claude-code", "session-start"],
                &cwd,
                &envs,
                Some(&hook_payload(sid, None, &cwd, None)),
            ),
            "session-start",
        );
    }

    // Session A captures PreToolUse snapshot.
    assert_success(
        &run_cli(
            &["--state-dir", &state_str, "hook", "claude-code", "pre-tool-use"],
            &cwd,
            &envs,
            Some(&hook_payload("sess-a", Some("ta"), &cwd, Some("npm install -g pkg-a"))),
        ),
        "sess-a pre-tool-use",
    );

    // Session B captures PreToolUse, installs pkg-b, and finishes PostToolUse (removing sess-b snapshot file)
    // while Session B itself remains active.
    assert_success(
        &run_cli(
            &["--state-dir", &state_str, "hook", "claude-code", "pre-tool-use"],
            &cwd,
            &envs,
            Some(&hook_payload("sess-b", Some("tb"), &cwd, Some("npm install -g pkg-b"))),
        ),
        "sess-b pre-tool-use",
    );
    assert!(
        Command::new(&npm_shim)
            .args(["install", "-g", "pkg-b"])
            .status()
            .unwrap()
            .success()
    );
    assert_success(
        &run_cli(
            &["--state-dir", &state_str, "hook", "claude-code", "post-tool-use"],
            &cwd,
            &envs,
            Some(&hook_payload("sess-b", Some("tb"), &cwd, Some("npm install -g pkg-b"))),
        ),
        "sess-b post-tool-use",
    );

    // Session A installs pkg-a and finishes PostToolUse while Session B is STILL active.
    assert!(
        Command::new(&npm_shim)
            .args(["install", "-g", "pkg-a"])
            .status()
            .unwrap()
            .success()
    );
    assert_success(
        &run_cli(
            &["--state-dir", &state_str, "hook", "claude-code", "post-tool-use"],
            &cwd,
            &envs,
            Some(&hook_payload("sess-a", Some("ta"), &cwd, Some("npm install -g pkg-a"))),
        ),
        "sess-a post-tool-use",
    );

    for sid in ["sess-a", "sess-b"] {
        assert_success(
            &run_cli(
                &["--state-dir", &state_str, "hook", "claude-code", "session-end"],
                &cwd,
                &envs,
                Some(&hook_payload(sid, None, &cwd, None)),
            ),
            "session-end",
        );
    }

    let scan_raw = assert_success(
        &run_cli(&["--state-dir", &state_str, "scan", "--json"], &cwd, &envs, None),
        "scan --json",
    );
    let scanned: Vec<Value> = serde_json::from_str(&scan_raw).expect("parse scan JSON");
    let pkg_a = scanned
        .iter()
        .find(|v| v["target_key"] == "npm-global:pkg-a")
        .expect("pkg-a present in scan");
    assert_eq!(
        pkg_a["confidence"], "medium",
        "concurrent active session during PostToolUse must downgrade High -> Medium: {pkg_a}"
    );

    // Plain `clean --apply --yes` without `--include-review` must NOT auto-uninstall Medium-confidence packages.
    let clean_raw = assert_success(
        &run_cli(
            &[
                "--state-dir",
                &state_str,
                "clean",
                "--provider",
                "npm-global",
                "--apply",
                "--yes",
                "--json",
            ],
            &cwd,
            &envs,
            None,
        ),
        "plain clean --apply --yes",
    );
    let receipts: Vec<Value> = serde_json::from_str(&clean_raw).expect("parse clean receipts");
    assert!(
        receipts.is_empty(),
        "plain clean without --include-review must skip Medium-confidence concurrent packages, got: {receipts:?}"
    );
    let npm_after = fs::read_to_string(&npm_state).expect("read npm state");
    assert!(npm_after.contains("pkg-a"), "pkg-a should require review before uninstall");
}
