use serde_json::Value;
use std::ffi::OsStr;
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::Mutex;
use std::time::Duration;
use tempfile::TempDir;
use zeroside_core::{Ledger, RootStatus};

static PROCESS_PROBE_LOCK: Mutex<()> = Mutex::new(());

fn zeroside_bin() -> &'static str {
    env!("CARGO_BIN_EXE_zeroside")
}

fn run_cli(args: &[&str], cwd: &Path, envs: &[(&str, &OsStr)], stdin_data: Option<&str>) -> Output {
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
        stdin.write_all(input.as_bytes()).expect("write hook stdin");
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

fn hook_payload(
    session_id: &str,
    tool_use_id: Option<&str>,
    cwd: &Path,
    command: Option<&str>,
) -> String {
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
                &[
                    "--state-dir",
                    &state_str,
                    "hook",
                    "claude-code",
                    "session-start",
                ],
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
            &[
                "--state-dir",
                &state_str,
                "hook",
                "claude-code",
                "pre-tool-use",
            ],
            &cwd,
            &envs,
            Some(&hook_payload(
                "sess-a",
                Some("ta"),
                &cwd,
                Some("npm install -g pkg-a"),
            )),
        ),
        "sess-a pre-tool-use",
    );

    // Session B captures PreToolUse, installs pkg-b, and finishes PostToolUse (removing sess-b snapshot file)
    // while Session B itself remains active.
    assert_success(
        &run_cli(
            &[
                "--state-dir",
                &state_str,
                "hook",
                "claude-code",
                "pre-tool-use",
            ],
            &cwd,
            &envs,
            Some(&hook_payload(
                "sess-b",
                Some("tb"),
                &cwd,
                Some("npm install -g pkg-b"),
            )),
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
            &[
                "--state-dir",
                &state_str,
                "hook",
                "claude-code",
                "post-tool-use",
            ],
            &cwd,
            &envs,
            Some(&hook_payload(
                "sess-b",
                Some("tb"),
                &cwd,
                Some("npm install -g pkg-b"),
            )),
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
            &[
                "--state-dir",
                &state_str,
                "hook",
                "claude-code",
                "post-tool-use",
            ],
            &cwd,
            &envs,
            Some(&hook_payload(
                "sess-a",
                Some("ta"),
                &cwd,
                Some("npm install -g pkg-a"),
            )),
        ),
        "sess-a post-tool-use",
    );

    for sid in ["sess-a", "sess-b"] {
        assert_success(
            &run_cli(
                &[
                    "--state-dir",
                    &state_str,
                    "hook",
                    "claude-code",
                    "session-end",
                ],
                &cwd,
                &envs,
                Some(&hook_payload(sid, None, &cwd, None)),
            ),
            "session-end",
        );
    }

    let scan_raw = assert_success(
        &run_cli(
            &["--state-dir", &state_str, "scan", "--json"],
            &cwd,
            &envs,
            None,
        ),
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
    assert!(
        npm_after.contains("pkg-a"),
        "pkg-a should require review before uninstall"
    );
}

struct ChildGuard(Option<Child>);

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self(Some(child))
    }

    fn try_wait(&mut self) -> Option<std::process::ExitStatus> {
        self.0
            .as_mut()
            .expect("child present")
            .try_wait()
            .expect("try_wait child")
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

struct DaemonGuard {
    state_dir: PathBuf,
    home_dir: PathBuf,
    cwd: PathBuf,
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        let state_str = self.state_dir.to_string_lossy().into_owned();
        let _ = run_cli(
            &["--state-dir", &state_str, "daemon", "stop"],
            &self.cwd,
            &[("HOME", self.home_dir.as_os_str())],
            None,
        );
        let pid_path = self.state_dir.join("run").join("zerosided.pid");
        if let Ok(raw) = fs::read_to_string(&pid_path)
            && let Ok(pid) = raw.trim().parse::<u32>()
            && pid > 1
        {
            let _ = Command::new("/bin/kill")
                .args(["-9", &pid.to_string()])
                .output();
        }
    }
}

fn short_temp_dir(prefix: &str) -> TempDir {
    let base = Path::new("/tmp");
    if base.is_dir() {
        tempfile::Builder::new()
            .prefix(prefix)
            .tempdir_in(base)
            .expect("create short tempdir in /tmp")
    } else {
        tempfile::Builder::new()
            .prefix(prefix)
            .tempdir()
            .expect("create tempdir")
    }
}

fn run_git(repo: &Path, args: &[&str]) {
    let out = Command::new("git")
        .args(args)
        .current_dir(repo)
        .env("ZEROSIDE_INTERNAL", "1")
        .env("GIT_AUTHOR_NAME", "zeroside-gate2")
        .env("GIT_AUTHOR_EMAIL", "gate2@zeroside.dev")
        .env("GIT_COMMITTER_NAME", "zeroside-gate2")
        .env("GIT_COMMITTER_EMAIL", "gate2@zeroside.dev")
        .output()
        .expect("run git");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn daemon_sweep_protects_live_process_in_dirty_worktree_for_crashed_session() {
    let _lock = PROCESS_PROBE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = short_temp_dir("zsg2d-");
    let fake_home = tmp.path().join("h");
    let state_dir = tmp.path().join("s");
    let repo = tmp.path().join("r");
    for d in [&fake_home, &state_dir, &repo] {
        fs::create_dir_all(d).expect("mkdir");
    }

    run_git(&repo, &["init", "-b", "main"]);
    fs::write(repo.join("README.md"), "base\n").unwrap();
    run_git(&repo, &["add", "."]);
    run_git(&repo, &["commit", "-m", "init"]);

    let wt_dirty = tmp.path().join("wt-dirty");
    run_git(
        &repo,
        &[
            "worktree",
            "add",
            "-b",
            "agent/dirty",
            &wt_dirty.to_string_lossy(),
        ],
    );
    fs::write(wt_dirty.join("unsaved.txt"), "important work\n").unwrap();

    let state_str = state_dir.to_string_lossy().into_owned();
    let envs: Vec<(&str, &OsStr)> = vec![("HOME", fake_home.as_os_str())];

    assert_success(
        &run_cli(
            &[
                "--state-dir",
                &state_str,
                "hook",
                "claude-code",
                "session-start",
            ],
            &repo,
            &envs,
            Some(&hook_payload("sess-crashed-wt", None, &repo, None)),
        ),
        "session-start",
    );

    // Transition session root to `Crashed` (as happens after wrap SIGINT or grace expiry).
    let ledger = Ledger::open(&state_dir.join("ledger.db")).unwrap();
    assert!(
        ledger
            .mark_root_status("sess-crashed-wt", RootStatus::Crashed)
            .unwrap()
    );
    drop(ledger);

    // Spawn an unsigned long-lived child process inside the dirty worktree tagged with the crashed session.
    let child = Command::new(zeroside_bin())
        .args(["--state-dir", &state_str, "mcp"])
        .current_dir(&wt_dirty)
        .env("HOME", &fake_home)
        .env("ZEROSIDE_SESSION_ID", "sess-crashed-wt")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn helper process inside dirty worktree");
    let mut child_guard = ChildGuard::new(child);

    let _daemon_guard = DaemonGuard {
        state_dir: state_dir.clone(),
        home_dir: fake_home.clone(),
        cwd: repo.clone(),
    };

    assert_success(
        &run_cli(
            &[
                "--state-dir",
                &state_str,
                "daemon",
                "start",
                "--no-docker-events",
                "--poll-interval-ms",
                "150",
                "--json",
            ],
            &repo,
            &envs,
            None,
        ),
        "daemon start",
    );

    std::thread::sleep(Duration::from_millis(600));
    assert!(
        child_guard.try_wait().is_none(),
        "daemon must NEVER auto-kill a live process running inside a dirty/protected worktree even when the owning session is Crashed"
    );
}

#[test]
fn clean_provider_process_filter_protects_live_process_in_dirty_worktree() {
    let _lock = PROCESS_PROBE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = TempDir::new().expect("tempdir");
    let fake_home = tmp.path().join("home");
    let state_dir = tmp.path().join("state");
    let repo = tmp.path().join("repo");
    for d in [&fake_home, &state_dir, &repo] {
        fs::create_dir_all(d).expect("mkdir");
    }

    run_git(&repo, &["init", "-b", "main"]);
    fs::write(repo.join("README.md"), "base\n").unwrap();
    run_git(&repo, &["add", "."]);
    run_git(&repo, &["commit", "-m", "init"]);

    let wt_dirty = tmp.path().join("wt-dirty");
    run_git(
        &repo,
        &[
            "worktree",
            "add",
            "-b",
            "agent/dirty",
            &wt_dirty.to_string_lossy(),
        ],
    );
    fs::write(wt_dirty.join("unsaved.txt"), "important work\n").unwrap();

    let state_str = state_dir.to_string_lossy().into_owned();
    let repo_str = repo.to_string_lossy().into_owned();
    let envs: Vec<(&str, &OsStr)> = vec![("HOME", fake_home.as_os_str())];

    for event in ["session-start", "session-end"] {
        assert_success(
            &run_cli(
                &["--state-dir", &state_str, "hook", "claude-code", event],
                &repo,
                &envs,
                Some(&hook_payload("sess-ended-wt", None, &repo, None)),
            ),
            event,
        );
    }

    let child = Command::new(zeroside_bin())
        .args(["--state-dir", &state_str, "mcp"])
        .current_dir(&wt_dirty)
        .env("HOME", &fake_home)
        .env("ZEROSIDE_SESSION_ID", "sess-ended-wt")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn helper process inside dirty worktree");
    let mut child_guard = ChildGuard::new(child);

    // Filtered `clean --provider process --repo <repo> --apply --yes` must still honor
    // the Git Safety Gate and keep the live process inside the dirty worktree alive.
    let clean_raw = assert_success(
        &run_cli(
            &[
                "--state-dir",
                &state_str,
                "clean",
                "--provider",
                "process",
                "--repo",
                &repo_str,
                "--apply",
                "--yes",
                "--json",
            ],
            &repo,
            &envs,
            None,
        ),
        "clean --provider process --apply --yes",
    );
    let receipts: Vec<Value> = serde_json::from_str(&clean_raw).expect("parse receipts");
    assert!(
        receipts.is_empty(),
        "clean --provider process must not kill process inside dirty worktree: {receipts:?}"
    );
    assert!(
        child_guard.try_wait().is_none(),
        "live process inside dirty worktree was killed by `clean --provider process --apply --yes`"
    );
}
