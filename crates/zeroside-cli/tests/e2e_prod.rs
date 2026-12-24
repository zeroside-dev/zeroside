use serde_json::{Value, json};
use std::ffi::OsStr;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::TempDir;
use zeroside_core::{
    Attribution, Confidence, GcRoot, Ledger, OwnershipEdge, ResourceKind, ResourceRecord,
    ResourceState, RiskLevel, RootKind, RootStatus, new_id, now_unix_secs,
};

fn zeroside_bin() -> &'static str {
    env!("CARGO_BIN_EXE_zeroside")
}

struct ChildGuard(Option<Child>);

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self(Some(child))
    }

    fn id(&self) -> u32 {
        self.0.as_ref().expect("child present").id()
    }

    fn try_wait(&mut self) -> Option<std::process::ExitStatus> {
        self.0
            .as_mut()
            .expect("child present")
            .try_wait()
            .expect("try_wait child")
    }

    fn wait_status(&mut self) -> std::process::ExitStatus {
        self.0
            .take()
            .expect("child present")
            .wait()
            .expect("wait child")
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
    stopped: bool,
}

impl DaemonGuard {
    fn new(state_dir: PathBuf, home_dir: PathBuf, cwd: PathBuf) -> Self {
        Self {
            state_dir,
            home_dir,
            cwd,
            stopped: false,
        }
    }

    fn mark_stopped(&mut self) {
        self.stopped = true;
    }
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        if self.stopped {
            return;
        }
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

fn is_pid_alive(pid: u32) -> bool {
    if pid <= 1 {
        return false;
    }
    Command::new("/bin/kill")
        .args(["-0", &pid.to_string()])
        .env("ZEROSIDE_INTERNAL", "1")
        .output()
        .map(|out| out.status.success())
        .unwrap_or(false)
}

fn wait_until(timeout: Duration, mut pred: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if pred() {
            return true;
        }
        thread::sleep(Duration::from_millis(40));
    }
    pred()
}

fn run_cli(args: &[&str], cwd: &Path, envs: &[(&str, &OsStr)], stdin_data: Option<&str>) -> Output {
    let mut cmd = Command::new(zeroside_bin());
    cmd.args(args)
        .current_dir(cwd)
        .env_remove("ZEROSIDE_STATE_DIR")
        .env_remove("ZEROSIDE_SESSION_ID")
        .env_remove("DOCKER_HOST")
        .env_remove("CLAUDE_ENV_FILE")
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
            .expect("write zeroside stdin");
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

fn run_git(repo: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .args(args)
        .current_dir(repo)
        .env("ZEROSIDE_INTERNAL", "1")
        .env("GIT_AUTHOR_NAME", "zeroside-e2e")
        .env("GIT_AUTHOR_EMAIL", "e2e@zeroside.dev")
        .env("GIT_COMMITTER_NAME", "zeroside-e2e")
        .env("GIT_COMMITTER_EMAIL", "e2e@zeroside.dev")
        .output()
        .expect("run git");
    assert!(
        out.status.success(),
        "git {:?} failed:\nstdout:\n{}\nstderr:\n{}",
        args,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

struct McpClient {
    child: Option<Child>,
    stdin: Option<ChildStdin>,
    reader: BufReader<ChildStdout>,
}

impl McpClient {
    fn spawn(state_dir: &Path, home_dir: &Path, cwd: &Path) -> Self {
        let state_str = state_dir.to_string_lossy().into_owned();
        let mut child = Command::new(zeroside_bin())
            .args(["--state-dir", &state_str, "mcp"])
            .current_dir(cwd)
            .env_remove("ZEROSIDE_STATE_DIR")
            .env_remove("ZEROSIDE_SESSION_ID")
            .env_remove("DOCKER_HOST")
            .env("HOME", home_dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn zeroside mcp");

        let stdin = child.stdin.take().expect("mcp stdin");
        let stdout = child.stdout.take().expect("mcp stdout");
        Self {
            child: Some(child),
            stdin: Some(stdin),
            reader: BufReader::new(stdout),
        }
    }

    fn send_raw(&mut self, msg: &Value) {
        let stdin = self.stdin.as_mut().expect("mcp stdin open");
        let encoded = serde_json::to_string(msg).expect("encode json-rpc");
        writeln!(stdin, "{encoded}").expect("write json-rpc line");
        stdin.flush().expect("flush mcp stdin");
    }

    fn send_notification(&mut self, method: &str, params: Option<Value>) {
        let mut msg = json!({
            "jsonrpc": "2.0",
            "method": method,
        });
        if let Some(p) = params {
            msg["params"] = p;
        }
        self.send_raw(&msg);
    }

    fn request(&mut self, id: u64, method: &str, params: Option<Value>) -> Value {
        let mut msg = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
        });
        if let Some(p) = params {
            msg["params"] = p;
        }
        self.send_raw(&msg);

        let mut line = String::new();
        let n = self
            .reader
            .read_line(&mut line)
            .expect("read json-rpc response line");
        assert!(n > 0, "unexpected EOF from zeroside mcp");
        serde_json::from_str(line.trim()).expect("parse json-rpc response JSON")
    }
}

impl Drop for McpClient {
    fn drop(&mut self) {
        drop(self.stdin.take());
        if let Some(mut child) = self.child.take() {
            let _ = child.wait();
        }
    }
}

fn make_resource(
    id: &str,
    provider: &str,
    kind: ResourceKind,
    target_key: &str,
    display_name: &str,
    state: ResourceState,
) -> ResourceRecord {
    let now = now_unix_secs();
    ResourceRecord {
        id: id.to_string(),
        provider: provider.to_string(),
        kind,
        target_key: target_key.to_string(),
        display_name: display_name.to_string(),
        trigger_cmd: None,
        confidence: Confidence::Exact,
        risk_level: RiskLevel::Low,
        state,
        memory_bytes: 0,
        disk_bytes: 1024,
        rollback_recipe: json!({}),
        created_at: now,
        updated_at: now,
    }
}

#[test]
fn doctor_json_checks_ledger_integrity_counts_hooks_and_tools() {
    let tmp = TempDir::new().expect("tempdir");
    let fake_home = tmp.path().join("home");
    let state_dir = tmp.path().join("state");
    let cwd = tmp.path().join("work");
    for d in [&fake_home, &state_dir, &cwd] {
        fs::create_dir_all(d).expect("mkdir");
    }

    let state_str = state_dir.to_string_lossy().into_owned();
    let envs = [("HOME", fake_home.as_os_str())];

    // 1. Fresh state dir: read-only check must not create ledger.db.
    let raw_initial = assert_success(
        &run_cli(
            &["--state-dir", &state_str, "doctor", "--json"],
            &cwd,
            &envs,
            None,
        ),
        "doctor --json (fresh)",
    );
    let initial: Value = serde_json::from_str(&raw_initial).expect("parse doctor JSON");
    assert_eq!(initial["healthy"], Value::Bool(true));
    assert_eq!(initial["ledger"]["exists"], Value::Bool(false));
    assert!(!state_dir.join("ledger.db").exists());
    assert_eq!(initial["agent_hooks"].as_array().unwrap().len(), 4);
    assert!(
        initial["tools"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["name"] == "git" && t["available"] == Value::Bool(true))
    );

    // 2. Populate ledger, trash staging dir, and install Claude hook in isolated HOME.
    let db_path = state_dir.join("ledger.db");
    let trash_dir = state_dir.join("trash");
    let ledger = Ledger::open(&db_path).expect("open ledger");

    let r_active = make_resource(
        &new_id(),
        "temp",
        ResourceKind::FsEntry,
        "/tmp/doc-active",
        "doc-active",
        ResourceState::Active,
    );
    let r_ignored = make_resource(
        &new_id(),
        "temp",
        ResourceKind::FsEntry,
        "/tmp/doc-ignored",
        "doc-ignored",
        ResourceState::Active,
    );
    let r_promoted = make_resource(
        &new_id(),
        "brew",
        ResourceKind::GlobalPackage,
        "brew:jq",
        "jq",
        ResourceState::Active,
    );
    ledger.upsert_resource(&r_active).unwrap();
    ledger.upsert_resource(&r_ignored).unwrap();
    ledger.upsert_resource(&r_promoted).unwrap();
    ledger.ignore_resource(&r_ignored.id).unwrap();
    ledger.promote_resource(&r_promoted.id).unwrap();
    drop(ledger);

    fs::create_dir_all(trash_dir.join("rcpt-incomplete.tmp.xyz")).unwrap();
    fs::create_dir_all(fake_home.join(".claude")).unwrap();
    assert_success(
        &run_cli(
            &["init", "--agent", "claude-code", "--json"],
            &cwd,
            &envs,
            None,
        ),
        "init claude-code",
    );

    let raw_populated = assert_success(
        &run_cli(
            &["--state-dir", &state_str, "doctor", "--json"],
            &cwd,
            &envs,
            None,
        ),
        "doctor --json (populated)",
    );
    let populated: Value = serde_json::from_str(&raw_populated).expect("parse doctor JSON");
    assert_eq!(populated["healthy"], Value::Bool(true));
    assert_eq!(populated["ledger"]["exists"], Value::Bool(true));
    assert_eq!(populated["ledger"]["health"]["ok"], Value::Bool(true));
    assert_eq!(
        populated["ledger"]["resource_counts"]["active_unreachable"],
        1
    );
    assert_eq!(populated["ledger"]["resource_counts"]["ignored"], 1);
    assert_eq!(populated["ledger"]["resource_counts"]["promoted"], 1);
    assert_eq!(populated["trash"]["incomplete_staging_dirs"], 1);

    let claude_hook = populated["agent_hooks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|h| h["agent"] == "claude-code")
        .expect("claude-code hook entry");
    assert_eq!(claude_hook["detected"], Value::Bool(true));
    assert_eq!(claude_hook["configured"], Value::Bool(true));
    assert_eq!(claude_hook["bin_exists"], Value::Bool(true));
}

#[test]
fn ignore_and_unignore_filter_scan_and_clean_with_json_output() {
    let tmp = TempDir::new().expect("tempdir");
    let fake_home = tmp.path().join("home");
    let state_dir = tmp.path().join("state");
    let repo = tmp.path().join("repo");
    for d in [&fake_home, &state_dir, &repo] {
        fs::create_dir_all(d).expect("mkdir");
    }

    run_git(&repo, &["init"]);
    fs::write(repo.join("README.md"), "# test\n").unwrap();
    run_git(&repo, &["add", "README.md"]);
    run_git(&repo, &["commit", "-m", "init"]);

    let scratch = repo.join("debug.zeroside.tmp");
    fs::write(&scratch, "keep-when-ignored").unwrap();

    let state_str = state_dir.to_string_lossy().into_owned();
    let repo_str = repo.to_string_lossy().into_owned();
    let envs = [("HOME", fake_home.as_os_str())];

    let scan1_raw = assert_success(
        &run_cli(
            &[
                "--state-dir",
                &state_str,
                "scan",
                "--repo",
                &repo_str,
                "--provider",
                "temp",
                "--json",
            ],
            &repo,
            &envs,
            None,
        ),
        "initial scan --json",
    );
    let scan1: Vec<Value> = serde_json::from_str(&scan1_raw).unwrap();
    let target = scan1
        .iter()
        .find(|v| v["display_name"] == "debug.zeroside.tmp")
        .expect("temp file scanned");
    let res_id = target["id"].as_str().unwrap().to_string();

    // Ignore via CLI --json
    let ign_raw = assert_success(
        &run_cli(
            &["--state-dir", &state_str, "--json", "ignore", &res_id],
            &repo,
            &envs,
            None,
        ),
        "ignore --json",
    );
    let ign: Vec<Value> = serde_json::from_str(&ign_raw).unwrap();
    assert_eq!(ign.len(), 1);
    assert_eq!(ign[0]["state"], "ignored");

    // Ignored resource must be excluded from scan and clean
    let scan2_raw = assert_success(
        &run_cli(
            &[
                "--state-dir",
                &state_str,
                "scan",
                "--repo",
                &repo_str,
                "--provider",
                "temp",
                "--json",
            ],
            &repo,
            &envs,
            None,
        ),
        "scan while ignored",
    );
    let scan2: Vec<Value> = serde_json::from_str(&scan2_raw).unwrap();
    assert!(
        !scan2.iter().any(|v| v["id"] == res_id),
        "ignored item must not appear in scan: {scan2:?}"
    );

    assert_success(
        &run_cli(
            &[
                "--state-dir",
                &state_str,
                "clean",
                "--repo",
                &repo_str,
                "--provider",
                "temp",
                "--apply",
                "--yes",
                "--json",
            ],
            &repo,
            &envs,
            None,
        ),
        "clean while ignored",
    );
    assert!(
        scratch.is_file(),
        "ignored file must not be deleted by clean"
    );

    // Unignore -> reappears in scan
    let unign_raw = assert_success(
        &run_cli(
            &["--state-dir", &state_str, "--json", "unignore", &res_id],
            &repo,
            &envs,
            None,
        ),
        "unignore --json",
    );
    let unign: Vec<Value> = serde_json::from_str(&unign_raw).unwrap();
    assert_eq!(unign.len(), 1);
    assert_eq!(unign[0]["state"], "active");

    let scan3_raw = assert_success(
        &run_cli(
            &[
                "--state-dir",
                &state_str,
                "scan",
                "--repo",
                &repo_str,
                "--provider",
                "temp",
                "--json",
            ],
            &repo,
            &envs,
            None,
        ),
        "scan after unignore",
    );
    let scan3: Vec<Value> = serde_json::from_str(&scan3_raw).unwrap();
    assert!(scan3.iter().any(|v| v["id"] == res_id));

    // Ignoring a nonexistent resource fails cleanly
    let bad = run_cli(
        &["--state-dir", &state_str, "ignore", "nonexistent-id"],
        &repo,
        &envs,
        None,
    );
    assert!(!bad.status.success());
}

#[test]
fn init_check_install_and_uninstall_preserve_user_hooks_in_isolated_home() {
    let tmp = TempDir::new().expect("tempdir");
    let fake_home = tmp.path().join("home");
    let state_dir = tmp.path().join("state");
    let cwd = tmp.path().join("work");
    let claude_dir = fake_home.join(".claude");
    let codex_dir = fake_home.join(".codex");
    for d in [&fake_home, &state_dir, &cwd, &claude_dir, &codex_dir] {
        fs::create_dir_all(d).expect("mkdir");
    }

    let claude_cfg = claude_dir.join("settings.json");
    let original_claude = json!({
        "model": "claude-sonnet",
        "hooks": {
            "PreToolUse": [
                {
                    "matcher": "Bash",
                    "hooks": [
                        {
                            "type": "command",
                            "command": "echo user-custom-pre-hook"
                        }
                    ]
                }
            ]
        }
    });
    fs::write(
        &claude_cfg,
        serde_json::to_string_pretty(&original_claude).unwrap(),
    )
    .unwrap();

    let codex_cfg = codex_dir.join("hooks.json");
    fs::write(&codex_cfg, r#"{"userSetting":true}"#).unwrap();

    let state_str = state_dir.to_string_lossy().into_owned();
    let envs = [("HOME", fake_home.as_os_str())];

    // 1. init --check before install
    let check1_raw = assert_success(
        &run_cli(
            &["--state-dir", &state_str, "init", "--check", "--json"],
            &cwd,
            &envs,
            None,
        ),
        "init --check before install",
    );
    let check1: Vec<Value> = serde_json::from_str(&check1_raw).unwrap();
    let claude1 = check1.iter().find(|e| e["agent"] == "claude-code").unwrap();
    assert_eq!(claude1["detected"], true);
    assert_eq!(claude1["configured"], false);

    // 2. init install (writes backups + preserves user hooks)
    let install_raw = assert_success(
        &run_cli(
            &["--state-dir", &state_str, "init", "--json"],
            &cwd,
            &envs,
            None,
        ),
        "init install",
    );
    let installed: Vec<Value> = serde_json::from_str(&install_raw).unwrap();
    let claude_inst = installed
        .iter()
        .find(|e| e["agent"] == "claude-code")
        .unwrap();
    assert_eq!(claude_inst["changed"], true);
    let backup1 = PathBuf::from(claude_inst["backup_path"].as_str().unwrap());
    assert!(backup1.is_file());
    let backup_json: Value = serde_json::from_str(&fs::read_to_string(&backup1).unwrap()).unwrap();
    assert_eq!(backup_json, original_claude);

    let claude_after_install = fs::read_to_string(&claude_cfg).unwrap();
    assert!(claude_after_install.contains("echo user-custom-pre-hook"));
    assert!(claude_after_install.contains("claude-sonnet"));

    // 3. init --check after install
    let check2_raw = assert_success(
        &run_cli(
            &["--state-dir", &state_str, "init", "--check", "--json"],
            &cwd,
            &envs,
            None,
        ),
        "init --check after install",
    );
    let check2: Vec<Value> = serde_json::from_str(&check2_raw).unwrap();
    for agent_name in ["claude-code", "codex"] {
        let entry = check2.iter().find(|e| e["agent"] == agent_name).unwrap();
        assert_eq!(entry["configured"], true);
        assert_eq!(entry["bin_exists"], true);
        assert_eq!(entry["configured_events"], entry["expected_events"]);
    }

    // 4. Idempotent re-init
    let reinstall_raw = assert_success(
        &run_cli(
            &["--state-dir", &state_str, "init", "--json"],
            &cwd,
            &envs,
            None,
        ),
        "idempotent re-init",
    );
    let reinstalled: Vec<Value> = serde_json::from_str(&reinstall_raw).unwrap();
    assert!(reinstalled.iter().all(|e| e["changed"] == false));

    // 5. init --uninstall removes zeroside hooks while preserving user hooks & keys
    let uninstall_raw = assert_success(
        &run_cli(
            &["--state-dir", &state_str, "init", "--uninstall", "--json"],
            &cwd,
            &envs,
            None,
        ),
        "init --uninstall",
    );
    let uninstalled: Vec<Value> = serde_json::from_str(&uninstall_raw).unwrap();
    let claude_uninst = uninstalled
        .iter()
        .find(|e| e["agent"] == "claude-code")
        .unwrap();
    assert_eq!(claude_uninst["changed"], true);
    assert!(claude_uninst["removed_count"].as_u64().unwrap() >= 5);
    assert!(Path::new(claude_uninst["backup_path"].as_str().unwrap()).is_file());

    let claude_final = fs::read_to_string(&claude_cfg).unwrap();
    assert!(claude_final.contains("echo user-custom-pre-hook"));
    assert!(claude_final.contains("claude-sonnet"));
    assert!(!claude_final.contains("zeroside"));

    let codex_final = fs::read_to_string(&codex_cfg).unwrap();
    assert!(codex_final.contains("userSetting"));
    assert!(!codex_final.contains("zeroside"));

    let check3_raw = assert_success(
        &run_cli(
            &["--state-dir", &state_str, "init", "--check", "--json"],
            &cwd,
            &envs,
            None,
        ),
        "init --check after uninstall",
    );
    let check3: Vec<Value> = serde_json::from_str(&check3_raw).unwrap();
    let claude3 = check3.iter().find(|e| e["agent"] == "claude-code").unwrap();
    assert_eq!(claude3["configured"], false);
    assert_eq!(claude3["configured_events"], 0);
}

#[test]
fn hook_malformed_json_is_non_blocking_and_lazy_pre_tool_creates_session_root() {
    let tmp = TempDir::new().expect("tempdir");
    let fake_home = tmp.path().join("home");
    let state_dir = tmp.path().join("state");
    let cwd = tmp.path().join("work");
    for d in [&fake_home, &state_dir, &cwd] {
        fs::create_dir_all(d).expect("mkdir");
    }

    let state_str = state_dir.to_string_lossy().into_owned();
    let env_file = tmp.path().join("claude.env");
    let envs = [("HOME", fake_home.as_os_str())];

    // 1. Malformed JSON stdin must exit 0 and output `{}`.
    let bad_out = run_cli(
        &[
            "--state-dir",
            &state_str,
            "hook",
            "claude-code",
            "pre-tool-use",
        ],
        &cwd,
        &envs,
        Some("{not-valid-json!!!"),
    );
    let bad_stdout = assert_success(&bad_out, "hook malformed JSON");
    assert_eq!(bad_stdout.trim(), "{}");

    // 2. SessionStart with CLAUDE_ENV_FILE creates `prefix_dir` and exports `NPM_CONFIG_PREFIX`.
    let claude_envs = [
        ("HOME", fake_home.as_os_str()),
        ("CLAUDE_ENV_FILE", env_file.as_os_str()),
    ];
    let ss_sid = "sess-claude-start";
    let ss_payload = json!({
        "session_id": ss_sid,
        "cwd": cwd,
    })
    .to_string();
    let ss_out = assert_success(
        &run_cli(
            &[
                "--state-dir",
                &state_str,
                "hook",
                "claude-code",
                "session-start",
            ],
            &cwd,
            &claude_envs,
            Some(&ss_payload),
        ),
        "hook session-start",
    );
    assert_eq!(ss_out.trim(), "{}");
    let env_contents = fs::read_to_string(&env_file).expect("CLAUDE_ENV_FILE written");
    assert!(env_contents.contains("ZEROSIDE_SESSION_ID"));
    assert!(env_contents.contains("NPM_CONFIG_PREFIX"));
    let ledger = Ledger::open(&state_dir.join("ledger.db")).unwrap();
    let ss_root = ledger
        .get_root(ss_sid)
        .unwrap()
        .expect("session-start created gc_root");
    let ss_prefix = ss_root
        .prefix_dir
        .expect("session-start populated prefix_dir");
    assert!(ss_prefix.join("npm").join("bin").is_dir());
    drop(ledger);

    // 3. Lazy PreToolUse without prior SessionStart (using Cursor alias `composer_id` & `input.command`)
    // must auto-create the session root, create `sessions/<id>/tmp`, capture `root_pid`, and keep
    // `prefix_dir` as `None` so global installs without SessionStart prefix routing are still diffed.
    let lazy_sid = "cursor-lazy-sess-1";
    let my_pid = std::process::id();
    let lazy_payload = json!({
        "composer_id": lazy_sid,
        "agent_pid": my_pid,
        "cwd": cwd,
        "input": { "command": "npm install -g typescript" }
    })
    .to_string();
    let pre_out = assert_success(
        &run_cli(
            &["--state-dir", &state_str, "hook", "cursor", "pre-tool-use"],
            &cwd,
            &envs,
            Some(&lazy_payload),
        ),
        "hook lazy cursor pre-tool-use",
    );
    let pre_json: Value =
        serde_json::from_str(pre_out.trim()).expect("cursor pre-tool-use outputs valid JSON");
    assert_eq!(pre_json, json!({ "permission": "allow" }));

    let ledger = Ledger::open(&state_dir.join("ledger.db")).unwrap();
    let root = ledger
        .get_root(lazy_sid)
        .unwrap()
        .expect("lazy PreToolUse created gc_root");
    assert_eq!(root.status, RootStatus::Active);
    assert_eq!(root.root_pid, Some(my_pid));
    assert!(
        root.prefix_dir.is_none(),
        "lazy PreToolUse must keep prefix_dir=None so global installs are still captured"
    );
    assert!(
        state_dir
            .join("sessions")
            .join(lazy_sid)
            .join("tmp")
            .is_dir(),
        "lazy PreToolUse must create sessions/<id>/tmp on disk"
    );
    drop(ledger);

    // 4. SessionEnd transitions session root to Ended cleanly.
    let end_payload = json!({ "composer_id": lazy_sid }).to_string();
    let end_out = assert_success(
        &run_cli(
            &["--state-dir", &state_str, "hook", "cursor", "session-end"],
            &cwd,
            &envs,
            Some(&end_payload),
        ),
        "hook cursor session-end",
    );
    assert_eq!(end_out.trim(), "{}");
    let ledger = Ledger::open(&state_dir.join("ledger.db")).unwrap();
    assert_eq!(
        ledger.get_root(lazy_sid).unwrap().unwrap().status,
        RootStatus::Ended
    );
}

#[test]
fn wrap_normal_exit_and_sigint_forwarding_close_session_cleanly() {
    let tmp = TempDir::new().expect("tempdir");
    let fake_home = tmp.path().join("home");
    let state_dir = tmp.path().join("state");
    let cwd = tmp.path().join("work");
    for d in [&fake_home, &state_dir, &cwd] {
        fs::create_dir_all(d).expect("mkdir");
    }

    let state_str = state_dir.to_string_lossy().into_owned();
    let envs = [("HOME", fake_home.as_os_str())];

    // 1. Normal exit propagates exit code & sets session Ended with prefix_dir.
    let sid_file = cwd.join("wrapped-sid.txt");
    let script = format!(
        "printf '%s' \"$ZEROSIDE_SESSION_ID\" > \"{}\"; test -n \"$NPM_CONFIG_PREFIX\"; exit 7",
        sid_file.display()
    );
    let out_norm = run_cli(
        &[
            "--state-dir",
            &state_str,
            "wrap",
            "--agent",
            "codex",
            "--no-cgroup",
            "--",
            "sh",
            "-c",
            &script,
        ],
        &cwd,
        &envs,
        None,
    );
    assert_eq!(out_norm.status.code(), Some(7));
    let recorded_sid = fs::read_to_string(&sid_file).expect("wrapped sid written");
    assert!(!recorded_sid.is_empty());

    let ledger = Ledger::open(&state_dir.join("ledger.db")).unwrap();
    let root = ledger
        .get_root(&recorded_sid)
        .unwrap()
        .expect("wrapped root");
    assert_eq!(root.status, RootStatus::Ended);
    assert_eq!(root.agent_type.as_deref(), Some("codex"));
    assert!(root.prefix_dir.is_some());
    drop(ledger);

    // 2. SIGINT forwarding: spawn `zeroside wrap`, wait for child ready file, send SIGINT,
    // verify `wrap` exits promptly and marks session Ended/Crashed (never Active).
    let state_sig = tmp.path().join("state-sig");
    fs::create_dir_all(&state_sig).unwrap();
    let ready_file = cwd.join("child-ready");
    let sig_script = format!("echo ready > \"{}\"; exec sleep 30", ready_file.display());

    let child = Command::new(zeroside_bin())
        .args([
            "--state-dir",
            &state_sig.to_string_lossy(),
            "wrap",
            "--agent",
            "claude-code",
            "--no-cgroup",
            "--",
            "sh",
            "-c",
            &sig_script,
        ])
        .current_dir(&cwd)
        .env_remove("ZEROSIDE_STATE_DIR")
        .env_remove("ZEROSIDE_SESSION_ID")
        .env("HOME", &fake_home)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn wrap child");
    let mut guard = ChildGuard::new(child);

    assert!(
        wait_until(Duration::from_secs(5), || ready_file.is_file()),
        "wrapped child did not create ready file in time"
    );

    let kill_status = Command::new("/bin/kill")
        .args(["-INT", &guard.id().to_string()])
        .status()
        .expect("send SIGINT to wrap");
    assert!(kill_status.success());

    assert!(
        wait_until(Duration::from_secs(5), || guard.try_wait().is_some()),
        "zeroside wrap did not exit after SIGINT"
    );
    let _ = guard.wait_status();

    let ledger_sig = Ledger::open(&state_sig.join("ledger.db")).unwrap();
    let roots = ledger_sig.list_roots(None).unwrap();
    assert_eq!(roots.len(), 1);
    assert!(
        matches!(roots[0].status, RootStatus::Ended | RootStatus::Crashed),
        "wrapped session must close cleanly on SIGINT, got {:?}",
        roots[0].status
    );
}

#[test]
fn daemon_service_print_install_status_and_uninstall_isolated_service_dir() {
    let tmp = TempDir::new().expect("tempdir");
    let fake_home = tmp.path().join("home");
    let state_dir = tmp.path().join("state");
    let service_dir = tmp.path().join("services");
    let cwd = tmp.path().join("work");
    for d in [&fake_home, &state_dir, &service_dir, &cwd] {
        fs::create_dir_all(d).expect("mkdir");
    }

    let state_str = state_dir.to_string_lossy().into_owned();
    let svc_str = service_dir.to_string_lossy().into_owned();
    let envs = [("HOME", fake_home.as_os_str())];

    let printed = assert_success(
        &run_cli(
            &["--state-dir", &state_str, "daemon", "install", "--print"],
            &cwd,
            &envs,
            None,
        ),
        "daemon install --print",
    );
    #[cfg(target_os = "macos")]
    assert!(printed.contains("dev.zeroside.daemon"));
    #[cfg(target_os = "linux")]
    assert!(printed.contains("ExecStart="));

    let st1_raw = assert_success(
        &run_cli(
            &[
                "--state-dir",
                &state_str,
                "daemon",
                "service-status",
                "--service-dir",
                &svc_str,
                "--json",
            ],
            &cwd,
            &envs,
            None,
        ),
        "daemon service-status before install",
    );
    let st1: Value = serde_json::from_str(&st1_raw).unwrap();
    assert_eq!(st1["installed"], false);
    assert_eq!(st1["custom_service_dir"], true);

    let inst_raw = assert_success(
        &run_cli(
            &[
                "--state-dir",
                &state_str,
                "daemon",
                "install",
                "--service-dir",
                &svc_str,
                "--json",
            ],
            &cwd,
            &envs,
            None,
        ),
        "daemon install --service-dir",
    );
    let inst: Value = serde_json::from_str(&inst_raw).unwrap();
    assert_eq!(inst["changed"], true);
    assert_eq!(inst["manager_invoked"], false);
    let unit_path = PathBuf::from(inst["unit_path"].as_str().unwrap());
    assert!(unit_path.starts_with(&service_dir));
    assert!(unit_path.is_file());

    let st2_raw = assert_success(
        &run_cli(
            &[
                "--state-dir",
                &state_str,
                "daemon",
                "service-status",
                "--service-dir",
                &svc_str,
                "--json",
            ],
            &cwd,
            &envs,
            None,
        ),
        "daemon service-status after install",
    );
    let st2: Value = serde_json::from_str(&st2_raw).unwrap();
    assert_eq!(st2["installed"], true);

    let uninst_raw = assert_success(
        &run_cli(
            &[
                "--state-dir",
                &state_str,
                "daemon",
                "uninstall",
                "--service-dir",
                &svc_str,
                "--json",
            ],
            &cwd,
            &envs,
            None,
        ),
        "daemon uninstall --service-dir",
    );
    let uninst: Value = serde_json::from_str(&uninst_raw).unwrap();
    assert_eq!(uninst["removed"], true);
    assert_eq!(uninst["manager_invoked"], false);
    assert!(!unit_path.exists());
}

#[test]
fn daemon_start_status_stop_in_isolated_state_dir_with_0600_socket() {
    let tmp = short_temp_dir("zsp-");
    let fake_home = tmp.path().join("h");
    let state_dir = tmp.path().join("s");
    let cwd = tmp.path().join("w");
    for d in [&fake_home, &state_dir, &cwd] {
        fs::create_dir_all(d).expect("mkdir");
    }

    let mut guard = DaemonGuard::new(state_dir.clone(), fake_home.clone(), cwd.clone());
    let state_str = state_dir.to_string_lossy().into_owned();
    let envs = [("HOME", fake_home.as_os_str())];

    let start_raw = assert_success(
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
            &cwd,
            &envs,
            None,
        ),
        "daemon start",
    );
    let started: Value = serde_json::from_str(&start_raw).unwrap();
    assert_eq!(started["running"], true);
    let pid = started["pid"].as_u64().unwrap() as u32;
    assert!(is_pid_alive(pid));

    let sock_path = state_dir.join("run").join("zerosided.sock");
    assert!(sock_path.exists());
    #[cfg(unix)]
    {
        let mode = fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "zerosided.sock must have 0600 permissions");
    }

    let status_raw = assert_success(
        &run_cli(
            &["--state-dir", &state_str, "daemon", "status", "--json"],
            &cwd,
            &envs,
            None,
        ),
        "daemon status",
    );
    let status: Value = serde_json::from_str(&status_raw).unwrap();
    assert_eq!(status["running"], true);
    assert_eq!(status["pid"], pid);

    let stop_raw = assert_success(
        &run_cli(
            &["--state-dir", &state_str, "daemon", "stop", "--json"],
            &cwd,
            &envs,
            None,
        ),
        "daemon stop",
    );
    let stopped: Value = serde_json::from_str(&stop_raw).unwrap();
    assert_eq!(stopped["stopped"], true);
    assert_eq!(stopped["running"], false);
    guard.mark_stopped();

    assert!(
        wait_until(Duration::from_secs(3), || !is_pid_alive(pid)),
        "daemon process did not exit after stop"
    );
    assert!(!sock_path.exists());
}

#[test]
fn mcp_initialize_tools_list_and_zeroside_status_exact_counts() {
    let tmp = TempDir::new().expect("tempdir");
    let fake_home = tmp.path().join("home");
    let state_dir = tmp.path().join("state");
    let cwd = tmp.path().join("work");
    for d in [&fake_home, &state_dir, &cwd] {
        fs::create_dir_all(d).expect("mkdir");
    }

    let ledger = Ledger::open(&state_dir.join("ledger.db")).unwrap();
    let now = now_unix_secs();

    // 1 active session owning 1 reachable resource (must NOT count in active_unreachable)
    ledger
        .upsert_root(&GcRoot {
            id: "mcp-active-sess".into(),
            kind: RootKind::Session,
            agent_type: Some("claude-code".into()),
            root_pid: Some(std::process::id()),
            repo_root: None,
            worktree_path: None,
            prefix_dir: None,
            status: RootStatus::Active,
            created_at: now,
            last_seen_at: now,
            ended_at: None,
        })
        .unwrap();
    let reachable_id = ledger
        .upsert_resource(&make_resource(
            &new_id(),
            "temp",
            ResourceKind::FsEntry,
            "/tmp/mcp-live",
            "mcp-live",
            ResourceState::Active,
        ))
        .unwrap();
    ledger
        .add_edge(&OwnershipEdge {
            root_id: "mcp-active-sess".into(),
            resource_id: reachable_id,
            attribution: Attribution::EnvCookie,
            created_at: now,
        })
        .unwrap();

    // 2 active_unreachable, 1 quarantined, 1 promoted, 1 cleaned, 1 ignored
    for i in 0..2 {
        ledger
            .upsert_resource(&make_resource(
                &new_id(),
                "temp",
                ResourceKind::FsEntry,
                &format!("/tmp/mcp-unreach-{i}"),
                &format!("mcp-unreach-{i}"),
                ResourceState::Active,
            ))
            .unwrap();
    }
    ledger
        .upsert_resource(&make_resource(
            &new_id(),
            "temp",
            ResourceKind::FsEntry,
            "/tmp/mcp-quarantined",
            "mcp-quarantined",
            ResourceState::Quarantined,
        ))
        .unwrap();
    let prom_id = ledger
        .upsert_resource(&make_resource(
            &new_id(),
            "brew",
            ResourceKind::GlobalPackage,
            "brew:fd",
            "fd",
            ResourceState::Active,
        ))
        .unwrap();
    ledger.promote_resource(&prom_id).unwrap();
    ledger
        .upsert_resource(&make_resource(
            &new_id(),
            "temp",
            ResourceKind::FsEntry,
            "/tmp/mcp-cleaned",
            "mcp-cleaned",
            ResourceState::Cleaned,
        ))
        .unwrap();
    let ign_id = ledger
        .upsert_resource(&make_resource(
            &new_id(),
            "temp",
            ResourceKind::FsEntry,
            "/tmp/mcp-ignored",
            "mcp-ignored",
            ResourceState::Active,
        ))
        .unwrap();
    ledger.ignore_resource(&ign_id).unwrap();
    drop(ledger);

    let mut mcp = McpClient::spawn(&state_dir, &fake_home, &cwd);

    let init_resp = mcp.request(
        1,
        "initialize",
        Some(json!({
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": { "name": "e2e-prod", "version": "1.0" }
        })),
    );
    assert_eq!(init_resp["result"]["serverInfo"]["name"], "zeroside");
    mcp.send_notification("notifications/initialized", None);

    let tools_resp = mcp.request(2, "tools/list", Some(json!({})));
    let tools = tools_resp["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 6);
    let clean_tool = tools
        .iter()
        .find(|t| t["name"] == "zeroside_clean")
        .unwrap();
    assert!(
        clean_tool["inputSchema"]["properties"]
            .get("force")
            .is_none()
    );

    let status_resp = mcp.request(
        3,
        "tools/call",
        Some(json!({
            "name": "zeroside_status",
            "arguments": {}
        })),
    );
    let status_text = status_resp["result"]["content"][0]["text"]
        .as_str()
        .unwrap();
    let status_json: Value = serde_json::from_str(status_text).unwrap();
    assert_eq!(status_json["resources"]["active_unreachable"], 2);
    assert_eq!(status_json["resources"]["quarantined"], 1);
    assert_eq!(status_json["resources"]["promoted"], 1);
    assert_eq!(status_json["resources"]["cleaned"], 1);
    assert_eq!(status_json["resources"]["ignored"], 1);

    // Force argument must be rejected with -32602
    let err_resp = mcp.request(
        4,
        "tools/call",
        Some(json!({
            "name": "zeroside_clean",
            "arguments": { "force": true }
        })),
    );
    assert_eq!(err_resp["error"]["code"], -32602);
}

#[test]
fn ui_non_tty_fails_gracefully() {
    let tmp = TempDir::new().expect("tempdir");
    let fake_home = tmp.path().join("home");
    let state_dir = tmp.path().join("state");
    let cwd = tmp.path().join("work");
    for d in [&fake_home, &state_dir, &cwd] {
        fs::create_dir_all(d).expect("mkdir");
    }

    let state_str = state_dir.to_string_lossy().into_owned();
    let out = run_cli(
        &["--state-dir", &state_str, "ui", "--no-rescan"],
        &cwd,
        &[("HOME", fake_home.as_os_str())],
        None,
    );
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("requires a TTY terminal"),
        "unexpected stderr for non-TTY ui: {stderr}"
    );
}

#[test]
fn git_safety_gate_protects_unmerged_without_upstream_and_locked_worktrees() {
    let tmp = TempDir::new().expect("tempdir");
    let fake_home = tmp.path().join("home");
    let state_dir = tmp.path().join("state");
    let repo = tmp.path().join("repo");
    for d in [&fake_home, &state_dir, &repo] {
        fs::create_dir_all(d).expect("mkdir");
    }

    run_git(&repo, &["init", "-b", "main"]);
    fs::write(repo.join("README.md"), "base\n").unwrap();
    run_git(&repo, &["add", "README.md"]);
    run_git(&repo, &["commit", "-m", "base"]);

    // Worktree 1: local agent branch with unmerged commit and NO upstream.
    let wt_unmerged = tmp.path().join("wt-unmerged");
    run_git(
        &repo,
        &[
            "worktree",
            "add",
            "-b",
            "agent/unmerged-no-upstream",
            &wt_unmerged.to_string_lossy(),
        ],
    );
    fs::write(wt_unmerged.join("feature.txt"), "unpushed work\n").unwrap();
    run_git(&wt_unmerged, &["add", "feature.txt"]);
    run_git(&wt_unmerged, &["commit", "-m", "agent unmerged commit"]);

    // Worktree 2: clean merged branch, but locked.
    let wt_locked = tmp.path().join("wt-locked");
    run_git(
        &repo,
        &[
            "worktree",
            "add",
            "-b",
            "agent/locked-clean",
            &wt_locked.to_string_lossy(),
        ],
    );
    run_git(
        &repo,
        &[
            "worktree",
            "lock",
            "--reason",
            "pinned by developer",
            &wt_locked.to_string_lossy(),
        ],
    );

    let state_str = state_dir.to_string_lossy().into_owned();
    let repo_str = repo.to_string_lossy().into_owned();
    let envs = [("HOME", fake_home.as_os_str())];

    let scan_raw = assert_success(
        &run_cli(
            &[
                "--state-dir",
                &state_str,
                "scan",
                "--repo",
                &repo_str,
                "--provider",
                "worktree",
                "--json",
            ],
            &repo,
            &envs,
            None,
        ),
        "scan protected worktrees",
    );
    let scanned: Vec<Value> = serde_json::from_str(&scan_raw).unwrap();

    let find_wt = |path: &Path| {
        let canon = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
        scanned
            .iter()
            .find(|v| {
                v["target_key"]
                    .as_str()
                    .map(PathBuf::from)
                    .map(|p| p.canonicalize().unwrap_or(p) == canon)
                    .unwrap_or(false)
            })
            .cloned()
    };

    let item_unmerged = find_wt(&wt_unmerged).expect("unmerged worktree scanned");
    let item_locked = find_wt(&wt_locked).expect("locked worktree scanned");
    assert_eq!(item_unmerged["risk_level"], "high");
    assert_eq!(item_locked["risk_level"], "high");

    // Plain `clean --apply --yes` and even `--include-review` without `--force` must keep both intact.
    assert_success(
        &run_cli(
            &[
                "--state-dir",
                &state_str,
                "clean",
                "--repo",
                &repo_str,
                "--provider",
                "worktree",
                "--apply",
                "--yes",
                "--json",
            ],
            &repo,
            &envs,
            None,
        ),
        "clean --apply --yes",
    );
    assert!(wt_unmerged.is_dir(), "unmerged worktree must be protected");
    assert!(wt_locked.is_dir(), "locked worktree must be protected");

    assert_success(
        &run_cli(
            &[
                "--state-dir",
                &state_str,
                "clean",
                "--repo",
                &repo_str,
                "--provider",
                "worktree",
                "--apply",
                "--yes",
                "--include-review",
                "--json",
            ],
            &repo,
            &envs,
            None,
        ),
        "clean --apply --yes --include-review",
    );
    assert!(
        wt_unmerged.is_dir(),
        "Git Safety Gate must protect unmerged worktree without upstream without --force"
    );
    assert!(
        wt_locked.is_dir(),
        "Git Safety Gate must protect locked worktree without --force"
    );
}

#[test]
fn session_start_only_persists_prefix_dir_when_env_is_genuinely_injected() {
    let tmp = TempDir::new().expect("tempdir");
    let fake_home = tmp.path().join("home");
    let state_dir = tmp.path().join("state");
    let cwd = tmp.path().join("work");
    for d in [&fake_home, &state_dir, &cwd] {
        fs::create_dir_all(d).expect("mkdir");
    }

    let state_str = state_dir.to_string_lossy().into_owned();
    let base_envs = [("HOME", fake_home.as_os_str())];

    // 1. Codex, Cursor, OpenCode, and Claude Code without CLAUDE_ENV_FILE or wrap:
    // prefix_dir must be None in gc_roots and sessions/<id>/prefix must NOT be created.
    for (agent_arg, sid) in [
        ("codex", "sess-codex-no-env"),
        ("cursor", "sess-cursor-no-env"),
        ("opencode", "sess-opencode-no-env"),
        ("claude-code", "sess-claude-no-env"),
    ] {
        let payload = json!({ "session_id": sid, "cwd": cwd }).to_string();
        let out = assert_success(
            &run_cli(
                &[
                    "--state-dir",
                    &state_str,
                    "hook",
                    agent_arg,
                    "session-start",
                ],
                &cwd,
                &base_envs,
                Some(&payload),
            ),
            &format!("session-start {agent_arg} without env"),
        );
        assert_eq!(out.trim(), "{}");

        let ledger = Ledger::open(&state_dir.join("ledger.db")).unwrap();
        let root = ledger
            .get_root(sid)
            .unwrap()
            .expect("session-start created gc_root");
        assert!(
            root.prefix_dir.is_none(),
            "{agent_arg} without env injection must store prefix_dir=None"
        );
        assert!(
            state_dir.join("sessions").join(sid).join("tmp").is_dir(),
            "{agent_arg} must create sessions/<id>/tmp"
        );
        assert!(
            !state_dir.join("sessions").join(sid).join("prefix").exists(),
            "{agent_arg} without env injection must not create sessions/<id>/prefix"
        );
    }

    // 2. Claude Code with unwritable CLAUDE_ENV_FILE (pointing to an existing directory):
    // append_env_file fails -> prefix_dir=None and empty prefix/ directory is removed.
    let bad_env_dir = tmp.path().join("env-is-a-dir");
    fs::create_dir_all(&bad_env_dir).unwrap();
    let bad_claude_sid = "sess-claude-bad-env";
    let bad_envs = [
        ("HOME", fake_home.as_os_str()),
        ("CLAUDE_ENV_FILE", bad_env_dir.as_os_str()),
    ];
    let bad_payload = json!({ "session_id": bad_claude_sid, "cwd": cwd }).to_string();
    let bad_out = assert_success(
        &run_cli(
            &[
                "--state-dir",
                &state_str,
                "hook",
                "claude-code",
                "session-start",
            ],
            &cwd,
            &bad_envs,
            Some(&bad_payload),
        ),
        "session-start claude-code with unwritable CLAUDE_ENV_FILE",
    );
    assert_eq!(bad_out.trim(), "{}");

    let ledger = Ledger::open(&state_dir.join("ledger.db")).unwrap();
    let bad_root = ledger.get_root(bad_claude_sid).unwrap().unwrap();
    assert!(bad_root.prefix_dir.is_none());
    assert!(
        !state_dir
            .join("sessions")
            .join(bad_claude_sid)
            .join("prefix")
            .exists(),
        "failed append_env_file must remove newly created prefix directory"
    );
    drop(ledger);

    // 3. Inside `zeroside wrap`: agent's SessionStart stdin supplies a different UUID than
    // ZEROSIDE_SESSION_ID; hook must reuse wrap's prefix_dir without creating a duplicate prefix/.
    let inner_sid = "agent-inner-uuid-999";
    let zeroside_exe = zeroside_bin();
    let sid_file = cwd.join("wrap-sid.txt");
    let wrap_script = format!(
        "printf '%s' '{{\"session_id\":\"{inner_sid}\",\"cwd\":\"{}\"}}' | \"{zeroside_exe}\" --state-dir \"{}\" hook codex session-start && printf '%s' \"$ZEROSIDE_SESSION_ID\" > \"{}\"",
        cwd.display(),
        state_dir.display(),
        sid_file.display(),
    );
    assert_success(
        &run_cli(
            &[
                "--state-dir",
                &state_str,
                "wrap",
                "--agent",
                "codex",
                "--no-cgroup",
                "--",
                "sh",
                "-c",
                &wrap_script,
            ],
            &cwd,
            &base_envs,
            None,
        ),
        "wrap invoking codex session-start with distinct agent uuid",
    );
    let wrap_sid = fs::read_to_string(&sid_file).expect("wrap sid written");
    let wrap_sid = wrap_sid.trim();
    assert!(!wrap_sid.is_empty());
    assert_ne!(wrap_sid, inner_sid);

    let ledger = Ledger::open(&state_dir.join("ledger.db")).unwrap();
    let wrap_root = ledger.get_root(wrap_sid).unwrap().expect("wrap root");
    let wrap_prefix = wrap_root.prefix_dir.expect("wrap has prefix_dir");
    let inner_root = ledger
        .get_root(inner_sid)
        .unwrap()
        .expect("inner session-start root");
    assert_eq!(inner_root.prefix_dir.as_ref(), Some(&wrap_prefix));
    assert!(
        !state_dir
            .join("sessions")
            .join(inner_sid)
            .join("prefix")
            .exists(),
        "SessionStart inside wrap must not create duplicate sessions/<agent-uuid>/prefix"
    );
}

#[test]
fn opencode_plugin_and_codex_trust_hints_behave_cleanly_in_isolated_home() {
    let tmp = TempDir::new().expect("tempdir");
    let fake_home = tmp.path().join("home");
    let state_dir = tmp.path().join("state");
    let cwd = tmp.path().join("work");
    let oc_dir = fake_home.join(".config").join("opencode");
    let codex_dir = fake_home.join(".codex");
    for d in [&fake_home, &state_dir, &cwd, &oc_dir, &codex_dir] {
        fs::create_dir_all(d).expect("mkdir");
    }

    let oc_cfg = oc_dir.join("opencode.json");
    fs::write(
        &oc_cfg,
        r#"{
  "$schema": "https://opencode.ai/config.json",
  "hooks": {
    "session.created": [{ "command": "zeroside hook opencode session-start" }]
  }
}"#,
    )
    .unwrap();

    let state_str = state_dir.to_string_lossy().into_owned();
    let envs = [("HOME", fake_home.as_os_str())];

    // 1. init (human-readable) emits Codex `/hooks` trust hint and configures OpenCode plugin.
    let init_human = assert_success(
        &run_cli(&["--state-dir", &state_str, "init"], &cwd, &envs, None),
        "init human-readable",
    );
    assert!(init_human.contains("/hooks"));
    assert!(init_human.contains("zeroside wrap --agent codex -- codex"));

    let oc_after: Value = serde_json::from_str(&fs::read_to_string(&oc_cfg).unwrap()).unwrap();
    assert!(oc_after.get("hooks").is_none());
    let plugin_path = oc_dir.join("plugins").join("zeroside.ts");
    assert!(plugin_path.is_file());
    let plugin_text = fs::read_to_string(&plugin_path).unwrap();
    assert!(plugin_text.contains("ZerosidePlugin"));
    assert!(plugin_text.contains("node:child_process"));

    // 2. init --check --json remains strictly valid JSON and reports both configured.
    let check_json_raw = assert_success(
        &run_cli(
            &["--state-dir", &state_str, "init", "--check", "--json"],
            &cwd,
            &envs,
            None,
        ),
        "init --check --json",
    );
    let check_json: Vec<Value> = serde_json::from_str(&check_json_raw).unwrap();
    for agent_name in ["codex", "open-code"] {
        let entry = check_json
            .iter()
            .find(|e| e["agent"] == agent_name)
            .expect("agent in check json");
        assert_eq!(entry["configured"], true);
        assert_eq!(entry["bin_exists"], true);
    }

    // 3. init --check (human) & doctor (human) emit `/hooks`, while doctor --json stays valid JSON.
    let check_human = assert_success(
        &run_cli(
            &["--state-dir", &state_str, "init", "--check"],
            &cwd,
            &envs,
            None,
        ),
        "init --check human",
    );
    assert!(check_human.contains("/hooks"));

    let doctor_human = assert_success(
        &run_cli(&["--state-dir", &state_str, "doctor"], &cwd, &envs, None),
        "doctor human",
    );
    assert!(doctor_human.contains("/hooks"));

    let doctor_json_raw = assert_success(
        &run_cli(
            &["--state-dir", &state_str, "doctor", "--json"],
            &cwd,
            &envs,
            None,
        ),
        "doctor --json",
    );
    let doctor_json: Value = serde_json::from_str(&doctor_json_raw).unwrap();
    assert_eq!(doctor_json["healthy"], true);

    // 4. init --uninstall --agent opencode removes plugin even if opencode.json is deleted.
    fs::remove_file(&oc_cfg).unwrap();
    let uninst_raw = assert_success(
        &run_cli(
            &[
                "--state-dir",
                &state_str,
                "init",
                "--uninstall",
                "--agent",
                "opencode",
                "--json",
            ],
            &cwd,
            &envs,
            None,
        ),
        "init --uninstall --agent opencode",
    );
    let uninst: Vec<Value> = serde_json::from_str(&uninst_raw).unwrap();
    assert_eq!(uninst[0]["changed"], true);
    assert!(!plugin_path.exists());
}
