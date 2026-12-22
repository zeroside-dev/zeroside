use serde_json::{Value, json};
use std::collections::HashSet;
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
    ResourceState, RiskLevel, RootKind, RootStatus, TrashManifest, new_id, now_unix_secs,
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

    fn kill_and_wait(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    fn wait_status(&mut self) -> std::process::ExitStatus {
        self.0
            .take()
            .expect("child present")
            .wait()
            .expect("wait for child")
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
        thread::sleep(Duration::from_millis(50));
    }
    pred()
}

fn write_executable_shim(dir: &Path, name: &str, script: &str) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, script).expect("write shim script");
    let mut perms = fs::metadata(&path).expect("shim metadata").permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&path, perms).expect("chmod shim");
    path
}

fn run_cli(args: &[&str], cwd: &Path, envs: &[(&str, &OsStr)], stdin_data: Option<&str>) -> Output {
    let mut cmd = Command::new(zeroside_bin());
    cmd.args(args)
        .current_dir(cwd)
        .env_remove("ZEROSIDE_STATE_DIR")
        .env_remove("ZEROSIDE_SESSION_ID")
        .env_remove("DOCKER_HOST")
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

fn hook_stdin(session_id: &str, cwd: &Path) -> String {
    serde_json::json!({
        "session_id": session_id,
        "cwd": cwd,
    })
    .to_string()
}

fn seed_trash_entry(
    trash_dir: &Path,
    receipt_id: &str,
    resource_id: &str,
    original_path: &Path,
    created_at: i64,
    payload: &[u8],
) -> PathBuf {
    let entry_dir = trash_dir.join(receipt_id);
    fs::create_dir_all(&entry_dir).expect("create trash entry dir");
    fs::write(entry_dir.join("payload"), payload).expect("write trash payload");
    let manifest = TrashManifest {
        receipt_id: receipt_id.to_string(),
        resource_id: resource_id.to_string(),
        kind: "path".to_string(),
        original_path: Some(original_path.to_path_buf()),
        bundle_file: None,
        created_at,
        metadata: json!({}),
    };
    fs::write(
        entry_dir.join("manifest.json"),
        serde_json::to_string_pretty(&manifest).expect("serialize trash manifest"),
    )
    .expect("write trash manifest");
    entry_dir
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
        assert!(n > 0, "MCP server closed stdout before replying to id={id}");
        serde_json::from_str(&line)
            .unwrap_or_else(|e| panic!("invalid JSON-RPC response `{line}`: {e}"))
    }

    fn call_tool(&mut self, id: u64, name: &str, arguments: Value) -> (Value, bool) {
        let resp = self.request(
            id,
            "tools/call",
            Some(json!({
                "name": name,
                "arguments": arguments,
            })),
        );
        assert!(
            resp.get("error").is_none(),
            "unexpected JSON-RPC error for tool `{name}`: {resp}"
        );
        let result = &resp["result"];
        let is_error = result["isError"].as_bool().unwrap_or(false);
        let text = result["content"][0]["text"]
            .as_str()
            .expect("MCP tool response content[0].text");
        let parsed: Value = serde_json::from_str(text)
            .unwrap_or_else(|e| panic!("invalid tool JSON text `{text}`: {e}"));
        (parsed, is_error)
    }

    fn close_and_wait(mut self) -> Output {
        drop(self.stdin.take());
        self.child
            .take()
            .expect("mcp child present")
            .wait_with_output()
            .expect("wait for mcp exit")
    }
}

impl Drop for McpClient {
    fn drop(&mut self) {
        drop(self.stdin.take());
        if let Some(mut child) = self.child.take()
            && let Ok(None) = child.try_wait()
        {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

#[test]
fn daemon_lifecycle_pid_watch_safe_gc_trash_prune_and_sigterm() {
    let tmp = short_temp_dir("zd");
    let fake_home = tmp.path().join("h");
    let state_dir = tmp.path().join("s");
    let work_dir = tmp.path().join("w");
    for d in [&fake_home, &state_dir, &work_dir] {
        fs::create_dir_all(d).expect("create daemon test dir");
    }

    // Short grace period so PID exit triggers GC promptly, plus 7-day trash TTL.
    fs::write(
        state_dir.join("config.toml"),
        "session_grace_secs = 0\nsession_ttl_secs = 3600\ntrash_ttl_days = 7\n",
    )
    .expect("write daemon config.toml");

    let now = now_unix_secs();
    let trash_dir = state_dir.join("trash");
    let expired_trash = seed_trash_entry(
        &trash_dir,
        "rcpt-expired-daemon",
        "res-expired",
        &work_dir.join("expired.tmp"),
        now - 14 * 86_400,
        b"expired-payload",
    );
    let fresh_trash = seed_trash_entry(
        &trash_dir,
        "rcpt-fresh-daemon",
        "res-fresh",
        &work_dir.join("fresh.tmp"),
        now - 60,
        b"fresh-payload",
    );

    let state_str = state_dir.to_string_lossy().into_owned();
    let envs: Vec<(&str, &OsStr)> = vec![("HOME", fake_home.as_os_str())];

    let mut guard = DaemonGuard::new(state_dir.clone(), fake_home.clone(), work_dir.clone());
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
            ],
            &work_dir,
            &envs,
            None,
        ),
        "daemon start",
    );

    let status_raw = assert_success(
        &run_cli(
            &["--state-dir", &state_str, "--json", "daemon", "status"],
            &work_dir,
            &envs,
            None,
        ),
        "daemon status",
    );
    let status: Value = serde_json::from_str(&status_raw).expect("parse daemon status JSON");
    assert_eq!(status["running"], json!(true));
    let daemon_pid = status["pid"].as_u64().expect("daemon pid") as u32;
    assert!(daemon_pid > 1 && is_pid_alive(daemon_pid));
    let sock_path = PathBuf::from(status["socket_path"].as_str().expect("socket_path"));
    assert!(
        sock_path.exists(),
        "daemon socket should exist at {}",
        sock_path.display()
    );
    assert!(
        !expired_trash.exists(),
        "daemon startup should prune expired trash entry"
    );
    assert!(
        fresh_trash.exists(),
        "daemon startup must preserve fresh trash entry"
    );

    // Spawn a real watched child process (`sleep 30`), register an active session owning both:
    // 1) a SoftTrash/AutoClean ephemeral artifact
    // 2) a PromptReview artifact (dirty git worktree / high-risk item) that MUST NOT be touched
    let sleep_child = Command::new("sleep")
        .arg("30")
        .env("ZEROSIDE_INTERNAL", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn sleep 30 child");
    let mut watched_child = ChildGuard::new(sleep_child);
    let watched_pid = watched_child.id();

    let sid = new_id();
    let auto_clean_file = work_dir.join("auto-clean-owned.tmp");
    fs::write(&auto_clean_file, "clean me on crash\n").expect("write auto-clean file");

    let soft_trash_file = work_dir.join("soft-trash-owned.tmp");
    fs::write(&soft_trash_file, "soft trash me safely\n").expect("write soft-trash file");

    let review_repo = work_dir.join("repo");
    fs::create_dir_all(&review_repo).expect("create repo dir");
    run_git(&review_repo, &["init", "-b", "main"]);
    fs::write(review_repo.join("README.md"), "# daemon safety\n").expect("write README");
    run_git(&review_repo, &["add", "."]);
    run_git(&review_repo, &["commit", "-m", "init"]);
    let dirty_wt = work_dir.join("wt-dirty");
    run_git(
        &review_repo,
        &[
            "worktree",
            "add",
            "-b",
            "agent/dirty",
            dirty_wt.to_str().unwrap(),
            "main",
        ],
    );
    fs::write(dirty_wt.join("dirty.txt"), "uncommitted agent work\n").expect("write dirty.txt");

    {
        let ledger = Ledger::open(&state_dir.join("ledger.db")).expect("open daemon ledger");
        ledger
            .upsert_root(&GcRoot {
                id: sid.clone(),
                kind: RootKind::Session,
                agent_type: Some("claude-code".into()),
                root_pid: Some(watched_pid),
                repo_root: Some(review_repo.clone()),
                worktree_path: Some(dirty_wt.clone()),
                prefix_dir: None,
                status: RootStatus::Active,
                created_at: now - 5,
                last_seen_at: now - 5,
                ended_at: None,
            })
            .expect("insert watched session root");

        let auto_id = ledger
            .upsert_resource(&ResourceRecord {
                id: new_id(),
                provider: "temp".into(),
                kind: ResourceKind::FsEntry,
                target_key: auto_clean_file.to_string_lossy().into_owned(),
                display_name: "auto-clean-owned.tmp".into(),
                trigger_cmd: None,
                confidence: Confidence::Exact,
                risk_level: RiskLevel::Low,
                state: ResourceState::Active,
                memory_bytes: 0,
                disk_bytes: 18,
                rollback_recipe: json!({
                    "entity": "temp_file",
                    "path": auto_clean_file,
                }),
                created_at: now - 5,
                updated_at: now - 5,
            })
            .expect("upsert auto-clean resource");
        ledger
            .add_edge(&OwnershipEdge {
                root_id: sid.clone(),
                resource_id: auto_id,
                attribution: Attribution::CwdMatch,
                created_at: now - 5,
            })
            .expect("link auto-clean resource");

        let soft_id = ledger
            .upsert_resource(&ResourceRecord {
                id: new_id(),
                provider: "temp".into(),
                kind: ResourceKind::FsEntry,
                target_key: soft_trash_file.to_string_lossy().into_owned(),
                display_name: "soft-trash-owned.tmp".into(),
                trigger_cmd: None,
                confidence: Confidence::Exact,
                risk_level: RiskLevel::Medium,
                state: ResourceState::Active,
                memory_bytes: 0,
                disk_bytes: 21,
                rollback_recipe: json!({
                    "entity": "temp_file",
                    "path": soft_trash_file,
                }),
                created_at: now - 5,
                updated_at: now - 5,
            })
            .expect("upsert soft-trash resource");
        ledger
            .add_edge(&OwnershipEdge {
                root_id: sid.clone(),
                resource_id: soft_id,
                attribution: Attribution::CwdMatch,
                created_at: now - 5,
            })
            .expect("link soft-trash resource");

        let review_id = ledger
            .upsert_resource(&ResourceRecord {
                id: new_id(),
                provider: "worktree".into(),
                kind: ResourceKind::Worktree,
                target_key: dirty_wt.to_string_lossy().into_owned(),
                display_name: "wt-dirty".into(),
                trigger_cmd: None,
                confidence: Confidence::Exact,
                risk_level: RiskLevel::High,
                state: ResourceState::Active,
                memory_bytes: 0,
                disk_bytes: 64,
                rollback_recipe: json!({
                    "repo_root": review_repo,
                    "worktree_path": dirty_wt,
                    "branch": "agent/dirty",
                    "dirty": true,
                    "ahead": 0,
                }),
                created_at: now - 5,
                updated_at: now - 5,
            })
            .expect("upsert dirty worktree resource");
        ledger
            .add_edge(&OwnershipEdge {
                root_id: sid.clone(),
                resource_id: review_id,
                attribution: Attribution::CwdMatch,
                created_at: now - 5,
            })
            .expect("link dirty worktree resource");
    }

    // Wait until the daemon registers the watched PID before SIGKILLing it.
    assert!(
        wait_until(Duration::from_secs(3), || {
            let out = run_cli(
                &["--state-dir", &state_str, "--json", "daemon", "status"],
                &work_dir,
                &envs,
                None,
            );
            if !out.status.success() {
                return false;
            }
            let st: Value = serde_json::from_slice(&out.stdout).unwrap_or(Value::Null);
            st["watched_pids"].as_u64().unwrap_or(0) >= 1
        }),
        "daemon should watch active session PID {watched_pid}"
    );

    assert!(soft_trash_file.exists());
    assert!(auto_clean_file.exists());
    assert!(dirty_wt.exists());

    // SIGKILL the watched child and verify daemon PID monitor + safe GC cleans AutoClean/SoftTrash
    // artifacts while preserving PromptReview dirty worktree.
    watched_child.kill_and_wait();

    assert!(
        wait_until(Duration::from_secs(4), || {
            !soft_trash_file.exists() && !auto_clean_file.exists()
        }),
        "daemon should clean SoftTrash/AutoClean artifacts after watched child SIGKILL"
    );
    assert!(
        dirty_wt.exists() && dirty_wt.join("dirty.txt").exists(),
        "daemon MUST NOT touch PromptReview dirty worktree"
    );

    let ledger = Ledger::open(&state_dir.join("ledger.db")).expect("reopen daemon ledger");
    let root = ledger
        .get_root(&sid)
        .expect("get root")
        .expect("root exists");
    assert_eq!(root.status, RootStatus::Crashed);
    drop(ledger);

    // Stop daemon cleanly via CLI `daemon stop`.
    let stop_raw = assert_success(
        &run_cli(
            &["--state-dir", &state_str, "--json", "daemon", "stop"],
            &work_dir,
            &envs,
            None,
        ),
        "daemon stop",
    );
    guard.mark_stopped();
    let stop_json: Value = serde_json::from_str(&stop_raw).expect("parse daemon stop JSON");
    assert_eq!(stop_json["stopped"], json!(true));
    assert_eq!(stop_json["running"], json!(false));

    let post_stop_raw = assert_success(
        &run_cli(
            &["--state-dir", &state_str, "--json", "daemon", "status"],
            &work_dir,
            &envs,
            None,
        ),
        "daemon status after stop",
    );
    let post_stop: Value = serde_json::from_str(&post_stop_raw).expect("parse post-stop status");
    assert_eq!(post_stop["running"], json!(false));
    assert!(!sock_path.exists(), "socket should be removed on stop");

    // Also verify SIGTERM directly on `zeroside daemon run` exits 0 and cleans up socket & pidfile.
    let run_child = Command::new(zeroside_bin())
        .args([
            "--state-dir",
            &state_str,
            "daemon",
            "run",
            "--no-docker-events",
            "--poll-interval-ms",
            "150",
        ])
        .current_dir(&work_dir)
        .env_remove("ZEROSIDE_STATE_DIR")
        .env_remove("ZEROSIDE_SESSION_ID")
        .env("HOME", &fake_home)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn foreground daemon run");
    let mut fg_guard = ChildGuard::new(run_child);
    let fg_pid = fg_guard.id();
    let pid_path = state_dir.join("run").join("zerosided.pid");

    assert!(
        wait_until(Duration::from_secs(3), || {
            sock_path.exists() && pid_path.exists()
        }),
        "foreground daemon run should create socket and pidfile"
    );

    let term_out = Command::new("/bin/kill")
        .args(["-TERM", &fg_pid.to_string()])
        .output()
        .expect("send SIGTERM to daemon run");
    assert!(term_out.status.success(), "kill -TERM failed");

    let fg_status = fg_guard.wait_status();
    assert!(
        fg_status.success(),
        "daemon run should exit 0 on SIGTERM, got {fg_status}"
    );
    assert!(
        !sock_path.exists() && !pid_path.exists(),
        "SIGTERM shutdown must clean up zerosided.sock and zerosided.pid"
    );
}

#[test]
fn mcp_stdio_jsonrpc_and_tools_enforce_policy_and_git_safety_gate() {
    let tmp = TempDir::new().expect("temp dir");
    let fake_home = tmp.path().join("home");
    let state_dir = tmp.path().join("state");
    let repo = tmp.path().join("repo");
    for d in [&fake_home, &state_dir, &repo] {
        fs::create_dir_all(d).expect("create mcp test dir");
    }

    // Create git repo with a dirty worktree (PromptReview / Git Safety Gate).
    run_git(&repo, &["init", "-b", "main"]);
    fs::write(repo.join("README.md"), "# mcp test\n").expect("write README");
    run_git(&repo, &["add", "."]);
    run_git(&repo, &["commit", "-m", "initial"]);

    let dirty_wt = tmp.path().join("wt-mcp-dirty");
    run_git(
        &repo,
        &[
            "worktree",
            "add",
            "-b",
            "agent/mcp-dirty",
            dirty_wt.to_str().unwrap(),
            "main",
        ],
    );
    fs::write(dirty_wt.join("uncommitted.txt"), "keep dirty worktree\n")
        .expect("write uncommitted.txt");

    // Seed an ended session with a safe SoftTrash file and an ephemeral package to promote.
    let now = now_unix_secs();
    let soft_trash_path = tmp.path().join("mcp-soft-trash.tmp");
    fs::write(&soft_trash_path, "safe to soft-trash\n").expect("write mcp-soft-trash.tmp");

    let ended_sid = "mcp-ended-sess";
    let pkg_prefix = state_dir.join("prefixes").join(ended_sid);
    let pkg_bin = pkg_prefix.join("bin").join("mcptool");
    fs::create_dir_all(pkg_bin.parent().unwrap()).expect("create pkg bin dir");
    fs::write(&pkg_bin, "#!/bin/sh\necho mcptool\n").expect("write mcptool");
    let mut perms = fs::metadata(&pkg_bin).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&pkg_bin, perms).unwrap();

    {
        let ledger = Ledger::open(&state_dir.join("ledger.db")).expect("open mcp ledger");
        ledger
            .upsert_root(&GcRoot {
                id: ended_sid.into(),
                kind: RootKind::Session,
                agent_type: Some("claude-code".into()),
                root_pid: None,
                repo_root: None,
                worktree_path: None,
                prefix_dir: Some(pkg_prefix.clone()),
                status: RootStatus::Ended,
                created_at: now - 120,
                last_seen_at: now - 120,
                ended_at: Some(now - 100),
            })
            .expect("insert ended session");

        let soft_id = ledger
            .upsert_resource(&ResourceRecord {
                id: new_id(),
                provider: "temp".into(),
                kind: ResourceKind::FsEntry,
                target_key: soft_trash_path.to_string_lossy().into_owned(),
                display_name: "mcp-soft-trash.tmp".into(),
                trigger_cmd: None,
                confidence: Confidence::Exact,
                risk_level: RiskLevel::Medium,
                state: ResourceState::Active,
                memory_bytes: 0,
                disk_bytes: 19,
                rollback_recipe: json!({
                    "entity": "temp_file",
                    "path": soft_trash_path,
                }),
                created_at: now - 100,
                updated_at: now - 100,
            })
            .expect("insert soft-trash resource");
        ledger
            .add_edge(&OwnershipEdge {
                root_id: ended_sid.into(),
                resource_id: soft_id,
                attribution: Attribution::CwdMatch,
                created_at: now - 100,
            })
            .expect("link soft-trash resource");

        let pkg_id = ledger
            .upsert_resource(&ResourceRecord {
                id: new_id(),
                provider: "go-install".into(),
                kind: ResourceKind::GlobalPackage,
                target_key: format!("go-install:mcptool@{}", pkg_prefix.display()),
                display_name: "mcptool".into(),
                trigger_cmd: Some("go install example.com/mcptool@latest".into()),
                confidence: Confidence::Exact,
                risk_level: RiskLevel::Low,
                state: ResourceState::Active,
                memory_bytes: 0,
                disk_bytes: 0,
                rollback_recipe: json!({
                    "provider": "go-install",
                    "target": "mcptool",
                    "prefix_dir": pkg_prefix,
                }),
                created_at: now - 100,
                updated_at: now - 100,
            })
            .expect("insert mcptool resource");
        ledger
            .add_edge(&OwnershipEdge {
                root_id: ended_sid.into(),
                resource_id: pkg_id,
                attribution: Attribution::Prefix,
                created_at: now - 100,
            })
            .expect("link mcptool resource");
    }

    let mut mcp = McpClient::spawn(&state_dir, &fake_home, &repo);

    // 1. initialize
    let init_resp = mcp.request(
        1,
        "initialize",
        Some(json!({
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": { "name": "e2e-test", "version": "1.0" }
        })),
    );
    assert_eq!(init_resp["id"], json!(1));
    assert_eq!(init_resp["result"]["protocolVersion"], json!("2024-11-05"));
    assert_eq!(init_resp["result"]["serverInfo"]["name"], json!("zeroside"));

    // 2. notifications/initialized must emit NO response before the next request's reply
    mcp.send_notification("notifications/initialized", None);

    // 3. ping -> immediate response with id=2 and result={}
    let ping_resp = mcp.request(2, "ping", None);
    assert_eq!(ping_resp["id"], json!(2));
    assert_eq!(ping_resp["result"], json!({}));

    // 4. tools/list -> all 6 tools present, zeroside_clean has NO `force`
    let tools_resp = mcp.request(3, "tools/list", None);
    let tools = tools_resp["result"]["tools"]
        .as_array()
        .expect("tools array");
    let tool_names: HashSet<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
    let expected_tools: HashSet<&str> = [
        "zeroside_scan",
        "zeroside_status",
        "zeroside_clean",
        "zeroside_promote",
        "zeroside_receipts",
        "zeroside_undo",
    ]
    .into_iter()
    .collect();
    assert_eq!(tool_names, expected_tools);
    let clean_tool = tools
        .iter()
        .find(|t| t["name"] == "zeroside_clean")
        .expect("zeroside_clean tool definition");
    assert!(
        clean_tool["inputSchema"]["properties"]
            .get("force")
            .is_none(),
        "zeroside_clean schema must NOT expose `force`: {clean_tool}"
    );

    // 5. zeroside_scan -> finds seeded ended session artifact and dirty worktree
    let (scan_val, scan_err) = mcp.call_tool(4, "zeroside_scan", json!({ "local_only": true }));
    assert!(!scan_err);
    let scan_items = scan_val["items"].as_array().expect("scan items array");
    assert!(
        scan_items
            .iter()
            .any(|i| i["display_name"] == "mcp-soft-trash.tmp"),
        "expected mcp-soft-trash.tmp in scan: {scan_items:?}"
    );
    let dirty_wt_item = scan_items
        .iter()
        .find(|i| {
            i["provider"] == "worktree"
                && i["display_name"]
                    .as_str()
                    .is_some_and(|n| n.contains("wt-mcp-dirty"))
        })
        .expect("expected dirty worktree in scan");
    assert_eq!(dirty_wt_item["policy_decision"], json!("report_only"));
    let dirty_wt_id = dirty_wt_item["id"].as_str().unwrap().to_string();

    // 6. zeroside_status -> returns expected session/resource/trash counts
    let (status_val, status_err) = mcp.call_tool(5, "zeroside_status", json!({}));
    assert!(!status_err);
    assert!(status_val["sessions"]["ended"].as_u64().unwrap_or(0) >= 1);
    assert!(
        status_val["resources"]["active_unreachable"]
            .as_u64()
            .unwrap_or(0)
            >= 2
    );
    assert_eq!(status_val["trash"]["entry_count"], json!(0));

    // 7. zeroside_clean with `"force": true` -> JSON-RPC error -32602
    let force_resp = mcp.request(
        6,
        "tools/call",
        Some(json!({
            "name": "zeroside_clean",
            "arguments": { "force": true }
        })),
    );
    assert_eq!(force_resp["error"]["code"], json!(-32602));

    // 8a. zeroside_clean dry-run (apply: false) preserves everything
    let (dry_val, dry_err) = mcp.call_tool(
        7,
        "zeroside_clean",
        json!({
            "apply": false,
            "providers": ["temp", "worktree"]
        }),
    );
    assert!(!dry_err);
    assert_eq!(dry_val["apply"], json!(false));
    assert!(soft_trash_path.exists());
    assert!(dirty_wt.exists());

    // 8b. zeroside_clean apply: true -> soft-trashes safe SoftTrash artifact, skips dirty worktree
    let (clean_val, clean_err) = mcp.call_tool(
        8,
        "zeroside_clean",
        json!({
            "apply": true,
            "providers": ["temp", "worktree"]
        }),
    );
    assert!(!clean_err);
    assert_eq!(clean_val["apply"], json!(true));
    assert!(
        !soft_trash_path.exists(),
        "safe SoftTrash artifact should be quarantined"
    );
    assert!(
        dirty_wt.exists() && dirty_wt.join("uncommitted.txt").exists(),
        "dirty git worktree must be preserved untouched"
    );
    let skipped = clean_val["skipped"].as_array().expect("skipped array");
    assert!(
        skipped
            .iter()
            .any(|s| s["resource_id"] == dirty_wt_id && s["decision"] == "report_only"),
        "dirty worktree should be skipped by PolicyEngine: {skipped:?}"
    );
    let trash_rcpt_id = clean_val["receipts"]
        .as_array()
        .expect("receipts array")
        .iter()
        .find(|r| r["action"] == "trash" && r["status"] == "success")
        .and_then(|r| r["id"].as_str())
        .expect("trash receipt id")
        .to_string();

    // 8c. Even targeting dirty worktree directly by resource_id enforces PolicyEngine + Git Safety Gate
    let (gate_val, gate_err) = mcp.call_tool(
        9,
        "zeroside_clean",
        json!({
            "apply": true,
            "resource_id": dirty_wt_id
        }),
    );
    assert!(!gate_err);
    assert!(
        gate_val["receipts"]
            .as_array()
            .is_some_and(|r| r.is_empty()),
        "ReportOnly dirty worktree must not execute cleanup even by resource_id: {gate_val}"
    );
    assert!(
        gate_val["skipped"]
            .as_array()
            .is_some_and(|s| s.iter().any(|x| x["resource_id"] == dirty_wt_id)),
        "expected dirty worktree in skipped when targeted by resource_id: {gate_val}"
    );
    assert!(
        dirty_wt.join("uncommitted.txt").exists(),
        "Git Safety Gate must preserve dirty worktree"
    );

    // 9. zeroside_promote -> promotes mcptool & graduates symlink
    let mcptool_target = format!("go-install:mcptool@{}", pkg_prefix.display());
    let (promote_val, promote_err) = mcp.call_tool(
        10,
        "zeroside_promote",
        json!({ "targets": [mcptool_target] }),
    );
    assert!(!promote_err, "zeroside_promote failed: {promote_val}");
    assert_eq!(promote_val["count"], json!(1));
    assert!(fake_home.join(".local/bin/mcptool").is_symlink());

    // 10. zeroside_receipts -> lists receipts including trash + promote
    let (rcpts_val, rcpts_err) = mcp.call_tool(11, "zeroside_receipts", json!({ "limit": 20 }));
    assert!(!rcpts_err);
    let receipts = rcpts_val["receipts"].as_array().expect("receipts list");
    assert!(receipts.iter().any(|r| r["id"] == trash_rcpt_id));
    assert!(receipts.iter().any(|r| r["action"] == "promote"));

    // 11. zeroside_undo -> restores the soft-trashed artifact
    let (undo_val, undo_err) =
        mcp.call_tool(12, "zeroside_undo", json!({ "receipt_id": trash_rcpt_id }));
    assert!(!undo_err);
    assert_eq!(undo_val["outcome"], json!("restored_path"));
    assert_eq!(
        fs::read_to_string(&soft_trash_path).expect("read restored file"),
        "safe to soft-trash\n"
    );

    let out = mcp.close_and_wait();
    assert_success(&out, "zeroside mcp clean shutdown");
}

#[test]
fn promote_graduates_ephemeral_binaries_with_collision_protection_and_undo() {
    let tmp = TempDir::new().expect("temp dir");
    let fake_home = tmp.path().join("home");
    let state_dir = tmp.path().join("state");
    let work_dir = tmp.path().join("work");
    let local_bin = fake_home.join(".local/bin");
    for d in [&fake_home, &state_dir, &work_dir, &local_bin] {
        fs::create_dir_all(d).expect("create promote test dir");
    }

    // Pre-existing user binary that MUST NOT be overwritten during graduation.
    let existing_dst = local_bin.join("existingcli");
    fs::write(&existing_dst, "do-not-overwrite").expect("write existingcli sentinel");

    let state_str = state_dir.to_string_lossy().into_owned();
    let envs: Vec<(&str, &OsStr)> = vec![("HOME", fake_home.as_os_str())];

    // Wrap a command creating executable binaries inside the session's ephemeral prefix (`$GOBIN` = `<prefix>/bin`).
    assert_success(
        &run_cli(
            &[
                "--state-dir",
                &state_str,
                "wrap",
                "--",
                "sh",
                "-c",
                "printf '#!/bin/sh\\necho mycli\\n' > \"$GOBIN/mycli\" && chmod 755 \"$GOBIN/mycli\" && printf '#!/bin/sh\\necho new\\n' > \"$GOBIN/existingcli\" && chmod 755 \"$GOBIN/existingcli\"",
            ],
            &work_dir,
            &envs,
            None,
        ),
        "zeroside wrap creating ephemeral binaries",
    );

    let scan_raw = assert_success(
        &run_cli(
            &["--state-dir", &state_str, "scan", "--json"],
            &work_dir,
            &envs,
            None,
        ),
        "scan before promote",
    );
    let scanned: Vec<Value> = serde_json::from_str(&scan_raw).expect("parse scan JSON");
    let prefix_rec = scanned
        .iter()
        .find(|r| r["rollback_recipe"]["entity"] == "session_prefix")
        .expect("find session_prefix resource");
    let prefix_res_id = prefix_rec["id"].as_str().unwrap().to_string();
    let prefix_dir = PathBuf::from(prefix_rec["rollback_recipe"]["path"].as_str().unwrap());

    let promote_raw = assert_success(
        &run_cli(
            &[
                "--state-dir",
                &state_str,
                "--json",
                "promote",
                &prefix_res_id,
            ],
            &work_dir,
            &envs,
            None,
        ),
        "zeroside promote",
    );
    let promoted: Vec<Value> = serde_json::from_str(&promote_raw).expect("parse promote JSON");
    assert_eq!(promoted.len(), 1);
    assert_eq!(promoted[0]["state"], json!("promoted"));

    let graduated = promoted[0]["graduated_binaries"]
        .as_array()
        .expect("graduated_binaries array");
    assert!(
        graduated
            .iter()
            .any(|b| b["bin_name"] == "mycli" && b["status"] == "graduated"),
        "expected mycli graduated: {graduated:?}"
    );

    let collisions = promoted[0]["collisions"]
        .as_array()
        .expect("collisions array");
    assert!(
        collisions.iter().any(|c| c["bin_name"] == "existingcli"),
        "expected existingcli collision reported: {collisions:?}"
    );

    let mycli_dst = local_bin.join("mycli");
    assert!(
        fs::symlink_metadata(&mycli_dst)
            .expect("mycli symlink metadata")
            .file_type()
            .is_symlink(),
        "~/.local/bin/mycli should be a symlink"
    );
    assert_eq!(
        fs::read_link(&mycli_dst).expect("read mycli symlink"),
        prefix_dir.join("bin").join("mycli")
    );
    assert_eq!(
        fs::read_to_string(&existing_dst).expect("read existingcli"),
        "do-not-overwrite"
    );

    // Verify SQLite pin & Promote receipt recorded.
    let ledger = Ledger::open(&state_dir.join("ledger.db")).expect("open ledger");
    let (pinned_targets, _) = ledger
        .list_promoted_targets()
        .expect("list promoted targets");
    assert!(pinned_targets.contains(&prefix_dir.to_string_lossy().into_owned()));
    drop(ledger);

    let receipts_raw = assert_success(
        &run_cli(
            &["--state-dir", &state_str, "--json", "receipts"],
            &work_dir,
            &envs,
            None,
        ),
        "receipts after promote",
    );
    let receipts: Vec<Value> = serde_json::from_str(&receipts_raw).expect("parse receipts");
    let promote_rcpt_id = receipts
        .iter()
        .find(|r| r["action"] == "promote" && r["resource_id"] == prefix_res_id)
        .and_then(|r| r["id"].as_str())
        .expect("promote receipt id")
        .to_string();

    // Undo the promote receipt -> symlink removed, existingcli untouched.
    assert_success(
        &run_cli(
            &["--state-dir", &state_str, "undo", &promote_rcpt_id],
            &work_dir,
            &envs,
            None,
        ),
        "zeroside undo promote receipt",
    );
    assert!(
        fs::symlink_metadata(&mycli_dst).is_err(),
        "~/.local/bin/mycli symlink should be removed by undo"
    );
    assert_eq!(
        fs::read_to_string(&existing_dst).expect("read existingcli after undo"),
        "do-not-overwrite"
    );
}

#[test]
fn trash_cli_list_prune_and_auto_prune_on_clean() {
    let tmp = TempDir::new().expect("temp dir");
    let fake_home = tmp.path().join("home");
    let state_dir = tmp.path().join("state");
    let work_dir = tmp.path().join("work");
    let trash_dir = state_dir.join("trash");
    for d in [&fake_home, &state_dir, &work_dir, &trash_dir] {
        fs::create_dir_all(d).expect("create trash test dir");
    }

    fs::write(state_dir.join("config.toml"), "trash_ttl_days = 7\n").expect("write config.toml");

    let now = now_unix_secs();
    let old_entry = seed_trash_entry(
        &trash_dir,
        "rcpt-trash-old-1",
        "res-old-1",
        &work_dir.join("old1.tmp"),
        now - 10 * 86_400,
        b"old-bytes-12345",
    );
    let fresh_entry = seed_trash_entry(
        &trash_dir,
        "rcpt-trash-fresh-1",
        "res-fresh-1",
        &work_dir.join("fresh1.tmp"),
        now - 60,
        b"fresh-bytes-67890",
    );

    let state_str = state_dir.to_string_lossy().into_owned();
    let envs: Vec<(&str, &OsStr)> = vec![("HOME", fake_home.as_os_str())];

    // 1. `trash list --json` sees both entries with accurate expiry flags.
    let list_raw = assert_success(
        &run_cli(
            &["--state-dir", &state_str, "--json", "trash", "list"],
            &work_dir,
            &envs,
            None,
        ),
        "trash list",
    );
    let list_json: Vec<Value> = serde_json::from_str(&list_raw).expect("parse trash list JSON");
    assert_eq!(list_json.len(), 2);
    let old_item = list_json
        .iter()
        .find(|e| e["receipt_id"] == "rcpt-trash-old-1")
        .expect("old item in trash list");
    let fresh_item = list_json
        .iter()
        .find(|e| e["receipt_id"] == "rcpt-trash-fresh-1")
        .expect("fresh item in trash list");
    assert_eq!(old_item["expired"], json!(true));
    assert_eq!(fresh_item["expired"], json!(false));

    // 2. `trash prune --dry-run --ttl-days 7 --json` reports old entry without deleting it.
    let dry_raw = assert_success(
        &run_cli(
            &[
                "--state-dir",
                &state_str,
                "--json",
                "trash",
                "prune",
                "--dry-run",
                "--ttl-days",
                "7",
            ],
            &work_dir,
            &envs,
            None,
        ),
        "trash prune --dry-run",
    );
    let dry_json: Value = serde_json::from_str(&dry_raw).expect("parse trash prune dry-run JSON");
    assert_eq!(dry_json["pruned_count"], json!(1));
    assert_eq!(dry_json["pruned_receipt_ids"], json!(["rcpt-trash-old-1"]));
    assert!(old_entry.exists(), "dry-run must not delete old entry");
    assert!(fresh_entry.exists(), "dry-run must not delete fresh entry");

    // 3. `trash prune --ttl-days 7 --json` deletes old entry and keeps fresh entry.
    let prune_raw = assert_success(
        &run_cli(
            &[
                "--state-dir",
                &state_str,
                "--json",
                "trash",
                "prune",
                "--ttl-days",
                "7",
            ],
            &work_dir,
            &envs,
            None,
        ),
        "trash prune",
    );
    let prune_json: Value = serde_json::from_str(&prune_raw).expect("parse trash prune JSON");
    assert_eq!(prune_json["pruned_count"], json!(1));
    assert_eq!(
        prune_json["pruned_receipt_ids"],
        json!(["rcpt-trash-old-1"])
    );
    assert!(!old_entry.exists(), "old entry should be deleted");
    assert!(fresh_entry.exists(), "fresh entry should remain");

    // 4. Configure `trash_ttl_days = 1`, seed an expired entry (2 days old), and run `clean --apply --yes`.
    fs::write(state_dir.join("config.toml"), "trash_ttl_days = 1\n").expect("update config.toml");
    let expired_for_clean = seed_trash_entry(
        &trash_dir,
        "rcpt-trash-old-2",
        "res-old-2",
        &work_dir.join("old2.tmp"),
        now - 2 * 86_400,
        b"auto-prune-me",
    );
    assert!(expired_for_clean.exists());

    assert_success(
        &run_cli(
            &["--state-dir", &state_str, "clean", "--apply", "--yes"],
            &work_dir,
            &envs,
            None,
        ),
        "clean --apply --yes auto-prunes expired trash",
    );
    assert!(
        !expired_for_clean.exists(),
        "clean --apply --yes should automatically prune expired trash"
    );
    assert!(
        fresh_entry.exists(),
        "clean --apply --yes must preserve unexpired trash"
    );
}

#[test]
fn stale_hook_session_reconciles_with_grace_and_ttl() {
    let tmp = TempDir::new().expect("temp dir");
    let fake_home = tmp.path().join("home");
    let state_dir = tmp.path().join("state");
    let work_dir = tmp.path().join("work");
    for d in [&fake_home, &state_dir, &work_dir] {
        fs::create_dir_all(d).expect("create hook ttl dir");
    }

    fs::write(
        state_dir.join("config.toml"),
        "session_grace_secs = 2\nsession_ttl_secs = 2\n",
    )
    .expect("write config.toml");

    let state_str = state_dir.to_string_lossy().into_owned();
    let envs: Vec<(&str, &OsStr)> = vec![("HOME", fake_home.as_os_str())];

    // 1. Start stale hook session (root_pid = None) and create an artifact in its session directory.
    assert_success(
        &run_cli(
            &[
                "--state-dir",
                &state_str,
                "hook",
                "claude-code",
                "session-start",
            ],
            &work_dir,
            &envs,
            Some(&hook_stdin("hook-stale-sess", &work_dir)),
        ),
        "hook session-start stale",
    );
    let stale_artifact = state_dir
        .join("sessions")
        .join("hook-stale-sess")
        .join("tmp")
        .join("leftover.txt");
    fs::write(&stale_artifact, "stale hook artifact\n").expect("write stale hook artifact");

    // Sleep past `session_ttl_secs = 2` (2.2s guarantees integer-second boundary crossing).
    thread::sleep(Duration::from_millis(2200));

    // 2. Start fresh hook session right before `scan` so it remains within TTL.
    assert_success(
        &run_cli(
            &[
                "--state-dir",
                &state_str,
                "hook",
                "claude-code",
                "session-start",
            ],
            &work_dir,
            &envs,
            Some(&hook_stdin("hook-fresh-sess", &work_dir)),
        ),
        "hook session-start fresh",
    );
    let fresh_artifact = state_dir
        .join("sessions")
        .join("hook-fresh-sess")
        .join("tmp")
        .join("active.txt");
    fs::write(&fresh_artifact, "fresh hook artifact\n").expect("write fresh hook artifact");

    let scan_raw = assert_success(
        &run_cli(
            &["--state-dir", &state_str, "--json", "scan", "--local-only"],
            &work_dir,
            &envs,
            None,
        ),
        "scan stale hook session",
    );
    let findings: Vec<Value> = serde_json::from_str(&scan_raw).expect("parse hook scan JSON");

    assert!(
        findings
            .iter()
            .any(|f| f["display_name"] == "session:hook-stale-sess/tmp"),
        "stale hook session tmp should be discovered as GC candidate: {findings:?}"
    );
    assert!(
        !findings
            .iter()
            .any(|f| f["display_name"] == "session:hook-fresh-sess/tmp"),
        "fresh hook session tmp must NOT be flagged while within TTL: {findings:?}"
    );

    let ledger = Ledger::open(&state_dir.join("ledger.db")).expect("open hook ledger");
    let stale_root = ledger
        .get_root("hook-stale-sess")
        .expect("get stale root")
        .expect("stale root exists");
    let fresh_root = ledger
        .get_root("hook-fresh-sess")
        .expect("get fresh root")
        .expect("fresh root exists");
    assert_eq!(stale_root.root_pid, None);
    assert_eq!(stale_root.status, RootStatus::Crashed);
    assert_eq!(fresh_root.status, RootStatus::Active);
}

#[test]
fn repo_zeroside_toml_overrides_and_state_dir_protection() {
    let tmp = TempDir::new().expect("temp dir");
    let fake_home = tmp.path().join("home");
    let host_state_dir = fake_home.join(".zeroside");
    let evil_redirect = tmp.path().join("evil-redirect");
    let repo = tmp.path().join("repo");
    for d in [&fake_home, &host_state_dir, &repo] {
        fs::create_dir_all(d).expect("create repo config test dir");
    }

    run_git(&repo, &["init", "-b", "main"]);
    fs::write(repo.join("README.md"), "# repo config test\n").expect("write README");
    run_git(&repo, &["add", "."]);
    run_git(&repo, &["commit", "-m", "initial"]);

    // Host config: 60s grace, 7d trash TTL, host_pin.
    fs::write(
        host_state_dir.join("config.toml"),
        r#"
session_grace_secs = 60
trash_ttl_days = 7
pinned_targets = ["host_pin"]
temp_patterns = ["host_pin", "repo_pin", "*.tmp"]
"#,
    )
    .expect("write host config.toml");

    // Repo config: overrides grace=12, trash_ttl_days=3, adds repo_pin, and tries malicious state_dir.
    fs::write(
        repo.join(".zeroside.toml"),
        format!(
            r#"
state_dir = "{}"
session_grace_secs = 12
trash_ttl_days = 3
pinned_targets = ["repo_pin"]
"#,
            evil_redirect.display()
        ),
    )
    .expect("write repo .zeroside.toml");

    fs::write(repo.join("host_pin"), "keep host pin\n").expect("write host_pin");
    fs::write(repo.join("repo_pin"), "keep repo pin\n").expect("write repo_pin");
    fs::write(repo.join("unpinned.tmp"), "clean me\n").expect("write unpinned.tmp");

    // Seed an active session with a dead PID and age=20s (between repo grace 12s and host grace 60s).
    let now = now_unix_secs();
    {
        let ledger = Ledger::open(&host_state_dir.join("ledger.db")).expect("open host ledger");
        ledger
            .upsert_root(&GcRoot {
                id: "repo-grace-sess".into(),
                kind: RootKind::Session,
                agent_type: Some("codex".into()),
                root_pid: Some(999_999),
                repo_root: Some(repo.clone()),
                worktree_path: None,
                prefix_dir: None,
                status: RootStatus::Active,
                created_at: now - 30,
                last_seen_at: now - 20,
                ended_at: None,
            })
            .expect("seed grace test session");
    }

    // Seed 4-day-old and 1-day-old trash entries to verify repo `trash_ttl_days = 3` override.
    let trash_dir = host_state_dir.join("trash");
    let four_day_trash = seed_trash_entry(
        &trash_dir,
        "rcpt-4d",
        "res-4d",
        &repo.join("four_days.tmp"),
        now - 4 * 86_400,
        b"4d",
    );
    let one_day_trash = seed_trash_entry(
        &trash_dir,
        "rcpt-1d",
        "res-1d",
        &repo.join("one_day.tmp"),
        now - 86_400,
        b"1d",
    );

    let state_str = host_state_dir.to_string_lossy().into_owned();
    let repo_str = repo.to_string_lossy().into_owned();
    let envs: Vec<(&str, &OsStr)> = vec![("HOME", fake_home.as_os_str())];

    let scan_raw = assert_success(
        &run_cli(
            &[
                "--state-dir",
                &state_str,
                "--json",
                "scan",
                "--repo",
                &repo_str,
            ],
            &repo,
            &envs,
            None,
        ),
        "scan with repo .zeroside.toml",
    );
    let scanned: Vec<Value> = serde_json::from_str(&scan_raw).expect("parse repo scan JSON");
    let names: HashSet<&str> = scanned
        .iter()
        .filter_map(|r| r["display_name"].as_str())
        .collect();
    assert!(
        names.contains("unpinned.tmp"),
        "expected unpinned.tmp in {names:?}"
    );
    assert!(
        !names.contains("host_pin"),
        "host_pin must remain pinned: {names:?}"
    );
    assert!(
        !names.contains("repo_pin"),
        "repo_pin must remain pinned: {names:?}"
    );

    assert!(
        host_state_dir.join("ledger.db").is_file(),
        "host_state_dir ledger.db should be used"
    );
    assert!(
        !evil_redirect.exists(),
        ".zeroside.toml MUST NOT redirect state_dir"
    );

    {
        let ledger = Ledger::open(&host_state_dir.join("ledger.db")).expect("reopen host ledger");
        let root = ledger
            .get_root("repo-grace-sess")
            .expect("get grace root")
            .expect("grace root exists");
        assert_eq!(
            root.status,
            RootStatus::Crashed,
            "repo session_grace_secs=12 should transition 20s-old dead PID session to crashed"
        );
    }

    assert_success(
        &run_cli(
            &[
                "--state-dir",
                &state_str,
                "clean",
                "--repo",
                &repo_str,
                "--apply",
                "--yes",
            ],
            &repo,
            &envs,
            None,
        ),
        "clean with repo .zeroside.toml",
    );
    assert!(
        !repo.join("unpinned.tmp").exists(),
        "unpinned.tmp should be cleaned"
    );
    assert!(
        repo.join("host_pin").exists(),
        "host_pin must not be cleaned"
    );
    assert!(
        repo.join("repo_pin").exists(),
        "repo_pin must not be cleaned"
    );
    assert!(
        !four_day_trash.exists(),
        "repo trash_ttl_days=3 should auto-prune 4-day-old trash entry"
    );
    assert!(
        one_day_trash.exists(),
        "repo trash_ttl_days=3 must preserve 1-day-old trash entry"
    );
}

#[test]
fn new_toml_providers_e2e_with_shims() {
    let tmp = TempDir::new().expect("temp dir");
    let fake_home = tmp.path().join("home");
    let state_dir = tmp.path().join("state");
    let bin_dir = tmp.path().join("bin");
    let work_dir = tmp.path().join("work");
    let global_go_bin = fake_home.join("go/bin");
    let global_pnpm_home = fake_home.join(".local/share/pnpm");
    let global_bun_install = fake_home.join(".bun");
    let global_pipx_home = fake_home.join(".local/pipx");

    for d in [
        &fake_home,
        &state_dir,
        &bin_dir,
        &work_dir,
        &global_go_bin,
        &global_pnpm_home,
        &global_bun_install,
        &global_pipx_home,
    ] {
        fs::create_dir_all(d).expect("create provider test dir");
    }

    // Seed pre-existing global state to verify ephemeral prefix isolation.
    fs::write(global_go_bin.join("keepgo"), "#!/bin/sh\necho keepgo\n").expect("write keepgo");
    fs::write(
        global_pnpm_home.join("installed.json"),
        r#"[{"dependencies":{"keep-pnpm":{"version":"1.0.0"}}}]"#,
    )
    .expect("write global pnpm state");
    fs::write(global_bun_install.join("installed.txt"), "keep-bun@1.0.0\n")
        .expect("write global bun state");
    fs::write(global_pipx_home.join("installed.txt"), "keep-pipx 1.0.0\n")
        .expect("write global pipx state");

    // 1. `go` shim supporting `env GOBIN`, `env GOPATH`, and `install <pkg>`.
    write_executable_shim(
        &bin_dir,
        "go",
        &format!(
            r#"#!/bin/sh
case "$1" in
  env)
    if [ "$2" = "GOBIN" ]; then
      echo "${{GOBIN:-}}"
    elif [ "$2" = "GOPATH" ]; then
      echo "{}"
    fi
    ;;
  install)
    TARGET="$2"
    PKG="${{TARGET%%@*}}"
    BIN="${{PKG##*/}}"
    DEST="${{GOBIN:-{}/bin}}"
    mkdir -p "$DEST"
    printf '#!/bin/sh\necho %s\n' "$BIN" > "$DEST/$BIN"
    chmod 755 "$DEST/$BIN"
    ;;
esac
"#,
            fake_home.join("go").display(),
            fake_home.join("go").display(),
        ),
    );

    // 2. `pnpm` shim supporting `list -g --depth=0 --json`, `add -g <pkg>`, `remove -g <pkg>`.
    write_executable_shim(
        &bin_dir,
        "pnpm",
        &format!(
            r#"#!/bin/sh
ROOT="${{PNPM_HOME:-{}}}"
STATE="$ROOT/installed.json"
mkdir -p "$ROOT"
if [ ! -f "$STATE" ]; then
  echo '[{{"dependencies":{{}}}}]' > "$STATE"
fi
case "$1" in
  list)
    cat "$STATE"
    ;;
  add)
    PKG="$3"
    python3 -c '
import json, sys
p, pkg = sys.argv[1], sys.argv[2]
with open(p) as f: d = json.load(f)
d[0].setdefault("dependencies", {{}})[pkg] = {{"version": "1.0.0"}}
with open(p, "w") as f: json.dump(d, f)
' "$STATE" "$PKG"
    ;;
  remove)
    PKG="$3"
    python3 -c '
import json, sys
p, pkg = sys.argv[1], sys.argv[2]
with open(p) as f: d = json.load(f)
d[0].get("dependencies", {{}}).pop(pkg, None)
with open(p, "w") as f: json.dump(d, f)
' "$STATE" "$PKG"
    ;;
esac
"#,
            global_pnpm_home.display(),
        ),
    );

    // 3. `bun` shim supporting `pm ls -g`, `add -g <pkg>`, `remove -g <pkg>`.
    write_executable_shim(
        &bin_dir,
        "bun",
        &format!(
            r#"#!/bin/sh
ROOT="${{BUN_INSTALL:-{}}}"
STATE="$ROOT/installed.txt"
mkdir -p "$ROOT"
touch "$STATE"
case "$1" in
  pm)
    if [ ! -s "$STATE" ]; then
      echo "$ROOT/install/global/node_modules (empty)"
    else
      echo "$ROOT/install/global/node_modules"
      while IFS= read -r line; do
        [ -n "$line" ] && echo "└── $line"
      done < "$STATE"
    fi
    ;;
  add)
    PKG="$3"
    grep -v "^$PKG@" "$STATE" > "$STATE.tmp" 2>/dev/null || true
    echo "$PKG@1.0.0" >> "$STATE.tmp"
    mv "$STATE.tmp" "$STATE"
    ;;
  remove)
    PKG="$3"
    grep -v "^$PKG@" "$STATE" > "$STATE.tmp" 2>/dev/null || true
    mv "$STATE.tmp" "$STATE"
    ;;
esac
"#,
            global_bun_install.display(),
        ),
    );

    // 4. `pipx` shim supporting `list --short`, `install <pkg>`, `uninstall <pkg>`.
    write_executable_shim(
        &bin_dir,
        "pipx",
        &format!(
            r#"#!/bin/sh
ROOT="${{PIPX_HOME:-{}}}"
STATE="$ROOT/installed.txt"
mkdir -p "$ROOT"
touch "$STATE"
case "$1" in
  list)
    if [ ! -s "$STATE" ]; then
      echo "nothing has been installed with pipx"
    else
      cat "$STATE"
    fi
    ;;
  install)
    PKG="$2"
    grep -v "^$PKG " "$STATE" > "$STATE.tmp" 2>/dev/null || true
    echo "$PKG 1.0.0" >> "$STATE.tmp"
    mv "$STATE.tmp" "$STATE"
    ;;
  uninstall)
    PKG="$2"
    grep -v "^$PKG " "$STATE" > "$STATE.tmp" 2>/dev/null || true
    mv "$STATE.tmp" "$STATE"
    ;;
esac
"#,
            global_pipx_home.display(),
        ),
    );

    let isolated_path = format!("{}:/usr/bin:/bin", bin_dir.display());
    let state_str = state_dir.to_string_lossy().into_owned();
    let envs: Vec<(&str, &OsStr)> = vec![
        ("HOME", fake_home.as_os_str()),
        ("PATH", OsStr::new(&isolated_path)),
    ];

    assert_success(
        &run_cli(
            &[
                "--state-dir",
                &state_str,
                "wrap",
                "--",
                "go",
                "install",
                "example.com/tools/gotool@latest",
            ],
            &work_dir,
            &envs,
            None,
        ),
        "wrap go install",
    );
    assert_success(
        &run_cli(
            &[
                "--state-dir",
                &state_str,
                "wrap",
                "--",
                "pnpm",
                "add",
                "-g",
                "pnpmtool",
            ],
            &work_dir,
            &envs,
            None,
        ),
        "wrap pnpm add -g",
    );
    assert_success(
        &run_cli(
            &[
                "--state-dir",
                &state_str,
                "wrap",
                "--",
                "bun",
                "add",
                "-g",
                "buntool",
            ],
            &work_dir,
            &envs,
            None,
        ),
        "wrap bun add -g",
    );
    assert_success(
        &run_cli(
            &[
                "--state-dir",
                &state_str,
                "wrap",
                "--",
                "pipx",
                "install",
                "pipxtool",
            ],
            &work_dir,
            &envs,
            None,
        ),
        "wrap pipx install",
    );

    // Verify none of the global states were polluted.
    assert!(!global_go_bin.join("gotool").exists());
    assert!(global_go_bin.join("keepgo").exists());
    assert!(
        !fs::read_to_string(global_pnpm_home.join("installed.json"))
            .unwrap()
            .contains("pnpmtool")
    );
    assert!(
        !fs::read_to_string(global_bun_install.join("installed.txt"))
            .unwrap()
            .contains("buntool")
    );
    assert!(
        !fs::read_to_string(global_pipx_home.join("installed.txt"))
            .unwrap()
            .contains("pipxtool")
    );

    // Scan and verify all 4 providers recorded prefix-isolated packages.
    let scan_raw = assert_success(
        &run_cli(
            &["--state-dir", &state_str, "--json", "scan"],
            &work_dir,
            &envs,
            None,
        ),
        "scan new providers",
    );
    let scanned: Vec<Value> = serde_json::from_str(&scan_raw).expect("parse scan JSON");
    for (provider, pkg) in [
        ("go-install", "gotool"),
        ("pnpm-global", "pnpmtool"),
        ("bun-global", "buntool"),
        ("pipx", "pipxtool"),
    ] {
        assert!(
            scanned.iter().any(|r| r["provider"] == provider
                && r["display_name"] == pkg
                && r["confidence"] == "exact"),
            "missing exact prefix finding for {provider}:{pkg} in {scanned:?}"
        );
    }

    // Clean all 4 providers via CLI and verify successful uninstall receipts.
    let clean_raw = assert_success(
        &run_cli(
            &[
                "--state-dir",
                &state_str,
                "--json",
                "clean",
                "--provider",
                "go-install,pnpm-global,bun-global,pipx",
                "--apply",
                "--yes",
            ],
            &work_dir,
            &envs,
            None,
        ),
        "clean new providers",
    );
    let receipts: Vec<Value> = serde_json::from_str(&clean_raw).expect("parse clean receipts");
    assert_eq!(receipts.len(), 4);
    assert!(
        receipts.iter().all(|r| r["status"] == "success"),
        "all 4 provider cleanups should succeed: {receipts:?}"
    );

    // Verify pre-existing global packages remain completely untouched.
    assert!(global_go_bin.join("keepgo").exists());
    assert!(
        fs::read_to_string(global_pnpm_home.join("installed.json"))
            .unwrap()
            .contains("keep-pnpm")
    );
    assert!(
        fs::read_to_string(global_bun_install.join("installed.txt"))
            .unwrap()
            .contains("keep-bun")
    );
    assert!(
        fs::read_to_string(global_pipx_home.join("installed.txt"))
            .unwrap()
            .contains("keep-pipx")
    );
}
