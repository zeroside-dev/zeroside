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

fn daemon_reconcile_now(socket_path: &Path) -> Value {
    use std::os::unix::net::UnixStream;

    let mut stream = UnixStream::connect(socket_path).expect("connect daemon Unix socket");
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .expect("set_read_timeout");
    stream
        .write_all(b"{\"id\":\"e2e\",\"method\":\"reconcile_now\"}\n")
        .expect("send reconcile_now request");
    stream.flush().expect("flush reconcile_now");

    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    let n = reader
        .read_line(&mut line)
        .expect("read reconcile_now response");
    assert!(n > 0, "daemon closed IPC socket without replying");
    let resp: Value = serde_json::from_str(&line).expect("parse reconcile_now JSON");
    assert_eq!(
        resp["ok"],
        json!(true),
        "reconcile_now returned error: {resp}"
    );
    resp["result"].clone()
}

fn compile_mock_agent_and_helper(out_dir: &Path) -> (PathBuf, PathBuf) {
    let helper_src = out_dir.join("helper.rs");
    let helper_bin = out_dir.join("codegraph-remote");
    fs::write(
        &helper_src,
        r#"
use std::{env, fs, thread, time::Duration};
fn main() {
    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--pid-file" {
            if let Some(p) = args.next() {
                fs::write(p, std::process::id().to_string()).expect("write helper pid");
            }
        }
    }
    thread::sleep(Duration::from_secs(120));
}
"#,
    )
    .expect("write helper.rs");

    let agent_src = out_dir.join("claude.rs");
    let agent_bin = out_dir.join("claude");
    fs::write(
        &agent_src,
        r#"
use std::{env, process::{Command, Stdio}, thread, time::Duration};
fn main() {
    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--spawn-mcp" {
            let mcp_bin = args.next().expect("mcp_bin");
            let pid_file = args.next().expect("pid_file");
            let _child = Command::new(mcp_bin)
                .args(["serve", "--mcp", "--pid-file", &pid_file])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn mcp child");
        }
    }
    thread::sleep(Duration::from_secs(120));
}
"#,
    )
    .expect("write claude.rs");

    let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    for (src, bin) in [(&helper_src, &helper_bin), (&agent_src, &agent_bin)] {
        let out = Command::new(&rustc)
            .args([
                "--edition",
                "2021",
                src.to_str().unwrap(),
                "-o",
                bin.to_str().unwrap(),
            ])
            .output()
            .expect("invoke rustc");
        assert!(
            out.status.success(),
            "rustc failed compiling {}: {}",
            src.display(),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    (agent_bin, helper_bin)
}

#[test]
fn lychee_clean_worktree_active_claude_mcp_child_stop_turn_and_post_exit_gc() {
    let tmp = short_temp_dir("zly");
    let fake_home = tmp.path().join("h");
    let state_dir = tmp.path().join("s");
    let bin_dir = tmp.path().join("b");
    let repo = tmp.path().join("lychee-repo");
    for d in [&fake_home, &state_dir, &bin_dir, &repo] {
        fs::create_dir_all(d).expect("create test dir");
    }

    fs::write(
        state_dir.join("config.toml"),
        "session_grace_secs = 0\nsession_ttl_secs = 3600\ntrash_ttl_days = 7\n",
    )
    .expect("write config.toml");

    let (claude_bin, helper_bin) = compile_mock_agent_and_helper(&bin_dir);

    // Build primary repo + 3 nested Lychee-style `.agents/worktrees/dsh-*` clean worktrees:
    // 1) `wt_active`: active Claude Code (`stream-json`) session + child `codegraph-remote` MCP server
    // 2) `wt_legacy`: active legacy `gc_roots` row (`repo_root = wt_legacy, worktree_path = None`)
    // 3) `wt_stale`: genuinely abandoned worktree with an orphan process that MUST still be cleaned
    run_git(&repo, &["init", "-b", "main"]);
    fs::write(repo.join("README.md"), "# lychee test\n").expect("write README");
    run_git(&repo, &["add", "."]);
    run_git(&repo, &["commit", "-m", "initial"]);

    fs::create_dir_all(repo.join(".agents/worktrees")).expect("mkdir .agents/worktrees");
    let wt_active = repo.join(".agents/worktrees/dsh-c352f523-823b");
    let wt_legacy = repo.join(".agents/worktrees/dsh-legacy-1111");
    let wt_stale = repo.join(".agents/worktrees/dsh-stale-0000");

    for (wt, branch) in [
        (&wt_active, "dsh-c352f523-823b"),
        (&wt_legacy, "dsh-legacy-1111"),
        (&wt_stale, "dsh-stale-0000"),
    ] {
        run_git(
            &repo,
            &["worktree", "add", "-b", branch, wt.to_str().unwrap()],
        );
    }

    // Seed an earlier ended session root on `repo` so `daemon` already scans `repo`'s worktrees
    // even BEFORE `wt_active`'s `SessionStart` hook runs (reproducing the startup race / unhooked agent case!).
    {
        let now = now_unix_secs();
        let ledger = Ledger::open(&state_dir.join("ledger.db")).expect("open ledger");
        ledger
            .upsert_root(&GcRoot {
                id: "sess-old-ended".into(),
                kind: RootKind::Session,
                agent_type: Some("claude-code".into()),
                root_pid: None,
                repo_root: Some(repo.clone()),
                worktree_path: None,
                prefix_dir: None,
                status: RootStatus::Ended,
                created_at: now - 300,
                last_seen_at: now - 200,
                ended_at: Some(now - 200),
            })
            .expect("seed old ended session");
    }

    struct RawPidGuard(u32);
    impl Drop for RawPidGuard {
        fn drop(&mut self) {
            if self.0 > 1 {
                let _ = Command::new("/bin/kill")
                    .args(["-9", &self.0.to_string()])
                    .output();
            }
        }
    }

    // Spawn orphan helper inside `wt_stale`.
    let stale_pid_file = tmp.path().join("stale.pid");
    let mut stale_orphan = ChildGuard::new(
        Command::new(&helper_bin)
            .args(["--pid-file", stale_pid_file.to_str().unwrap()])
            .current_dir(&wt_stale)
            .env_remove("ZEROSIDE_SESSION_ID")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn stale orphan"),
    );
    let stale_pid = stale_orphan.id();
    assert!(wait_until(Duration::from_secs(3), || stale_pid_file.exists()));

    // Spawn live `claude` inside `wt_active`, which in turn spawns `codegraph-remote serve --mcp`
    // (neither carries `ZEROSIDE_SESSION_ID`, matching real Lychee / Claude Code).
    let sid_owned = format!("e2e-lychee-{}", zeroside_core::new_id());
    let sid = sid_owned.as_str();
    let resume_arg = format!("--resume={sid}");
    let mcp_pid_file = tmp.path().join("mcp.pid");
    let mut claude_proc = ChildGuard::new(
        Command::new(&claude_bin)
            .args([
                "--output-format",
                "stream-json",
                "--input-format",
                "stream-json",
                &resume_arg,
                "--spawn-mcp",
                helper_bin.to_str().unwrap(),
                mcp_pid_file.to_str().unwrap(),
            ])
            .current_dir(&wt_active)
            .env_remove("ZEROSIDE_SESSION_ID")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn mock claude"),
    );
    let claude_pid = claude_proc.id();
    assert!(
        wait_until(Duration::from_secs(3), || mcp_pid_file.exists()),
        "mock claude should spawn mcp child"
    );
    let mcp_pid: u32 = fs::read_to_string(&mcp_pid_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let _mcp_guard = RawPidGuard(mcp_pid);

    // Also spawn an unrelated helper inside `wt_active` (e.g. `git status` spawned by Lychee).
    let git_status_pid_file = tmp.path().join("git-status.pid");
    let mut active_side_proc = ChildGuard::new(
        Command::new(&helper_bin)
            .args(["--pid-file", git_status_pid_file.to_str().unwrap()])
            .current_dir(&wt_active)
            .env_remove("ZEROSIDE_SESSION_ID")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn side process in wt_active"),
    );
    let active_side_pid = active_side_proc.id();
    assert!(wait_until(Duration::from_secs(3), || git_status_pid_file.exists()));

    let state_str = state_dir.to_string_lossy().into_owned();
    let envs: Vec<(&str, &OsStr)> = vec![("HOME", fake_home.as_os_str())];

    let mut daemon_guard = DaemonGuard::new(state_dir.clone(), fake_home.clone(), repo.clone());
    assert_success(
        &run_cli(
            &[
                "--state-dir",
                &state_str,
                "daemon",
                "start",
                "--no-docker-events",
                "--poll-interval-ms",
                "200",
            ],
            &repo,
            &envs,
            None,
        ),
        "daemon start",
    );
    let sock_path = state_dir.join("run").join("zerosided.sock");

    // Phase 1 (Pre-SessionStart / Unhooked Agent Race):
    // Trigger daemon sweep BEFORE `session-start` hook runs!
    // `stale_pid` in `wt_stale` must be killed, while `claude_pid`, `mcp_pid`, and `active_side_pid`
    // in `wt_active` MUST survive!
    let _ = daemon_reconcile_now(&sock_path);
    assert!(
        wait_until(Duration::from_secs(4), || {
            if let Some(ref mut c) = stale_orphan.0 {
                let _ = c.try_wait();
            }
            !is_pid_alive(stale_pid)
        }),
        "daemon must clean orphan process in abandoned sibling worktree"
    );
    assert!(
        is_pid_alive(claude_pid),
        "claude must NEVER be killed before SessionStart"
    );
    assert!(
        is_pid_alive(mcp_pid),
        "claude MCP child must NEVER be killed while claude is alive"
    );
    assert!(
        is_pid_alive(active_side_pid),
        "process inside active agent worktree must NEVER be killed while claude is alive"
    );

    // Phase 2 (`SessionStart` hook in linked worktree + legacy `gc_roots` row check):
    let env_file = tmp.path().join("claude.env");
    let start_envs: Vec<(&str, &OsStr)> = vec![
        ("HOME", fake_home.as_os_str()),
        ("CLAUDE_ENV_FILE", env_file.as_os_str()),
    ];
    let start_payload = json!({
        "session_id": sid,
        "cwd": wt_active,
        "agent_pid": claude_pid,
    })
    .to_string();
    assert_success(
        &run_cli(
            &[
                "--state-dir",
                &state_str,
                "hook",
                "claude-code",
                "session-start",
            ],
            &wt_active,
            &start_envs,
            Some(&start_payload),
        ),
        "hook session-start",
    );

    let session_tmp = state_dir.join("sessions").join(sid).join("tmp");
    let session_prefix = state_dir.join("sessions").join(sid).join("prefix");
    assert!(session_tmp.is_dir() && session_prefix.is_dir());

    let canon_repo = repo.canonicalize().unwrap();
    let canon_wt_active = wt_active.canonicalize().unwrap();
    {
        let ledger = Ledger::open(&state_dir.join("ledger.db")).unwrap();
        let root = ledger
            .get_root(sid)
            .unwrap()
            .expect("session root persisted");
        assert_eq!(root.status, RootStatus::Active);
        assert_eq!(root.root_pid, Some(claude_pid));
        assert_eq!(root.repo_root, Some(canon_repo.clone()));
        assert_eq!(root.worktree_path, Some(canon_wt_active.clone()));

        // Also seed a legacy active root (`repo_root = wt_legacy, worktree_path = None`).
        let now = now_unix_secs();
        ledger
            .upsert_root(&GcRoot {
                id: "legacy-active-sess".into(),
                kind: RootKind::Session,
                agent_type: Some("claude-code".into()),
                root_pid: None,
                repo_root: Some(wt_legacy.clone()),
                worktree_path: None,
                prefix_dir: None,
                status: RootStatus::Active,
                created_at: now,
                last_seen_at: now,
                ended_at: None,
            })
            .unwrap();
    }

    let legacy_pid_file = tmp.path().join("legacy.pid");
    let legacy_proc = ChildGuard::new(
        Command::new(&helper_bin)
            .args(["--pid-file", legacy_pid_file.to_str().unwrap()])
            .current_dir(&wt_legacy)
            .env_remove("ZEROSIDE_SESSION_ID")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn legacy worktree proc"),
    );
    let legacy_pid = legacy_proc.id();
    assert!(wait_until(Duration::from_secs(3), || legacy_pid_file.exists()));

    let _ = daemon_reconcile_now(&sock_path);
    assert!(is_pid_alive(claude_pid));
    assert!(is_pid_alive(mcp_pid));
    assert!(is_pid_alive(active_side_pid));
    assert!(
        is_pid_alive(legacy_pid),
        "legacy active session with worktree stored in repo_root must also protect processes"
    );
    assert!(session_tmp.is_dir() && session_prefix.is_dir());

    // `zeroside scan --repo <repo> --json` must NOT list `wt_active` or `wt_legacy`,
    // while still listing `wt_stale`.
    let repo_str = repo.to_string_lossy().into_owned();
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
        "scan --repo",
    );
    let scanned: Vec<Value> = serde_json::from_str(&scan_raw).unwrap();
    let canon_wt_legacy = wt_legacy.canonicalize().unwrap();
    let canon_wt_stale = wt_stale.canonicalize().unwrap();
    assert!(
        !scanned
            .iter()
            .any(|r| r["target_key"] == canon_wt_active.to_string_lossy().as_ref()),
        "active worktree must not appear in scan candidates: {scanned:?}"
    );
    assert!(
        !scanned
            .iter()
            .any(|r| r["target_key"] == canon_wt_legacy.to_string_lossy().as_ref()),
        "legacy active worktree must not appear in scan candidates: {scanned:?}"
    );
    assert!(
        scanned
            .iter()
            .any(|r| r["target_key"] == canon_wt_stale.to_string_lossy().as_ref()),
        "abandoned stale worktree must still appear in scan candidates: {scanned:?}"
    );

    // Phase 3 (`Stop` hook fires at end of Turn 1 while persistent `claude` stays open for Turn 2):
    assert_success(
        &run_cli(
            &["--state-dir", &state_str, "hook", "claude-code", "stop"],
            &wt_active,
            &envs,
            Some(&start_payload),
        ),
        "hook stop after turn 1",
    );
    let _ = daemon_reconcile_now(&sock_path);
    {
        let ledger = Ledger::open(&state_dir.join("ledger.db")).unwrap();
        let root_after_stop = ledger.get_root(sid).unwrap().unwrap();
        assert_eq!(
            root_after_stop.status,
            RootStatus::Active,
            "`Stop` hook must keep persistent stream-json session Active between turns"
        );
    }
    assert!(
        is_pid_alive(claude_pid) && is_pid_alive(mcp_pid) && is_pid_alive(active_side_pid),
        "processes must remain alive across multi-turn Stop hook and daemon sweeps"
    );
    assert!(
        session_tmp.is_dir() && session_prefix.is_dir(),
        "session tmp and prefix must not be trashed on per-turn Stop while session is open"
    );

    // Phase 4 (Session actually exits -> `claude` terminates + `SessionEnd` fires, leaking `mcp_pid`):
    active_side_proc.kill_and_wait();
    claude_proc.kill_and_wait();
    assert_success(
        &run_cli(
            &[
                "--state-dir",
                &state_str,
                "hook",
                "claude-code",
                "session-end",
            ],
            &wt_active,
            &envs,
            Some(&start_payload),
        ),
        "hook session-end",
    );

    let _ = daemon_reconcile_now(&sock_path);
    assert!(
        wait_until(Duration::from_secs(4), || !is_pid_alive(mcp_pid)),
        "after claude exits and session ends, daemon must clean up leaked MCP server in stale worktree"
    );
    assert!(
        wait_until(Duration::from_secs(4), || !session_tmp.exists()
            && !session_prefix.exists()),
        "ended session tmp and prefix should be soft-trashed after session-end"
    );
    assert!(
        wt_active.is_dir(),
        "daemon must never auto-delete the worktree checkout directory itself (PromptReview)"
    );

    drop(legacy_proc);
    assert_success(
        &run_cli(
            &["--state-dir", &state_str, "daemon", "stop"],
            &repo,
            &envs,
            None,
        ),
        "daemon stop",
    );
    daemon_guard.mark_stopped();
}

#[test]
fn resume_race_parent_agent_scan_and_hook_worktree_healing_e2e() {
    let tmp = short_temp_dir("zrh");
    let fake_home = tmp.path().join("h");
    let state_dir = tmp.path().join("s");
    let bin_dir = tmp.path().join("b");
    let repo = tmp.path().join("repo");
    for d in [&fake_home, &state_dir, &bin_dir, &repo] {
        fs::create_dir_all(d).expect("create test dir");
    }

    fs::write(
        state_dir.join("config.toml"),
        "session_grace_secs = 0\nsession_ttl_secs = 3600\ntrash_ttl_days = 7\n",
    )
    .expect("write config.toml");

    run_git(&repo, &["init", "-b", "main"]);
    fs::write(repo.join("README.md"), "# resume race test\n").unwrap();
    run_git(&repo, &["add", "."]);
    run_git(&repo, &["commit", "-m", "initial"]);

    fs::create_dir_all(repo.join(".agents/worktrees")).unwrap();
    let wt_resume = repo.join(".agents/worktrees/dsh-resume-1");
    let wt_enter = repo.join(".agents/worktrees/dsh-enter-2");
    for (wt, branch) in [(&wt_resume, "dsh-resume-1"), (&wt_enter, "dsh-enter-2")] {
        run_git(
            &repo,
            &["worktree", "add", "-b", branch, wt.to_str().unwrap()],
        );
    }

    // Compile a mock `claude` that spawns a sibling `codegraph-remote` MCP child AND can also
    // invoke `zeroside scan` as its own child process (reproducing `zeroside mcp` / Bash tool scan).
    let helper_src = bin_dir.join("helper.rs");
    let helper_bin = bin_dir.join("codegraph-remote");
    fs::write(
        &helper_src,
        r#"
use std::{env, fs, thread, time::Duration};
fn main() {
    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--pid-file" {
            if let Some(p) = args.next() {
                fs::write(p, std::process::id().to_string()).unwrap();
            }
        }
    }
    thread::sleep(Duration::from_secs(120));
}
"#,
    )
    .unwrap();

    let claude_src = bin_dir.join("claude.rs");
    let claude_bin = bin_dir.join("claude");
    fs::write(
        &claude_src,
        r#"
use std::{env, fs, process::{Command, Stdio}, thread, time::Duration};
fn main() {
    let args: Vec<String> = env::args().collect();
    if let Some(pos) = args.iter().position(|a| a == "--spawn-mcp") {
        let mcp_bin = &args[pos + 1];
        let pid_file = &args[pos + 2];
        let _child = Command::new(mcp_bin)
            .args(["serve", "--mcp", "--pid-file", pid_file])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn mcp");
    }
    if let Some(pos) = args.iter().position(|a| a == "--run-child-scan") {
        let zeroside_bin = &args[pos + 1];
        let state_dir = &args[pos + 2];
        let repo_dir = &args[pos + 3];
        let out_file = &args[pos + 4];
        thread::sleep(Duration::from_millis(250));
        let out = Command::new(zeroside_bin)
            .args(["--state-dir", state_dir, "--json", "scan", "--no-save", "--repo", repo_dir])
            .output()
            .expect("invoke zeroside scan from inside claude");
        assert!(out.status.success(), "child scan failed: {}", String::from_utf8_lossy(&out.stderr));
        fs::write(out_file, &out.stdout).expect("write child scan output");
    }
    thread::sleep(Duration::from_secs(120));
}
"#,
    )
    .unwrap();

    let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    for (src, bin) in [(&helper_src, &helper_bin), (&claude_src, &claude_bin)] {
        let out = Command::new(&rustc)
            .args([
                "--edition",
                "2021",
                src.to_str().unwrap(),
                "-o",
                bin.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(out.status.success());
    }

    struct RawPidGuard(u32);
    impl Drop for RawPidGuard {
        fn drop(&mut self) {
            if self.0 > 1 {
                let _ = Command::new("/bin/kill")
                    .args(["-9", &self.0.to_string()])
                    .output();
            }
        }
    }

    let resumed_sid_owned = format!("e2e-resume-{}", zeroside_core::new_id());
    let resumed_sid = resumed_sid_owned.as_str();
    let sess_dir = state_dir.join("sessions").join(resumed_sid);
    let sess_tmp = sess_dir.join("tmp");
    let sess_prefix = sess_dir.join("prefix");
    fs::create_dir_all(&sess_tmp).unwrap();
    fs::create_dir_all(&sess_prefix).unwrap();
    fs::write(
        sess_tmp.join("capture.dat"),
        "keep across slow resume hook\n",
    )
    .unwrap();

    // Seed `resumed_sid` as `Ended` in SQLite (simulating Turn 2 `--resume` before `SessionStart` finishes).
    {
        let now = now_unix_secs();
        let ledger = Ledger::open(&state_dir.join("ledger.db")).unwrap();
        ledger
            .upsert_root(&GcRoot {
                id: resumed_sid.into(),
                kind: RootKind::Session,
                agent_type: Some("claude-code".into()),
                root_pid: None,
                repo_root: Some(wt_resume.clone()),
                worktree_path: None,
                prefix_dir: Some(sess_prefix.clone()),
                status: RootStatus::Ended,
                created_at: now - 300,
                last_seen_at: now - 120,
                ended_at: Some(now - 120),
            })
            .unwrap();
    }

    // Spawn `claude --resume=<resumed_sid>` inside `wt_resume` FIRST (so any concurrent test
    // daemon scanning the host OS process table immediately sees `resumed_sid` in `live_session_ids`),
    // which BOTH spawns a sibling `codegraph-remote` MCP server AND runs `zeroside scan` as its child!
    let mcp_pid_file = tmp.path().join("mcp.pid");
    let child_scan_out = tmp.path().join("child-scan.json");
    let zeroside_exe = env!("CARGO_BIN_EXE_zeroside");
    let state_str = state_dir.to_string_lossy().into_owned();
    let wt_resume_str = wt_resume.to_string_lossy().into_owned();

    let mut claude_proc = ChildGuard::new(
        Command::new(&claude_bin)
            .args([
                &format!("--resume={resumed_sid}"),
                "--spawn-mcp",
                helper_bin.to_str().unwrap(),
                mcp_pid_file.to_str().unwrap(),
                "--run-child-scan",
                zeroside_exe,
                &state_str,
                &wt_resume_str,
                child_scan_out.to_str().unwrap(),
            ])
            .current_dir(&wt_resume)
            .env("HOME", &fake_home)
            .env_remove("ZEROSIDE_SESSION_ID")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let claude_pid = claude_proc.id();
    assert!(wait_until(Duration::from_secs(8), || mcp_pid_file.exists()));
    let mcp_pid: u32 = fs::read_to_string(&mcp_pid_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let _mcp_guard = RawPidGuard(mcp_pid);

    // Spawn an independent background daemon carrying `ZEROSIDE_SESSION_ID=resumed_sid`
    // (simulating `@tiktok-mcp/hdt/build/daemon-main.js` detached to ppid=1 with CWD outside worktree).
    let detached_pid_file = tmp.path().join("detached.pid");
    let detached_helper = ChildGuard::new(
        Command::new(&helper_bin)
            .args(["--pid-file", detached_pid_file.to_str().unwrap()])
            .current_dir(tmp.path())
            .env("ZEROSIDE_SESSION_ID", resumed_sid)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let detached_pid = detached_helper.id();
    assert!(wait_until(Duration::from_secs(8), || detached_pid_file.exists()));
    assert!(wait_until(Duration::from_secs(8), || child_scan_out.exists()));

    // 1. Verify `zeroside scan` invoked AS A CHILD OF `claude` did NOT flag sibling `mcp_pid` or `wt_resume`!
    let child_findings: Vec<Value> =
        serde_json::from_slice(&fs::read(&child_scan_out).unwrap()).unwrap();
    let canon_wt_resume = wt_resume.canonicalize().unwrap();
    assert!(
        !child_findings
            .iter()
            .any(|f| f["rollback_recipe"]["pid"] == json!(mcp_pid)),
        "scan invoked inside claude must never flag claude's sibling MCP child: {child_findings:?}"
    );
    assert!(
        !child_findings
            .iter()
            .any(|f| f["target_key"] == canon_wt_resume.to_string_lossy().as_ref()),
        "scan invoked inside claude must never flag claude's own worktree: {child_findings:?}"
    );

    // 2. Start daemon BEFORE `SessionStart` updates `resumed_sid` in SQLite:
    //    `--resume=<resumed_sid>` on live `claude` MUST protect `sess_tmp`, `sess_prefix`, and `detached_pid`!
    let envs: Vec<(&str, &OsStr)> = vec![("HOME", fake_home.as_os_str())];
    let mut daemon_guard = DaemonGuard::new(state_dir.clone(), fake_home.clone(), repo.clone());
    assert_success(
        &run_cli(
            &[
                "--state-dir",
                &state_str,
                "daemon",
                "start",
                "--no-docker-events",
                "--poll-interval-ms",
                "200",
            ],
            &repo,
            &envs,
            None,
        ),
        "daemon start",
    );
    let sock_path = state_dir.join("run").join("zerosided.sock");
    let _ = daemon_reconcile_now(&sock_path);

    assert!(
        sess_tmp.join("capture.dat").is_file() && sess_prefix.is_dir(),
        "live `claude --resume=<sid>` must protect session tmp and prefix even before SessionStart runs"
    );
    assert!(
        is_pid_alive(detached_pid) && is_pid_alive(claude_pid) && is_pid_alive(mcp_pid),
        "live `claude --resume=<sid>` must protect detached ZEROSIDE_SESSION_ID=<sid> helper"
    );

    // 3. Verify `touch_or_activate_hook_root` heals:
    //    (a) a legacy active row with `repo_root = wt_resume`, `worktree_path = None`, dead `root_pid`, and stale `ended_at`
    //    (b) an active session starting in primary `repo` and entering `wt_enter` mid-session (`EnterWorktree`).
    let canon_repo = repo.canonicalize().unwrap();
    let canon_wt_enter = wt_enter.canonicalize().unwrap();
    {
        let now = now_unix_secs();
        let ledger = Ledger::open(&state_dir.join("ledger.db")).unwrap();
        ledger
            .upsert_root(&GcRoot {
                id: resumed_sid.into(),
                kind: RootKind::Session,
                agent_type: Some("claude-code".into()),
                root_pid: Some(999_998),
                repo_root: Some(wt_resume.clone()),
                worktree_path: None,
                prefix_dir: Some(sess_prefix.clone()),
                status: RootStatus::Active,
                created_at: now - 300,
                last_seen_at: now - 10,
                ended_at: Some(now - 50),
            })
            .unwrap();
        ledger
            .upsert_root(&GcRoot {
                id: "sess-enter-wt".into(),
                kind: RootKind::Session,
                agent_type: Some("claude-code".into()),
                root_pid: Some(claude_pid),
                repo_root: Some(repo.clone()),
                worktree_path: None,
                prefix_dir: None,
                status: RootStatus::Active,
                created_at: now - 60,
                last_seen_at: now - 10,
                ended_at: None,
            })
            .unwrap();
    }

    let heal_payload = json!({
        "session_id": resumed_sid,
        "cwd": wt_resume,
        "agent_pid": claude_pid,
    })
    .to_string();
    assert_success(
        &run_cli(
            &["--state-dir", &state_str, "hook", "claude-code", "stop"],
            &wt_resume,
            &envs,
            Some(&heal_payload),
        ),
        "hook stop heal legacy row",
    );

    let enter_payload = json!({
        "session_id": "sess-enter-wt",
        "cwd": wt_enter,
        "agent_pid": claude_pid,
    })
    .to_string();
    assert_success(
        &run_cli(
            &["--state-dir", &state_str, "hook", "claude-code", "stop"],
            &wt_enter,
            &envs,
            Some(&enter_payload),
        ),
        "hook stop enter worktree",
    );

    {
        let ledger = Ledger::open(&state_dir.join("ledger.db")).unwrap();
        let healed = ledger.get_root(resumed_sid).unwrap().unwrap();
        assert_eq!(healed.status, RootStatus::Active);
        assert_eq!(healed.ended_at, None, "stale ended_at must be cleared");
        assert_eq!(
            healed.root_pid,
            Some(claude_pid),
            "dead root_pid must refresh"
        );
        assert_eq!(
            healed
                .repo_root
                .as_deref()
                .map(|p| p.canonicalize().unwrap()),
            Some(canon_repo.clone()),
            "legacy worktree repo_root must normalize to common parent repo"
        );
        assert_eq!(
            healed
                .worktree_path
                .as_deref()
                .map(|p| p.canonicalize().unwrap()),
            Some(canon_wt_resume.clone()),
            "legacy missing worktree_path must populate"
        );

        let entered = ledger.get_root("sess-enter-wt").unwrap().unwrap();
        assert_eq!(
            entered
                .worktree_path
                .as_deref()
                .map(|p| p.canonicalize().unwrap()),
            Some(canon_wt_enter.clone()),
            "EnterWorktree mid-session cwd transition must record worktree_path"
        );
    }

    let repo_str = repo.to_string_lossy().into_owned();
    let scan_raw = assert_success(
        &run_cli(
            &[
                "--state-dir",
                &state_str,
                "--json",
                "scan",
                "--no-save",
                "--repo",
                &repo_str,
            ],
            &repo,
            &envs,
            None,
        ),
        "scan repo after EnterWorktree",
    );
    let scanned: Vec<Value> = serde_json::from_str(&scan_raw).unwrap();
    assert!(
        !scanned
            .iter()
            .any(|r| r["target_key"] == canon_wt_enter.to_string_lossy().as_ref()),
        "newly entered worktree must be protected from stale scan: {scanned:?}"
    );

    claude_proc.kill_and_wait();
    drop(detached_helper);
    assert_success(
        &run_cli(
            &["--state-dir", &state_str, "daemon", "stop"],
            &repo,
            &envs,
            None,
        ),
        "daemon stop",
    );
    daemon_guard.mark_stopped();
}

#[test]
fn e2e_grace_window_pidless_resume_nested_monorepo_worktree_temp_and_print_flag_guard() {
    let tmp = short_temp_dir("zfx");
    let fake_home = tmp.path().join("h");
    let state_dir = tmp.path().join("s");
    let bin_dir = tmp.path().join("b");
    let monorepo = tmp.path().join("live_revenue_monorepo");
    for d in [&fake_home, &state_dir, &bin_dir, &monorepo] {
        fs::create_dir_all(d).unwrap();
    }

    fs::write(
        state_dir.join("config.toml"),
        "session_grace_secs = 60\nsession_ttl_secs = 3600\ntrash_ttl_days = 7\n",
    )
    .unwrap();

    let (claude_bin, helper_bin) = compile_mock_agent_and_helper(&bin_dir);

    // 1. Set up monorepo with `.agents/` ignored in primary git index, plus git-tracked
    // `tmp/fixture.txt` and `committed.tmp` so nested `.agents/worktrees/*` checkouts
    // carry tracked temp-named entries that are NOT in `monorepo`'s `git ls-files`.
    fs::create_dir_all(monorepo.join("tmp")).unwrap();
    run_git(&monorepo, &["init", "-b", "main"]);
    fs::write(monorepo.join(".gitignore"), ".agents/\n").unwrap();
    fs::write(monorepo.join("tmp/fixture.txt"), "tracked fixture\n").unwrap();
    fs::write(monorepo.join("committed.tmp"), "tracked tmp\n").unwrap();
    run_git(&monorepo, &["add", "."]);
    run_git(&monorepo, &["commit", "-m", "initial"]);

    let wt_base = monorepo.join(".agents/worktrees");
    fs::create_dir_all(&wt_base).unwrap();
    let wt_active = wt_base.join("dsh-active-1");
    let wt_stale = wt_base.join("dsh-stale-1");
    run_git(
        &monorepo,
        &[
            "worktree",
            "add",
            "-b",
            "agent/dsh-active-1",
            wt_active.to_str().unwrap(),
        ],
    );
    run_git(
        &monorepo,
        &[
            "worktree",
            "add",
            "-b",
            "agent/dsh-stale-1",
            wt_stale.to_str().unwrap(),
        ],
    );

    let active_inflight = wt_active.join("claude-inflight.tmp");
    let active_dot_tmp = wt_active.join(".tmp");
    let active_preseeded = wt_active.join("preexisting.tmp");
    let root_untracked = monorepo.join("root-junk.tmp");
    fs::create_dir_all(&active_dot_tmp).unwrap();
    fs::write(&active_inflight, "live scratch\n").unwrap();
    fs::write(active_dot_tmp.join("state.json"), "{}\n").unwrap();
    fs::write(&active_preseeded, "preexisting in active wt\n").unwrap();
    fs::write(&root_untracked, "clean root junk\n").unwrap();

    // Also create a nested git worktree inside an untracked `.tmp/` directory (`monorepo/.tmp/wt-nested`)
    // plus a sibling untracked temp file (`monorepo/.tmp/sibling-junk.tmp`):
    let root_dot_tmp = monorepo.join(".tmp");
    fs::create_dir_all(&root_dot_tmp).unwrap();
    let wt_in_dot_tmp = root_dot_tmp.join("wt-nested");
    run_git(
        &monorepo,
        &[
            "worktree",
            "add",
            "-b",
            "feat/wt-in-dot-tmp",
            wt_in_dot_tmp.to_str().unwrap(),
        ],
    );
    fs::write(wt_in_dot_tmp.join("wip.txt"), "keep nested wt\n").unwrap();
    let sibling_in_dot_tmp = root_dot_tmp.join("sibling-junk.tmp");
    fs::write(&sibling_in_dot_tmp, "remove sibling tmp\n").unwrap();

    // 2. Seed:
    //    (a) `sess-grace-race` as `Active` with a DEAD `root_pid` (simulating an agent that
    //        died within `session_grace_secs = 60` before reconcile) and an old `prefix_dir`;
    //    (b) `sess-lazy-grace` as `Active` with a DEAD `root_pid` and an old `prefix_dir`,
    //        resumed via `hook stop` (`touch_or_activate_hook_root`, without `SessionStart`);
    //    (c) `claude:colon/sid` as `Active` (colon/slash sanitized on disk under `sessions/`);
    //    (d) `sess-ended-pfx` as `Ended` with an old `prefix_dir`;
    //    (e) `active_preseeded` already persisted as an unreachable `FsEntry` (`temp_file`)
    //        in `ledger.db` before `wt_active` became active.
    let grace_sid = format!("e2e-grace-{}", zeroside_core::new_id());
    let lazy_grace_sid = format!("e2e-lazy-grace-{}", zeroside_core::new_id());
    let colon_sid = format!("claude:live/{}", zeroside_core::new_id());
    let colon_sanitized = zeroside_core::sanitize_session_dir_name(&colon_sid);
    let colon_tmp_file = state_dir
        .join("sessions")
        .join(&colon_sanitized)
        .join("tmp")
        .join("inflight.sock");
    fs::create_dir_all(colon_tmp_file.parent().unwrap()).unwrap();
    fs::write(&colon_tmp_file, "active colonized session tmp\n").unwrap();

    let ended_sid = format!("e2e-ended-pfx-{}", zeroside_core::new_id());
    let old_prefix_a = state_dir.join("sessions").join(&grace_sid).join("prefix");
    let old_prefix_lazy = state_dir
        .join("sessions")
        .join(&lazy_grace_sid)
        .join("prefix");
    let old_prefix_b = state_dir.join("sessions").join(&ended_sid).join("prefix");
    {
        let now = now_unix_secs();
        let ledger = Ledger::open(&state_dir.join("ledger.db")).unwrap();
        ledger
            .upsert_root(&GcRoot {
                id: grace_sid.clone(),
                kind: RootKind::Session,
                agent_type: Some("claude-code".into()),
                root_pid: Some(999_996),
                repo_root: Some(monorepo.clone()),
                worktree_path: Some(wt_active.clone()),
                prefix_dir: Some(old_prefix_a),
                status: RootStatus::Active,
                created_at: now - 120,
                last_seen_at: now - 5,
                ended_at: None,
            })
            .unwrap();
        ledger.set_root_pid_start_time(&grace_sid, 4242).unwrap();

        ledger
            .upsert_root(&GcRoot {
                id: lazy_grace_sid.clone(),
                kind: RootKind::Session,
                agent_type: Some("claude-code".into()),
                root_pid: Some(999_994),
                repo_root: Some(monorepo.clone()),
                worktree_path: Some(wt_active.clone()),
                prefix_dir: Some(old_prefix_lazy),
                status: RootStatus::Active,
                created_at: now - 120,
                last_seen_at: now - 5,
                ended_at: None,
            })
            .unwrap();
        ledger
            .set_root_pid_start_time(&lazy_grace_sid, 4243)
            .unwrap();

        ledger
            .upsert_root(&GcRoot {
                id: colon_sid.clone(),
                kind: RootKind::Session,
                agent_type: Some("claude-code".into()),
                root_pid: None,
                repo_root: Some(monorepo.clone()),
                worktree_path: Some(wt_active.clone()),
                prefix_dir: None,
                status: RootStatus::Active,
                created_at: now - 10,
                last_seen_at: now,
                ended_at: None,
            })
            .unwrap();

        ledger
            .upsert_root(&GcRoot {
                id: ended_sid.clone(),
                kind: RootKind::Session,
                agent_type: Some("claude-code".into()),
                root_pid: Some(999_995),
                repo_root: Some(monorepo.clone()),
                worktree_path: None,
                prefix_dir: Some(old_prefix_b),
                status: RootStatus::Ended,
                created_at: now - 300,
                last_seen_at: now - 180,
                ended_at: Some(now - 180),
            })
            .unwrap();

        let canon_preseeded = active_preseeded.canonicalize().unwrap();
        ledger
            .upsert_resource(&zeroside_core::ResourceRecord {
                id: zeroside_core::new_id(),
                provider: "temp".into(),
                kind: zeroside_core::ResourceKind::FsEntry,
                target_key: canon_preseeded.to_string_lossy().into_owned(),
                display_name: "preexisting.tmp".into(),
                trigger_cmd: None,
                confidence: zeroside_core::Confidence::High,
                risk_level: zeroside_core::RiskLevel::Low,
                state: zeroside_core::ResourceState::Active,
                memory_bytes: 0,
                disk_bytes: 24,
                rollback_recipe: json!({
                    "entity": "temp_file",
                    "path": canon_preseeded,
                }),
                created_at: now - 60,
                updated_at: now - 60,
            })
            .unwrap();
    }

    let state_str = state_dir.to_string_lossy().into_owned();
    let envs: Vec<(&str, &OsStr)> = vec![("HOME", fake_home.as_os_str())];

    // Trigger `SessionStart` for both `grace_sid` (still `Active` with dead PID) and `ended_sid`
    // WITHOUT `CLAUDE_ENV_FILE`, `wrap`, or `agent_pid`:
    // both must clear dead `root_pid` / `root_pid_start_time` AND clear non-injected `prefix_dir`.
    for sid in [&grace_sid, &ended_sid] {
        let payload = json!({
            "session_id": sid,
            "cwd": wt_active,
        })
        .to_string();
        assert_success(
            &run_cli(
                &[
                    "--state-dir",
                    &state_str,
                    "hook",
                    "claude-code",
                    "session-start",
                ],
                &wt_active,
                &envs,
                Some(&payload),
            ),
            "hook session-start clears dead pid and stale prefix_dir",
        );
    }

    // Also trigger lazy `hook claude-code stop` (`touch_or_activate_hook_root`, no `SessionStart`)
    // for `lazy_grace_sid` during the 60s grace window: must also clear dead PID AND stale prefix_dir!
    {
        let lazy_payload = json!({
            "session_id": lazy_grace_sid,
            "cwd": wt_active,
        })
        .to_string();
        assert_success(
            &run_cli(
                &["--state-dir", &state_str, "hook", "claude-code", "stop"],
                &wt_active,
                &envs,
                Some(&lazy_payload),
            ),
            "hook stop clears dead pid and stale prefix_dir during grace window",
        );
    }

    {
        let now = now_unix_secs();
        let ledger = Ledger::open(&state_dir.join("ledger.db")).unwrap();
        for sid in [&grace_sid, &lazy_grace_sid, &ended_sid] {
            let r = ledger.get_root(sid).unwrap().unwrap();
            assert_eq!(r.status, RootStatus::Active);
            assert_eq!(
                r.root_pid, None,
                "dead root_pid must be cleared for `{sid}`"
            );
            assert_eq!(
                ledger.get_root_pid_start_time(sid).unwrap(),
                None,
                "stale root_pid_start_time must be cleared for `{sid}`"
            );
            assert_eq!(
                r.prefix_dir, None,
                "uninjected old prefix_dir must be cleared on SessionStart for `{sid}`"
            );
        }

        // Backdate `grace_sid.last_seen_at` to `now - 90` (> 60s grace, < 3600s TTL)
        // to simulate a 90-second LLM inference turn without tool calls.
        let mut aged = ledger.get_root(&grace_sid).unwrap().unwrap();
        aged.last_seen_at = now - 90;
        ledger.upsert_root(&aged).unwrap();
    }

    // 3. Also launch `claude -p mcp-server --add-dir mcp-server` inside `wt_active` spawning an MCP child:
    //    `-p` and `--add-dir` must NOT misclassify `claude` as a passive MCP server!
    struct RawPidGuard(u32);
    impl Drop for RawPidGuard {
        fn drop(&mut self) {
            if self.0 > 1 {
                let _ = Command::new("/bin/kill")
                    .args(["-9", &self.0.to_string()])
                    .output();
            }
        }
    }

    let mcp_pid_file = tmp.path().join("mcp-print.pid");
    let mut claude_proc = ChildGuard::new(
        Command::new(&claude_bin)
            .args([
                "-p",
                "mcp-server",
                "--add-dir",
                "mcp-server",
                "--spawn-mcp",
                helper_bin.to_str().unwrap(),
                mcp_pid_file.to_str().unwrap(),
            ])
            .current_dir(&wt_active)
            .env("HOME", &fake_home)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let claude_pid = claude_proc.id();
    assert!(wait_until(Duration::from_secs(8), || mcp_pid_file.exists()));
    let mcp_pid: u32 = fs::read_to_string(&mcp_pid_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let _mcp_guard = RawPidGuard(mcp_pid);

    // 4. Start daemon + run `reconcile_now`, then run `zeroside clean --apply --yes` against BOTH
    //    `monorepo` and `wt_active` directly!
    let mut daemon_guard = DaemonGuard::new(state_dir.clone(), fake_home.clone(), monorepo.clone());
    assert_success(
        &run_cli(
            &[
                "--state-dir",
                &state_str,
                "daemon",
                "start",
                "--no-docker-events",
                "--poll-interval-ms",
                "200",
            ],
            &monorepo,
            &envs,
            None,
        ),
        "daemon start",
    );
    let sock_path = state_dir.join("run").join("zerosided.sock");
    let _ = daemon_reconcile_now(&sock_path);

    let monorepo_str = monorepo.to_string_lossy().into_owned();
    let wt_active_str = wt_active.to_string_lossy().into_owned();
    assert_success(
        &run_cli(
            &[
                "--state-dir",
                &state_str,
                "clean",
                "--apply",
                "--yes",
                "--repo",
                &monorepo_str,
            ],
            &monorepo,
            &envs,
            None,
        ),
        "clean monorepo",
    );
    assert_success(
        &run_cli(
            &[
                "--state-dir",
                &state_str,
                "clean",
                "--apply",
                "--yes",
                "--repo",
                &wt_active_str,
            ],
            &wt_active,
            &envs,
            None,
        ),
        "clean active worktree directly",
    );

    // Verify:
    // - `grace_sid` remained `Active` past 60s grace (not falsely marked `Crashed`)
    // - `claude -p mcp-server` and its `codegraph-remote` child remained alive
    // - All temp files in `wt_active` (including preseeded `preexisting.tmp`) survived
    // - Git-tracked `tmp/fixture.txt` and `committed.tmp` inside `wt_stale` survived
    // - Untracked `root-junk.tmp` in primary `monorepo` WAS cleaned
    {
        let ledger = Ledger::open(&state_dir.join("ledger.db")).unwrap();
        let grace_after = ledger.get_root(&grace_sid).unwrap().unwrap();
        assert_eq!(
            grace_after.status,
            RootStatus::Active,
            "90s-elapsed PID-less active session must stay Active under session_ttl_secs=3600"
        );
    }
    assert!(
        is_pid_alive(claude_pid) && is_pid_alive(mcp_pid),
        "`claude -p mcp-server` and its MCP child must remain alive"
    );
    assert!(
        active_inflight.is_file()
            && active_dot_tmp.join("state.json").is_file()
            && active_preseeded.is_file(),
        "temp files inside active worktree must never be auto-cleaned while active"
    );
    assert!(
        wt_stale.join("tmp/fixture.txt").is_file() && wt_stale.join("committed.tmp").is_file(),
        "git-tracked temp-named files inside nested stale worktree must never be deleted by outer monorepo scan"
    );
    assert!(
        wt_in_dot_tmp.join("wip.txt").is_file(),
        "nested worktree inside untracked `.tmp/` must never be trashed as part of `.tmp`"
    );
    assert!(
        !sibling_in_dot_tmp.exists(),
        "untracked sibling temp file inside `.tmp/` should still be cleaned"
    );
    assert!(
        colon_tmp_file.is_file(),
        "active session with colon/slash ID must have its sanitized `sessions/<dir>/tmp` protected"
    );
    assert!(
        !root_untracked.exists(),
        "untracked root-junk.tmp in primary monorepo should be quarantined"
    );

    claude_proc.kill_and_wait();
    assert_success(
        &run_cli(
            &["--state-dir", &state_str, "daemon", "stop"],
            &monorepo,
            &envs,
            None,
        ),
        "daemon stop",
    );
    daemon_guard.mark_stopped();
}
