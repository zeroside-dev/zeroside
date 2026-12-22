use serde_json::Value;
use std::collections::HashSet;
use std::ffi::OsStr;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::Shutdown;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use tempfile::TempDir;

fn zeroside_bin() -> &'static str {
    env!("CARGO_BIN_EXE_zeroside")
}

/// Compiles a tiny unsigned Rust sleeper binary once per test-runner process.
///
/// Using an unsigned Rust binary avoids macOS SIP stripping `KERN_PROCARGS2`
/// environment variables from `/bin/sleep`.
fn non_sip_sleeper_bin() -> &'static Path {
    static SLEEPER: OnceLock<PathBuf> = OnceLock::new();
    SLEEPER
        .get_or_init(|| {
            let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("zeroside-e2e-helpers");
            fs::create_dir_all(&dir).expect("create e2e helper dir");
            let src = dir.join("e2e_sleeper.rs");
            let bin = dir.join("e2e_sleeper");
            fs::write(
                &src,
                r#"use std::{env, fs, path::PathBuf, thread, time::Duration};

fn main() {
    let mut args = env::args_os().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--pid-file" {
            if let Some(path_os) = args.next() {
                let path = PathBuf::from(path_os);
                let tmp = path.with_extension("pid.tmp");
                fs::write(&tmp, format!("{}\n", std::process::id())).expect("write tmp pid");
                fs::rename(&tmp, &path).expect("rename pid file");
            }
        }
    }
    thread::sleep(Duration::from_secs(120));
}
"#,
            )
            .expect("write sleeper source");

            let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
            let out = Command::new(rustc)
                .args([
                    "--edition",
                    "2021",
                    src.to_str().expect("utf8 src path"),
                    "-o",
                    bin.to_str().expect("utf8 bin path"),
                ])
                .output()
                .expect("invoke rustc for e2e sleeper");
            assert!(
                out.status.success(),
                "failed to compile e2e sleeper: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            bin
        })
        .as_path()
}

struct ChildGuard(Option<Child>);

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self(Some(child))
    }

    fn id(&self) -> u32 {
        self.0.as_ref().expect("child present").id()
    }

    fn try_wait(&mut self) -> std::io::Result<Option<std::process::ExitStatus>> {
        self.0.as_mut().expect("child present").try_wait()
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

struct PidFileGuard(PathBuf);

impl Drop for PidFileGuard {
    fn drop(&mut self) {
        if let Ok(raw) = fs::read_to_string(&self.0)
            && let Ok(pid) = raw.trim().parse::<u32>()
            && pid > 1
        {
            let _ = Command::new("/bin/kill")
                .args(["-9", &pid.to_string()])
                .output();
        }
    }
}

fn is_pid_alive(pid: u32) -> bool {
    if pid <= 1 {
        return false;
    }
    Command::new("/bin/kill")
        .args(["-0", &pid.to_string()])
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

fn run_git(repo: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .args(args)
        .current_dir(repo)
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

#[derive(Debug, Clone)]
struct MockContainer {
    id: String,
    name: String,
    image: String,
    state: String,
    session_id: String,
}

#[derive(Debug, Default)]
struct MockDockerState {
    containers: Vec<MockContainer>,
    stopped_ids: Vec<String>,
    removed_ids: Vec<String>,
    requests: Vec<String>,
}

struct MockDockerServer {
    sock_path: PathBuf,
    state: Arc<Mutex<MockDockerState>>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl MockDockerServer {
    fn start(sock_path: PathBuf, initial: Vec<MockContainer>) -> Self {
        if sock_path.exists() {
            let _ = fs::remove_file(&sock_path);
        }
        let listener = UnixListener::bind(&sock_path).expect("bind mock docker unix socket");
        listener
            .set_nonblocking(true)
            .expect("set mock docker socket nonblocking");

        let state = Arc::new(Mutex::new(MockDockerState {
            containers: initial,
            ..Default::default()
        }));
        let stop = Arc::new(AtomicBool::new(false));

        let state_bg = Arc::clone(&state);
        let stop_bg = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let st = Arc::clone(&state_bg);
                        thread::spawn(move || {
                            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                            let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                            handle_mock_docker_conn(stream, st);
                        });
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(15));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            sock_path,
            state,
            stop,
            handle: Some(handle),
        }
    }

    fn docker_host(&self) -> String {
        format!("unix://{}", self.sock_path.display())
    }
}

impl Drop for MockDockerServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
        let _ = fs::remove_file(&self.sock_path);
    }
}

fn handle_mock_docker_conn(
    stream: std::os::unix::net::UnixStream,
    state: Arc<Mutex<MockDockerState>>,
) {
    let mut writer = match stream.try_clone() {
        Ok(w) => w,
        Err(_) => return,
    };
    let mut reader = BufReader::new(stream);

    loop {
        let mut req_line = String::new();
        match reader.read_line(&mut req_line) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
        let trimmed_line = req_line.trim_end_matches(['\r', '\n']);
        if trimmed_line.is_empty() {
            continue;
        }
        let mut parts = trimmed_line.split_whitespace();
        let method = parts.next().unwrap_or("");
        let target = parts.next().unwrap_or("/");
        {
            let mut guard = state.lock().expect("mock docker lock");
            guard.requests.push(trimmed_line.to_string());
        }

        let mut content_length: usize = 0;
        let mut close_conn = false;
        loop {
            let mut hline = String::new();
            match reader.read_line(&mut hline) {
                Ok(0) | Err(_) => return,
                Ok(_) => {}
            }
            let h = hline.trim_end_matches(['\r', '\n']);
            if h.is_empty() {
                break;
            }
            if let Some((name, val)) = h.split_once(':') {
                if name.eq_ignore_ascii_case("content-length") {
                    content_length = val.trim().parse().unwrap_or(0);
                } else if name.eq_ignore_ascii_case("connection")
                    && val.trim().eq_ignore_ascii_case("close")
                {
                    close_conn = true;
                }
            }
        }

        if content_length > 0 {
            let mut sink = vec![0u8; content_length];
            if reader.read_exact(&mut sink).is_err() {
                break;
            }
        }

        let raw_path = target.split('?').next().unwrap_or(target);
        let path = strip_docker_api_version(raw_path);

        let (status_line, content_type, body) = match (method, path) {
            ("GET", "/_ping") => ("200 OK", "text/plain", "OK".to_string()),
            ("GET", "/containers/json") => {
                let guard = state.lock().expect("mock docker lock");
                let payload: Vec<Value> = guard
                    .containers
                    .iter()
                    .map(|c| {
                        serde_json::json!({
                            "Id": c.id,
                            "Names": [format!("/{}", c.name)],
                            "Image": c.image,
                            "State": c.state,
                            "Status": "Up 2 minutes",
                            "Command": "sleep 120",
                            "SizeRw": 4096,
                            "Labels": {
                                "com.zeroside.session": c.session_id,
                            }
                        })
                    })
                    .collect();
                (
                    "200 OK",
                    "application/json",
                    serde_json::to_string(&payload).unwrap(),
                )
            }
            ("GET", "/volumes") => (
                "200 OK",
                "application/json",
                r#"{"Volumes":[],"Warnings":[]}"#.to_string(),
            ),
            ("POST", p) if p.starts_with("/containers/") && p.ends_with("/stop") => {
                let cid = p
                    .trim_start_matches("/containers/")
                    .trim_end_matches("/stop");
                let mut guard = state.lock().expect("mock docker lock");
                guard.stopped_ids.push(cid.to_string());
                for c in &mut guard.containers {
                    if c.id == cid || c.id.starts_with(cid) {
                        c.state = "exited".to_string();
                    }
                }
                ("204 No Content", "application/json", String::new())
            }
            ("DELETE", p) if p.starts_with("/containers/") => {
                let cid = p.trim_start_matches("/containers/");
                let mut guard = state.lock().expect("mock docker lock");
                guard.removed_ids.push(cid.to_string());
                guard
                    .containers
                    .retain(|c| c.id != cid && !c.id.starts_with(cid));
                ("204 No Content", "application/json", String::new())
            }
            _ => (
                "404 Not Found",
                "application/json",
                r#"{"message":"not found"}"#.to_string(),
            ),
        };

        let resp = format!(
            "HTTP/1.1 {status_line}\r\nApi-Version: 1.47\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        if writer.write_all(resp.as_bytes()).is_err() || writer.flush().is_err() {
            break;
        }
        if close_conn {
            let _ = writer.shutdown(Shutdown::Both);
            break;
        }
    }
}

fn strip_docker_api_version(path: &str) -> &str {
    if let Some(rest) = path.strip_prefix("/v")
        && let Some(slash) = rest.find('/')
    {
        let ver = &rest[..slash];
        if !ver.is_empty() && ver.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
            return &rest[slash..];
        }
    }
    path
}

fn hook_stdin(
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
fn e2e_cli_help_and_readme_usability() {
    let workspace_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..");

    // 1. Root `--help` and key subcommand `--help` outputs.
    let root_out = run_cli(&["--help"], &workspace_root, &[], None);
    let root_help = assert_success(&root_out, "zeroside --help");
    for expected in [
        "Usage:",
        "--state-dir",
        "--json",
        "scan",
        "clean",
        "wrap",
        "hook",
        "init",
        "promote",
        "undo",
        "receipts",
        "ui",
        "daemon",
        "mcp",
    ] {
        assert!(
            root_help.contains(expected),
            "root --help missing `{expected}`:\n{root_help}"
        );
    }

    let subcommands: &[(&str, &[&str])] = &[
        (
            "scan",
            &["--repo", "--provider", "--local-only", "--no-save"],
        ),
        (
            "clean",
            &["--apply", "--yes", "--include-review", "--force", "--repo"],
        ),
        ("wrap", &["--agent", "--no-ephemeral-prefix"]),
        ("hook", &["<AGENT>", "<EVENT>"]),
        ("init", &["--check", "--agent"]),
        ("promote", &["<TARGETS>"]),
        ("undo", &["<RECEIPT_ID>"]),
        ("receipts", &["--limit"]),
        ("ui", &["--repo", "--no-rescan", "--force"]),
        ("daemon", &["Usage:"]),
        ("mcp", &["Usage:"]),
    ];

    for (sub, flags) in subcommands {
        let out = run_cli(&[sub, "--help"], &workspace_root, &[], None);
        let text = assert_success(&out, &format!("zeroside {sub} --help"));
        assert!(
            text.contains("Usage:"),
            "subcommand `{sub}` --help missing `Usage:`:\n{text}"
        );
        for flag in *flags {
            assert!(
                text.contains(flag),
                "subcommand `{sub}` --help missing `{flag}`:\n{text}"
            );
        }
    }

    // 2. README.md exists, is substantive, and covers R1/R2/R3, `--help`, `promote`, `undo`, and `cargo test --workspace`.
    let readme_path = workspace_root.join("README.md");
    assert!(readme_path.exists(), "README.md must exist at repo root");
    let readme = fs::read_to_string(&readme_path).expect("read README.md");
    let lower = readme.to_ascii_lowercase();
    assert!(
        readme.lines().count() >= 25 && readme.len() >= 800,
        "README.md is too short ({} bytes, {} lines) to document daily R1/R2/R3 usage",
        readme.len(),
        readme.lines().count()
    );
    assert!(
        lower.contains("--help"),
        "README.md should document `--help`"
    );
    assert!(
        lower.contains("promote") && lower.contains("undo"),
        "README.md should document `promote` and `undo`"
    );
    assert!(
        readme.contains("cargo test --workspace"),
        "README.md should document `cargo test --workspace`"
    );
    assert!(
        (lower.contains("process") || lower.contains("vm") || lower.contains("docker"))
            && (lower.contains("brew") || lower.contains("npm") || lower.contains("curl"))
            && (lower.contains("worktree") && (lower.contains("temp") || lower.contains(".tmp"))),
        "README.md must cover R1 (VMs/processes), R2 (ephemeral dependencies), and R3 (worktrees & temp files)"
    );
}

#[test]
fn e2e_r1_orphan_process_vm_container_vs_host_control() {
    let tmp = TempDir::new().expect("temp dir");
    let fake_home = tmp.path().join("home");
    let state_dir = tmp.path().join("state");
    let bin_dir = tmp.path().join("bin");
    let control_cwd = tmp.path().join("host-control");
    let work_cwd = tmp.path().join("agent-work");
    for d in [&fake_home, &state_dir, &bin_dir, &control_cwd, &work_cwd] {
        fs::create_dir_all(d).expect("create test subdir");
    }

    let sleeper = non_sip_sleeper_bin();

    // 1) Spawn non-target host control process (no ZEROSIDE_SESSION_ID, unrelated name, outside repo/worktree).
    let mut control_child = ChildGuard::new(
        Command::new(sleeper)
            .current_dir(&control_cwd)
            .env_remove("ZEROSIDE_SESSION_ID")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn non-target control process"),
    );
    let control_pid = control_child.id();

    // 2) Spawn mock VM backing process + `limactl` shim on isolated PATH.
    let mut vm_backing_child = ChildGuard::new(
        Command::new(sleeper)
            .current_dir(&control_cwd)
            .env_remove("ZEROSIDE_SESSION_ID")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn mock vm backing process"),
    );
    let vm_pid = vm_backing_child.id();
    let vm_pid_file = tmp.path().join("vm.pid");
    let vm_status_file = tmp.path().join("vm.status");
    let vm_stop_log = tmp.path().join("vm-stop.log");
    fs::write(&vm_pid_file, format!("{vm_pid}\n")).expect("write vm pid");
    fs::write(&vm_status_file, "Running\n").expect("write vm status");

    write_executable_shim(
        &bin_dir,
        "limactl",
        &format!(
            r#"#!/bin/sh
if [ "$1" = "list" ]; then
  STATUS=$(tr -d '\n' < "{}")
  echo "{{\"name\":\"agent-lima\",\"status\":\"$STATUS\",\"memory\":2147483648,\"disk\":10737418240}}"
elif [ "$1" = "stop" ]; then
  echo "$2" >> "{}"
  PID=$(tr -d '\n' < "{}")
  /bin/kill -TERM "$PID" 2>/dev/null || true
  echo "Stopped" > "{}"
fi
"#,
            vm_status_file.display(),
            vm_stop_log.display(),
            vm_pid_file.display(),
            vm_status_file.display(),
        ),
    );

    let isolated_path = format!("{}:/usr/bin:/bin", bin_dir.display());
    let orphan_pid_file = tmp.path().join("orphan.pid");
    let _orphan_guard = PidFileGuard(orphan_pid_file.clone());

    // 3) Spawn target orphan detached process via `zeroside wrap` (child outlives wrapper).
    // The sleeper writes its own PID file atomically once `execve` completes so we never
    // race `/bin/sh` writing `$!` before the non-SIP binary replaces the shell image.
    let state_str = state_dir.to_string_lossy().into_owned();
    let wrap_script = format!(
        "{} --pid-file \"{}\" </dev/null >/dev/null 2>&1 &",
        sleeper.display(),
        orphan_pid_file.display()
    );
    let wrap_out = run_cli(
        &[
            "--state-dir",
            &state_str,
            "wrap",
            "--no-ephemeral-prefix",
            "--",
            "sh",
            "-c",
            &wrap_script,
        ],
        &work_cwd,
        &[
            ("HOME", fake_home.as_os_str()),
            ("PATH", OsStr::new(&isolated_path)),
        ],
        None,
    );
    assert_success(&wrap_out, "zeroside wrap detached orphan");

    assert!(
        wait_until(Duration::from_secs(3), || orphan_pid_file.is_file()),
        "timed out waiting for non-SIP orphan sleeper to write {}",
        orphan_pid_file.display()
    );
    let orphan_pid: u32 = fs::read_to_string(&orphan_pid_file)
        .expect("read orphan pid file")
        .trim()
        .parse()
        .expect("parse orphan pid");
    assert!(
        is_pid_alive(orphan_pid),
        "orphan pid {orphan_pid} should be alive before clean"
    );

    // Read the ended session ID from `gc_roots` via `zeroside` or pass a known session label for Docker.
    // Note: DockerProvider treats any `com.zeroside.session` container whose session is NOT active as orphan.
    // Put the mock Docker socket under CARGO_TARGET_TMPDIR (short path, workspace-local) so
    // it stays within macOS AF_UNIX sun_path limits and workspace sandbox rules.
    let sock_dir_root = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    fs::create_dir_all(&sock_dir_root).expect("create target tmpdir");
    let sock_dir = tempfile::Builder::new()
        .prefix("zd")
        .tempdir_in(&sock_dir_root)
        .expect("create short sock dir");
    let mock_docker = MockDockerServer::start(
        sock_dir.path().join("d.sock"),
        vec![MockContainer {
            id: "deadbeef1234567890abcdef1234567890abcdef1234567890abcdef12345678".into(),
            name: "agent-sandbox".into(),
            image: "alpine:latest".into(),
            state: "running".into(),
            session_id: "ended-docker-session".into(),
        }],
    );
    let docker_host = mock_docker.docker_host();

    let env_list: Vec<(&str, &OsStr)> = vec![
        ("HOME", fake_home.as_os_str()),
        ("PATH", OsStr::new(&isolated_path)),
        ("DOCKER_HOST", OsStr::new(&docker_host)),
    ];

    // Give process env table a moment to settle on macOS.
    thread::sleep(Duration::from_millis(120));

    // 4) Execute `zeroside clean --apply --yes --include-review`.
    let clean_out = run_cli(
        &[
            "--state-dir",
            &state_str,
            "clean",
            "--apply",
            "--yes",
            "--include-review",
            "--json",
        ],
        &work_cwd,
        &env_list,
        None,
    );
    let clean_stderr = String::from_utf8_lossy(&clean_out.stderr).into_owned();
    let clean_json_raw = assert_success(&clean_out, "zeroside clean (R1)");
    let receipts: Vec<Value> =
        serde_json::from_str(&clean_json_raw).expect("parse R1 clean receipts JSON");
    assert!(
        receipts
            .iter()
            .any(|r| r["action"] == "kill" && r["status"] == "success"),
        "expected successful kill receipt in {receipts:?}\nstderr:\n{clean_stderr}"
    );
    assert!(
        receipts
            .iter()
            .any(|r| r["action"] == "vm_stop" && r["status"] == "success"),
        "expected successful vm_stop receipt in {receipts:?}\nstderr:\n{clean_stderr}"
    );
    let docker_reqs = mock_docker
        .state
        .lock()
        .expect("docker state lock")
        .requests
        .clone();
    assert!(
        receipts
            .iter()
            .any(|r| r["action"] == "docker_down" && r["status"] == "success"),
        "expected successful docker_down receipt in {receipts:?}\ndocker_host={docker_host}\ndocker_requests={docker_reqs:?}\nstderr:\n{clean_stderr}"
    );

    // 5) Verify all three targets are dead/stopped/removed.
    assert!(
        wait_until(Duration::from_secs(3), || !is_pid_alive(orphan_pid)),
        "target orphan process {orphan_pid} should be dead after clean"
    );
    assert!(
        wait_until(Duration::from_secs(3), || {
            matches!(vm_backing_child.try_wait(), Ok(Some(_)))
        }),
        "mock VM backing process {vm_pid} should have exited after limactl stop"
    );
    let stop_log = fs::read_to_string(&vm_stop_log).expect("read vm stop log");
    assert!(
        stop_log.contains("agent-lima"),
        "expected limactl stop agent-lima, got: {stop_log}"
    );

    {
        let docker_state = mock_docker.state.lock().expect("docker state lock");
        assert!(
            docker_state
                .stopped_ids
                .iter()
                .any(|id| id.starts_with("deadbeef1234")),
            "expected mock docker stop call, got {:?}",
            docker_state.stopped_ids
        );
        assert!(
            docker_state
                .removed_ids
                .iter()
                .any(|id| id.starts_with("deadbeef1234")),
            "expected mock docker remove call, got {:?}",
            docker_state.removed_ids
        );
        assert!(
            docker_state.containers.is_empty(),
            "expected mock docker container list to be empty, got {:?}",
            docker_state.containers
        );
    }

    // 6) Verify non-target host control process is STILL alive.
    assert!(
        control_child
            .try_wait()
            .expect("try_wait control process")
            .is_none()
            && is_pid_alive(control_pid),
        "non-target host control process {control_pid} must remain alive!"
    );
}

#[test]
fn e2e_r2_ephemeral_dependencies_across_three_channels_promote_and_undo() {
    let tmp = TempDir::new().expect("temp dir");
    let fake_home = tmp.path().join("home");
    let state_dir = tmp.path().join("state");
    let bin_dir = tmp.path().join("bin");
    let cwd = tmp.path().join("project");
    let local_bin = fake_home.join(".local/bin");
    let global_npm_root = fake_home.join(".npm-global");
    for d in [
        &fake_home,
        &state_dir,
        &bin_dir,
        &cwd,
        &local_bin,
        &global_npm_root,
    ] {
        fs::create_dir_all(d).expect("create r2 subdir");
    }

    // Pre-existing Channel 1 (`curl | sh`) state: `keep-tool` and `.zshrc` user lines.
    let keep_tool = local_bin.join("keep-tool");
    fs::write(&keep_tool, "#!/bin/sh\necho keep\n").expect("write keep-tool");
    let zshrc = fake_home.join(".zshrc");
    let original_zshrc = "# user shell config\nexport KEEP_VAR=1\n";
    fs::write(&zshrc, original_zshrc).expect("write initial .zshrc");

    // Pre-existing Channel 2 (`brew`) state: `git`.
    let brew_leaves = tmp.path().join("brew-leaves.txt");
    fs::write(&brew_leaves, "git\n").expect("write initial brew leaves");
    write_executable_shim(
        &bin_dir,
        "brew",
        &format!(
            r#"#!/bin/sh
LEAVES="{}"
case "$1" in
  leaves)
    cat "$LEAVES"
    ;;
  uses)
    exit 0
    ;;
  install)
    shift
    for pkg in "$@"; do
      echo "$pkg" >> "$LEAVES"
    done
    ;;
  uninstall)
    shift
    for pkg in "$@"; do
      grep -v -x "$pkg" "$LEAVES" > "$LEAVES.tmp" || true
      mv "$LEAVES.tmp" "$LEAVES"
    done
    ;;
esac
"#,
            brew_leaves.display()
        ),
    );

    // Pre-existing Channel 3 (`npm-global`) state: `typescript` in `$HOME/.npm-global`.
    let global_npm_json = global_npm_root.join("installed.json");
    fs::write(
        &global_npm_json,
        r#"{"dependencies":{"typescript":{"version":"5.6.0"}}}"#,
    )
    .expect("write initial global npm state");
    write_executable_shim(
        &bin_dir,
        "npm",
        &format!(
            r#"#!/bin/sh
ROOT="${{NPM_CONFIG_PREFIX:-{}}}"
STATE="$ROOT/installed.json"
mkdir -p "$ROOT"
if [ ! -f "$STATE" ]; then
  echo '{{"dependencies":{{}}}}' > "$STATE"
fi
case "$1" in
  list)
    cat "$STATE"
    ;;
  install)
    PKG="$3"
    python3 -c '
import json, sys
p, pkg = sys.argv[1], sys.argv[2]
with open(p) as f: d = json.load(f)
d.setdefault("dependencies", {{}})[pkg] = {{"version": "1.0.0"}}
with open(p, "w") as f: json.dump(d, f)
' "$STATE" "$PKG" 2>/dev/null || {{
      if grep -q '"typescript"' "$STATE"; then
        echo '{{"dependencies":{{"typescript":{{"version":"5.6.0"}},"'"$PKG"'":{{"version":"1.0.0"}}}}}}' > "$STATE"
      else
        echo '{{"dependencies":{{"'"$PKG"'":{{"version":"1.0.0"}}}}}}' > "$STATE"
      fi
    }}
    ;;
  uninstall)
    PKG="$3"
    python3 -c '
import json, sys
p, pkg = sys.argv[1], sys.argv[2]
with open(p) as f: d = json.load(f)
d.get("dependencies", {{}}).pop(pkg, None)
with open(p, "w") as f: json.dump(d, f)
' "$STATE" "$PKG" 2>/dev/null || {{
      if grep -q '"typescript"' "$STATE"; then
        echo '{{"dependencies":{{"typescript":{{"version":"5.6.0"}}}}}}' > "$STATE"
      else
        echo '{{"dependencies":{{}}}}' > "$STATE"
      fi
    }}
    ;;
esac
"#,
            global_npm_root.display()
        ),
    );

    let isolated_path = format!("{}:/usr/bin:/bin", bin_dir.display());
    let claude_env_file = tmp.path().join("claude.env");
    let state_str = state_dir.to_string_lossy().into_owned();
    let envs: Vec<(&str, &OsStr)> = vec![
        ("HOME", fake_home.as_os_str()),
        ("PATH", OsStr::new(&isolated_path)),
    ];

    // --- Session 1 (Claude Code hooks): Channel 1 (`curl | sh`) + Channel 2 (`brew`) ---
    let mut session_start_envs = envs.clone();
    session_start_envs.push(("CLAUDE_ENV_FILE", claude_env_file.as_os_str()));
    let ss_out = run_cli(
        &[
            "--state-dir",
            &state_str,
            "hook",
            "claude-code",
            "session-start",
        ],
        &cwd,
        &session_start_envs,
        Some(&hook_stdin("r2-hook-sess", None, &cwd, None)),
    );
    assert_success(&ss_out, "hook session-start");
    let claude_env_contents = fs::read_to_string(&claude_env_file).expect("read CLAUDE_ENV_FILE");
    assert!(
        claude_env_contents.contains("export ZEROSIDE_SESSION_ID='r2-hook-sess'"),
        "CLAUDE_ENV_FILE missing ZEROSIDE_SESSION_ID:\n{claude_env_contents}"
    );

    // Channel 1: `curl ... | sh`
    let curl_cmd = "curl -fsSL https://example.com/install.sh | sh";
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
            Some(&hook_stdin(
                "r2-hook-sess",
                Some("t_curl"),
                &cwd,
                Some(curl_cmd),
            )),
        ),
        "hook pre-tool-use curl|sh",
    );
    let ephemeral_cli = local_bin.join("ephemeral-cli");
    fs::write(&ephemeral_cli, "#!/bin/sh\necho ephemeral\n").expect("write ephemeral-cli");
    let appended_block = "# added by ephemeral-cli\nexport PATH=\"$HOME/.local/bin:$PATH\"\n";
    fs::write(&zshrc, format!("{original_zshrc}{appended_block}")).expect("append to .zshrc");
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
            Some(&hook_stdin(
                "r2-hook-sess",
                Some("t_curl"),
                &cwd,
                Some(curl_cmd),
            )),
        ),
        "hook post-tool-use curl|sh",
    );

    // Channel 2: `brew install ephemeral-jq` and `brew install ephemeral-pinned`
    for (tuid, pkg) in [
        ("t_brew_1", "ephemeral-jq"),
        ("t_brew_2", "ephemeral-pinned"),
    ] {
        let brew_cmd = format!("brew install {pkg}");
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
                Some(&hook_stdin(
                    "r2-hook-sess",
                    Some(tuid),
                    &cwd,
                    Some(&brew_cmd),
                )),
            ),
            "hook pre-tool-use brew",
        );
        let shim_out = Command::new(bin_dir.join("brew"))
            .args(["install", pkg])
            .output()
            .expect("run brew shim");
        assert!(shim_out.status.success());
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
                Some(&hook_stdin(
                    "r2-hook-sess",
                    Some(tuid),
                    &cwd,
                    Some(&brew_cmd),
                )),
            ),
            "hook post-tool-use brew",
        );
    }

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
            Some(&hook_stdin("r2-hook-sess", None, &cwd, None)),
        ),
        "hook session-end",
    );

    // --- Channel 3a (`npm-global` via hook without SessionStart prefix, touching global root) ---
    let npm_cmd = "npm install -g ephemeral-mcp";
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
            Some(&hook_stdin(
                "r2-npm-sess",
                Some("t_npm"),
                &cwd,
                Some(npm_cmd),
            )),
        ),
        "hook pre-tool-use npm",
    );
    let npm_install_out = Command::new(bin_dir.join("npm"))
        .args(["install", "-g", "ephemeral-mcp"])
        .env("HOME", &fake_home)
        .output()
        .expect("run mock npm install -g");
    assert!(npm_install_out.status.success());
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
            Some(&hook_stdin(
                "r2-npm-sess",
                Some("t_npm"),
                &cwd,
                Some(npm_cmd),
            )),
        ),
        "hook post-tool-use npm",
    );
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
            Some(&hook_stdin("r2-npm-sess", None, &cwd, None)),
        ),
        "hook session-end npm",
    );

    // --- Channel 3b (`npm-global` via `zeroside wrap` ephemeral NPM_CONFIG_PREFIX isolation) ---
    assert_success(
        &run_cli(
            &[
                "--state-dir",
                &state_str,
                "wrap",
                "--",
                "sh",
                "-c",
                "npm install -g ephemeral-wrap-pkg",
            ],
            &cwd,
            &envs,
            None,
        ),
        "zeroside wrap npm install -g",
    );
    let global_after_wrap = fs::read_to_string(&global_npm_json).expect("read global npm json");
    assert!(
        !global_after_wrap.contains("ephemeral-wrap-pkg"),
        "wrap should isolate ephemeral-wrap-pkg into NPM_CONFIG_PREFIX, not global root: {global_after_wrap}"
    );

    // --- Verify `zeroside scan --json` lists all ephemeral targets and NONE of the pre-existing items ---
    let scan_raw = assert_success(
        &run_cli(
            &["--state-dir", &state_str, "scan", "--json"],
            &cwd,
            &envs,
            None,
        ),
        "zeroside scan --json (R2)",
    );
    let scanned: Vec<Value> = serde_json::from_str(&scan_raw).expect("parse R2 scan JSON");
    let target_keys: Vec<String> = scanned
        .iter()
        .filter_map(|v| v["target_key"].as_str().map(ToString::to_string))
        .collect();

    assert!(
        target_keys.iter().any(|k| k.ends_with("/ephemeral-cli")),
        "missing ephemeral-cli in scan: {target_keys:?}"
    );
    assert!(
        target_keys
            .iter()
            .any(|k| k.starts_with("rc_hunk:") && k.contains(".zshrc")),
        "missing .zshrc rc_hunk in scan: {target_keys:?}"
    );
    assert!(
        target_keys.contains(&"brew:ephemeral-jq".to_string()),
        "missing brew:ephemeral-jq in scan: {target_keys:?}"
    );
    assert!(
        target_keys.contains(&"brew:ephemeral-pinned".to_string()),
        "missing brew:ephemeral-pinned in scan: {target_keys:?}"
    );
    assert!(
        target_keys.contains(&"npm-global:ephemeral-mcp".to_string()),
        "missing npm-global:ephemeral-mcp in scan: {target_keys:?}"
    );
    assert!(
        target_keys
            .iter()
            .any(|k| k.starts_with("npm-global:ephemeral-wrap-pkg@")),
        "missing prefix-scoped npm-global:ephemeral-wrap-pkg in scan: {target_keys:?}"
    );
    for pre in ["keep-tool", "git", "typescript"] {
        assert!(
            !target_keys.iter().any(|k| k.contains(pre)),
            "pre-existing `{pre}` must not be flagged in scan: {target_keys:?}"
        );
    }

    // --- Promote `brew:ephemeral-pinned` so it survives `clean` ---
    assert_success(
        &run_cli(
            &[
                "--state-dir",
                &state_str,
                "promote",
                "brew:ephemeral-pinned",
            ],
            &cwd,
            &envs,
            None,
        ),
        "zeroside promote brew:ephemeral-pinned",
    );

    // --- Clean all non-promoted R2 targets ---
    let clean_raw = assert_success(
        &run_cli(
            &[
                "--state-dir",
                &state_str,
                "clean",
                "--provider",
                "curl-sh,brew,npm-global,temp",
                "--apply",
                "--yes",
                "--include-review",
                "--json",
            ],
            &cwd,
            &envs,
            None,
        ),
        "zeroside clean (R2)",
    );
    let receipts: Vec<Value> = serde_json::from_str(&clean_raw).expect("parse R2 clean receipts");

    // Verify all ephemeral items were removed while pre-existing & promoted items survived.
    assert!(!ephemeral_cli.exists(), "ephemeral-cli should be removed");
    assert!(
        keep_tool.exists(),
        "pre-existing keep-tool must remain intact"
    );

    let zshrc_after_clean = fs::read_to_string(&zshrc).expect("read .zshrc after clean");
    assert_eq!(
        zshrc_after_clean, original_zshrc,
        ".zshrc should revert cleanly to pre-existing user lines"
    );

    let brew_after_clean = fs::read_to_string(&brew_leaves).expect("read brew leaves after clean");
    assert!(
        !brew_after_clean.contains("ephemeral-jq"),
        "ephemeral-jq should be uninstalled"
    );
    assert!(
        brew_after_clean.contains("git\n"),
        "pre-existing git must remain installed"
    );
    assert!(
        brew_after_clean.contains("ephemeral-pinned"),
        "promoted ephemeral-pinned must remain installed"
    );

    let npm_after_clean = fs::read_to_string(&global_npm_json).expect("read npm state after clean");
    assert!(
        !npm_after_clean.contains("ephemeral-mcp"),
        "ephemeral-mcp should be uninstalled"
    );
    assert!(
        npm_after_clean.contains("typescript"),
        "pre-existing typescript must remain intact"
    );

    // --- Verify `zeroside undo` restores quarantined `ephemeral-cli` and `.zshrc` hunk ---
    let cli_receipt_id = receipts
        .iter()
        .find(|r| {
            r["action"] == "trash"
                && r["status"] == "success"
                && r["undo_recipe"]["original_path"]
                    .as_str()
                    .is_some_and(|p| p.ends_with("ephemeral-cli"))
        })
        .and_then(|r| r["id"].as_str())
        .expect("find receipt for ephemeral-cli");
    assert_success(
        &run_cli(
            &["--state-dir", &state_str, "undo", cli_receipt_id],
            &cwd,
            &envs,
            None,
        ),
        "zeroside undo ephemeral-cli",
    );
    assert!(ephemeral_cli.exists(), "undo should restore ephemeral-cli");

    let hunk_receipt_id = receipts
        .iter()
        .find(|r| r["action"] == "revert_hunk" && r["status"] == "success")
        .and_then(|r| r["id"].as_str())
        .expect("find receipt for .zshrc hunk");
    assert_success(
        &run_cli(
            &["--state-dir", &state_str, "undo", hunk_receipt_id],
            &cwd,
            &envs,
            None,
        ),
        "zeroside undo .zshrc hunk",
    );
    let zshrc_after_undo = fs::read_to_string(&zshrc).expect("read .zshrc after undo");
    assert!(
        zshrc_after_undo.contains("export KEEP_VAR=1")
            && zshrc_after_undo.contains("# added by ephemeral-cli"),
        "undo should restore the reverted .zshrc hunk while preserving existing lines:\n{zshrc_after_undo}"
    );
}

#[test]
fn e2e_r3_git_worktree_metadata_and_temp_files_cleanup() {
    let tmp = TempDir::new().expect("temp dir");
    let fake_home = tmp.path().join("home");
    let state_dir = tmp.path().join("state");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&fake_home).expect("create home");
    fs::create_dir_all(&state_dir).expect("create state");
    fs::create_dir_all(repo.join("src")).expect("create src");
    fs::create_dir_all(repo.join("tmp")).expect("create tmp");

    // 1) Initialize repo with committed files (including tracked `tmp/committed.txt`).
    run_git(&repo, &["init", "-b", "main"]);
    fs::write(repo.join("README.md"), "# demo\n").expect("write README");
    fs::write(repo.join("src/app.rs"), "fn main() {}\n").expect("write app.rs");
    fs::write(repo.join("tmp/committed.txt"), "keep committed\n").expect("write tmp/committed.txt");
    run_git(&repo, &["add", "."]);
    run_git(&repo, &["commit", "-m", "initial commit"]);

    // 2) Create untracked non-temp `notes.md` + untracked temp files/dirs.
    fs::write(repo.join("notes.md"), "important user notes\n").expect("write notes.md");
    fs::create_dir_all(repo.join(".tmp")).expect("create .tmp");
    fs::write(repo.join(".tmp/scratch.txt"), "scratch\n").expect("write .tmp/scratch.txt");
    fs::write(repo.join("agent-debug.tmp"), "debug\n").expect("write agent-debug.tmp");
    fs::create_dir_all(repo.join(".agent-tmp")).expect("create .agent-tmp");
    fs::write(repo.join(".agent-tmp/dump.log"), "dump\n").expect("write .agent-tmp/dump.log");
    fs::write(
        repo.join("tmp/scratch.tmp"),
        "untracked inside tracked tmp/\n",
    )
    .expect("write tmp/scratch.tmp");

    // 3) Create clean merged/agent worktree (`agent/task`) and dirty worktree (`agent/wip`).
    let wt_task = tmp.path().join("wt-task");
    let wt_wip = tmp.path().join("wt-wip");
    run_git(
        &repo,
        &[
            "worktree",
            "add",
            "-b",
            "agent/task",
            wt_task.to_str().unwrap(),
            "main",
        ],
    );
    run_git(
        &repo,
        &[
            "worktree",
            "add",
            "-b",
            "agent/wip",
            wt_wip.to_str().unwrap(),
            "main",
        ],
    );
    fs::write(wt_wip.join("wip.txt"), "uncommitted work\n").expect("write wip.txt");

    let state_str = state_dir.to_string_lossy().into_owned();
    let repo_str = repo.to_string_lossy().into_owned();
    let envs: Vec<(&str, &OsStr)> = vec![("HOME", fake_home.as_os_str())];

    // 4) Run `zeroside scan --repo <repo> --json`.
    let scan_raw = assert_success(
        &run_cli(
            &[
                "--state-dir",
                &state_str,
                "scan",
                "--repo",
                &repo_str,
                "--json",
            ],
            &repo,
            &envs,
            None,
        ),
        "zeroside scan --repo (R3)",
    );
    let findings: Vec<Value> = serde_json::from_str(&scan_raw).expect("parse R3 scan JSON");
    let keys: HashSet<String> = findings
        .iter()
        .filter_map(|v| v["display_name"].as_str().map(ToString::to_string))
        .collect();
    assert!(keys.contains(".tmp"), "expected .tmp in {keys:?}");
    assert!(
        keys.contains("agent-debug.tmp"),
        "expected agent-debug.tmp in {keys:?}"
    );
    assert!(
        keys.contains(".agent-tmp"),
        "expected .agent-tmp in {keys:?}"
    );
    assert!(
        keys.contains("tmp/scratch.tmp"),
        "expected tmp/scratch.tmp in {keys:?}"
    );
    assert!(
        !keys.contains("notes.md"),
        "notes.md must not be flagged: {keys:?}"
    );
    assert!(
        !keys.contains("tmp/committed.txt"),
        "tmp/committed.txt must not be flagged: {keys:?}"
    );

    // 5) Run `zeroside clean --repo <repo> --apply --yes --include-review`.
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
                "--include-review",
                "--json",
            ],
            &repo,
            &envs,
            None,
        ),
        "zeroside clean --repo (R3)",
    );

    // 6) Verify clean worktree AND its `.git/worktrees/<name>` metadata are removed, with git bundle backup.
    assert!(
        !wt_task.exists(),
        "clean worktree wt-task should be removed"
    );
    assert!(
        !repo.join(".git/worktrees/wt-task").exists(),
        ".git/worktrees/wt-task metadata should be removed"
    );
    let porcelain = run_git(&repo, &["worktree", "list", "--porcelain"]);
    assert!(
        !porcelain.contains("agent/task") && !porcelain.contains("wt-task"),
        "git worktree list should no longer list wt-task:\n{porcelain}"
    );
    assert!(
        porcelain.contains("agent/wip"),
        "dirty worktree wt-wip should remain registered:\n{porcelain}"
    );

    let bundle_exists = fs::read_dir(state_dir.join("trash"))
        .expect("read trash dir")
        .flatten()
        .any(|entry| entry.path().join("backup.bundle").is_file());
    assert!(
        bundle_exists,
        "expected git bundle backup in trash directory"
    );

    // 7) Verify temp artifacts are gone while dirty worktree, committed files, and `notes.md` remain intact.
    assert!(!repo.join(".tmp").exists(), ".tmp should be removed");
    assert!(
        !repo.join("agent-debug.tmp").exists(),
        "agent-debug.tmp should be removed"
    );
    assert!(
        !repo.join(".agent-tmp").exists(),
        ".agent-tmp should be removed"
    );
    assert!(
        !repo.join("tmp/scratch.tmp").exists(),
        "tmp/scratch.tmp should be removed"
    );

    assert!(wt_wip.exists(), "dirty worktree wt-wip must be protected");
    assert_eq!(
        fs::read_to_string(wt_wip.join("wip.txt")).expect("read wip.txt"),
        "uncommitted work\n"
    );
    assert_eq!(
        fs::read_to_string(repo.join("README.md")).unwrap(),
        "# demo\n"
    );
    assert_eq!(
        fs::read_to_string(repo.join("src/app.rs")).unwrap(),
        "fn main() {}\n"
    );
    assert_eq!(
        fs::read_to_string(repo.join("tmp/committed.txt")).unwrap(),
        "keep committed\n"
    );
    assert_eq!(
        fs::read_to_string(repo.join("notes.md")).unwrap(),
        "important user notes\n"
    );
}
