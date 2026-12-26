use anyhow::{Context, Result, bail};
use clap::Subcommand;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::{Semaphore, mpsc, oneshot};
use zeroside_core::{
    Ledger, ResourceKind, ResourceRecord, ResourceState, RiskLevel, RootKind, RootStatus,
    TrashManager, ZerosideConfig, cleanup_stale_snapshots, now_unix_secs,
};
use zeroside_providers::{CleanupContext, ScanContext};

const SWEEP_INTERVAL: Duration = Duration::from_secs(30);
const TRASH_PRUNE_INTERVAL: Duration = Duration::from_secs(3600);
const START_READY_TIMEOUT: Duration = Duration::from_secs(15);
const STOP_EXIT_TIMEOUT: Duration = Duration::from_secs(5);
const IPC_CLIENT_TIMEOUT: Duration = Duration::from_secs(2);
const IPC_READ_TIMEOUT: Duration = Duration::from_secs(30);
const IPC_MAX_CONCURRENT_CONNS: usize = 32;

#[derive(Debug, Clone, Subcommand)]
pub enum DaemonCommand {
    /// Run the daemon in the foreground (default when no subcommand is given).
    Run {
        #[arg(long, default_value_t = 2000)]
        poll_interval_ms: u64,
        #[arg(long)]
        no_docker_events: bool,
    },
    /// Start the daemon in the background.
    Start {
        #[arg(long, default_value_t = 2000)]
        poll_interval_ms: u64,
        #[arg(long)]
        no_docker_events: bool,
    },
    /// Stop a running background daemon gracefully via IPC / SIGTERM.
    Stop,
    /// Query daemon status via Unix socket / PID lockfile.
    Status,
    /// Install or print a user-level launchd/systemd service definition for `zerosided`.
    Install {
        #[arg(long, default_value_t = 2000)]
        poll_interval_ms: u64,
        #[arg(long)]
        no_docker_events: bool,
        /// Write the service file into a custom directory (skips launchctl/systemctl).
        #[arg(long)]
        service_dir: Option<PathBuf>,
        /// Print the rendered service unit/plist to stdout without writing files.
        #[arg(long)]
        print: bool,
    },
    /// Uninstall the user-level launchd/systemd service definition for `zerosided`.
    Uninstall {
        /// Remove the service file from a custom directory (skips launchctl/systemctl).
        #[arg(long)]
        service_dir: Option<PathBuf>,
    },
    /// Inspect user-level launchd/systemd service installation status.
    ServiceStatus {
        /// Inspect a custom service directory instead of the system user service directory.
        #[arg(long)]
        service_dir: Option<PathBuf>,
    },
}

#[derive(Debug, Clone, Default)]
pub struct DaemonStartFlags {
    pub state_dir: Option<PathBuf>,
    pub db: Option<PathBuf>,
    pub trash_dir: Option<PathBuf>,
    pub verbose: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonStatus {
    pub running: bool,
    pub pid: Option<u32>,
    pub started_at: Option<i64>,
    pub uptime_secs: Option<u64>,
    pub active_sessions: usize,
    pub watched_pids: usize,
    pub docker_events_connected: bool,
    pub last_gc_at: Option<i64>,
    pub last_trash_prune_at: Option<i64>,
    pub socket_path: PathBuf,
    pub pid_path: PathBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpcRequest {
    pub id: String,
    pub method: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpcResponse {
    pub id: String,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ReconcileSummary {
    reconciled_roots: usize,
    discovered_resources: usize,
    cleaned_resources: usize,
    skipped_resources: usize,
    pruned_trash_entries: usize,
}

#[derive(Debug, Clone, Serialize)]
struct DaemonStopOutcome {
    stopped: bool,
    running: bool,
    pid: Option<u32>,
    message: String,
}

struct DaemonIpcMessage {
    request: IpcRequest,
    reply: oneshot::Sender<IpcResponse>,
}

struct PidLockGuard {
    _file: File,
    pid_path: PathBuf,
    socket_path: PathBuf,
    cleaned_up: bool,
}

impl PidLockGuard {
    fn acquire(pid_path: &Path, socket_path: &Path) -> Result<Self> {
        if let Some(parent) = pid_path.parent() {
            std::fs::create_dir_all(parent).with_context(|| {
                format!(
                    "failed to create daemon run directory `{}`",
                    parent.display()
                )
            })?;
        }
        if let Some(parent) = socket_path.parent() {
            std::fs::create_dir_all(parent).with_context(|| {
                format!(
                    "failed to create daemon socket directory `{}`",
                    parent.display()
                )
            })?;
        }

        let mut file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(pid_path)
            .with_context(|| format!("failed to open PID lockfile `{}`", pid_path.display()))?;

        match try_flock_exclusive_nonblocking(&file) {
            Ok(()) => {}
            Err(LockError::AlreadyLocked) => {
                bail!(
                    "zeroside daemon is already running (lock held on `{}`)",
                    pid_path.display()
                );
            }
            Err(LockError::Io(err)) => {
                return Err(err)
                    .with_context(|| format!("failed to lock PID file `{}`", pid_path.display()));
            }
        }

        // Only truncate and write PID AFTER acquiring the exclusive lock.
        file.set_len(0)?;
        file.seek(SeekFrom::Start(0))?;
        writeln!(file, "{}", std::process::id())?;
        file.flush()?;

        remove_file_if_exists(socket_path).with_context(|| {
            format!(
                "failed to remove stale daemon socket `{}`",
                socket_path.display()
            )
        })?;

        Ok(Self {
            _file: file,
            pid_path: pid_path.to_path_buf(),
            socket_path: socket_path.to_path_buf(),
            cleaned_up: false,
        })
    }

    fn cleanup_files(&mut self) {
        if self.cleaned_up {
            return;
        }
        let _ = remove_file_if_exists(&self.socket_path);
        let _ = remove_file_if_exists(&self.pid_path);
        self.cleaned_up = true;
    }
}

impl Drop for PidLockGuard {
    fn drop(&mut self) {
        self.cleanup_files();
    }
}

enum LockError {
    AlreadyLocked,
    Io(std::io::Error),
}

fn try_flock_exclusive_nonblocking(file: &File) -> std::result::Result<(), LockError> {
    let fd = file.as_raw_fd();
    loop {
        let rc = unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) };
        if rc == 0 {
            return Ok(());
        }
        let err = std::io::Error::last_os_error();
        match err.raw_os_error() {
            Some(code) if code == libc::EINTR => continue,
            Some(code) if code == libc::EWOULDBLOCK || code == libc::EAGAIN => {
                return Err(LockError::AlreadyLocked);
            }
            _ => return Err(LockError::Io(err)),
        }
    }
}

fn remove_file_if_exists(path: &Path) -> std::io::Result<()> {
    if std::fs::symlink_metadata(path).is_ok() {
        match std::fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err),
        }
    } else {
        Ok(())
    }
}

fn read_pid_from_file(pid_path: &Path) -> Option<u32> {
    let mut raw = String::new();
    let mut file = File::open(pid_path).ok()?;
    file.read_to_string(&mut raw).ok()?;
    raw.trim().parse::<u32>().ok().filter(|&p| p > 0)
}

fn is_pid_lock_held(pid_path: &Path) -> bool {
    let Ok(file) = OpenOptions::new().read(true).write(true).open(pid_path) else {
        return false;
    };
    matches!(
        try_flock_exclusive_nonblocking(&file),
        Err(LockError::AlreadyLocked)
    )
}

pub fn max_socket_path_len() -> usize {
    #[cfg(target_os = "macos")]
    {
        104
    }
    #[cfg(target_os = "linux")]
    {
        108
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        104
    }
}

pub fn validate_socket_path(path: &Path) -> Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let limit = max_socket_path_len();
    let byte_len = path.as_os_str().as_bytes().len();
    // sockaddr_un.sun_path requires room for the trailing NUL byte.
    if byte_len >= limit {
        bail!(
            "Unix socket path `{}` ({byte_len} bytes) exceeds platform sun_path limit ({limit} bytes, including NUL terminator); pass a shorter `--state-dir` or set `ZEROSIDE_STATE_DIR`",
            path.display()
        );
    }
    Ok(())
}

pub async fn handle_daemon(
    action: Option<DaemonCommand>,
    cfg: &ZerosideConfig,
    db_path: &Path,
    trash_dir: &Path,
    flags: &DaemonStartFlags,
    json: bool,
) -> Result<()> {
    let cmd = action.unwrap_or(DaemonCommand::Run {
        poll_interval_ms: 2000,
        no_docker_events: false,
    });

    match cmd {
        DaemonCommand::Run {
            poll_interval_ms,
            no_docker_events,
        } => run_daemon(cfg, db_path, trash_dir, poll_interval_ms, no_docker_events).await,
        DaemonCommand::Start {
            poll_interval_ms,
            no_docker_events,
        } => {
            let status = start_daemon(cfg, flags, poll_interval_ms, no_docker_events).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&status)?);
            } else {
                println!(
                    "zeroside daemon started (pid={}, socket={}).",
                    status
                        .pid
                        .map(|p| p.to_string())
                        .unwrap_or_else(|| "unknown".into()),
                    status.socket_path.display()
                );
            }
            Ok(())
        }
        DaemonCommand::Stop => {
            let outcome = stop_daemon(cfg).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&outcome)?);
            } else {
                println!("{}", outcome.message);
            }
            Ok(())
        }
        DaemonCommand::Status => {
            let status = query_daemon_status(cfg).await;
            if json {
                println!("{}", serde_json::to_string_pretty(&status)?);
            } else if status.running {
                println!(
                    "zeroside daemon is running (pid={}, uptime={}s, active_sessions={}, watched_pids={}, docker_events={})",
                    status
                        .pid
                        .map(|p| p.to_string())
                        .unwrap_or_else(|| "unknown".into()),
                    status.uptime_secs.unwrap_or(0),
                    status.active_sessions,
                    status.watched_pids,
                    status.docker_events_connected
                );
                println!("  socket: {}", status.socket_path.display());
                println!("  pidfile: {}", status.pid_path.display());
            } else {
                println!("zeroside daemon is not running.");
                println!("  socket: {}", status.socket_path.display());
                println!("  pidfile: {}", status.pid_path.display());
            }
            Ok(())
        }
        DaemonCommand::Install {
            poll_interval_ms,
            no_docker_events,
            service_dir,
            print,
        } => {
            let svc_cfg = crate::service::ServiceConfig::from_cli(
                cfg,
                flags.db.clone(),
                flags.trash_dir.clone(),
                poll_interval_ms,
                no_docker_events,
            );
            let outcome =
                crate::service::install_service(cfg, &svc_cfg, service_dir.as_deref(), print)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&outcome)?);
            } else if outcome.printed_only {
                print!("{}", outcome.unit_contents);
            } else {
                let action_word = if outcome.changed {
                    "installed"
                } else {
                    "already up-to-date"
                };
                println!(
                    "zeroside service {} at {}",
                    action_word,
                    outcome.unit_path.display()
                );
                if outcome.custom_service_dir {
                    println!("  custom --service-dir used; skipped service manager activation.");
                }
            }
            Ok(())
        }
        DaemonCommand::Uninstall { service_dir } => {
            let outcome = crate::service::uninstall_service(service_dir.as_deref())?;
            if json {
                println!("{}", serde_json::to_string_pretty(&outcome)?);
            } else if outcome.removed {
                println!(
                    "Removed zeroside service file at {}",
                    outcome.unit_path.display()
                );
            } else {
                println!(
                    "No zeroside service file found at {}",
                    outcome.unit_path.display()
                );
            }
            Ok(())
        }
        DaemonCommand::ServiceStatus { service_dir } => {
            let status = crate::service::inspect_service_status(service_dir.as_deref());
            if json {
                println!("{}", serde_json::to_string_pretty(&status)?);
            } else {
                println!(
                    "Service ({:?}): {} [{}]",
                    status.backend,
                    if status.installed {
                        "installed"
                    } else {
                        "not installed"
                    },
                    status.unit_path.display()
                );
                if let Some(active) = status.active {
                    println!("  active: {active}");
                }
                if let Some(ref detail) = status.manager_status {
                    println!("  status: {detail}");
                }
            }
            Ok(())
        }
    }
}

pub async fn query_daemon_status(cfg: &ZerosideConfig) -> DaemonStatus {
    let socket_path = cfg.socket_path();
    let pid_path = cfg.pid_path();

    if let Ok(resp) = send_ipc_request(&socket_path, "status").await
        && resp.ok
        && let Some(val) = resp.result
        && let Ok(status) = serde_json::from_value::<DaemonStatus>(val)
    {
        return status;
    }

    let lock_held = is_pid_lock_held(&pid_path);
    let pid = if lock_held {
        read_pid_from_file(&pid_path)
    } else {
        None
    };

    DaemonStatus {
        running: lock_held,
        pid,
        started_at: None,
        uptime_secs: None,
        active_sessions: 0,
        watched_pids: 0,
        docker_events_connected: false,
        last_gc_at: None,
        last_trash_prune_at: None,
        socket_path,
        pid_path,
    }
}

async fn send_ipc_request(socket_path: &Path, method: &str) -> Result<IpcResponse> {
    let fut = async {
        let stream = UnixStream::connect(socket_path).await?;
        let (reader, mut writer) = stream.into_split();
        let req = IpcRequest {
            id: "1".into(),
            method: method.into(),
        };
        let mut line = serde_json::to_string(&req)?;
        line.push('\n');
        writer.write_all(line.as_bytes()).await?;
        writer.flush().await?;

        let mut lines = BufReader::new(reader).lines();
        let resp_line = lines
            .next_line()
            .await?
            .ok_or_else(|| anyhow::anyhow!("daemon closed IPC connection without a response"))?;
        let resp: IpcResponse = serde_json::from_str(&resp_line)?;
        Ok::<IpcResponse, anyhow::Error>(resp)
    };

    tokio::time::timeout(IPC_CLIENT_TIMEOUT, fut)
        .await
        .context("timed out waiting for daemon IPC response")?
}

async fn start_daemon(
    cfg: &ZerosideConfig,
    flags: &DaemonStartFlags,
    poll_interval_ms: u64,
    no_docker_events: bool,
) -> Result<DaemonStatus> {
    let socket_path = cfg.socket_path();
    let pid_path = cfg.pid_path();
    validate_socket_path(&socket_path)?;

    if is_pid_lock_held(&pid_path) {
        bail!(
            "zeroside daemon is already running (lock held on `{}`)",
            pid_path.display()
        );
    }
    if send_ipc_request(&socket_path, "ping").await.is_ok() {
        bail!(
            "zeroside daemon is already responding on `{}`",
            socket_path.display()
        );
    }

    if let Some(run_dir) = pid_path.parent() {
        std::fs::create_dir_all(run_dir).with_context(|| {
            format!(
                "failed to create daemon run directory `{}`",
                run_dir.display()
            )
        })?;
    }

    let log_path = cfg.state_dir.join("run").join("zerosided.log");
    let stdout_cfg = match OpenOptions::new().create(true).append(true).open(&log_path) {
        Ok(file) => Stdio::from(file),
        Err(_) => Stdio::null(),
    };
    let stderr_cfg = match OpenOptions::new().create(true).append(true).open(&log_path) {
        Ok(file) => Stdio::from(file),
        Err(_) => Stdio::null(),
    };

    let exe = std::env::current_exe().context("failed to resolve current zeroside executable")?;
    let mut cmd = std::process::Command::new(exe);

    let effective_state_dir = flags.state_dir.as_ref().unwrap_or(&cfg.state_dir);
    cmd.arg("--state-dir").arg(effective_state_dir);
    if let Some(ref db) = flags.db {
        cmd.arg("--db").arg(db);
    }
    if let Some(ref trash_dir) = flags.trash_dir {
        cmd.arg("--trash-dir").arg(trash_dir);
    }
    if flags.verbose {
        cmd.arg("--verbose");
    }

    cmd.args(["daemon", "run", "--poll-interval-ms"])
        .arg(poll_interval_ms.to_string());
    if no_docker_events {
        cmd.arg("--no-docker-events");
    }

    cmd.stdin(Stdio::null())
        .stdout(stdout_cfg)
        .stderr(stderr_cfg);

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // SAFETY: `libc::setsid()` is async-signal-safe and detaches the spawned daemon into a new session.
        unsafe {
            cmd.pre_exec(|| {
                if libc::setsid() == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }

    let mut child = cmd.spawn().context("failed to spawn background daemon")?;
    let deadline = Instant::now() + START_READY_TIMEOUT;

    loop {
        if let Some(status) = child.try_wait()? {
            bail!(
                "zeroside daemon exited immediately with {status} (check `{}`)",
                log_path.display()
            );
        }

        if let Ok(resp) = send_ipc_request(&socket_path, "ping").await
            && resp.ok
        {
            return Ok(query_daemon_status(cfg).await);
        }

        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            bail!(
                "timed out waiting for zeroside daemon socket `{}` to become ready",
                socket_path.display()
            );
        }

        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn stop_daemon(cfg: &ZerosideConfig) -> Result<DaemonStopOutcome> {
    let socket_path = cfg.socket_path();
    let pid_path = cfg.pid_path();

    let lock_held = is_pid_lock_held(&pid_path);
    let file_pid = read_pid_from_file(&pid_path);

    let ipc_ok = matches!(
        send_ipc_request(&socket_path, "shutdown").await,
        Ok(resp) if resp.ok
    );

    if !ipc_ok && !lock_held {
        // Stale socket/pid files without a live daemon holding the lock.
        let _ = remove_file_if_exists(&socket_path);
        let _ = remove_file_if_exists(&pid_path);
        return Ok(DaemonStopOutcome {
            stopped: false,
            running: false,
            pid: None,
            message: "zeroside daemon is not running.".into(),
        });
    }

    if !ipc_ok
        && lock_held
        && let Some(pid) = file_pid
    {
        unsafe {
            libc::kill(pid as libc::pid_t, libc::SIGTERM);
        }
    }

    let deadline = Instant::now() + STOP_EXIT_TIMEOUT;
    while Instant::now() < deadline {
        let still_locked = is_pid_lock_held(&pid_path);
        let socket_exists = std::fs::symlink_metadata(&socket_path).is_ok();
        if !still_locked && !socket_exists {
            return Ok(DaemonStopOutcome {
                stopped: true,
                running: false,
                pid: file_pid,
                message: format!(
                    "zeroside daemon stopped{}.",
                    file_pid.map(|p| format!(" (pid={p})")).unwrap_or_default()
                ),
            });
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // Fallback SIGTERM if IPC shutdown timed out before process exit.
    if is_pid_lock_held(&pid_path)
        && let Some(pid) = file_pid
    {
        unsafe {
            libc::kill(pid as libc::pid_t, libc::SIGTERM);
        }
        let sigterm_deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < sigterm_deadline {
            if !is_pid_lock_held(&pid_path) && std::fs::symlink_metadata(&socket_path).is_err() {
                return Ok(DaemonStopOutcome {
                    stopped: true,
                    running: false,
                    pid: Some(pid),
                    message: format!("zeroside daemon stopped (pid={pid})."),
                });
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        bail!("timed out waiting for zeroside daemon (pid={pid}) to exit");
    }

    let _ = remove_file_if_exists(&socket_path);
    let _ = remove_file_if_exists(&pid_path);
    Ok(DaemonStopOutcome {
        stopped: true,
        running: false,
        pid: file_pid,
        message: "zeroside daemon stopped.".into(),
    })
}

async fn run_daemon(
    cfg: &ZerosideConfig,
    db_path: &Path,
    trash_dir: &Path,
    poll_interval_ms: u64,
    no_docker_events: bool,
) -> Result<()> {
    let socket_path = cfg.socket_path();
    let pid_path = cfg.pid_path();
    validate_socket_path(&socket_path)?;

    let mut lock_guard = PidLockGuard::acquire(&pid_path, &socket_path)?;
    let listener = UnixListener::bind(&socket_path).with_context(|| {
        format!(
            "failed to bind daemon Unix socket `{}`",
            socket_path.display()
        )
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600))
            .with_context(|| {
                format!(
                    "failed to restrict daemon Unix socket permissions on `{}`",
                    socket_path.display()
                )
            })?;
    }

    let ledger = Ledger::open(db_path)?;
    let started_at = now_unix_secs();

    let (ipc_tx, ipc_rx) = mpsc::channel::<DaemonIpcMessage>(64);
    let accept_task = tokio::spawn(accept_ipc_loop(listener, ipc_tx));

    let docker_connected = Arc::new(AtomicBool::new(false));
    let (docker_tx, docker_rx) = mpsc::channel::<()>(16);
    let docker_watcher_handle = if no_docker_events {
        None
    } else {
        zeroside_providers::docker::spawn_docker_event_watcher(
            docker_tx,
            Arc::clone(&docker_connected),
        )
    };

    let outcome = run_daemon_loop(
        cfg,
        &ledger,
        trash_dir,
        poll_interval_ms,
        started_at,
        ipc_rx,
        docker_rx,
        Arc::clone(&docker_connected),
    )
    .await;

    accept_task.abort();
    if let Some(handle) = docker_watcher_handle {
        handle.abort();
    }
    lock_guard.cleanup_files();

    outcome
}

#[allow(clippy::too_many_arguments)]
async fn run_daemon_loop(
    cfg: &ZerosideConfig,
    ledger: &Ledger,
    trash_dir: &Path,
    poll_interval_ms: u64,
    started_at: i64,
    mut ipc_rx: mpsc::Receiver<DaemonIpcMessage>,
    mut docker_rx: mpsc::Receiver<()>,
    docker_connected: Arc<AtomicBool>,
) -> Result<()> {
    let mut sigterm = signal(SignalKind::terminate())?;
    let mut sigint = signal(SignalKind::interrupt())?;

    let registry = crate::shared::build_providers(cfg);
    let cleanup_ctx = CleanupContext::new(trash_dir.to_path_buf());
    let trash_mgr = TrashManager::new(trash_dir.to_path_buf());
    let mut pid_monitor = pid_monitor::PidMonitor::new()?;

    let poll_duration = Duration::from_millis(poll_interval_ms.max(10));
    let mut poll_ticker = tokio::time::interval(poll_duration);
    poll_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    let mut last_gc_at: Option<i64> = None;
    let mut last_trash_prune_at: Option<i64> = None;
    let mut last_sweep_instant = Instant::now() - SWEEP_INTERVAL;
    let mut last_prune_instant = Instant::now() - TRASH_PRUNE_INTERVAL;

    // Initial startup reconciliation, trash pruning, and PID watch registration.
    let init_summary = perform_reconcile_cycle(
        cfg,
        ledger,
        &registry,
        &cleanup_ctx,
        &trash_mgr,
        &mut pid_monitor,
        docker_connected.load(Ordering::Relaxed),
        true,
        true,
    )
    .await;
    if let Ok(ref summary) = init_summary {
        last_gc_at = Some(now_unix_secs());
        last_trash_prune_at = Some(now_unix_secs());
        last_sweep_instant = Instant::now();
        last_prune_instant = Instant::now();
        tracing::info!(
            reconciled = summary.reconciled_roots,
            cleaned = summary.cleaned_resources,
            pruned_trash = summary.pruned_trash_entries,
            "daemon startup reconciliation complete"
        );
    } else if let Err(err) = init_summary {
        tracing::warn!(error = %err, "initial daemon reconciliation failed");
    }

    loop {
        tokio::select! {
            _ = sigterm.recv() => {
                tracing::info!("received SIGTERM; shutting down daemon");
                break;
            }
            _ = sigint.recv() => {
                tracing::info!("received SIGINT; shutting down daemon");
                break;
            }
            Some(msg) = ipc_rx.recv() => {
                let id = msg.request.id.clone();
                match msg.request.method.as_str() {
                    "ping" => {
                        let _ = msg.reply.send(IpcResponse {
                            id,
                            ok: true,
                            result: Some(serde_json::json!({
                                "pong": true,
                                "pid": std::process::id(),
                            })),
                            error: None,
                        });
                    }
                    "status" => {
                        let active_sessions = count_active_sessions(ledger).unwrap_or(0);
                        let now = now_unix_secs();
                        let uptime = u64::try_from(now.saturating_sub(started_at)).unwrap_or(0);
                        let status = DaemonStatus {
                            running: true,
                            pid: Some(std::process::id()),
                            started_at: Some(started_at),
                            uptime_secs: Some(uptime),
                            active_sessions,
                            watched_pids: pid_monitor.watched_count(),
                            docker_events_connected: docker_connected.load(Ordering::Relaxed),
                            last_gc_at,
                            last_trash_prune_at,
                            socket_path: cfg.socket_path(),
                            pid_path: cfg.pid_path(),
                        };
                        let _ = msg.reply.send(IpcResponse {
                            id,
                            ok: true,
                            result: serde_json::to_value(status).ok(),
                            error: None,
                        });
                    }
                    "reconcile_now" => {
                        match perform_reconcile_cycle(
                            cfg,
                            ledger,
                            &registry,
                            &cleanup_ctx,
                            &trash_mgr,
                            &mut pid_monitor,
                            docker_connected.load(Ordering::Relaxed),
                            true,
                            true,
                        ).await {
                            Ok(summary) => {
                                let now = now_unix_secs();
                                last_gc_at = Some(now);
                                last_trash_prune_at = Some(now);
                                last_sweep_instant = Instant::now();
                                last_prune_instant = Instant::now();
                                let _ = msg.reply.send(IpcResponse {
                                    id,
                                    ok: true,
                                    result: serde_json::to_value(summary).ok(),
                                    error: None,
                                });
                            }
                            Err(err) => {
                                let _ = msg.reply.send(IpcResponse {
                                    id,
                                    ok: false,
                                    result: None,
                                    error: Some(err.to_string()),
                                });
                            }
                        }
                    }
                    "shutdown" => {
                        let _ = msg.reply.send(IpcResponse {
                            id,
                            ok: true,
                            result: Some(serde_json::json!({ "shutting_down": true })),
                            error: None,
                        });
                        tracing::info!("received IPC shutdown; stopping daemon");
                        break;
                    }
                    other => {
                        let _ = msg.reply.send(IpcResponse {
                            id,
                            ok: false,
                            result: None,
                            error: Some(format!("unknown IPC method `{other}`")),
                        });
                    }
                }
            }
            exited_res = pid_monitor.wait_for_exits() => {
                match exited_res {
                    Ok(exited_pids) => {
                        tracing::debug!(?exited_pids, "PID monitor reported process exit(s)");
                        let force_sweep = !exited_pids.is_empty();
                        if let Ok(summary) = perform_reconcile_cycle(
                            cfg,
                            ledger,
                            &registry,
                            &cleanup_ctx,
                            &trash_mgr,
                            &mut pid_monitor,
                            docker_connected.load(Ordering::Relaxed),
                            force_sweep,
                            false,
                        ).await
                            && (summary.reconciled_roots > 0 || summary.cleaned_resources > 0)
                        {
                            last_gc_at = Some(now_unix_secs());
                            last_sweep_instant = Instant::now();
                        }
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, "PID monitor wait error");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                }
            }
            Some(()) = docker_rx.recv() => {
                tracing::debug!("docker event triggered daemon reconciliation");
                if let Ok(summary) = perform_reconcile_cycle(
                    cfg,
                    ledger,
                    &registry,
                    &cleanup_ctx,
                    &trash_mgr,
                    &mut pid_monitor,
                    true,
                    true,
                    false,
                ).await {
                    last_gc_at = Some(now_unix_secs());
                    last_sweep_instant = Instant::now();
                    if summary.cleaned_resources > 0 {
                        tracing::info!(cleaned = summary.cleaned_resources, "docker-triggered GC completed");
                    }
                }
            }
            _ = poll_ticker.tick() => {
                let sweep_due = last_sweep_instant.elapsed() >= SWEEP_INTERVAL;
                let prune_due = last_prune_instant.elapsed() >= TRASH_PRUNE_INTERVAL;
                match perform_reconcile_cycle(
                    cfg,
                    ledger,
                    &registry,
                    &cleanup_ctx,
                    &trash_mgr,
                    &mut pid_monitor,
                    docker_connected.load(Ordering::Relaxed),
                    sweep_due,
                    prune_due,
                ).await {
                    Ok(summary) => {
                        if sweep_due || summary.reconciled_roots > 0 || summary.cleaned_resources > 0 {
                            last_gc_at = Some(now_unix_secs());
                            last_sweep_instant = Instant::now();
                        }
                        if prune_due {
                            last_trash_prune_at = Some(now_unix_secs());
                            last_prune_instant = Instant::now();
                        }
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, "periodic daemon reconciliation failed");
                    }
                }
            }
        }
    }

    Ok(())
}

fn count_active_sessions(ledger: &Ledger) -> Result<usize> {
    let active = ledger.list_roots(Some(RootStatus::Active))?;
    Ok(active
        .into_iter()
        .filter(|r| r.kind == RootKind::Session)
        .count())
}

#[allow(clippy::too_many_arguments)]
async fn perform_reconcile_cycle(
    cfg: &ZerosideConfig,
    ledger: &Ledger,
    registry: &zeroside_providers::ProviderRegistry,
    cleanup_ctx: &CleanupContext,
    trash_mgr: &TrashManager,
    pid_monitor: &mut pid_monitor::PidMonitor,
    docker_connected: bool,
    force_sweep: bool,
    run_trash_prune: bool,
) -> Result<ReconcileSummary> {
    // 1. Sync watched PIDs from active session roots.
    let active_roots = ledger.list_roots(Some(RootStatus::Active))?;
    let mut desired_pids = HashSet::new();
    let mut immediate_exit_detected = false;

    for root in &active_roots {
        if root.kind != RootKind::Session {
            continue;
        }
        if let Some(pid) = root.root_pid {
            desired_pids.insert(pid);
            if matches!(
                pid_monitor.watch_pid(pid),
                pid_monitor::WatchOutcome::AlreadyExited
            ) {
                immediate_exit_detected = true;
            }
        }
    }
    pid_monitor.retain_pids(&desired_pids);

    // 2. Reconcile dead roots using configured grace period + stale hook TTL + PID start_time.
    let reconciled_roots = ledger.reconcile_dead_roots_with_pid_check(
        crate::shared::is_pid_alive_with_start,
        cfg.session_grace_secs,
        Some(cfg.session_ttl_secs),
    )?;

    // 3. Run scoped scan when sessions transition to Crashed, on PID exit, Docker event, or sweep.
    let mut discovered_resources = 0usize;
    if reconciled_roots > 0 || force_sweep || immediate_exit_detected {
        let active_state = crate::shared::collect_active_scan_state(ledger)?;
        let (mut promoted_targets, promoted_prefix_dirs) = ledger.list_promoted_targets()?;
        for pinned in &cfg.pinned_targets {
            promoted_targets.insert(pinned.clone());
        }

        let mut distinct_repo_roots: Vec<PathBuf> = Vec::new();
        let mut seen_repos: HashSet<PathBuf> = HashSet::new();
        for root in ledger.list_roots(None)? {
            if root.kind != RootKind::Session
                || !matches!(
                    root.status,
                    RootStatus::Active | RootStatus::Ended | RootStatus::Crashed
                )
            {
                continue;
            }
            for candidate in [&root.repo_root, &root.worktree_path] {
                let Some(dir) = candidate.as_ref().filter(|p| p.is_dir()) else {
                    continue;
                };
                let effective_repo = zeroside_providers::worktree::git_common_repo_root(dir)
                    .unwrap_or_else(|| dir.clone());
                let canon = crate::shared::canonicalize_lossy(&effective_repo);
                if seen_repos.insert(canon) {
                    distinct_repo_roots.push(effective_repo);
                }
            }
        }

        let mut stale_worktrees: Vec<PathBuf> = Vec::new();
        let mut protected_worktrees: Vec<PathBuf> = Vec::new();
        let mut seen_stale: HashSet<PathBuf> = HashSet::new();
        let mut seen_protected: HashSet<PathBuf> = HashSet::new();

        if !distinct_repo_roots.is_empty() && registry.get("worktree").is_some() {
            let wt_provider = zeroside_providers::WorktreeProvider::new();
            for repo_root in distinct_repo_roots {
                let wt_ctx = ScanContext {
                    repo_root: Some(repo_root),
                    explicit_repo: true,
                    active_session_ids: active_state.active_session_ids.clone(),
                    active_root_pids: active_state.active_root_pids.clone(),
                    active_worktrees: active_state.active_worktrees.clone(),
                    include_global_roots: false,
                    workspace_dirs: Vec::new(),
                    stale_worktrees: Vec::new(),
                    protected_worktrees: Vec::new(),
                    sessions_dir: Some(cfg.sessions_dir()),
                    temp_patterns: cfg.temp_patterns.clone(),
                    watchlist_paths: cfg.watchlist_paths.clone(),
                    shell_rc_files: cfg.shell_rc_files.clone(),
                    promoted_targets: promoted_targets.clone(),
                    promoted_prefix_dirs: promoted_prefix_dirs.clone(),
                };
                match wt_provider.scan_worktree_context(&wt_ctx).await {
                    Ok(items) => {
                        for item in items {
                            if item.kind == ResourceKind::Worktree {
                                let wt_path = PathBuf::from(&item.target_key);
                                if item.risk_level == RiskLevel::High {
                                    if seen_protected.insert(wt_path.clone()) {
                                        protected_worktrees.push(wt_path);
                                    }
                                } else if seen_stale.insert(wt_path.clone()) {
                                    stale_worktrees.push(wt_path);
                                }
                            }
                        }
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, "daemon worktree context scan failed");
                    }
                }
            }
        }

        let scan_ctx = ScanContext {
            repo_root: None,
            explicit_repo: false,
            active_session_ids: active_state.active_session_ids,
            active_root_pids: active_state.active_root_pids,
            active_worktrees: active_state.active_worktrees,
            include_global_roots: false,
            workspace_dirs: Vec::new(),
            stale_worktrees,
            protected_worktrees,
            sessions_dir: Some(cfg.sessions_dir()),
            temp_patterns: cfg.temp_patterns.clone(),
            watchlist_paths: cfg.watchlist_paths.clone(),
            shell_rc_files: cfg.shell_rc_files.clone(),
            promoted_targets,
            promoted_prefix_dirs,
        };

        let mut providers = vec!["process".to_string(), "temp".to_string()];
        if docker_connected {
            providers.push("docker".to_string());
        }

        let findings =
            crate::shared::scan_registry_with_filters(registry, &scan_ctx, &providers).await?;
        discovered_resources = findings.len();
        if !findings.is_empty() {
            let _ = ledger.sync_discovered(&findings)?;
        }
    }

    // 4. Policy-safe GC (AutoClean | SoftTrash ONLY, always CleanupMode::SoftTrash).
    let pinned_set = crate::shared::collect_pinned_set(ledger, cfg)?;
    let mut candidates: Vec<ResourceRecord> = ledger.find_unreachable_resources()?;
    if !candidates.is_empty() {
        let active_guard = crate::shared::capture_active_runtime_guard(ledger)?;
        candidates.retain(|rec| {
            !crate::shared::is_pinned_record(rec, &pinned_set)
                && !matches!(rec.state, ResourceState::Promoted | ResourceState::Ignored)
                && !crate::shared::is_active_protected_record(rec, &active_guard)
                && !crate::shared::is_stale_missing_resource(rec)
        });
    }

    let mut cleaned_resources = 0usize;
    let mut skipped_resources = 0usize;
    if !candidates.is_empty() {
        let report = crate::shared::execute_clean_candidates(
            ledger,
            registry,
            cleanup_ctx,
            &candidates,
            crate::shared::CleanExecutionOptions {
                apply: true,
                include_review: false,
                allow_prompt_review_by_id: false,
                force: false,
            },
        )
        .await?;
        cleaned_resources = report
            .receipts
            .iter()
            .filter(|r| r.status == zeroside_core::ReceiptStatus::Success)
            .count();
        skipped_resources = report.skipped.len();
    }

    // 5. Periodic / on-demand expired trash, incomplete staging, stale snapshots & history pruning.
    let mut pruned_trash_entries = 0usize;
    if run_trash_prune {
        match trash_mgr.prune_expired(cfg.trash_ttl_days) {
            Ok(prune_report) => {
                pruned_trash_entries = prune_report.pruned_count;
            }
            Err(err) => {
                tracing::warn!(error = %err, "daemon trash pruning failed");
            }
        }
        if let Err(err) = trash_mgr.cleanup_incomplete_entries(3600) {
            tracing::warn!(error = %err, "daemon incomplete trash cleanup failed");
        }
        if let Err(err) =
            cleanup_stale_snapshots(&cfg.snapshots_dir(), cfg.snapshots_retention_secs())
        {
            tracing::warn!(error = %err, "daemon stale snapshot cleanup failed");
        }
        if let Err(err) = ledger.prune_history(cfg.ledger_retention_days) {
            tracing::warn!(error = %err, "daemon ledger history pruning failed");
        }
    }

    Ok(ReconcileSummary {
        reconciled_roots,
        discovered_resources,
        cleaned_resources,
        skipped_resources,
        pruned_trash_entries,
    })
}

async fn accept_ipc_loop(listener: UnixListener, ipc_tx: mpsc::Sender<DaemonIpcMessage>) {
    let semaphore = Arc::new(Semaphore::new(IPC_MAX_CONCURRENT_CONNS));
    loop {
        let Ok(permit) = semaphore.clone().acquire_owned().await else {
            break;
        };
        match listener.accept().await {
            Ok((stream, _)) => {
                let tx = ipc_tx.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Err(err) = handle_ipc_connection(stream, tx).await {
                        tracing::debug!(error = %err, "IPC connection closed with error");
                    }
                });
            }
            Err(err) => {
                drop(permit);
                tracing::warn!(error = %err, "daemon Unix socket accept failed");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
}

async fn handle_ipc_connection(
    stream: UnixStream,
    ipc_tx: mpsc::Sender<DaemonIpcMessage>,
) -> Result<()> {
    let (reader, mut writer) = stream.into_split();
    let mut lines = BufReader::new(reader).lines();

    loop {
        let line_res = match tokio::time::timeout(IPC_READ_TIMEOUT, lines.next_line()).await {
            Ok(res) => res,
            Err(_) => {
                tracing::debug!("IPC connection timed out waiting for request");
                break;
            }
        };
        let Some(line) = line_res? else {
            break;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let resp = match serde_json::from_str::<IpcRequest>(trimmed) {
            Ok(req) => {
                let is_shutdown = req.method == "shutdown";
                let (reply_tx, reply_rx) = oneshot::channel();
                if ipc_tx
                    .send(DaemonIpcMessage {
                        request: req,
                        reply: reply_tx,
                    })
                    .await
                    .is_err()
                {
                    break;
                }
                match reply_rx.await {
                    Ok(resp) => {
                        let mut encoded = serde_json::to_string(&resp)?;
                        encoded.push('\n');
                        writer.write_all(encoded.as_bytes()).await?;
                        writer.flush().await?;
                        if is_shutdown {
                            break;
                        }
                        continue;
                    }
                    Err(_) => break,
                }
            }
            Err(err) => IpcResponse {
                id: String::new(),
                ok: false,
                result: None,
                error: Some(format!("invalid IPC request JSON: {err}")),
            },
        };

        let mut encoded = serde_json::to_string(&resp)?;
        encoded.push('\n');
        writer.write_all(encoded.as_bytes()).await?;
        writer.flush().await?;
    }

    Ok(())
}

mod pid_monitor {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum WatchOutcome {
        Watching,
        AlreadyWatched,
        AlreadyExited,
        FallbackPolling,
    }

    #[cfg(target_os = "macos")]
    mod imp {
        use super::WatchOutcome;
        use anyhow::Result;
        use std::collections::HashSet;
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        use tokio::io::Interest;
        use tokio::io::unix::AsyncFd;

        pub struct PidMonitor {
            kq: AsyncFd<OwnedFd>,
            watched: HashSet<u32>,
            fallback_pids: HashSet<u32>,
        }

        impl PidMonitor {
            pub fn new() -> Result<Self> {
                let raw_fd = unsafe { libc::kqueue() };
                if raw_fd < 0 {
                    return Err(std::io::Error::last_os_error().into());
                }
                let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };
                // SAFETY: `owned` is a valid, open kqueue file descriptor owned solely by
                // this `AsyncFd` until `PidMonitor` is dropped.
                let kq = unsafe { AsyncFd::register_with_interest(owned, Interest::READABLE) }?;
                Ok(Self {
                    kq,
                    watched: HashSet::new(),
                    fallback_pids: HashSet::new(),
                })
            }

            pub fn watched_count(&self) -> usize {
                self.watched.len() + self.fallback_pids.len()
            }

            pub fn watch_pid(&mut self, pid: u32) -> WatchOutcome {
                if self.watched.contains(&pid) {
                    return WatchOutcome::AlreadyWatched;
                }
                if self.fallback_pids.contains(&pid) {
                    return WatchOutcome::FallbackPolling;
                }

                let mut kev: libc::kevent = unsafe { std::mem::zeroed() };
                kev.ident = pid as libc::uintptr_t;
                kev.filter = libc::EVFILT_PROC;
                kev.flags = libc::EV_ADD | libc::EV_ONESHOT;
                kev.fflags = libc::NOTE_EXIT;

                loop {
                    let rc = unsafe {
                        libc::kevent(
                            self.kq.get_ref().as_raw_fd(),
                            &kev,
                            1,
                            std::ptr::null_mut(),
                            0,
                            std::ptr::null(),
                        )
                    };
                    if rc == 0 {
                        self.watched.insert(pid);
                        return WatchOutcome::Watching;
                    }
                    let err = std::io::Error::last_os_error();
                    match err.raw_os_error() {
                        Some(code) if code == libc::EINTR => continue,
                        Some(code) if code == libc::ESRCH => return WatchOutcome::AlreadyExited,
                        Some(_) | None => {
                            self.fallback_pids.insert(pid);
                            return WatchOutcome::FallbackPolling;
                        }
                    }
                }
            }

            pub fn retain_pids(&mut self, desired: &HashSet<u32>) {
                self.fallback_pids.retain(|p| desired.contains(p));
                let stale: Vec<u32> = self
                    .watched
                    .iter()
                    .copied()
                    .filter(|p| !desired.contains(p))
                    .collect();
                for pid in stale {
                    self.watched.remove(&pid);
                    let mut kev: libc::kevent = unsafe { std::mem::zeroed() };
                    kev.ident = pid as libc::uintptr_t;
                    kev.filter = libc::EVFILT_PROC;
                    kev.flags = libc::EV_DELETE;
                    unsafe {
                        libc::kevent(
                            self.kq.get_ref().as_raw_fd(),
                            &kev,
                            1,
                            std::ptr::null_mut(),
                            0,
                            std::ptr::null(),
                        );
                    }
                }
            }

            pub async fn wait_for_exits(&mut self) -> Result<Vec<u32>> {
                if self.watched.is_empty() {
                    return std::future::pending().await;
                }

                loop {
                    let mut guard = self.kq.readable().await?;
                    let mut exited = Vec::new();

                    loop {
                        let mut events: [libc::kevent; 32] = unsafe { std::mem::zeroed() };
                        let zero_ts = libc::timespec {
                            tv_sec: 0,
                            tv_nsec: 0,
                        };
                        let n = loop {
                            let rc = unsafe {
                                libc::kevent(
                                    self.kq.get_ref().as_raw_fd(),
                                    std::ptr::null(),
                                    0,
                                    events.as_mut_ptr(),
                                    events.len() as libc::c_int,
                                    &zero_ts,
                                )
                            };
                            if rc < 0
                                && std::io::Error::last_os_error().raw_os_error()
                                    == Some(libc::EINTR)
                            {
                                continue;
                            }
                            break rc;
                        };

                        if n < 0 {
                            guard.clear_ready();
                            return Err(std::io::Error::last_os_error().into());
                        }
                        if n == 0 {
                            guard.clear_ready();
                            break;
                        }
                        for ev in &events[..(n as usize)] {
                            let pid = ev.ident as u32;
                            self.watched.remove(&pid);
                            exited.push(pid);
                        }
                    }

                    if !exited.is_empty() {
                        return Ok(exited);
                    }
                    if self.watched.is_empty() {
                        return std::future::pending().await;
                    }
                }
            }
        }
    }

    #[cfg(target_os = "linux")]
    mod imp {
        use super::WatchOutcome;
        use anyhow::Result;
        use std::collections::{HashMap, HashSet};
        use std::os::fd::{FromRawFd, OwnedFd};
        use std::task::Poll;
        use tokio::io::Interest;
        use tokio::io::unix::AsyncFd;

        pub struct PidMonitor {
            pidfds: HashMap<u32, AsyncFd<OwnedFd>>,
            fallback_pids: HashSet<u32>,
            pidfd_unsupported: bool,
        }

        impl PidMonitor {
            pub fn new() -> Result<Self> {
                Ok(Self {
                    pidfds: HashMap::new(),
                    fallback_pids: HashSet::new(),
                    pidfd_unsupported: false,
                })
            }

            pub fn watched_count(&self) -> usize {
                self.pidfds.len() + self.fallback_pids.len()
            }

            pub fn watch_pid(&mut self, pid: u32) -> WatchOutcome {
                if self.pidfds.contains_key(&pid) {
                    return WatchOutcome::AlreadyWatched;
                }
                if self.fallback_pids.contains(&pid) {
                    return WatchOutcome::FallbackPolling;
                }
                if self.pidfd_unsupported {
                    self.fallback_pids.insert(pid);
                    return WatchOutcome::FallbackPolling;
                }

                loop {
                    let flags: libc::c_uint = 0;
                    let fd =
                        unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::c_int, flags) };
                    if fd >= 0 {
                        let owned = unsafe { OwnedFd::from_raw_fd(fd as libc::c_int) };
                        // SAFETY: `owned` is a valid, open pidfd owned solely by this `AsyncFd`
                        // until removed from `self.pidfds` or `PidMonitor` is dropped.
                        match unsafe { AsyncFd::register_with_interest(owned, Interest::READABLE) }
                        {
                            Ok(async_fd) => {
                                self.pidfds.insert(pid, async_fd);
                                return WatchOutcome::Watching;
                            }
                            Err(_) => {
                                self.fallback_pids.insert(pid);
                                return WatchOutcome::FallbackPolling;
                            }
                        }
                    }

                    let err = std::io::Error::last_os_error();
                    match err.raw_os_error() {
                        Some(code) if code == libc::EINTR => continue,
                        Some(code) if code == libc::ESRCH => return WatchOutcome::AlreadyExited,
                        Some(code) if code == libc::ENOSYS => {
                            self.pidfd_unsupported = true;
                            self.fallback_pids.insert(pid);
                            return WatchOutcome::FallbackPolling;
                        }
                        Some(_) | None => {
                            self.fallback_pids.insert(pid);
                            return WatchOutcome::FallbackPolling;
                        }
                    }
                }
            }

            pub fn retain_pids(&mut self, desired: &HashSet<u32>) {
                self.pidfds.retain(|pid, _| desired.contains(pid));
                self.fallback_pids.retain(|pid| desired.contains(pid));
            }

            pub async fn wait_for_exits(&mut self) -> Result<Vec<u32>> {
                if self.pidfds.is_empty() {
                    return std::future::pending().await;
                }

                let exited = std::future::poll_fn(|cx| {
                    let mut ready_pids = Vec::new();
                    for (&pid, async_fd) in &self.pidfds {
                        match async_fd.poll_read_ready(cx) {
                            Poll::Ready(Ok(mut guard)) => {
                                guard.clear_ready();
                                ready_pids.push(pid);
                            }
                            Poll::Ready(Err(_)) => {
                                ready_pids.push(pid);
                            }
                            Poll::Pending => {}
                        }
                    }
                    if ready_pids.is_empty() {
                        Poll::Pending
                    } else {
                        Poll::Ready(ready_pids)
                    }
                })
                .await;

                for pid in &exited {
                    self.pidfds.remove(pid);
                }

                Ok(exited)
            }
        }
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    mod imp {
        use super::WatchOutcome;
        use anyhow::Result;
        use std::collections::HashSet;

        pub struct PidMonitor {
            fallback_pids: HashSet<u32>,
        }

        impl PidMonitor {
            pub fn new() -> Result<Self> {
                Ok(Self {
                    fallback_pids: HashSet::new(),
                })
            }

            pub fn watched_count(&self) -> usize {
                self.fallback_pids.len()
            }

            pub fn watch_pid(&mut self, pid: u32) -> WatchOutcome {
                if self.fallback_pids.insert(pid) {
                    WatchOutcome::FallbackPolling
                } else {
                    WatchOutcome::AlreadyWatched
                }
            }

            pub fn retain_pids(&mut self, desired: &HashSet<u32>) {
                self.fallback_pids.retain(|p| desired.contains(p));
            }

            pub async fn wait_for_exits(&mut self) -> Result<Vec<u32>> {
                std::future::pending().await
            }
        }
    }

    pub use imp::PidMonitor;
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;
    use zeroside_core::{
        Confidence, GcRoot, ResourceKind, RiskLevel, RootKind, RootStatus, new_id,
    };

    #[test]
    fn socket_path_validation_enforces_sun_path_limit() {
        let short = PathBuf::from("/tmp/zs.sock");
        assert!(validate_socket_path(&short).is_ok());

        let limit = max_socket_path_len();
        let exact_too_long = PathBuf::from(format!("/tmp/{}", "a".repeat(limit - 5)));
        let err = validate_socket_path(&exact_too_long).unwrap_err();
        assert!(err.to_string().contains("sun_path limit"));
        assert!(err.to_string().contains("--state-dir"));

        let just_fits = PathBuf::from(format!("/tmp/{}", "a".repeat(limit - 6)));
        assert!(validate_socket_path(&just_fits).is_ok());
    }

    #[test]
    fn pid_lockfile_enforces_mutual_exclusion_without_truncating_existing_pid() {
        let tmp = TempDir::new().unwrap();
        let pid_path = tmp.path().join("run/zerosided.pid");
        let sock_path = tmp.path().join("run/zerosided.sock");

        let mut guard = PidLockGuard::acquire(&pid_path, &sock_path).unwrap();
        assert_eq!(read_pid_from_file(&pid_path), Some(std::process::id()));
        assert!(is_pid_lock_held(&pid_path));

        // Second acquisition must fail with "already running" and preserve the lockfile PID.
        let err = match PidLockGuard::acquire(&pid_path, &sock_path) {
            Ok(_) => panic!("second lock acquisition should fail"),
            Err(err) => err,
        };
        assert!(err.to_string().contains("already running"));
        assert_eq!(read_pid_from_file(&pid_path), Some(std::process::id()));

        guard.cleanup_files();
        drop(guard);
        assert!(!pid_path.exists());
        assert!(!is_pid_lock_held(&pid_path));

        // Re-acquisition succeeds after release.
        let guard2 = PidLockGuard::acquire(&pid_path, &sock_path).unwrap();
        drop(guard2);
    }

    #[test]
    fn ipc_request_response_and_status_roundtrip_json() {
        let req = IpcRequest {
            id: "42".into(),
            method: "status".into(),
        };
        let encoded_req = serde_json::to_string(&req).unwrap();
        let decoded_req: IpcRequest = serde_json::from_str(&encoded_req).unwrap();
        assert_eq!(decoded_req.id, "42");
        assert_eq!(decoded_req.method, "status");

        let status = DaemonStatus {
            running: true,
            pid: Some(1234),
            started_at: Some(1_700_000_000),
            uptime_secs: Some(90),
            active_sessions: 2,
            watched_pids: 1,
            docker_events_connected: false,
            last_gc_at: Some(1_700_000_080),
            last_trash_prune_at: Some(1_700_000_000),
            socket_path: PathBuf::from("/tmp/zerosided.sock"),
            pid_path: PathBuf::from("/tmp/zerosided.pid"),
        };
        let resp = IpcResponse {
            id: "42".into(),
            ok: true,
            result: Some(serde_json::to_value(&status).unwrap()),
            error: None,
        };
        let encoded_resp = serde_json::to_string(&resp).unwrap();
        let decoded_resp: IpcResponse = serde_json::from_str(&encoded_resp).unwrap();
        assert!(decoded_resp.ok);
        let decoded_status: DaemonStatus =
            serde_json::from_value(decoded_resp.result.unwrap()).unwrap();
        assert_eq!(decoded_status.pid, Some(1234));
        assert_eq!(decoded_status.active_sessions, 2);
        assert_eq!(decoded_status.watched_pids, 1);
    }

    #[tokio::test]
    async fn daemon_ipc_loop_handles_ping_status_reconcile_and_shutdown() {
        let tmp = TempDir::new().unwrap();
        let state_dir = tmp.path().join("zs");
        std::fs::create_dir_all(&state_dir).unwrap();
        let cfg = ZerosideConfig::resolve(Some(state_dir.clone())).unwrap();
        let db_path = cfg.ledger_path();
        let trash_dir = cfg.trash_dir();

        // Seed an ended session with an AutoClean temp file and a PromptReview High-risk file.
        let ledger = Ledger::open(&db_path).unwrap();
        let now = now_unix_secs();
        let ended_sess = new_id();
        ledger
            .upsert_root(&GcRoot {
                id: ended_sess.clone(),
                kind: RootKind::Session,
                agent_type: Some("codex".into()),
                root_pid: None,
                repo_root: None,
                worktree_path: None,
                prefix_dir: None,
                status: RootStatus::Ended,
                created_at: now - 100,
                last_seen_at: now - 100,
                ended_at: Some(now - 90),
            })
            .unwrap();

        let auto_clean_file = tmp.path().join("auto-clean.tmp");
        let prompt_review_file = tmp.path().join("prompt-review.tmp");
        std::fs::write(&auto_clean_file, "ephemeral").unwrap();
        std::fs::write(&prompt_review_file, "keep-for-review").unwrap();

        let auto_id = ledger
            .upsert_resource(&ResourceRecord {
                id: new_id(),
                provider: "temp".into(),
                kind: ResourceKind::FsEntry,
                target_key: auto_clean_file.to_string_lossy().into_owned(),
                display_name: "auto-clean.tmp".into(),
                trigger_cmd: None,
                confidence: Confidence::Exact,
                risk_level: RiskLevel::Low,
                state: ResourceState::Active,
                memory_bytes: 0,
                disk_bytes: 9,
                rollback_recipe: serde_json::json!({ "entity": "temp_file", "path": auto_clean_file }),
                created_at: now - 100,
                updated_at: now - 100,
            })
            .unwrap();
        let review_id = ledger
            .upsert_resource(&ResourceRecord {
                id: new_id(),
                provider: "temp".into(),
                kind: ResourceKind::FsEntry,
                target_key: prompt_review_file.to_string_lossy().into_owned(),
                display_name: "prompt-review.tmp".into(),
                trigger_cmd: None,
                confidence: Confidence::Exact,
                risk_level: RiskLevel::High,
                state: ResourceState::Active,
                memory_bytes: 0,
                disk_bytes: 15,
                rollback_recipe: serde_json::json!({ "entity": "temp_file", "path": prompt_review_file }),
                created_at: now - 100,
                updated_at: now - 100,
            })
            .unwrap();
        drop(ledger);

        let cfg_clone = cfg.clone();
        let local = tokio::task::LocalSet::new();
        local
            .run_until(async move {
                let daemon_handle = tokio::task::spawn_local(async move {
                    run_daemon(&cfg_clone, &db_path, &trash_dir, 200, true).await
                });

                // Wait for socket readiness.
                let mut ready = false;
                for _ in 0..40 {
                    if let Ok(resp) = send_ipc_request(&cfg.socket_path(), "ping").await
                        && resp.ok
                    {
                        ready = true;
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                assert!(ready, "daemon socket did not become ready");

                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let mode = std::fs::metadata(cfg.socket_path())
                        .unwrap()
                        .permissions()
                        .mode()
                        & 0o777;
                    assert_eq!(mode, 0o600, "daemon socket must have 0600 permissions");
                }

                let status = query_daemon_status(&cfg).await;
                assert!(status.running);
                assert_eq!(status.pid, Some(std::process::id()));
                assert!(!status.docker_events_connected);

                let reconcile_resp = send_ipc_request(&cfg.socket_path(), "reconcile_now")
                    .await
                    .unwrap();
                assert!(reconcile_resp.ok);

                // Verify policy-safe GC cleaned Exact+Low via SoftTrash, and left Exact+High untouched.
                assert!(!auto_clean_file.exists());
                assert!(prompt_review_file.exists());

                let ledger = Ledger::open(&cfg.ledger_path()).unwrap();
                assert_eq!(
                    ledger.get_resource(&auto_id).unwrap().unwrap().state,
                    ResourceState::Quarantined
                );
                assert_eq!(
                    ledger.get_resource(&review_id).unwrap().unwrap().state,
                    ResourceState::Active
                );
                drop(ledger);

                let unknown_resp = send_ipc_request(&cfg.socket_path(), "nonexistent")
                    .await
                    .unwrap();
                assert!(!unknown_resp.ok);

                let shutdown_resp = send_ipc_request(&cfg.socket_path(), "shutdown")
                    .await
                    .unwrap();
                assert!(shutdown_resp.ok);

                daemon_handle
                    .await
                    .unwrap()
                    .expect("daemon run loop should exit cleanly");
                assert!(!cfg.socket_path().exists());
                assert!(!cfg.pid_path().exists());
            })
            .await;
    }

    #[tokio::test]
    async fn pid_monitor_observes_child_process_exit() {
        let mut child = std::process::Command::new("sh")
            .args(["-c", "sleep 0.1"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let pid = child.id();

        let mut monitor = pid_monitor::PidMonitor::new().unwrap();
        match monitor.watch_pid(pid) {
            pid_monitor::WatchOutcome::Watching => {
                let exited = tokio::time::timeout(Duration::from_secs(3), monitor.wait_for_exits())
                    .await
                    .expect("pid monitor timed out waiting for child exit")
                    .unwrap();
                assert!(exited.contains(&pid));
                assert_eq!(monitor.watched_count(), 0);
            }
            pid_monitor::WatchOutcome::AlreadyExited => {}
            pid_monitor::WatchOutcome::FallbackPolling => {}
            pid_monitor::WatchOutcome::AlreadyWatched => unreachable!(),
        }

        let _ = child.wait();
    }
}
