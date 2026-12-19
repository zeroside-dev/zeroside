use crate::{CleanupContext, ResourceProvider, ScanContext, Snapshot};
use anyhow::{Result, bail};
use async_trait::async_trait;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Duration;
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};
use zeroside_ast::CommandIntent;
use zeroside_core::{
    Attribution, CleanupAction, CleanupMode, CleanupReceipt, Confidence, DiscoveredResource,
    INTERNAL_ENV_KEY, ReceiptStatus, ResourceKind, ResourceRecord, RiskLevel, SESSION_ENV_KEY,
    Scope, new_id, now_unix_secs,
};

const DEFAULT_GRACE_MS: u64 = 3_000;

#[derive(Debug, Clone)]
pub struct LinkedProcess {
    pub pid: u32,
    pub start_time: u64,
    pub name: String,
    pub ports: Vec<u16>,
    pub memory_bytes: u64,
}

pub struct ProcessProvider;

impl ProcessProvider {
    pub fn new() -> Self {
        Self
    }
}

impl Default for ProcessProvider {
    fn default() -> Self {
        Self::new()
    }
}

/// Reusable snapshot of live processes and their CWDs so callers inspecting multiple directories
/// only query the OS process table once.
pub struct ProcessCwdSnapshot {
    entries: Vec<(PathBuf, LinkedProcess)>,
}

/// Refreshes the OS process table, retrying briefly if macOS `proc_listallpids`
/// races with concurrent process spawns and returns an empty process map.
pub(crate) fn refresh_processes_with_retry(sys: &mut System, refresh: ProcessRefreshKind) {
    const MAX_ATTEMPTS: u64 = 6;
    for attempt in 0..MAX_ATTEMPTS {
        sys.refresh_processes_specifics(ProcessesToUpdate::All, true, refresh);
        if !sys.processes().is_empty() {
            return;
        }
        if attempt + 1 < MAX_ATTEMPTS {
            std::thread::sleep(Duration::from_millis(10 * (attempt + 1)));
        }
    }
}

impl ProcessCwdSnapshot {
    pub fn capture() -> Result<Self> {
        let mut sys = System::new()?;
        let refresh = ProcessRefreshKind::nothing()
            .with_cwd(UpdateKind::Always)
            .with_memory();
        refresh_processes_with_retry(&mut sys, refresh);

        let ports_by_pid = collect_ports_by_pid();
        let protected = collect_ancestor_pids(&sys, std::process::id());
        let mut entries = Vec::new();

        for (pid, proc_) in sys.processes() {
            let pid_u32 = pid.as_u32();
            if pid_u32 <= 1 || protected.contains(&pid_u32) {
                continue;
            }
            let Some(cwd) = proc_.cwd() else {
                continue;
            };
            let canonical_cwd = cwd.canonicalize().unwrap_or_else(|_| cwd.to_path_buf());
            entries.push((
                canonical_cwd,
                LinkedProcess {
                    pid: pid_u32,
                    start_time: proc_.start_time(),
                    name: proc_.name().to_string_lossy().into_owned(),
                    ports: ports_by_pid.get(&pid_u32).cloned().unwrap_or_default(),
                    memory_bytes: proc_.memory(),
                },
            ));
        }

        Ok(Self { entries })
    }

    pub fn under_dir(&self, dir: &Path) -> Vec<LinkedProcess> {
        let canonical_dir = dir.canonicalize().unwrap_or_else(|_| dir.to_path_buf());
        self.entries
            .iter()
            .filter(|(cwd, _)| cwd.starts_with(&canonical_dir))
            .map(|(_, p)| p.clone())
            .collect()
    }
}

/// Finds live host processes whose current working directory is inside `dir` (recursively).
pub fn find_processes_under_dir(dir: &Path) -> Result<Vec<LinkedProcess>> {
    Ok(ProcessCwdSnapshot::capture()?.under_dir(dir))
}

/// Gracefully terminates a process (`SIGTERM` -> poll -> `SIGKILL`), guarding against PID reuse
/// by verifying `start_time` before signaling.
///
/// Returns `Ok(true)` if the process was terminated (or was already dead).
pub async fn terminate_process(
    pid: u32,
    expected_start_time: Option<u64>,
    grace_ms: u64,
) -> Result<bool> {
    if pid <= 1 || pid == std::process::id() {
        bail!("refusing to signal protected pid {pid}");
    }

    if !verify_pid_alive_and_matching(pid, expected_start_time)? {
        return Ok(true);
    }

    #[cfg(unix)]
    {
        send_unix_signal(pid, libc::SIGTERM)?;
        let deadline = tokio::time::Instant::now() + Duration::from_millis(grace_ms);
        while tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(100)).await;
            if !verify_pid_alive_and_matching(pid, expected_start_time)? {
                return Ok(true);
            }
        }

        // Escalate to SIGKILL only after re-verifying start_time.
        if verify_pid_alive_and_matching(pid, expected_start_time)? {
            send_unix_signal(pid, libc::SIGKILL)?;
            let kill_deadline = tokio::time::Instant::now() + Duration::from_millis(1_000);
            while tokio::time::Instant::now() < kill_deadline {
                tokio::time::sleep(Duration::from_millis(50)).await;
                if !verify_pid_alive_and_matching(pid, expected_start_time)? {
                    return Ok(true);
                }
            }
            bail!("process {pid} remained alive after SIGKILL");
        }
        Ok(true)
    }

    #[cfg(not(unix))]
    {
        let _ = grace_ms;
        bail!("process termination is currently implemented for Unix platforms only")
    }
}

fn verify_pid_alive_and_matching(pid: u32, expected_start_time: Option<u64>) -> Result<bool> {
    let mut sys = System::new()?;
    let target = Pid::from_u32(pid);
    sys.refresh_processes_specifics(
        ProcessesToUpdate::Some(&[target]),
        true,
        ProcessRefreshKind::nothing(),
    );
    let Some(proc_) = sys.process(target) else {
        return Ok(false);
    };
    if let Some(expected) = expected_start_time
        && proc_.start_time() != expected
    {
        bail!(
            "pid {pid} was reused by a different process (expected start_time={expected}, actual={}); refusing to signal",
            proc_.start_time()
        );
    }
    Ok(true)
}

#[cfg(unix)]
fn send_unix_signal(pid: u32, sig: libc::c_int) -> Result<()> {
    // SAFETY: `libc::kill` with a validated pid > 1 and standard POSIX signal.
    let rc = unsafe { libc::kill(pid as libc::pid_t, sig) };
    if rc == 0 {
        return Ok(());
    }
    let err = std::io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::ESRCH) {
        return Ok(());
    }
    bail!("failed to send signal {sig} to pid {pid}: {err}");
}

#[async_trait]
impl ResourceProvider for ProcessProvider {
    fn id(&self) -> &'static str {
        "process"
    }

    async fn scan_orphans(&self, ctx: &ScanContext) -> Result<Vec<DiscoveredResource>> {
        let mut sys = System::new()?;
        let refresh = ProcessRefreshKind::nothing()
            .with_cmd(UpdateKind::Always)
            .with_cwd(UpdateKind::Always)
            .with_environ(UpdateKind::Always)
            .with_memory()
            .with_cpu();
        refresh_processes_with_retry(&mut sys, refresh);

        let ports_by_pid = collect_ports_by_pid();
        let protected_pids = collect_ancestor_pids(&sys, std::process::id());
        let stale_worktrees: Vec<PathBuf> = ctx
            .stale_worktrees
            .iter()
            .map(|p| p.canonicalize().unwrap_or_else(|_| p.clone()))
            .collect();

        let mut discovered = Vec::new();

        for (pid, proc_) in sys.processes() {
            let pid_u32 = pid.as_u32();
            if pid_u32 <= 1 || protected_pids.contains(&pid_u32) {
                continue;
            }

            let envs: Vec<String> = proc_
                .environ()
                .iter()
                .map(|e| e.to_string_lossy().into_owned())
                .collect();

            if envs
                .iter()
                .any(|e| e.starts_with(&format!("{INTERNAL_ENV_KEY}=")))
            {
                continue;
            }

            let tagged_session = envs.iter().find_map(|e| {
                e.strip_prefix(&format!("{SESSION_ENV_KEY}="))
                    .map(str::to_string)
            });

            let cmdline = proc_
                .cmd()
                .iter()
                .map(|s| s.to_string_lossy())
                .collect::<Vec<_>>()
                .join(" ");
            let name = proc_.name().to_string_lossy().into_owned();
            let ppid = proc_.parent().map(|p| p.as_u32()).unwrap_or(0);
            let ports = ports_by_pid.get(&pid_u32).cloned().unwrap_or_default();
            let cwd = proc_.cwd().map(Path::to_path_buf);
            let start_time = proc_.start_time();
            let mem = proc_.memory();

            let build_item = |confidence: Confidence,
                              risk_level: RiskLevel,
                              attribution: Attribution,
                              session_id: Option<String>,
                              reason: String| {
                DiscoveredResource {
                    provider: self.id().into(),
                    kind: ResourceKind::Process,
                    target_key: format!("pid:{pid_u32}:{start_time}"),
                    display_name: format_proc_display(&name, pid_u32, &ports),
                    trigger_cmd: non_empty(cmdline.clone()),
                    confidence,
                    risk_level,
                    attribution,
                    session_id,
                    memory_bytes: mem,
                    disk_bytes: 0,
                    reason,
                    rollback_recipe: serde_json::json!({
                        "pid": pid_u32,
                        "start_time": start_time,
                        "ports": ports,
                        "cwd": cwd,
                        "grace_ms": DEFAULT_GRACE_MS,
                    }),
                }
            };

            // 1. Exact: process carries ZEROSIDE_SESSION_ID for an ended/unknown session.
            if let Some(session_id) = tagged_session {
                if !ctx.active_session_ids.contains(&session_id) {
                    discovered.push(build_item(
                        Confidence::Exact,
                        RiskLevel::Low,
                        Attribution::EnvCookie,
                        Some(session_id),
                        "process tagged by ended zeroside session".into(),
                    ));
                }
                continue;
            }

            // 2. High: process CWD sits inside a stale/merged/prunable git worktree.
            if let Some(ref proc_cwd) = cwd {
                let canonical_cwd = proc_cwd
                    .canonicalize()
                    .unwrap_or_else(|_| proc_cwd.clone());
                if let Some(wt) = stale_worktrees
                    .iter()
                    .find(|wt| canonical_cwd.starts_with(wt))
                {
                    discovered.push(build_item(
                        Confidence::High,
                        RiskLevel::Low,
                        Attribution::CwdMatch,
                        None,
                        format!("process running inside stale worktree {}", wt.display()),
                    ));
                    continue;
                }

                // 3. High: CWD directory was deleted while process still squats ports or acts as dev tool.
                if !proc_cwd.exists()
                    && (!ports.is_empty()
                        || looks_like_dev_server(&name, &cmdline)
                        || looks_like_mcp_server(&name, &cmdline))
                {
                    discovered.push(build_item(
                        Confidence::High,
                        RiskLevel::Low,
                        Attribution::CwdMatch,
                        None,
                        format!("process CWD no longer exists ({})", proc_cwd.display()),
                    ));
                    continue;
                }
            }

            // 4. Heuristics (reparented to PID 1).
            if ppid != 1 {
                continue;
            }

            if looks_like_mcp_server(&name, &cmdline) {
                discovered.push(build_item(
                    Confidence::Heuristic,
                    RiskLevel::Low,
                    Attribution::Heuristic,
                    None,
                    "suspected zombie MCP server reparented to PID 1".into(),
                ));
            } else if looks_like_headless_browser(&name, &cmdline) {
                discovered.push(build_item(
                    Confidence::Heuristic,
                    RiskLevel::Low,
                    Attribution::Heuristic,
                    None,
                    "orphaned headless browser process reparented to PID 1".into(),
                ));
            } else if !ports.is_empty() && looks_like_dev_server(&name, &cmdline) {
                discovered.push(build_item(
                    Confidence::Heuristic,
                    RiskLevel::Low,
                    Attribution::Heuristic,
                    None,
                    "orphaned dev server holding listening port(s)".into(),
                ));
            }
        }

        Ok(discovered)
    }

    async fn snapshot(&self, _scope: &Scope, _intent: &CommandIntent) -> Result<Option<Snapshot>> {
        Ok(None)
    }

    async fn diff(&self, _before: &Snapshot, _after: &Snapshot) -> Result<Vec<DiscoveredResource>> {
        Ok(Vec::new())
    }

    async fn cleanup(
        &self,
        res: &ResourceRecord,
        mode: CleanupMode,
        _ctx: &CleanupContext,
    ) -> Result<CleanupReceipt> {
        let pid = res
            .rollback_recipe
            .get("pid")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| anyhow::anyhow!("process rollback_recipe missing `pid`"))?
            as u32;
        let start_time = res
            .rollback_recipe
            .get("start_time")
            .and_then(|v| v.as_u64());
        let grace_ms = res
            .rollback_recipe
            .get("grace_ms")
            .and_then(|v| v.as_u64())
            .unwrap_or(DEFAULT_GRACE_MS);

        if mode == CleanupMode::DryRun {
            return Ok(CleanupReceipt {
                id: new_id(),
                resource_id: res.id.clone(),
                action: CleanupAction::Kill,
                trash_path: None,
                undo_recipe: None,
                status: ReceiptStatus::DryRun,
                error_message: None,
                executed_at: now_unix_secs(),
            });
        }

        let (status, error_message) = match terminate_process(pid, start_time, grace_ms).await {
            Ok(_) => (ReceiptStatus::Success, None),
            Err(err) => (ReceiptStatus::Failed, Some(err.to_string())),
        };

        Ok(CleanupReceipt {
            id: new_id(),
            resource_id: res.id.clone(),
            action: CleanupAction::Kill,
            trash_path: None,
            undo_recipe: None,
            status,
            error_message,
            executed_at: now_unix_secs(),
        })
    }
}

fn collect_ports_by_pid() -> HashMap<u32, Vec<u16>> {
    let mut ports_by_pid: HashMap<u32, Vec<u16>> = HashMap::new();
    if let Ok(all_listeners) = listeners::get_all() {
        for l in all_listeners {
            ports_by_pid
                .entry(l.process.pid)
                .or_default()
                .push(l.socket.port());
        }
    }
    for ports in ports_by_pid.values_mut() {
        ports.sort_unstable();
        ports.dedup();
    }
    ports_by_pid
}

fn collect_ancestor_pids(sys: &System, start_pid: u32) -> HashSet<u32> {
    let mut set = HashSet::new();
    let mut cursor = Some(start_pid);
    while let Some(pid) = cursor {
        if !set.insert(pid) || pid <= 1 {
            break;
        }
        cursor = sys
            .process(Pid::from_u32(pid))
            .and_then(|p| p.parent())
            .map(|p| p.as_u32());
    }
    set
}

fn looks_like_mcp_server(name: &str, cmdline: &str) -> bool {
    let lower = cmdline.to_ascii_lowercase();
    if lower.contains("zeroside") {
        return false;
    }
    lower.contains("mcp-server")
        || lower.contains("mcp_server")
        || lower.contains("@modelcontextprotocol/")
        || lower.contains("fastmcp")
        || (lower.contains("mcp")
            && matches!(
                name,
                "node" | "nodejs" | "python" | "python3" | "uvx" | "npx" | "bun" | "deno"
            ))
}

fn looks_like_headless_browser(name: &str, cmdline: &str) -> bool {
    let lower = cmdline.to_ascii_lowercase();
    let lower_name = name.to_ascii_lowercase();
    lower.contains("ms-playwright")
        || lower.contains("chrome-headless-shell")
        || lower_name.contains("headless_shell")
        || (lower.contains("--headless") && lower.contains("--remote-debugging-port"))
}

fn looks_like_dev_server(name: &str, cmdline: &str) -> bool {
    let lower = cmdline.to_ascii_lowercase();
    const PATTERNS: &[&str] = &[
        "vite",
        "next-server",
        "next dev",
        "webpack-dev-server",
        "turbopack",
        "uvicorn",
        "gunicorn",
        "flask run",
        "cargo-watch",
        "nodemon",
        "tsx watch",
        "astro dev",
        "nuxt dev",
        "svelte-kit",
        "storybook",
        "esbuild --serve",
        "parcel",
    ];
    if PATTERNS.iter().any(|p| lower.contains(p)) {
        return true;
    }
    matches!(name, "vite" | "uvicorn" | "next-server" | "nodemon")
}

fn format_proc_display(name: &str, pid: u32, ports: &[u16]) -> String {
    if ports.is_empty() {
        format!("{name} (pid {pid})")
    } else {
        let port_list = ports
            .iter()
            .map(|p| format!(":{p}"))
            .collect::<Vec<_>>()
            .join(",");
        format!("{name} (pid {pid}, {port_list})")
    }
}

fn non_empty(s: String) -> Option<String> {
    if s.trim().is_empty() { None } else { Some(s) }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::process::Command;
    use tempfile::TempDir;

    struct ChildGuard(std::process::Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    #[test]
    #[ignore = "helper subprocess invoked by detects_and_gracefully_terminates_env_tagged_process"]
    fn sleep_helper_subprocess() {
        if std::env::var_os("ZEROSIDE_TEST_HELPER").is_some() {
            std::thread::sleep(Duration::from_secs(30));
        }
    }

    #[tokio::test]
    async fn detects_and_gracefully_terminates_env_tagged_process() {
        let fake_session = format!("test-sess-{}", new_id());
        // Spawn our own unsigned Rust test binary rather than `/bin/sleep`, because macOS SIP
        // strips `KERN_PROCARGS2` environment visibility on Apple system binaries.
        let exe = std::env::current_exe().expect("current_exe");
        let mut guard = ChildGuard(
            Command::new(exe)
                .args([
                    "--exact",
                    "process::tests::sleep_helper_subprocess",
                    "--ignored",
                ])
                .env("ZEROSIDE_TEST_HELPER", "1")
                .env(SESSION_ENV_KEY, &fake_session)
                .spawn()
                .expect("spawn helper subprocess"),
        );
        let child_pid = guard.0.id();

        // Brief pause to ensure `execve` has populated the process environment table.
        tokio::time::sleep(Duration::from_millis(100)).await;

        let provider = ProcessProvider::new();
        let findings = provider
            .scan_orphans(&ScanContext::default())
            .await
            .expect("scan_orphans");

        let found = findings
            .iter()
            .find(|f| f.session_id.as_deref() == Some(fake_session.as_str()))
            .expect("should detect env-tagged orphan process");
        assert_eq!(found.confidence, Confidence::Exact);
        assert_eq!(found.attribution, Attribution::EnvCookie);

        // Build ResourceRecord and test DryRun vs Force cleanup.
        let tmp = TempDir::new().unwrap();
        let cleanup_ctx = CleanupContext::new(tmp.path().join("trash"));
        let record = ResourceRecord {
            id: new_id(),
            provider: found.provider.clone(),
            kind: found.kind,
            target_key: found.target_key.clone(),
            display_name: found.display_name.clone(),
            trigger_cmd: found.trigger_cmd.clone(),
            confidence: found.confidence,
            risk_level: found.risk_level,
            state: zeroside_core::ResourceState::Active,
            memory_bytes: found.memory_bytes,
            disk_bytes: 0,
            rollback_recipe: found.rollback_recipe.clone(),
            created_at: now_unix_secs(),
            updated_at: now_unix_secs(),
        };

        let dry = provider
            .cleanup(&record, CleanupMode::DryRun, &cleanup_ctx)
            .await
            .unwrap();
        assert_eq!(dry.status, ReceiptStatus::DryRun);
        assert!(guard.0.try_wait().unwrap().is_none(), "dry run must not kill");

        // Mismatched start_time guard must refuse to kill.
        let mut wrong_record = record.clone();
        wrong_record.rollback_recipe["start_time"] = serde_json::json!(1u64);
        let refused = provider
            .cleanup(&wrong_record, CleanupMode::Force, &cleanup_ctx)
            .await
            .unwrap();
        assert_eq!(refused.status, ReceiptStatus::Failed);
        assert!(
            refused
                .error_message
                .as_deref()
                .unwrap_or("")
                .contains("reused")
        );
        assert!(guard.0.try_wait().unwrap().is_none());

        // Real cleanup terminates the child cleanly.
        let killed = provider
            .cleanup(&record, CleanupMode::Force, &cleanup_ctx)
            .await
            .unwrap();
        assert_eq!(killed.status, ReceiptStatus::Success);
        let status = guard.0.wait().unwrap();
        assert!(!status.success());
        assert_eq!(child_pid, guard.0.id());
    }
}
