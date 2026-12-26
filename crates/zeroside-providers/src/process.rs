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
            if pid_u32 <= 1
                || protected.contains(&pid_u32)
                || is_zombie_or_dead_status(proc_.status())
            {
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
    if pid <= 1 || pid == std::process::id() || i32::try_from(pid).is_err() {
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

fn is_zombie_or_dead_status(status: sysinfo::ProcessStatus) -> bool {
    matches!(
        status,
        sysinfo::ProcessStatus::Zombie | sysinfo::ProcessStatus::Dead
    )
}

fn is_pid_zombie_or_dead(pid: u32) -> bool {
    #[cfg(target_os = "linux")]
    if let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat"))
        && let Some(state) = parse_proc_stat_state(&stat)
    {
        return matches!(state, 'Z' | 'X' | 'x');
    }

    #[cfg(target_os = "macos")]
    if let Ok(pid_i32) = libc::c_int::try_from(pid)
        && pid_i32 > 0
    {
        // SAFETY: `info` is zero-initialized `libc::proc_bsdinfo` passed with its exact byte size.
        unsafe {
            let mut info = std::mem::zeroed::<libc::proc_bsdinfo>();
            let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
            let rc = libc::proc_pidinfo(
                pid_i32,
                libc::PROC_PIDTBSDINFO,
                1,
                (&mut info as *mut libc::proc_bsdinfo).cast::<libc::c_void>(),
                size,
            );
            if rc == size {
                return info.pbi_status == libc::SZOMB;
            }
        }
    }

    let Ok(mut sys) = System::new() else {
        return false;
    };
    let target = Pid::from_u32(pid);
    sys.refresh_processes_specifics(
        ProcessesToUpdate::Some(&[target]),
        true,
        ProcessRefreshKind::nothing(),
    );
    sys.process(target)
        .is_some_and(|p| is_zombie_or_dead_status(p.status()))
}

fn verify_pid_alive_and_matching(pid: u32, expected_start_time: Option<u64>) -> Result<bool> {
    #[cfg(target_os = "linux")]
    if let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat"))
        && parse_proc_stat_state(&stat).is_some_and(|s| matches!(s, 'Z' | 'X' | 'x'))
    {
        return Ok(false);
    }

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
    if is_zombie_or_dead_status(proc_.status()) {
        return Ok(false);
    }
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

/// Returns the process start time (Unix epoch seconds) for `pid` if the process exists
/// and its start time can be inspected.
pub fn get_pid_start_time(pid: u32) -> Option<u64> {
    if pid == 0 || i32::try_from(pid).is_err() {
        return None;
    }

    #[cfg(target_os = "linux")]
    if let Some(st) = linux_proc_start_time(pid) {
        return Some(st);
    }

    sysinfo_pid_start_time(pid)
}

/// Returns `true` if `pid` is currently alive and (when `expected_start_time` is `Some`)
/// has not been recycled by the OS to a different process.
pub fn is_pid_alive_with_start(pid: u32, expected_start_time: Option<u64>) -> bool {
    if pid == 0 || i32::try_from(pid).is_err() {
        return false;
    }
    if !is_pid_alive_os(pid) {
        return false;
    }
    if let Some(expected) = expected_start_time {
        return match get_pid_start_time(pid) {
            Some(actual) => actual == expected,
            None => is_pid_alive_os(pid),
        };
    }
    true
}

fn is_pid_alive_os(pid: u32) -> bool {
    #[cfg(unix)]
    {
        let Ok(pid_t) = libc::pid_t::try_from(pid) else {
            return false;
        };
        if pid_t <= 0 {
            return false;
        }
        // SAFETY: `libc::kill(..., 0)` with positive `pid_t` probes process existence without sending a signal.
        let rc = unsafe { libc::kill(pid_t, 0) };
        if rc == 0 {
            return !is_pid_zombie_or_dead(pid);
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EPERM) {
            return !is_pid_zombie_or_dead(pid);
        }
        false
    }
    #[cfg(not(unix))]
    {
        sysinfo_pid_start_time(pid).is_some()
    }
}

fn sysinfo_pid_start_time(pid: u32) -> Option<u64> {
    let mut sys = System::new().ok()?;
    let target = Pid::from_u32(pid);
    sys.refresh_processes_specifics(
        ProcessesToUpdate::Some(&[target]),
        true,
        ProcessRefreshKind::nothing(),
    );
    sys.process(target).map(|p| p.start_time())
}

#[cfg(target_os = "linux")]
fn linux_proc_start_time(pid: u32) -> Option<u64> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let ticks = parse_proc_stat_start_time(&stat)?;
    let proc_stat = std::fs::read_to_string("/proc/stat").ok()?;
    let btime = parse_proc_stat_btime(&proc_stat)?;
    // SAFETY: `sysconf(_SC_CLK_TCK)` is thread-safe and takes no pointers.
    let clk_tck = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    if clk_tck <= 0 {
        return None;
    }
    Some(btime.saturating_add(ticks / (clk_tck as u64)))
}

/// Parses field 3 (`state` character, e.g. `'R'`, `'S'`, `'Z'`) from `/proc/<pid>/stat`,
/// safely handling process `comm` names that contain spaces or parentheses.
pub fn parse_proc_stat_state(stat_contents: &str) -> Option<char> {
    let close_paren = stat_contents.rfind(')')?;
    let after = stat_contents.get(close_paren + 1..)?.trim_start();
    after.chars().next()
}

/// Parses field 22 (`starttime` in clock ticks since boot) from `/proc/<pid>/stat`,
/// safely handling process `comm` names that contain spaces or parentheses.
pub fn parse_proc_stat_start_time(stat_contents: &str) -> Option<u64> {
    let close_paren = stat_contents.rfind(')')?;
    let after = stat_contents.get(close_paren + 1..)?.trim_start();
    // Field 3 (`state`) is index 0 after `(comm)`, so field 22 (`starttime`) is index 19.
    after.split_whitespace().nth(19)?.parse::<u64>().ok()
}

/// Parses the `btime` (boot time in Unix epoch seconds) line from `/proc/stat`.
pub fn parse_proc_stat_btime(proc_stat_contents: &str) -> Option<u64> {
    for line in proc_stat_contents.lines() {
        if let Some(rest) = line.strip_prefix("btime ") {
            return rest.trim().parse::<u64>().ok();
        }
    }
    None
}

#[cfg(unix)]
fn send_unix_signal(pid: u32, sig: libc::c_int) -> Result<()> {
    let Ok(pid_t) = libc::pid_t::try_from(pid) else {
        bail!("invalid pid {pid}");
    };
    if pid_t <= 1 {
        bail!("refusing to signal protected pid {pid}");
    }
    // SAFETY: `libc::kill` with a validated `pid_t > 1` and standard POSIX signal.
    let rc = unsafe { libc::kill(pid_t, sig) };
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
            .with_exe(UpdateKind::Always)
            .with_cwd(UpdateKind::Always)
            .with_environ(UpdateKind::Always)
            .with_memory()
            .with_cpu();
        refresh_processes_with_retry(&mut sys, refresh);

        let ports_by_pid = collect_ports_by_pid();
        let live_agents = LiveAgentProcessIndex::from_system(
            &sys,
            &ctx.active_root_pids,
            &ctx.active_session_ids,
        );
        let protected_pids = live_agents.protected_pids;
        let live_session_ids = live_agents.live_session_ids;
        let active_worktrees = crate::worktree::collect_active_worktree_roots_from_slices(
            &ctx.active_worktrees,
            &live_agents.agent_cwds,
        );
        let protected_worktrees: Vec<PathBuf> = ctx
            .protected_worktrees
            .iter()
            .map(|p| crate::worktree::canonicalize_lossy(p))
            .collect();
        let stale_worktrees: Vec<PathBuf> = ctx
            .stale_worktrees
            .iter()
            .map(|p| crate::worktree::canonicalize_lossy(p))
            .filter(|wt| !crate::worktree::is_worktree_in_active_use(wt, &active_worktrees))
            .collect();

        let mut discovered = Vec::new();

        for (pid, proc_) in sys.processes() {
            let pid_u32 = pid.as_u32();
            if pid_u32 <= 1
                || protected_pids.contains(&pid_u32)
                || is_zombie_or_dead_status(proc_.status())
            {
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
            let canonical_cwd = cwd.as_ref().map(|p| crate::worktree::canonicalize_lossy(p));
            let in_active_wt = canonical_cwd.as_deref().is_some_and(|cc| {
                crate::worktree::is_path_in_active_worktree(cc, &active_worktrees)
            });
            let protected_wt = canonical_cwd.as_ref().and_then(|cc| {
                protected_worktrees
                    .iter()
                    .find(|wt| cc.starts_with(wt))
                    .map(PathBuf::as_path)
            });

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
                if !live_session_ids.contains(&session_id) {
                    let risk = if protected_wt.is_some() || in_active_wt {
                        RiskLevel::High
                    } else {
                        RiskLevel::Low
                    };
                    discovered.push(build_item(
                        Confidence::Exact,
                        risk,
                        Attribution::EnvCookie,
                        Some(session_id),
                        if let Some(wt) = protected_wt {
                            format!(
                                "process tagged by ended zeroside session inside protected worktree {}",
                                wt.display()
                            )
                        } else if in_active_wt {
                            "process tagged by ended zeroside session inside active worktree".into()
                        } else {
                            "process tagged by ended zeroside session".into()
                        },
                    ));
                }
                continue;
            }

            // 1b. Exact (Linux): process runs inside a `zeroside-<session_id>.scope` cgroup.
            #[cfg(target_os = "linux")]
            if let Ok(cgroup_contents) = std::fs::read_to_string(format!("/proc/{pid_u32}/cgroup"))
                && let Some(session_id) = extract_zeroside_session_from_cgroup(&cgroup_contents)
            {
                if !live_session_ids.contains(&session_id) {
                    let risk = if protected_wt.is_some() || in_active_wt {
                        RiskLevel::High
                    } else {
                        RiskLevel::Low
                    };
                    discovered.push(build_item(
                        Confidence::Exact,
                        risk,
                        Attribution::Cgroup,
                        Some(session_id),
                        if let Some(wt) = protected_wt {
                            format!(
                                "process attributed via ended zeroside cgroup scope inside protected worktree {}",
                                wt.display()
                            )
                        } else if in_active_wt {
                            "process attributed via ended zeroside cgroup scope inside active worktree".into()
                        } else {
                            "process attributed via ended zeroside cgroup scope".into()
                        },
                    ));
                }
                continue;
            }

            // Processes anchored inside a worktree currently used by an active session or
            // live coding agent must never be treated as orphans.
            if in_active_wt {
                continue;
            }

            // 2a. Protected worktrees MUST be checked before stale_worktrees and heuristics
            // so processes inside dirty/unpushed/locked worktrees are never auto-killed.
            if let Some(wt) = protected_wt {
                discovered.push(build_item(
                    Confidence::High,
                    RiskLevel::High,
                    Attribution::CwdMatch,
                    None,
                    format!(
                        "process running inside protected worktree {} (git safety gate)",
                        wt.display()
                    ),
                ));
                continue;
            }

            // Never flag editors, terminals, or interactive user shells via CWD matching.
            if is_excluded_editor_or_terminal(&name, &cmdline)
                || is_interactive_shell(&name, proc_.cmd())
            {
                continue;
            }

            // 2b. High: process CWD sits inside a clean stale/merged/prunable git worktree.
            if let Some(ref proc_cwd) = cwd {
                let cc = canonical_cwd.as_deref().unwrap_or(proc_cwd.as_path());
                if let Some(wt) = stale_worktrees.iter().find(|wt| cc.starts_with(wt)) {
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

        if mode != CleanupMode::Force && is_pid_in_live_coding_agent_tree(pid, start_time) {
            return Ok(CleanupReceipt {
                id: new_id(),
                resource_id: res.id.clone(),
                action: CleanupAction::Kill,
                trash_path: None,
                undo_recipe: None,
                status: ReceiptStatus::Failed,
                error_message: Some(format!(
                    "refusing to terminate live coding agent process tree (pid {pid}); pass --force to override"
                )),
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

fn is_zeroside_test_harness_process(proc_: &sysinfo::Process) -> bool {
    if proc_.cmd().iter().any(|a| a == "--ignored") {
        return false;
    }
    let exe_str = proc_
        .exe()
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .or_else(|| {
            proc_
                .cmd()
                .first()
                .map(|s| s.to_string_lossy().replace('\\', "/"))
        })
        .unwrap_or_default();
    if exe_str.contains("/build/zeroside-") {
        return true;
    }
    if exe_str.contains("/deps/")
        && let Some(base) = normalize_exe_basename(&exe_str)
    {
        return base.starts_with("zeroside")
            || base.starts_with("e2e_")
            || base.starts_with("regression_");
    }
    false
}

fn collect_descendant_pids(
    sys: &System,
    roots: &HashSet<u32>,
    stop_at_pid: Option<u32>,
) -> HashSet<u32> {
    let mut descendants = HashSet::new();
    if roots.is_empty() {
        return descendants;
    }

    for pid in sys.processes().keys() {
        let start = pid.as_u32();
        if start <= 1
            || Some(start) == stop_at_pid
            || roots.contains(&start)
            || descendants.contains(&start)
        {
            continue;
        }
        let mut chain = Vec::new();
        let mut visited = HashSet::new();
        let mut cursor = Some(start);
        let mut matched = false;

        for _ in 0..32 {
            let Some(cur) = cursor else {
                break;
            };
            if cur <= 1 || Some(cur) == stop_at_pid || !visited.insert(cur) {
                break;
            }
            if roots.contains(&cur) || descendants.contains(&cur) {
                matched = true;
                break;
            }
            let Some(proc_) = sys.process(Pid::from_u32(cur)) else {
                break;
            };
            if is_zeroside_test_harness_process(proc_) {
                break;
            }
            chain.push(cur);
            cursor = proc_.parent().map(|p| p.as_u32());
        }

        if matched {
            for p in chain {
                descendants.insert(p);
            }
        }
    }

    descendants
}

fn extract_cli_session_ids(cmd: &[std::ffi::OsString]) -> Vec<String> {
    let Some((effective_exe, agent_args)) = split_agent_exe_and_args(cmd, false, false) else {
        return Vec::new();
    };
    let lower_exe = effective_exe.replace('\\', "/").to_ascii_lowercase();
    let exe_base = normalize_exe_basename(&lower_exe);
    let is_codex = exe_base
        .as_deref()
        .is_some_and(|b| b == "codex" || b.starts_with("codex-"))
        || lower_exe.contains("/@openai/codex/");

    let mut out = Vec::new();
    let mut saw_codex_resume_subcmd = false;
    let mut iter = agent_args.iter().peekable();
    while let Some(arg_os) = iter.next() {
        let arg = arg_os.to_string_lossy();
        if arg == "--" {
            break;
        }
        for prefix in ["--resume=", "-r=", "--session-id=", "--conversation-id="] {
            if prefix == "-r=" && is_codex {
                continue;
            }
            if let Some(val) = arg.strip_prefix(prefix) {
                let trimmed = val.trim().trim_matches(|c| c == '"' || c == '\'');
                if !trimmed.is_empty() && !trimmed.starts_with('-') {
                    out.push(trimmed.to_string());
                }
            }
        }
        if ((!is_codex && arg == "-r")
            || matches!(
                arg.as_ref(),
                "--resume" | "--session-id" | "--conversation-id"
            ))
            && let Some(next_os) = iter.peek()
        {
            let next = next_os.to_string_lossy();
            let trimmed = next.trim().trim_matches(|c| c == '"' || c == '\'');
            if !trimmed.is_empty() && !trimmed.starts_with('-') {
                out.push(trimmed.to_string());
                let _ = iter.next();
            }
            continue;
        }

        if is_codex {
            if arg.starts_with('-') {
                let flag_name = arg.split('=').next().unwrap_or(&arg);
                if !arg.contains('=')
                    && matches!(
                        flag_name,
                        "-c" | "--config"
                            | "-m"
                            | "--model"
                            | "-p"
                            | "--profile"
                            | "-C"
                            | "--cd"
                            | "--add-dir"
                            | "-s"
                            | "--sandbox"
                            | "-a"
                            | "--ask-for-approval"
                            | "-i"
                            | "--image"
                            | "--remote"
                            | "--remote-auth-token-env"
                            | "--env"
                            | "--local-provider"
                            | "--enable"
                            | "--disable"
                    )
                    && iter
                        .peek()
                        .is_some_and(|next| !next.to_string_lossy().starts_with('-'))
                {
                    let _ = iter.next();
                }
                continue;
            }
            if !saw_codex_resume_subcmd {
                if arg == "resume" {
                    saw_codex_resume_subcmd = true;
                } else if !is_known_coding_agent_script_path(&arg)
                    && !normalize_exe_basename(&arg)
                        .as_deref()
                        .is_some_and(is_known_coding_agent_basename)
                {
                    break;
                }
            } else {
                let trimmed = arg.trim().trim_matches(|c| c == '"' || c == '\'');
                if !trimmed.is_empty() {
                    out.push(trimmed.to_string());
                }
                break;
            }
        }
    }
    out
}

fn extract_cli_workspace_dirs(cmd: &[std::ffi::OsString], base_cwd: Option<&Path>) -> Vec<PathBuf> {
    let Some((effective_exe, agent_args)) = split_agent_exe_and_args(cmd, false, false) else {
        return Vec::new();
    };
    let lower_exe = effective_exe.replace('\\', "/").to_ascii_lowercase();
    let exe_base = normalize_exe_basename(&lower_exe);
    let is_claude = exe_base
        .as_deref()
        .is_some_and(|b| b == "claude" || b == "claude-code" || b.starts_with("claude-"))
        || lower_exe.contains("/@anthropic-ai/claude-code/")
        || lower_exe.contains("/.local/share/claude/versions/");

    let resolve_candidate = |raw: &str| -> Option<PathBuf> {
        let trimmed = raw.trim().trim_matches(|c| c == '"' || c == '\'');
        if trimmed.is_empty() || trimmed.starts_with('-') {
            return None;
        }
        let p = Path::new(trimmed);
        let full = if p.is_absolute() {
            p.to_path_buf()
        } else {
            base_cwd?.join(p)
        };
        if full.is_dir() || crate::worktree::find_enclosing_agent_worktree_root(&full).is_some() {
            Some(full)
        } else {
            None
        }
    };

    let mut out = Vec::new();
    let mut iter = agent_args.iter().peekable();
    while let Some(arg_os) = iter.next() {
        let arg = arg_os.to_string_lossy();
        if arg == "--" {
            break;
        }
        for prefix in ["--cd=", "--add-dir="] {
            if let Some(val) = arg.strip_prefix(prefix)
                && let Some(dir) = resolve_candidate(val)
            {
                out.push(dir);
            }
        }
        if matches!(arg.as_ref(), "-C" | "--cd")
            && let Some(next_os) = iter.peek()
            && !next_os.to_string_lossy().starts_with('-')
        {
            let next = iter.next().unwrap().to_string_lossy();
            if let Some(dir) = resolve_candidate(&next) {
                out.push(dir);
            }
        } else if arg == "--add-dir" {
            while let Some(next_os) = iter.peek() {
                if next_os.to_string_lossy().starts_with('-') {
                    break;
                }
                let next = iter.next().unwrap().to_string_lossy();
                if let Some(dir) = resolve_candidate(&next) {
                    out.push(dir);
                }
                if !is_claude {
                    break;
                }
            }
        }
    }
    out
}

fn is_pid_in_live_coding_agent_tree(pid: u32, expected_start_time: Option<u64>) -> bool {
    if pid <= 1 {
        return true;
    }
    let Ok(mut sys) = System::new() else {
        return false;
    };
    let refresh = ProcessRefreshKind::nothing()
        .with_cmd(UpdateKind::Always)
        .with_exe(UpdateKind::Always)
        .with_environ(UpdateKind::Always);
    refresh_processes_with_retry(&mut sys, refresh);

    let Some(target_proc) = sys.process(Pid::from_u32(pid)) else {
        return false;
    };
    if is_zombie_or_dead_status(target_proc.status()) {
        return false;
    }
    if let Some(expected) = expected_start_time
        && target_proc.start_time() != expected
    {
        return false;
    }

    let self_pid = std::process::id();
    let mut live_agent_roots = HashSet::new();
    for (p, proc_) in sys.processes() {
        let p_u32 = p.as_u32();
        if p_u32 <= 1 || p_u32 == self_pid || is_zombie_or_dead_status(proc_.status()) {
            continue;
        }
        if proc_.environ().iter().any(|e| {
            e.to_string_lossy()
                .starts_with(&format!("{INTERNAL_ENV_KEY}="))
        }) {
            continue;
        }
        if is_live_coding_agent_process(proc_) {
            live_agent_roots.insert(p_u32);
        }
    }
    if live_agent_roots.is_empty() {
        return false;
    }
    if live_agent_roots.contains(&pid) {
        return true;
    }
    for &agent_pid in &live_agent_roots {
        if collect_ancestor_pids(&sys, agent_pid).contains(&pid) {
            return true;
        }
    }
    collect_descendant_pids(&sys, &live_agent_roots, Some(self_pid)).contains(&pid)
}

/// Snapshot of live coding agent / active-session process trees, their working directories,
/// and session IDs actively in use by live agent trees.
pub struct LiveAgentProcessIndex {
    pub protected_pids: HashSet<u32>,
    pub agent_cwds: Vec<PathBuf>,
    pub live_session_ids: HashSet<String>,
}

impl LiveAgentProcessIndex {
    pub fn from_system(
        sys: &System,
        active_root_pids: &[(u32, Option<u64>)],
        active_session_ids: &[String],
    ) -> Self {
        let self_pid = std::process::id();
        let mut protected_pids = collect_ancestor_pids(sys, self_pid);
        let mut live_agent_roots = HashSet::new();
        let mut live_session_ids: HashSet<String> = active_session_ids.iter().cloned().collect();

        for &(root_pid, expected_start) in active_root_pids {
            if root_pid <= 1 {
                continue;
            }
            if let Some(proc_) = sys.process(Pid::from_u32(root_pid))
                && !is_zombie_or_dead_status(proc_.status())
                && expected_start.is_none_or(|st| proc_.start_time() == st)
            {
                live_agent_roots.insert(root_pid);
            }
        }

        for (pid, proc_) in sys.processes() {
            let pid_u32 = pid.as_u32();
            // Do NOT skip `protected_pids` (ancestors of `self_pid`) here: when `zeroside`
            // (`mcp`, `scan`, `clean`) runs as a child of a live coding agent (`claude`, etc.),
            // that parent agent MUST still be added to `live_agent_roots` so its working
            // directory and sibling child processes (e.g. `codegraph-remote`) are protected.
            if pid_u32 <= 1
                || pid_u32 == self_pid
                || live_agent_roots.contains(&pid_u32)
                || is_zombie_or_dead_status(proc_.status())
            {
                continue;
            }

            let envs = proc_.environ();
            if envs.iter().any(|e| {
                e.to_string_lossy()
                    .starts_with(&format!("{INTERNAL_ENV_KEY}="))
            }) {
                continue;
            }

            // A live coding agent executable is unconditionally treated as a live protection
            // root even if it inherited an ended/outer `ZEROSIDE_SESSION_ID`.
            if is_live_coding_agent_process(proc_) {
                live_agent_roots.insert(pid_u32);
            }
        }

        let mut seen_cwds = HashSet::new();
        let mut agent_cwds = Vec::new();
        for &agent_pid in &live_agent_roots {
            protected_pids.extend(collect_ancestor_pids(sys, agent_pid));
            if let Some(proc_) = sys.process(Pid::from_u32(agent_pid)) {
                for sid in extract_cli_session_ids(proc_.cmd()) {
                    live_session_ids.insert(sid);
                }
                for ws_dir in extract_cli_workspace_dirs(proc_.cmd(), proc_.cwd()) {
                    let canon = crate::worktree::canonicalize_lossy(&ws_dir);
                    if seen_cwds.insert(canon.clone()) {
                        agent_cwds.push(canon);
                    }
                }
            }
        }
        let descendants = collect_descendant_pids(sys, &live_agent_roots, Some(self_pid));
        protected_pids.extend(&descendants);

        for &pid in live_agent_roots.iter().chain(descendants.iter()) {
            if let Some(proc_) = sys.process(Pid::from_u32(pid)) {
                for env_entry in proc_.environ() {
                    if let Some(sid) = env_entry
                        .to_string_lossy()
                        .strip_prefix(&format!("{SESSION_ENV_KEY}="))
                        && !sid.is_empty()
                    {
                        live_session_ids.insert(sid.to_string());
                    }
                }
                if let Some(cwd) = proc_.cwd() {
                    let canon = crate::worktree::canonicalize_lossy(cwd);
                    if seen_cwds.insert(canon.clone()) {
                        agent_cwds.push(canon);
                    }
                }
            }
        }

        Self {
            protected_pids,
            agent_cwds,
            live_session_ids,
        }
    }
}

/// Live runtime guard used by CLI / daemon / TUI candidate filters so previously persisted
/// ledger entries are never surfaced or cleaned while owned by an active session or coding agent.
#[derive(Debug, Clone, Default)]
pub struct ActiveRuntimeGuard {
    pub protected_pids: HashSet<u32>,
    pub active_worktree_roots: Vec<PathBuf>,
    pub active_session_ids: HashSet<String>,
}

impl ActiveRuntimeGuard {
    pub fn capture(
        active_root_pids: &[(u32, Option<u64>)],
        active_session_ids: &[String],
        active_worktrees: &[PathBuf],
    ) -> Self {
        let Ok(mut sys) = System::new() else {
            return Self {
                protected_pids: HashSet::new(),
                active_worktree_roots: crate::worktree::collect_active_worktree_roots_from_slices(
                    active_worktrees,
                    &[],
                ),
                active_session_ids: active_session_ids.iter().cloned().collect(),
            };
        };
        let refresh = ProcessRefreshKind::nothing()
            .with_cmd(UpdateKind::Always)
            .with_exe(UpdateKind::Always)
            .with_cwd(UpdateKind::Always)
            .with_environ(UpdateKind::Always);
        refresh_processes_with_retry(&mut sys, refresh);

        let index = LiveAgentProcessIndex::from_system(&sys, active_root_pids, active_session_ids);
        let active_worktree_roots = crate::worktree::collect_active_worktree_roots_from_slices(
            active_worktrees,
            &index.agent_cwds,
        );
        Self {
            protected_pids: index.protected_pids,
            active_worktree_roots,
            active_session_ids: index.live_session_ids,
        }
    }

    pub fn protects_pid(&self, pid: u32) -> bool {
        self.protected_pids.contains(&pid)
    }

    pub fn protects_session(&self, session_id: &str) -> bool {
        if self.active_session_ids.contains(session_id) {
            return true;
        }
        let target_sanitized = zeroside_core::sanitize_session_dir_name(session_id);
        self.active_session_ids
            .iter()
            .any(|active| zeroside_core::sanitize_session_dir_name(active) == target_sanitized)
    }

    pub fn protects_path(&self, path: &Path) -> bool {
        crate::worktree::is_path_in_active_worktree(path, &self.active_worktree_roots)
    }

    /// Returns `true` if `path` sits inside an active worktree OR is an ancestor directory
    /// enclosing an active worktree (so trashing `path` would destroy the active worktree).
    pub fn protects_fs_path(&self, path: &Path) -> bool {
        if self.active_worktree_roots.is_empty() {
            return false;
        }
        let canon = crate::worktree::canonicalize_lossy(path);
        self.active_worktree_roots
            .iter()
            .any(|active_wt| canon.starts_with(active_wt) || active_wt.starts_with(&canon))
    }

    pub fn protects_worktree(&self, wt_path: &Path) -> bool {
        crate::worktree::is_worktree_in_active_use(wt_path, &self.active_worktree_roots)
    }
}

/// Returns `true` if any live coding agent process tree currently owns `session_id`
/// (either directly or after `sanitize_session_dir_name` normalization).
pub fn is_session_used_by_live_coding_agent(session_id: &str) -> bool {
    if session_id.is_empty() {
        return false;
    }
    ActiveRuntimeGuard::capture(&[], &[], &[]).protects_session(session_id)
}

/// Captures canonical working directories of live coding agents and active session process trees.
pub fn capture_live_agent_cwds(ctx: &ScanContext) -> Vec<PathBuf> {
    let Ok(mut sys) = System::new() else {
        return Vec::new();
    };
    let refresh = ProcessRefreshKind::nothing()
        .with_cmd(UpdateKind::Always)
        .with_exe(UpdateKind::Always)
        .with_cwd(UpdateKind::Always)
        .with_environ(UpdateKind::Always);
    refresh_processes_with_retry(&mut sys, refresh);
    LiveAgentProcessIndex::from_system(&sys, &ctx.active_root_pids, &ctx.active_session_ids)
        .agent_cwds
}

/// Finds live coding agent processes (or their active child/descendant processes, such as
/// MCP servers and tool subshells) whose working directory sits under `dir`.
pub fn find_live_coding_agents_under_dir(dir: &Path) -> Vec<LinkedProcess> {
    let Ok(mut sys) = System::new() else {
        return Vec::new();
    };
    let refresh = ProcessRefreshKind::nothing()
        .with_cmd(UpdateKind::Always)
        .with_exe(UpdateKind::Always)
        .with_cwd(UpdateKind::Always)
        .with_environ(UpdateKind::Always)
        .with_memory();
    refresh_processes_with_retry(&mut sys, refresh);

    let self_pid = std::process::id();
    let mut live_agent_roots = HashSet::new();
    for (pid, proc_) in sys.processes() {
        let pid_u32 = pid.as_u32();
        if pid_u32 <= 1 || pid_u32 == self_pid || is_zombie_or_dead_status(proc_.status()) {
            continue;
        }
        if proc_.environ().iter().any(|e| {
            e.to_string_lossy()
                .starts_with(&format!("{INTERNAL_ENV_KEY}="))
        }) {
            continue;
        }
        if is_live_coding_agent_process(proc_) {
            live_agent_roots.insert(pid_u32);
        }
    }
    if live_agent_roots.is_empty() {
        return Vec::new();
    }

    let descendants = collect_descendant_pids(&sys, &live_agent_roots, Some(self_pid));
    let canonical_dir = crate::worktree::canonicalize_lossy(dir);
    let mut out = Vec::new();

    for pid_u32 in live_agent_roots.iter().copied().chain(descendants) {
        if pid_u32 == self_pid {
            continue;
        }
        let Some(proc_) = sys.process(Pid::from_u32(pid_u32)) else {
            continue;
        };
        let mut matched = proc_.cwd().is_some_and(|cwd| {
            crate::worktree::canonicalize_lossy(cwd).starts_with(&canonical_dir)
        });
        if !matched && live_agent_roots.contains(&pid_u32) {
            matched = extract_cli_workspace_dirs(proc_.cmd(), proc_.cwd())
                .into_iter()
                .any(|ws| crate::worktree::canonicalize_lossy(&ws).starts_with(&canonical_dir));
        }
        if matched {
            out.push(LinkedProcess {
                pid: pid_u32,
                start_time: proc_.start_time(),
                name: proc_.name().to_string_lossy().into_owned(),
                ports: Vec::new(),
                memory_bytes: proc_.memory(),
            });
        }
    }

    out
}

fn normalize_exe_basename(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_matches(|c| c == '"' || c == '\'');
    if trimmed.is_empty() {
        return None;
    }
    let base = trimmed
        .rsplit(['/', '\\'])
        .find(|seg| !seg.is_empty())?
        .to_ascii_lowercase();
    let stripped = base.strip_suffix(".exe").unwrap_or(&base);
    if stripped.is_empty() {
        None
    } else {
        Some(stripped.to_string())
    }
}

fn is_known_coding_agent_basename(base: &str) -> bool {
    matches!(
        base,
        "claude"
            | "claude-code"
            | "codex"
            | "codex-exec-server"
            | "codex-code-mode-host"
            | "codex-aarch64-apple-darwin"
            | "codex-x86_64-apple-darwin"
            | "codex-x86_64-unknown-linux-musl"
            | "codex-aarch64-unknown-linux-musl"
            | "codex-x86_64-unknown-linux-gnu"
            | "codex-aarch64-unknown-linux-gnu"
            | "cursor-agent"
            | "cursor-agent-sea"
            | "cursor-agent-worker-sea"
            | "opencode"
            | "opencode-darwin-arm64"
            | "opencode-darwin-x64"
            | "opencode-linux-x64"
            | "opencode-linux-arm64"
    )
}

fn is_known_coding_agent_script_path(path_raw: &str) -> bool {
    let norm = path_raw.replace('\\', "/").to_ascii_lowercase();
    norm.contains("/@anthropic-ai/claude-code/")
        || norm.contains("/.local/share/claude/versions/")
        || norm.contains("/@openai/codex/")
        || norm.contains("/cursor-agent/")
        || norm.contains("/cursor-cli/")
        || norm.contains("/opencode-ai/")
}

fn is_js_runtime_basename(base: &str) -> bool {
    base == "node"
        || base == "nodejs"
        || base == "bun"
        || (base.starts_with("node")
            && !base[4..].is_empty()
            && base[4..]
                .bytes()
                .all(|c| c.is_ascii_digit() || c == b'.' || c == b'-'))
}

fn is_js_runtime_flag_taking_value(flag: &str, is_bun: bool) -> bool {
    matches!(
        flag,
        "-r" | "--require"
            | "--import"
            | "--loader"
            | "--experimental-loader"
            | "-C"
            | "--conditions"
            | "--env-file"
            | "--env-file-if-exists"
            | "--input-type"
            | "--title"
            | "--redirect-warnings"
            | "--diagnostic-dir"
            | "--openssl-config"
            | "--tls-cipher-list"
            | "--icu-data-dir"
            | "--v8-pool-size"
            | "--secure-heap"
            | "--secure-heap-min"
            | "--heapsnapshot-signal"
            | "--watch-path"
            | "--cpu-prof-dir"
            | "--cpu-prof-name"
            | "--cpu-prof-interval"
            | "--heap-prof-dir"
            | "--heap-prof-name"
            | "--heap-prof-interval"
            | "--experimental-policy"
            | "--policy-integrity"
            | "--preload"
            | "--cwd"
            | "--tsconfig-override"
            | "--define"
            | "--origin"
            | "--port"
            | "--main-fields"
            | "--extension-order"
    ) || (is_bun && matches!(flag, "-c" | "--config" | "-d" | "-l" | "-p"))
}

fn find_js_runtime_script_arg_index(cmd: &[std::ffi::OsString], is_bun: bool) -> Option<usize> {
    let mut idx = 1usize;
    let mut saw_bun_run = false;
    while idx < cmd.len() {
        let arg = cmd[idx].to_string_lossy();
        if arg == "--" {
            return (idx + 1 < cmd.len()).then_some(idx + 1);
        }
        if arg.starts_with('-') {
            let is_inline_eval = matches!(arg.as_ref(), "-e" | "--eval" | "--print")
                || arg.starts_with("--eval=")
                || arg.starts_with("--print=")
                || (!arg.starts_with("--") && arg.starts_with("-e") && arg.len() > 2)
                || (!is_bun
                    && (arg == "-p"
                        || (!arg.starts_with("--") && arg.starts_with("-p") && arg.len() > 2)));
            if is_inline_eval {
                return None;
            }
            if !arg.contains('=')
                && is_js_runtime_flag_taking_value(&arg, is_bun)
                && idx + 1 < cmd.len()
                && !cmd[idx + 1].to_string_lossy().starts_with('-')
            {
                idx += 2;
                continue;
            }
            idx += 1;
            continue;
        }
        if is_bun && !saw_bun_run && arg == "run" {
            saw_bun_run = true;
            idx += 1;
            continue;
        }
        return Some(idx);
    }
    None
}

fn split_agent_exe_and_args(
    cmd: &[std::ffi::OsString],
    is_js_runtime_hint: bool,
    is_bun_hint: bool,
) -> Option<(String, &[std::ffi::OsString])> {
    let first_os = cmd.first()?;
    let first_str = first_os.to_string_lossy();
    let arg0_base = normalize_exe_basename(&first_str);
    let arg0_is_agent = arg0_base
        .as_deref()
        .is_some_and(is_known_coding_agent_basename)
        || is_known_coding_agent_script_path(&first_str);
    let is_bun = is_bun_hint || arg0_base.as_deref() == Some("bun");
    let use_js_scanner = !arg0_is_agent
        && (is_js_runtime_hint
            || arg0_base
                .as_deref()
                .is_some_and(|b| is_js_runtime_basename(b) || b == "agent"));

    let (exe_or_script, agent_args) = if use_js_scanner {
        let script_idx = find_js_runtime_script_arg_index(cmd, is_bun)?;
        (cmd[script_idx].to_string_lossy(), &cmd[script_idx + 1..])
    } else {
        (first_str, &cmd[1..])
    };

    let mut effective_exe = exe_or_script.into_owned();
    for arg_os in agent_args {
        let s = arg_os.to_string_lossy();
        if s == "--" || !s.starts_with('-') {
            if is_known_coding_agent_script_path(&s)
                || normalize_exe_basename(&s)
                    .as_deref()
                    .is_some_and(is_known_coding_agent_basename)
            {
                effective_exe = s.into_owned();
            }
            break;
        }
    }

    Some((effective_exe, agent_args))
}

/// Returns `true` when a coding agent binary is invoked in passive MCP server mode
/// (such as `claude mcp serve` or `codex mcp-server`) rather than as an active coding agent,
/// without falsely rejecting active agents passing flags like `-p mcp-server`,
/// `--add-dir mcp-server`, `--mcp-config .../mcp-servers.json`, or `-c mcp_servers.foo.command=...`.
#[cfg_attr(not(test), allow(dead_code))]
fn is_agent_mcp_server_subcommand(cmd: &[std::ffi::OsString]) -> bool {
    is_agent_mcp_server_subcommand_with_runtime(cmd, None, false, false)
}

fn is_agent_mcp_server_subcommand_with_runtime(
    cmd: &[std::ffi::OsString],
    exe_hint: Option<&str>,
    is_js_runtime_hint: bool,
    is_bun_hint: bool,
) -> bool {
    let Some((effective_exe, agent_args)) =
        split_agent_exe_and_args(cmd, is_js_runtime_hint, is_bun_hint)
    else {
        return false;
    };

    let lower_exe = effective_exe.replace('\\', "/").to_ascii_lowercase();
    let exe_base = normalize_exe_basename(&lower_exe);
    let lower_hint = exe_hint
        .map(|e| e.replace('\\', "/").to_ascii_lowercase())
        .unwrap_or_default();
    let hint_base = normalize_exe_basename(&lower_hint);

    let is_codex = exe_base
        .as_deref()
        .is_some_and(|b| b == "codex" || b.starts_with("codex-"))
        || hint_base
            .as_deref()
            .is_some_and(|b| b == "codex" || b.starts_with("codex-"))
        || lower_exe.contains("/@openai/codex/")
        || lower_hint.contains("/@openai/codex/");

    let is_claude = !is_codex
        && (exe_base
            .as_deref()
            .is_some_and(|b| b == "claude" || b == "claude-code" || b.starts_with("claude-"))
            || hint_base
                .as_deref()
                .is_some_and(|b| b == "claude" || b == "claude-code" || b.starts_with("claude-"))
            || lower_exe.contains("/@anthropic-ai/claude-code/")
            || lower_exe.contains("/.local/share/claude/versions/")
            || lower_hint.contains("/@anthropic-ai/claude-code/")
            || lower_hint.contains("/.local/share/claude/versions/"));

    let mut args = agent_args.iter().peekable();
    while let Some(arg_os) = args.next() {
        let arg = arg_os.to_string_lossy();
        if arg == "--" {
            break;
        }
        if arg.starts_with('-') {
            let flag_name = arg.split('=').next().unwrap_or(&arg);
            let has_inline_val = arg.contains('=');

            if (!is_codex && (flag_name == "-p" || flag_name == "-c"))
                || matches!(
                    flag_name,
                    "--print"
                        | "--continue"
                        | "-r"
                        | "--resume"
                        | "--session-id"
                        | "--conversation-id"
                        | "--input-format"
                        | "--output-format"
                        | "--system-prompt"
                        | "--system-prompt-file"
                        | "--system-prompt-snapshot"
                        | "--append-system-prompt"
                        | "--append-system-prompt-file"
                        | "--allowedTools"
                        | "--allowed-tools"
                        | "--disallowedTools"
                        | "--disallowed-tools"
                        | "--tools"
                        | "--agent"
                        | "--agents"
                        | "-w"
                        | "--worktree"
                        | "--from-pr"
                        | "--fork-session"
                        | "--fallback-model"
                        | "--max-turns"
                        | "--max-budget-usd"
                        | "--json-schema"
                        | "--include-partial-messages"
                        | "--include-hook-events"
                        | "--replay-user-messages"
                        | "--no-session-persistence"
                        | "--permission-prompts"
                        | "--ide"
                )
            {
                return false;
            }

            if !has_inline_val {
                if is_claude && matches!(flag_name, "--add-dir" | "--betas" | "--file") {
                    while args
                        .peek()
                        .is_some_and(|next| !next.to_string_lossy().starts_with('-'))
                    {
                        let _ = args.next();
                    }
                    continue;
                }

                if matches!(flag_name, "-d" | "--debug") {
                    if args.peek().is_some_and(|next| {
                        let s = next.to_string_lossy();
                        !s.starts_with('-')
                            && !s.eq_ignore_ascii_case("mcp")
                            && !s.eq_ignore_ascii_case("mcp-server")
                    }) {
                        let _ = args.next();
                    }
                    continue;
                }

                if ((is_codex && flag_name == "-p")
                    || (!is_claude && matches!(flag_name, "-c" | "--config"))
                    || matches!(
                        flag_name,
                        "--mcp-config"
                            | "-m"
                            | "--model"
                            | "--profile"
                            | "-C"
                            | "--cd"
                            | "--add-dir"
                            | "--plugin-dir"
                            | "--plugin-url"
                            | "--settings"
                            | "--setting-sources"
                            | "--permission-mode"
                            | "--permission-prompt-tool"
                            | "--effort"
                            | "--debug-file"
                            | "--log-level"
                            | "--autocompact"
                            | "--betas"
                            | "--environment"
                            | "--file"
                            | "-n"
                            | "--name"
                            | "--remote-control-session-name-prefix"
                            | "--enable"
                            | "--disable"
                            | "--remote"
                            | "--remote-auth-token-env"
                            | "--env"
                            | "-i"
                            | "--image"
                            | "--local-provider"
                            | "-s"
                            | "--sandbox"
                            | "-a"
                            | "--ask-for-approval"
                    ))
                    && args
                        .peek()
                        .is_some_and(|next| !next.to_string_lossy().starts_with('-'))
                {
                    let _ = args.next();
                }
            }
            continue;
        }
        let lower = arg.to_ascii_lowercase();
        if is_known_coding_agent_script_path(&lower)
            || normalize_exe_basename(&lower)
                .as_deref()
                .is_some_and(is_known_coding_agent_basename)
        {
            continue;
        }
        if !is_claude && lower == "mcp-server" {
            return true;
        }
        if lower == "mcp" {
            for sub in args {
                let s = sub.to_string_lossy();
                if s == "--" {
                    break;
                }
                if s.starts_with('-') {
                    continue;
                }
                return s.eq_ignore_ascii_case("serve");
            }
            return false;
        }
        return false;
    }
    false
}

fn is_live_coding_agent_process(proc_: &sysinfo::Process) -> bool {
    let name = proc_.name().to_string_lossy();
    let exe_str = proc_.exe().map(|p| p.to_string_lossy().into_owned());
    is_live_coding_agent_parts(&name, exe_str.as_deref(), proc_.cmd())
}

fn is_live_coding_agent_parts(
    name: &str,
    exe_str: Option<&str>,
    cmd: &[std::ffi::OsString],
) -> bool {
    let name_base = normalize_exe_basename(name);
    let exe_base = exe_str.and_then(normalize_exe_basename);
    let first_str = cmd.first().map(|s| s.to_string_lossy());
    let arg0 = first_str.as_deref().and_then(normalize_exe_basename);

    let is_bun = matches!(name_base.as_deref(), Some("bun"))
        || matches!(exe_base.as_deref(), Some("bun"))
        || matches!(arg0.as_deref(), Some("bun"));
    let is_js_runtime = is_bun
        || name_base.as_deref().is_some_and(is_js_runtime_basename)
        || exe_base.as_deref().is_some_and(is_js_runtime_basename)
        || arg0.as_deref().is_some_and(is_js_runtime_basename);

    if is_agent_mcp_server_subcommand_with_runtime(cmd, exe_str, is_js_runtime, is_bun) {
        return false;
    }

    if name_base
        .as_deref()
        .is_some_and(is_known_coding_agent_basename)
    {
        return true;
    }

    if exe_base
        .as_deref()
        .is_some_and(is_known_coding_agent_basename)
    {
        return true;
    }
    if exe_str.is_some_and(|e| {
        let norm = e.replace('\\', "/").to_ascii_lowercase();
        norm.contains("/.local/share/claude/versions/")
            || norm.contains("/.local/share/cursor-agent/")
    }) {
        return true;
    }

    if let Some(ref first_str) = first_str {
        if arg0.as_deref().is_some_and(is_known_coding_agent_basename) {
            return true;
        }

        if is_js_runtime && let Some(script_idx) = find_js_runtime_script_arg_index(cmd, is_bun) {
            let script = cmd[script_idx].to_string_lossy();
            if normalize_exe_basename(&script)
                .as_deref()
                .is_some_and(is_known_coding_agent_basename)
                || is_known_coding_agent_script_path(&script)
            {
                return true;
            }
        }

        if is_known_coding_agent_script_path(first_str) {
            return true;
        }
    }

    false
}

fn is_interactive_shell(name: &str, cmd: &[std::ffi::OsString]) -> bool {
    const SHELLS: &[&str] = &["sh", "bash", "zsh", "dash", "fish", "ksh", "tcsh", "csh"];
    let name_base = normalize_exe_basename(name)
        .map(|s| s.trim_start_matches('-').to_string())
        .unwrap_or_default();
    let cmd_base = cmd
        .first()
        .and_then(|s| normalize_exe_basename(&s.to_string_lossy()))
        .map(|s| s.trim_start_matches('-').to_string())
        .unwrap_or_default();

    let is_shell = SHELLS.contains(&name_base.as_str()) || SHELLS.contains(&cmd_base.as_str());
    if !is_shell {
        return false;
    }

    if cmd.is_empty() {
        return name.trim().starts_with('-');
    }

    for arg_os in cmd.iter().skip(1) {
        let arg = arg_os.to_string_lossy();
        if !arg.starts_with('-') || arg == "-" || arg == "--" {
            return false;
        }
        if arg == "-c" || arg == "--command" || arg.starts_with("--command=") {
            return false;
        }
        if !arg.starts_with("--") && arg[1..].contains('c') {
            return false;
        }
    }

    true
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

fn is_excluded_editor_or_terminal(name: &str, cmdline: &str) -> bool {
    const EXCLUDED: &[&str] = &[
        "code",
        "cursor",
        "zed",
        "vim",
        "nvim",
        "emacs",
        "tmux",
        "ssh",
        "sshd",
        "wezterm",
        "wezterm-gui",
        "kitty",
        "alacritty",
        "ghostty",
    ];
    let base_name = name.rsplit('/').next().unwrap_or(name).to_ascii_lowercase();
    let cmd_first = cmdline.split_whitespace().next().unwrap_or("");
    let cmd_base = cmd_first
        .rsplit('/')
        .next()
        .unwrap_or(cmd_first)
        .to_ascii_lowercase();

    EXCLUDED.contains(&base_name.as_str())
        || EXCLUDED.contains(&cmd_base.as_str())
        || base_name.starts_with("code helper")
        || base_name.starts_with("cursor helper")
}

fn looks_like_dev_server(name: &str, cmdline: &str) -> bool {
    if is_excluded_editor_or_terminal(name, cmdline) {
        return false;
    }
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

/// Extracts a zeroside session ID from `/proc/<pid>/cgroup` contents when a process
/// belongs to a systemd scope named `zeroside-<session_id>.scope`.
pub fn extract_zeroside_session_from_cgroup(cgroup_contents: &str) -> Option<String> {
    for line in cgroup_contents.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let path = trimmed.splitn(3, ':').nth(2).unwrap_or(trimmed);
        for segment in path.split('/') {
            if let Some(rest) = segment.strip_prefix("zeroside-")
                && let Some(sid) = rest.strip_suffix(".scope")
                && !sid.is_empty()
            {
                return Some(sid.to_string());
            }
        }
    }
    None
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
        assert!(
            guard.0.try_wait().unwrap().is_none(),
            "dry run must not kill"
        );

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

    #[test]
    fn extracts_zeroside_session_from_cgroup_v1_and_v2() {
        let v2 = "0::/user.slice/user-1000.slice/user@1000.service/app.slice/zeroside-01JFXYZ123456.scope\n";
        assert_eq!(
            extract_zeroside_session_from_cgroup(v2).as_deref(),
            Some("01JFXYZ123456")
        );

        let v2_nested =
            "0::/user.slice/user-1000.slice/app.slice/zeroside-sess_abc-99.scope/child-worker\n";
        assert_eq!(
            extract_zeroside_session_from_cgroup(v2_nested).as_deref(),
            Some("sess_abc-99")
        );

        let v1 = "12:memory:/user.slice/user-1000.slice\n1:name=systemd:/user.slice/zeroside-sess-v1.scope\n";
        assert_eq!(
            extract_zeroside_session_from_cgroup(v1).as_deref(),
            Some("sess-v1")
        );

        assert_eq!(
            extract_zeroside_session_from_cgroup("0::/user.slice/user-1000.slice/bash.scope\n"),
            None
        );
        assert_eq!(
            extract_zeroside_session_from_cgroup("0::/user.slice/zeroside-.scope\n"),
            None
        );
        assert_eq!(extract_zeroside_session_from_cgroup(""), None);
    }

    #[test]
    fn excludes_editors_and_terminals_from_dev_server_heuristics() {
        for (name, cmdline) in [
            ("code", "code --folder-uri vite-app"),
            (
                "cursor",
                "/Applications/Cursor.app/Contents/MacOS/Cursor vite",
            ),
            ("zed", "zed /tmp/nuxt dev"),
            ("vim", "vim src/vite.config.ts"),
            ("nvim", "nvim --listen /tmp/nvim.sock vite.config.ts"),
            ("emacs", "emacs vite.config.ts"),
            ("tmux", "tmux new-session -s vite"),
            ("ssh", "ssh -L 5173:localhost:5173 dev@host"),
            ("sshd", "sshd: dev@pts/0"),
            ("wezterm", "wezterm start -- vite"),
            ("kitty", "kitty --title vite"),
            ("alacritty", "alacritty -e npm run vite"),
            ("ghostty", "ghostty -e vite"),
        ] {
            assert!(
                !looks_like_dev_server(name, cmdline),
                "editor/terminal `{name}` (`{cmdline}`) must not match dev server heuristics"
            );
        }

        assert!(looks_like_dev_server(
            "node",
            "node node_modules/.bin/vite --port 5173"
        ));
        assert!(looks_like_dev_server(
            "uvicorn",
            "uvicorn app.main:app --reload"
        ));
    }

    #[test]
    fn parses_linux_proc_stat_start_time_and_btime_and_checks_own_pid() {
        // Real `/proc/<pid>/stat` format with spaces and nested parens in `(comm)`.
        let stat = "4242 (my (vite) worker) S 1 4242 4242 0 -1 4194304 123 0 0 0 10 2 0 0 20 0 1 0 987654 123456 10 18446744073709551615 0 0 0 0 0 0 0 0 0 0 0 0 17 0 0 0 0 0 0";
        assert_eq!(parse_proc_stat_start_time(stat), Some(987654));

        let proc_stat = "cpu  10 0 20 300 0 0 0 0 0 0\nprocesses 1000\nbtime 1700000000\n";
        assert_eq!(parse_proc_stat_btime(proc_stat), Some(1_700_000_000));

        let my_pid = std::process::id();
        let my_start = get_pid_start_time(my_pid).expect("current pid start_time");
        assert!(is_pid_alive_with_start(my_pid, Some(my_start)));
        assert!(!is_pid_alive_with_start(
            my_pid,
            Some(my_start.saturating_add(999))
        ));
        assert!(!is_pid_alive_with_start(0, None));
        assert!(!is_pid_alive_with_start(u32::MAX, None));
    }

    #[test]
    fn interactive_shell_and_coding_agent_basename_classification() {
        let os_args = |items: &[&str]| -> Vec<std::ffi::OsString> {
            items.iter().map(std::ffi::OsString::from).collect()
        };

        assert!(is_interactive_shell("-zsh", &os_args(&["-zsh"])));
        assert!(is_interactive_shell("zsh", &os_args(&["/bin/zsh", "-l"])));
        assert!(is_interactive_shell(
            "bash",
            &os_args(&["/bin/bash", "--login", "-i"])
        ));
        assert!(is_interactive_shell("-zsh", &[]));

        assert!(!is_interactive_shell(
            "sh",
            &os_args(&["sh", "-c", "npm run dev"])
        ));
        assert!(!is_interactive_shell(
            "zsh",
            &os_args(&["zsh", "-lc", "vite"])
        ));
        assert!(!is_interactive_shell(
            "bash",
            &os_args(&["bash", "./server.sh"])
        ));
        assert!(!is_interactive_shell("node", &os_args(&["node", "-i"])));

        for agent in [
            "claude",
            "claude-code",
            "codex",
            "codex-aarch64-apple-darwin",
            "cursor-agent",
            "opencode",
            "opencode-darwin-arm64",
        ] {
            assert!(
                is_known_coding_agent_basename(agent),
                "expected `{agent}` to match coding agent basename"
            );
        }
        for non_agent in ["codegraph-remote", "claude-mcp", "node", "vite", "git"] {
            assert!(
                !is_known_coding_agent_basename(non_agent),
                "expected `{non_agent}` not to match coding agent basename"
            );
        }
    }

    #[test]
    #[ignore = "helper parent subprocess spawning a child for tree protection test"]
    fn parent_with_child_helper_subprocess() {
        if let Some(child_cwd) = std::env::var_os("ZEROSIDE_TEST_SPAWN_CHILD_CWD") {
            let pid_out = std::env::var_os("ZEROSIDE_TEST_CHILD_PID_FILE");
            let exe = std::env::current_exe().expect("current_exe");
            let mut child = Command::new(exe)
                .args([
                    "--exact",
                    "process::tests::sleep_helper_subprocess",
                    "--ignored",
                ])
                .current_dir(child_cwd)
                .env_remove("ZEROSIDE_TEST_SPAWN_CHILD_CWD")
                .env("ZEROSIDE_TEST_HELPER", "1")
                .spawn()
                .expect("spawn grandchild helper");
            if let Some(out_path) = pid_out {
                std::fs::write(out_path, child.id().to_string()).expect("write child pid");
            }
            std::thread::sleep(Duration::from_secs(30));
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    #[tokio::test]
    async fn protects_active_root_pid_descendant_tree_and_active_worktrees() {
        let tmp = TempDir::new().unwrap();
        let wt_active = tmp.path().join("wt-active");
        let wt_stale = tmp.path().join("wt-stale");
        let outside_dir = tmp.path().join("outside-mcp-cwd");
        for d in [&wt_active, &wt_stale, &outside_dir] {
            std::fs::create_dir_all(d).unwrap();
        }

        let exe = std::env::current_exe().expect("current_exe");
        let child_pid_file = tmp.path().join("mcp-child.pid");

        // 1. Active root process (e.g. `claude` without ZEROSIDE_SESSION_ID) whose child
        //    (e.g. MCP server) even has CWD in `wt_stale` — must STILL be protected via PID tree!
        let root_guard = ChildGuard(
            Command::new(&exe)
                .args([
                    "--exact",
                    "process::tests::parent_with_child_helper_subprocess",
                    "--ignored",
                ])
                .current_dir(&outside_dir)
                .env("ZEROSIDE_TEST_SPAWN_CHILD_CWD", &wt_stale)
                .env("ZEROSIDE_TEST_CHILD_PID_FILE", &child_pid_file)
                .spawn()
                .expect("spawn active root helper"),
        );
        let root_pid = root_guard.0.id();

        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        let mcp_child_pid: u32 = loop {
            if let Ok(raw) = std::fs::read_to_string(&child_pid_file)
                && let Ok(pid) = raw.trim().parse::<u32>()
            {
                break pid;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "timed out waiting for child pid file"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        };
        let _mcp_killer = {
            struct RawPidKiller(u32);
            impl Drop for RawPidKiller {
                fn drop(&mut self) {
                    unsafe {
                        libc::kill(self.0 as libc::pid_t, libc::SIGKILL);
                    }
                }
            }
            RawPidKiller(mcp_child_pid)
        };

        // 2. Unrelated helper process (e.g. `git status` from IDE/harness) running inside `wt_active`.
        let active_wt_proc = ChildGuard(
            Command::new(&exe)
                .args([
                    "--exact",
                    "process::tests::sleep_helper_subprocess",
                    "--ignored",
                ])
                .current_dir(&wt_active)
                .env("ZEROSIDE_TEST_HELPER", "1")
                .spawn()
                .expect("spawn active worktree helper"),
        );
        let active_wt_pid = active_wt_proc.0.id();

        // 3. Genuine orphan process running inside `wt_stale` (not descended from `root_pid`).
        let stale_wt_proc = ChildGuard(
            Command::new(&exe)
                .args([
                    "--exact",
                    "process::tests::sleep_helper_subprocess",
                    "--ignored",
                ])
                .current_dir(&wt_stale)
                .env("ZEROSIDE_TEST_HELPER", "1")
                .spawn()
                .expect("spawn stale worktree orphan"),
        );
        let stale_wt_pid = stale_wt_proc.0.id();

        tokio::time::sleep(Duration::from_millis(120)).await;
        let root_start = get_pid_start_time(root_pid);

        let provider = ProcessProvider::new();
        let ctx = ScanContext {
            active_root_pids: vec![(root_pid, root_start)],
            active_worktrees: vec![wt_active.clone()],
            // Even if a caller erroneously passed `wt_active` in `stale_worktrees`,
            // `ProcessProvider` must filter it out via `active_worktrees`.
            stale_worktrees: vec![wt_active.clone(), wt_stale.clone()],
            ..Default::default()
        };

        let findings = provider.scan_orphans(&ctx).await.expect("scan_orphans");
        let found_pids: HashSet<u32> = findings
            .iter()
            .filter_map(|f| {
                f.rollback_recipe
                    .get("pid")
                    .and_then(|v| v.as_u64())
                    .map(|p| p as u32)
            })
            .collect();

        assert!(
            !found_pids.contains(&root_pid),
            "active root_pid must never be flagged as orphan"
        );
        assert!(
            !found_pids.contains(&mcp_child_pid),
            "descendant of active root_pid must never be flagged even when CWD is in stale_worktrees"
        );
        assert!(
            !found_pids.contains(&active_wt_pid),
            "process inside active_worktrees must never be flagged as stale-worktree orphan"
        );
        assert!(
            found_pids.contains(&stale_wt_pid),
            "genuine orphan inside stale_worktrees must still be detected"
        );

        // PID reuse guard: if `active_root_pids` carries a mismatched `start_time`,
        // `root_pid` and its child are no longer falsely protected as that session's root.
        let reused_ctx = ScanContext {
            active_root_pids: vec![(
                root_pid,
                Some(root_start.unwrap_or(100).saturating_add(999)),
            )],
            stale_worktrees: vec![wt_stale.clone()],
            ..Default::default()
        };
        let reused_findings = provider
            .scan_orphans(&reused_ctx)
            .await
            .expect("scan_orphans mismatched start_time");
        let reused_pids: HashSet<u32> = reused_findings
            .iter()
            .filter_map(|f| {
                f.rollback_recipe
                    .get("pid")
                    .and_then(|v| v.as_u64())
                    .map(|p| p as u32)
            })
            .collect();
        assert!(
            reused_pids.contains(&mcp_child_pid),
            "mismatched root_pid_start_time must not protect descendants under a recycled PID"
        );
    }

    #[test]
    fn cli_session_id_extraction_and_script_path_recognition() {
        let os_args = |items: &[&str]| -> Vec<std::ffi::OsString> {
            items.iter().map(std::ffi::OsString::from).collect()
        };

        let extracted = extract_cli_session_ids(&os_args(&[
            "/opt/homebrew/bin/claude",
            "--output-format",
            "stream-json",
            "--resume=36bfef37-bb28-40ff-b7c1-56faaa221e26",
            "--session-id",
            "sess-explicit-2",
            "--conversation-id=conv-codex-3",
            "--resume",
            "--not-a-session-id",
        ]));
        assert_eq!(
            extracted,
            vec![
                "36bfef37-bb28-40ff-b7c1-56faaa221e26".to_string(),
                "sess-explicit-2".to_string(),
                "conv-codex-3".to_string(),
            ]
        );

        for base in [
            "cursor-agent-sea",
            "cursor-agent-worker-sea",
            "codex-exec-server",
            "codex-code-mode-host",
        ] {
            assert!(is_known_coding_agent_basename(base));
        }

        for script in [
            "/Users/u/.local/share/cursor-agent/versions/2026.12.10/index.js",
            "/opt/homebrew/Caskroom/cursor-cli/2026.12.15/dist-package/index.js",
            "/Users/u/.npm/lib/node_modules/@openai/codex/bin/codex.js",
            "/Users/u/.npm/lib/node_modules/@anthropic-ai/claude-code/cli.js",
            "/Users/u/.local/share/claude/versions/2.1.357",
        ] {
            assert!(
                is_known_coding_agent_script_path(script),
                "expected `{script}` to match coding agent script path"
            );
        }
        assert!(!is_known_coding_agent_script_path(
            "/Users/u/.local/bin/codegraph-remote"
        ));

        assert!(is_agent_mcp_server_subcommand(&os_args(&[
            "claude", "mcp", "serve"
        ])));
        assert!(is_agent_mcp_server_subcommand(&os_args(&[
            "codex",
            "mcp-server"
        ])));
        assert!(!is_agent_mcp_server_subcommand(&os_args(&[
            "claude",
            "--mcp-config",
            "/Users/u/.claude/mcp-servers.json"
        ])));
        assert!(!is_agent_mcp_server_subcommand(&os_args(&[
            "codex",
            "-c",
            "mcp_servers.codegraph.enabled=true"
        ])));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn protects_live_agent_with_ended_env_resumed_session_symlink_deleted_cwd_and_cleanup_gate()
     {
        use zeroside_core::ResourceState;

        let tmp = TempDir::new().unwrap();
        let bin_dir = tmp.path().join("bins");
        let real_ws = tmp.path().join("real-ws");
        let wt_active = real_ws.join(".agents/worktrees/dsh-live-1");
        let ephemeral_sub = wt_active.join("ephemeral-build");
        std::fs::create_dir_all(&bin_dir).unwrap();
        std::fs::create_dir_all(&ephemeral_sub).unwrap();

        let symlink_ws = tmp.path().join("link-ws");
        std::os::unix::fs::symlink(&real_ws, &symlink_ws).unwrap();
        let symlink_ephemeral_sub = symlink_ws
            .join(".agents/worktrees/dsh-live-1")
            .join("ephemeral-build");

        let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
        let claude_src = bin_dir.join("claude.rs");
        let claude_bin = bin_dir.join("claude");
        let helper_src = bin_dir.join("mcp_helper.rs");
        let helper_bin = bin_dir.join("mcp-server-helper");

        std::fs::write(
            &helper_src,
            "fn main() { std::thread::sleep(std::time::Duration::from_secs(30)); }\n",
        )
        .unwrap();
        std::fs::write(
            &claude_src,
            r#"
fn main() {
    let args: Vec<String> = std::env::args().collect();
    if let Some(pos) = args.iter().position(|a| a == "--spawn-child") {
        let child_bin = &args[pos + 1];
        let pid_file = &args[pos + 2];
        let child = std::process::Command::new(child_bin).spawn().unwrap();
        std::fs::write(pid_file, child.id().to_string()).unwrap();
    }
    std::thread::sleep(std::time::Duration::from_secs(30));
}
"#,
        )
        .unwrap();

        for (src, out_bin) in [(&helper_src, &helper_bin), (&claude_src, &claude_bin)] {
            let status = Command::new(&rustc)
                .args([
                    "--edition",
                    "2021",
                    src.to_str().unwrap(),
                    "-o",
                    out_bin.to_str().unwrap(),
                ])
                .status()
                .expect("compile test helper");
            assert!(status.success());
        }

        let child_pid_file = tmp.path().join("claude-child.pid");
        let resumed_sid = format!("resumed-live-{}", new_id());
        let ended_outer_sid = format!("ended-outer-{}", new_id());

        // 1. Live `claude` carrying an ENDED outer `ZEROSIDE_SESSION_ID` AND `--resume=<resumed_sid>`.
        let claude_guard = ChildGuard(
            Command::new(&claude_bin)
                .args([
                    &format!("--resume={resumed_sid}"),
                    "--spawn-child",
                    helper_bin.to_str().unwrap(),
                    child_pid_file.to_str().unwrap(),
                ])
                .current_dir(&wt_active)
                .env(SESSION_ENV_KEY, &ended_outer_sid)
                .spawn()
                .expect("spawn mock claude"),
        );
        let claude_pid = claude_guard.0.id();

        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let child_pid: u32 = loop {
            if let Ok(raw) = std::fs::read_to_string(&child_pid_file)
                && let Ok(pid) = raw.trim().parse::<u32>()
            {
                break pid;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "timed out waiting for claude child pid"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        };
        struct RawKiller(u32);
        impl Drop for RawKiller {
            fn drop(&mut self) {
                unsafe {
                    libc::kill(self.0 as libc::pid_t, libc::SIGKILL);
                }
            }
        }
        let _child_killer = RawKiller(child_pid);

        // 2. Separate daemonized/independent helper carrying `ZEROSIDE_SESSION_ID=<resumed_sid>`
        //    before `ledger.db` marks `<resumed_sid>` active.
        let resumed_daemon_guard = ChildGuard(
            Command::new(&helper_bin)
                .current_dir(tmp.path())
                .env(SESSION_ENV_KEY, &resumed_sid)
                .spawn()
                .expect("spawn resumed session helper"),
        );
        let resumed_daemon_pid = resumed_daemon_guard.0.id();

        // 3. MCP helper started inside `symlink_ephemeral_sub` (via symlink!), then `ephemeral_sub`
        //    is deleted so `!proc_cwd.exists()` would normally trigger Rule 3 AutoClean unless
        //    `canonicalize_lossy` matches `wt_active`.
        let deleted_sub_guard = ChildGuard(
            Command::new(&helper_bin)
                .current_dir(&symlink_ephemeral_sub)
                .env_remove(SESSION_ENV_KEY)
                .spawn()
                .expect("spawn symlink ephemeral sub helper"),
        );
        let deleted_sub_pid = deleted_sub_guard.0.id();
        tokio::time::sleep(Duration::from_millis(120)).await;
        std::fs::remove_dir_all(&ephemeral_sub).unwrap();
        assert!(!symlink_ephemeral_sub.exists());

        // `ActiveRuntimeGuard` must protect `claude_pid`, `child_pid`, `resumed_sid`, and `wt_active`.
        let guard = ActiveRuntimeGuard::capture(&[], &[], &[]);
        assert!(guard.protects_pid(claude_pid));
        assert!(guard.protects_pid(child_pid));
        assert!(guard.protects_session(&resumed_sid));
        assert!(guard.protects_path(&symlink_ephemeral_sub));
        assert!(
            find_live_coding_agents_under_dir(&wt_active)
                .iter()
                .any(|p| p.pid == claude_pid || p.pid == child_pid)
        );

        let provider = ProcessProvider::new();
        let findings = provider
            .scan_orphans(&ScanContext::default())
            .await
            .expect("scan_orphans");
        let found_pids: HashSet<u32> = findings
            .iter()
            .filter_map(|f| {
                f.rollback_recipe
                    .get("pid")
                    .and_then(|v| v.as_u64())
                    .map(|p| p as u32)
            })
            .collect();

        assert!(
            !found_pids.contains(&claude_pid),
            "live coding agent carrying ended ZEROSIDE_SESSION_ID must never be flagged"
        );
        assert!(
            !found_pids.contains(&child_pid),
            "child of live coding agent must never be flagged"
        );
        assert!(
            !found_pids.contains(&resumed_daemon_pid),
            "process tagged by `--resume=<sid>` of a live coding agent must not be flagged as ended"
        );
        assert!(
            !found_pids.contains(&deleted_sub_pid),
            "process whose deleted CWD subdir sits inside symlinked active worktree must not be flagged"
        );

        // Non-force `ProcessProvider::cleanup` must refuse to kill `child_pid` (descendant of live `claude`),
        // whereas `CleanupMode::Force` overrides the gate.
        let child_start = get_pid_start_time(child_pid);
        let child_rec = ResourceRecord {
            id: new_id(),
            provider: "process".into(),
            kind: ResourceKind::Process,
            target_key: format!("pid:{child_pid}:{}", child_start.unwrap_or(0)),
            display_name: format!("mcp-server-helper (pid {child_pid})"),
            trigger_cmd: None,
            confidence: Confidence::High,
            risk_level: RiskLevel::Low,
            state: ResourceState::Active,
            memory_bytes: 0,
            disk_bytes: 0,
            rollback_recipe: serde_json::json!({
                "pid": child_pid,
                "start_time": child_start,
                "grace_ms": 500,
            }),
            created_at: now_unix_secs(),
            updated_at: now_unix_secs(),
        };
        let cleanup_ctx = CleanupContext::new(tmp.path().join("trash"));
        let soft_rcpt = provider
            .cleanup(&child_rec, CleanupMode::SoftTrash, &cleanup_ctx)
            .await
            .expect("soft cleanup");
        assert_eq!(soft_rcpt.status, ReceiptStatus::Failed);
        assert!(is_pid_alive_with_start(child_pid, child_start));

        let force_rcpt = provider
            .cleanup(&child_rec, CleanupMode::Force, &cleanup_ctx)
            .await
            .expect("force cleanup");
        assert_eq!(force_rcpt.status, ReceiptStatus::Success);
    }

    #[test]
    fn mcp_server_subcommand_and_js_runtime_flag_parsing_handles_active_and_passive_boundaries() {
        let os_vec = |items: &[&str]| -> Vec<std::ffi::OsString> {
            items.iter().map(std::ffi::OsString::from).collect()
        };

        // 1. Active session flags and value-taking flags must NOT be misclassified as passive MCP servers.
        for active_cmd in [
            &["claude", "-p", "mcp-server"][..],
            &["claude", "--print", "mcp-server"],
            &["claude", "-p", "mcp", "serve"],
            &["claude", "--resume", "mcp-server"],
            &["claude", "-r", "mcp-server"],
            &["claude", "--continue", "--add-dir", "mcp-server"],
            &["claude", "-c", "--add-dir", "mcp-server"],
            &[
                "claude",
                "--input-format",
                "stream-json",
                "--output-format",
                "stream-json",
            ],
            &["claude", "--system-prompt", "mcp-server"],
            &["claude", "--append-system-prompt", "mcp", "serve"],
            &["claude", "--add-dir", "mcp-server"],
            &["claude", "--plugin-dir", "mcp-server"],
            &["claude", "--allowedTools", "Bash", "mcp-server"],
            &["claude", "--disallowedTools", "Edit", "mcp-server"],
            &["claude", "--tools", "Bash", "mcp-server"],
            &["claude", "--agents", "{\"r\":{}}", "mcp-server"],
            &["codex", "-C", "mcp-server"],
            &["codex", "--cd", "mcp-server"],
            &["claude", "mcp", "list"],
        ] {
            let cmd = os_vec(active_cmd);
            assert!(
                !is_agent_mcp_server_subcommand(&cmd),
                "active agent cmd {active_cmd:?} must NOT match passive MCP server subcommand"
            );
            assert!(
                is_live_coding_agent_parts(active_cmd[0], None, &cmd),
                "active agent cmd {active_cmd:?} must be recognized as live coding agent"
            );
        }

        // 2. Genuine passive MCP server invocations (including with global config/dir flags or JS preload flags).
        for passive_cmd in [
            &["claude", "mcp", "serve"][..],
            &["claude", "-d", "mcp", "serve"],
            &["claude", "--debug", "hooks", "mcp", "serve"],
            &["claude", "mcp", "-d", "serve"],
            &["claude", "mcp", "--verbose", "serve"],
            &["claude", "--mcp-config", "./mcp.json", "mcp", "serve"],
            &["codex", "mcp-server"],
            &["codex", "-c", "model=\"o3\"", "mcp-server"],
            &["codex", "-p", "work", "mcp-server"],
            &["codex", "-C", "/tmp/workspace", "mcp-server"],
            &["codex", "--cd", "/tmp/workspace", "mcp-server"],
            &[
                "node",
                "-r",
                "./preload.js",
                "/usr/local/lib/node_modules/@anthropic-ai/claude-code/cli.js",
                "mcp",
                "serve",
            ],
            &[
                "node",
                "--require",
                "./hook.js",
                "/opt/homebrew/lib/node_modules/@openai/codex/bin/codex.js",
                "mcp-server",
            ],
        ] {
            let cmd = os_vec(passive_cmd);
            assert!(
                is_agent_mcp_server_subcommand(&cmd),
                "passive MCP cmd {passive_cmd:?} MUST match passive MCP server subcommand"
            );
            assert!(
                !is_live_coding_agent_parts(passive_cmd[0], None, &cmd),
                "passive MCP cmd {passive_cmd:?} must NOT be classified as a live coding agent"
            );
        }

        // 2b. Claude variadic `--add-dir`, `-c` (`--continue`), and `claude mcp-server` (initial prompt,
        // NOT a Claude subcommand) must all be treated as active Claude Code sessions.
        for claude_active_variadic in [
            &["claude", "mcp-server"][..],
            &["claude", "--add-dir", "./a", "mcp-server"],
            &["claude", "--add-dir", "./a", "mcp", "serve"],
            &["claude", "-c", "foo", "mcp", "serve"],
        ] {
            let cmd = os_vec(claude_active_variadic);
            assert!(
                !is_agent_mcp_server_subcommand(&cmd),
                "active Claude cmd {claude_active_variadic:?} must NOT match passive MCP server"
            );
            assert!(
                is_live_coding_agent_parts("claude", None, &cmd),
                "active Claude cmd {claude_active_variadic:?} must be classified as live agent"
            );
        }

        // 3. Node / Bun value-taking runtime flags before the coding agent script must still detect the live agent.
        for (name, exe, js_cmd) in [
            (
                "node",
                Some("/opt/homebrew/bin/node"),
                &[
                    "node",
                    "-r",
                    "./preload.js",
                    "/usr/local/lib/node_modules/@anthropic-ai/claude-code/cli.js",
                    "-p",
                    "mcp-server",
                ][..],
            ),
            (
                "node",
                Some("/opt/homebrew/bin/node"),
                &[
                    "node",
                    "--require",
                    "./hook.js",
                    "--import",
                    "./otel.mjs",
                    "-C",
                    "production",
                    "/opt/homebrew/lib/node_modules/@openai/codex/bin/codex.js",
                    "--resume",
                    "sess-1",
                ],
            ),
            (
                "bun",
                Some("/Users/u/.bun/bin/bun"),
                &[
                    "bun",
                    "--preload",
                    "./setup.ts",
                    "-p",
                    "3000",
                    "/Users/u/.bun/install/global/node_modules/@anthropic-ai/claude-code/cli.js",
                ],
            ),
            (
                "bun",
                Some("/Users/u/.bun/bin/bun"),
                &[
                    "bun",
                    "run",
                    "--preload",
                    "./setup.ts",
                    "/Users/u/.bun/install/global/node_modules/@openai/codex/bin/codex.js",
                ],
            ),
            (
                "node",
                Some("/opt/homebrew/bin/node"),
                &[
                    "/Users/u/.local/bin/agent",
                    "--disable-sigusr1",
                    "-r",
                    "./preload.js",
                    "/Users/u/.local/share/cursor-agent/versions/2026.12.10/index.js",
                    "acp",
                ],
            ),
        ] {
            let cmd = os_vec(js_cmd);
            assert!(
                is_live_coding_agent_parts(name, exe, &cmd),
                "JS runtime agent cmd {js_cmd:?} must be recognized as a live coding agent"
            );
        }

        // 4. Non-agent Node/Bun scripts or `-e`/`--eval`/`-p`/`--print` inline evaluations
        // (even when passing an agent script path as trailing `process.argv` data!) must NOT match.
        for non_agent in [
            &[
                "node",
                "-e",
                "console.log('/@anthropic-ai/claude-code/cli.js')",
            ][..],
            &[
                "node",
                "-e",
                "console.log(process.argv[1])",
                "/usr/local/lib/node_modules/@anthropic-ai/claude-code/cli.js",
            ],
            &[
                "node",
                "--eval=1",
                "/usr/local/lib/node_modules/@anthropic-ai/claude-code/cli.js",
            ],
            &[
                "node",
                "-p",
                "process.argv[1]",
                "/opt/homebrew/lib/node_modules/@openai/codex/bin/codex.js",
            ],
            &[
                "bun",
                "-e",
                "1",
                "/Users/u/.bun/install/global/node_modules/@anthropic-ai/claude-code/cli.js",
            ],
            &[
                "node",
                "-r",
                "./preload.js",
                "/tmp/my-tool.js",
                "/@anthropic-ai/claude-code/cli.js",
            ],
            &["nodemon", "/tmp/server.js"],
        ] {
            let cmd = os_vec(non_agent);
            assert!(
                !is_live_coding_agent_parts(non_agent[0], None, &cmd),
                "non-agent cmd {non_agent:?} must not match live coding agent"
            );
        }

        // 5. `-r` short resume flag after Node `-r ./preload.js`, `codex resume <sid>`,
        // and `-C`/`--cd`/`--add-dir` workspace extraction.
        assert_eq!(
            extract_cli_session_ids(&os_vec(&[
                "node",
                "-r",
                "./preload.js",
                "/usr/local/lib/node_modules/@anthropic-ai/claude-code/cli.js",
                "-r",
                "sess-short-1",
                "-r=sess-short-2",
            ])),
            vec!["sess-short-1".to_string(), "sess-short-2".to_string()]
        );
        assert_eq!(
            extract_cli_session_ids(&os_vec(&[
                "codex",
                "-C",
                "/tmp",
                "resume",
                "conv-subcmd-3",
                "continue work",
            ])),
            vec!["conv-subcmd-3".to_string()]
        );

        let base = Path::new("/tmp/monorepo");
        assert_eq!(
            extract_cli_workspace_dirs(
                &os_vec(&[
                    "codex",
                    "-C",
                    ".agents/worktrees/dsh-1",
                    "--add-dir",
                    "/tmp/monorepo/.agents/worktrees/dsh-2",
                    "exec",
                    "hi",
                ]),
                Some(base),
            ),
            vec![
                PathBuf::from("/tmp/monorepo/.agents/worktrees/dsh-1"),
                PathBuf::from("/tmp/monorepo/.agents/worktrees/dsh-2"),
            ]
        );
        assert_eq!(
            extract_cli_workspace_dirs(
                &os_vec(&[
                    "claude",
                    "--add-dir",
                    ".agents/worktrees/dsh-a",
                    ".agents/worktrees/dsh-b",
                    "-p",
                    "hi",
                ]),
                Some(base),
            ),
            vec![
                PathBuf::from("/tmp/monorepo/.agents/worktrees/dsh-a"),
                PathBuf::from("/tmp/monorepo/.agents/worktrees/dsh-b"),
            ]
        );
    }

    #[tokio::test]
    async fn terminate_process_and_liveness_checks_treat_unreaped_zombie_as_dead() {
        assert_eq!(
            parse_proc_stat_state("1234 (helper (test) proc) Z 1000 1234 1234 0 -1"),
            Some('Z')
        );
        assert_eq!(
            parse_proc_stat_state("1234 (sleep) S 1000 1234 1234 0 -1"),
            Some('S')
        );

        #[cfg(unix)]
        {
            let mut child = std::process::Command::new("sleep")
                .arg("30")
                .env(INTERNAL_ENV_KEY, "1")
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .expect("spawn sleep child");
            let pid = child.id();
            let start_time = get_pid_start_time(pid);
            assert!(is_pid_alive_with_start(pid, start_time));

            // Terminate WITHOUT calling `child.wait()` first so `child` enters zombie (`Z`) state
            // while still un-reaped by this parent test process.
            let t0 = std::time::Instant::now();
            let terminated = terminate_process(pid, start_time, 3_000)
                .await
                .expect("terminate_process must succeed even while child is an unreaped zombie");
            assert!(terminated);
            assert!(
                t0.elapsed() < Duration::from_millis(2_000),
                "terminate_process must not stall for grace_ms on an unreaped zombie (took {:?})",
                t0.elapsed()
            );
            assert!(
                !is_pid_alive_with_start(pid, start_time),
                "unreaped zombie child must not be reported alive"
            );

            let _ = child.wait();
        }
    }
}
