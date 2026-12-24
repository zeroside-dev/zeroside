use anyhow::Result;
use serde::Serialize;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use zeroside_adapters::{AgentKind, HookStatusDetail, agent_hook_hint, inspect_agent_hooks};
use zeroside_core::{
    INTERNAL_ENV_KEY, Ledger, LedgerHealth, ResourceStateCounts, RootKind, RootStatus,
    TrashManager, ZerosideConfig, effective_home_dir,
};

const TOOL_PROBE_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, Serialize)]
pub struct DoctorReport {
    pub healthy: bool,
    pub state_dir: PathBuf,
    pub config: ConfigCheck,
    pub ledger: LedgerCheck,
    pub trash: TrashCheck,
    pub snapshots: SnapshotsCheck,
    pub daemon: crate::daemon::DaemonStatus,
    pub service: crate::service::ServiceStatusReport,
    pub agent_hooks: Vec<HookStatusDetail>,
    pub tools: Vec<ToolProbe>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ConfigCheck {
    pub config_path: PathBuf,
    pub exists: bool,
    pub session_grace_secs: u64,
    pub session_ttl_secs: u64,
    pub trash_ttl_days: u32,
    pub ledger_retention_days: u32,
    pub ephemeral_prefix: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct LedgerCheck {
    pub db_path: PathBuf,
    pub exists: bool,
    pub health: Option<LedgerHealth>,
    pub resource_counts: ResourceStateCounts,
    pub session_counts: SessionSummary,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct SessionSummary {
    pub active: usize,
    pub ended: usize,
    pub crashed: usize,
    pub cleaned: usize,
    pub total: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct TrashCheck {
    pub trash_dir: PathBuf,
    pub exists: bool,
    pub entry_count: usize,
    pub total_bytes: u64,
    pub incomplete_staging_dirs: usize,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SnapshotsCheck {
    pub snapshots_dir: PathBuf,
    pub exists: bool,
    pub file_count: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct ToolProbe {
    pub name: String,
    pub available: bool,
    pub version: Option<String>,
    pub timed_out: bool,
}

#[allow(dead_code)]
pub async fn run_doctor(
    cfg: &ZerosideConfig,
    db_path: &Path,
    trash_dir: &Path,
) -> Result<DoctorReport> {
    let home = effective_home_dir();
    run_doctor_with_home(cfg, db_path, trash_dir, &home).await
}

pub(crate) async fn run_doctor_with_home(
    cfg: &ZerosideConfig,
    db_path: &Path,
    trash_dir: &Path,
    home_dir: &Path,
) -> Result<DoctorReport> {
    let config = ConfigCheck {
        config_path: cfg.config_path(),
        exists: cfg.config_path().is_file(),
        session_grace_secs: cfg.session_grace_secs,
        session_ttl_secs: cfg.session_ttl_secs,
        trash_ttl_days: cfg.trash_ttl_days,
        ledger_retention_days: cfg.ledger_retention_days,
        ephemeral_prefix: cfg.ephemeral_prefix,
    };

    let ledger = inspect_ledger(db_path);
    let trash = inspect_trash(trash_dir);
    let snapshots = inspect_snapshots(&cfg.snapshots_dir());
    let daemon = crate::daemon::query_daemon_status(cfg).await;
    let service = if home_dir == effective_home_dir() {
        crate::service::inspect_service_status(None)
    } else {
        let custom_dir = service_dir_in_home(crate::service::ServiceBackend::current(), home_dir);
        crate::service::inspect_service_status(custom_dir.as_deref())
    };

    let agent_hooks = AgentKind::all()
        .iter()
        .copied()
        .map(|kind| {
            let config_path = agent_config_path_in_home(kind, home_dir);
            inspect_agent_hooks(kind, &config_path)
        })
        .collect();

    let tools = probe_external_tools().await;

    let ledger_ok = !ledger.exists || ledger.health.as_ref().is_some_and(|h| h.ok);
    let healthy = ledger_ok && ledger.error.is_none() && trash.error.is_none();

    Ok(DoctorReport {
        healthy,
        state_dir: cfg.state_dir.clone(),
        config,
        ledger,
        trash,
        snapshots,
        daemon,
        service,
        agent_hooks,
        tools,
    })
}

fn agent_config_path_in_home(agent: AgentKind, home_dir: &Path) -> PathBuf {
    match agent {
        AgentKind::ClaudeCode => home_dir.join(".claude").join("settings.json"),
        AgentKind::Codex => home_dir.join(".codex").join("hooks.json"),
        AgentKind::Cursor => home_dir.join(".cursor").join("hooks.json"),
        AgentKind::OpenCode => home_dir
            .join(".config")
            .join("opencode")
            .join("opencode.json"),
    }
}

fn service_dir_in_home(
    backend: crate::service::ServiceBackend,
    home_dir: &Path,
) -> Option<PathBuf> {
    match backend {
        crate::service::ServiceBackend::Launchd => {
            Some(home_dir.join("Library").join("LaunchAgents"))
        }
        crate::service::ServiceBackend::SystemdUser => {
            Some(home_dir.join(".config").join("systemd").join("user"))
        }
        crate::service::ServiceBackend::Unsupported => None,
    }
}

pub async fn handle_doctor(
    cfg: &ZerosideConfig,
    db_path: &Path,
    trash_dir: &Path,
    json: bool,
) -> Result<()> {
    let report = run_doctor(cfg, db_path, trash_dir).await?;
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }

    print!("{}", format_doctor_report(&report));
    Ok(())
}

pub(crate) fn format_doctor_report(report: &DoctorReport) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "zeroside doctor ({})",
        if report.healthy {
            "healthy"
        } else {
            "issues detected"
        }
    );
    let _ = writeln!(out, "  state_dir: {}", report.state_dir.display());
    let _ = writeln!(
        out,
        "  config:    {} ({})",
        report.config.config_path.display(),
        if report.config.exists {
            "loaded"
        } else {
            "defaults"
        }
    );

    if report.ledger.exists {
        if let Some(ref health) = report.ledger.health {
            let _ = writeln!(
                out,
                "  ledger:    {} (ok={}, v{}, mode={}, {}, active_unreachable={}, quarantined={}, promoted={}, cleaned={}, ignored={})",
                report.ledger.db_path.display(),
                health.ok,
                health.schema_version,
                health.journal_mode,
                crate::shared::format_bytes(health.db_bytes),
                report.ledger.resource_counts.active_unreachable,
                report.ledger.resource_counts.quarantined,
                report.ledger.resource_counts.promoted,
                report.ledger.resource_counts.cleaned,
                report.ledger.resource_counts.ignored,
            );
        } else if let Some(ref err) = report.ledger.error {
            let _ = writeln!(
                out,
                "  ledger:    {} (error: {err})",
                report.ledger.db_path.display()
            );
        }
    } else {
        let _ = writeln!(
            out,
            "  ledger:    {} (not initialized yet)",
            report.ledger.db_path.display()
        );
    }

    let _ = writeln!(
        out,
        "  trash:     {} ({} entries, {}, incomplete_staging={})",
        report.trash.trash_dir.display(),
        report.trash.entry_count,
        crate::shared::format_bytes(report.trash.total_bytes),
        report.trash.incomplete_staging_dirs
    );
    let _ = writeln!(
        out,
        "  snapshots: {} ({} file(s))",
        report.snapshots.snapshots_dir.display(),
        report.snapshots.file_count
    );
    let _ = writeln!(
        out,
        "  daemon:    {} (socket={})",
        if report.daemon.running {
            format!(
                "running pid={}",
                report
                    .daemon
                    .pid
                    .map(|p| p.to_string())
                    .unwrap_or_else(|| "?".into())
            )
        } else {
            "stopped".into()
        },
        report.daemon.socket_path.display()
    );
    let _ = writeln!(
        out,
        "  service:   {:?} ({}, {})",
        report.service.backend,
        if report.service.installed {
            "installed"
        } else {
            "not installed"
        },
        report.service.unit_path.display()
    );

    let _ = writeln!(out, "  hooks:");
    for hook in &report.agent_hooks {
        let _ = writeln!(
            out,
            "    - {:<11} detected={:<5} configured={:<5} ({}/{}) bin_ok={:<5} {}",
            hook.agent.as_str(),
            hook.detected,
            hook.configured,
            hook.configured_events,
            hook.expected_events,
            hook.bin_exists,
            hook.config_path.display()
        );
        if (hook.detected || hook.configured)
            && let Some(hint) = agent_hook_hint(hook.agent)
        {
            let _ = writeln!(out, "      note: {hint}");
        }
    }

    let _ = writeln!(out, "  tools:");
    for tool in &report.tools {
        let status = if tool.timed_out {
            "timeout".to_string()
        } else if tool.available {
            tool.version
                .clone()
                .unwrap_or_else(|| "available".to_string())
        } else {
            "not found".to_string()
        };
        let _ = writeln!(out, "    - {:<10} {}", tool.name, status);
    }

    out
}

fn inspect_ledger(db_path: &Path) -> LedgerCheck {
    if !db_path.is_file() {
        return LedgerCheck {
            db_path: db_path.to_path_buf(),
            exists: false,
            health: None,
            resource_counts: ResourceStateCounts::default(),
            session_counts: SessionSummary::default(),
            error: None,
        };
    }

    match Ledger::open(db_path) {
        Ok(ledger) => {
            let health = ledger.check_integrity();
            let counts = ledger.count_resources_by_state();
            let roots = ledger.list_roots(None);

            let mut session_counts = SessionSummary::default();
            if let Ok(roots) = roots {
                for root in roots {
                    if root.kind != RootKind::Session {
                        continue;
                    }
                    session_counts.total += 1;
                    match root.status {
                        RootStatus::Active => session_counts.active += 1,
                        RootStatus::Ended => session_counts.ended += 1,
                        RootStatus::Crashed => session_counts.crashed += 1,
                        RootStatus::Cleaned => session_counts.cleaned += 1,
                    }
                }
            }

            let error = health
                .as_ref()
                .err()
                .or_else(|| counts.as_ref().err())
                .map(|e| e.to_string());
            LedgerCheck {
                db_path: db_path.to_path_buf(),
                exists: true,
                health: health.ok(),
                resource_counts: counts.unwrap_or_default(),
                session_counts,
                error,
            }
        }
        Err(err) => LedgerCheck {
            db_path: db_path.to_path_buf(),
            exists: true,
            health: None,
            resource_counts: ResourceStateCounts::default(),
            session_counts: SessionSummary::default(),
            error: Some(err.to_string()),
        },
    }
}

fn inspect_trash(trash_dir: &Path) -> TrashCheck {
    let exists = trash_dir.is_dir();
    if !exists {
        return TrashCheck {
            trash_dir: trash_dir.to_path_buf(),
            exists: false,
            entry_count: 0,
            total_bytes: 0,
            incomplete_staging_dirs: 0,
            error: None,
        };
    }

    let manager = TrashManager::new(trash_dir.to_path_buf());
    let incomplete_staging_dirs = count_incomplete_staging_dirs(trash_dir);
    match manager.list_entries() {
        Ok(entries) => {
            let total_bytes = entries.iter().map(|e| e.size_bytes).sum();
            TrashCheck {
                trash_dir: trash_dir.to_path_buf(),
                exists: true,
                entry_count: entries.len(),
                total_bytes,
                incomplete_staging_dirs,
                error: None,
            }
        }
        Err(err) => TrashCheck {
            trash_dir: trash_dir.to_path_buf(),
            exists: true,
            entry_count: 0,
            total_bytes: 0,
            incomplete_staging_dirs,
            error: Some(err.to_string()),
        },
    }
}

fn count_incomplete_staging_dirs(trash_dir: &Path) -> usize {
    let Ok(rd) = std::fs::read_dir(trash_dir) else {
        return 0;
    };
    let mut count = 0usize;
    for entry in rd.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_dir()
            && entry
                .file_name()
                .to_str()
                .is_some_and(|n| n.contains(".tmp."))
        {
            count += 1;
        }
    }
    count
}

fn inspect_snapshots(snapshots_dir: &Path) -> SnapshotsCheck {
    let exists = snapshots_dir.is_dir();
    let mut file_count = 0usize;
    if exists && let Ok(rd) = std::fs::read_dir(snapshots_dir) {
        for entry in rd.flatten() {
            if entry.file_type().is_ok_and(|ft| ft.is_file()) {
                file_count += 1;
            }
        }
    }
    SnapshotsCheck {
        snapshots_dir: snapshots_dir.to_path_buf(),
        exists,
        file_count,
    }
}

async fn probe_external_tools() -> Vec<ToolProbe> {
    let specs: &[(&str, &[&str])] = &[
        ("git", &["--version"]),
        ("docker", &["--version"]),
        ("brew", &["--version"]),
        ("npm", &["--version"]),
        ("cargo", &["--version"]),
        ("uv", &["--version"]),
        ("limactl", &["--version"]),
        ("xcrun", &["--version"]),
        ("adb", &["version"]),
    ];

    let mut join_set = tokio::task::JoinSet::new();
    for &(name, args) in specs {
        join_set.spawn(async move { probe_single_tool(name, args).await });
    }

    let mut results = Vec::with_capacity(specs.len());
    while let Some(res) = join_set.join_next().await {
        if let Ok(probe) = res {
            results.push(probe);
        }
    }

    let order: std::collections::HashMap<&str, usize> = specs
        .iter()
        .enumerate()
        .map(|(i, (name, _))| (*name, i))
        .collect();
    results.sort_by_key(|p| order.get(p.name.as_str()).copied().unwrap_or(usize::MAX));
    results
}

async fn probe_single_tool(program: &str, args: &[&str]) -> ToolProbe {
    let mut cmd = tokio::process::Command::new(program);
    cmd.args(args)
        .env(INTERNAL_ENV_KEY, "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let fut = cmd.output();
    match tokio::time::timeout(TOOL_PROBE_TIMEOUT, fut).await {
        Ok(Ok(out)) => {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            let first_line = stdout
                .lines()
                .chain(stderr.lines())
                .map(str::trim)
                .find(|l| !l.is_empty())
                .map(|l| crate::shared::truncate(l, 80));
            ToolProbe {
                name: program.to_string(),
                available: out.status.success(),
                version: first_line,
                timed_out: false,
            }
        }
        Ok(Err(_)) => ToolProbe {
            name: program.to_string(),
            available: false,
            version: None,
            timed_out: false,
        },
        Err(_) => ToolProbe {
            name: program.to_string(),
            available: false,
            version: None,
            timed_out: true,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;
    use zeroside_adapters::{AgentKind, install_agent_hooks};
    use zeroside_core::{
        Confidence, ResourceKind, ResourceRecord, ResourceState, RiskLevel, new_id, now_unix_secs,
    };

    #[tokio::test]
    async fn doctor_reports_missing_and_populated_state_cleanly_in_isolated_home() {
        let tmp = TempDir::new().unwrap();
        let fake_home = tmp.path().join("home");
        let state_dir = tmp.path().join("state");
        std::fs::create_dir_all(&fake_home).unwrap();
        std::fs::create_dir_all(&state_dir).unwrap();

        let cfg = ZerosideConfig::from_state_dir(state_dir.clone()).unwrap();
        let db_path = cfg.ledger_path();
        let trash_dir = cfg.trash_dir();

        // 1. Fresh state_dir without DB stays read-only and healthy.
        let initial = run_doctor_with_home(&cfg, &db_path, &trash_dir, &fake_home)
            .await
            .unwrap();
        assert!(initial.healthy);
        assert!(!initial.ledger.exists);
        assert!(!db_path.exists());
        assert_eq!(initial.agent_hooks.len(), 4);
        assert!(initial.agent_hooks.iter().all(|h| !h.configured));

        // 2. Populate DB, trash staging dir, and agent hook config in isolated HOME.
        let ledger = Ledger::open(&db_path).unwrap();
        let now = now_unix_secs();
        let res_id = ledger
            .upsert_resource(&ResourceRecord {
                id: new_id(),
                provider: "temp".into(),
                kind: ResourceKind::FsEntry,
                target_key: "/tmp/doctor-test.tmp".into(),
                display_name: "doctor-test.tmp".into(),
                trigger_cmd: None,
                confidence: Confidence::Exact,
                risk_level: RiskLevel::Low,
                state: ResourceState::Active,
                memory_bytes: 0,
                disk_bytes: 10,
                rollback_recipe: serde_json::json!({}),
                created_at: now,
                updated_at: now,
            })
            .unwrap();
        ledger.ignore_resource(&res_id).unwrap();
        drop(ledger);

        std::fs::create_dir_all(trash_dir.join("rcpt-1.tmp.abc")).unwrap();
        let claude_cfg = fake_home.join(".claude").join("settings.json");
        let exe = std::env::current_exe().unwrap();
        install_agent_hooks(AgentKind::ClaudeCode, &claude_cfg, exe.to_str().unwrap()).unwrap();

        let populated = run_doctor_with_home(&cfg, &db_path, &trash_dir, &fake_home)
            .await
            .unwrap();
        assert!(populated.healthy);
        assert!(populated.ledger.exists);
        assert!(populated.ledger.health.as_ref().unwrap().ok);
        assert_eq!(populated.ledger.resource_counts.ignored, 1);
        assert_eq!(populated.trash.incomplete_staging_dirs, 1);
        let claude_hook = populated
            .agent_hooks
            .iter()
            .find(|h| h.agent == AgentKind::ClaudeCode)
            .unwrap();
        assert!(claude_hook.detected);
        assert!(claude_hook.configured);
        assert!(claude_hook.bin_exists);
        assert!(populated.tools.iter().any(|t| t.name == "git"));

        // 3. Codex detected -> human-readable doctor output includes `/hooks` trust hint.
        let codex_cfg = fake_home.join(".codex").join("hooks.json");
        install_agent_hooks(AgentKind::Codex, &codex_cfg, exe.to_str().unwrap()).unwrap();
        let with_codex = run_doctor_with_home(&cfg, &db_path, &trash_dir, &fake_home)
            .await
            .unwrap();
        let human = format_doctor_report(&with_codex);
        assert!(human.contains("/hooks"));
        assert!(human.contains("zeroside wrap --agent codex -- codex"));
    }
}
