mod cgroup;
mod daemon;
mod doctor;
mod mcp;
mod promote;
mod service;
mod shared;
mod trash_cmd;
mod tui;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand, ValueEnum};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use tracing_subscriber::EnvFilter;
use zeroside_adapters::{
    AgentKind, HookEvent, HookStatusDetail, agent_hook_hint, default_agent_config_paths,
    detect_agent_ancestor_pid, detect_installed_agents, inspect_agent_hooks, install_agent_hooks,
    parse_hook_payload, uninstall_agent_hooks,
};
use zeroside_ast::{analyze_shell_command, extract_command_from_argv};
use zeroside_core::{
    Confidence, GcRoot, Ledger, PolicyEngine, ReceiptStatus, ResourceRecord, RootKind, RootStatus,
    SESSION_ENV_KEY, Scope, TrashManager, ZerosideConfig, effective_home_dir, new_id,
    now_unix_secs, short_id,
};
use zeroside_providers::{CleanupContext, Snapshot};

const CONCURRENT_SNAPSHOT_WINDOW_SECS: i64 = 120;

#[derive(Debug, Parser)]
#[command(
    name = "zeroside",
    version,
    about = "Host-native garbage collector for AI coding agents"
)]
struct Cli {
    /// Emit machine-readable JSON output.
    #[arg(long, global = true)]
    json: bool,

    /// Override base zeroside state directory (default: ~/.zeroside).
    #[arg(long, global = true, env = "ZEROSIDE_STATE_DIR")]
    state_dir: Option<PathBuf>,

    /// Override path to the SQLite ledger database.
    #[arg(long, global = true)]
    db: Option<PathBuf>,

    /// Override path to the quarantine trash directory.
    #[arg(long, global = true)]
    trash_dir: Option<PathBuf>,

    /// Enable verbose diagnostic logging.
    #[arg(short, long, global = true)]
    verbose: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Zero-setup scan for zombie MCP servers, orphan processes, VMs, stale worktrees, containers, simulators, temp files, and caches.
    Scan {
        /// Restrict git worktree and temp inspection to a specific repository (disables global workspace/cache roots).
        #[arg(long)]
        repo: Option<PathBuf>,
        /// Additional workspace parent directory to scan for repos with worktrees.
        #[arg(long)]
        workspace: Vec<PathBuf>,
        /// Only scan/list specific provider(s) (comma-separated or repeated, e.g. --provider worktree,temp).
        #[arg(long, value_delimiter = ',')]
        provider: Vec<String>,
        /// Skip global agent worktree directories and ephemeral caches; scan only local processes and current repo.
        #[arg(long)]
        local_only: bool,
        /// Do not persist discovered candidates into the SQLite ledger.
        #[arg(long)]
        no_save: bool,
    },
    /// Clean up unreachable resources according to policy (defaults to dry-run preview).
    Clean {
        /// Execute cleanup actions instead of previewing.
        #[arg(long)]
        apply: bool,
        /// Interactively confirm, skip, or promote each candidate.
        #[arg(short, long)]
        interactive: bool,
        /// Confirm non-interactive execution of policy-eligible items (with --apply).
        #[arg(short = 'y', long)]
        yes: bool,
        /// Include PromptReview items (VMs, brew packages, curl-sh scripts, clean merged worktrees) in non-interactive SoftTrash cleanup.
        #[arg(long)]
        include_review: bool,
        /// Force cleanup even for ReportOnly / dirty items (bypassing non-destructive guards).
        #[arg(long)]
        force: bool,
        /// Restrict cleanup to specific provider(s) (comma-separated or repeated).
        #[arg(long, value_delimiter = ',')]
        provider: Vec<String>,
        /// Restrict cleanup to a specific session ID.
        #[arg(long)]
        session: Option<String>,
        /// Clean a specific resource by ID, ID prefix, or target key.
        #[arg(long)]
        id: Option<String>,
        /// Optional repository path for fresh worktree/temp scan.
        #[arg(long)]
        repo: Option<PathBuf>,
        /// Use existing ledger entries without running a fresh host scan first.
        #[arg(long)]
        no_rescan: bool,
    },
    /// List recent cleanup receipts (useful for finding IDs for `zeroside undo`).
    Receipts {
        /// Maximum number of recent receipts to display.
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
    /// Detect installed coding agents and install, inspect, or uninstall lifecycle hooks.
    Init {
        /// Only detect installed agents and report hook status without modifying files.
        #[arg(long)]
        check: bool,
        /// Remove zeroside lifecycle hooks from detected or selected agent configs.
        #[arg(long)]
        uninstall: bool,
        /// Target specific agent(s) instead of auto-detected ones (e.g. --agent claude-code).
        #[arg(long = "agent", value_enum)]
        agents: Vec<CliAgent>,
    },
    /// Fast-path hook entrypoint invoked by Claude Code, Codex CLI, Cursor, or OpenCode.
    Hook {
        #[arg(value_enum)]
        agent: CliAgent,
        #[arg(value_enum)]
        event: CliHookEvent,
    },
    /// Graduate one or more tracked resources to permanent host retention (immune to GC).
    Promote {
        /// One or more resource IDs, ID prefixes/suffixes, or target keys to pin.
        #[arg(required = true)]
        targets: Vec<String>,
    },
    /// Mark one or more tracked resources as ignored (excluded from future scan/clean).
    Ignore {
        /// One or more resource IDs, ID prefixes/suffixes, or target keys to ignore.
        #[arg(required = true)]
        targets: Vec<String>,
    },
    /// Restore one or more ignored resources back to active tracking.
    Unignore {
        /// One or more resource IDs, ID prefixes/suffixes, or target keys to unignore.
        #[arg(required = true)]
        targets: Vec<String>,
    },
    /// Run read-only diagnostics on ledger integrity, trash, hooks, daemon, and external tools.
    Doctor,
    /// Restore a soft-deleted resource, revert an RC hunk removal, or inspect a git bundle backup from a cleanup receipt.
    Undo {
        /// Receipt ID or prefix returned by a previous `zeroside clean`.
        receipt_id: String,
    },
    /// Wrap a CLI agent command with ZEROSIDE_SESSION_ID and ephemeral prefix routing.
    Wrap {
        /// Agent name to record on the session root (e.g. claude-code, codex).
        #[arg(long)]
        agent: Option<String>,
        /// Disable ephemeral prefix routing (`NPM_CONFIG_PREFIX`, `CARGO_INSTALL_ROOT`, `UV_TOOL_DIR`, etc.).
        #[arg(long)]
        no_ephemeral_prefix: bool,
        /// Disable optional Linux `systemd-run --user --scope` cgroup wrapping.
        #[arg(long)]
        no_cgroup: bool,
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        cmd: Vec<String>,
    },
    /// Inspect and prune quarantined entries in the trash directory.
    Trash {
        #[command(subcommand)]
        action: trash_cmd::TrashCommand,
    },
    /// Manage or run the optional lightweight background daemon (`zerosided`).
    Daemon {
        #[command(subcommand)]
        action: Option<daemon::DaemonCommand>,
    },
    /// Open the interactive batch wizard TUI for multi-select clean and promote.
    Ui {
        /// Restrict git worktree and temp inspection to a specific repository.
        #[arg(long)]
        repo: Option<PathBuf>,
        /// Additional workspace parent directory to scan for repos with worktrees.
        #[arg(long)]
        workspace: Vec<PathBuf>,
        /// Start filtered to specific provider(s) (comma-separated or repeated).
        #[arg(long, value_delimiter = ',')]
        provider: Vec<String>,
        /// Skip global agent worktree directories and ephemeral caches.
        #[arg(long)]
        local_only: bool,
        /// Open immediately from existing ledger entries without running a fresh host scan.
        #[arg(long)]
        no_rescan: bool,
        /// Default batch clean confirmation to Force mode.
        #[arg(long)]
        force: bool,
    },
    /// Start the stdio MCP server for cooperative agent cleanup.
    Mcp,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliAgent {
    ClaudeCode,
    Codex,
    Cursor,
    #[value(name = "opencode", alias = "open-code")]
    OpenCode,
}

impl From<CliAgent> for AgentKind {
    fn from(value: CliAgent) -> Self {
        match value {
            CliAgent::ClaudeCode => AgentKind::ClaudeCode,
            CliAgent::Codex => AgentKind::Codex,
            CliAgent::Cursor => AgentKind::Cursor,
            CliAgent::OpenCode => AgentKind::OpenCode,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliHookEvent {
    SessionStart,
    PreToolUse,
    PostToolUse,
    Stop,
    SessionEnd,
}

impl From<CliHookEvent> for HookEvent {
    fn from(value: CliHookEvent) -> Self {
        match value {
            CliHookEvent::SessionStart => HookEvent::SessionStart,
            CliHookEvent::PreToolUse => HookEvent::PreToolUse,
            CliHookEvent::PostToolUse => HookEvent::PostToolUse,
            CliHookEvent::Stop => HookEvent::Stop,
            CliHookEvent::SessionEnd => HookEvent::SessionEnd,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct HookSnapshotRecord {
    session_id: String,
    tool_use_id: Option<String>,
    command: Option<String>,
    created_at: i64,
    snapshots: Vec<Snapshot>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct InstallWindowMarker {
    session_id: String,
    last_pre_at: i64,
    #[serde(default)]
    last_post_at: Option<i64>,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    init_tracing(cli.verbose);

    if let Commands::Mcp = cli.command {
        mcp::handle_mcp(cli.state_dir.clone(), cli.db.clone(), cli.trash_dir.clone()).await?;
        return Ok(());
    }

    let project_dir: Option<PathBuf> = match &cli.command {
        Commands::Scan { repo, .. } | Commands::Clean { repo, .. } | Commands::Ui { repo, .. } => {
            repo.clone().or_else(|| std::env::current_dir().ok())
        }
        _ => std::env::current_dir().ok(),
    };
    let cfg = ZerosideConfig::resolve_for_dir(cli.state_dir.clone(), project_dir.as_deref())?;
    let db_path = cli.db.clone().unwrap_or_else(|| cfg.ledger_path());
    let trash_dir = cli.trash_dir.clone().unwrap_or_else(|| cfg.trash_dir());

    match cli.command {
        Commands::Scan {
            repo,
            workspace,
            provider,
            local_only,
            no_save,
        } => {
            handle_scan(
                &cfg, &db_path, cli.json, repo, workspace, provider, local_only, no_save,
            )
            .await?;
        }
        Commands::Clean {
            apply,
            interactive,
            yes,
            include_review,
            force,
            provider,
            session,
            id,
            repo,
            no_rescan,
        } => {
            handle_clean(
                &cfg,
                &db_path,
                trash_dir,
                cli.json,
                apply,
                interactive,
                yes,
                include_review,
                force,
                provider,
                session,
                id,
                repo,
                no_rescan,
            )
            .await?;
        }
        Commands::Receipts { limit } => {
            let ledger = Ledger::open(&db_path)?;
            let receipts = ledger.list_recent_receipts(limit)?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&receipts)?);
            } else if receipts.is_empty() {
                println!("No cleanup receipts recorded yet.");
            } else {
                for r in &receipts {
                    let short = short_id(&r.id);
                    println!(
                        "  {}  {:<15} {:?}  trash={}",
                        short,
                        r.action.as_str(),
                        r.status,
                        r.trash_path
                            .as_ref()
                            .map(|p| p.display().to_string())
                            .unwrap_or_else(|| "-".into())
                    );
                }
            }
        }
        Commands::Init {
            check,
            uninstall,
            agents,
        } => {
            handle_init(cli.json, check, uninstall, &agents)?;
        }
        Commands::Hook { agent, event } => {
            handle_hook(&cfg, &db_path, agent.into(), event.into()).await;
        }
        Commands::Promote { targets } => {
            let ledger = Ledger::open(&db_path)?;
            promote::handle_promote(&ledger, &cfg, &targets, cli.json)?;
        }
        Commands::Ignore { targets } => {
            let ledger = Ledger::open(&db_path)?;
            handle_ignore(&ledger, &targets, true, cli.json)?;
        }
        Commands::Unignore { targets } => {
            let ledger = Ledger::open(&db_path)?;
            handle_ignore(&ledger, &targets, false, cli.json)?;
        }
        Commands::Doctor => {
            doctor::handle_doctor(&cfg, &db_path, &trash_dir, cli.json).await?;
        }
        Commands::Undo { receipt_id } => {
            handle_undo(&db_path, trash_dir, cli.json, &receipt_id).await?;
        }
        Commands::Wrap {
            agent,
            no_ephemeral_prefix,
            no_cgroup,
            cmd,
        } => {
            let exit_code =
                handle_wrap(&cfg, &db_path, agent, no_ephemeral_prefix, no_cgroup, cmd).await?;
            if exit_code != 0 {
                std::process::exit(exit_code);
            }
        }
        Commands::Trash { action } => {
            trash_cmd::handle_trash(action, &cfg, &trash_dir, cli.json)?;
        }
        Commands::Daemon { action } => {
            let flags = daemon::DaemonStartFlags {
                state_dir: cli.state_dir.clone(),
                db: cli.db.clone(),
                trash_dir: cli.trash_dir.clone(),
                verbose: cli.verbose,
            };
            daemon::handle_daemon(action, &cfg, &db_path, &trash_dir, &flags, cli.json).await?;
        }
        Commands::Ui {
            repo,
            workspace,
            provider,
            local_only,
            no_rescan,
            force,
        } => {
            let ledger = Ledger::open(&db_path)?;
            let _ = ledger.reconcile_dead_roots_with_pid_check(
                shared::is_pid_alive_with_start,
                cfg.session_grace_secs,
                Some(cfg.session_ttl_secs),
            );
            let registry = shared::build_providers(&cfg);
            let cleanup_ctx = CleanupContext::new(trash_dir);
            let explicit_repo = repo.is_some();
            let include_global = !local_only && !explicit_repo;
            let provider_filters = shared::normalize_provider_filters(provider);
            let _ = tui::run_interactive_tui(
                &ledger,
                &registry,
                &cleanup_ctx,
                tui::TuiLaunchOptions {
                    repo,
                    explicit_repo,
                    workspace_dirs: workspace,
                    include_global_roots: include_global,
                    provider_filters,
                    no_rescan,
                    force_default: force,
                    sessions_dir: Some(cfg.sessions_dir()),
                    temp_patterns: cfg.temp_patterns.clone(),
                    watchlist_paths: cfg.watchlist_paths.clone(),
                    shell_rc_files: cfg.shell_rc_files.clone(),
                    pinned_targets: cfg.pinned_targets.clone(),
                },
            )
            .await?;
        }
        Commands::Mcp => {
            unreachable!("handled before general config resolution");
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn handle_scan(
    cfg: &ZerosideConfig,
    db_path: &Path,
    json_out: bool,
    repo: Option<PathBuf>,
    workspace: Vec<PathBuf>,
    provider: Vec<String>,
    local_only: bool,
    no_save: bool,
) -> Result<()> {
    let ledger = Ledger::open(db_path)?;
    let _ = ledger.reconcile_dead_roots_with_pid_check(
        shared::is_pid_alive_with_start,
        cfg.session_grace_secs,
        Some(cfg.session_ttl_secs),
    );

    let registry = shared::build_providers(cfg);
    let provider_filters = shared::normalize_provider_filters(provider);
    let explicit_repo = repo.is_some();
    let include_global = !local_only && !explicit_repo;
    let effective_repo_filter = repo.as_deref();

    let findings = shared::run_host_scan(
        &ledger,
        &registry,
        cfg,
        repo.clone(),
        explicit_repo,
        workspace,
        include_global,
        &provider_filters,
    )
    .await?;

    if no_save && json_out {
        let pinned_set = shared::collect_pinned_set(&ledger, cfg)?;
        let active_guard = shared::capture_active_runtime_guard(&ledger)?;
        let persisted_unreachable = ledger.find_unreachable_resources()?;
        let mut unified_findings = Vec::new();
        let mut seen_keys: HashSet<(String, String)> = HashSet::new();

        for item in findings {
            if pinned_set.contains(&item.target_key) || pinned_set.contains(&item.display_name) {
                continue;
            }
            if let Some(repo_path) = effective_repo_filter
                && !shared::matches_repo_filter_parts(
                    &item.provider,
                    &item.rollback_recipe,
                    repo_path,
                )
            {
                continue;
            }
            seen_keys.insert((item.provider.clone(), item.target_key.clone()));
            unified_findings.push(item);
        }

        for rec in persisted_unreachable {
            if !shared::should_include_persisted_record(
                &rec,
                &pinned_set,
                &provider_filters,
                effective_repo_filter,
                include_global,
                Some(&active_guard),
            ) {
                continue;
            }
            let key = (rec.provider.clone(), rec.target_key.clone());
            if seen_keys.insert(key) {
                unified_findings.push(shared::record_to_discovered(&rec));
            }
        }

        unified_findings.sort_by(|a, b| {
            a.provider
                .cmp(&b.provider)
                .then_with(|| a.display_name.cmp(&b.display_name))
                .then_with(|| a.target_key.cmp(&b.target_key))
        });

        println!("{}", serde_json::to_string_pretty(&unified_findings)?);
        return Ok(());
    }

    let assembled = shared::assemble_scan_records(
        &ledger,
        cfg,
        &findings,
        shared::ScanAssemblyOptions {
            repo_filter: effective_repo_filter,
            provider_filters: &provider_filters,
            include_global,
            no_save,
        },
    )?;

    if json_out {
        println!("{}", serde_json::to_string_pretty(&assembled.records)?);
        return Ok(());
    }

    if assembled.records.is_empty() {
        println!("zeroside: host looks clean (0 orphan side effects detected).");
        return Ok(());
    }

    let total_mem: u64 = assembled.records.iter().map(|r| r.memory_bytes).sum();
    let total_disk: u64 = assembled.records.iter().map(|r| r.disk_bytes).sum();
    let policy = PolicyEngine::new();

    println!(
        "Found {} candidate side effect(s) ({} RAM, {} disk){}:",
        assembled.records.len(),
        shared::format_bytes(total_mem),
        shared::format_bytes(total_disk),
        if assembled.skipped_promoted > 0 {
            format!(", {} promoted/ignored skipped", assembled.skipped_promoted)
        } else {
            String::new()
        }
    );

    for rec in &assembled.records {
        let short = if rec.id == "--------" {
            "--------"
        } else {
            short_id(&rec.id)
        };
        let decision = policy.evaluate(rec.confidence, rec.risk_level);
        let reason = assembled
            .reasons_by_key
            .get(&(rec.provider.clone(), rec.target_key.clone()))
            .cloned()
            .unwrap_or_else(|| shared::fallback_reason(rec));
        println!(
            "  {}  [{:<10}] {:<34} {:>8} RAM  {:>8} disk  {:?}/{:?} -> {:?}",
            short,
            rec.provider,
            shared::truncate(&rec.display_name, 34),
            shared::format_bytes(rec.memory_bytes),
            shared::format_bytes(rec.disk_bytes),
            rec.confidence,
            rec.risk_level,
            decision,
        );
        println!("            reason: {reason}");
    }

    if !no_save && !assembled.records.is_empty() {
        println!(
            "\nNext: run `zeroside ui --no-rescan` (or `zeroside clean -i`) to batch-select, clean, or promote."
        );
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn handle_clean(
    cfg: &ZerosideConfig,
    db_path: &Path,
    trash_dir: PathBuf,
    json_out: bool,
    apply: bool,
    interactive: bool,
    yes: bool,
    include_review: bool,
    force: bool,
    provider: Vec<String>,
    session: Option<String>,
    id: Option<String>,
    repo: Option<PathBuf>,
    no_rescan: bool,
) -> Result<()> {
    let ledger = Ledger::open(db_path)?;
    let _ = ledger.reconcile_dead_roots_with_pid_check(
        shared::is_pid_alive_with_start,
        cfg.session_grace_secs,
        Some(cfg.session_ttl_secs),
    );

    let registry = shared::build_providers(cfg);
    let provider_filters = shared::normalize_provider_filters(provider);
    let policy = PolicyEngine::new();
    let cleanup_ctx = CleanupContext::new(trash_dir.clone());

    if interactive {
        let explicit_repo = repo.is_some();
        let include_global = !explicit_repo;
        let _ = tui::run_interactive_tui(
            &ledger,
            &registry,
            &cleanup_ctx,
            tui::TuiLaunchOptions {
                repo,
                explicit_repo,
                workspace_dirs: Vec::new(),
                include_global_roots: include_global,
                provider_filters,
                no_rescan,
                force_default: force,
                sessions_dir: Some(cfg.sessions_dir()),
                temp_patterns: cfg.temp_patterns.clone(),
                watchlist_paths: cfg.watchlist_paths.clone(),
                shell_rc_files: cfg.shell_rc_files.clone(),
                pinned_targets: cfg.pinned_targets.clone(),
            },
        )
        .await?;
        return Ok(());
    }

    if !no_rescan && id.is_none() {
        let explicit_repo = repo.is_some();
        let include_global = !explicit_repo;
        let findings = shared::run_host_scan(
            &ledger,
            &registry,
            cfg,
            repo.clone(),
            explicit_repo,
            Vec::new(),
            include_global,
            &provider_filters,
        )
        .await?;
        let _ = ledger.sync_discovered(&findings)?;
    }

    let candidates = shared::assemble_clean_candidates(
        &ledger,
        cfg,
        shared::CleanCandidateFilter {
            provider_filters: &provider_filters,
            session_id: session.as_deref(),
            resource_id: id.as_deref(),
            repo_filter: repo.as_deref(),
            force,
        },
    )?;

    if candidates.is_empty() {
        if apply
            && yes
            && let Err(err) = TrashManager::new(trash_dir).prune_expired(cfg.trash_ttl_days)
        {
            eprintln!("Warning: automatic trash pruning failed: {err}");
        }
        if json_out {
            println!("[]");
        } else {
            println!("zeroside clean: nothing to clean.");
        }
        return Ok(());
    }

    let is_dry_run = !apply;
    if apply && !yes {
        bail!(
            "refusing non-interactive `--apply` without `--yes` (or use `-i` / `zeroside ui` for batch interactive mode)"
        );
    }

    let report = shared::execute_clean_candidates(
        &ledger,
        &registry,
        &cleanup_ctx,
        &candidates,
        shared::CleanExecutionOptions {
            apply,
            include_review,
            allow_prompt_review_by_id: id.is_some(),
            force,
        },
    )
    .await?;

    if apply && let Err(err) = TrashManager::new(trash_dir).prune_expired(cfg.trash_ttl_days) {
        eprintln!("Warning: automatic trash pruning failed: {err}");
    }

    let by_id: HashMap<&str, &ResourceRecord> =
        candidates.iter().map(|r| (r.id.as_str(), r)).collect();

    if json_out {
        println!("{}", serde_json::to_string_pretty(&report.receipts)?);
    } else if is_dry_run {
        for rcpt in &report.receipts {
            if let Some(rec) = by_id.get(rcpt.resource_id.as_str()) {
                let decision = policy.evaluate(rec.confidence, rec.risk_level);
                println!(
                    "  [dry-run] {} [{:<10}] {:<32} ({:?} -> {:?})",
                    short_id(&rec.id),
                    rec.provider,
                    shared::truncate(&rec.display_name, 32),
                    rec.confidence,
                    decision
                );
            }
        }
        println!(
            "\nDry-run complete ({} candidate(s)). Run `zeroside ui --no-rescan` to batch-select or `zeroside clean --apply --yes` for policy-safe GC.",
            report.receipts.len()
        );
    } else {
        for item in &report.skipped {
            println!(
                "  [skip]    {} [{:<10}] {} (policy={:?}; use --include-review, `zeroside ui`, or --force)",
                short_id(&item.resource_id),
                item.provider,
                item.display_name,
                item.decision
            );
        }
        for rcpt in &report.receipts {
            let Some(rec) = by_id.get(rcpt.resource_id.as_str()) else {
                continue;
            };
            let sid_short = short_id(&rec.id);
            let rcpt_short = short_id(&rcpt.id);
            match rcpt.status {
                ReceiptStatus::Success => {
                    let extra = if rcpt.trash_path.is_some() {
                        format!(" (undo: `zeroside undo {rcpt_short}`)")
                    } else {
                        String::new()
                    };
                    println!(
                        "  [cleaned] {} [{:<10}] {}{}",
                        sid_short, rec.provider, rec.display_name, extra
                    );
                }
                ReceiptStatus::Failed => {
                    println!(
                        "  [failed]  {} [{:<10}] {}: {}",
                        sid_short,
                        rec.provider,
                        rec.display_name,
                        rcpt.error_message.as_deref().unwrap_or("unknown error")
                    );
                }
                _ => {}
            }
        }
        let ok_count = report
            .receipts
            .iter()
            .filter(|r| r.status == ReceiptStatus::Success)
            .count();
        let fail_count = report
            .receipts
            .iter()
            .filter(|r| r.status == ReceiptStatus::Failed)
            .count();
        println!(
            "\nDone: {ok_count} cleaned, {fail_count} failed, {} skipped.",
            report.skipped.len()
        );
    }

    Ok(())
}

fn handle_ignore(ledger: &Ledger, targets: &[String], ignore: bool, json_out: bool) -> Result<()> {
    let mut results = Vec::new();
    let mut missing = Vec::new();
    let mut seen_ids = HashSet::new();

    for target in targets {
        let updated = if ignore {
            ledger.ignore_resource(target)?
        } else {
            ledger.unignore_resource(target)?
        };
        match updated {
            Some(rec) => {
                if seen_ids.insert(rec.id.clone()) {
                    results.push(rec);
                }
            }
            None => missing.push(target.as_str()),
        }
    }

    for m in &missing {
        eprintln!("Warning: no tracked resource matching `{m}` found in ledger");
    }
    if results.is_empty() && !missing.is_empty() {
        let verb = if ignore { "ignore" } else { "unignore" };
        bail!("no matching resources found to {verb}");
    }

    if json_out {
        println!("{}", serde_json::to_string_pretty(&results)?);
    } else {
        let verb = if ignore { "Ignored" } else { "Unignored" };
        for rec in &results {
            println!(
                "{verb} {} [{}] `{}` (state={:?}).",
                short_id(&rec.id),
                rec.provider,
                rec.display_name,
                rec.state
            );
        }
    }
    Ok(())
}

fn handle_init(
    json_out: bool,
    check: bool,
    uninstall: bool,
    selected_agents: &[CliAgent],
) -> Result<()> {
    if check && uninstall {
        bail!("`--check` and `--uninstall` cannot be combined");
    }

    let detected = detect_installed_agents();
    let explicit_kinds: Vec<AgentKind> = selected_agents.iter().copied().map(Into::into).collect();

    if check {
        let entries: Vec<HookStatusDetail> = if explicit_kinds.is_empty() {
            detected
                .iter()
                .map(|a| inspect_agent_hooks(a.kind, &a.config_path))
                .collect()
        } else {
            explicit_kinds
                .iter()
                .map(|&kind| {
                    let (config_path, _) = default_agent_config_paths(kind);
                    inspect_agent_hooks(kind, &config_path)
                })
                .collect()
        };

        if json_out {
            println!("{}", serde_json::to_string_pretty(&entries)?);
        } else {
            println!("Agent hook detection (check-only, no files modified):");
            for entry in &entries {
                let det_label = if entry.detected { "found" } else { "not found" };
                let cfg_label = if entry.configured && entry.bin_exists {
                    "configured".to_string()
                } else if entry.configured {
                    "stale binary".to_string()
                } else if entry.configured_events > 0 {
                    format!(
                        "partial ({}/{})",
                        entry.configured_events, entry.expected_events
                    )
                } else {
                    "not configured".to_string()
                };
                println!(
                    "  - {:<12} {:<10} [{:<16}] {}",
                    entry.agent.as_str(),
                    det_label,
                    cfg_label,
                    entry.config_path.display()
                );
            }
            for entry in &entries {
                if (entry.detected || entry.configured || !explicit_kinds.is_empty())
                    && let Some(hint) = agent_hook_hint(entry.agent)
                {
                    println!("\nNote ({}): {hint}", entry.agent.as_str());
                }
            }
        }
        return Ok(());
    }

    if uninstall {
        let targets: Vec<(AgentKind, PathBuf)> = if explicit_kinds.is_empty() {
            detected
                .into_iter()
                .filter(|a| a.detected || a.config_path.exists())
                .map(|a| (a.kind, a.config_path))
                .collect()
        } else {
            explicit_kinds
                .into_iter()
                .map(|kind| {
                    let (config_path, _) = default_agent_config_paths(kind);
                    (kind, config_path)
                })
                .collect()
        };

        let mut results = Vec::with_capacity(targets.len());
        for (kind, config_path) in targets {
            results.push(uninstall_agent_hooks(kind, &config_path)?);
        }

        if json_out {
            println!("{}", serde_json::to_string_pretty(&results)?);
        } else if results.is_empty() {
            println!("No installed coding agent configs found to uninstall.");
        } else {
            for res in &results {
                let status = if res.changed {
                    format!("removed {} hook(s)", res.removed_count)
                } else {
                    "not configured".to_string()
                };
                let backup_note = res
                    .backup_path
                    .as_ref()
                    .map(|b| format!(" (backup: {})", b.display()))
                    .unwrap_or_default();
                println!(
                    "  {:<12} {:<20} {}{}",
                    res.agent.as_str(),
                    status,
                    res.config_path.display(),
                    backup_note
                );
            }
        }
        return Ok(());
    }

    let targets: Vec<(AgentKind, PathBuf)> = if explicit_kinds.is_empty() {
        detected
            .into_iter()
            .filter(|a| a.detected)
            .map(|a| (a.kind, a.config_path))
            .collect()
    } else {
        explicit_kinds
            .into_iter()
            .map(|kind| {
                let (config_path, _) = default_agent_config_paths(kind);
                (kind, config_path)
            })
            .collect()
    };

    let zeroside_bin = resolve_zeroside_bin();
    let mut results = Vec::with_capacity(targets.len());
    for (kind, config_path) in targets {
        results.push(install_agent_hooks(kind, &config_path, &zeroside_bin)?);
    }

    if json_out {
        println!("{}", serde_json::to_string_pretty(&results)?);
    } else if results.is_empty() {
        println!(
            "No installed coding agents detected. Pass `--agent claude-code` (or codex/cursor/opencode) to initialize explicitly."
        );
    } else {
        for res in &results {
            let status = if res.changed {
                "installed"
            } else {
                "already up-to-date"
            };
            let backup_note = res
                .backup_path
                .as_ref()
                .map(|b| format!(" (backup: {})", b.display()))
                .unwrap_or_default();
            println!(
                "  {:<12} {:<18} {}{}",
                res.agent.as_str(),
                status,
                res.config_path.display(),
                backup_note
            );
        }
        for res in &results {
            if let Some(hint) = agent_hook_hint(res.agent) {
                println!("\nNote ({}): {hint}", res.agent.as_str());
            }
        }
    }

    Ok(())
}

async fn handle_undo(
    db_path: &Path,
    trash_dir: PathBuf,
    json_out: bool,
    receipt_id: &str,
) -> Result<()> {
    let ledger = Ledger::open(db_path)?;
    let outcome = shared::execute_undo_with_trash_dir(&ledger, &trash_dir, receipt_id).await?;

    if json_out {
        println!("{}", serde_json::to_string_pretty(&outcome)?);
        return Ok(());
    }

    if outcome.status.as_deref() == Some("already_undone") {
        println!("Receipt `{}` was already undone.", outcome.receipt_id);
        return Ok(());
    }

    match outcome.outcome.as_deref() {
        Some("restored_path") => {
            if let Some(ref original_path) = outcome.original_path {
                println!("Restored `{}` from quarantine.", original_path.display());
            }
        }
        Some("git_bundle_available") => {
            if let Some(ref bundle_path) = outcome.bundle_path {
                let target_hint = outcome
                    .original_path
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "./restored-worktree".into());
                println!(
                    "Git bundle backup is preserved at:\n  {}\n\nRestore commits with:\n  git clone {} {}",
                    bundle_path.display(),
                    bundle_path.display(),
                    target_hint
                );
            }
        }
        Some("restored_rc_hunk") => {
            if let Some(ref rc_path) = outcome.rc_path {
                println!("Restored shell RC hunk into `{}`.", rc_path.display());
            }
        }
        Some("unpromoted") => {
            println!(
                "Unpromoted resource `{}` (removed {} graduated symlink(s)).",
                outcome.resource_id.as_deref().unwrap_or(""),
                outcome.removed_symlinks.len()
            );
        }
        _ => {}
    }

    Ok(())
}

async fn handle_wrap(
    cfg: &ZerosideConfig,
    db_path: &Path,
    agent: Option<String>,
    no_ephemeral_prefix: bool,
    no_cgroup: bool,
    cmd: Vec<String>,
) -> Result<i32> {
    if cmd.is_empty() {
        bail!("wrap requires a command after `--`");
    }

    let ledger = Ledger::open(db_path)?;
    let registry = shared::build_providers(cfg);

    let session_id = new_id();
    let use_ephemeral_prefix = !no_ephemeral_prefix && cfg.ephemeral_prefix;
    let (tmp_dir, prefix_dir) =
        shared::ensure_session_dirs(&cfg.sessions_dir(), &session_id, use_ephemeral_prefix)?;

    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let (repo_root, worktree_path) = shared::resolve_git_context(&cwd);

    let mut child_env: BTreeMap<String, String> = BTreeMap::new();
    child_env.insert(SESSION_ENV_KEY.into(), session_id.clone());
    child_env.insert("TMPDIR".into(), tmp_dir.to_string_lossy().into_owned());
    if let Ok(home) = std::env::var("HOME")
        && !home.is_empty()
    {
        child_env.insert("HOME".into(), home);
    } else {
        child_env.insert(
            "HOME".into(),
            effective_home_dir().to_string_lossy().into_owned(),
        );
    }

    if let Some(ref prefix) = prefix_dir {
        for (k, v) in
            shared::build_ephemeral_prefix_vars(prefix, std::env::var_os("PATH").as_deref())
        {
            child_env.insert(k, v);
        }
    }

    let now = now_unix_secs();
    let mut root = GcRoot {
        id: session_id.clone(),
        kind: RootKind::Session,
        agent_type: agent,
        root_pid: None,
        repo_root: repo_root.clone(),
        worktree_path: worktree_path.clone(),
        prefix_dir: prefix_dir.clone(),
        status: RootStatus::Active,
        created_at: now,
        last_seen_at: now,
        ended_at: None,
    };
    ledger.upsert_root(&root)?;

    let cmd_str = extract_command_from_argv(&cmd);
    let analysis = analyze_shell_command(&cmd_str);
    let scope = Scope {
        session_id: session_id.clone(),
        cwd: cwd.clone(),
        repo_root: repo_root.clone(),
        worktree_path: worktree_path.clone(),
        prefix_dir: prefix_dir.clone(),
        env: child_env.clone(),
    };

    let pre_created_at = now_unix_secs();
    let pre_snapshots = if analysis.is_fast_path() {
        Vec::new()
    } else {
        let snaps = registry
            .snapshot_for_intents(&scope, &analysis.intents)
            .await;
        if !snaps.is_empty() {
            let _ = record_install_window_pre(&cfg.snapshots_dir(), &session_id, pre_created_at);
        }
        snaps
    };

    let (prog, args, _used_cgroup) = cgroup::build_wrap_command(&session_id, &cmd, no_cgroup);
    let mut command = tokio::process::Command::new(&prog);
    command.args(&args);
    for (k, v) in &child_env {
        command.env(k, v);
    }

    let mut child = match command.spawn() {
        Ok(c) => c,
        Err(err) => {
            let _ = ledger.mark_root_status(&session_id, RootStatus::Crashed);
            return Err(err).with_context(|| format!("failed to spawn `{prog}`"));
        }
    };

    if let Some(pid) = child.id() {
        root.root_pid = Some(pid);
        root.last_seen_at = now_unix_secs();
        let _ = ledger.upsert_root(&root);
        if let Some(start_time) = shared::get_pid_start_time(pid) {
            let _ = ledger.set_root_pid_start_time(&session_id, start_time);
        }
    }

    let status = wait_wrap_child_forwarding_signals(&mut child).await?;
    let (final_status, exit_code) = shared::exit_status_to_root_and_code(status);
    let _ = ledger.mark_root_status(&session_id, final_status);

    if !pre_snapshots.is_empty() {
        let post_at = now_unix_secs();
        let concurrent_window = has_concurrent_install_window(
            &cfg.snapshots_dir(),
            &session_id,
            pre_created_at,
            post_at,
        );
        let _ =
            record_install_window_post(&cfg.snapshots_dir(), &session_id, pre_created_at, post_at);

        let mut findings = registry.diff_snapshots(&pre_snapshots, &scope).await;
        if !findings.is_empty() {
            for item in &mut findings {
                if item.trigger_cmd.is_none() {
                    item.trigger_cmd = Some(cmd_str.clone());
                }
                if concurrent_window && item.confidence == Confidence::High {
                    item.confidence = Confidence::Medium;
                }
            }
            let _ = ledger.sync_discovered(&findings);
        }
    }

    Ok(exit_code)
}

async fn wait_wrap_child_forwarding_signals(
    child: &mut tokio::process::Child,
) -> io::Result<std::process::ExitStatus> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigint = signal(SignalKind::interrupt())?;
        let mut sigterm = signal(SignalKind::terminate())?;

        loop {
            tokio::select! {
                res = child.wait() => {
                    return res;
                }
                _ = sigint.recv() => {
                    if let Some(pid) = child.id()
                        && let Ok(pid_t) = libc::pid_t::try_from(pid)
                    {
                        unsafe {
                            libc::kill(pid_t, libc::SIGINT);
                        }
                    }
                }
                _ = sigterm.recv() => {
                    if let Some(pid) = child.id()
                        && let Ok(pid_t) = libc::pid_t::try_from(pid)
                    {
                        unsafe {
                            libc::kill(pid_t, libc::SIGTERM);
                        }
                    }
                }
            }
        }
    }

    #[cfg(not(unix))]
    {
        child.wait().await
    }
}

async fn handle_hook(cfg: &ZerosideConfig, db_path: &Path, agent: AgentKind, event: HookEvent) {
    if let Err(err) = handle_hook_inner(cfg, db_path, agent, event).await {
        eprintln!(
            "zeroside hook warning ({}/{}): {err:#}",
            agent.as_str(),
            event.as_str()
        );
    }
    println!("{}", hook_stdout_response(agent, event));
}

fn hook_stdout_response(agent: AgentKind, event: HookEvent) -> &'static str {
    match (agent, event) {
        (AgentKind::Cursor, HookEvent::PreToolUse) => r#"{"permission":"allow"}"#,
        _ => "{}",
    }
}

const EPHEMERAL_PREFIX_ENV_KEYS: &[&str] = &[
    "NPM_CONFIG_PREFIX",
    "CARGO_INSTALL_ROOT",
    "PNPM_HOME",
    "BUN_INSTALL",
    "UV_TOOL_DIR",
    "PIPX_HOME",
    "GOBIN",
];

fn env_points_into_prefix(prefix_dir: &Path) -> bool {
    let canon_prefix = shared::canonicalize_lossy(prefix_dir);
    EPHEMERAL_PREFIX_ENV_KEYS.iter().any(|key| {
        let Some(val) = std::env::var_os(key).filter(|v| !v.is_empty()) else {
            return false;
        };
        let env_path = PathBuf::from(val);
        if env_path.starts_with(prefix_dir) {
            return true;
        }
        shared::canonicalize_lossy(&env_path).starts_with(&canon_prefix)
    })
}

fn detect_active_wrap_prefix(
    ledger: &Ledger,
    session_id: &str,
    existing: Option<&GcRoot>,
) -> Option<PathBuf> {
    let wrap_sid = std::env::var(SESSION_ENV_KEY)
        .ok()
        .filter(|s| !s.is_empty())?;
    let wrap_root = if wrap_sid == session_id {
        existing.cloned()
    } else {
        ledger.get_root(&wrap_sid).ok().flatten()
    };
    let prefix = wrap_root.and_then(|r| r.prefix_dir)?;
    if env_points_into_prefix(&prefix) {
        Some(prefix)
    } else {
        None
    }
}

async fn handle_hook_inner(
    cfg: &ZerosideConfig,
    db_path: &Path,
    agent: AgentKind,
    event: HookEvent,
) -> Result<()> {
    let mut stdin_raw = String::new();
    let _ = io::stdin().read_to_string(&mut stdin_raw);
    let input =
        parse_hook_payload(agent, event, &stdin_raw).context("failed to parse hook stdin JSON")?;

    let session_id = input
        .session_id
        .clone()
        .filter(|s| !s.is_empty())
        .or_else(|| {
            std::env::var(SESSION_ENV_KEY)
                .ok()
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(new_id);

    match event {
        HookEvent::SessionStart => {
            let ledger = Ledger::open(db_path)?;
            let existing = ledger.get_root(&session_id)?;
            let cwd = input
                .cwd
                .clone()
                .or_else(|| std::env::current_dir().ok())
                .unwrap_or_else(|| PathBuf::from("."));
            let (detected_repo_root, detected_worktree_path) = shared::resolve_git_context(&cwd);
            let repo_root =
                detected_repo_root.or_else(|| existing.as_ref().and_then(|r| r.repo_root.clone()));
            let worktree_path = detected_worktree_path.or_else(|| {
                existing
                    .as_ref()
                    .and_then(shared::extract_worktree_from_root)
            });

            let env_file = std::env::var("CLAUDE_ENV_FILE")
                .ok()
                .filter(|s| !s.is_empty());
            let wrap_prefix = detect_active_wrap_prefix(&ledger, &session_id, existing.as_ref());

            let detected_pid = detect_agent_ancestor_pid(agent, &input.raw);
            let existing_start = ledger.get_root_pid_start_time(&session_id).ok().flatten();
            let root_pid = detected_pid.or_else(|| {
                existing.as_ref().and_then(|r| {
                    if r.status == RootStatus::Active {
                        r.root_pid
                            .filter(|&pid| shared::is_pid_alive_with_start(pid, existing_start))
                    } else {
                        None
                    }
                })
            });

            // Register the active session root in SQLite BEFORE creating `sessions/<id>/tmp`
            // and `prefix` on disk so a concurrent `TempFileProvider` sweep can never observe
            // newly created session directories without an active root.
            let now = now_unix_secs();
            let mut root = GcRoot {
                id: session_id.clone(),
                kind: RootKind::Session,
                agent_type: Some(agent.as_str().to_string()),
                root_pid,
                repo_root,
                worktree_path,
                prefix_dir: wrap_prefix.clone(),
                status: RootStatus::Active,
                created_at: existing.as_ref().map(|r| r.created_at).unwrap_or(now),
                last_seen_at: now,
                ended_at: None,
            };
            ledger.upsert_root(&root)?;
            if let Some(pid) = root_pid
                && let Some(start_time) = shared::get_pid_start_time(pid)
            {
                let _ = ledger.set_root_pid_start_time(&session_id, start_time);
            }

            let (tmp_dir, prefix_dir) = if let Some(wrap_prefix) = wrap_prefix {
                let (tmp_dir, _) =
                    shared::ensure_session_dirs(&cfg.sessions_dir(), &session_id, false)?;
                if let Some(ref env_path) = env_file {
                    let mut vars = vec![
                        (SESSION_ENV_KEY.to_string(), session_id.clone()),
                        ("TMPDIR".to_string(), tmp_dir.to_string_lossy().into_owned()),
                    ];
                    vars.extend(shared::build_ephemeral_prefix_vars(
                        &wrap_prefix,
                        std::env::var_os("PATH").as_deref(),
                    ));
                    if let Err(err) = zeroside_adapters::append_env_file(Path::new(env_path), &vars)
                    {
                        eprintln!("zeroside hook warning: failed to append CLAUDE_ENV_FILE: {err}");
                    }
                }
                (tmp_dir, Some(wrap_prefix))
            } else if let Some(ref env_path) = env_file {
                let (tmp_dir, created_prefix) = shared::ensure_session_dirs(
                    &cfg.sessions_dir(),
                    &session_id,
                    cfg.ephemeral_prefix,
                )?;
                let mut vars = vec![
                    (SESSION_ENV_KEY.to_string(), session_id.clone()),
                    ("TMPDIR".to_string(), tmp_dir.to_string_lossy().into_owned()),
                ];
                if let Some(ref prefix) = created_prefix {
                    vars.extend(shared::build_ephemeral_prefix_vars(
                        prefix,
                        std::env::var_os("PATH").as_deref(),
                    ));
                }
                match zeroside_adapters::append_env_file(Path::new(env_path), &vars) {
                    Ok(()) => (tmp_dir, created_prefix),
                    Err(err) => {
                        eprintln!("zeroside hook warning: failed to append CLAUDE_ENV_FILE: {err}");
                        if let Some(ref prefix) = created_prefix {
                            let _ = std::fs::remove_dir_all(prefix);
                        }
                        (tmp_dir, None)
                    }
                }
            } else {
                let (tmp_dir, _) =
                    shared::ensure_session_dirs(&cfg.sessions_dir(), &session_id, false)?;
                (tmp_dir, None)
            };
            let _ = &tmp_dir;

            if prefix_dir != root.prefix_dir {
                root.prefix_dir = prefix_dir;
                ledger.upsert_root(&root)?;
            }
        }
        HookEvent::PreToolUse => {
            let Some(cmd) = input.command.as_deref() else {
                return Ok(());
            };
            let analysis = analyze_shell_command(cmd);
            tracing::debug!(
                agent = agent.as_str(),
                fast_path = analysis.is_fast_path(),
                intents = ?analysis.intents,
                "analyzed pre-tool hook command"
            );
            if analysis.is_fast_path() {
                return Ok(());
            }

            let ledger = Ledger::open(db_path)?;
            let cwd = input
                .cwd
                .clone()
                .or_else(|| std::env::current_dir().ok())
                .unwrap_or_else(|| PathBuf::from("."));

            touch_or_activate_hook_root(&ledger, cfg, agent, &session_id, &cwd, &input.raw)?;

            let root = ledger.get_root(&session_id)?;
            let scope = build_hook_scope(&session_id, &cwd, root.as_ref());

            let registry = shared::build_providers(cfg);
            let snapshots = registry
                .snapshot_for_intents(&scope, &analysis.intents)
                .await;

            if !snapshots.is_empty() {
                let created_at = now_unix_secs();
                let record = HookSnapshotRecord {
                    session_id: session_id.clone(),
                    tool_use_id: input.tool_use_id.clone(),
                    command: Some(cmd.to_string()),
                    created_at,
                    snapshots,
                };
                write_hook_snapshot_atomic(
                    &cfg.snapshots_dir(),
                    &session_id,
                    input.tool_use_id.as_deref(),
                    &record,
                )?;
                let _ = record_install_window_pre(&cfg.snapshots_dir(), &session_id, created_at);
            }
        }
        HookEvent::PostToolUse => {
            let ledger = Ledger::open(db_path)?;
            let cwd = input
                .cwd
                .clone()
                .or_else(|| std::env::current_dir().ok())
                .unwrap_or_else(|| PathBuf::from("."));
            let _ = touch_or_activate_hook_root(&ledger, cfg, agent, &session_id, &cwd, &input.raw);

            let snapshots_dir = cfg.snapshots_dir();
            let Some((snap_path, record)) = find_matching_hook_snapshot(
                &snapshots_dir,
                &session_id,
                input.tool_use_id.as_deref(),
            )?
            else {
                return Ok(());
            };

            let now = now_unix_secs();
            let concurrent_window =
                has_concurrent_install_window(&snapshots_dir, &session_id, record.created_at, now);
            let _ = std::fs::remove_file(&snap_path);
            let _ = record_install_window_post(&snapshots_dir, &session_id, record.created_at, now);

            let root = ledger.get_root(&session_id)?;
            let mut scope = build_hook_scope(&session_id, &cwd, root.as_ref());
            if scope.prefix_dir.is_none()
                && let Some(first_before) = record.snapshots.first()
                && first_before.scope.prefix_dir.is_some()
            {
                scope.prefix_dir = first_before.scope.prefix_dir.clone();
                if let Some(ref prefix) = scope.prefix_dir {
                    for (k, v) in shared::build_ephemeral_prefix_vars(
                        prefix,
                        std::env::var_os("PATH").as_deref(),
                    ) {
                        scope.env.entry(k).or_insert(v);
                    }
                }
            }

            let registry = shared::build_providers(cfg);
            let mut findings = registry.diff_snapshots(&record.snapshots, &scope).await;
            if !findings.is_empty() {
                let trigger = input.command.clone().or(record.command.clone());
                for item in &mut findings {
                    if item.trigger_cmd.is_none() {
                        item.trigger_cmd = trigger.clone();
                    }
                    if concurrent_window && item.confidence == Confidence::High {
                        item.confidence = Confidence::Medium;
                    }
                }
                let _ = ledger.sync_discovered(&findings)?;
            }
        }
        HookEvent::Stop => {
            // `Stop` fires at the end of each assistant turn while the interactive or
            // `stream-json` agent session remains open waiting for the next prompt.
            // Refresh the session heartbeat without marking it `Ended`.
            let ledger = Ledger::open(db_path)?;
            let cwd = input
                .cwd
                .clone()
                .or_else(|| std::env::current_dir().ok())
                .unwrap_or_else(|| PathBuf::from("."));
            let _ = touch_or_activate_hook_root(&ledger, cfg, agent, &session_id, &cwd, &input.raw);
        }
        HookEvent::SessionEnd => {
            let ledger = Ledger::open(db_path)?;
            let _ = ledger.mark_root_status(&session_id, RootStatus::Ended)?;
        }
    }

    Ok(())
}

fn touch_or_activate_hook_root(
    ledger: &Ledger,
    cfg: &ZerosideConfig,
    agent: AgentKind,
    session_id: &str,
    cwd: &Path,
    raw_payload: &serde_json::Value,
) -> Result<()> {
    let existing = ledger.get_root(session_id)?;
    let existing_start = ledger.get_root_pid_start_time(session_id).ok().flatten();
    let live_existing_pid = existing.as_ref().and_then(|r| {
        if r.status == RootStatus::Active {
            r.root_pid
                .filter(|&pid| shared::is_pid_alive_with_start(pid, existing_start))
        } else {
            None
        }
    });
    let cwd_enclosing_wt = zeroside_providers::worktree::find_enclosing_agent_worktree_root(cwd);

    if let Some(ref root) = existing
        && root.status == RootStatus::Active
        && live_existing_pid.is_some()
        && root
            .repo_root
            .as_ref()
            .is_some_and(|repo| !repo.join(".git").is_file())
        && match (&cwd_enclosing_wt, &root.worktree_path) {
            (None, _) => true,
            (Some(cur_wt), Some(rec_wt)) => {
                shared::canonicalize_lossy(cur_wt) == shared::canonicalize_lossy(rec_wt)
            }
            (Some(_), None) => false,
        }
    {
        let _ = ledger.touch_root(session_id)?;
        let expected_tmp = cfg
            .sessions_dir()
            .join(shared::sanitize_filename_part(session_id))
            .join("tmp");
        if !expected_tmp.is_dir() {
            let _ = shared::ensure_session_dirs(
                &cfg.sessions_dir(),
                session_id,
                root.prefix_dir.is_some(),
            );
        }
        return Ok(());
    }

    let detected_pid = detect_agent_ancestor_pid(agent, raw_payload);
    let root_pid = detected_pid.or(live_existing_pid);
    let (det_repo, det_wt) = shared::resolve_git_context(cwd);

    let repo_root = det_repo.or_else(|| existing.as_ref().and_then(|r| r.repo_root.clone()));
    let worktree_path = det_wt.or_else(|| {
        existing
            .as_ref()
            .and_then(shared::extract_worktree_from_root)
    });
    let same_active_instance = existing.as_ref().is_some_and(|r| {
        r.status == RootStatus::Active
            && match r.root_pid {
                Some(_) => {
                    live_existing_pid.is_some()
                        && (detected_pid.is_none() || detected_pid == live_existing_pid)
                }
                None => true,
            }
    });
    let prefix_dir =
        detect_active_wrap_prefix(ledger, session_id, existing.as_ref()).or_else(|| {
            if same_active_instance {
                existing.as_ref().and_then(|r| r.prefix_dir.clone())
            } else {
                existing
                    .as_ref()
                    .and_then(|r| r.prefix_dir.clone())
                    .filter(|p| env_points_into_prefix(p))
            }
        });
    let has_existing_prefix = prefix_dir.is_some();

    let now = now_unix_secs();
    let updated = GcRoot {
        id: session_id.to_string(),
        kind: RootKind::Session,
        agent_type: Some(agent.as_str().to_string()),
        root_pid,
        repo_root,
        worktree_path,
        prefix_dir,
        status: RootStatus::Active,
        created_at: existing.as_ref().map(|r| r.created_at).unwrap_or(now),
        last_seen_at: now,
        ended_at: None,
    };
    ledger.upsert_root(&updated)?;
    if let Some(pid) = root_pid
        && let Some(start_time) = shared::get_pid_start_time(pid)
    {
        let _ = ledger.set_root_pid_start_time(session_id, start_time);
    }
    let _ = shared::ensure_session_dirs(&cfg.sessions_dir(), session_id, has_existing_prefix)?;
    Ok(())
}

fn build_hook_scope(session_id: &str, cwd: &Path, root: Option<&GcRoot>) -> Scope {
    let (fallback_repo, fallback_wt) = if root.is_none() {
        shared::resolve_git_context(cwd)
    } else {
        (None, None)
    };
    let repo_root = root
        .and_then(|r| r.repo_root.clone())
        .or(fallback_repo)
        .or_else(|| shared::find_git_toplevel(cwd));
    let worktree_path = root
        .and_then(shared::extract_worktree_from_root)
        .or(fallback_wt);
    let prefix_dir = root.and_then(|r| r.prefix_dir.clone());

    let mut env = BTreeMap::new();
    env.insert(SESSION_ENV_KEY.into(), session_id.to_string());
    if let Ok(home) = std::env::var("HOME")
        && !home.is_empty()
    {
        env.insert("HOME".into(), home);
    } else {
        env.insert(
            "HOME".into(),
            effective_home_dir().to_string_lossy().into_owned(),
        );
    }
    if let Some(ref prefix) = prefix_dir {
        for (k, v) in
            shared::build_ephemeral_prefix_vars(prefix, std::env::var_os("PATH").as_deref())
        {
            env.insert(k, v);
        }
    }

    Scope {
        session_id: session_id.to_string(),
        cwd: cwd.to_path_buf(),
        repo_root,
        worktree_path,
        prefix_dir,
        env,
    }
}

fn write_hook_snapshot_atomic(
    snapshots_dir: &Path,
    session_id: &str,
    tool_use_id: Option<&str>,
    record: &HookSnapshotRecord,
) -> Result<PathBuf> {
    std::fs::create_dir_all(snapshots_dir)?;
    let sid_part = shared::sanitize_filename_part(session_id);
    let key_part = tool_use_id
        .filter(|s| !s.is_empty())
        .map(shared::sanitize_filename_part)
        .unwrap_or_else(new_id);
    let final_path = snapshots_dir.join(format!("{sid_part}-{key_part}.json"));
    let tmp_path = snapshots_dir.join(format!(".tmp-{}.json", new_id()));
    let encoded = serde_json::to_vec(record)?;
    std::fs::write(&tmp_path, encoded)?;
    std::fs::rename(&tmp_path, &final_path)?;
    Ok(final_path)
}

fn find_matching_hook_snapshot(
    snapshots_dir: &Path,
    session_id: &str,
    tool_use_id: Option<&str>,
) -> Result<Option<(PathBuf, HookSnapshotRecord)>> {
    if !snapshots_dir.is_dir() {
        return Ok(None);
    }
    let sid_part = shared::sanitize_filename_part(session_id);
    if let Some(tuid) = tool_use_id.filter(|s| !s.is_empty()) {
        let exact = snapshots_dir.join(format!(
            "{sid_part}-{}.json",
            shared::sanitize_filename_part(tuid)
        ));
        if !exact.is_file() {
            return Ok(None);
        }
        let raw = std::fs::read(&exact)?;
        let record: HookSnapshotRecord = serde_json::from_slice(&raw)?;
        return Ok(Some((exact, record)));
    }

    let prefix = format!("{sid_part}-");
    let mut best: Option<(
        i64,
        std::time::SystemTime,
        String,
        PathBuf,
        HookSnapshotRecord,
    )> = None;
    for entry in std::fs::read_dir(snapshots_dir)? {
        let entry = entry?;
        let file_name = entry.file_name().to_string_lossy().into_owned();
        if file_name.starts_with('.')
            || !file_name.starts_with(&prefix)
            || !file_name.ends_with(".json")
        {
            continue;
        }
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Ok(raw) = std::fs::read(&path) else {
            continue;
        };
        let Ok(record) = serde_json::from_slice::<HookSnapshotRecord>(&raw) else {
            continue;
        };
        if record.session_id != session_id {
            continue;
        }
        let mtime = entry
            .metadata()
            .and_then(|m| m.modified())
            .unwrap_or(std::time::SystemTime::UNIX_EPOCH);
        let replace = match &best {
            None => true,
            Some((b_ts, b_mtime, b_name, _, _)) => {
                (record.created_at, mtime, &file_name) > (*b_ts, *b_mtime, b_name)
            }
        };
        if replace {
            best = Some((record.created_at, mtime, file_name, path, record));
        }
    }

    Ok(best.map(|(_, _, _, p, r)| (p, r)))
}

fn install_window_marker_path(snapshots_dir: &Path, session_id: &str) -> PathBuf {
    snapshots_dir.join(format!(
        ".window-{}.json",
        shared::sanitize_filename_part(session_id)
    ))
}

fn write_install_window_marker_atomic(
    snapshots_dir: &Path,
    marker: &InstallWindowMarker,
) -> Result<()> {
    std::fs::create_dir_all(snapshots_dir)?;
    let final_path = install_window_marker_path(snapshots_dir, &marker.session_id);
    let tmp_path = snapshots_dir.join(format!(".tmp-window-{}.json", new_id()));
    let encoded = serde_json::to_vec(marker)?;
    std::fs::write(&tmp_path, encoded)?;
    std::fs::rename(&tmp_path, &final_path)?;
    Ok(())
}

fn read_install_window_marker(path: &Path) -> Option<InstallWindowMarker> {
    let raw = std::fs::read(path).ok()?;
    serde_json::from_slice(&raw).ok()
}

fn record_install_window_pre(snapshots_dir: &Path, session_id: &str, now: i64) -> Result<()> {
    let path = install_window_marker_path(snapshots_dir, session_id);
    let existing = read_install_window_marker(&path);
    let marker = InstallWindowMarker {
        session_id: session_id.to_string(),
        last_pre_at: now,
        last_post_at: existing.and_then(|m| m.last_post_at),
    };
    write_install_window_marker_atomic(snapshots_dir, &marker)
}

fn record_install_window_post(
    snapshots_dir: &Path,
    session_id: &str,
    before_created_at: i64,
    now: i64,
) -> Result<()> {
    let path = install_window_marker_path(snapshots_dir, session_id);
    let existing = read_install_window_marker(&path);
    let last_pre_at = existing.map(|m| m.last_pre_at).unwrap_or(before_created_at);
    let marker = InstallWindowMarker {
        session_id: session_id.to_string(),
        last_pre_at,
        last_post_at: Some(now),
    };
    write_install_window_marker_atomic(snapshots_dir, &marker)
}

fn has_concurrent_install_window(
    snapshots_dir: &Path,
    exclude_session_id: &str,
    before_created_at: i64,
    now: i64,
) -> bool {
    let Ok(entries) = std::fs::read_dir(snapshots_dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.ends_with(".json") {
            continue;
        }
        let path = entry.path();
        if !path.is_file() {
            continue;
        }

        if name.starts_with(".window-") {
            let Some(marker) = read_install_window_marker(&path) else {
                continue;
            };
            if marker.session_id == exclude_session_id {
                continue;
            }
            let overlapped_post = marker.last_post_at.is_some_and(|p| {
                p >= before_created_at && (now - p) <= CONCURRENT_SNAPSHOT_WINDOW_SECS
            });
            let overlapped_pre = marker.last_pre_at >= before_created_at
                && (now - marker.last_pre_at) <= CONCURRENT_SNAPSHOT_WINDOW_SECS;
            if overlapped_post || overlapped_pre {
                return true;
            }
            continue;
        }

        if name.starts_with('.') {
            continue;
        }
        let Ok(raw) = std::fs::read(&path) else {
            continue;
        };
        let Ok(record) = serde_json::from_slice::<HookSnapshotRecord>(&raw) else {
            continue;
        };
        if record.session_id != exclude_session_id
            && (now - record.created_at) <= CONCURRENT_SNAPSHOT_WINDOW_SECS
        {
            return true;
        }
    }
    false
}

fn resolve_zeroside_bin() -> String {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.to_str().map(ToString::to_string))
        .unwrap_or_else(|| "zeroside".to_string())
}

fn init_tracing(verbose: bool) {
    let filter = if verbose {
        EnvFilter::new("zeroside=debug")
    } else {
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("zeroside=warn"))
    };
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(io::stderr)
        .try_init();
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestDir(PathBuf);

    impl TestDir {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!("zeroside-cli-test-{}", new_id()));
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn hook_snapshot_atomic_write_matching_and_concurrent_window() {
        let tmp = TestDir::new();
        let snap_dir = tmp.path().join("snapshots");
        let now = now_unix_secs();

        // Write two snapshots without tool_use_id for sess-1
        let r1 = HookSnapshotRecord {
            session_id: "sess-1".into(),
            tool_use_id: None,
            command: Some("brew install jq".into()),
            created_at: now - 10,
            snapshots: Vec::new(),
        };
        let p1 = write_hook_snapshot_atomic(&snap_dir, "sess-1", None, &r1).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(5));
        let r2 = HookSnapshotRecord {
            session_id: "sess-1".into(),
            tool_use_id: None,
            command: Some("brew install fd".into()),
            created_at: now,
            snapshots: Vec::new(),
        };
        let p2 = write_hook_snapshot_atomic(&snap_dir, "sess-1", None, &r2).unwrap();
        assert_ne!(p1, p2);

        // Matching without tool_use_id picks newest (r2)
        let (matched_path, matched_rec) = find_matching_hook_snapshot(&snap_dir, "sess-1", None)
            .unwrap()
            .unwrap();
        assert_eq!(matched_path, p2);
        assert_eq!(matched_rec.command.as_deref(), Some("brew install fd"));

        // Matching with explicit tool_use_id only matches exact key
        let r_tuid = HookSnapshotRecord {
            session_id: "sess-1".into(),
            tool_use_id: Some("toolu_abc".into()),
            command: Some("npm i -g tsx".into()),
            created_at: now,
            snapshots: Vec::new(),
        };
        write_hook_snapshot_atomic(&snap_dir, "sess-1", Some("toolu_abc"), &r_tuid).unwrap();
        assert!(
            find_matching_hook_snapshot(&snap_dir, "sess-1", Some("toolu_missing"))
                .unwrap()
                .is_none()
        );
        let (_, exact) = find_matching_hook_snapshot(&snap_dir, "sess-1", Some("toolu_abc"))
            .unwrap()
            .unwrap();
        assert_eq!(exact.command.as_deref(), Some("npm i -g tsx"));

        // Concurrent window: none when only sess-1 is present, true when sess-2 has recent snapshot
        // or an overlapping `.window-` marker.
        assert!(!has_concurrent_install_window(
            &snap_dir,
            "sess-1",
            now - 10,
            now
        ));
        let r_other_old = HookSnapshotRecord {
            session_id: "sess-old".into(),
            tool_use_id: Some("t1".into()),
            command: None,
            created_at: now - 300,
            snapshots: Vec::new(),
        };
        write_hook_snapshot_atomic(&snap_dir, "sess-old", Some("t1"), &r_other_old).unwrap();
        assert!(!has_concurrent_install_window(
            &snap_dir,
            "sess-1",
            now - 10,
            now
        ));

        let r_other_recent = HookSnapshotRecord {
            session_id: "sess-2".into(),
            tool_use_id: Some("t2".into()),
            command: None,
            created_at: now - 5,
            snapshots: Vec::new(),
        };
        let p_other =
            write_hook_snapshot_atomic(&snap_dir, "sess-2", Some("t2"), &r_other_recent).unwrap();
        assert!(has_concurrent_install_window(
            &snap_dir,
            "sess-1",
            now - 10,
            now
        ));

        // Even after sess-2 finishes PostToolUse and deletes its snapshot file, its `.window-`
        // marker with `last_post_at >= sess-1.before_created_at` preserves overlap detection.
        std::fs::remove_file(&p_other).unwrap();
        record_install_window_pre(&snap_dir, "sess-2", now - 5).unwrap();
        record_install_window_post(&snap_dir, "sess-2", now - 5, now - 2).unwrap();
        assert!(has_concurrent_install_window(
            &snap_dir,
            "sess-1",
            now - 10,
            now
        ));

        // A session that completed BEFORE sess-1 started does NOT trigger false downgrade.
        record_install_window_pre(&snap_dir, "sess-2", now - 30).unwrap();
        record_install_window_post(&snap_dir, "sess-2", now - 30, now - 20).unwrap();
        assert!(!has_concurrent_install_window(
            &snap_dir,
            "sess-1",
            now - 10,
            now
        ));
    }

    #[test]
    fn hook_stdout_response_emits_allow_only_for_cursor_pre_tool_use() {
        assert_eq!(
            hook_stdout_response(AgentKind::Cursor, HookEvent::PreToolUse),
            r#"{"permission":"allow"}"#
        );
        for (agent, event) in [
            (AgentKind::Cursor, HookEvent::SessionStart),
            (AgentKind::Cursor, HookEvent::PostToolUse),
            (AgentKind::Cursor, HookEvent::Stop),
            (AgentKind::Cursor, HookEvent::SessionEnd),
            (AgentKind::ClaudeCode, HookEvent::PreToolUse),
            (AgentKind::Codex, HookEvent::PreToolUse),
            (AgentKind::OpenCode, HookEvent::PreToolUse),
        ] {
            assert_eq!(hook_stdout_response(agent, event), "{}");
        }
    }
}
