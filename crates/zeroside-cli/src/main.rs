mod tui;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand, ValueEnum};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::OsStr;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use tracing_subscriber::EnvFilter;
use zeroside_adapters::{
    AgentKind, HookEvent, default_agent_config_paths, detect_installed_agents,
    install_agent_hooks, parse_hook_payload,
};
use zeroside_ast::{analyze_shell_command, extract_command_from_argv};
use zeroside_core::{
    Attribution, CleanupMode, Confidence, DiscoveredResource, GcRoot, INTERNAL_ENV_KEY, Ledger,
    PolicyDecision, PolicyEngine, ReceiptStatus, ResourceKind, ResourceRecord, ResourceState,
    RestoreOutcome, RootKind, RootStatus, SESSION_ENV_KEY, Scope, TrashManager, ZerosideConfig,
    effective_home_dir, new_id, now_unix_secs, short_id,
};
use zeroside_providers::{CleanupContext, ProviderRegistry, ScanContext, Snapshot};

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
    /// Detect installed coding agents and install non-blocking lifecycle hooks.
    Init {
        /// Only detect installed agents and report hook status without modifying files.
        #[arg(long)]
        check: bool,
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
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        cmd: Vec<String>,
    },
    /// Start the optional lightweight background daemon (`zerosided`).
    Daemon,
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

#[derive(Debug, Clone, Serialize)]
struct InitCheckEntry {
    kind: AgentKind,
    config_path: PathBuf,
    detected: bool,
    configured: bool,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    init_tracing(cli.verbose);

    let cfg = ZerosideConfig::resolve(cli.state_dir.clone())?;
    let db_path = cli.db.unwrap_or_else(|| cfg.ledger_path());
    let trash_dir = cli.trash_dir.unwrap_or_else(|| cfg.trash_dir());

    match cli.command {
        Commands::Scan {
            repo,
            workspace,
            provider,
            local_only,
            no_save,
        } => {
            handle_scan(
                &cfg,
                &db_path,
                cli.json,
                repo,
                workspace,
                provider,
                local_only,
                no_save,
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
        Commands::Init { check, agents } => {
            handle_init(cli.json, check, &agents)?;
        }
        Commands::Hook { agent, event } => {
            handle_hook(&cfg, &db_path, agent.into(), event.into()).await?;
        }
        Commands::Promote { targets } => {
            let ledger = Ledger::open(&db_path)?;
            let mut promoted = Vec::new();
            let mut missing = Vec::new();
            for target in &targets {
                match ledger.promote_resource(target)? {
                    Some(rec) => promoted.push(rec),
                    None => missing.push(target.as_str()),
                }
            }
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&promoted)?);
            } else {
                for rec in &promoted {
                    println!(
                        "Promoted {} [{}] `{}` — pinned permanently and immune to GC.",
                        short_id(&rec.id),
                        rec.provider,
                        rec.display_name
                    );
                }
                for m in &missing {
                    eprintln!("Warning: no tracked resource matching `{m}` found in ledger");
                }
            }
            if promoted.is_empty() && !missing.is_empty() {
                bail!("no matching resources found to promote");
            }
        }
        Commands::Undo { receipt_id } => {
            handle_undo(&db_path, trash_dir, cli.json, &receipt_id)?;
        }
        Commands::Wrap {
            agent,
            no_ephemeral_prefix,
            cmd,
        } => {
            let exit_code =
                handle_wrap(&cfg, &db_path, agent, no_ephemeral_prefix, cmd).await?;
            if exit_code != 0 {
                std::process::exit(exit_code);
            }
        }
        Commands::Daemon => {
            println!("zeroside daemon is scheduled for v0.3.");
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
            let _ = ledger.reconcile_dead_roots(is_pid_alive, 0);
            let registry = ProviderRegistry::with_config_and_overrides(
        Some(&cfg.providers_dir()),
        &cfg.watchlist_paths,
        &cfg.shell_rc_files,
    );
            let cleanup_ctx = CleanupContext::new(trash_dir);
            let explicit_repo = repo.is_some();
            let include_global = !local_only && !explicit_repo;
            let provider_filters = normalize_provider_filters(provider);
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
            println!("zeroside mcp server is scheduled for v0.3.");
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
    let _ = ledger.reconcile_dead_roots(is_pid_alive, 0);

    let registry = ProviderRegistry::with_config_and_overrides(
        Some(&cfg.providers_dir()),
        &cfg.watchlist_paths,
        &cfg.shell_rc_files,
    );
    let provider_filters = normalize_provider_filters(provider);
    let explicit_repo = repo.is_some();
    let include_global = !local_only && !explicit_repo;
    let effective_repo_filter = repo.as_deref();

    let findings = run_host_scan(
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

    let (mut pinned_set, _) = ledger.list_promoted_targets()?;
    for pinned in &cfg.pinned_targets {
        pinned_set.insert(pinned.clone());
    }

    let fresh_records = if no_save {
        None
    } else {
        Some(ledger.sync_discovered(&findings)?)
    };

    let mut reasons_by_key: HashMap<(String, String), String> = HashMap::new();
    for f in &findings {
        reasons_by_key.insert(
            (f.provider.clone(), f.target_key.clone()),
            f.reason.clone(),
        );
    }

    let persisted_unreachable = ledger.find_unreachable_resources()?;

    if no_save && json_out {
        let mut unified_findings = Vec::new();
        let mut seen_keys: HashSet<(String, String)> = HashSet::new();

        for item in findings {
            if pinned_set.contains(&item.target_key) || pinned_set.contains(&item.display_name) {
                continue;
            }
            if let Some(repo_path) = effective_repo_filter
                && !matches_repo_filter_parts(&item.provider, &item.rollback_recipe, repo_path)
            {
                continue;
            }
            seen_keys.insert((item.provider.clone(), item.target_key.clone()));
            unified_findings.push(item);
        }

        for rec in persisted_unreachable {
            if !should_include_persisted_record(
                &rec,
                &pinned_set,
                &provider_filters,
                effective_repo_filter,
                include_global,
            ) {
                continue;
            }
            let key = (rec.provider.clone(), rec.target_key.clone());
            if seen_keys.insert(key) {
                unified_findings.push(record_to_discovered(&rec));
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

    let mut unified_records: Vec<ResourceRecord> = Vec::new();
    let mut seen_keys: HashSet<(String, String)> = HashSet::new();
    let mut skipped_promoted = 0usize;

    if let Some(recs) = fresh_records {
        for rec in recs {
            if matches!(rec.state, ResourceState::Promoted | ResourceState::Ignored)
                || is_pinned_record(&rec, &pinned_set)
            {
                skipped_promoted += 1;
                seen_keys.insert((rec.provider.clone(), rec.target_key.clone()));
                continue;
            }
            if let Some(repo_path) = effective_repo_filter
                && !matches_repo_filter(&rec, repo_path)
            {
                seen_keys.insert((rec.provider.clone(), rec.target_key.clone()));
                continue;
            }
            if seen_keys.insert((rec.provider.clone(), rec.target_key.clone())) {
                unified_records.push(rec);
            }
        }
    } else {
        for item in &findings {
            if pinned_set.contains(&item.target_key) || pinned_set.contains(&item.display_name) {
                skipped_promoted += 1;
                seen_keys.insert((item.provider.clone(), item.target_key.clone()));
                continue;
            }
            if let Some(repo_path) = effective_repo_filter
                && !matches_repo_filter_parts(&item.provider, &item.rollback_recipe, repo_path)
            {
                seen_keys.insert((item.provider.clone(), item.target_key.clone()));
                continue;
            }
            let now = now_unix_secs();
            let synthetic = ResourceRecord {
                id: "--------".into(),
                provider: item.provider.clone(),
                kind: item.kind,
                target_key: item.target_key.clone(),
                display_name: item.display_name.clone(),
                trigger_cmd: item.trigger_cmd.clone(),
                confidence: item.confidence,
                risk_level: item.risk_level,
                state: ResourceState::Active,
                memory_bytes: item.memory_bytes,
                disk_bytes: item.disk_bytes,
                rollback_recipe: item.rollback_recipe.clone(),
                created_at: now,
                updated_at: now,
            };
            if seen_keys.insert((synthetic.provider.clone(), synthetic.target_key.clone())) {
                unified_records.push(synthetic);
            }
        }
    }

    for rec in persisted_unreachable {
        if !should_include_persisted_record(
            &rec,
            &pinned_set,
            &provider_filters,
            effective_repo_filter,
            include_global,
        ) {
            continue;
        }
        if seen_keys.insert((rec.provider.clone(), rec.target_key.clone())) {
            unified_records.push(rec);
        }
    }

    unified_records.sort_by(|a, b| {
        b.confidence
            .cmp(&a.confidence)
            .then_with(|| b.memory_bytes.cmp(&a.memory_bytes))
            .then_with(|| b.disk_bytes.cmp(&a.disk_bytes))
    });

    if json_out {
        println!("{}", serde_json::to_string_pretty(&unified_records)?);
        return Ok(());
    }

    if unified_records.is_empty() {
        println!("zeroside: host looks clean (0 orphan side effects detected).");
        return Ok(());
    }

    let total_mem: u64 = unified_records.iter().map(|r| r.memory_bytes).sum();
    let total_disk: u64 = unified_records.iter().map(|r| r.disk_bytes).sum();
    let policy = PolicyEngine::new();

    println!(
        "Found {} candidate side effect(s) ({} RAM, {} disk){}:",
        unified_records.len(),
        format_bytes(total_mem),
        format_bytes(total_disk),
        if skipped_promoted > 0 {
            format!(", {skipped_promoted} promoted/ignored skipped")
        } else {
            String::new()
        }
    );

    for rec in &unified_records {
        let short = if rec.id == "--------" {
            "--------"
        } else {
            short_id(&rec.id)
        };
        let decision = policy.evaluate(rec.confidence, rec.risk_level);
        let reason = reasons_by_key
            .get(&(rec.provider.clone(), rec.target_key.clone()))
            .cloned()
            .unwrap_or_else(|| fallback_reason(rec));
        println!(
            "  {}  [{:<10}] {:<34} {:>8} RAM  {:>8} disk  {:?}/{:?} -> {:?}",
            short,
            rec.provider,
            truncate(&rec.display_name, 34),
            format_bytes(rec.memory_bytes),
            format_bytes(rec.disk_bytes),
            rec.confidence,
            rec.risk_level,
            decision,
        );
        println!("            reason: {reason}");
    }

    if !no_save && !unified_records.is_empty() {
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
    let _ = ledger.reconcile_dead_roots(is_pid_alive, 0);

    let registry = ProviderRegistry::with_config_and_overrides(
        Some(&cfg.providers_dir()),
        &cfg.watchlist_paths,
        &cfg.shell_rc_files,
    );
    let provider_filters = normalize_provider_filters(provider);
    let policy = PolicyEngine::new();
    let cleanup_ctx = CleanupContext::new(trash_dir);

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
        let findings = run_host_scan(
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

    let (mut pinned_set, _) = ledger.list_promoted_targets()?;
    for pinned in &cfg.pinned_targets {
        pinned_set.insert(pinned.clone());
    }

    let mut candidates: Vec<ResourceRecord> = if let Some(ref query) = id {
        match ledger.find_resource(query)? {
            Some(rec) => vec![rec],
            None => bail!("no resource matching `{query}` found in ledger"),
        }
    } else if let Some(ref sid) = session {
        ledger.find_unreachable_for_session(sid)?
    } else {
        ledger.find_unreachable_resources()?
    };

    candidates.retain(|rec| {
        if is_pinned_record(rec, &pinned_set)
            || matches!(rec.state, ResourceState::Promoted | ResourceState::Ignored)
        {
            return false;
        }
        if !provider_filters.is_empty() && !provider_filters.iter().any(|p| p == &rec.provider) {
            return false;
        }
        if id.is_none()
            && let Some(ref repo_path) = repo
            && !matches_repo_filter(rec, repo_path)
        {
            return false;
        }
        !is_stale_missing_resource(rec)
    });

    if candidates.is_empty() {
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

    let mut receipts = Vec::new();
    let mut skipped = 0usize;

    for rec in &candidates {
        let decision = policy.evaluate(rec.confidence, rec.risk_level);
        let sid_short = short_id(&rec.id);

        if is_dry_run {
            let Some(prov) = registry.get(&rec.provider) else {
                continue;
            };
            let rcpt = prov
                .cleanup(rec, CleanupMode::DryRun, &cleanup_ctx)
                .await?;
            if !json_out {
                println!(
                    "  [dry-run] {} [{:<10}] {:<32} ({:?} -> {:?})",
                    sid_short,
                    rec.provider,
                    truncate(&rec.display_name, 32),
                    rec.confidence,
                    decision
                );
            }
            receipts.push(rcpt);
            continue;
        }

        let allowed = match decision {
            PolicyDecision::AutoClean | PolicyDecision::SoftTrash => true,
            PolicyDecision::PromptReview => include_review || id.is_some() || force,
            PolicyDecision::ReportOnly => force,
        };
        if !allowed {
            skipped += 1;
            if !json_out {
                println!(
                    "  [skip]    {} [{:<10}] {} (policy={:?}; use --include-review, `zeroside ui`, or --force)",
                    sid_short, rec.provider, rec.display_name, decision
                );
            }
            continue;
        }

        let Some(prov) = registry.get(&rec.provider) else {
            skipped += 1;
            continue;
        };

        let mode = if force {
            CleanupMode::Force
        } else {
            CleanupMode::SoftTrash
        };
        let rcpt = prov.cleanup(rec, mode, &cleanup_ctx).await?;
        ledger.record_receipt(&rcpt)?;

        if rcpt.status == ReceiptStatus::Success {
            let new_state = if rcpt.trash_path.is_some() {
                ResourceState::Quarantined
            } else {
                ResourceState::Cleaned
            };
            ledger.set_resource_state(&rec.id, new_state)?;
        }

        if !json_out {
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
        receipts.push(rcpt);
    }

    if json_out {
        println!("{}", serde_json::to_string_pretty(&receipts)?);
    } else if is_dry_run {
        println!(
            "\nDry-run complete ({} candidate(s)). Run `zeroside ui --no-rescan` to batch-select or `zeroside clean --apply --yes` for policy-safe GC.",
            receipts.len()
        );
    } else {
        let ok_count = receipts
            .iter()
            .filter(|r| r.status == ReceiptStatus::Success)
            .count();
        let fail_count = receipts
            .iter()
            .filter(|r| r.status == ReceiptStatus::Failed)
            .count();
        println!("\nDone: {ok_count} cleaned, {fail_count} failed, {skipped} skipped.");
    }

    Ok(())
}

fn handle_init(json_out: bool, check: bool, selected_agents: &[CliAgent]) -> Result<()> {
    let detected = detect_installed_agents();
    let explicit_kinds: Vec<AgentKind> = selected_agents.iter().copied().map(Into::into).collect();

    if check {
        let entries: Vec<InitCheckEntry> = if explicit_kinds.is_empty() {
            detected
                .iter()
                .map(|a| InitCheckEntry {
                    kind: a.kind,
                    config_path: a.config_path.clone(),
                    detected: a.detected,
                    configured: is_agent_hooks_configured(&a.config_path),
                })
                .collect()
        } else {
            explicit_kinds
                .iter()
                .map(|&kind| {
                    let (config_path, dir) = default_agent_config_paths(kind);
                    InitCheckEntry {
                        kind,
                        configured: is_agent_hooks_configured(&config_path),
                        detected: dir.exists(),
                        config_path,
                    }
                })
                .collect()
        };

        if json_out {
            println!("{}", serde_json::to_string_pretty(&entries)?);
        } else {
            println!("Agent hook detection (check-only, no files modified):");
            for entry in &entries {
                let det_label = if entry.detected { "found" } else { "not found" };
                let cfg_label = if entry.configured {
                    "configured"
                } else {
                    "not configured"
                };
                println!(
                    "  - {:<12} {:<10} [{:<14}] {}",
                    entry.kind.as_str(),
                    det_label,
                    cfg_label,
                    entry.config_path.display()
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
    }

    Ok(())
}

fn handle_undo(db_path: &Path, trash_dir: PathBuf, json_out: bool, receipt_id: &str) -> Result<()> {
    let ledger = Ledger::open(db_path)?;
    let Some(receipt) = ledger.get_receipt(receipt_id)? else {
        bail!("no cleanup receipt matching `{receipt_id}` found");
    };
    if receipt.status == ReceiptStatus::Undone {
        if json_out {
            println!(
                "{}",
                serde_json::json!({ "receipt_id": receipt.id, "status": "already_undone" })
            );
        } else {
            println!("Receipt `{}` was already undone.", receipt.id);
        }
        return Ok(());
    }
    if receipt.trash_path.is_none() {
        bail!(
            "receipt `{}` (action={}) has no quarantine backup and cannot be automatically undone",
            receipt.id,
            receipt.action.as_str()
        );
    }

    let trash = TrashManager::new(trash_dir);
    match trash.restore(&receipt.id)? {
        RestoreOutcome::RestoredPath { original_path } => {
            ledger.mark_receipt_undone(&receipt.id)?;
            ledger.set_resource_state(&receipt.resource_id, ResourceState::Active)?;
            if json_out {
                println!(
                    "{}",
                    serde_json::json!({
                        "receipt_id": receipt.id,
                        "outcome": "restored_path",
                        "original_path": original_path,
                    })
                );
            } else {
                println!("Restored `{}` from quarantine.", original_path.display());
            }
        }
        RestoreOutcome::GitBundleAvailable {
            bundle_path,
            original_path,
        } => {
            if json_out {
                println!(
                    "{}",
                    serde_json::json!({
                        "receipt_id": receipt.id,
                        "outcome": "git_bundle_available",
                        "bundle_path": bundle_path,
                        "original_path": original_path,
                    })
                );
            } else {
                let target_hint = original_path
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
        RestoreOutcome::RestoredRcHunk { rc_path } => {
            ledger.mark_receipt_undone(&receipt.id)?;
            ledger.set_resource_state(&receipt.resource_id, ResourceState::Active)?;
            if json_out {
                println!(
                    "{}",
                    serde_json::json!({
                        "receipt_id": receipt.id,
                        "outcome": "restored_rc_hunk",
                        "rc_path": rc_path,
                    })
                );
            } else {
                println!("Restored shell RC hunk into `{}`.", rc_path.display());
            }
        }
    }

    Ok(())
}

async fn handle_wrap(
    cfg: &ZerosideConfig,
    db_path: &Path,
    agent: Option<String>,
    no_ephemeral_prefix: bool,
    cmd: Vec<String>,
) -> Result<i32> {
    if cmd.is_empty() {
        bail!("wrap requires a command after `--`");
    }

    let ledger = Ledger::open(db_path)?;
    let registry = ProviderRegistry::with_config_and_overrides(
        Some(&cfg.providers_dir()),
        &cfg.watchlist_paths,
        &cfg.shell_rc_files,
    );

    let session_id = new_id();
    let use_ephemeral_prefix = !no_ephemeral_prefix && cfg.ephemeral_prefix;
    let (tmp_dir, prefix_dir) =
        ensure_session_dirs(&cfg.sessions_dir(), &session_id, use_ephemeral_prefix)?;

    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let repo_root = find_git_toplevel(&cwd);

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
        for (k, v) in build_ephemeral_prefix_vars(prefix, std::env::var_os("PATH").as_deref()) {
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
        worktree_path: None,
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
        worktree_path: None,
        prefix_dir: prefix_dir.clone(),
        env: child_env.clone(),
    };

    let pre_created_at = now_unix_secs();
    let pre_snapshots = if analysis.is_fast_path() {
        Vec::new()
    } else {
        let snaps = registry.snapshot_for_intents(&scope, &analysis.intents).await;
        if !snaps.is_empty() {
            let _ = record_install_window_pre(&cfg.snapshots_dir(), &session_id, pre_created_at);
        }
        snaps
    };

    let mut command = tokio::process::Command::new(&cmd[0]);
    command.args(&cmd[1..]);
    for (k, v) in &child_env {
        command.env(k, v);
    }

    let mut child = match command.spawn() {
        Ok(c) => c,
        Err(err) => {
            let _ = ledger.mark_root_status(&session_id, RootStatus::Crashed);
            return Err(err).with_context(|| format!("failed to spawn `{}`", cmd[0]));
        }
    };

    if let Some(pid) = child.id() {
        root.root_pid = Some(pid);
        root.last_seen_at = now_unix_secs();
        let _ = ledger.upsert_root(&root);
    }

    let status = child.wait().await?;
    let (final_status, exit_code) = exit_status_to_root_and_code(status);
    let _ = ledger.mark_root_status(&session_id, final_status);

    if !pre_snapshots.is_empty() {
        let post_at = now_unix_secs();
        let concurrent_window = has_concurrent_install_window(
            &cfg.snapshots_dir(),
            &session_id,
            pre_created_at,
            post_at,
        );
        let _ = record_install_window_post(&cfg.snapshots_dir(), &session_id, pre_created_at, post_at);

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

async fn handle_hook(
    cfg: &ZerosideConfig,
    db_path: &Path,
    agent: AgentKind,
    event: HookEvent,
) -> Result<()> {
    let mut stdin_raw = String::new();
    let _ = io::stdin().read_to_string(&mut stdin_raw);
    let input = parse_hook_payload(agent, event, &stdin_raw)?;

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
            let repo_root = existing
                .as_ref()
                .and_then(|r| r.repo_root.clone())
                .or_else(|| find_git_toplevel(&cwd));

            let (tmp_dir, default_prefix) =
                ensure_session_dirs(&cfg.sessions_dir(), &session_id, cfg.ephemeral_prefix)?;
            let prefix_dir = existing
                .as_ref()
                .and_then(|r| r.prefix_dir.clone())
                .or(default_prefix);

            let now = now_unix_secs();
            let root = GcRoot {
                id: session_id.clone(),
                kind: RootKind::Session,
                agent_type: Some(agent.as_str().to_string()),
                // Never record transient hook wrapper shell ppid().
                root_pid: None,
                repo_root,
                worktree_path: None,
                prefix_dir: prefix_dir.clone(),
                status: RootStatus::Active,
                created_at: existing.as_ref().map(|r| r.created_at).unwrap_or(now),
                last_seen_at: now,
                ended_at: None,
            };
            ledger.upsert_root(&root)?;

            if let Ok(env_file) = std::env::var("CLAUDE_ENV_FILE")
                && !env_file.is_empty()
            {
                let mut vars = vec![
                    (SESSION_ENV_KEY.to_string(), session_id.clone()),
                    ("TMPDIR".to_string(), tmp_dir.to_string_lossy().into_owned()),
                ];
                if let Some(ref prefix) = prefix_dir {
                    vars.extend(build_ephemeral_prefix_vars(
                        prefix,
                        std::env::var_os("PATH").as_deref(),
                    ));
                }
                zeroside_adapters::append_env_file(Path::new(&env_file), &vars)?;
            }
        }
        HookEvent::PreToolUse => {
            let Some(cmd) = input.command.as_deref() else {
                println!("{{}}");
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
                println!("{{}}");
                return Ok(());
            }

            let ledger = Ledger::open(db_path)?;
            let cwd = input
                .cwd
                .clone()
                .or_else(|| std::env::current_dir().ok())
                .unwrap_or_else(|| PathBuf::from("."));

            if !ledger.touch_root(&session_id)? {
                let now = now_unix_secs();
                let root = GcRoot {
                    id: session_id.clone(),
                    kind: RootKind::Session,
                    agent_type: Some(agent.as_str().to_string()),
                    root_pid: None,
                    repo_root: find_git_toplevel(&cwd),
                    worktree_path: None,
                    prefix_dir: None,
                    status: RootStatus::Active,
                    created_at: now,
                    last_seen_at: now,
                    ended_at: None,
                };
                ledger.upsert_root(&root)?;
            }

            let root = ledger.get_root(&session_id)?;
            let scope = build_hook_scope(&session_id, &cwd, root.as_ref());

            let registry = ProviderRegistry::with_config_and_overrides(
        Some(&cfg.providers_dir()),
        &cfg.watchlist_paths,
        &cfg.shell_rc_files,
    );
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
            let _ = ledger.touch_root(&session_id)?;

            let snapshots_dir = cfg.snapshots_dir();
            let Some((snap_path, record)) =
                find_matching_hook_snapshot(&snapshots_dir, &session_id, input.tool_use_id.as_deref())?
            else {
                println!("{{}}");
                return Ok(());
            };

            let now = now_unix_secs();
            let concurrent_window = has_concurrent_install_window(
                &snapshots_dir,
                &session_id,
                record.created_at,
                now,
            );
            let _ = std::fs::remove_file(&snap_path);
            let _ = record_install_window_post(&snapshots_dir, &session_id, record.created_at, now);

            let cwd = input
                .cwd
                .clone()
                .or_else(|| std::env::current_dir().ok())
                .unwrap_or_else(|| PathBuf::from("."));
            let root = ledger.get_root(&session_id)?;
            let mut scope = build_hook_scope(&session_id, &cwd, root.as_ref());
            if scope.prefix_dir.is_none()
                && let Some(first_before) = record.snapshots.first()
                && first_before.scope.prefix_dir.is_some()
            {
                scope.prefix_dir = first_before.scope.prefix_dir.clone();
                if let Some(ref prefix) = scope.prefix_dir {
                    for (k, v) in
                        build_ephemeral_prefix_vars(prefix, std::env::var_os("PATH").as_deref())
                    {
                        scope.env.entry(k).or_insert(v);
                    }
                }
            }

            let registry = ProviderRegistry::with_config_and_overrides(
        Some(&cfg.providers_dir()),
        &cfg.watchlist_paths,
        &cfg.shell_rc_files,
    );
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
        HookEvent::Stop | HookEvent::SessionEnd => {
            let ledger = Ledger::open(db_path)?;
            let _ = ledger.mark_root_status(&session_id, RootStatus::Ended)?;
        }
    }

    println!("{{}}");
    Ok(())
}

fn build_hook_scope(session_id: &str, cwd: &Path, root: Option<&GcRoot>) -> Scope {
    let repo_root = root
        .and_then(|r| r.repo_root.clone())
        .or_else(|| find_git_toplevel(cwd));
    let worktree_path = root.and_then(|r| r.worktree_path.clone());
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
        for (k, v) in build_ephemeral_prefix_vars(prefix, std::env::var_os("PATH").as_deref()) {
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

fn sanitize_filename_part(s: &str) -> String {
    let cleaned: String = s
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        "default".to_string()
    } else {
        cleaned
    }
}

fn write_hook_snapshot_atomic(
    snapshots_dir: &Path,
    session_id: &str,
    tool_use_id: Option<&str>,
    record: &HookSnapshotRecord,
) -> Result<PathBuf> {
    std::fs::create_dir_all(snapshots_dir)?;
    let sid_part = sanitize_filename_part(session_id);
    let key_part = tool_use_id
        .filter(|s| !s.is_empty())
        .map(sanitize_filename_part)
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
    let sid_part = sanitize_filename_part(session_id);
    if let Some(tuid) = tool_use_id.filter(|s| !s.is_empty()) {
        let exact = snapshots_dir.join(format!("{sid_part}-{}.json", sanitize_filename_part(tuid)));
        if !exact.is_file() {
            return Ok(None);
        }
        let raw = std::fs::read(&exact)?;
        let record: HookSnapshotRecord = serde_json::from_slice(&raw)?;
        return Ok(Some((exact, record)));
    }

    let prefix = format!("{sid_part}-");
    let mut best: Option<(i64, std::time::SystemTime, String, PathBuf, HookSnapshotRecord)> = None;
    for entry in std::fs::read_dir(snapshots_dir)? {
        let entry = entry?;
        let file_name = entry.file_name().to_string_lossy().into_owned();
        if file_name.starts_with('.') || !file_name.starts_with(&prefix) || !file_name.ends_with(".json") {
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
    snapshots_dir.join(format!(".window-{}.json", sanitize_filename_part(session_id)))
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
    let last_pre_at = existing
        .map(|m| m.last_pre_at)
        .unwrap_or(before_created_at);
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

fn ensure_session_dirs(
    sessions_dir: &Path,
    session_id: &str,
    ephemeral_prefix: bool,
) -> Result<(PathBuf, Option<PathBuf>)> {
    let session_dir = sessions_dir.join(sanitize_filename_part(session_id));
    let tmp_dir = session_dir.join("tmp");
    std::fs::create_dir_all(&tmp_dir)?;
    let prefix_dir = if ephemeral_prefix {
        let prefix = session_dir.join("prefix");
        std::fs::create_dir_all(prefix.join("npm").join("bin"))?;
        std::fs::create_dir_all(prefix.join("cargo").join("bin"))?;
        std::fs::create_dir_all(prefix.join("uv").join("tools"))?;
        std::fs::create_dir_all(prefix.join("pnpm"))?;
        std::fs::create_dir_all(prefix.join("pipx"))?;
        std::fs::create_dir_all(prefix.join("bin"))?;
        Some(prefix)
    } else {
        None
    };
    Ok((tmp_dir, prefix_dir))
}

fn build_ephemeral_prefix_vars(
    prefix_dir: &Path,
    current_path: Option<&OsStr>,
) -> Vec<(String, String)> {
    let npm_prefix = prefix_dir.join("npm");
    let npm_bin = npm_prefix.join("bin");
    let pnpm_home = prefix_dir.join("pnpm");
    let cargo_root = prefix_dir.join("cargo");
    let cargo_bin = cargo_root.join("bin");
    let uv_tool_dir = prefix_dir.join("uv").join("tools");
    let pipx_home = prefix_dir.join("pipx");
    let bin_dir = prefix_dir.join("bin");

    let mut path_entries = vec![npm_bin, cargo_bin, pnpm_home.clone(), bin_dir.clone()];
    if let Some(existing) = current_path {
        path_entries.extend(std::env::split_paths(existing));
    }
    let joined_path = std::env::join_paths(path_entries)
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned();

    vec![
        (
            "NPM_CONFIG_PREFIX".into(),
            npm_prefix.to_string_lossy().into_owned(),
        ),
        ("PNPM_HOME".into(), pnpm_home.to_string_lossy().into_owned()),
        (
            "CARGO_INSTALL_ROOT".into(),
            cargo_root.to_string_lossy().into_owned(),
        ),
        ("GOBIN".into(), bin_dir.to_string_lossy().into_owned()),
        (
            "UV_TOOL_DIR".into(),
            uv_tool_dir.to_string_lossy().into_owned(),
        ),
        (
            "UV_TOOL_BIN_DIR".into(),
            bin_dir.to_string_lossy().into_owned(),
        ),
        ("PIPX_HOME".into(), pipx_home.to_string_lossy().into_owned()),
        (
            "PIPX_BIN_DIR".into(),
            bin_dir.to_string_lossy().into_owned(),
        ),
        (
            "XDG_BIN_HOME".into(),
            bin_dir.to_string_lossy().into_owned(),
        ),
        ("PATH".into(), joined_path),
    ]
}

fn find_git_toplevel(dir: &Path) -> Option<PathBuf> {
    if !dir.is_dir() {
        return None;
    }
    let out = std::process::Command::new("git")
        .args(["rev-parse", "--show-toplevel"])
        .current_dir(dir)
        .env(INTERNAL_ENV_KEY, "1")
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let raw = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if raw.is_empty() {
        None
    } else {
        Some(PathBuf::from(raw))
    }
}

fn exit_status_to_root_and_code(status: std::process::ExitStatus) -> (RootStatus, i32) {
    if let Some(code) = status.code() {
        (RootStatus::Ended, code)
    } else {
        #[cfg(unix)]
        {
            use std::os::unix::process::ExitStatusExt;
            let code = status.signal().map(|s| 128 + s).unwrap_or(1);
            (RootStatus::Crashed, code)
        }
        #[cfg(not(unix))]
        {
            (RootStatus::Crashed, 1)
        }
    }
}

fn is_agent_hooks_configured(config_path: &Path) -> bool {
    let Ok(raw) = std::fs::read_to_string(config_path) else {
        return false;
    };
    raw.contains("zeroside") && raw.contains("hook")
}

fn resolve_zeroside_bin() -> String {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.to_str().map(ToString::to_string))
        .unwrap_or_else(|| "zeroside".to_string())
}

pub(crate) fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    let pid_arg = pid.to_string();
    let output = std::process::Command::new("/bin/kill")
        .args(["-0", &pid_arg])
        .env(INTERNAL_ENV_KEY, "1")
        .output()
        .or_else(|_| {
            std::process::Command::new("sh")
                .args(["-c", "kill -0 \"$1\"", "_", &pid_arg])
                .env(INTERNAL_ENV_KEY, "1")
                .output()
        });

    match output {
        Ok(out) => {
            if out.status.success() {
                return true;
            }
            let stderr = String::from_utf8_lossy(&out.stderr).to_ascii_lowercase();
            // EPERM means the process exists and belongs to another user.
            stderr.contains("not permitted") || stderr.contains("eperm")
        }
        Err(_) => true,
    }
}

pub(crate) fn is_pinned_record(rec: &ResourceRecord, pinned_set: &HashSet<String>) -> bool {
    if pinned_set.contains(&rec.target_key) || pinned_set.contains(&rec.display_name) {
        return true;
    }
    if let Some(target) = rec.rollback_recipe.get("target").and_then(|v| v.as_str())
        && pinned_set.contains(target)
    {
        return true;
    }
    false
}

pub(crate) fn is_stale_missing_resource(rec: &ResourceRecord) -> bool {
    match rec.kind {
        ResourceKind::FsEntry | ResourceKind::Cache => {
            if let Some(path) = rec.rollback_recipe.get("path").and_then(|v| v.as_str()) {
                return std::fs::symlink_metadata(path).is_err();
            }
            false
        }
        ResourceKind::Process => {
            if let Some(pid) = rec.rollback_recipe.get("pid").and_then(|v| v.as_u64()) {
                return !is_pid_alive(pid as u32);
            }
            false
        }
        _ => false,
    }
}

fn canonicalize_lossy(path: &Path) -> PathBuf {
    if let Ok(canon) = path.canonicalize() {
        return canon;
    }
    let mut missing_tail = Vec::new();
    let mut cur = path;
    while let Some(name) = cur.file_name() {
        missing_tail.push(name.to_os_string());
        let Some(parent) = cur.parent() else {
            break;
        };
        if let Ok(canon_parent) = parent.canonicalize() {
            let mut full = canon_parent;
            for part in missing_tail.into_iter().rev() {
                full.push(part);
            }
            return full;
        }
        cur = parent;
    }
    path.to_path_buf()
}

pub(crate) fn matches_repo_filter(rec: &ResourceRecord, repo_filter: &Path) -> bool {
    matches_repo_filter_parts(&rec.provider, &rec.rollback_recipe, repo_filter)
}

pub(crate) fn matches_repo_filter_parts(
    provider: &str,
    rollback_recipe: &serde_json::Value,
    repo_filter: &Path,
) -> bool {
    let canonical_repo = canonicalize_lossy(repo_filter);
    let repo_top = find_git_toplevel(&canonical_repo)
        .map(|p| canonicalize_lossy(&p))
        .unwrap_or_else(|| canonical_repo.clone());

    let path_in_repo = |raw: &str| -> bool {
        let canon = canonicalize_lossy(Path::new(raw));
        canon.starts_with(&repo_top) || canon.starts_with(&canonical_repo)
    };

    match provider {
        "worktree" => {
            if let Some(wt_repo) = rollback_recipe.get("repo_root").and_then(|v| v.as_str()) {
                let canon = canonicalize_lossy(Path::new(wt_repo));
                return canon == repo_top || canon == canonical_repo;
            }
            if let Some(wt_path) = rollback_recipe.get("worktree_path").and_then(|v| v.as_str()) {
                return path_in_repo(wt_path);
            }
            false
        }
        "temp" => {
            let entity = rollback_recipe
                .get("entity")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if matches!(entity, "session_tmp" | "session_prefix") {
                return false;
            }
            if let Some(path) = rollback_recipe.get("path").and_then(|v| v.as_str()) {
                return path_in_repo(path);
            }
            false
        }
        "process" => {
            if let Some(cwd) = rollback_recipe.get("cwd").and_then(|v| v.as_str()) {
                if path_in_repo(cwd) {
                    return true;
                }
                return is_cwd_in_repo_worktree(Path::new(cwd), &repo_top);
            }
            false
        }
        "docker" => {
            let dir = rollback_recipe
                .get("compose_working_dir")
                .or_else(|| rollback_recipe.get("working_dir"))
                .or_else(|| rollback_recipe.get("repo_root"))
                .and_then(|v| v.as_str());
            dir.is_some_and(path_in_repo)
        }
        _ => false,
    }
}

fn is_cwd_in_repo_worktree(cwd: &Path, repo_top: &Path) -> bool {
    if !cwd.is_dir() {
        return false;
    }
    let Ok(out) = std::process::Command::new("git")
        .args(["rev-parse", "--git-common-dir"])
        .current_dir(cwd)
        .env(INTERNAL_ENV_KEY, "1")
        .output()
    else {
        return false;
    };
    if !out.status.success() {
        return false;
    }
    let raw = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if raw.is_empty() {
        return false;
    }
    let common_path = PathBuf::from(&raw);
    let abs_common = if common_path.is_absolute() {
        common_path
    } else {
        cwd.join(common_path)
    };
    let canon_common = abs_common.canonicalize().unwrap_or(abs_common);
    let expected_git_dir = repo_top.join(".git");
    let canon_expected = expected_git_dir
        .canonicalize()
        .unwrap_or(expected_git_dir);
    canon_common == canon_expected
}

fn normalize_provider_filters(raw: Vec<String>) -> Vec<String> {
    raw.into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

fn should_include_persisted_record(
    rec: &ResourceRecord,
    pinned_set: &HashSet<String>,
    provider_filters: &[String],
    repo_filter: Option<&Path>,
    include_global: bool,
) -> bool {
    if is_pinned_record(rec, pinned_set) {
        return false;
    }
    if !provider_filters.is_empty() && !provider_filters.iter().any(|p| p == &rec.provider) {
        return false;
    }
    if !include_global && rec.provider == "cache" {
        return false;
    }
    if let Some(repo) = repo_filter
        && !matches_repo_filter(rec, repo)
    {
        return false;
    }
    !is_stale_missing_resource(rec)
}

fn record_to_discovered(rec: &ResourceRecord) -> DiscoveredResource {
    DiscoveredResource {
        provider: rec.provider.clone(),
        kind: rec.kind,
        target_key: rec.target_key.clone(),
        display_name: rec.display_name.clone(),
        trigger_cmd: rec.trigger_cmd.clone(),
        confidence: rec.confidence,
        risk_level: rec.risk_level,
        attribution: Attribution::HookDiff,
        session_id: None,
        memory_bytes: rec.memory_bytes,
        disk_bytes: rec.disk_bytes,
        reason: fallback_reason(rec),
        rollback_recipe: rec.rollback_recipe.clone(),
    }
}

pub(crate) fn fallback_reason(rec: &ResourceRecord) -> String {
    if let Some(path) = rec
        .rollback_recipe
        .get("worktree_path")
        .and_then(|v| v.as_str())
    {
        return format!("worktree at {path}");
    }
    if let Some(path) = rec.rollback_recipe.get("path").and_then(|v| v.as_str()) {
        return format!("path at {path}");
    }
    if let Some(pid) = rec.rollback_recipe.get("pid").and_then(|v| v.as_u64()) {
        return format!("process pid {pid}");
    }
    if let Some(runtime) = rec
        .rollback_recipe
        .get("runtime")
        .and_then(|v| v.as_str())
        && let Some(name) = rec.rollback_recipe.get("name").and_then(|v| v.as_str())
    {
        return format!("{runtime} VM `{name}`");
    }
    if let Some(target) = rec.rollback_recipe.get("target").and_then(|v| v.as_str()) {
        return format!("package `{target}` via {}", rec.provider);
    }
    rec.target_key.clone()
}

pub(crate) async fn scan_with_provider_filters(
    registry: &ProviderRegistry,
    ctx: &ScanContext,
    provider_filters: &[String],
) -> Result<Vec<DiscoveredResource>> {
    if provider_filters.is_empty() {
        return registry.scan_filtered(ctx, None).await;
    }
    if provider_filters.len() == 1 {
        return registry
            .scan_filtered(ctx, Some(provider_filters[0].as_str()))
            .await;
    }

    let mut effective_ctx = ctx.clone();
    let mut seen_providers = HashSet::new();
    let mut ordered: Vec<&str> = Vec::new();
    if provider_filters.iter().any(|p| p == "worktree") {
        seen_providers.insert("worktree");
        ordered.push("worktree");
    }
    for p in provider_filters {
        if seen_providers.insert(p.as_str()) {
            ordered.push(p.as_str());
        }
    }

    let mut all_results = Vec::new();
    for prov_id in ordered {
        let mut items = registry.scan_filtered(&effective_ctx, Some(prov_id)).await?;
        if prov_id == "worktree" {
            for item in &items {
                if item.kind == ResourceKind::Worktree {
                    effective_ctx
                        .stale_worktrees
                        .push(PathBuf::from(&item.target_key));
                }
            }
        }
        all_results.append(&mut items);
    }

    all_results.sort_by(|a, b| {
        b.confidence
            .cmp(&a.confidence)
            .then_with(|| b.memory_bytes.cmp(&a.memory_bytes))
            .then_with(|| b.disk_bytes.cmp(&a.disk_bytes))
    });
    Ok(all_results)
}

#[allow(clippy::too_many_arguments)]
async fn run_host_scan(
    ledger: &Ledger,
    registry: &ProviderRegistry,
    cfg: &ZerosideConfig,
    repo: Option<PathBuf>,
    explicit_repo: bool,
    workspace_dirs: Vec<PathBuf>,
    include_global_roots: bool,
    provider_filters: &[String],
) -> Result<Vec<DiscoveredResource>> {
    let active_session_ids = ledger
        .list_roots(Some(RootStatus::Active))?
        .into_iter()
        .map(|r| r.id)
        .collect();

    let (mut promoted_targets, promoted_prefix_dirs) = ledger.list_promoted_targets()?;
    for pinned in &cfg.pinned_targets {
        promoted_targets.insert(pinned.clone());
    }

    let repo_filter = if explicit_repo { repo.clone() } else { None };
    let repo_root = repo.or_else(|| std::env::current_dir().ok());
    let ctx = ScanContext {
        repo_root,
        explicit_repo,
        active_session_ids,
        include_global_roots,
        workspace_dirs,
        stale_worktrees: Vec::new(),
        sessions_dir: Some(cfg.sessions_dir()),
        temp_patterns: cfg.temp_patterns.clone(),
        watchlist_paths: cfg.watchlist_paths.clone(),
        shell_rc_files: cfg.shell_rc_files.clone(),
        promoted_targets,
        promoted_prefix_dirs,
    };

    let mut findings = scan_with_provider_filters(registry, &ctx, provider_filters).await?;
    if let Some(ref repo_path) = repo_filter {
        findings.retain(|item| {
            matches_repo_filter_parts(&item.provider, &item.rollback_recipe, repo_path)
        });
    }
    Ok(findings)
}

pub(crate) fn format_bytes(bytes: u64) -> String {
    const KB: u64 = 1024;
    const MB: u64 = 1024 * KB;
    const GB: u64 = 1024 * MB;
    if bytes >= GB {
        format!("{:.1} GB", bytes as f64 / GB as f64)
    } else if bytes >= MB {
        format!("{:.1} MB", bytes as f64 / MB as f64)
    } else if bytes >= KB {
        format!("{} KB", bytes / KB)
    } else {
        format!("{bytes} B")
    }
}

fn truncate(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        let head: String = s.chars().take(max_chars.saturating_sub(1)).collect();
        format!("{head}…")
    }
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
    use zeroside_core::RiskLevel;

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
        let (matched_path, matched_rec) =
            find_matching_hook_snapshot(&snap_dir, "sess-1", None)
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
        assert!(!has_concurrent_install_window(&snap_dir, "sess-1", now - 10, now));
        let r_other_old = HookSnapshotRecord {
            session_id: "sess-old".into(),
            tool_use_id: Some("t1".into()),
            command: None,
            created_at: now - 300,
            snapshots: Vec::new(),
        };
        write_hook_snapshot_atomic(&snap_dir, "sess-old", Some("t1"), &r_other_old).unwrap();
        assert!(!has_concurrent_install_window(&snap_dir, "sess-1", now - 10, now));

        let r_other_recent = HookSnapshotRecord {
            session_id: "sess-2".into(),
            tool_use_id: Some("t2".into()),
            command: None,
            created_at: now - 5,
            snapshots: Vec::new(),
        };
        let p_other = write_hook_snapshot_atomic(&snap_dir, "sess-2", Some("t2"), &r_other_recent).unwrap();
        assert!(has_concurrent_install_window(&snap_dir, "sess-1", now - 10, now));

        // Even after sess-2 finishes PostToolUse and deletes its snapshot file, its `.window-`
        // marker with `last_post_at >= sess-1.before_created_at` preserves overlap detection.
        std::fs::remove_file(&p_other).unwrap();
        record_install_window_pre(&snap_dir, "sess-2", now - 5).unwrap();
        record_install_window_post(&snap_dir, "sess-2", now - 5, now - 2).unwrap();
        assert!(has_concurrent_install_window(&snap_dir, "sess-1", now - 10, now));

        // A session that completed BEFORE sess-1 started does NOT trigger false downgrade.
        record_install_window_pre(&snap_dir, "sess-2", now - 30).unwrap();
        record_install_window_post(&snap_dir, "sess-2", now - 30, now - 20).unwrap();
        assert!(!has_concurrent_install_window(&snap_dir, "sess-1", now - 10, now));
    }

    #[test]
    fn is_pid_alive_detects_current_process_and_missing_pid() {
        assert!(is_pid_alive(std::process::id()));
        assert!(!is_pid_alive(999_999_999));
    }

    #[test]
    fn stale_missing_resource_checks_fs_entry_and_cache() {
        let tmp = TestDir::new();
        let existing = tmp.path().join("exists.tmp");
        std::fs::write(&existing, "ok").unwrap();
        let missing = tmp.path().join("gone.tmp");

        let make = |kind: ResourceKind, path: &Path| ResourceRecord {
            id: new_id(),
            provider: "temp".into(),
            kind,
            target_key: path.to_string_lossy().into_owned(),
            display_name: "item".into(),
            trigger_cmd: None,
            confidence: Confidence::High,
            risk_level: RiskLevel::Low,
            state: ResourceState::Active,
            memory_bytes: 0,
            disk_bytes: 0,
            rollback_recipe: serde_json::json!({ "path": path }),
            created_at: 0,
            updated_at: 0,
        };

        assert!(!is_stale_missing_resource(&make(ResourceKind::FsEntry, &existing)));
        assert!(is_stale_missing_resource(&make(ResourceKind::FsEntry, &missing)));
        assert!(is_stale_missing_resource(&make(ResourceKind::Cache, &missing)));
    }

    #[test]
    fn matches_repo_filter_rejects_unrelated_global_and_accepts_repo_scoped() {
        let tmp = TestDir::new();
        let repo = tmp.path().join("my-repo");
        let other_dir = tmp.path().join("other-workspace");
        let in_repo_sub = repo.join("src");
        std::fs::create_dir_all(&in_repo_sub).unwrap();
        std::fs::create_dir_all(&other_dir).unwrap();

        let make_rec = |provider: &str, kind: ResourceKind, recipe: serde_json::Value| ResourceRecord {
            id: new_id(),
            provider: provider.into(),
            kind,
            target_key: "key".into(),
            display_name: "item".into(),
            trigger_cmd: None,
            confidence: Confidence::High,
            risk_level: RiskLevel::Low,
            state: ResourceState::Active,
            memory_bytes: 0,
            disk_bytes: 0,
            rollback_recipe: recipe,
            created_at: 0,
            updated_at: 0,
        };

        // Accepted: worktree for this repo, temp file inside this repo, process with cwd inside this repo, docker compose in repo
        let wt_ok = make_rec(
            "worktree",
            ResourceKind::Worktree,
            serde_json::json!({ "repo_root": repo, "worktree_path": tmp.path().join("wt-agent") }),
        );
        let temp_ok = make_rec(
            "temp",
            ResourceKind::FsEntry,
            serde_json::json!({ "entity": "temp_file", "path": repo.join("scratch.tmp") }),
        );
        let proc_ok = make_rec(
            "process",
            ResourceKind::Process,
            serde_json::json!({ "pid": 1234, "cwd": in_repo_sub }),
        );
        let docker_ok = make_rec(
            "docker",
            ResourceKind::Container,
            serde_json::json!({ "compose_working_dir": repo }),
        );
        assert!(matches_repo_filter(&wt_ok, &repo));
        assert!(matches_repo_filter(&temp_ok, &repo));
        assert!(matches_repo_filter(&proc_ok, &repo));
        assert!(matches_repo_filter(&docker_ok, &repo));

        // Rejected: process outside repo or missing cwd; docker without repo dir; vm, simulator, cache, brew, curl-sh, npm-global
        let proc_other = make_rec(
            "process",
            ResourceKind::Process,
            serde_json::json!({ "pid": 5678, "cwd": other_dir }),
        );
        let proc_no_cwd = make_rec("process", ResourceKind::Process, serde_json::json!({ "pid": 9999 }));
        let docker_unscoped = make_rec("docker", ResourceKind::Container, serde_json::json!({ "container_id": "abc" }));
        let vm = make_rec("vm", ResourceKind::Vm, serde_json::json!({ "runtime": "limactl", "name": "default" }));
        let sim = make_rec("simulator", ResourceKind::Simulator, serde_json::json!({ "udid": "123" }));
        let cache = make_rec("cache", ResourceKind::Cache, serde_json::json!({ "path": other_dir }));
        let brew = make_rec("brew", ResourceKind::GlobalPackage, serde_json::json!({ "target": "jq" }));
        let curl_sh = make_rec("curl-sh", ResourceKind::FsEntry, serde_json::json!({ "entity": "fs_entry", "path": other_dir }));
        let npm_global = make_rec("npm-global", ResourceKind::GlobalPackage, serde_json::json!({ "target": "tsx" }));

        for bad in [&proc_other, &proc_no_cwd, &docker_unscoped, &vm, &sim, &cache, &brew, &curl_sh, &npm_global] {
            assert!(
                !matches_repo_filter(bad, &repo),
                "expected matches_repo_filter to reject provider `{}`",
                bad.provider
            );
        }
    }
}
