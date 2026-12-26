use anyhow::{Context, Result, bail};
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use zeroside_core::{
    Attribution, CleanupAction, CleanupMode, CleanupReceipt, Confidence, DiscoveredResource,
    GcRoot, INTERNAL_ENV_KEY, Ledger, PolicyDecision, PolicyEngine, ReceiptStatus, ResourceKind,
    ResourceRecord, ResourceState, RestoreOutcome, RiskLevel, RootKind, RootStatus, TrashManager,
    ZerosideConfig, now_unix_secs,
};
use zeroside_providers::process::ActiveRuntimeGuard;
use zeroside_providers::{CleanupContext, ProviderRegistry, ScanContext};

pub(crate) use zeroside_providers::process::{get_pid_start_time, is_pid_alive_with_start};

#[derive(Debug, Clone, Default)]
pub(crate) struct ActiveScanState {
    pub active_session_ids: Vec<String>,
    pub active_root_pids: Vec<(u32, Option<u64>)>,
    pub active_worktrees: Vec<PathBuf>,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct ScanAssemblyOptions<'a> {
    pub repo_filter: Option<&'a Path>,
    pub provider_filters: &'a [String],
    pub include_global: bool,
    pub no_save: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct ScanAssemblyResult {
    pub records: Vec<ResourceRecord>,
    pub reasons_by_key: HashMap<(String, String), String>,
    pub skipped_promoted: usize,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct CleanCandidateFilter<'a> {
    pub provider_filters: &'a [String],
    pub session_id: Option<&'a str>,
    pub resource_id: Option<&'a str>,
    pub repo_filter: Option<&'a Path>,
    pub force: bool,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct CleanExecutionOptions {
    pub apply: bool,
    pub include_review: bool,
    pub allow_prompt_review_by_id: bool,
    pub force: bool,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct CleanSkippedItem {
    pub resource_id: String,
    pub provider: String,
    pub display_name: String,
    pub decision: PolicyDecision,
}

#[derive(Debug, Clone, Default, Serialize)]
pub(crate) struct CleanExecutionReport {
    pub receipts: Vec<CleanupReceipt>,
    pub skipped: Vec<CleanSkippedItem>,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct UndoOutcome {
    pub receipt_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outcome: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub original_path: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bundle_path: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rc_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub removed_symlinks: Vec<PathBuf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skipped_symlinks: Vec<PathBuf>,
}

pub(crate) fn build_providers(cfg: &ZerosideConfig) -> ProviderRegistry {
    ProviderRegistry::with_config_and_overrides(
        Some(&cfg.providers_dir()),
        &cfg.watchlist_paths,
        &cfg.shell_rc_files,
    )
}

pub(crate) fn collect_pinned_set(ledger: &Ledger, cfg: &ZerosideConfig) -> Result<HashSet<String>> {
    let (mut pinned_set, _) = ledger.list_promoted_targets()?;
    for pinned in &cfg.pinned_targets {
        pinned_set.insert(pinned.clone());
    }
    Ok(pinned_set)
}

pub(crate) fn sanitize_filename_part(s: &str) -> String {
    zeroside_core::sanitize_session_dir_name(s)
}

pub(crate) fn ensure_session_dirs(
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
        std::fs::create_dir_all(prefix.join("bun").join("bin"))?;
        std::fs::create_dir_all(prefix.join("pipx"))?;
        std::fs::create_dir_all(prefix.join("bin"))?;
        Some(prefix)
    } else {
        None
    };
    Ok((tmp_dir, prefix_dir))
}

pub(crate) fn build_ephemeral_prefix_vars(
    prefix_dir: &Path,
    current_path: Option<&OsStr>,
) -> Vec<(String, String)> {
    let npm_prefix = prefix_dir.join("npm");
    let npm_bin = npm_prefix.join("bin");
    let pnpm_home = prefix_dir.join("pnpm");
    let bun_install = prefix_dir.join("bun");
    let bun_bin = bun_install.join("bin");
    let cargo_root = prefix_dir.join("cargo");
    let cargo_bin = cargo_root.join("bin");
    let uv_tool_dir = prefix_dir.join("uv").join("tools");
    let pipx_home = prefix_dir.join("pipx");
    let bin_dir = prefix_dir.join("bin");

    let mut path_entries = vec![
        npm_bin,
        cargo_bin,
        pnpm_home.clone(),
        bun_bin,
        bin_dir.clone(),
    ];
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
            "BUN_INSTALL".into(),
            bun_install.to_string_lossy().into_owned(),
        ),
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

pub(crate) fn find_git_toplevel(dir: &Path) -> Option<PathBuf> {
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

/// Resolves `dir` into `(repo_root, worktree_path)`:
/// - For a linked git worktree, `repo_root` is the parent common repository root and
///   `worktree_path` is the linked worktree checkout root.
/// - For a standalone git checkout inside an agent worktree directory, both `repo_root`
///   and `worktree_path` point to that checkout root.
/// - For an ordinary primary repository checkout, `repo_root` is `Some(toplevel)` and
///   `worktree_path` is `None`.
pub(crate) fn resolve_git_context(dir: &Path) -> (Option<PathBuf>, Option<PathBuf>) {
    let Some(toplevel) = find_git_toplevel(dir) else {
        return (None, None);
    };
    if let Some(common_repo) = zeroside_providers::worktree::git_common_repo_root(&toplevel) {
        return (Some(common_repo), Some(toplevel));
    }
    if let Some(wt_root) =
        zeroside_providers::worktree::find_enclosing_agent_worktree_root(&toplevel)
    {
        return (Some(toplevel), Some(wt_root));
    }
    (Some(toplevel), None)
}

/// Extracts an effective worktree path from a `GcRoot`, including legacy rows that stored
/// a linked/agent worktree path inside `repo_root` with `worktree_path = None`.
pub(crate) fn extract_worktree_from_root(root: &GcRoot) -> Option<PathBuf> {
    if let Some(ref wt) = root.worktree_path {
        return Some(wt.clone());
    }
    let repo_root = root.repo_root.as_ref()?;
    zeroside_providers::worktree::find_enclosing_agent_worktree_root(repo_root)
}

fn collect_ledger_active_state(ledger: &Ledger) -> Result<ActiveScanState> {
    let active_roots = ledger.list_roots(Some(RootStatus::Active))?;
    let mut active_session_ids = Vec::new();
    let mut seen_wts = HashSet::new();
    let mut active_worktrees = Vec::new();

    for root in &active_roots {
        if root.kind == RootKind::Session {
            active_session_ids.push(root.id.clone());
        }
        if let Some(wt) = extract_worktree_from_root(root) {
            let canon = canonicalize_lossy(&wt);
            if seen_wts.insert(canon) {
                active_worktrees.push(wt);
            }
        }
    }

    for wt in ledger.list_active_owned_worktrees()? {
        let canon = canonicalize_lossy(&wt);
        if seen_wts.insert(canon) {
            active_worktrees.push(wt);
        }
    }

    let active_root_pids = ledger.list_active_root_pids()?;
    Ok(ActiveScanState {
        active_session_ids,
        active_root_pids,
        active_worktrees,
    })
}

/// Collects active session IDs, live `(root_pid, root_pid_start_time)` pairs, and active
/// worktree roots from both `ledger` and live coding agent process trees (including
/// `--resume=<sid>` / `--session-id=<sid>` / `ZEROSIDE_SESSION_ID=<sid>` sessions whose
/// `SessionStart` hook has not yet completed).
pub(crate) fn collect_active_scan_state(ledger: &Ledger) -> Result<ActiveScanState> {
    let mut state = collect_ledger_active_state(ledger)?;
    let guard = ActiveRuntimeGuard::capture(
        &state.active_root_pids,
        &state.active_session_ids,
        &state.active_worktrees,
    );

    let mut seen_sids: HashSet<String> = state.active_session_ids.iter().cloned().collect();
    for sid in guard.active_session_ids {
        if seen_sids.insert(sid.clone()) {
            state.active_session_ids.push(sid);
        }
    }

    let mut seen_wts: HashSet<PathBuf> = state
        .active_worktrees
        .iter()
        .map(|p| canonicalize_lossy(p))
        .collect();
    for wt in guard.active_worktree_roots {
        let canon = canonicalize_lossy(&wt);
        if seen_wts.insert(canon) {
            state.active_worktrees.push(wt);
        }
    }

    Ok(state)
}

pub(crate) fn capture_active_runtime_guard(ledger: &Ledger) -> Result<ActiveRuntimeGuard> {
    let state = collect_ledger_active_state(ledger)?;
    Ok(ActiveRuntimeGuard::capture(
        &state.active_root_pids,
        &state.active_session_ids,
        &state.active_worktrees,
    ))
}

pub(crate) fn is_active_protected_record(rec: &ResourceRecord, guard: &ActiveRuntimeGuard) -> bool {
    match rec.kind {
        ResourceKind::Worktree => {
            let wt = rec
                .rollback_recipe
                .get("worktree_path")
                .and_then(|v| v.as_str())
                .unwrap_or(&rec.target_key);
            guard.protects_worktree(Path::new(wt))
        }
        ResourceKind::Process => {
            if let Some(pid) = rec
                .rollback_recipe
                .get("pid")
                .and_then(|v| v.as_u64())
                .and_then(|p| u32::try_from(p).ok())
                && guard.protects_pid(pid)
            {
                return true;
            }
            if let Some(cwd) = rec.rollback_recipe.get("cwd").and_then(|v| v.as_str())
                && guard.protects_path(Path::new(cwd))
                && (rec.confidence != Confidence::Exact || rec.risk_level != RiskLevel::High)
            {
                return true;
            }
            false
        }
        ResourceKind::Container => {
            let wd = rec
                .rollback_recipe
                .get("compose_working_dir")
                .or_else(|| rec.rollback_recipe.get("working_dir"))
                .and_then(|v| v.as_str());
            wd.is_some_and(|dir| {
                guard.protects_path(Path::new(dir))
                    && (rec.confidence != Confidence::Exact || rec.risk_level != RiskLevel::High)
            })
        }
        ResourceKind::FsEntry => {
            let entity = rec
                .rollback_recipe
                .get("entity")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if matches!(entity, "session_tmp" | "session_prefix")
                && let Some(sid) = rec
                    .rollback_recipe
                    .get("session_id")
                    .and_then(|v| v.as_str())
                && guard.protects_session(sid)
            {
                return true;
            }
            if let Some(path) = rec
                .rollback_recipe
                .get("path")
                .and_then(|v| v.as_str())
                .or_else(|| {
                    matches!(entity, "temp_file" | "temp_dir").then_some(rec.target_key.as_str())
                })
                && !path.is_empty()
                && guard.protects_fs_path(Path::new(path))
            {
                return true;
            }
            false
        }
        _ => false,
    }
}

pub(crate) fn exit_status_to_root_and_code(status: std::process::ExitStatus) -> (RootStatus, i32) {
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

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 || i32::try_from(pid).is_err() {
        return false;
    }

    #[cfg(unix)]
    {
        let Ok(pid_t) = libc::pid_t::try_from(pid) else {
            return false;
        };
        if pid_t <= 0 {
            return false;
        }
        // SAFETY: `libc::kill` with signal 0 and validated positive `pid_t` only checks process existence.
        let rc = unsafe { libc::kill(pid_t, 0) };
        if rc == 0 {
            return true;
        }
        let err = std::io::Error::last_os_error();
        err.raw_os_error() == Some(libc::EPERM)
    }

    #[cfg(not(unix))]
    {
        is_pid_alive_with_start(pid, None)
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
                let Ok(pid_u32) = u32::try_from(pid) else {
                    return true;
                };
                let expected_start = rec
                    .rollback_recipe
                    .get("start_time")
                    .and_then(|v| v.as_u64());
                return !is_pid_alive_with_start(pid_u32, expected_start);
            }
            false
        }
        _ => false,
    }
}

pub(crate) fn canonicalize_lossy(path: &Path) -> PathBuf {
    zeroside_providers::worktree::canonicalize_lossy(path)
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
            if let Some(wt_path) = rollback_recipe
                .get("worktree_path")
                .and_then(|v| v.as_str())
            {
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
    let canon_expected = expected_git_dir.canonicalize().unwrap_or(expected_git_dir);
    canon_common == canon_expected
}

pub(crate) fn normalize_provider_filters(raw: Vec<String>) -> Vec<String> {
    raw.into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

pub(crate) fn should_include_persisted_record(
    rec: &ResourceRecord,
    pinned_set: &HashSet<String>,
    provider_filters: &[String],
    repo_filter: Option<&Path>,
    include_global: bool,
    active_guard: Option<&ActiveRuntimeGuard>,
) -> bool {
    if is_pinned_record(rec, pinned_set) {
        return false;
    }
    if active_guard.is_some_and(|g| is_active_protected_record(rec, g)) {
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

pub(crate) fn record_to_discovered(rec: &ResourceRecord) -> DiscoveredResource {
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
    if let Some(network_name) = rec
        .rollback_recipe
        .get("network_name")
        .and_then(|v| v.as_str())
    {
        return format!("docker network `{network_name}`");
    }
    if let Some(runtime) = rec.rollback_recipe.get("runtime").and_then(|v| v.as_str())
        && let Some(name) = rec.rollback_recipe.get("name").and_then(|v| v.as_str())
    {
        return format!("{runtime} VM `{name}`");
    }
    if let Some(target) = rec.rollback_recipe.get("target").and_then(|v| v.as_str()) {
        return format!("package `{target}` via {}", rec.provider);
    }
    rec.target_key.clone()
}

pub(crate) async fn scan_registry_with_filters(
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
        let mut items = registry
            .scan_filtered(&effective_ctx, Some(prov_id))
            .await?;
        if prov_id == "worktree" {
            for item in &items {
                if item.kind == ResourceKind::Worktree {
                    let path = PathBuf::from(&item.target_key);
                    if item.risk_level == RiskLevel::High {
                        effective_ctx.protected_worktrees.push(path);
                    } else {
                        effective_ctx.stale_worktrees.push(path);
                    }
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
pub(crate) async fn run_host_scan(
    ledger: &Ledger,
    registry: &ProviderRegistry,
    cfg: &ZerosideConfig,
    repo: Option<PathBuf>,
    explicit_repo: bool,
    workspace_dirs: Vec<PathBuf>,
    include_global_roots: bool,
    provider_filters: &[String],
) -> Result<Vec<DiscoveredResource>> {
    let active_state = collect_active_scan_state(ledger)?;

    let (mut promoted_targets, promoted_prefix_dirs) = ledger.list_promoted_targets()?;
    for pinned in &cfg.pinned_targets {
        promoted_targets.insert(pinned.clone());
    }

    let repo_filter = if explicit_repo { repo.clone() } else { None };
    let repo_root = repo.or_else(|| std::env::current_dir().ok());
    let ctx = ScanContext {
        repo_root,
        explicit_repo,
        active_session_ids: active_state.active_session_ids,
        active_root_pids: active_state.active_root_pids,
        active_worktrees: active_state.active_worktrees,
        include_global_roots,
        workspace_dirs,
        stale_worktrees: Vec::new(),
        protected_worktrees: Vec::new(),
        sessions_dir: Some(cfg.sessions_dir()),
        temp_patterns: cfg.temp_patterns.clone(),
        watchlist_paths: cfg.watchlist_paths.clone(),
        shell_rc_files: cfg.shell_rc_files.clone(),
        promoted_targets,
        promoted_prefix_dirs,
    };

    let mut findings = scan_registry_with_filters(registry, &ctx, provider_filters).await?;
    if let Some(ref repo_path) = repo_filter {
        findings.retain(|item| {
            matches_repo_filter_parts(&item.provider, &item.rollback_recipe, repo_path)
        });
    }
    Ok(findings)
}

pub(crate) fn assemble_scan_records(
    ledger: &Ledger,
    cfg: &ZerosideConfig,
    findings: &[DiscoveredResource],
    opts: ScanAssemblyOptions<'_>,
) -> Result<ScanAssemblyResult> {
    let pinned_set = collect_pinned_set(ledger, cfg)?;
    let active_guard = capture_active_runtime_guard(ledger)?;
    let fresh_records = if opts.no_save {
        None
    } else {
        Some(ledger.sync_discovered(findings)?)
    };

    let mut reasons_by_key: HashMap<(String, String), String> = HashMap::new();
    for f in findings {
        reasons_by_key.insert((f.provider.clone(), f.target_key.clone()), f.reason.clone());
    }

    let persisted_unreachable = ledger.find_unreachable_resources()?;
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
            if let Some(repo_path) = opts.repo_filter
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
        for item in findings {
            if pinned_set.contains(&item.target_key) || pinned_set.contains(&item.display_name) {
                skipped_promoted += 1;
                seen_keys.insert((item.provider.clone(), item.target_key.clone()));
                continue;
            }
            if let Some(repo_path) = opts.repo_filter
                && !matches_repo_filter_parts(&item.provider, &item.rollback_recipe, repo_path)
            {
                seen_keys.insert((item.provider.clone(), item.target_key.clone()));
                continue;
            }
            let synthetic = synthetic_record_from_discovered(item);
            if seen_keys.insert((synthetic.provider.clone(), synthetic.target_key.clone())) {
                unified_records.push(synthetic);
            }
        }
    }

    for rec in persisted_unreachable {
        if !should_include_persisted_record(
            &rec,
            &pinned_set,
            opts.provider_filters,
            opts.repo_filter,
            opts.include_global,
            Some(&active_guard),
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

    Ok(ScanAssemblyResult {
        records: unified_records,
        reasons_by_key,
        skipped_promoted,
    })
}

pub(crate) fn assemble_clean_candidates(
    ledger: &Ledger,
    cfg: &ZerosideConfig,
    filter: CleanCandidateFilter<'_>,
) -> Result<Vec<ResourceRecord>> {
    let pinned_set = collect_pinned_set(ledger, cfg)?;
    let active_guard = capture_active_runtime_guard(ledger)?;

    let mut candidates: Vec<ResourceRecord> = if let Some(query) = filter.resource_id {
        match ledger.find_resource(query)? {
            Some(rec) => vec![rec],
            None => bail!("no resource matching `{query}` found in ledger"),
        }
    } else if let Some(sid) = filter.session_id {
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
        if !filter.force && is_active_protected_record(rec, &active_guard) {
            return false;
        }
        if !filter.provider_filters.is_empty()
            && !filter.provider_filters.iter().any(|p| p == &rec.provider)
        {
            return false;
        }
        if filter.resource_id.is_none()
            && let Some(repo_path) = filter.repo_filter
            && !matches_repo_filter(rec, repo_path)
        {
            return false;
        }
        !is_stale_missing_resource(rec)
    });

    Ok(candidates)
}

#[allow(dead_code)]
pub(crate) async fn scan_with_provider_filters(
    cfg: &ZerosideConfig,
    ledger: &Ledger,
    repo: Option<&Path>,
    local_only: bool,
    provider_filters: Option<&[String]>,
) -> Result<Vec<DiscoveredResource>> {
    let registry = build_providers(cfg);
    let explicit_repo = repo.is_some();
    let include_global_roots = !local_only && !explicit_repo;
    let filters = provider_filters
        .map(|s| normalize_provider_filters(s.to_vec()))
        .unwrap_or_default();
    run_host_scan(
        ledger,
        &registry,
        cfg,
        repo.map(Path::to_path_buf),
        explicit_repo,
        Vec::new(),
        include_global_roots,
        &filters,
    )
    .await
}

pub(crate) async fn execute_clean_candidates(
    ledger: &Ledger,
    registry: &ProviderRegistry,
    cleanup_ctx: &CleanupContext,
    candidates: &[ResourceRecord],
    opts: CleanExecutionOptions,
) -> Result<CleanExecutionReport> {
    let policy = PolicyEngine::new();
    let mut report = CleanExecutionReport::default();

    for rec in candidates {
        let decision = policy.evaluate(rec.confidence, rec.risk_level);
        if !opts.apply {
            let Some(prov) = registry.get(&rec.provider) else {
                continue;
            };
            let rcpt = prov.cleanup(rec, CleanupMode::DryRun, cleanup_ctx).await?;
            report.receipts.push(rcpt);
            continue;
        }

        let allowed = match decision {
            PolicyDecision::AutoClean | PolicyDecision::SoftTrash => true,
            PolicyDecision::PromptReview => {
                opts.include_review || opts.allow_prompt_review_by_id || opts.force
            }
            PolicyDecision::ReportOnly => opts.force,
        };
        if !allowed {
            report.skipped.push(CleanSkippedItem {
                resource_id: rec.id.clone(),
                provider: rec.provider.clone(),
                display_name: rec.display_name.clone(),
                decision,
            });
            continue;
        }

        let Some(prov) = registry.get(&rec.provider) else {
            report.skipped.push(CleanSkippedItem {
                resource_id: rec.id.clone(),
                provider: rec.provider.clone(),
                display_name: rec.display_name.clone(),
                decision,
            });
            continue;
        };

        let mode = if opts.force {
            CleanupMode::Force
        } else {
            CleanupMode::SoftTrash
        };
        let rcpt = prov.cleanup(rec, mode, cleanup_ctx).await?;
        ledger.record_receipt(&rcpt)?;

        if rcpt.status == ReceiptStatus::Success {
            let new_state = if rcpt.trash_path.is_some() {
                ResourceState::Quarantined
            } else {
                ResourceState::Cleaned
            };
            ledger.set_resource_state(&rec.id, new_state)?;
        }

        report.receipts.push(rcpt);
    }

    Ok(report)
}

#[allow(dead_code)]
pub(crate) async fn execute_undo(
    ledger: &Ledger,
    cfg: &ZerosideConfig,
    receipt_id: &str,
) -> Result<UndoOutcome> {
    execute_undo_with_trash_dir(ledger, &cfg.trash_dir(), receipt_id).await
}

pub(crate) async fn execute_undo_with_trash_dir(
    ledger: &Ledger,
    trash_dir: &Path,
    receipt_id: &str,
) -> Result<UndoOutcome> {
    let Some(receipt) = ledger.get_receipt(receipt_id)? else {
        bail!("no cleanup receipt matching `{receipt_id}` found");
    };
    if receipt.status == ReceiptStatus::Undone {
        return Ok(UndoOutcome {
            receipt_id: receipt.id,
            outcome: None,
            status: Some("already_undone".into()),
            resource_id: None,
            original_path: None,
            bundle_path: None,
            rc_path: None,
            removed_symlinks: Vec::new(),
            skipped_symlinks: Vec::new(),
        });
    }

    if receipt.action == CleanupAction::Promote {
        let mut removed_symlinks = Vec::new();
        let mut skipped_symlinks = Vec::new();

        if let Some(ref recipe) = receipt.undo_recipe {
            let prefix_dir = recipe
                .get("prefix_dir")
                .and_then(|v| v.as_str())
                .map(PathBuf::from);
            if let Some(links) = recipe.get("graduated_links").and_then(|v| v.as_array()) {
                for link in links {
                    let Some(dest_str) = link.get("destination").and_then(|v| v.as_str()) else {
                        continue;
                    };
                    let dest = PathBuf::from(dest_str);
                    let source = link
                        .get("source")
                        .and_then(|v| v.as_str())
                        .map(PathBuf::from);

                    if should_remove_graduated_symlink(
                        &dest,
                        source.as_deref(),
                        prefix_dir.as_deref(),
                    ) {
                        std::fs::remove_file(&dest).with_context(|| {
                            format!("failed to remove graduated symlink `{}`", dest.display())
                        })?;
                        removed_symlinks.push(dest);
                    } else if std::fs::symlink_metadata(&dest).is_ok() {
                        skipped_symlinks.push(dest);
                    }
                }
            }
        }

        ledger.unpromote_resource(&receipt.resource_id)?;
        ledger.mark_receipt_undone(&receipt.id)?;

        return Ok(UndoOutcome {
            receipt_id: receipt.id,
            outcome: Some("unpromoted".into()),
            status: None,
            resource_id: Some(receipt.resource_id),
            original_path: None,
            bundle_path: None,
            rc_path: None,
            removed_symlinks,
            skipped_symlinks,
        });
    }

    if receipt.trash_path.is_none() {
        bail!(
            "receipt `{}` (action={}) has no quarantine backup and cannot be automatically undone",
            receipt.id,
            receipt.action.as_str()
        );
    }

    let trash = TrashManager::new(trash_dir.to_path_buf());
    match trash.restore(&receipt.id)? {
        RestoreOutcome::RestoredPath { original_path } => {
            ledger.mark_receipt_undone(&receipt.id)?;
            ledger.set_resource_state(&receipt.resource_id, ResourceState::Active)?;
            Ok(UndoOutcome {
                receipt_id: receipt.id,
                outcome: Some("restored_path".into()),
                status: None,
                resource_id: None,
                original_path: Some(original_path),
                bundle_path: None,
                rc_path: None,
                removed_symlinks: Vec::new(),
                skipped_symlinks: Vec::new(),
            })
        }
        RestoreOutcome::GitBundleAvailable {
            bundle_path,
            original_path,
        } => Ok(UndoOutcome {
            receipt_id: receipt.id,
            outcome: Some("git_bundle_available".into()),
            status: None,
            resource_id: None,
            original_path,
            bundle_path: Some(bundle_path),
            rc_path: None,
            removed_symlinks: Vec::new(),
            skipped_symlinks: Vec::new(),
        }),
        RestoreOutcome::RestoredRcHunk { rc_path } => {
            ledger.mark_receipt_undone(&receipt.id)?;
            ledger.set_resource_state(&receipt.resource_id, ResourceState::Active)?;
            Ok(UndoOutcome {
                receipt_id: receipt.id,
                outcome: Some("restored_rc_hunk".into()),
                status: None,
                resource_id: None,
                original_path: None,
                bundle_path: None,
                rc_path: Some(rc_path),
                removed_symlinks: Vec::new(),
                skipped_symlinks: Vec::new(),
            })
        }
    }
}

fn should_remove_graduated_symlink(
    dest: &Path,
    source: Option<&Path>,
    prefix_dir: Option<&Path>,
) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(dest) else {
        return false;
    };
    if !meta.file_type().is_symlink() {
        return false;
    }
    let Ok(raw_target) = std::fs::read_link(dest) else {
        return false;
    };
    let resolved_target = if raw_target.is_absolute() {
        raw_target
    } else if let Some(parent) = dest.parent() {
        parent.join(raw_target)
    } else {
        raw_target
    };
    let canon_target = canonicalize_lossy(&resolved_target);

    if let Some(src) = source
        && (resolved_target == src || canon_target == canonicalize_lossy(src))
    {
        return true;
    }
    if let Some(pfx) = prefix_dir
        && (resolved_target.starts_with(pfx) || canon_target.starts_with(canonicalize_lossy(pfx)))
    {
        return true;
    }
    false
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

pub(crate) fn truncate(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        let head: String = s.chars().take(max_chars.saturating_sub(1)).collect();
        format!("{head}…")
    }
}

#[allow(dead_code)]
pub(crate) fn synthetic_record_from_discovered(item: &DiscoveredResource) -> ResourceRecord {
    let now = now_unix_secs();
    ResourceRecord {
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
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use zeroside_core::{Confidence, RiskLevel, new_id};

    struct TestDir(PathBuf);

    impl TestDir {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!("zeroside-shared-test-{}", new_id()));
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
    fn ephemeral_prefix_vars_include_bun_install_and_existing_tools() {
        let tmp = TestDir::new();
        let sessions_dir = tmp.path().join("sessions");
        let (_, prefix_opt) = ensure_session_dirs(&sessions_dir, "sess-bun", true).unwrap();
        let prefix = prefix_opt.unwrap();
        assert!(prefix.join("bun").join("bin").is_dir());
        assert!(prefix.join("pnpm").is_dir());
        assert!(prefix.join("npm").join("bin").is_dir());
        assert!(prefix.join("cargo").join("bin").is_dir());
        assert!(prefix.join("uv").join("tools").is_dir());
        assert!(prefix.join("pipx").is_dir());
        assert!(prefix.join("bin").is_dir());

        let vars: HashMap<String, String> =
            build_ephemeral_prefix_vars(&prefix, Some(OsStr::new("/usr/bin")))
                .into_iter()
                .collect();
        assert_eq!(
            vars.get("BUN_INSTALL").map(String::as_str),
            Some(prefix.join("bun").to_string_lossy().as_ref())
        );
        assert_eq!(
            vars.get("PNPM_HOME").map(String::as_str),
            Some(prefix.join("pnpm").to_string_lossy().as_ref())
        );
        let path_entries: Vec<PathBuf> = std::env::split_paths(vars.get("PATH").unwrap()).collect();
        assert!(path_entries.contains(&prefix.join("bun").join("bin")));
        assert!(path_entries.contains(&prefix.join("npm").join("bin")));
        assert!(path_entries.contains(&prefix.join("cargo").join("bin")));
        assert!(path_entries.contains(&prefix.join("pnpm")));
        assert!(path_entries.contains(&prefix.join("bin")));
        assert!(path_entries.contains(&PathBuf::from("/usr/bin")));
    }

    #[test]
    fn is_pid_alive_detects_current_process_and_guards_bounds() {
        let my_pid = std::process::id();
        assert!(is_pid_alive(my_pid));
        assert!(!is_pid_alive(0));
        assert!(!is_pid_alive(u32::MAX));
        assert!(!is_pid_alive(999_999_999));

        let my_start = get_pid_start_time(my_pid);
        assert!(is_pid_alive_with_start(my_pid, my_start));
        if let Some(st) = my_start {
            assert!(!is_pid_alive_with_start(my_pid, Some(st.saturating_add(1))));
        }
    }

    #[test]
    fn stale_missing_resource_checks_process_start_time_and_fs() {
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

        assert!(!is_stale_missing_resource(&make(
            ResourceKind::FsEntry,
            &existing
        )));
        assert!(is_stale_missing_resource(&make(
            ResourceKind::FsEntry,
            &missing
        )));
        assert!(is_stale_missing_resource(&make(
            ResourceKind::Cache,
            &missing
        )));

        let my_pid = std::process::id();
        let my_start = get_pid_start_time(my_pid);
        let proc_rec = |pid: u64, st: Option<u64>| ResourceRecord {
            id: new_id(),
            provider: "process".into(),
            kind: ResourceKind::Process,
            target_key: format!("pid:{pid}"),
            display_name: "proc".into(),
            trigger_cmd: None,
            confidence: Confidence::Exact,
            risk_level: RiskLevel::Low,
            state: ResourceState::Active,
            memory_bytes: 0,
            disk_bytes: 0,
            rollback_recipe: match st {
                Some(v) => serde_json::json!({ "pid": pid, "start_time": v }),
                None => serde_json::json!({ "pid": pid }),
            },
            created_at: 0,
            updated_at: 0,
        };

        assert!(!is_stale_missing_resource(&proc_rec(
            u64::from(my_pid),
            my_start
        )));
        if let Some(st) = my_start {
            assert!(is_stale_missing_resource(&proc_rec(
                u64::from(my_pid),
                Some(st.saturating_add(42))
            )));
        }
        assert!(is_stale_missing_resource(&proc_rec(999_999_999, None)));
    }

    #[test]
    fn matches_repo_filter_rejects_unrelated_global_and_accepts_repo_scoped() {
        let tmp = TestDir::new();
        let repo = tmp.path().join("my-repo");
        let other_dir = tmp.path().join("other-workspace");
        let in_repo_sub = repo.join("src");
        std::fs::create_dir_all(&in_repo_sub).unwrap();
        std::fs::create_dir_all(&other_dir).unwrap();

        let make_rec =
            |provider: &str, kind: ResourceKind, recipe: serde_json::Value| ResourceRecord {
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

        let proc_other = make_rec(
            "process",
            ResourceKind::Process,
            serde_json::json!({ "pid": 5678, "cwd": other_dir }),
        );
        let proc_no_cwd = make_rec(
            "process",
            ResourceKind::Process,
            serde_json::json!({ "pid": 9999 }),
        );
        let docker_unscoped = make_rec(
            "docker",
            ResourceKind::Container,
            serde_json::json!({ "container_id": "abc" }),
        );
        let vm = make_rec(
            "vm",
            ResourceKind::Vm,
            serde_json::json!({ "runtime": "limactl", "name": "default" }),
        );
        let sim = make_rec(
            "simulator",
            ResourceKind::Simulator,
            serde_json::json!({ "udid": "123" }),
        );
        let cache = make_rec(
            "cache",
            ResourceKind::Cache,
            serde_json::json!({ "path": other_dir }),
        );
        let brew = make_rec(
            "brew",
            ResourceKind::GlobalPackage,
            serde_json::json!({ "target": "jq" }),
        );
        let curl_sh = make_rec(
            "curl-sh",
            ResourceKind::FsEntry,
            serde_json::json!({ "entity": "fs_entry", "path": other_dir }),
        );
        let npm_global = make_rec(
            "npm-global",
            ResourceKind::GlobalPackage,
            serde_json::json!({ "target": "tsx" }),
        );

        for bad in [
            &proc_other,
            &proc_no_cwd,
            &docker_unscoped,
            &vm,
            &sim,
            &cache,
            &brew,
            &curl_sh,
            &npm_global,
        ] {
            assert!(
                !matches_repo_filter(bad, &repo),
                "expected matches_repo_filter to reject provider `{}`",
                bad.provider
            );
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn execute_undo_supports_promote_and_protects_replaced_files() {
        use std::os::unix::fs::symlink;

        let tmp = TestDir::new();
        let db_path = tmp.path().join("ledger.db");
        let ledger = Ledger::open(&db_path).unwrap();
        let cfg = ZerosideConfig::resolve(Some(tmp.path().join("state"))).unwrap();

        let prefix = tmp.path().join("prefix");
        let src_dir = prefix.join("bin");
        let local_bin = tmp.path().join("local_bin");
        std::fs::create_dir_all(&src_dir).unwrap();
        std::fs::create_dir_all(&local_bin).unwrap();

        let tool_src = src_dir.join("mytool");
        let other_src = tmp.path().join("other_tool");
        std::fs::write(&tool_src, "#!/bin/sh\n").unwrap();
        std::fs::write(&other_src, "#!/bin/sh\n").unwrap();

        let link_own = local_bin.join("mytool");
        let link_replaced = local_bin.join("user_replaced");
        symlink(&tool_src, &link_own).unwrap();
        std::fs::write(&link_replaced, "user file").unwrap();

        let res_id = new_id();
        ledger
            .upsert_resource(&ResourceRecord {
                id: res_id.clone(),
                provider: "go-install".into(),
                kind: ResourceKind::GlobalPackage,
                target_key: "go-install:mytool".into(),
                display_name: "mytool".into(),
                trigger_cmd: None,
                confidence: Confidence::Exact,
                risk_level: RiskLevel::Low,
                state: ResourceState::Active,
                memory_bytes: 0,
                disk_bytes: 0,
                rollback_recipe: serde_json::json!({}),
                created_at: now_unix_secs(),
                updated_at: now_unix_secs(),
            })
            .unwrap();
        ledger.promote_resource(&res_id).unwrap();

        let rcpt_id = new_id();
        ledger
            .record_receipt(&CleanupReceipt {
                id: rcpt_id.clone(),
                resource_id: res_id.clone(),
                action: CleanupAction::Promote,
                trash_path: None,
                undo_recipe: Some(serde_json::json!({
                    "prefix_dir": prefix,
                    "graduated_links": [
                        {
                            "bin_name": "mytool",
                            "source": tool_src,
                            "destination": link_own,
                        },
                        {
                            "bin_name": "user_replaced",
                            "source": other_src,
                            "destination": link_replaced,
                        }
                    ]
                })),
                status: ReceiptStatus::Success,
                error_message: None,
                executed_at: now_unix_secs(),
            })
            .unwrap();

        let outcome = execute_undo(&ledger, &cfg, &rcpt_id).await.unwrap();
        assert_eq!(outcome.outcome.as_deref(), Some("unpromoted"));
        assert_eq!(outcome.removed_symlinks, vec![link_own.clone()]);
        assert_eq!(outcome.skipped_symlinks, vec![link_replaced.clone()]);
        assert!(std::fs::symlink_metadata(&link_own).is_err());
        assert!(link_replaced.exists());

        let rec = ledger.get_resource(&res_id).unwrap().unwrap();
        assert_eq!(rec.state, ResourceState::Active);
        let rcpt = ledger.get_receipt(&rcpt_id).unwrap().unwrap();
        assert_eq!(rcpt.status, ReceiptStatus::Undone);
    }

    #[test]
    fn is_active_protected_record_protects_temp_entries_inside_active_worktrees() {
        let tmp = TestDir::new();
        let repo = tmp.path().join("repo");
        let active_wt = repo.join(".agents").join("worktrees").join("dsh-active");
        let stale_wt = repo.join(".agents").join("worktrees").join("dsh-stale");
        std::fs::create_dir_all(&active_wt).unwrap();
        std::fs::create_dir_all(&stale_wt).unwrap();

        let guard = ActiveRuntimeGuard {
            protected_pids: HashSet::new(),
            active_worktree_roots: vec![canonicalize_lossy(&active_wt)],
            active_session_ids: HashSet::from([
                "sess-live".to_string(),
                "claude:sess/42".to_string(),
            ]),
        };

        let make_fs = |path: &Path, recipe: serde_json::Value| ResourceRecord {
            id: new_id(),
            provider: "temp".into(),
            kind: ResourceKind::FsEntry,
            target_key: path.to_string_lossy().into_owned(),
            display_name: "tmp".into(),
            trigger_cmd: None,
            confidence: Confidence::High,
            risk_level: RiskLevel::Low,
            state: ResourceState::Active,
            memory_bytes: 0,
            disk_bytes: 16,
            rollback_recipe: recipe,
            created_at: 0,
            updated_at: 0,
        };

        let active_file = active_wt.join("scratch.tmp");
        let active_dir = active_wt.join(".tmp");
        let stale_file = stale_wt.join("scratch.tmp");
        let primary_file = repo.join("scratch.tmp");

        assert!(is_active_protected_record(
            &make_fs(
                &active_file,
                serde_json::json!({ "entity": "temp_file", "path": active_file }),
            ),
            &guard
        ));
        assert!(is_active_protected_record(
            &make_fs(&active_dir, serde_json::json!({ "entity": "temp_dir" })),
            &guard
        ));
        assert!(!is_active_protected_record(
            &make_fs(
                &stale_file,
                serde_json::json!({ "entity": "temp_file", "path": stale_file }),
            ),
            &guard
        ));
        assert!(!is_active_protected_record(
            &make_fs(
                &primary_file,
                serde_json::json!({ "entity": "temp_file", "path": primary_file }),
            ),
            &guard
        ));
        assert!(is_active_protected_record(
            &make_fs(
                &tmp.path().join("sessions/sess-live/tmp"),
                serde_json::json!({
                    "entity": "session_tmp",
                    "path": tmp.path().join("sessions/sess-live/tmp"),
                    "session_id": "sess-live",
                }),
            ),
            &guard
        ));
        // Sanitized directory session_id (`claude_sess_42`) matches active `"claude:sess/42"`:
        assert!(is_active_protected_record(
            &make_fs(
                &tmp.path().join("sessions/claude_sess_42/tmp"),
                serde_json::json!({
                    "entity": "session_tmp",
                    "path": tmp.path().join("sessions/claude_sess_42/tmp"),
                    "session_id": "claude_sess_42",
                }),
            ),
            &guard
        ));
        // Ancestor directory enclosing an active worktree must also be protected from deletion:
        let enclosing_wt_parent = repo.join(".agents");
        assert!(is_active_protected_record(
            &make_fs(
                &enclosing_wt_parent,
                serde_json::json!({
                    "entity": "temp_dir",
                    "path": enclosing_wt_parent,
                }),
            ),
            &guard
        ));
    }
}
