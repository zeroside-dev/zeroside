use crate::{CleanupContext, ResourceProvider, ScanContext, Snapshot};
use anyhow::Result;
use async_trait::async_trait;
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use zeroside_ast::CommandIntent;
use zeroside_core::{
    Attribution, CleanupAction, CleanupMode, CleanupReceipt, Confidence, DiscoveredResource,
    INTERNAL_ENV_KEY, ReceiptStatus, ResourceKind, ResourceRecord, RiskLevel, Scope,
    effective_home_dir, new_id, now_unix_secs,
};

const DEFAULT_TEMP_PATTERNS: &[&str] = &[
    ".tmp",
    "tmp",
    ".agent-tmp",
    ".claude-tmp",
    ".codex-tmp",
    ".zeroside-tmp",
    "*.tmp",
    "*.temp",
    "*.agent.tmp",
    "*.zeroside.tmp",
    "*.heapsnapshot",
    "*.cpuprofile",
];

pub(crate) const SKIP_DIRS: &[&str] = &[
    ".git",
    "target",
    "node_modules",
    ".venv",
    ".gradle",
    "build",
    "Pods",
    "DerivedData",
    ".next",
    "dist",
    ".nuxt",
    ".output",
    ".svelte-kit",
    ".turbo",
    ".cache",
    "out",
    "coverage",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".tox",
    "venv",
    ".direnv",
    "vendor",
];

const GLOBAL_AGENT_TEMP_DIRS: &[(&str, &str)] = &[
    ("codex", ".codex/.tmp"),
    ("codex", ".codex/tmp"),
    ("claude", ".claude/.tmp"),
    ("claude", ".claude/tmp"),
    ("cursor", ".cursor/.tmp"),
    ("opencode", ".opencode/.tmp"),
    ("t3", ".t3/.tmp"),
];

/// Provider for R3 temporary files/directories inside repositories/worktrees
/// and ended session `tmp` / unpromoted `prefix` directories.
pub struct TempFileProvider;

impl TempFileProvider {
    pub fn new() -> Self {
        Self
    }
}

impl Default for TempFileProvider {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl ResourceProvider for TempFileProvider {
    fn id(&self) -> &'static str {
        "temp"
    }

    async fn scan_orphans(&self, ctx: &ScanContext) -> Result<Vec<DiscoveredResource>> {
        let ctx_cloned = ctx.clone();
        tokio::task::spawn_blocking(move || scan_temp_blocking(&ctx_cloned))
            .await
            .map_err(|e| anyhow::anyhow!("temp scan task failed: {e}"))?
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
        ctx: &CleanupContext,
    ) -> Result<CleanupReceipt> {
        let receipt_id = new_id();
        if mode == CleanupMode::DryRun {
            return Ok(CleanupReceipt {
                id: receipt_id,
                resource_id: res.id.clone(),
                action: CleanupAction::Trash,
                trash_path: None,
                undo_recipe: None,
                status: ReceiptStatus::DryRun,
                error_message: None,
                executed_at: now_unix_secs(),
            });
        }

        let path = res
            .rollback_recipe
            .get("path")
            .and_then(|v| v.as_str())
            .map(PathBuf::from)
            .ok_or_else(|| anyhow::anyhow!("temp rollback_recipe missing `path`"))?;

        if mode != CleanupMode::Force {
            let entity = res
                .rollback_recipe
                .get("entity")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if matches!(entity, "session_tmp" | "session_prefix")
                && let Some(sid) = res
                    .rollback_recipe
                    .get("session_id")
                    .and_then(|v| v.as_str())
                && crate::process::is_session_used_by_live_coding_agent(sid)
            {
                return Ok(CleanupReceipt {
                    id: receipt_id,
                    resource_id: res.id.clone(),
                    action: CleanupAction::Trash,
                    trash_path: None,
                    undo_recipe: None,
                    status: ReceiptStatus::Failed,
                    error_message: Some(format!(
                        "session `{sid}` is actively in use by a live coding agent; pass --force to override"
                    )),
                    executed_at: now_unix_secs(),
                });
            }
            if matches!(entity, "temp_file" | "temp_dir") {
                let mut check_dirs = Vec::new();
                if let Some(wt_root) = crate::worktree::find_enclosing_agent_worktree_root(&path) {
                    check_dirs.push(wt_root);
                }
                if entity == "temp_dir" && path.is_dir() {
                    if !check_dirs.iter().any(|d| path.starts_with(d)) {
                        check_dirs.push(path.clone());
                    }
                    if measure_temp_dir_without_nested_git(&path).is_none() {
                        return Ok(CleanupReceipt {
                            id: receipt_id,
                            resource_id: res.id.clone(),
                            action: CleanupAction::Trash,
                            trash_path: None,
                            undo_recipe: None,
                            status: ReceiptStatus::Failed,
                            error_message: Some(format!(
                                "temporary directory {} contains a nested git repository/worktree; pass --force to override",
                                path.display()
                            )),
                            executed_at: now_unix_secs(),
                        });
                    }
                }
                for guard_dir in check_dirs {
                    let live_agents = crate::process::find_live_coding_agents_under_dir(&guard_dir);
                    if !live_agents.is_empty() {
                        let summary = live_agents
                            .iter()
                            .map(|p| format!("{} (pid {})", p.name, p.pid))
                            .collect::<Vec<_>>()
                            .join(", ");
                        return Ok(CleanupReceipt {
                            id: receipt_id,
                            resource_id: res.id.clone(),
                            action: CleanupAction::Trash,
                            trash_path: None,
                            undo_recipe: None,
                            status: ReceiptStatus::Failed,
                            error_message: Some(format!(
                                "active coding agent running inside {}: {summary}; pass --force to override",
                                guard_dir.display()
                            )),
                            executed_at: now_unix_secs(),
                        });
                    }
                }
            }
        }

        let Ok(meta) = fs::symlink_metadata(&path) else {
            return Ok(CleanupReceipt {
                id: receipt_id,
                resource_id: res.id.clone(),
                action: CleanupAction::Trash,
                trash_path: None,
                undo_recipe: None,
                status: ReceiptStatus::Success,
                error_message: None,
                executed_at: now_unix_secs(),
            });
        };

        match mode {
            CleanupMode::SoftTrash => {
                let trash_dir = ctx.trash.quarantine_path(
                    &receipt_id,
                    &res.id,
                    &path,
                    res.rollback_recipe.clone(),
                )?;
                Ok(CleanupReceipt {
                    id: receipt_id,
                    resource_id: res.id.clone(),
                    action: CleanupAction::Trash,
                    trash_path: Some(trash_dir),
                    undo_recipe: Some(serde_json::json!({
                        "kind": "path",
                        "original_path": path,
                    })),
                    status: ReceiptStatus::Success,
                    error_message: None,
                    executed_at: now_unix_secs(),
                })
            }
            CleanupMode::Force => {
                let ft = meta.file_type();
                let res_rm = remove_path_force(&path, ft.is_dir() && !ft.is_symlink());
                let (status, error_message) = match res_rm {
                    Ok(()) => (ReceiptStatus::Success, None),
                    Err(err) => (ReceiptStatus::Failed, Some(err.to_string())),
                };
                Ok(CleanupReceipt {
                    id: receipt_id,
                    resource_id: res.id.clone(),
                    action: CleanupAction::Trash,
                    trash_path: None,
                    undo_recipe: None,
                    status,
                    error_message,
                    executed_at: now_unix_secs(),
                })
            }
            CleanupMode::DryRun => unreachable!(),
        }
    }
}

fn remove_path_force(path: &Path, is_real_dir: bool) -> std::io::Result<()> {
    let first = if is_real_dir {
        fs::remove_dir_all(path)
    } else {
        fs::remove_file(path)
    };
    #[cfg(unix)]
    if let Err(ref err) = first
        && err.kind() == std::io::ErrorKind::PermissionDenied
    {
        make_tree_writable_unix(path);
        return if is_real_dir {
            fs::remove_dir_all(path)
        } else {
            fs::remove_file(path)
        };
    }
    first
}

#[cfg(unix)]
fn make_tree_writable_unix(root: &Path) {
    use std::os::unix::fs::PermissionsExt;

    let mut stack = vec![root.to_path_buf()];
    while let Some(cur) = stack.pop() {
        let Ok(meta) = fs::symlink_metadata(&cur) else {
            continue;
        };
        let ft = meta.file_type();
        if ft.is_symlink() {
            continue;
        }
        let mode = meta.permissions().mode();
        if ft.is_dir() {
            let _ = fs::set_permissions(&cur, fs::Permissions::from_mode(mode | 0o700));
            if let Ok(entries) = fs::read_dir(&cur) {
                for entry in entries.flatten() {
                    stack.push(entry.path());
                }
            }
        } else {
            let _ = fs::set_permissions(&cur, fs::Permissions::from_mode(mode | 0o200));
        }
    }
}

fn scan_temp_blocking(ctx: &ScanContext) -> Result<Vec<DiscoveredResource>> {
    scan_temp_blocking_with_home(ctx, &effective_home_dir())
}

fn scan_temp_blocking_with_home(
    ctx: &ScanContext,
    home_dir: &Path,
) -> Result<Vec<DiscoveredResource>> {
    let mut discovered = Vec::new();
    let patterns: Vec<String> = if ctx.temp_patterns.is_empty() {
        DEFAULT_TEMP_PATTERNS
            .iter()
            .map(|s| (*s).to_string())
            .collect()
    } else {
        ctx.temp_patterns.clone()
    };

    let canonical_home = home_dir
        .canonicalize()
        .unwrap_or_else(|_| home_dir.to_path_buf());
    let active_worktrees = crate::worktree::collect_active_worktree_roots(ctx);
    let mut excluded_subtrees: HashSet<PathBuf> = HashSet::new();
    for wt in &active_worktrees {
        excluded_subtrees.insert(crate::worktree::canonicalize_lossy(wt));
    }
    for wt in &ctx.stale_worktrees {
        excluded_subtrees.insert(crate::worktree::canonicalize_lossy(wt));
    }
    for wt in &ctx.protected_worktrees {
        excluded_subtrees.insert(crate::worktree::canonicalize_lossy(wt));
    }

    let mut seen_roots: HashSet<PathBuf> = HashSet::new();
    if let Some(ref candidate) = ctx.repo_root
        && candidate.is_dir()
        && let Ok(meta) = fs::symlink_metadata(candidate)
        && !meta.file_type().is_symlink()
    {
        let canonical = candidate
            .canonicalize()
            .unwrap_or_else(|_| candidate.clone());
        if seen_roots.insert(canonical.clone())
            && passes_repo_safety_guard(&canonical, ctx.explicit_repo, &canonical_home)
            && !crate::worktree::is_path_in_active_worktree(&canonical, &active_worktrees)
        {
            scan_repo_tree(
                &canonical,
                &patterns,
                &active_worktrees,
                &excluded_subtrees,
                &mut discovered,
            );
        }
    }

    if let Some(ref sessions_dir) = ctx.sessions_dir {
        scan_sessions_dir(sessions_dir, ctx, &mut discovered);
    }

    if ctx.include_global_roots {
        scan_global_agent_temp_dirs(home_dir, ctx, &mut discovered);
    }

    Ok(discovered)
}

fn scan_global_agent_temp_dirs(
    home_dir: &Path,
    ctx: &ScanContext,
    discovered: &mut Vec<DiscoveredResource>,
) {
    let mut seen_dirs = HashSet::new();
    for (agent, rel) in GLOBAL_AGENT_TEMP_DIRS {
        let dir = home_dir.join(rel);
        let Ok(meta) = fs::symlink_metadata(&dir) else {
            continue;
        };
        let ft = meta.file_type();
        if ft.is_symlink() || !ft.is_dir() {
            continue;
        }
        let canonical = dir.canonicalize().unwrap_or_else(|_| dir.clone());
        if !seen_dirs.insert(canonical.clone()) {
            continue;
        }
        if !dir_has_non_ignored_entries(&canonical) {
            continue;
        }
        let target_key = canonical.to_string_lossy().into_owned();
        if ctx.promoted_targets.contains(&target_key) {
            continue;
        }
        let disk_bytes = measure_dir_bytes(&canonical);
        discovered.push(DiscoveredResource {
            provider: "temp".into(),
            kind: ResourceKind::FsEntry,
            target_key,
            display_name: format!("{agent}:{rel}"),
            trigger_cmd: None,
            confidence: Confidence::Heuristic,
            risk_level: RiskLevel::Low,
            attribution: Attribution::Heuristic,
            session_id: None,
            memory_bytes: 0,
            disk_bytes,
            reason: format!("non-empty global {agent} temporary directory ({rel})"),
            rollback_recipe: serde_json::json!({
                "entity": "agent_tmp",
                "path": canonical,
                "agent": agent,
            }),
        });
    }
}

fn dir_has_non_ignored_entries(dir: &Path) -> bool {
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        if name.to_string_lossy() != ".DS_Store" {
            return true;
        }
    }
    false
}

fn passes_repo_safety_guard(dir: &Path, explicit_repo: bool, canonical_home: &Path) -> bool {
    if dir == Path::new("/") || dir == canonical_home {
        return false;
    }
    if is_git_repo(dir) {
        return true;
    }
    explicit_repo
}

fn is_git_repo(dir: &Path) -> bool {
    Command::new("git")
        .args(["rev-parse", "--show-toplevel"])
        .current_dir(dir)
        .env(INTERNAL_ENV_KEY, "1")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

struct TrackedIndex {
    files: HashSet<PathBuf>,
    prefixes: HashSet<PathBuf>,
}

fn collect_git_tracked(root: &Path) -> TrackedIndex {
    let mut files = HashSet::new();
    let mut prefixes = HashSet::new();

    let Ok(out) = Command::new("git")
        .args(["ls-files", "-z"])
        .current_dir(root)
        .env(INTERNAL_ENV_KEY, "1")
        .output()
    else {
        return TrackedIndex { files, prefixes };
    };

    if !out.status.success() {
        return TrackedIndex { files, prefixes };
    }

    for raw in out.stdout.split(|&b| b == 0) {
        if raw.is_empty() {
            continue;
        }
        let rel = bytes_to_pathbuf(raw);
        let mut cursor = rel.parent();
        while let Some(parent) = cursor {
            if parent.as_os_str().is_empty() {
                break;
            }
            prefixes.insert(parent.to_path_buf());
            cursor = parent.parent();
        }
        files.insert(rel);
    }

    TrackedIndex { files, prefixes }
}

#[cfg(unix)]
fn bytes_to_pathbuf(bytes: &[u8]) -> PathBuf {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    PathBuf::from(OsStr::from_bytes(bytes))
}

#[cfg(not(unix))]
fn bytes_to_pathbuf(bytes: &[u8]) -> PathBuf {
    PathBuf::from(String::from_utf8_lossy(bytes).as_ref())
}

fn scan_repo_tree(
    root: &Path,
    patterns: &[String],
    active_worktrees: &[PathBuf],
    excluded_subtrees: &HashSet<PathBuf>,
    discovered: &mut Vec<DiscoveredResource>,
) {
    let tracked = collect_git_tracked(root);
    let mut stack = vec![root.to_path_buf()];

    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            let ft = meta.file_type();
            if ft.is_symlink() {
                continue;
            }
            let file_name = entry.file_name();
            let name = file_name.to_string_lossy();
            if name == ".git" {
                continue;
            }
            let Ok(rel) = path.strip_prefix(root) else {
                continue;
            };

            if ft.is_dir() {
                if SKIP_DIRS.contains(&name.as_ref()) {
                    continue;
                }
                // Never cross into a nested git worktree, submodule, or child repository
                // (whose `.git` directory or gitlink file owns its own tracked index), and
                // never traverse active/stale/protected worktree roots from an outer scan.
                if fs::symlink_metadata(path.join(".git")).is_ok() {
                    continue;
                }
                let canon_dir = crate::worktree::canonicalize_lossy(&path);
                if excluded_subtrees.contains(&canon_dir)
                    || crate::worktree::is_path_in_active_worktree(&canon_dir, active_worktrees)
                {
                    continue;
                }
                if matches_any_pattern(&name, patterns) {
                    let encloses_excluded_or_active =
                        active_worktrees.iter().any(|wt| wt.starts_with(&canon_dir))
                            || excluded_subtrees
                                .iter()
                                .any(|sub| sub.starts_with(&canon_dir));
                    if tracked.prefixes.contains(rel) || encloses_excluded_or_active {
                        // Never flag a directory containing tracked files or an active/excluded
                        // worktree as a whole; descend instead.
                        stack.push(path);
                    } else if let Some(disk_bytes) = measure_temp_dir_without_nested_git(&path) {
                        let rel_disp = rel.display().to_string();
                        discovered.push(DiscoveredResource {
                            provider: "temp".into(),
                            kind: ResourceKind::FsEntry,
                            target_key: path.to_string_lossy().into_owned(),
                            display_name: rel_disp.clone(),
                            trigger_cmd: None,
                            confidence: Confidence::High,
                            risk_level: RiskLevel::Low,
                            attribution: Attribution::CwdMatch,
                            session_id: None,
                            memory_bytes: 0,
                            disk_bytes,
                            reason: format!(
                                "untracked temporary directory in workspace ({rel_disp})"
                            ),
                            rollback_recipe: serde_json::json!({
                                "entity": "temp_dir",
                                "path": path,
                            }),
                        });
                    } else {
                        // `path` encloses a nested `.git` repository or linked worktree; descend
                        // so the nested checkout itself is skipped while sibling temp files are scanned.
                        stack.push(path);
                    }
                } else {
                    stack.push(path);
                }
            } else if ft.is_file() {
                if tracked.files.contains(rel) {
                    continue;
                }
                if matches_any_pattern(&name, patterns) {
                    let rel_disp = rel.display().to_string();
                    discovered.push(DiscoveredResource {
                        provider: "temp".into(),
                        kind: ResourceKind::FsEntry,
                        target_key: path.to_string_lossy().into_owned(),
                        display_name: rel_disp.clone(),
                        trigger_cmd: None,
                        confidence: Confidence::High,
                        risk_level: RiskLevel::Low,
                        attribution: Attribution::CwdMatch,
                        session_id: None,
                        memory_bytes: 0,
                        disk_bytes: meta.len(),
                        reason: format!("untracked temporary file in workspace ({rel_disp})"),
                        rollback_recipe: serde_json::json!({
                            "entity": "temp_file",
                            "path": path,
                        }),
                    });
                }
            }
        }
    }
}

fn scan_sessions_dir(
    sessions_dir: &Path,
    ctx: &ScanContext,
    discovered: &mut Vec<DiscoveredResource>,
) {
    if !sessions_dir.is_dir() {
        return;
    }
    let promoted_canonical: HashSet<PathBuf> = ctx
        .promoted_prefix_dirs
        .iter()
        .map(|p| p.canonicalize().unwrap_or_else(|_| p.clone()))
        .collect();

    let Ok(entries) = fs::read_dir(sessions_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let sid_dir = entry.path();
        let Ok(meta) = fs::symlink_metadata(&sid_dir) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            continue;
        }
        let sid = entry.file_name().to_string_lossy().into_owned();
        if ctx
            .active_session_ids
            .iter()
            .any(|active| active == &sid || zeroside_core::sanitize_session_dir_name(active) == sid)
        {
            continue;
        }

        let tmp_dir = sid_dir.join("tmp");
        if let Ok(tmp_meta) = fs::symlink_metadata(&tmp_dir)
            && !tmp_meta.file_type().is_symlink()
            && tmp_meta.file_type().is_dir()
        {
            let target_key = tmp_dir.to_string_lossy().into_owned();
            if !ctx.promoted_targets.contains(&target_key) {
                let disk_bytes = measure_dir_bytes(&tmp_dir);
                discovered.push(DiscoveredResource {
                    provider: "temp".into(),
                    kind: ResourceKind::FsEntry,
                    target_key,
                    display_name: format!("session:{sid}/tmp"),
                    trigger_cmd: None,
                    confidence: Confidence::High,
                    risk_level: RiskLevel::Low,
                    attribution: Attribution::CwdMatch,
                    session_id: Some(sid.clone()),
                    memory_bytes: 0,
                    disk_bytes,
                    reason: format!("temporary directory for ended session `{sid}`"),
                    rollback_recipe: serde_json::json!({
                        "entity": "session_tmp",
                        "path": tmp_dir,
                        "session_id": sid,
                    }),
                });
            }
        }

        let prefix_dir = sid_dir.join("prefix");
        if let Ok(prefix_meta) = fs::symlink_metadata(&prefix_dir)
            && !prefix_meta.file_type().is_symlink()
            && prefix_meta.file_type().is_dir()
        {
            let canonical_prefix = prefix_dir
                .canonicalize()
                .unwrap_or_else(|_| prefix_dir.clone());
            let target_key = prefix_dir.to_string_lossy().into_owned();
            let is_promoted = ctx.promoted_prefix_dirs.contains(&prefix_dir)
                || promoted_canonical.contains(&canonical_prefix)
                || ctx.promoted_targets.contains(&target_key);
            if !is_promoted {
                let disk_bytes = measure_dir_bytes(&prefix_dir);
                discovered.push(DiscoveredResource {
                    provider: "temp".into(),
                    kind: ResourceKind::FsEntry,
                    target_key,
                    display_name: format!("session:{sid}/prefix"),
                    trigger_cmd: None,
                    confidence: Confidence::High,
                    risk_level: RiskLevel::Low,
                    attribution: Attribution::Prefix,
                    session_id: Some(sid.clone()),
                    memory_bytes: 0,
                    disk_bytes,
                    reason: format!(
                        "unpromoted ephemeral prefix directory for ended session `{sid}`"
                    ),
                    rollback_recipe: serde_json::json!({
                        "entity": "session_prefix",
                        "path": prefix_dir,
                        "session_id": sid,
                    }),
                });
            }
        }
    }
}

fn matches_any_pattern(name: &str, patterns: &[String]) -> bool {
    patterns.iter().any(|pat| glob_match(pat, name))
}

fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn measure_temp_dir_without_nested_git(root: &Path) -> Option<u64> {
    let mut stack = vec![root.to_path_buf()];
    let mut total = 0u64;
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            if entry.file_name() == ".git" {
                return None;
            }
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            if ft.is_file() {
                if let Ok(meta) = entry.metadata() {
                    total = total.saturating_add(meta.len());
                }
            } else if ft.is_dir() {
                stack.push(entry.path());
            }
        }
    }
    Some(total)
}

fn measure_dir_bytes(root: &Path) -> u64 {
    let mut stack = vec![root.to_path_buf()];
    let mut total = 0u64;
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            if ft.is_file() {
                if let Ok(meta) = entry.metadata() {
                    total = total.saturating_add(meta.len());
                }
            } else if ft.is_dir() {
                stack.push(entry.path());
            }
        }
    }
    total
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn run_git(dir: &Path, args: &[&str]) {
        let out = Command::new("git")
            .args(args)
            .current_dir(dir)
            .env("GIT_AUTHOR_NAME", "zeroside-test")
            .env("GIT_AUTHOR_EMAIL", "test@zeroside.dev")
            .env("GIT_COMMITTER_NAME", "zeroside-test")
            .env("GIT_COMMITTER_EMAIL", "test@zeroside.dev")
            .output()
            .expect("run git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn to_record(item: &DiscoveredResource) -> ResourceRecord {
        ResourceRecord {
            id: new_id(),
            provider: item.provider.clone(),
            kind: item.kind,
            target_key: item.target_key.clone(),
            display_name: item.display_name.clone(),
            trigger_cmd: item.trigger_cmd.clone(),
            confidence: item.confidence,
            risk_level: item.risk_level,
            state: zeroside_core::ResourceState::Active,
            memory_bytes: item.memory_bytes,
            disk_bytes: item.disk_bytes,
            rollback_recipe: item.rollback_recipe.clone(),
            created_at: now_unix_secs(),
            updated_at: now_unix_secs(),
        }
    }

    #[tokio::test]
    async fn repo_safety_guard_blocks_non_git_without_explicit_repo_and_home() {
        let tmp = TempDir::new().unwrap();
        let non_git = tmp.path().join("plain-dir");
        fs::create_dir_all(non_git.join(".tmp")).unwrap();
        fs::write(non_git.join("foo.tmp"), "junk").unwrap();

        let provider = TempFileProvider::new();

        // Non-git dir with explicit_repo=false -> must skip walking
        let findings = provider
            .scan_orphans(&ScanContext {
                repo_root: Some(non_git.clone()),
                explicit_repo: false,
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(findings.is_empty());

        // Non-git dir with explicit_repo=true (and not home / /) -> allowed
        let findings_explicit = provider
            .scan_orphans(&ScanContext {
                repo_root: Some(non_git.clone()),
                explicit_repo: true,
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(findings_explicit.len(), 2);

        // Home dir itself with explicit_repo=true -> must refuse
        let home = effective_home_dir();
        assert!(!passes_repo_safety_guard(
            &home.canonicalize().unwrap_or(home.clone()),
            true,
            &home.canonicalize().unwrap_or(home)
        ));
        assert!(!passes_repo_safety_guard(
            Path::new("/"),
            true,
            Path::new("/nonexistent")
        ));
    }

    #[test]
    fn refuses_to_walk_home_even_when_home_is_a_git_repo() {
        let tmp = TempDir::new().unwrap();
        let fake_home = tmp.path().join("home");
        fs::create_dir_all(&fake_home).unwrap();
        run_git(&fake_home, &["init", "-b", "main"]);
        fs::write(fake_home.join("dotfiles-junk.tmp"), "junk").unwrap();
        fs::create_dir_all(fake_home.join(".tmp")).unwrap();
        fs::write(fake_home.join(".tmp/cache.bin"), "x").unwrap();

        let canonical_home = fake_home.canonicalize().unwrap();
        assert!(!passes_repo_safety_guard(
            &canonical_home,
            false,
            &canonical_home
        ));
        assert!(!passes_repo_safety_guard(
            &canonical_home,
            true,
            &canonical_home
        ));

        let ctx_implicit = ScanContext {
            repo_root: Some(fake_home.clone()),
            explicit_repo: false,
            ..Default::default()
        };
        assert!(
            scan_temp_blocking_with_home(&ctx_implicit, &fake_home)
                .unwrap()
                .is_empty()
        );

        let ctx_explicit = ScanContext {
            repo_root: Some(fake_home.clone()),
            explicit_repo: true,
            ..Default::default()
        };
        assert!(
            scan_temp_blocking_with_home(&ctx_explicit, &fake_home)
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn protects_tracked_prefix_dirs_tracked_temp_files_and_non_temp_untracked_files() {
        let tmp = TempDir::new().unwrap();
        let repo = tmp.path().join("repo");
        fs::create_dir_all(repo.join("tmp")).unwrap();
        fs::create_dir_all(repo.join(".tmp")).unwrap();
        fs::create_dir_all(repo.join("src")).unwrap();

        run_git(&repo, &["init", "-b", "main"]);
        // Track `tmp/keep.txt` AND a tracked `committed.tmp` file
        fs::write(repo.join("tmp/keep.txt"), "important tracked").unwrap();
        fs::write(repo.join("committed.tmp"), "tracked tmp").unwrap();
        fs::write(repo.join("src/main.rs"), "fn main() {}\n").unwrap();
        run_git(&repo, &["add", "."]);
        run_git(&repo, &["commit", "-m", "initial"]);

        // Create untracked temp artifacts AND untracked non-temp file
        fs::write(
            repo.join("tmp/scratch.tmp"),
            "untracked temp inside tracked prefix",
        )
        .unwrap();
        fs::write(repo.join(".tmp/dump.log"), "ephemeral dir").unwrap();
        fs::write(repo.join("agent-debug.tmp"), "top level temp").unwrap();
        fs::write(repo.join("notes.md"), "user untracked non-temp notes").unwrap();
        fs::write(repo.join("tmp/user-notes.txt"), "non-temp inside tmp").unwrap();

        // Symlink to outside dir must always be skipped
        #[cfg(unix)]
        {
            let outside = tmp.path().join("outside.tmp");
            fs::write(&outside, "outside").unwrap();
            std::os::unix::fs::symlink(&outside, repo.join("link.tmp")).unwrap();
        }

        let provider = TempFileProvider::new();
        let findings = provider
            .scan_orphans(&ScanContext {
                repo_root: Some(repo.clone()),
                ..Default::default()
            })
            .await
            .unwrap();

        let keys: HashSet<String> = findings.iter().map(|f| f.display_name.clone()).collect();
        assert!(keys.contains("tmp/scratch.tmp"), "got {keys:?}");
        assert!(keys.contains(".tmp"), "got {keys:?}");
        assert!(keys.contains("agent-debug.tmp"), "got {keys:?}");

        // Must NOT flag tmp/ as a whole, tmp/keep.txt, committed.tmp, notes.md, tmp/user-notes.txt, or symlink
        assert!(!keys.contains("tmp"), "got {keys:?}");
        assert!(!keys.contains("tmp/keep.txt"), "got {keys:?}");
        assert!(!keys.contains("committed.tmp"), "got {keys:?}");
        assert!(!keys.contains("notes.md"), "got {keys:?}");
        assert!(!keys.contains("tmp/user-notes.txt"), "got {keys:?}");
        assert!(!keys.contains("link.tmp"), "got {keys:?}");

        // SoftTrash cleanup removes only the flagged temp entries and keeps everything else intact
        let cleanup_ctx = CleanupContext::new(tmp.path().join("trash"));
        for item in &findings {
            let rec = to_record(item);
            let rcpt = provider
                .cleanup(&rec, CleanupMode::SoftTrash, &cleanup_ctx)
                .await
                .unwrap();
            assert_eq!(rcpt.status, ReceiptStatus::Success);
            assert!(rcpt.trash_path.is_some());
        }

        assert!(repo.join("tmp/keep.txt").exists());
        assert!(repo.join("tmp/user-notes.txt").exists());
        assert!(repo.join("committed.tmp").exists());
        assert!(repo.join("notes.md").exists());
        assert!(!repo.join("tmp/scratch.tmp").exists());
        assert!(!repo.join(".tmp").exists());
        assert!(!repo.join("agent-debug.tmp").exists());
    }

    #[tokio::test]
    async fn scans_ended_session_tmp_and_respects_active_and_promoted_prefixes() {
        let tmp = TempDir::new().unwrap();
        let sessions_dir = tmp.path().join("sessions");

        let active_tmp = sessions_dir.join("sess-active/tmp");
        let ended_tmp = sessions_dir.join("sess-ended/tmp");
        let ended_prefix = sessions_dir.join("sess-ended/prefix");
        let promoted_prefix = sessions_dir.join("sess-promoted/prefix");
        let promoted_tmp = sessions_dir.join("sess-promoted/tmp");

        for d in [
            &active_tmp,
            &ended_tmp,
            &ended_prefix,
            &promoted_prefix,
            &promoted_tmp,
        ] {
            fs::create_dir_all(d).unwrap();
            fs::write(d.join("data.bin"), "x").unwrap();
        }

        let provider = TempFileProvider::new();
        let findings = provider
            .scan_orphans(&ScanContext {
                sessions_dir: Some(sessions_dir),
                active_session_ids: vec!["sess-active".into()],
                promoted_prefix_dirs: HashSet::from([promoted_prefix.clone()]),
                ..Default::default()
            })
            .await
            .unwrap();

        let names: HashSet<String> = findings.iter().map(|f| f.display_name.clone()).collect();
        assert!(names.contains("session:sess-ended/tmp"), "got {names:?}");
        assert!(names.contains("session:sess-ended/prefix"), "got {names:?}");
        assert!(names.contains("session:sess-promoted/tmp"), "got {names:?}");
        assert!(!names.contains("session:sess-active/tmp"), "got {names:?}");
        assert!(
            !names.contains("session:sess-promoted/prefix"),
            "got {names:?}"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn force_cleanup_removes_readonly_entries_on_unix() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = TempDir::new().unwrap();
        let ro_dir = tmp.path().join("readonly.tmp");
        let nested = ro_dir.join("nested");
        fs::create_dir_all(&nested).unwrap();
        let ro_file = nested.join("locked.txt");
        fs::write(&ro_file, "immutable").unwrap();
        fs::set_permissions(&ro_file, fs::Permissions::from_mode(0o444)).unwrap();
        fs::set_permissions(&nested, fs::Permissions::from_mode(0o555)).unwrap();
        fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o555)).unwrap();

        let rec = ResourceRecord {
            id: new_id(),
            provider: "temp".into(),
            kind: ResourceKind::FsEntry,
            target_key: ro_dir.to_string_lossy().into_owned(),
            display_name: "readonly.tmp".into(),
            trigger_cmd: None,
            confidence: Confidence::High,
            risk_level: RiskLevel::Low,
            state: zeroside_core::ResourceState::Active,
            memory_bytes: 0,
            disk_bytes: 9,
            rollback_recipe: serde_json::json!({
                "entity": "temp_dir",
                "path": ro_dir,
            }),
            created_at: now_unix_secs(),
            updated_at: now_unix_secs(),
        };

        let provider = TempFileProvider::new();
        let cleanup_ctx = CleanupContext::new(tmp.path().join("trash"));
        let rcpt = provider
            .cleanup(&rec, CleanupMode::Force, &cleanup_ctx)
            .await
            .unwrap();
        assert_eq!(rcpt.status, ReceiptStatus::Success);
        assert!(!ro_dir.exists());
    }

    #[test]
    fn skips_stale_worktrees_and_expanded_build_dirs() {
        let tmp = TempDir::new().unwrap();
        let fake_home = tmp.path().join("home");
        let main_repo = tmp.path().join("main-repo");
        let stale_wt = tmp.path().join("stale-wt");
        fs::create_dir_all(&fake_home).unwrap();
        fs::create_dir_all(&main_repo).unwrap();
        fs::create_dir_all(&stale_wt).unwrap();

        run_git(&main_repo, &["init", "-b", "main"]);
        fs::write(main_repo.join("README.md"), "ok\n").unwrap();
        run_git(&main_repo, &["add", "."]);
        run_git(&main_repo, &["commit", "-m", "init"]);

        for skip_dir in [
            ".gradle",
            "build",
            "Pods",
            "DerivedData",
            ".next",
            "dist",
            ".nuxt",
            ".output",
            ".svelte-kit",
            ".turbo",
            ".cache",
            "out",
            "coverage",
            "__pycache__",
            ".pytest_cache",
            ".mypy_cache",
            ".tox",
            "venv",
            ".direnv",
            "vendor",
        ] {
            let dir = main_repo.join(skip_dir);
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("ignored.tmp"), "build artifact").unwrap();
        }
        fs::write(main_repo.join("real-root.tmp"), "should find").unwrap();

        // Populate a stale worktree with temp files; TempFileProvider must NOT walk it.
        run_git(&stale_wt, &["init", "-b", "main"]);
        fs::write(stale_wt.join("stale-only.tmp"), "should not walk").unwrap();

        let ctx = ScanContext {
            repo_root: Some(main_repo.clone()),
            stale_worktrees: vec![stale_wt.clone()],
            include_global_roots: false,
            ..Default::default()
        };
        let findings = scan_temp_blocking_with_home(&ctx, &fake_home).unwrap();
        assert_eq!(findings.len(), 1, "got {findings:?}");
        assert_eq!(findings[0].display_name, "real-root.tmp");
    }

    #[tokio::test]
    async fn scans_global_agent_temp_dirs_and_cleans_via_trash() {
        let tmp = TempDir::new().unwrap();
        let fake_home = tmp.path().join("home");
        let codex_tmp = fake_home.join(".codex/.tmp");
        let claude_empty_tmp = fake_home.join(".claude/.tmp");
        let cursor_tmp = fake_home.join(".cursor/.tmp");
        fs::create_dir_all(&codex_tmp).unwrap();
        fs::write(codex_tmp.join("bundle.tgz"), "temp data").unwrap();
        fs::create_dir_all(&claude_empty_tmp).unwrap();
        fs::create_dir_all(&cursor_tmp).unwrap();
        fs::write(cursor_tmp.join("trace.log"), "cursor temp").unwrap();

        #[cfg(unix)]
        {
            let outside = tmp.path().join("outside_tmp");
            fs::create_dir_all(&outside).unwrap();
            fs::write(outside.join("keep.txt"), "do not touch").unwrap();
            fs::create_dir_all(fake_home.join(".opencode")).unwrap();
            std::os::unix::fs::symlink(&outside, fake_home.join(".opencode/.tmp")).unwrap();
        }

        let ctx_off = ScanContext {
            include_global_roots: false,
            ..Default::default()
        };
        assert!(
            scan_temp_blocking_with_home(&ctx_off, &fake_home)
                .unwrap()
                .is_empty()
        );

        let ctx_on = ScanContext {
            include_global_roots: true,
            ..Default::default()
        };
        let findings = scan_temp_blocking_with_home(&ctx_on, &fake_home).unwrap();
        let names: HashSet<String> = findings.iter().map(|f| f.display_name.clone()).collect();
        assert!(names.contains("codex:.codex/.tmp"), "got {names:?}");
        assert!(names.contains("cursor:.cursor/.tmp"), "got {names:?}");
        assert!(!names.contains("claude:.claude/.tmp"), "got {names:?}");
        assert!(!names.contains("opencode:.opencode/.tmp"), "got {names:?}");

        let codex_item = findings
            .iter()
            .find(|f| f.display_name == "codex:.codex/.tmp")
            .unwrap();
        assert_eq!(codex_item.confidence, Confidence::Heuristic);
        assert_eq!(codex_item.risk_level, RiskLevel::Low);
        assert_eq!(codex_item.rollback_recipe["entity"], "agent_tmp");

        let provider = TempFileProvider::new();
        let cleanup_ctx = CleanupContext::new(tmp.path().join("trash"));
        let rcpt = provider
            .cleanup(&to_record(codex_item), CleanupMode::SoftTrash, &cleanup_ctx)
            .await
            .unwrap();
        assert_eq!(rcpt.status, ReceiptStatus::Success);
        assert!(rcpt.trash_path.is_some());
        assert!(!codex_tmp.exists());
    }

    #[test]
    fn skips_nested_worktrees_and_active_worktree_direct_scans_preserving_tracked_files() {
        let tmp = TempDir::new().unwrap();
        let fake_home = tmp.path().join("home");
        let monorepo = tmp.path().join("live_revenue_monorepo");
        fs::create_dir_all(&fake_home).unwrap();
        fs::create_dir_all(monorepo.join("tmp")).unwrap();

        run_git(&monorepo, &["init", "-b", "main"]);
        fs::write(monorepo.join(".gitignore"), ".agents/\n").unwrap();
        fs::write(monorepo.join("tmp/tracked_fixture.txt"), "keep").unwrap();
        fs::write(monorepo.join("tracked.tmp"), "keep tracked tmp").unwrap();
        run_git(&monorepo, &["add", "."]);
        run_git(&monorepo, &["commit", "-m", "initial"]);

        // Nested `.agents/worktrees/*` linked worktrees inside the monorepo:
        let wt_root = monorepo.join(".agents").join("worktrees");
        fs::create_dir_all(&wt_root).unwrap();
        let active_wt = wt_root.join("dsh-active");
        let stale_wt = wt_root.join("dsh-stale");
        run_git(
            &monorepo,
            &[
                "worktree",
                "add",
                "-b",
                "agent/dsh-active",
                active_wt.to_str().unwrap(),
            ],
        );
        run_git(
            &monorepo,
            &[
                "worktree",
                "add",
                "-b",
                "agent/dsh-stale",
                stale_wt.to_str().unwrap(),
            ],
        );

        // Nested standalone git repo whose directory name itself matches `*.tmp`:
        let nested_repo_tmp = monorepo.join("subrepo.tmp");
        fs::create_dir_all(&nested_repo_tmp).unwrap();
        run_git(&nested_repo_tmp, &["init", "-b", "main"]);
        fs::write(nested_repo_tmp.join("inside.tmp"), "nested repo file").unwrap();

        // Untracked temp files inside active worktree, stale worktree, and primary monorepo:
        fs::write(active_wt.join("claude-inflight.tmp"), "live scratch").unwrap();
        fs::create_dir_all(active_wt.join(".tmp")).unwrap();
        fs::write(active_wt.join(".tmp/state.json"), "{}").unwrap();
        fs::write(stale_wt.join("stale-untracked.tmp"), "leftover").unwrap();
        fs::write(monorepo.join("root-untracked.tmp"), "root junk").unwrap();

        // 1. Scanning from `monorepo` must NOT cross into nested `.git` worktrees / sub-repos,
        // so neither tracked `tmp/tracked_fixture.txt` & `tracked.tmp` inside `dsh-stale` nor
        // live temp files inside `dsh-active` nor `subrepo.tmp` are flagged.
        let mono_findings = scan_temp_blocking_with_home(
            &ScanContext {
                repo_root: Some(monorepo.clone()),
                active_worktrees: vec![active_wt.clone()],
                include_global_roots: false,
                ..Default::default()
            },
            &fake_home,
        )
        .unwrap();
        assert_eq!(mono_findings.len(), 1, "got {mono_findings:?}");
        assert_eq!(mono_findings[0].display_name, "root-untracked.tmp");

        // 2. Directly scanning `active_wt` (or a subdirectory inside `active_wt`) must skip it.
        let active_sub = active_wt.join("sub");
        fs::create_dir_all(&active_sub).unwrap();
        for target in [&active_wt, &active_sub] {
            let direct_active = scan_temp_blocking_with_home(
                &ScanContext {
                    repo_root: Some(target.clone()),
                    explicit_repo: true,
                    active_worktrees: vec![active_wt.clone()],
                    include_global_roots: false,
                    ..Default::default()
                },
                &fake_home,
            )
            .unwrap();
            assert!(
                direct_active.is_empty(),
                "direct scan of active worktree {} must return 0 items, got {direct_active:?}",
                target.display()
            );
        }

        // 3. Directly scanning inactive `stale_wt` uses `stale_wt`'s own `git ls-files`,
        // protecting tracked `tmp/tracked_fixture.txt` & `tracked.tmp` while finding `stale-untracked.tmp`.
        let direct_stale = scan_temp_blocking_with_home(
            &ScanContext {
                repo_root: Some(stale_wt.clone()),
                explicit_repo: true,
                active_worktrees: vec![active_wt.clone()],
                include_global_roots: false,
                ..Default::default()
            },
            &fake_home,
        )
        .unwrap();
        assert_eq!(direct_stale.len(), 1, "got {direct_stale:?}");
        assert_eq!(direct_stale[0].display_name, "stale-untracked.tmp");
    }

    #[tokio::test]
    async fn protects_untracked_tmp_enclosing_nested_worktree_and_sanitized_active_session_ids() {
        let tmp = TempDir::new().unwrap();
        let fake_home = tmp.path().join("home");
        let sessions_dir = tmp.path().join("sessions");
        let repo = tmp.path().join("repo");
        fs::create_dir_all(&fake_home).unwrap();
        fs::create_dir_all(&repo).unwrap();

        run_git(&repo, &["init", "-b", "main"]);
        fs::write(repo.join("README.md"), "root\n").unwrap();
        run_git(&repo, &["add", "."]);
        run_git(&repo, &["commit", "-m", "init"]);

        // Create an untracked `repo/.tmp/` parent directory containing a linked worktree
        // `repo/.tmp/wt-inside` AND a genuine untracked sibling file `repo/.tmp/scratch.tmp`.
        let untracked_tmp = repo.join(".tmp");
        fs::create_dir_all(&untracked_tmp).unwrap();
        let wt_inside = untracked_tmp.join("wt-inside");
        run_git(
            &repo,
            &[
                "worktree",
                "add",
                "-b",
                "agent/wt-inside",
                wt_inside.to_str().unwrap(),
            ],
        );
        fs::write(wt_inside.join("important.txt"), "inside worktree\n").unwrap();
        fs::write(untracked_tmp.join("scratch.tmp"), "sibling junk\n").unwrap();

        // Create active session dirs for `"claude:sess/42"` (sanitized on disk as `claude_sess_42`).
        let sanitized_dir = sessions_dir.join("claude_sess_42");
        fs::create_dir_all(sanitized_dir.join("tmp")).unwrap();
        fs::create_dir_all(sanitized_dir.join("prefix")).unwrap();
        fs::write(sanitized_dir.join("tmp/live.sock"), "active").unwrap();

        let findings = scan_temp_blocking_with_home(
            &ScanContext {
                repo_root: Some(repo.clone()),
                sessions_dir: Some(sessions_dir.clone()),
                active_session_ids: vec!["claude:sess/42".into()],
                include_global_roots: false,
                ..Default::default()
            },
            &fake_home,
        )
        .unwrap();

        // Must NOT emit `.tmp` as a whole `temp_dir`, and must NOT emit `session:claude_sess_42/*`;
        // only `.tmp/scratch.tmp` is flagged.
        assert_eq!(findings.len(), 1, "got {findings:?}");
        assert_eq!(findings[0].display_name, ".tmp/scratch.tmp");

        // Non-force cleanup must also refuse a synthetic `temp_dir` pointing at `repo/.tmp`
        // because it encloses a nested `.git` worktree.
        let provider = TempFileProvider::new();
        let cleanup_ctx = CleanupContext::new(tmp.path().join("trash"));
        let synthetic_tmp_dir = ResourceRecord {
            id: new_id(),
            provider: "temp".into(),
            kind: ResourceKind::FsEntry,
            target_key: untracked_tmp.to_string_lossy().into_owned(),
            display_name: ".tmp".into(),
            trigger_cmd: None,
            confidence: Confidence::High,
            risk_level: RiskLevel::Low,
            state: zeroside_core::ResourceState::Active,
            memory_bytes: 0,
            disk_bytes: 64,
            rollback_recipe: serde_json::json!({
                "entity": "temp_dir",
                "path": untracked_tmp,
            }),
            created_at: 0,
            updated_at: 0,
        };
        let rcpt = provider
            .cleanup(&synthetic_tmp_dir, CleanupMode::SoftTrash, &cleanup_ctx)
            .await
            .unwrap();
        assert_eq!(rcpt.status, ReceiptStatus::Failed);
        assert!(wt_inside.join("important.txt").is_file());

        // Once `"claude:sess/42"` ends (active_session_ids empty), both `tmp` and `prefix` are discovered.
        let ended_findings = scan_temp_blocking_with_home(
            &ScanContext {
                sessions_dir: Some(sessions_dir),
                include_global_roots: false,
                ..Default::default()
            },
            &fake_home,
        )
        .unwrap();
        let names: HashSet<String> = ended_findings
            .iter()
            .map(|f| f.display_name.clone())
            .collect();
        assert!(names.contains("session:claude_sess_42/tmp"));
        assert!(names.contains("session:claude_sess_42/prefix"));
    }
}
