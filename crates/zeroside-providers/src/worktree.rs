use crate::process::{ProcessCwdSnapshot, find_processes_under_dir, terminate_process};
use crate::{CleanupContext, ResourceProvider, ScanContext, Snapshot};
use anyhow::{Result, bail};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use zeroside_ast::CommandIntent;
use zeroside_core::{
    Attribution, CleanupAction, CleanupMode, CleanupReceipt, Confidence, DiscoveredResource,
    INTERNAL_ENV_KEY, ReceiptStatus, ResourceKind, ResourceRecord, RiskLevel, Scope,
    effective_home_dir, new_id, now_unix_secs,
};

const GIT_PROBE_TIMEOUT: Duration = Duration::from_secs(10);
const GIT_MUTATION_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_WORKTREE_PROBE_CONCURRENCY: usize = 8;

pub struct WorktreeProvider;

impl WorktreeProvider {
    pub fn new() -> Self {
        Self
    }

    /// Lightweight worktree context scan for dependent providers (`process`, `docker`).
    ///
    /// Classifies `RiskLevel::High` (protected) vs `RiskLevel::Medium`/`Low` (stale)
    /// worktrees — including global agent graveyard checkouts when `ctx.include_global_roots`
    /// is enabled — without running `estimate_dir_size_bounded`, `collect_orphaned_agent_branches`,
    /// or `ProcessCwdSnapshot`.
    pub async fn scan_worktree_context(
        &self,
        ctx: &ScanContext,
    ) -> Result<Vec<DiscoveredResource>> {
        self.scan_orphans_inner(ctx, false).await
    }

    async fn scan_orphans_inner(
        &self,
        ctx: &ScanContext,
        full: bool,
    ) -> Result<Vec<DiscoveredResource>> {
        let mut discovered = Vec::new();
        let mut seen_repos: HashSet<PathBuf> = HashSet::new();
        let mut seen_worktrees: HashSet<PathBuf> = HashSet::new();
        let mut seen_branches: HashSet<(PathBuf, String)> = HashSet::new();
        let mut repo_candidates: Vec<(PathBuf, String, ParsedWorktree)> = Vec::new();
        let active_worktrees = collect_active_worktree_roots(ctx);
        let proc_snap = std::sync::Arc::new(if full {
            ProcessCwdSnapshot::capture().ok()
        } else {
            None
        });

        // 1. Always inspect the explicit/current repository root if inside a git repo.
        if let Some(start_dir) = ctx.repo_root.as_ref()
            && let Some(top) = git_toplevel(start_dir)
        {
            let repo_root = git_common_repo_root(&top).unwrap_or(top);
            let canonical_repo = repo_root.canonicalize().unwrap_or(repo_root);
            if seen_repos.insert(canonical_repo.clone()) {
                collect_repo_worktree_candidates(
                    &canonical_repo,
                    full,
                    &active_worktrees,
                    &mut seen_worktrees,
                    &mut seen_branches,
                    &mut discovered,
                    &mut repo_candidates,
                )?;
            }
        }

        if ctx.include_global_roots {
            // 2. Fast workspace sibling discovery: only invoke `git` on repos that actually have
            // a non-empty `.git/worktrees/` directory (sub-millisecond stat scan).
            for repo_root in discover_repos_with_worktrees(ctx) {
                let canonical_repo = repo_root.canonicalize().unwrap_or(repo_root);
                if seen_repos.insert(canonical_repo.clone()) {
                    let _ = collect_repo_worktree_candidates(
                        &canonical_repo,
                        full,
                        &active_worktrees,
                        &mut seen_worktrees,
                        &mut seen_branches,
                        &mut discovered,
                        &mut repo_candidates,
                    );
                }
            }

            // 3. Global agent worktree graveyards (~/.codex/worktrees, ~/.claude/worktrees, etc.).
            for (agent_label, root_dir) in global_agent_worktree_roots() {
                let _ = self.scan_agent_graveyard_filtered(
                    agent_label,
                    &root_dir,
                    proc_snap.as_ref().as_ref(),
                    full,
                    &active_worktrees,
                    &mut seen_worktrees,
                    &mut discovered,
                    inspect_worktree_safety_with_base,
                );
            }
        }

        // Inspect surviving worktree candidates in parallel with bounded concurrency.
        let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_WORKTREE_PROBE_CONCURRENCY));
        let mut join_set = tokio::task::JoinSet::new();
        for (repo_root, primary_head, wt) in repo_candidates {
            let snap = std::sync::Arc::clone(&proc_snap);
            let permit_sem = std::sync::Arc::clone(&sem);
            join_set.spawn(async move {
                let Ok(_permit) = permit_sem.acquire_owned().await else {
                    return None;
                };
                tokio::task::spawn_blocking(move || {
                    inspect_repo_worktree_candidate(
                        &repo_root,
                        &primary_head,
                        wt,
                        snap.as_ref().as_ref(),
                        full,
                    )
                })
                .await
                .ok()
                .flatten()
            });
        }
        while let Some(res) = join_set.join_next().await {
            if let Ok(Some(item)) = res {
                discovered.push(item);
            }
        }

        Ok(discovered)
    }
}

impl Default for WorktreeProvider {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Default)]
struct ParsedWorktree {
    path: PathBuf,
    head: Option<String>,
    branch: Option<String>,
    bare: bool,
    detached: bool,
    prunable: bool,
    locked: bool,
}

#[derive(Debug, Default)]
struct WorktreeGitSafety {
    dirty: bool,
    ahead: u64,
    detached: bool,
    has_upstream: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SnapWorktree {
    path: String,
    branch: Option<String>,
    head: Option<String>,
    detached: bool,
    prunable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WorktreeSnapshotPayload {
    repo_root: String,
    worktrees: Vec<SnapWorktree>,
}

#[async_trait]
impl ResourceProvider for WorktreeProvider {
    fn id(&self) -> &'static str {
        "worktree"
    }

    async fn scan_orphans(&self, ctx: &ScanContext) -> Result<Vec<DiscoveredResource>> {
        self.scan_orphans_inner(ctx, true).await
    }

    async fn snapshot(&self, scope: &Scope, intent: &CommandIntent) -> Result<Option<Snapshot>> {
        if !matches!(intent, CommandIntent::WorktreeOp) {
            return Ok(None);
        }

        let start_dir = scope
            .worktree_path
            .as_deref()
            .or(scope.repo_root.as_deref())
            .or_else(|| (!scope.cwd.as_os_str().is_empty()).then_some(scope.cwd.as_path()));
        let Some(start) = start_dir else {
            return Ok(None);
        };
        if !start.is_dir() {
            return Ok(None);
        }
        let Some(top) = git_toplevel(start) else {
            return Ok(None);
        };
        let repo_root = git_common_repo_root(&top).unwrap_or(top);
        let canonical_repo = repo_root.canonicalize().unwrap_or(repo_root);

        let out = git_cmd(&canonical_repo, &["worktree", "list", "--porcelain"])?;
        if !out.status.success() {
            return Ok(None);
        }

        let worktrees: Vec<SnapWorktree> = parse_porcelain(&String::from_utf8_lossy(&out.stdout))
            .into_iter()
            .filter(|w| !w.bare)
            .map(|w| {
                let canon = w.path.canonicalize().unwrap_or(w.path);
                SnapWorktree {
                    path: canon.to_string_lossy().into_owned(),
                    branch: w.branch,
                    head: w.head,
                    detached: w.detached,
                    prunable: w.prunable,
                }
            })
            .collect();

        let payload = serde_json::to_value(WorktreeSnapshotPayload {
            repo_root: canonical_repo.to_string_lossy().into_owned(),
            worktrees,
        })?;

        Ok(Some(Snapshot {
            provider: self.id().into(),
            captured_at: now_unix_secs(),
            scope: scope.clone(),
            payload,
        }))
    }

    async fn diff(&self, before: &Snapshot, after: &Snapshot) -> Result<Vec<DiscoveredResource>> {
        let before_payload: WorktreeSnapshotPayload =
            serde_json::from_value(before.payload.clone())?;
        let after_payload: WorktreeSnapshotPayload = serde_json::from_value(after.payload.clone())?;

        let before_paths: HashSet<String> = before_payload
            .worktrees
            .into_iter()
            .map(|w| w.path)
            .collect();

        let session_id = if after.scope.session_id.is_empty() {
            None
        } else {
            Some(after.scope.session_id.clone())
        };

        let mut discovered = Vec::new();
        for wt in after_payload.worktrees {
            if before_paths.contains(&wt.path) {
                continue;
            }
            let wt_path = PathBuf::from(&wt.path);
            let safety = if wt_path.exists() {
                inspect_worktree_safety_with_base(&wt_path, None).unwrap_or_default()
            } else {
                WorktreeGitSafety::default()
            };
            let risk_level = if safety.dirty || safety.ahead > 0 {
                RiskLevel::High
            } else {
                RiskLevel::Medium
            };
            let disk_bytes = if wt_path.exists() {
                estimate_dir_size_bounded(&wt_path, 50_000)
            } else {
                0
            };

            discovered.push(DiscoveredResource {
                provider: self.id().into(),
                kind: ResourceKind::Worktree,
                target_key: wt.path.clone(),
                display_name: format_wt_display(&wt_path, wt.branch.as_deref()),
                trigger_cmd: None,
                confidence: Confidence::High,
                risk_level,
                attribution: Attribution::HookDiff,
                session_id: session_id.clone(),
                memory_bytes: 0,
                disk_bytes,
                reason: "git worktree created during session".into(),
                rollback_recipe: serde_json::json!({
                    "repo_root": after_payload.repo_root,
                    "worktree_path": wt.path,
                    "branch": wt.branch,
                    "prunable": wt.prunable || !wt_path.exists(),
                    "dirty": safety.dirty,
                    "ahead": safety.ahead,
                }),
            });
        }

        Ok(discovered)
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
                action: CleanupAction::WorktreeRemove,
                trash_path: None,
                undo_recipe: None,
                status: ReceiptStatus::DryRun,
                error_message: None,
                executed_at: now_unix_secs(),
            });
        }

        if res.rollback_recipe.get("entity").and_then(|v| v.as_str()) == Some("git_branch") {
            return cleanup_git_branch(&receipt_id, res, mode);
        }

        let wt_path = res
            .rollback_recipe
            .get("worktree_path")
            .and_then(|v| v.as_str())
            .map(PathBuf::from)
            .ok_or_else(|| anyhow::anyhow!("worktree rollback_recipe missing `worktree_path`"))?;

        // Case 0: Empty leftover shell directory inside a global agent worktree root.
        if res
            .rollback_recipe
            .get("empty_dir")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
        {
            if !wt_path.exists() {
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
            }
            if !is_empty_agent_shell(&wt_path) && mode != CleanupMode::Force {
                return Ok(CleanupReceipt {
                    id: receipt_id,
                    resource_id: res.id.clone(),
                    action: CleanupAction::Trash,
                    trash_path: None,
                    undo_recipe: None,
                    status: ReceiptStatus::Failed,
                    error_message: Some(format!(
                        "directory {} is no longer empty; refusing removal without --force",
                        wt_path.display()
                    )),
                    executed_at: now_unix_secs(),
                });
            }
            let trash_dir = ctx.trash.quarantine_path(
                &receipt_id,
                &res.id,
                &wt_path,
                res.rollback_recipe.clone(),
            )?;
            return Ok(CleanupReceipt {
                id: receipt_id,
                resource_id: res.id.clone(),
                action: CleanupAction::Trash,
                trash_path: Some(trash_dir),
                undo_recipe: Some(serde_json::json!({
                    "kind": "path",
                    "original_path": wt_path,
                })),
                status: ReceiptStatus::Success,
                error_message: None,
                executed_at: now_unix_secs(),
            });
        }

        // Case 0b: Non-empty non-.git orphan subdirectory inside a global agent worktree root.
        if res
            .rollback_recipe
            .get("no_git")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
        {
            if !wt_path.exists() {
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
            }
            let trash_dir = ctx.trash.quarantine_path(
                &receipt_id,
                &res.id,
                &wt_path,
                res.rollback_recipe.clone(),
            )?;
            return Ok(CleanupReceipt {
                id: receipt_id,
                resource_id: res.id.clone(),
                action: CleanupAction::Trash,
                trash_path: Some(trash_dir),
                undo_recipe: Some(serde_json::json!({
                    "kind": "path",
                    "original_path": wt_path,
                })),
                status: ReceiptStatus::Success,
                error_message: None,
                executed_at: now_unix_secs(),
            });
        }

        let repo_root = res
            .rollback_recipe
            .get("repo_root")
            .and_then(|v| v.as_str())
            .map(PathBuf::from);
        let prunable = res
            .rollback_recipe
            .get("prunable")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        // Case 1: Prunable or missing directory -> `git worktree prune`.
        if prunable || !wt_path.exists() {
            if let Some(ref repo) = repo_root {
                let out = git_cmd(repo, &["worktree", "prune"])?;
                let (status, err) = if out.status.success() {
                    (ReceiptStatus::Success, None)
                } else {
                    (
                        ReceiptStatus::Failed,
                        Some(String::from_utf8_lossy(&out.stderr).trim().to_string()),
                    )
                };
                return Ok(CleanupReceipt {
                    id: receipt_id,
                    resource_id: res.id.clone(),
                    action: CleanupAction::WorktreeRemove,
                    trash_path: None,
                    undo_recipe: None,
                    status,
                    error_message: err,
                    executed_at: now_unix_secs(),
                });
            }
            return Ok(CleanupReceipt {
                id: receipt_id,
                resource_id: res.id.clone(),
                action: CleanupAction::WorktreeRemove,
                trash_path: None,
                undo_recipe: None,
                status: ReceiptStatus::Success,
                error_message: None,
                executed_at: now_unix_secs(),
            });
        }

        // Case 2: Re-run live Git Safety Gate right before removal.
        let probe_failed = res
            .rollback_recipe
            .get("probe_failed")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if probe_failed && mode != CleanupMode::Force {
            return Ok(CleanupReceipt {
                id: receipt_id,
                resource_id: res.id.clone(),
                action: CleanupAction::WorktreeRemove,
                trash_path: None,
                undo_recipe: None,
                status: ReceiptStatus::Failed,
                error_message: Some(
                    "Worktree safety probe failed during scan; refusing cleanup without --force"
                        .into(),
                ),
                executed_at: now_unix_secs(),
            });
        }

        if mode != CleanupMode::Force {
            let primary_base = repo_root.as_deref().and_then(git_primary_branch_or_head);
            let safety = match inspect_worktree_safety_with_base(&wt_path, primary_base.as_deref())
            {
                Ok(safety) => safety,
                Err(err) => {
                    return Ok(CleanupReceipt {
                        id: receipt_id,
                        resource_id: res.id.clone(),
                        action: CleanupAction::WorktreeRemove,
                        trash_path: None,
                        undo_recipe: None,
                        status: ReceiptStatus::Failed,
                        error_message: Some(format!(
                            "git safety gate failed probing {}: {err}; pass --force to override",
                            wt_path.display()
                        )),
                        executed_at: now_unix_secs(),
                    });
                }
            };
            let recipe_locked = res
                .rollback_recipe
                .get("locked")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let live_locked = match check_worktree_locked(repo_root.as_deref(), &wt_path) {
                Ok(locked) => locked,
                Err(err) => {
                    return Ok(CleanupReceipt {
                        id: receipt_id,
                        resource_id: res.id.clone(),
                        action: CleanupAction::WorktreeRemove,
                        trash_path: None,
                        undo_recipe: None,
                        status: ReceiptStatus::Failed,
                        error_message: Some(format!(
                            "git safety gate failed checking worktree lock for {}: {err}; pass --force to override",
                            wt_path.display()
                        )),
                        executed_at: now_unix_secs(),
                    });
                }
            };
            let locked = recipe_locked || live_locked;
            if safety.dirty || safety.ahead > 0 || locked {
                return Ok(CleanupReceipt {
                    id: receipt_id,
                    resource_id: res.id.clone(),
                    action: CleanupAction::WorktreeRemove,
                    trash_path: None,
                    undo_recipe: None,
                    status: ReceiptStatus::Failed,
                    error_message: Some(format!(
                        "git safety gate refused removal of {}: dirty={}, ahead={}, locked={}; pass --force to override",
                        wt_path.display(),
                        safety.dirty,
                        safety.ahead,
                        locked
                    )),
                    executed_at: now_unix_secs(),
                });
            }

            let live_agents = crate::process::find_live_coding_agents_under_dir(&wt_path);
            if !live_agents.is_empty() {
                let summary = live_agents
                    .iter()
                    .map(|p| format!("{} (pid {})", p.name, p.pid))
                    .collect::<Vec<_>>()
                    .join(", ");
                return Ok(CleanupReceipt {
                    id: receipt_id,
                    resource_id: res.id.clone(),
                    action: CleanupAction::WorktreeRemove,
                    trash_path: None,
                    undo_recipe: None,
                    status: ReceiptStatus::Failed,
                    error_message: Some(format!(
                        "active coding agent running inside {}: {summary}; pass --force to override",
                        wt_path.display()
                    )),
                    executed_at: now_unix_secs(),
                });
            }
        }

        // Terminate any live processes currently anchored inside the worktree.
        if let Ok(linked) = find_processes_under_dir(&wt_path) {
            for proc_ in linked {
                let _ = terminate_process(proc_.pid, Some(proc_.start_time), 2_000).await;
            }
        }

        // If standalone checkout inside a global agent graveyard (no parent repo_root), soft-trash directly.
        let Some(repo_root) = repo_root else {
            let trash_dir = ctx.trash.quarantine_path(
                &receipt_id,
                &res.id,
                &wt_path,
                res.rollback_recipe.clone(),
            )?;
            return Ok(CleanupReceipt {
                id: receipt_id,
                resource_id: res.id.clone(),
                action: CleanupAction::Trash,
                trash_path: Some(trash_dir),
                undo_recipe: Some(serde_json::json!({
                    "kind": "path",
                    "original_path": wt_path,
                })),
                status: ReceiptStatus::Success,
                error_message: None,
                executed_at: now_unix_secs(),
            });
        };

        // Create a git bundle backup inside ~/.zeroside/trash/<receipt_id>/backup.bundle.
        let mut trash_path = None;
        let mut undo_recipe = None;
        if let Ok((entry_dir, bundle_path)) = ctx.trash.prepare_git_bundle(
            &receipt_id,
            &res.id,
            &wt_path,
            res.rollback_recipe.clone(),
        ) {
            let bundle_str = bundle_path.to_string_lossy().into_owned();
            if let Ok(out) = git_cmd_with_timeout(
                &wt_path,
                &["bundle", "create", &bundle_str, "HEAD"],
                GIT_MUTATION_TIMEOUT,
            ) && out.status.success()
            {
                trash_path = Some(entry_dir);
                undo_recipe = Some(serde_json::json!({
                    "kind": "git_bundle",
                    "bundle_path": bundle_path,
                    "original_path": wt_path,
                    "repo_root": repo_root,
                }));
            }
        }

        let wt_str = wt_path.to_string_lossy().into_owned();
        let remove_args: Vec<&str> = if mode == CleanupMode::Force {
            vec!["worktree", "remove", "--force", &wt_str]
        } else {
            vec!["worktree", "remove", &wt_str]
        };

        let out = git_cmd_with_timeout(&repo_root, &remove_args, GIT_MUTATION_TIMEOUT)?;
        let (status, err) = if out.status.success() {
            (ReceiptStatus::Success, None)
        } else {
            (
                ReceiptStatus::Failed,
                Some(String::from_utf8_lossy(&out.stderr).trim().to_string()),
            )
        };

        Ok(CleanupReceipt {
            id: receipt_id,
            resource_id: res.id.clone(),
            action: CleanupAction::WorktreeRemove,
            trash_path,
            undo_recipe,
            status,
            error_message: err,
            executed_at: now_unix_secs(),
        })
    }
}

/// Fast Phase-1 worktree collector: records missing/prunable entries immediately, discovers
/// orphaned `agent/*` local branches, and filters out active non-agent user feature worktrees
/// before expensive `git status` runs in parallel.
fn collect_repo_worktree_candidates(
    repo_root: &Path,
    include_branches: bool,
    active_worktrees: &[PathBuf],
    seen_worktrees: &mut HashSet<PathBuf>,
    seen_branches: &mut HashSet<(PathBuf, String)>,
    discovered: &mut Vec<DiscoveredResource>,
    candidates: &mut Vec<(PathBuf, String, ParsedWorktree)>,
) -> Result<()> {
    let output = git_cmd(repo_root, &["worktree", "list", "--porcelain"])?;
    if !output.status.success() {
        return Ok(());
    }

    let worktrees = parse_porcelain(&String::from_utf8_lossy(&output.stdout));
    if worktrees.is_empty() {
        return Ok(());
    }

    let primary_head = worktrees[0]
        .branch
        .as_deref()
        .or(worktrees[0].head.as_deref())
        .unwrap_or("HEAD")
        .to_string();

    if include_branches {
        let mut checked_out_branches: HashSet<String> = HashSet::new();
        for wt in &worktrees {
            if let Some(ref b) = wt.branch {
                let short = b.strip_prefix("refs/heads/").unwrap_or(b);
                checked_out_branches.insert(short.to_string());
            }
        }

        collect_orphaned_agent_branches(
            repo_root,
            &primary_head,
            &checked_out_branches,
            seen_branches,
            discovered,
        );
    }

    if worktrees.len() <= 1 {
        return Ok(());
    }

    for wt in worktrees.into_iter().skip(1) {
        if wt.bare {
            continue;
        }
        let canonical_wt = wt.path.canonicalize().unwrap_or_else(|_| wt.path.clone());
        if !seen_worktrees.insert(canonical_wt.clone()) {
            continue;
        }
        if is_worktree_in_active_use(&canonical_wt, active_worktrees) {
            continue;
        }

        let missing = !wt.path.exists();
        if missing || wt.prunable {
            discovered.push(DiscoveredResource {
                provider: "worktree".into(),
                kind: ResourceKind::Worktree,
                target_key: wt.path.to_string_lossy().into_owned(),
                display_name: format_wt_display(&wt.path, wt.branch.as_deref()),
                trigger_cmd: None,
                confidence: Confidence::High,
                risk_level: RiskLevel::Low,
                attribution: Attribution::Heuristic,
                session_id: None,
                memory_bytes: 0,
                disk_bytes: 0,
                reason: "prunable or missing git worktree directory".into(),
                rollback_recipe: serde_json::json!({
                    "repo_root": repo_root,
                    "worktree_path": wt.path,
                    "branch": wt.branch,
                    "prunable": true,
                }),
            });
            continue;
        }

        let wt_ref = wt
            .head
            .as_deref()
            .or(wt.branch.as_deref())
            .unwrap_or("HEAD");
        let merged = is_ancestor(repo_root, wt_ref, &primary_head);
        let agent_named = is_agent_branch_or_path(&wt.path, wt.branch.as_deref());
        if !merged && !agent_named && !wt.detached && !wt.locked {
            continue;
        }

        candidates.push((repo_root.to_path_buf(), primary_head.clone(), wt));
    }

    Ok(())
}

fn collect_orphaned_agent_branches(
    repo_root: &Path,
    primary_head: &str,
    checked_out_branches: &HashSet<String>,
    seen_branches: &mut HashSet<(PathBuf, String)>,
    discovered: &mut Vec<DiscoveredResource>,
) {
    let Ok(out) = git_cmd(
        repo_root,
        &[
            "for-each-ref",
            "--format=%(refname:short)%09%(objectname)",
            "refs/heads/agent/",
        ],
    ) else {
        return;
    };
    if !out.status.success() {
        return;
    }

    let primary_short = primary_head
        .strip_prefix("refs/heads/")
        .unwrap_or(primary_head);
    let stdout = String::from_utf8_lossy(&out.stdout);
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.splitn(2, '\t');
        let Some(branch) = parts.next().filter(|s| !s.is_empty()) else {
            continue;
        };
        let sha = parts.next().unwrap_or("");
        if branch == primary_short || checked_out_branches.contains(branch) {
            continue;
        }
        if !seen_branches.insert((repo_root.to_path_buf(), branch.to_string())) {
            continue;
        }

        let full_ref = format!("refs/heads/{branch}");
        let merged = is_ancestor(repo_root, &full_ref, primary_head);
        let (risk_level, reason) = if merged {
            (
                RiskLevel::Medium,
                format!("orphaned merged branch `{branch}` (not checked out in any worktree)"),
            )
        } else {
            (
                RiskLevel::High,
                format!("orphaned unmerged branch `{branch}` protected by git safety gate"),
            )
        };

        discovered.push(DiscoveredResource {
            provider: "worktree".into(),
            kind: ResourceKind::GitBranch,
            target_key: format!("branch:{}:{branch}", repo_root.display()),
            display_name: branch.to_string(),
            trigger_cmd: None,
            confidence: Confidence::High,
            risk_level,
            attribution: Attribution::Heuristic,
            session_id: None,
            memory_bytes: 0,
            disk_bytes: 0,
            reason,
            rollback_recipe: serde_json::json!({
                "entity": "git_branch",
                "repo_root": repo_root,
                "branch": branch,
                "head": sha,
                "merged": merged,
            }),
        });
    }
}

fn cleanup_git_branch(
    receipt_id: &str,
    res: &ResourceRecord,
    mode: CleanupMode,
) -> Result<CleanupReceipt> {
    let repo_root = res
        .rollback_recipe
        .get("repo_root")
        .and_then(|v| v.as_str())
        .map(PathBuf::from)
        .ok_or_else(|| anyhow::anyhow!("git_branch rollback_recipe missing `repo_root`"))?;
    let branch = res
        .rollback_recipe
        .get("branch")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow::anyhow!("git_branch rollback_recipe missing `branch`"))?;

    if !repo_root.is_dir() {
        return Ok(CleanupReceipt {
            id: receipt_id.to_string(),
            resource_id: res.id.clone(),
            action: CleanupAction::WorktreeRemove,
            trash_path: None,
            undo_recipe: None,
            status: ReceiptStatus::Success,
            error_message: None,
            executed_at: now_unix_secs(),
        });
    }

    let full_ref = format!("refs/heads/{branch}");
    let exists = git_cmd(&repo_root, &["show-ref", "--verify", "--quiet", &full_ref])
        .map(|o| o.status.success())
        .unwrap_or(false);
    if !exists {
        return Ok(CleanupReceipt {
            id: receipt_id.to_string(),
            resource_id: res.id.clone(),
            action: CleanupAction::WorktreeRemove,
            trash_path: None,
            undo_recipe: None,
            status: ReceiptStatus::Success,
            error_message: None,
            executed_at: now_unix_secs(),
        });
    }

    if let Ok(out) = git_cmd(&repo_root, &["worktree", "list", "--porcelain"])
        && out.status.success()
    {
        let checked_out = parse_porcelain(&String::from_utf8_lossy(&out.stdout))
            .into_iter()
            .any(|wt| {
                wt.branch
                    .as_deref()
                    .map(|b| b.strip_prefix("refs/heads/").unwrap_or(b))
                    == Some(branch)
            });
        if checked_out {
            return Ok(CleanupReceipt {
                id: receipt_id.to_string(),
                resource_id: res.id.clone(),
                action: CleanupAction::WorktreeRemove,
                trash_path: None,
                undo_recipe: None,
                status: ReceiptStatus::Failed,
                error_message: Some(format!(
                    "refusing to delete branch `{branch}`: currently checked out in a worktree"
                )),
                executed_at: now_unix_secs(),
            });
        }
    }

    let primary_head = git_primary_branch_or_head(&repo_root).unwrap_or_else(|| "HEAD".into());
    let merged = is_ancestor(&repo_root, &full_ref, &primary_head);
    if !merged && mode != CleanupMode::Force {
        return Ok(CleanupReceipt {
            id: receipt_id.to_string(),
            resource_id: res.id.clone(),
            action: CleanupAction::WorktreeRemove,
            trash_path: None,
            undo_recipe: None,
            status: ReceiptStatus::Failed,
            error_message: Some(format!(
                "git safety gate refused deletion of unmerged branch `{branch}`; pass --force to override"
            )),
            executed_at: now_unix_secs(),
        });
    }

    let flag = if mode == CleanupMode::Force {
        "-D"
    } else {
        "-d"
    };
    let out = git_cmd(&repo_root, &["branch", flag, branch])?;
    let (status, error_message) = if out.status.success() {
        (ReceiptStatus::Success, None)
    } else {
        (
            ReceiptStatus::Failed,
            Some(String::from_utf8_lossy(&out.stderr).trim().to_string()),
        )
    };

    Ok(CleanupReceipt {
        id: receipt_id.to_string(),
        resource_id: res.id.clone(),
        action: CleanupAction::WorktreeRemove,
        trash_path: None,
        undo_recipe: None,
        status,
        error_message,
        executed_at: now_unix_secs(),
    })
}

fn inspect_repo_worktree_candidate(
    repo_root: &Path,
    primary_head: &str,
    wt: ParsedWorktree,
    proc_snap: Option<&ProcessCwdSnapshot>,
    compute_disk_size: bool,
) -> Option<DiscoveredResource> {
    inspect_repo_worktree_candidate_with_probe(
        repo_root,
        primary_head,
        wt,
        proc_snap,
        compute_disk_size,
        inspect_worktree_safety_with_base,
    )
}

fn inspect_repo_worktree_candidate_with_probe<F>(
    repo_root: &Path,
    primary_head: &str,
    wt: ParsedWorktree,
    proc_snap: Option<&ProcessCwdSnapshot>,
    compute_disk_size: bool,
    safety_probe: F,
) -> Option<DiscoveredResource>
where
    F: Fn(&Path, Option<&str>) -> Result<WorktreeGitSafety>,
{
    let canonical_wt = wt.path.canonicalize().unwrap_or_else(|_| wt.path.clone());
    let wt_ref = wt
        .head
        .as_deref()
        .or(wt.branch.as_deref())
        .unwrap_or("HEAD");
    let merged = is_ancestor(repo_root, wt_ref, primary_head);
    let agent_named = is_agent_branch_or_path(&wt.path, wt.branch.as_deref());
    let linked = proc_snap.map(|s| s.under_dir(&wt.path)).unwrap_or_default();
    let linked_mem: u64 = linked.iter().map(|p| p.memory_bytes).sum();
    let linked_pids: Vec<serde_json::Value> = linked
        .iter()
        .map(|p| serde_json::json!({ "pid": p.pid, "start_time": p.start_time, "name": p.name }))
        .collect();

    let safety = match safety_probe(&wt.path, Some(primary_head)) {
        Ok(safety) => safety,
        Err(err) => {
            tracing::warn!(
                worktree = %canonical_wt.display(),
                error = %err,
                "git safety probe failed; failing closed as protected worktree"
            );
            let mut reason = format!("worktree protected by git safety gate (probe failed: {err})");
            if !linked.is_empty() {
                reason.push_str(&format!("; {} linked process(es)", linked.len()));
            }
            let disk_bytes = if compute_disk_size {
                estimate_dir_size_bounded(&wt.path, 50_000)
            } else {
                0
            };
            return Some(DiscoveredResource {
                provider: "worktree".into(),
                kind: ResourceKind::Worktree,
                target_key: canonical_wt.to_string_lossy().into_owned(),
                display_name: format_wt_display(&wt.path, wt.branch.as_deref()),
                trigger_cmd: None,
                confidence: Confidence::Heuristic,
                risk_level: RiskLevel::High,
                attribution: Attribution::Heuristic,
                session_id: None,
                memory_bytes: linked_mem,
                disk_bytes,
                reason,
                rollback_recipe: serde_json::json!({
                    "repo_root": repo_root,
                    "worktree_path": canonical_wt,
                    "branch": wt.branch,
                    "prunable": false,
                    "locked": wt.locked,
                    "probe_failed": true,
                    "merged": merged,
                    "linked_processes": linked_pids,
                }),
            });
        }
    };

    let (confidence, risk_level, mut reason) =
        if !safety.dirty && safety.ahead == 0 && !wt.locked && merged {
            (
                Confidence::High,
                RiskLevel::Medium,
                "clean worktree already merged into primary branch".to_string(),
            )
        } else if wt.locked || agent_named || wt.detached || safety.detached {
            if safety.dirty || safety.ahead > 0 || wt.locked {
                let mut flags = Vec::new();
                if safety.dirty {
                    flags.push("uncommitted changes");
                }
                if safety.ahead > 0 {
                    flags.push("unpushed commits");
                }
                if wt.locked {
                    flags.push("locked");
                }
                (
                    Confidence::Heuristic,
                    RiskLevel::High,
                    format!(
                        "worktree protected by git safety gate ({})",
                        flags.join(", ")
                    ),
                )
            } else {
                (
                    Confidence::Heuristic,
                    RiskLevel::Medium,
                    "clean agent/detached worktree".to_string(),
                )
            }
        } else {
            return None;
        };

    if !linked.is_empty() {
        reason.push_str(&format!("; {} linked process(es)", linked.len()));
    }

    let disk_bytes = if compute_disk_size {
        estimate_dir_size_bounded(&wt.path, 50_000)
    } else {
        0
    };
    Some(DiscoveredResource {
        provider: "worktree".into(),
        kind: ResourceKind::Worktree,
        target_key: canonical_wt.to_string_lossy().into_owned(),
        display_name: format_wt_display(&wt.path, wt.branch.as_deref()),
        trigger_cmd: None,
        confidence,
        risk_level,
        attribution: Attribution::Heuristic,
        session_id: None,
        memory_bytes: linked_mem,
        disk_bytes,
        reason,
        rollback_recipe: serde_json::json!({
            "repo_root": repo_root,
            "worktree_path": canonical_wt,
            "branch": wt.branch,
            "prunable": false,
            "locked": wt.locked,
            "dirty": safety.dirty,
            "ahead": safety.ahead,
            "merged": merged,
            "linked_processes": linked_pids,
        }),
    })
}

impl WorktreeProvider {
    /// Scans global agent worktree directories (e.g. `~/.codex/worktrees`, `~/.t3/worktrees`)
    /// for empty leftover shells, unlinked/stale nested checkouts, and non-`.git` orphan subdirs.
    #[cfg(test)]
    fn scan_agent_graveyard(
        &self,
        agent_label: &str,
        root_dir: &Path,
        proc_snap: Option<&ProcessCwdSnapshot>,
        seen_worktrees: &mut HashSet<PathBuf>,
        discovered: &mut Vec<DiscoveredResource>,
    ) -> Result<()> {
        self.scan_agent_graveyard_with_options(
            agent_label,
            root_dir,
            proc_snap,
            true,
            seen_worktrees,
            discovered,
            inspect_worktree_safety_with_base,
        )
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    fn scan_agent_graveyard_with_options<F>(
        &self,
        agent_label: &str,
        root_dir: &Path,
        proc_snap: Option<&ProcessCwdSnapshot>,
        compute_disk_size: bool,
        seen_worktrees: &mut HashSet<PathBuf>,
        discovered: &mut Vec<DiscoveredResource>,
        safety_probe: F,
    ) -> Result<()>
    where
        F: Fn(&Path, Option<&str>) -> Result<WorktreeGitSafety>,
    {
        self.scan_agent_graveyard_filtered(
            agent_label,
            root_dir,
            proc_snap,
            compute_disk_size,
            &[],
            seen_worktrees,
            discovered,
            safety_probe,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_agent_graveyard_filtered<F>(
        &self,
        agent_label: &str,
        root_dir: &Path,
        proc_snap: Option<&ProcessCwdSnapshot>,
        compute_disk_size: bool,
        active_worktrees: &[PathBuf],
        seen_worktrees: &mut HashSet<PathBuf>,
        discovered: &mut Vec<DiscoveredResource>,
        safety_probe: F,
    ) -> Result<()>
    where
        F: Fn(&Path, Option<&str>) -> Result<WorktreeGitSafety>,
    {
        if !root_dir.is_dir() {
            return Ok(());
        }

        let entries = std::fs::read_dir(root_dir)?;
        for entry in entries.flatten() {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() || !ft.is_dir() {
                continue;
            }
            let path = entry.path();
            let canonical = path.canonicalize().unwrap_or_else(|_| path.clone());
            if seen_worktrees.contains(&canonical) {
                continue;
            }

            // Case A: Empty leftover directory shell (or only marker files like `.codex-worktree-name`).
            if is_empty_agent_shell(&canonical) {
                seen_worktrees.insert(canonical.clone());
                if is_worktree_in_active_use(&canonical, active_worktrees) {
                    continue;
                }
                let name = canonical
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_else(|| canonical.display().to_string());
                discovered.push(DiscoveredResource {
                    provider: self.id().into(),
                    kind: ResourceKind::Worktree,
                    target_key: canonical.to_string_lossy().into_owned(),
                    display_name: format!("{agent_label}/{name} [empty]"),
                    trigger_cmd: None,
                    confidence: Confidence::High,
                    risk_level: RiskLevel::Low,
                    attribution: Attribution::Heuristic,
                    session_id: None,
                    memory_bytes: 0,
                    disk_bytes: 0,
                    reason: format!("empty leftover {agent_label} worktree directory"),
                    rollback_recipe: serde_json::json!({
                        "worktree_path": canonical,
                        "empty_dir": true,
                        "agent": agent_label,
                    }),
                });
                continue;
            }

            // Case B: Direct git checkout, 1-level nested repo checkout (e.g. `~/.codex/worktrees/<id>/<repo>`),
            // or non-empty non-`.git` orphan subdirectory (e.g. `~/.codex/worktrees/<name>/<subdir>`).
            let mut checkouts = Vec::new();
            let mut non_git_orphans = Vec::new();
            if canonical.join(".git").exists() {
                checkouts.push(canonical.clone());
            } else if let Ok(sub) = std::fs::read_dir(&canonical) {
                for child in sub.flatten() {
                    let Ok(child_ft) = child.file_type() else {
                        continue;
                    };
                    if child_ft.is_symlink() || !child_ft.is_dir() {
                        continue;
                    }
                    let cp = child.path();
                    if cp.join(".git").exists() {
                        checkouts.push(cp.canonicalize().unwrap_or(cp));
                    } else if !is_empty_agent_shell(&cp) {
                        non_git_orphans.push(cp.canonicalize().unwrap_or(cp));
                    }
                }
                if checkouts.is_empty() && non_git_orphans.is_empty() {
                    non_git_orphans.push(canonical.clone());
                }
            }

            for checkout in checkouts {
                if !seen_worktrees.insert(checkout.clone()) {
                    continue;
                }
                if is_worktree_in_active_use(&checkout, active_worktrees) {
                    continue;
                }
                let branch = git_current_branch(&checkout);
                let parent_repo = git_common_repo_root(&checkout);
                let parent_primary = parent_repo.as_deref().and_then(git_primary_branch_or_head);
                let locked = is_worktree_locked(parent_repo.as_deref(), &checkout);
                let linked = proc_snap
                    .map(|s| s.under_dir(&checkout))
                    .unwrap_or_default();
                let linked_mem: u64 = linked.iter().map(|p| p.memory_bytes).sum();
                let disk_bytes = if compute_disk_size {
                    estimate_dir_size_bounded(&checkout, 50_000)
                } else {
                    0
                };

                let (risk_level, mut reason, rollback_recipe) = match safety_probe(
                    &checkout,
                    parent_primary.as_deref(),
                ) {
                    Ok(safety) => {
                        let (risk_level, reason) = if safety.dirty || safety.ahead > 0 || locked {
                            let mut flags = Vec::new();
                            if safety.dirty {
                                flags.push("uncommitted changes");
                            }
                            if safety.ahead > 0 {
                                flags.push("unpushed commits");
                            }
                            if locked {
                                flags.push("locked");
                            }
                            (
                                RiskLevel::High,
                                format!(
                                    "leftover {agent_label} worktree protected by git safety gate ({})",
                                    flags.join(", ")
                                ),
                            )
                        } else {
                            (
                                RiskLevel::Medium,
                                format!("clean leftover {agent_label} worktree checkout"),
                            )
                        };
                        let recipe = serde_json::json!({
                            "repo_root": parent_repo,
                            "worktree_path": checkout,
                            "branch": branch,
                            "prunable": false,
                            "locked": locked,
                            "dirty": safety.dirty,
                            "ahead": safety.ahead,
                            "agent": agent_label,
                        });
                        (risk_level, reason, recipe)
                    }
                    Err(err) => {
                        tracing::warn!(
                            worktree = %checkout.display(),
                            error = %err,
                            "git safety probe failed in agent graveyard; failing closed as protected worktree"
                        );
                        let recipe = serde_json::json!({
                            "repo_root": parent_repo,
                            "worktree_path": checkout,
                            "branch": branch,
                            "prunable": false,
                            "locked": locked,
                            "probe_failed": true,
                            "agent": agent_label,
                        });
                        (
                            RiskLevel::High,
                            format!(
                                "leftover {agent_label} worktree protected by git safety gate (probe failed: {err})"
                            ),
                            recipe,
                        )
                    }
                };

                if !linked.is_empty() {
                    reason.push_str(&format!("; {} linked process(es)", linked.len()));
                }

                let rel = checkout
                    .strip_prefix(root_dir)
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|_| checkout.display().to_string());
                let display_name = match branch.as_deref() {
                    Some(b) => format!("{agent_label}/{rel} [{b}]"),
                    None => format!("{agent_label}/{rel} [detached]"),
                };

                discovered.push(DiscoveredResource {
                    provider: self.id().into(),
                    kind: ResourceKind::Worktree,
                    target_key: checkout.to_string_lossy().into_owned(),
                    display_name,
                    trigger_cmd: None,
                    confidence: Confidence::Heuristic,
                    risk_level,
                    attribution: Attribution::Heuristic,
                    session_id: None,
                    memory_bytes: linked_mem,
                    disk_bytes,
                    reason,
                    rollback_recipe,
                });
            }

            for orphan_dir in non_git_orphans {
                if !seen_worktrees.insert(orphan_dir.clone()) {
                    continue;
                }
                if is_worktree_in_active_use(&orphan_dir, active_worktrees) {
                    continue;
                }
                let linked = proc_snap
                    .map(|s| s.under_dir(&orphan_dir))
                    .unwrap_or_default();
                let linked_mem: u64 = linked.iter().map(|p| p.memory_bytes).sum();
                let disk_bytes = if compute_disk_size {
                    estimate_dir_size_bounded(&orphan_dir, 50_000)
                } else {
                    0
                };
                let rel = orphan_dir
                    .strip_prefix(root_dir)
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|_| orphan_dir.display().to_string());
                let mut reason =
                    format!("non-empty leftover {agent_label} worktree directory without .git");
                if !linked.is_empty() {
                    reason.push_str(&format!("; {} linked process(es)", linked.len()));
                }
                discovered.push(DiscoveredResource {
                    provider: self.id().into(),
                    kind: ResourceKind::Worktree,
                    target_key: orphan_dir.to_string_lossy().into_owned(),
                    display_name: format!("{agent_label}/{rel} [no-git]"),
                    trigger_cmd: None,
                    confidence: Confidence::Heuristic,
                    risk_level: RiskLevel::Medium,
                    attribution: Attribution::Heuristic,
                    session_id: None,
                    memory_bytes: linked_mem,
                    disk_bytes,
                    reason,
                    rollback_recipe: serde_json::json!({
                        "worktree_path": orphan_dir,
                        "no_git": true,
                        "agent": agent_label,
                    }),
                });
            }
        }

        Ok(())
    }
}

fn global_agent_worktree_roots() -> Vec<(&'static str, PathBuf)> {
    let home = effective_home_dir();
    vec![
        ("codex", home.join(".codex").join("worktrees")),
        ("claude", home.join(".claude").join("worktrees")),
        ("t3", home.join(".t3").join("worktrees")),
        ("cursor", home.join(".cursor").join("worktrees")),
        ("opencode", home.join(".opencode").join("worktrees")),
    ]
}

fn discover_repos_with_worktrees(ctx: &ScanContext) -> Vec<PathBuf> {
    let mut parent_dirs: Vec<PathBuf> = ctx.workspace_dirs.clone();
    let home = effective_home_dir();

    if let Some(ref repo) = ctx.repo_root
        && let Some(top) = git_toplevel(repo)
        && let Some(parent) = top.parent()
        && parent != home.as_path()
        && parent != Path::new("/")
    {
        parent_dirs.push(parent.to_path_buf());
    }

    for name in [
        "Workspace",
        "workspace",
        "Projects",
        "projects",
        "Code",
        "code",
        "dev",
        "src",
    ] {
        let candidate = home.join(name);
        if candidate.is_dir() {
            parent_dirs.push(candidate);
        }
    }

    let mut seen_parents = HashSet::new();
    let mut repos = Vec::new();

    for dir in parent_dirs {
        let canonical = dir.canonicalize().unwrap_or(dir);
        if !seen_parents.insert(canonical.clone()) {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(&canonical) else {
            continue;
        };
        for entry in entries.flatten() {
            let repo_dir = entry.path();
            let wt_meta = repo_dir.join(".git").join("worktrees");
            if wt_meta.is_dir()
                && std::fs::read_dir(&wt_meta)
                    .ok()
                    .and_then(|mut d| d.next())
                    .is_some()
            {
                repos.push(repo_dir);
            }
        }
    }

    repos
}

fn is_empty_agent_shell(dir: &Path) -> bool {
    const IGNORED_MARKERS: &[&str] = &[".DS_Store", ".codex-worktree-name", ".keep"];
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if !IGNORED_MARKERS.contains(&name_str.as_ref()) {
            return false;
        }
    }
    true
}

fn git_cmd(cwd: &Path, args: &[&str]) -> Result<std::process::Output> {
    git_cmd_with_timeout(cwd, args, GIT_PROBE_TIMEOUT)
}

fn git_cmd_with_timeout(
    cwd: &Path,
    args: &[&str],
    timeout: Duration,
) -> Result<std::process::Output> {
    use std::io::Read;

    let mut child = Command::new("git")
        .args(args)
        .current_dir(cwd)
        .env(INTERNAL_ENV_KEY, "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    let mut child_stdout = child.stdout.take();
    let mut child_stderr = child.stderr.take();

    let mut stdout_buf = Vec::new();
    let mut stderr_buf = Vec::new();
    let mut exit_status: Option<std::process::ExitStatus> = None;
    let mut timed_out = false;

    std::thread::scope(|scope| {
        let out_handle = scope.spawn(|| {
            let mut buf = Vec::new();
            if let Some(ref mut r) = child_stdout {
                let _ = r.read_to_end(&mut buf);
            }
            buf
        });
        let err_handle = scope.spawn(|| {
            let mut buf = Vec::new();
            if let Some(ref mut r) = child_stderr {
                let _ = r.read_to_end(&mut buf);
            }
            buf
        });

        let deadline = Instant::now() + timeout;
        loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    exit_status = Some(status);
                    break;
                }
                Ok(None) => {
                    if Instant::now() >= deadline {
                        timed_out = true;
                        let _ = child.kill();
                        let _ = child.wait();
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(15));
                }
                Err(_) => break,
            }
        }

        stdout_buf = out_handle.join().unwrap_or_default();
        stderr_buf = err_handle.join().unwrap_or_default();
    });

    if timed_out {
        bail!("git {:?} timed out after {:?}", args, timeout);
    }

    let status = exit_status.ok_or_else(|| anyhow::anyhow!("failed waiting for git {:?}", args))?;
    Ok(std::process::Output {
        status,
        stdout: stdout_buf,
        stderr: stderr_buf,
    })
}

fn git_primary_branch_or_head(repo_root: &Path) -> Option<String> {
    let out = git_cmd(repo_root, &["worktree", "list", "--porcelain"]).ok()?;
    if out.status.success() {
        let worktrees = parse_porcelain(&String::from_utf8_lossy(&out.stdout));
        if let Some(first) = worktrees.first() {
            if let Some(ref branch) = first.branch {
                return Some(branch.clone());
            }
            if let Some(ref head) = first.head {
                return Some(head.clone());
            }
        }
    }
    git_current_branch(repo_root)
        .map(|b| format!("refs/heads/{b}"))
        .or_else(|| Some("HEAD".to_string()))
}

fn check_worktree_locked(repo_root: Option<&Path>, wt_path: &Path) -> Result<bool> {
    let Some(repo) = repo_root else {
        return Ok(false);
    };
    let out = git_cmd(repo, &["worktree", "list", "--porcelain"])?;
    if !out.status.success() {
        bail!(
            "git worktree list failed in {}: {}",
            repo.display(),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    let target_canon = wt_path
        .canonicalize()
        .unwrap_or_else(|_| wt_path.to_path_buf());
    Ok(parse_porcelain(&String::from_utf8_lossy(&out.stdout))
        .into_iter()
        .any(|wt| {
            let p = wt.path.canonicalize().unwrap_or(wt.path);
            p == target_canon && wt.locked
        }))
}

fn is_worktree_locked(repo_root: Option<&Path>, wt_path: &Path) -> bool {
    check_worktree_locked(repo_root, wt_path).unwrap_or(false)
}

fn git_toplevel(dir: &Path) -> Option<PathBuf> {
    let out = git_cmd(dir, &["rev-parse", "--show-toplevel"]).ok()?;
    if !out.status.success() {
        return None;
    }
    let path = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if path.is_empty() {
        None
    } else {
        Some(PathBuf::from(path))
    }
}

fn git_current_branch(dir: &Path) -> Option<String> {
    let out = git_cmd(dir, &["symbolic-ref", "--short", "HEAD"]).ok()?;
    if !out.status.success() {
        return None;
    }
    let b = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if b.is_empty() { None } else { Some(b) }
}

/// If `checkout` is a linked git worktree (its `.git` is a file pointing to `<repo>/.git/worktrees/<name>`),
/// returns `<repo>` so `git worktree remove` can be run cleanly. Returns `None` for standalone clones.
pub fn git_common_repo_root(checkout: &Path) -> Option<PathBuf> {
    if !checkout.join(".git").is_file() {
        return None;
    }
    let out = git_cmd(checkout, &["rev-parse", "--git-common-dir"]).ok()?;
    if !out.status.success() {
        return None;
    }
    let raw = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let common_dir = if Path::new(&raw).is_absolute() {
        PathBuf::from(raw)
    } else {
        checkout.join(raw)
    };
    let canonical = common_dir.canonicalize().ok()?;
    if canonical.file_name().and_then(|s| s.to_str()) == Some(".git") {
        canonical.parent().map(Path::to_path_buf)
    } else {
        None
    }
}

fn inspect_worktree_safety_with_base(
    wt_path: &Path,
    base_ref: Option<&str>,
) -> Result<WorktreeGitSafety> {
    let out = git_cmd(wt_path, &["status", "--porcelain=v2", "-b"])?;
    if !out.status.success() {
        bail!(
            "git status failed in {}: {}",
            wt_path.display(),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    let mut safety = parse_status_porcelain_v2(&String::from_utf8_lossy(&out.stdout));
    if !safety.has_upstream && safety.ahead == 0 {
        let has_remotes = has_git_remotes(wt_path);
        let resolved_base = base_ref.map(str::to_string).or_else(|| {
            git_common_repo_root(wt_path)
                .as_deref()
                .and_then(git_primary_branch_or_head)
        });
        safety.ahead = match (resolved_base.as_deref(), has_remotes) {
            (Some(base), true) => git_rev_list_count(
                wt_path,
                &["rev-list", "--count", "HEAD", "--not", base, "--remotes"],
            ),
            (Some(base), false) => {
                let range = format!("{base}..HEAD");
                git_rev_list_count(wt_path, &["rev-list", "--count", &range])
            }
            (None, _) => git_rev_list_count(
                wt_path,
                &["rev-list", "--count", "HEAD", "--not", "--remotes"],
            ),
        };
    }
    Ok(safety)
}

fn has_git_remotes(dir: &Path) -> bool {
    git_cmd(dir, &["remote"]).ok().is_some_and(|o| {
        o.status.success() && !String::from_utf8_lossy(&o.stdout).trim().is_empty()
    })
}

fn git_rev_list_count(dir: &Path, args: &[&str]) -> u64 {
    git_cmd(dir, args)
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| {
            String::from_utf8_lossy(&o.stdout)
                .trim()
                .parse::<u64>()
                .ok()
        })
        .unwrap_or(0)
}

fn parse_status_porcelain_v2(raw: &str) -> WorktreeGitSafety {
    let mut safety = WorktreeGitSafety::default();
    for line in raw.lines() {
        if let Some(head) = line.strip_prefix("# branch.head ") {
            if head.trim() == "(detached)" {
                safety.detached = true;
            }
        } else if let Some(ab) = line.strip_prefix("# branch.ab ") {
            safety.has_upstream = true;
            if let Some(ahead_tok) = ab.split_whitespace().next()
                && let Some(num) = ahead_tok.strip_prefix('+')
            {
                safety.ahead = num.parse::<u64>().unwrap_or(0);
            }
        } else if line.starts_with("1 ")
            || line.starts_with("2 ")
            || line.starts_with("u ")
            || line.starts_with("? ")
        {
            safety.dirty = true;
        }
    }
    safety
}

fn is_ancestor(repo_root: &Path, candidate: &str, target: &str) -> bool {
    git_cmd(
        repo_root,
        &["merge-base", "--is-ancestor", candidate, target],
    )
    .map(|o| o.status.success())
    .unwrap_or(false)
}

pub fn is_agent_branch_or_path(path: &Path, branch: Option<&str>) -> bool {
    const PREFIXES: &[&str] = &[
        "agent/",
        "codex/",
        "claude/",
        "cursor/",
        "opencode/",
        "tmp/",
        "worktree/",
        "zeroside/",
    ];
    if let Some(b) = branch {
        let short = b
            .strip_prefix("refs/heads/")
            .unwrap_or(b)
            .to_ascii_lowercase();
        if PREFIXES.iter().any(|p| short.starts_with(p)) {
            return true;
        }
    }
    let path_norm = path
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();
    const AGENT_WORKTREE_DIRS: &[&str] = &[
        ".claude/worktrees/",
        ".codex/worktrees/",
        ".t3/worktrees/",
        ".cursor/worktrees/",
        ".opencode/worktrees/",
        ".agents/worktrees/",
    ];
    AGENT_WORKTREE_DIRS
        .iter()
        .any(|seg| path_norm.starts_with(seg) || path_norm.contains(&format!("/{seg}")))
}

/// Canonicalizes `path`, or when `path` (or a leaf subdirectory) no longer exists on disk,
/// canonicalizes its nearest existing ancestor and re-appends the missing relative tail.
///
/// This preserves symlink resolution (such as macOS `/var` -> `/private/var` and `/tmp` -> `/private/tmp`)
/// even if a temporary child directory inside an active worktree was deleted.
pub fn canonicalize_lossy(path: &Path) -> PathBuf {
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

/// Extracts `<prefix>/<agent_dot_dir>/worktrees/<worktree_name>` when `path` sits at or inside
/// a standard nested agent worktree directory (`.agents/worktrees/<name>`, `.claude/worktrees/<name>`, etc.).
fn extract_agent_worktree_dir_root(path: &Path) -> Option<PathBuf> {
    const AGENT_DOT_DIRS: &[&str] = &[
        ".claude",
        ".codex",
        ".t3",
        ".cursor",
        ".opencode",
        ".agents",
    ];
    let comps: Vec<std::path::Component<'_>> = path.components().collect();
    for idx in 0..comps.len() {
        let std::path::Component::Normal(seg) = comps[idx] else {
            continue;
        };
        let seg_str = seg.to_string_lossy();
        if !AGENT_DOT_DIRS
            .iter()
            .any(|d| seg_str.eq_ignore_ascii_case(d))
        {
            continue;
        }
        let Some(std::path::Component::Normal(wt_dir_kw)) = comps.get(idx + 1) else {
            continue;
        };
        if !wt_dir_kw
            .to_string_lossy()
            .eq_ignore_ascii_case("worktrees")
        {
            continue;
        }
        let Some(std::path::Component::Normal(_wt_name)) = comps.get(idx + 2) else {
            continue;
        };
        let mut root = PathBuf::new();
        for comp in &comps[..=idx + 2] {
            root.push(comp.as_os_str());
        }
        return Some(root);
    }
    None
}

fn has_primary_git_repo_ancestor(path: &Path) -> bool {
    let mut cursor = Some(path);
    while let Some(dir) = cursor {
        if let Ok(meta) = std::fs::symlink_metadata(dir.join(".git")) {
            return meta.is_dir();
        }
        cursor = dir.parent();
    }
    false
}

/// Resolves `path` (which may be a worktree root or a nested subdirectory inside one)
/// to its enclosing linked/agent worktree checkout root, returning `None` when `path`
/// sits directly inside a primary (non-worktree) git repository.
pub fn find_enclosing_agent_worktree_root(path: &Path) -> Option<PathBuf> {
    let canonical = canonicalize_lossy(path);
    let global_roots: Vec<PathBuf> = global_agent_worktree_roots()
        .into_iter()
        .map(|(_, p)| canonicalize_lossy(&p))
        .collect();

    let mut cursor: Option<&Path> = Some(canonical.as_path());
    while let Some(dir) = cursor {
        let dot_git = dir.join(".git");
        if let Ok(meta) = std::fs::symlink_metadata(&dot_git) {
            if meta.is_file() {
                return Some(dir.to_path_buf());
            }
            if meta.is_dir() {
                if let Some(nested_wt) = extract_agent_worktree_dir_root(&canonical)
                    && nested_wt.starts_with(dir)
                    && nested_wt != dir
                {
                    return Some(nested_wt);
                }
                if is_agent_branch_or_path(dir, None)
                    || global_roots
                        .iter()
                        .any(|gr| dir.starts_with(gr) && dir != gr)
                {
                    return Some(dir.to_path_buf());
                }
                return None;
            }
        }
        cursor = dir.parent();
    }

    for gr in &global_roots {
        if let Ok(rel) = canonical.strip_prefix(gr)
            && let Some(first) = rel.components().next()
        {
            return Some(gr.join(first.as_os_str()));
        }
    }
    if let Some(wt_root) = extract_agent_worktree_dir_root(&canonical) {
        return Some(wt_root);
    }

    None
}

/// Collects canonical active worktree roots from `ctx.active_worktrees` plus live coding agent CWDs.
pub fn collect_active_worktree_roots(ctx: &ScanContext) -> Vec<PathBuf> {
    let live_cwds = crate::process::capture_live_agent_cwds(ctx);
    collect_active_worktree_roots_from_slices(&ctx.active_worktrees, &live_cwds)
}

/// Collects canonical active worktree roots given explicit active worktree paths and live agent CWDs.
pub fn collect_active_worktree_roots_from_slices(
    explicit_worktrees: &[PathBuf],
    live_agent_cwds: &[PathBuf],
) -> Vec<PathBuf> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    let canonical_home = canonicalize_lossy(&zeroside_core::effective_home_dir());

    for wt in explicit_worktrees {
        let canon = canonicalize_lossy(wt);
        let resolved = find_enclosing_agent_worktree_root(&canon).or_else(|| {
            if canon.parent().is_some()
                && canon != canonical_home
                && !has_primary_git_repo_ancestor(&canon)
            {
                Some(canon)
            } else {
                None
            }
        });
        if let Some(root) = resolved
            && seen.insert(root.clone())
        {
            out.push(root);
        }
    }

    for cwd in live_agent_cwds {
        if let Some(root) = find_enclosing_agent_worktree_root(cwd)
            && seen.insert(root.clone())
        {
            out.push(root);
        }
    }

    out
}

/// Returns `true` if `candidate_wt` matches or encloses any active worktree root.
pub fn is_worktree_in_active_use(candidate_wt: &Path, active_worktree_roots: &[PathBuf]) -> bool {
    if active_worktree_roots.is_empty() {
        return false;
    }
    let canon_wt = canonicalize_lossy(candidate_wt);
    active_worktree_roots.iter().any(|active_wt| {
        active_wt == &canon_wt
            || active_wt.starts_with(&canon_wt)
            || (canon_wt.starts_with(active_wt) && !active_wt.join(".git").is_dir())
    })
}

/// Returns `true` if `path` (such as a process CWD or Compose working dir) sits inside
/// any active worktree root.
pub fn is_path_in_active_worktree(path: &Path, active_worktree_roots: &[PathBuf]) -> bool {
    if active_worktree_roots.is_empty() {
        return false;
    }
    let canon = canonicalize_lossy(path);
    active_worktree_roots
        .iter()
        .any(|active_wt| canon.starts_with(active_wt))
}

fn format_wt_display(path: &Path, branch: Option<&str>) -> String {
    let name = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.display().to_string());
    match branch {
        Some(b) => {
            let short = b.strip_prefix("refs/heads/").unwrap_or(b);
            format!("{name} [{short}]")
        }
        None => format!("{name} [detached]"),
    }
}

fn estimate_dir_size_bounded(root: &Path, max_entries: usize) -> u64 {
    let mut stack = vec![root.to_path_buf()];
    let mut total = 0u64;
    let mut seen = 0usize;

    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            seen += 1;
            if seen > max_entries {
                return total;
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
                let name = entry.file_name();
                if crate::temp::SKIP_DIRS.contains(&name.to_string_lossy().as_ref()) {
                    continue;
                }
                stack.push(entry.path());
            }
        }
    }
    total
}

fn parse_porcelain(raw: &str) -> Vec<ParsedWorktree> {
    let mut list = Vec::new();
    let mut current: Option<ParsedWorktree> = None;

    for line in raw.lines() {
        if let Some(path) = line.strip_prefix("worktree ") {
            if let Some(wt) = current.take() {
                list.push(wt);
            }
            current = Some(ParsedWorktree {
                path: PathBuf::from(path),
                ..Default::default()
            });
        } else if let Some(wt) = current.as_mut() {
            if let Some(head) = line.strip_prefix("HEAD ") {
                wt.head = Some(head.to_string());
            } else if let Some(branch) = line.strip_prefix("branch ") {
                wt.branch = Some(branch.to_string());
            } else if line == "bare" {
                wt.bare = true;
            } else if line == "detached" {
                wt.detached = true;
            } else if line.starts_with("prunable") {
                wt.prunable = true;
            } else if line == "locked" || line.starts_with("locked ") {
                wt.locked = true;
            }
        }
    }

    if let Some(wt) = current {
        list.push(wt);
    }
    list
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

    #[tokio::test]
    async fn scans_clean_merged_worktree_and_refuses_dirty_agent_worktree() {
        let tmp = TempDir::new().unwrap();
        let repo = tmp.path().join("repo");
        std::fs::create_dir_all(&repo).unwrap();

        run_git(&repo, &["init", "-b", "main"]);
        std::fs::write(repo.join("README.md"), "hello\n").unwrap();
        run_git(&repo, &["add", "."]);
        run_git(&repo, &["commit", "-m", "initial"]);

        let clean_wt = tmp.path().join("wt-merged");
        run_git(
            &repo,
            &[
                "worktree",
                "add",
                "-b",
                "feat/merged",
                clean_wt.to_str().unwrap(),
            ],
        );

        let dirty_wt = tmp.path().join("wt-dirty");
        run_git(
            &repo,
            &[
                "worktree",
                "add",
                "-b",
                "agent/wip",
                dirty_wt.to_str().unwrap(),
            ],
        );
        std::fs::write(dirty_wt.join("unsaved.txt"), "important work\n").unwrap();

        let provider = WorktreeProvider::new();
        let findings = provider
            .scan_orphans(&ScanContext {
                repo_root: Some(repo.clone()),
                ..Default::default()
            })
            .await
            .unwrap();

        let canonical_clean = clean_wt.canonicalize().unwrap();
        let canonical_dirty = dirty_wt.canonicalize().unwrap();

        let clean_item = findings
            .iter()
            .find(|f| Path::new(&f.target_key) == canonical_clean.as_path())
            .expect("should detect clean merged worktree");
        assert_eq!(clean_item.confidence, Confidence::High);
        assert_eq!(clean_item.risk_level, RiskLevel::Medium);

        let dirty_item = findings
            .iter()
            .find(|f| Path::new(&f.target_key) == canonical_dirty.as_path())
            .expect("should detect dirty agent worktree as high risk");
        assert_eq!(dirty_item.risk_level, RiskLevel::High);

        let cleanup_ctx = CleanupContext::new(tmp.path().join("trash"));

        let dirty_rec = to_record(dirty_item);
        let refused = provider
            .cleanup(&dirty_rec, CleanupMode::SoftTrash, &cleanup_ctx)
            .await
            .unwrap();
        assert_eq!(refused.status, ReceiptStatus::Failed);
        assert!(dirty_wt.exists(), "dirty worktree must remain intact");

        let clean_rec = to_record(clean_item);
        let removed = provider
            .cleanup(&clean_rec, CleanupMode::SoftTrash, &cleanup_ctx)
            .await
            .unwrap();
        assert_eq!(removed.status, ReceiptStatus::Success);
        assert!(!clean_wt.exists());
        let trash_dir = removed.trash_path.expect("expected bundle backup in trash");
        assert!(trash_dir.join("backup.bundle").exists());
    }

    #[tokio::test]
    async fn detects_and_soft_trashes_empty_agent_graveyard_shell() {
        let tmp = TempDir::new().unwrap();
        let graveyard = tmp.path().join("codex-worktrees");
        let shell = graveyard.join("3822");
        std::fs::create_dir_all(&shell).unwrap();
        std::fs::write(shell.join(".codex-worktree-name"), "").unwrap();

        let provider = WorktreeProvider::new();
        let mut seen = HashSet::new();
        let mut found = Vec::new();
        provider
            .scan_agent_graveyard("codex", &graveyard, None, &mut seen, &mut found)
            .unwrap();

        assert_eq!(found.len(), 1);
        assert_eq!(found[0].confidence, Confidence::High);
        assert_eq!(found[0].risk_level, RiskLevel::Low);

        let cleanup_ctx = CleanupContext::new(tmp.path().join("trash"));
        let rec = to_record(&found[0]);
        let rcpt = provider
            .cleanup(&rec, CleanupMode::SoftTrash, &cleanup_ctx)
            .await
            .unwrap();
        assert_eq!(rcpt.status, ReceiptStatus::Success);
        assert!(!shell.exists());
        assert!(rcpt.trash_path.is_some());
    }

    #[tokio::test]
    async fn snapshot_and_diff_detects_new_worktree_with_non_agent_branch() {
        let tmp = TempDir::new().unwrap();
        let repo = tmp.path().join("repo");
        std::fs::create_dir_all(&repo).unwrap();

        run_git(&repo, &["init", "-b", "main"]);
        std::fs::write(repo.join("README.md"), "hello\n").unwrap();
        run_git(&repo, &["add", "."]);
        run_git(&repo, &["commit", "-m", "initial"]);

        let provider = WorktreeProvider::new();
        let scope = Scope {
            session_id: "sess-wt".into(),
            cwd: repo.clone(),
            repo_root: Some(repo.clone()),
            ..Default::default()
        };

        let before = provider
            .snapshot(&scope, &CommandIntent::WorktreeOp)
            .await
            .unwrap()
            .unwrap();

        let new_wt = tmp.path().join("wt-custom");
        run_git(
            &repo,
            &[
                "worktree",
                "add",
                "-b",
                "feature/custom",
                new_wt.to_str().unwrap(),
            ],
        );

        let after = provider
            .snapshot(&scope, &CommandIntent::WorktreeOp)
            .await
            .unwrap()
            .unwrap();

        let diff = provider.diff(&before, &after).await.unwrap();
        assert_eq!(diff.len(), 1);
        assert_eq!(
            PathBuf::from(&diff[0].target_key),
            new_wt.canonicalize().unwrap()
        );
        assert_eq!(diff[0].confidence, Confidence::High);
        assert_eq!(diff[0].attribution, Attribution::HookDiff);
        assert_eq!(diff[0].session_id.as_deref(), Some("sess-wt"));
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

    #[test]
    fn parses_locked_lines_in_porcelain_output() {
        let porcelain = "\
worktree /tmp/repo
HEAD abc123
branch refs/heads/main

worktree /tmp/wt-locked
HEAD def456
branch refs/heads/agent/locked
locked

worktree /tmp/wt-locked-reason
HEAD 111222
branch refs/heads/feat/keep
locked on external drive
";
        let parsed = parse_porcelain(porcelain);
        assert_eq!(parsed.len(), 3);
        assert!(!parsed[0].locked);
        assert!(parsed[1].locked);
        assert!(parsed[2].locked);
    }

    #[tokio::test]
    async fn detects_unmerged_commits_without_upstream_and_locked_worktrees() {
        let tmp = TempDir::new().unwrap();
        let repo = tmp.path().join("repo");
        std::fs::create_dir_all(&repo).unwrap();

        run_git(&repo, &["init", "-b", "main"]);
        std::fs::write(repo.join("README.md"), "hello\n").unwrap();
        run_git(&repo, &["add", "."]);
        run_git(&repo, &["commit", "-m", "initial"]);

        // 1. Clean agent worktree with an unmerged local commit and NO upstream configured.
        let wt_unmerged = tmp.path().join("wt-unmerged");
        run_git(
            &repo,
            &[
                "worktree",
                "add",
                "-b",
                "agent/unpushed",
                wt_unmerged.to_str().unwrap(),
            ],
        );
        std::fs::write(wt_unmerged.join("feature.rs"), "pub fn x() {}\n").unwrap();
        run_git(&wt_unmerged, &["add", "."]);
        run_git(&wt_unmerged, &["commit", "-m", "unpushed agent commit"]);

        // 2. Clean merged worktree that is locked.
        let wt_locked = tmp.path().join("wt-locked");
        run_git(
            &repo,
            &[
                "worktree",
                "add",
                "-b",
                "feat/locked-merged",
                wt_locked.to_str().unwrap(),
            ],
        );
        run_git(&repo, &["worktree", "lock", wt_locked.to_str().unwrap()]);

        let provider = WorktreeProvider::new();
        let findings = provider
            .scan_orphans(&ScanContext {
                repo_root: Some(repo.clone()),
                ..Default::default()
            })
            .await
            .unwrap();

        let unmerged_canon = wt_unmerged.canonicalize().unwrap();
        let locked_canon = wt_locked.canonicalize().unwrap();

        let unmerged_item = findings
            .iter()
            .find(|f| Path::new(&f.target_key) == unmerged_canon.as_path())
            .expect("should detect unmerged worktree without upstream");
        assert_eq!(unmerged_item.risk_level, RiskLevel::High);
        assert!(unmerged_item.rollback_recipe["ahead"].as_u64().unwrap() >= 1);

        let locked_item = findings
            .iter()
            .find(|f| Path::new(&f.target_key) == locked_canon.as_path())
            .expect("should detect locked worktree as High risk");
        assert_eq!(locked_item.risk_level, RiskLevel::High);
        assert_eq!(locked_item.rollback_recipe["locked"].as_bool(), Some(true));

        let cleanup_ctx = CleanupContext::new(tmp.path().join("trash"));
        let refused_unmerged = provider
            .cleanup(
                &to_record(unmerged_item),
                CleanupMode::SoftTrash,
                &cleanup_ctx,
            )
            .await
            .unwrap();
        assert_eq!(refused_unmerged.status, ReceiptStatus::Failed);
        assert!(wt_unmerged.exists());

        let refused_locked = provider
            .cleanup(
                &to_record(locked_item),
                CleanupMode::SoftTrash,
                &cleanup_ctx,
            )
            .await
            .unwrap();
        assert_eq!(refused_locked.status, ReceiptStatus::Failed);
        assert!(wt_locked.exists());

        // Also verify standalone/graveyard checkout with unpushed commits and no upstream.
        let graveyard = tmp.path().join("graveyard");
        let standalone = graveyard.join("sess-1/repo");
        std::fs::create_dir_all(&standalone).unwrap();
        run_git(&standalone, &["init", "-b", "main"]);
        std::fs::write(standalone.join("work.txt"), "local commit\n").unwrap();
        run_git(&standalone, &["add", "."]);
        run_git(&standalone, &["commit", "-m", "local"]);

        let mut seen = HashSet::new();
        let mut graveyard_findings = Vec::new();
        provider
            .scan_agent_graveyard(
                "codex",
                &graveyard,
                None,
                &mut seen,
                &mut graveyard_findings,
            )
            .unwrap();
        assert_eq!(graveyard_findings.len(), 1);
        assert_eq!(graveyard_findings[0].risk_level, RiskLevel::High);
    }

    #[tokio::test]
    async fn scans_and_cleans_orphaned_agent_branches_with_git_safety_gate() {
        let tmp = TempDir::new().unwrap();
        let repo = tmp.path().join("repo");
        std::fs::create_dir_all(&repo).unwrap();

        run_git(&repo, &["init", "-b", "main"]);
        std::fs::write(repo.join("README.md"), "hello\n").unwrap();
        run_git(&repo, &["add", "."]);
        run_git(&repo, &["commit", "-m", "initial"]);

        // Merged orphaned branch `agent/merged-task`.
        run_git(&repo, &["branch", "agent/merged-task"]);

        // Unmerged orphaned branch `agent/unmerged-task`.
        run_git(&repo, &["checkout", "-b", "agent/unmerged-task"]);
        std::fs::write(repo.join("extra.txt"), "unmerged\n").unwrap();
        run_git(&repo, &["add", "."]);
        run_git(&repo, &["commit", "-m", "unmerged branch work"]);
        run_git(&repo, &["checkout", "main"]);

        // Checked-out `agent/active-wt` in an active worktree -> must NOT be flagged as GitBranch.
        let active_wt = tmp.path().join("wt-active");
        run_git(
            &repo,
            &[
                "worktree",
                "add",
                "-b",
                "agent/active-wt",
                active_wt.to_str().unwrap(),
            ],
        );

        let provider = WorktreeProvider::new();
        let findings = provider
            .scan_orphans(&ScanContext {
                repo_root: Some(repo.clone()),
                ..Default::default()
            })
            .await
            .unwrap();

        let branches: Vec<&DiscoveredResource> = findings
            .iter()
            .filter(|f| f.kind == ResourceKind::GitBranch)
            .collect();
        assert_eq!(branches.len(), 2, "got {branches:?}");
        assert!(!branches.iter().any(|b| b.display_name == "agent/active-wt"));

        let merged_b = branches
            .iter()
            .find(|b| b.display_name == "agent/merged-task")
            .unwrap();
        assert_eq!(merged_b.confidence, Confidence::High);
        assert_eq!(merged_b.risk_level, RiskLevel::Medium);

        let unmerged_b = branches
            .iter()
            .find(|b| b.display_name == "agent/unmerged-task")
            .unwrap();
        assert_eq!(unmerged_b.confidence, Confidence::High);
        assert_eq!(unmerged_b.risk_level, RiskLevel::High);

        let cleanup_ctx = CleanupContext::new(tmp.path().join("trash"));

        // Safe delete succeeds for merged branch.
        let rcpt_merged = provider
            .cleanup(&to_record(merged_b), CleanupMode::SoftTrash, &cleanup_ctx)
            .await
            .unwrap();
        assert_eq!(rcpt_merged.status, ReceiptStatus::Success);

        // Git Safety Gate blocks SoftTrash on unmerged branch, Force deletes it (`git branch -D`).
        let rcpt_refused = provider
            .cleanup(&to_record(unmerged_b), CleanupMode::SoftTrash, &cleanup_ctx)
            .await
            .unwrap();
        assert_eq!(rcpt_refused.status, ReceiptStatus::Failed);

        let rcpt_forced = provider
            .cleanup(&to_record(unmerged_b), CleanupMode::Force, &cleanup_ctx)
            .await
            .unwrap();
        assert_eq!(rcpt_forced.status, ReceiptStatus::Success);
    }

    #[test]
    fn estimate_dir_size_bounded_skips_heavy_vcs_build_dirs_and_symlinks() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("wt");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("src.rs"), vec![b'a'; 128]).unwrap();

        for skip in [
            ".git",
            "node_modules",
            "target",
            ".gradle",
            ".venv",
            "build",
            "Pods",
            "DerivedData",
            ".next",
            "dist",
            ".turbo",
            ".cache",
        ] {
            let d = root.join(skip);
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(d.join("heavy.bin"), vec![b'z'; 4096]).unwrap();
        }

        #[cfg(unix)]
        {
            let outside = tmp.path().join("outside.bin");
            std::fs::write(&outside, vec![b'o'; 8192]).unwrap();
            std::os::unix::fs::symlink(&outside, root.join("link.bin")).unwrap();
        }

        let size = estimate_dir_size_bounded(&root, 50_000);
        assert_eq!(size, 128);
    }

    #[tokio::test]
    async fn probe_failure_fails_closed_as_high_risk_protected_worktree() {
        let tmp = TempDir::new().unwrap();
        let repo = tmp.path().join("repo");
        std::fs::create_dir_all(&repo).unwrap();
        run_git(&repo, &["init", "-b", "main"]);
        std::fs::write(repo.join("README.md"), "hello\n").unwrap();
        run_git(&repo, &["add", "."]);
        run_git(&repo, &["commit", "-m", "initial"]);

        let wt_path = tmp.path().join("wt-timeout");
        run_git(
            &repo,
            &[
                "worktree",
                "add",
                "-b",
                "feat/slow",
                wt_path.to_str().unwrap(),
            ],
        );

        let wt = ParsedWorktree {
            path: wt_path.clone(),
            head: None,
            branch: Some("refs/heads/feat/slow".into()),
            bare: false,
            detached: false,
            prunable: false,
            locked: false,
        };
        let item = inspect_repo_worktree_candidate_with_probe(
            &repo,
            "refs/heads/main",
            wt,
            None,
            false,
            |_path, _base| anyhow::bail!("git status timed out after 10s"),
        )
        .expect("probe failure must fail closed and emit a protected worktree item");
        assert_eq!(item.kind, ResourceKind::Worktree);
        assert_eq!(item.risk_level, RiskLevel::High);
        assert_eq!(item.confidence, Confidence::Heuristic);
        assert_eq!(item.rollback_recipe["probe_failed"].as_bool(), Some(true));

        // Graveyard probe failure must also fail closed into High Risk.
        let graveyard = tmp.path().join("graveyard");
        let checkout = graveyard.join("sess-1/repo");
        std::fs::create_dir_all(&checkout).unwrap();
        run_git(&checkout, &["init", "-b", "main"]);
        let provider = WorktreeProvider::new();
        let mut seen = HashSet::new();
        let mut found = Vec::new();
        provider
            .scan_agent_graveyard_with_options(
                "codex",
                &graveyard,
                None,
                false,
                &mut seen,
                &mut found,
                |_path, _base| anyhow::bail!("git status timed out after 10s"),
            )
            .unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].kind, ResourceKind::Worktree);
        assert_eq!(found[0].risk_level, RiskLevel::High);
        assert_eq!(found[0].confidence, Confidence::Heuristic);
        assert_eq!(
            found[0].rollback_recipe["probe_failed"].as_bool(),
            Some(true)
        );
    }

    #[tokio::test]
    async fn detects_and_soft_trashes_non_empty_non_git_orphan_graveyard_subdir() {
        let tmp = TempDir::new().unwrap();
        let graveyard = tmp.path().join("codex-worktrees");
        let orphan = graveyard.join("3822").join("orphan-subdir");
        std::fs::create_dir_all(&orphan).unwrap();
        std::fs::write(graveyard.join("3822/.codex-worktree-name"), "repo").unwrap();
        std::fs::write(orphan.join("leftover.txt"), "data").unwrap();

        let provider = WorktreeProvider::new();
        let mut seen = HashSet::new();
        let mut found = Vec::new();
        provider
            .scan_agent_graveyard("codex", &graveyard, None, &mut seen, &mut found)
            .unwrap();

        assert_eq!(found.len(), 1, "got {found:?}");
        assert_eq!(found[0].kind, ResourceKind::Worktree);
        assert_eq!(found[0].confidence, Confidence::Heuristic);
        assert_eq!(found[0].risk_level, RiskLevel::Medium);
        assert_eq!(found[0].rollback_recipe["no_git"].as_bool(), Some(true));
        assert_eq!(
            PathBuf::from(&found[0].target_key),
            orphan.canonicalize().unwrap()
        );

        let cleanup_ctx = CleanupContext::new(tmp.path().join("trash"));
        let rcpt = provider
            .cleanup(&to_record(&found[0]), CleanupMode::SoftTrash, &cleanup_ctx)
            .await
            .unwrap();
        assert_eq!(rcpt.status, ReceiptStatus::Success);
        assert!(!orphan.exists());
        assert!(rcpt.trash_path.is_some());
    }

    #[tokio::test]
    async fn narrows_agent_worktree_path_match_and_preserves_user_feature_worktrees() {
        assert!(!is_agent_branch_or_path(
            Path::new("/Users/dev/worktrees/feat-auth"),
            Some("refs/heads/feat/auth"),
        ));
        assert!(is_agent_branch_or_path(
            Path::new("/Users/dev/.codex/worktrees/3822/repo"),
            Some("refs/heads/feat/auth"),
        ));
        assert!(is_agent_branch_or_path(
            Path::new(r"C:\Users\dev\.claude\worktrees\wt-1"),
            Some("refs/heads/feat/auth"),
        ));
        assert!(is_agent_branch_or_path(
            Path::new(".cursor/worktrees/wt-1"),
            None,
        ));

        let tmp = TempDir::new().unwrap();
        let repo = tmp.path().join("repo");
        std::fs::create_dir_all(&repo).unwrap();
        run_git(&repo, &["init", "-b", "main"]);
        std::fs::write(repo.join("README.md"), "hello\n").unwrap();
        run_git(&repo, &["add", "."]);
        run_git(&repo, &["commit", "-m", "initial"]);

        // Normal developer unmerged worktree under `<tmp>/worktrees/feat-auth` must NOT be flagged.
        let user_wt = tmp.path().join("worktrees/feat-auth");
        std::fs::create_dir_all(user_wt.parent().unwrap()).unwrap();
        run_git(
            &repo,
            &[
                "worktree",
                "add",
                "-b",
                "feat/auth",
                user_wt.to_str().unwrap(),
            ],
        );
        std::fs::write(user_wt.join("feature.txt"), "wip\n").unwrap();
        run_git(&user_wt, &["add", "."]);
        run_git(&user_wt, &["commit", "-m", "user feature commit"]);

        let provider = WorktreeProvider::new();
        let findings = provider
            .scan_orphans(&ScanContext {
                repo_root: Some(repo.clone()),
                ..Default::default()
            })
            .await
            .unwrap();
        let user_wt_canon = user_wt.canonicalize().unwrap();
        assert!(
            !findings
                .iter()
                .any(|f| Path::new(&f.target_key) == user_wt_canon.as_path()),
            "ordinary ~/worktrees/<branch> unmerged feature worktree must not be flagged: {findings:?}"
        );
    }

    #[tokio::test]
    async fn scan_worktree_context_classifies_without_disk_size_or_branch_scan() {
        let tmp = TempDir::new().unwrap();
        let repo = tmp.path().join("repo");
        std::fs::create_dir_all(&repo).unwrap();
        run_git(&repo, &["init", "-b", "main"]);
        std::fs::write(repo.join("README.md"), "hello\n").unwrap();
        run_git(&repo, &["add", "."]);
        run_git(&repo, &["commit", "-m", "initial"]);

        run_git(&repo, &["branch", "agent/orphan-branch"]);

        let clean_wt = tmp.path().join("wt-clean");
        run_git(
            &repo,
            &[
                "worktree",
                "add",
                "-b",
                "feat/clean",
                clean_wt.to_str().unwrap(),
            ],
        );
        std::fs::write(clean_wt.join("payload.bin"), vec![b'x'; 2048]).unwrap();
        run_git(&clean_wt, &["add", "payload.bin"]);
        run_git(&clean_wt, &["commit", "-m", "add payload"]);
        run_git(&repo, &["merge", "feat/clean"]);

        let dirty_wt = tmp.path().join("wt-dirty");
        run_git(
            &repo,
            &[
                "worktree",
                "add",
                "-b",
                "agent/dirty",
                dirty_wt.to_str().unwrap(),
            ],
        );
        std::fs::write(dirty_wt.join("dirty.txt"), vec![b'y'; 1024]).unwrap();

        let provider = WorktreeProvider::new();
        let ctx_items = provider
            .scan_worktree_context(&ScanContext {
                repo_root: Some(repo.clone()),
                ..Default::default()
            })
            .await
            .unwrap();

        assert!(
            ctx_items.iter().all(|f| f.kind == ResourceKind::Worktree),
            "scan_worktree_context should skip GitBranch scan: {ctx_items:?}"
        );
        assert!(
            ctx_items.iter().all(|f| f.disk_bytes == 0),
            "scan_worktree_context must not compute disk_bytes: {ctx_items:?}"
        );

        let dirty_canon = dirty_wt.canonicalize().unwrap();
        let clean_canon = clean_wt.canonicalize().unwrap();
        assert_eq!(
            ctx_items
                .iter()
                .find(|f| Path::new(&f.target_key) == dirty_canon.as_path())
                .unwrap()
                .risk_level,
            RiskLevel::High
        );
        assert_eq!(
            ctx_items
                .iter()
                .find(|f| Path::new(&f.target_key) == clean_canon.as_path())
                .unwrap()
                .risk_level,
            RiskLevel::Medium
        );
    }

    #[tokio::test]
    async fn bounded_concurrency_scans_many_worktrees_cleanly() {
        let tmp = TempDir::new().unwrap();
        let repo = tmp.path().join("repo");
        std::fs::create_dir_all(&repo).unwrap();
        run_git(&repo, &["init", "-b", "main"]);
        std::fs::write(repo.join("README.md"), "hello\n").unwrap();
        run_git(&repo, &["add", "."]);
        run_git(&repo, &["commit", "-m", "initial"]);

        for i in 0..12 {
            let wt = tmp.path().join(format!("wt-{i}"));
            let branch = format!("agent/wt-{i}");
            run_git(
                &repo,
                &["worktree", "add", "-b", &branch, wt.to_str().unwrap()],
            );
        }

        let provider = WorktreeProvider::new();
        let findings = provider
            .scan_orphans(&ScanContext {
                repo_root: Some(repo),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(
            findings
                .iter()
                .filter(|f| f.kind == ResourceKind::Worktree)
                .count(),
            12
        );
    }

    #[tokio::test]
    async fn cleanup_refuses_probe_failed_without_force_and_allows_with_force() {
        let tmp = TempDir::new().unwrap();
        let repo = tmp.path().join("repo");
        std::fs::create_dir_all(&repo).unwrap();
        run_git(&repo, &["init", "-b", "main"]);
        std::fs::write(repo.join("README.md"), "hello\n").unwrap();
        run_git(&repo, &["add", "."]);
        run_git(&repo, &["commit", "-m", "initial"]);

        let wt_path = tmp.path().join("wt-probe-failed");
        run_git(
            &repo,
            &[
                "worktree",
                "add",
                "-b",
                "agent/probe-failed",
                wt_path.to_str().unwrap(),
            ],
        );

        let wt_canon = wt_path.canonicalize().unwrap();
        let item = inspect_repo_worktree_candidate_with_probe(
            &repo,
            "refs/heads/main",
            ParsedWorktree {
                path: wt_path.clone(),
                head: None,
                branch: Some("refs/heads/agent/probe-failed".into()),
                bare: false,
                detached: false,
                prunable: false,
                locked: false,
            },
            None,
            false,
            |_path, _base| anyhow::bail!("git status timed out after 10s"),
        )
        .unwrap();
        assert_eq!(item.risk_level, RiskLevel::High);
        assert_eq!(item.rollback_recipe["probe_failed"].as_bool(), Some(true));

        let provider = WorktreeProvider::new();
        let cleanup_ctx = CleanupContext::new(tmp.path().join("trash"));
        let rec = to_record(&item);

        // Even if the directory itself is clean right now, SoftTrash must refuse `"probe_failed": true`.
        let refused = provider
            .cleanup(&rec, CleanupMode::SoftTrash, &cleanup_ctx)
            .await
            .unwrap();
        assert_eq!(refused.status, ReceiptStatus::Failed);
        assert!(
            refused
                .error_message
                .as_deref()
                .unwrap_or("")
                .contains("--force"),
            "unexpected error_message: {:?}",
            refused.error_message
        );
        assert!(
            wt_canon.exists(),
            "worktree must remain intact on SoftTrash"
        );

        // Under CleanupMode::Force, removal succeeds even if live probe fails too.
        // Corrupt `.git` inside a standalone graveyard checkout to verify live probe errors don't abort `--force`.
        let forced = provider
            .cleanup(&rec, CleanupMode::Force, &cleanup_ctx)
            .await
            .unwrap();
        assert_eq!(forced.status, ReceiptStatus::Success);
        assert!(!wt_canon.exists());

        // Also test standalone checkout with broken `.git` (so live `git status` errors).
        let broken_wt = tmp.path().join("broken-standalone");
        std::fs::create_dir_all(&broken_wt).unwrap();
        std::fs::write(broken_wt.join(".git"), "gitdir: /nonexistent/gitdir\n").unwrap();
        let broken_rec = ResourceRecord {
            id: new_id(),
            provider: "worktree".into(),
            kind: ResourceKind::Worktree,
            target_key: broken_wt.to_string_lossy().into_owned(),
            display_name: "broken-standalone".into(),
            trigger_cmd: None,
            confidence: Confidence::Heuristic,
            risk_level: RiskLevel::High,
            state: zeroside_core::ResourceState::Active,
            memory_bytes: 0,
            disk_bytes: 0,
            rollback_recipe: serde_json::json!({
                "worktree_path": broken_wt,
                "prunable": false,
            }),
            created_at: now_unix_secs(),
            updated_at: now_unix_secs(),
        };

        let refused_live = provider
            .cleanup(&broken_rec, CleanupMode::SoftTrash, &cleanup_ctx)
            .await
            .unwrap();
        assert_eq!(refused_live.status, ReceiptStatus::Failed);
        assert!(broken_wt.exists());

        let forced_live = provider
            .cleanup(&broken_rec, CleanupMode::Force, &cleanup_ctx)
            .await
            .unwrap();
        assert_eq!(forced_live.status, ReceiptStatus::Success);
        assert!(!broken_wt.exists());
    }

    #[tokio::test]
    async fn skips_active_nested_worktree_while_detecting_sibling_stale_worktree_and_ignoring_main_repo()
     {
        let tmp = TempDir::new().unwrap();
        let repo = tmp.path().join("awesome-lychee-plugins");
        std::fs::create_dir_all(repo.join("src")).unwrap();

        run_git(&repo, &["init", "-b", "main"]);
        std::fs::write(repo.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();
        run_git(&repo, &["add", "."]);
        run_git(&repo, &["commit", "-m", "initial"]);

        // Create two nested Lychee-style `.agents/worktrees/dsh-*` worktrees inside `repo`.
        let wt_active = repo.join(".agents/worktrees/dsh-active-1");
        let wt_stale = repo.join(".agents/worktrees/dsh-stale-2");
        std::fs::create_dir_all(repo.join(".agents/worktrees")).unwrap();

        run_git(
            &repo,
            &[
                "worktree",
                "add",
                "-b",
                "agent/dsh-active-1",
                wt_active.to_str().unwrap(),
            ],
        );
        run_git(
            &repo,
            &[
                "worktree",
                "add",
                "-b",
                "agent/dsh-stale-2",
                wt_stale.to_str().unwrap(),
            ],
        );
        std::fs::create_dir_all(wt_active.join("nested/pkg")).unwrap();

        let canon_repo = repo.canonicalize().unwrap();
        let canon_active = wt_active.canonicalize().unwrap();
        let canon_stale = wt_stale.canonicalize().unwrap();

        // Main repository root (and subdirectories inside it) must return `None` so an active
        // agent in the primary repo never shields nested `.agents/worktrees/*` stale checkouts.
        assert_eq!(find_enclosing_agent_worktree_root(&repo), None);
        assert_eq!(find_enclosing_agent_worktree_root(&repo.join("src")), None);

        // Linked worktree (and subdirectories inside it) must resolve to the linked worktree root.
        assert_eq!(
            find_enclosing_agent_worktree_root(&wt_active),
            Some(canon_active.clone())
        );
        assert_eq!(
            find_enclosing_agent_worktree_root(&wt_active.join("nested/pkg")),
            Some(canon_active.clone())
        );
        assert_eq!(git_common_repo_root(&wt_active), Some(canon_repo.clone()));

        // Scanning from `repo_root = Some(wt_active)` (even when passed a linked worktree path!)
        // with `active_worktrees = vec![wt_active]` must skip `wt_active` (and keep its branch
        // protected) while still surfacing sibling `wt_stale`.
        let provider = WorktreeProvider::new();
        let findings = provider
            .scan_orphans(&ScanContext {
                repo_root: Some(wt_active.clone()),
                explicit_repo: true,
                active_worktrees: vec![wt_active.clone()],
                ..Default::default()
            })
            .await
            .unwrap();

        assert!(
            !findings
                .iter()
                .any(|f| Path::new(&f.target_key) == canon_active.as_path()),
            "active worktree must never be emitted as an orphan worktree: {findings:?}"
        );
        assert!(
            !findings.iter().any(
                |f| f.kind == ResourceKind::GitBranch && f.display_name == "agent/dsh-active-1"
            ),
            "checked-out branch of active worktree must never be flagged as orphaned: {findings:?}"
        );

        let stale_item = findings
            .iter()
            .find(|f| Path::new(&f.target_key) == canon_stale.as_path())
            .expect("sibling stale worktree must still be detected");
        assert_eq!(stale_item.kind, ResourceKind::Worktree);
        assert_eq!(
            stale_item
                .rollback_recipe
                .get("repo_root")
                .and_then(|v| v.as_str()),
            Some(canon_repo.to_str().unwrap())
        );

        // Primary repo subdirectories in `explicit_worktrees` must NOT become active worktree roots.
        let roots_from_repo_subdir =
            collect_active_worktree_roots_from_slices(&[repo.join("src")], &[]);
        assert!(
            roots_from_repo_subdir.is_empty(),
            "primary repo subdirectory must not shield worktrees: {roots_from_repo_subdir:?}"
        );

        // Nested `.agents/worktrees/<wt>/sub` without a `.git` file yet still resolves to `<wt>`.
        let uninitialized_wt = repo.join(".agents/worktrees/dsh-creating-3");
        std::fs::create_dir_all(uninitialized_wt.join("deep/sub")).unwrap();
        let canon_uninit = uninitialized_wt.canonicalize().unwrap();
        assert_eq!(
            find_enclosing_agent_worktree_root(&uninitialized_wt.join("deep/sub")),
            Some(canon_uninit)
        );

        // Symlinked path pointing to a deleted subdirectory inside `wt_active` must still match
        // `is_path_in_active_worktree` via `canonicalize_lossy` ancestor resolution.
        #[cfg(unix)]
        {
            let link_workspace = tmp.path().join("symlink-ws");
            std::os::unix::fs::symlink(&repo, &link_workspace).unwrap();
            let deleted_subdir_via_symlink = link_workspace
                .join(".agents/worktrees/dsh-active-1")
                .join("ephemeral-build-dir");
            assert!(!deleted_subdir_via_symlink.exists());
            let active_roots =
                collect_active_worktree_roots_from_slices(std::slice::from_ref(&wt_active), &[]);
            assert!(
                is_path_in_active_worktree(&deleted_subdir_via_symlink, &active_roots),
                "deleted child directory reached via symlink must still match active worktree"
            );
        }
    }
}
