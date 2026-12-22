use crate::declarative::DeclarativeProviderSpec;
use crate::{CleanupContext, ResourceProvider, ScanContext, Snapshot};
use anyhow::Result;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use zeroside_ast::CommandIntent;
use zeroside_core::{
    Attribution, CleanupAction, CleanupMode, CleanupReceipt, Confidence, DiscoveredResource,
    ReceiptStatus, ResourceKind, ResourceRecord, RiskLevel, Scope, effective_home_dir, new_id,
    now_unix_secs,
};

const DEFAULT_SHELL_RC_FILES: &[&str] = &[
    "~/.zshrc",
    "~/.bashrc",
    "~/.zprofile",
    "~/.bash_profile",
    "~/.profile",
    "~/.config/fish/config.fish",
];

const DEFAULT_WATCHLIST_PATHS: &[&str] = &["~/.local/bin", "/usr/local/bin", "/opt/homebrew/bin"];

/// Provider for unstructured script installers (`curl ... | sh`, `bash install.sh`, `make install`).
///
/// Captures directory watchlist entries (including broken symlinks) and Shell RC line diffs,
/// and supports non-destructive quarantine or surgical line-hunk revert.
pub struct CurlShProvider {
    watchlist_paths: Vec<String>,
    shell_rc_files: Vec<String>,
    track_shell_rc: bool,
}

impl CurlShProvider {
    pub fn new() -> Self {
        Self {
            watchlist_paths: DEFAULT_WATCHLIST_PATHS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            shell_rc_files: DEFAULT_SHELL_RC_FILES
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            track_shell_rc: true,
        }
    }

    pub fn from_spec(spec: &DeclarativeProviderSpec) -> Self {
        Self::with_overrides(spec.clone(), &[], &[])
    }

    pub fn with_overrides(
        spec: DeclarativeProviderSpec,
        extra_watchlist_paths: &[String],
        shell_rc_files: &[String],
    ) -> Self {
        let mut watchlist_paths = if spec.watchlist_paths.is_empty() {
            DEFAULT_WATCHLIST_PATHS
                .iter()
                .map(|s| (*s).to_string())
                .collect()
        } else {
            spec.watchlist_paths
        };
        for extra in extra_watchlist_paths {
            if !extra.is_empty() && !watchlist_paths.contains(extra) {
                watchlist_paths.push(extra.clone());
            }
        }

        let effective_rc = if shell_rc_files.is_empty() {
            DEFAULT_SHELL_RC_FILES
                .iter()
                .map(|s| (*s).to_string())
                .collect()
        } else {
            let mut deduped = Vec::with_capacity(shell_rc_files.len());
            for rc in shell_rc_files {
                if !rc.is_empty() && !deduped.contains(rc) {
                    deduped.push(rc.clone());
                }
            }
            deduped
        };

        Self {
            watchlist_paths,
            shell_rc_files: effective_rc,
            track_shell_rc: spec.track_shell_rc,
        }
    }

    pub fn with_config(
        watchlist_paths: Vec<String>,
        shell_rc_files: Vec<String>,
        track_shell_rc: bool,
    ) -> Self {
        Self {
            watchlist_paths,
            shell_rc_files,
            track_shell_rc,
        }
    }

    fn effective_watchlist_dirs(&self, scope: &Scope) -> Vec<PathBuf> {
        let mut dirs: Vec<PathBuf> = self
            .watchlist_paths
            .iter()
            .map(|p| expand_tilde(p, scope))
            .collect();

        if let Some(xdg) = scope
            .env
            .get("XDG_BIN_HOME")
            .filter(|v| !v.is_empty())
            .cloned()
            .or_else(|| std::env::var("XDG_BIN_HOME").ok().filter(|v| !v.is_empty()))
        {
            dirs.push(expand_tilde(&xdg, scope));
        }

        dedup_paths(dirs)
    }

    fn effective_rc_files(&self, scope: &Scope) -> Vec<PathBuf> {
        if !self.track_shell_rc {
            return Vec::new();
        }
        let files: Vec<PathBuf> = self
            .shell_rc_files
            .iter()
            .map(|p| expand_tilde(p, scope))
            .collect();
        dedup_paths(files)
    }
}

impl Default for CurlShProvider {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WatchlistEntry {
    path: String,
    is_dir: bool,
    is_symlink: bool,
    len: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CurlShSnapshotPayload {
    watchlist: BTreeMap<String, WatchlistEntry>,
    rc_files: BTreeMap<String, Vec<String>>,
}

#[async_trait]
impl ResourceProvider for CurlShProvider {
    fn id(&self) -> &'static str {
        "curl-sh"
    }

    async fn scan_orphans(&self, _ctx: &ScanContext) -> Result<Vec<DiscoveredResource>> {
        // `curl-sh` discovers new watchlist files and RC hunks via Level 1 snapshot/diff.
        Ok(Vec::new())
    }

    async fn snapshot(&self, scope: &Scope, intent: &CommandIntent) -> Result<Option<Snapshot>> {
        if !matches!(intent, CommandIntent::ScriptInstall) {
            return Ok(None);
        }

        let mut watchlist = BTreeMap::new();
        for dir in self.effective_watchlist_dirs(scope) {
            let Ok(entries) = fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                let Ok(meta) = fs::symlink_metadata(&path) else {
                    continue;
                };
                let key = path.to_string_lossy().into_owned();
                let ft = meta.file_type();
                watchlist.insert(
                    key.clone(),
                    WatchlistEntry {
                        path: key,
                        is_dir: ft.is_dir(),
                        is_symlink: ft.is_symlink(),
                        len: meta.len(),
                    },
                );
            }
        }

        let mut rc_files = BTreeMap::new();
        for rc_path in self.effective_rc_files(scope) {
            let lines = match fs::read_to_string(&rc_path) {
                Ok(raw) => raw.lines().map(ToString::to_string).collect(),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => Vec::new(),
                Err(err) => {
                    tracing::debug!(path = %rc_path.display(), error = %err, "failed to read rc file");
                    continue;
                }
            };
            rc_files.insert(rc_path.to_string_lossy().into_owned(), lines);
        }

        let payload = serde_json::to_value(CurlShSnapshotPayload {
            watchlist,
            rc_files,
        })?;

        Ok(Some(Snapshot {
            provider: self.id().into(),
            captured_at: now_unix_secs(),
            scope: scope.clone(),
            payload,
        }))
    }

    async fn diff(&self, before: &Snapshot, after: &Snapshot) -> Result<Vec<DiscoveredResource>> {
        let before_payload: CurlShSnapshotPayload = serde_json::from_value(before.payload.clone())?;
        let after_payload: CurlShSnapshotPayload = serde_json::from_value(after.payload.clone())?;

        let session_id = if after.scope.session_id.is_empty() {
            None
        } else {
            Some(after.scope.session_id.clone())
        };

        let mut discovered = Vec::new();

        // 1. New watchlist entries (files, directories, symlinks, broken symlinks).
        for (path_str, entry) in &after_payload.watchlist {
            if before_payload.watchlist.contains_key(path_str) {
                continue;
            }
            let path = Path::new(path_str);
            let disk_bytes = if entry.is_dir && !entry.is_symlink {
                measure_dir_bytes(path)
            } else {
                entry.len
            };
            let display_name = path
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| path_str.clone());

            discovered.push(DiscoveredResource {
                provider: self.id().into(),
                kind: ResourceKind::FsEntry,
                target_key: format!("fs:{path_str}"),
                display_name,
                trigger_cmd: None,
                confidence: Confidence::High,
                risk_level: RiskLevel::Medium,
                attribution: Attribution::HookDiff,
                session_id: session_id.clone(),
                memory_bytes: 0,
                disk_bytes,
                reason: format!("new entry added to installer watchlist ({path_str})"),
                rollback_recipe: serde_json::json!({
                    "entity": "fs_entry",
                    "path": path_str,
                }),
            });
        }

        // 2. Added contiguous blocks in Shell RC files.
        for (rc_path, after_lines) in &after_payload.rc_files {
            let before_lines = before_payload
                .rc_files
                .get(rc_path)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            let hunks = compute_added_hunks(before_lines, after_lines);
            let file_label = Path::new(rc_path)
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| rc_path.clone());

            for hunk in hunks {
                let hash = hash_hunk(rc_path, &hunk);
                let line_count = hunk.added_lines.len();
                let disk_bytes: u64 = hunk.added_lines.iter().map(|l| l.len() as u64 + 1).sum();
                discovered.push(DiscoveredResource {
                    provider: self.id().into(),
                    kind: ResourceKind::RcHunk,
                    target_key: format!("rc_hunk:{rc_path}:{hash:016x}"),
                    display_name: format!(
                        "{file_label} (+{line_count} line{})",
                        if line_count == 1 { "" } else { "s" }
                    ),
                    trigger_cmd: None,
                    confidence: Confidence::High,
                    risk_level: RiskLevel::High,
                    attribution: Attribution::HookDiff,
                    session_id: session_id.clone(),
                    memory_bytes: 0,
                    disk_bytes,
                    reason: format!("shell RC block appended to {rc_path} ({line_count} line(s))"),
                    rollback_recipe: serde_json::json!({
                        "entity": "rc_hunk",
                        "path": rc_path,
                        "before_context": hunk.before_context,
                        "added_lines": hunk.added_lines,
                        "after_context": hunk.after_context,
                    }),
                });
            }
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
        let entity = res
            .rollback_recipe
            .get("entity")
            .and_then(|v| v.as_str())
            .unwrap_or("fs_entry");

        let action = if entity == "rc_hunk" {
            CleanupAction::RevertHunk
        } else {
            CleanupAction::Trash
        };

        if mode == CleanupMode::DryRun {
            return Ok(CleanupReceipt {
                id: receipt_id,
                resource_id: res.id.clone(),
                action,
                trash_path: None,
                undo_recipe: None,
                status: ReceiptStatus::DryRun,
                error_message: None,
                executed_at: now_unix_secs(),
            });
        }

        match entity {
            "fs_entry" => {
                let path_str = res
                    .rollback_recipe
                    .get("path")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| anyhow::anyhow!("fs_entry rollback_recipe missing `path`"))?;
                let path = PathBuf::from(path_str);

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
                        let res_rm = if ft.is_dir() && !ft.is_symlink() {
                            fs::remove_dir_all(&path)
                        } else {
                            fs::remove_file(&path)
                        };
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
            "rc_hunk" => cleanup_rc_hunk(&receipt_id, res, mode, ctx),
            other => Ok(CleanupReceipt {
                id: receipt_id,
                resource_id: res.id.clone(),
                action,
                trash_path: None,
                undo_recipe: None,
                status: ReceiptStatus::Failed,
                error_message: Some(format!("unsupported curl-sh entity `{other}`")),
                executed_at: now_unix_secs(),
            }),
        }
    }
}

fn cleanup_rc_hunk(
    receipt_id: &str,
    res: &ResourceRecord,
    mode: CleanupMode,
    ctx: &CleanupContext,
) -> Result<CleanupReceipt> {
    let rc_path_str = res
        .rollback_recipe
        .get("path")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow::anyhow!("rc_hunk rollback_recipe missing `path`"))?;
    let rc_path = PathBuf::from(rc_path_str);

    let added_lines = extract_string_vec(res.rollback_recipe.get("added_lines"));
    if added_lines.is_empty() {
        return Ok(CleanupReceipt {
            id: receipt_id.to_string(),
            resource_id: res.id.clone(),
            action: CleanupAction::RevertHunk,
            trash_path: None,
            undo_recipe: None,
            status: ReceiptStatus::Failed,
            error_message: Some("rc_hunk rollback_recipe missing non-empty `added_lines`".into()),
            executed_at: now_unix_secs(),
        });
    }
    let before_context = extract_string_vec(res.rollback_recipe.get("before_context"));
    let after_context = extract_string_vec(res.rollback_recipe.get("after_context"));

    let existing = match fs::read_to_string(&rc_path) {
        Ok(raw) => raw,
        Err(err) => {
            return Ok(CleanupReceipt {
                id: receipt_id.to_string(),
                resource_id: res.id.clone(),
                action: CleanupAction::RevertHunk,
                trash_path: None,
                undo_recipe: None,
                status: ReceiptStatus::Failed,
                error_message: Some(format!("failed to read {}: {err}", rc_path.display())),
                executed_at: now_unix_secs(),
            });
        }
    };

    let had_trailing_newline = existing.ends_with('\n');
    let mut lines: Vec<String> = existing.lines().map(ToString::to_string).collect();

    let Some(range) =
        find_hunk_removal_range(&lines, &before_context, &added_lines, &after_context)
    else {
        return Ok(CleanupReceipt {
            id: receipt_id.to_string(),
            resource_id: res.id.clone(),
            action: CleanupAction::RevertHunk,
            trash_path: None,
            undo_recipe: None,
            status: ReceiptStatus::Failed,
            error_message: Some(format!(
                "refusing to revert RC hunk in {}: lines appear edited or ambiguous",
                rc_path.display()
            )),
            executed_at: now_unix_secs(),
        });
    };

    let mut trash_path = None;
    let mut undo_recipe = None;
    if mode == CleanupMode::SoftTrash {
        let dir = ctx.trash.quarantine_rc_hunk(
            receipt_id,
            &res.id,
            &rc_path,
            res.rollback_recipe.clone(),
        )?;
        trash_path = Some(dir);
        undo_recipe = Some(serde_json::json!({
            "kind": "rc_hunk",
            "rc_path": rc_path,
        }));
    }

    lines.drain(range);
    let mut rendered = lines.join("\n");
    if !rendered.is_empty() && had_trailing_newline {
        rendered.push('\n');
    }
    atomic_write_following_symlink(&rc_path, rendered.as_bytes())?;

    Ok(CleanupReceipt {
        id: receipt_id.to_string(),
        resource_id: res.id.clone(),
        action: CleanupAction::RevertHunk,
        trash_path,
        undo_recipe,
        status: ReceiptStatus::Success,
        error_message: None,
        executed_at: now_unix_secs(),
    })
}

fn atomic_write_following_symlink(path: &Path, data: &[u8]) -> Result<()> {
    use std::io::Write;

    let target = if fs::symlink_metadata(path)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
    } else {
        path.to_path_buf()
    };

    let existing_perms = fs::metadata(&target).ok().map(|m| m.permissions());
    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    let tmp_name = format!(
        ".{}.zeroside.tmp.{}",
        target.file_name().and_then(|s| s.to_str()).unwrap_or("rc"),
        new_id()
    );
    let tmp_path = parent.join(tmp_name);

    let write_res = (|| -> std::io::Result<()> {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        f.write_all(data)?;
        f.sync_all()?;
        drop(f);
        if let Some(perms) = existing_perms {
            let _ = fs::set_permissions(&tmp_path, perms);
        }
        fs::rename(&tmp_path, &target)?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err.into());
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RcHunk {
    before_context: Vec<String>,
    added_lines: Vec<String>,
    after_context: Vec<String>,
}

fn compute_added_hunks(before: &[String], after: &[String]) -> Vec<RcHunk> {
    if after.is_empty() {
        return Vec::new();
    }

    let min_len = before.len().min(after.len());
    let mut prefix = 0usize;
    while prefix < min_len && before[prefix] == after[prefix] {
        prefix += 1;
    }

    let mut suffix = 0usize;
    while suffix < (min_len - prefix)
        && before[before.len() - 1 - suffix] == after[after.len() - 1 - suffix]
    {
        suffix += 1;
    }

    let b_mid = &before[prefix..before.len() - suffix];
    let a_mid = &after[prefix..after.len() - suffix];
    let m = b_mid.len();
    let n = a_mid.len();

    let mut matched_after = vec![false; after.len()];
    for item in matched_after.iter_mut().take(prefix) {
        *item = true;
    }
    for item in matched_after.iter_mut().skip(after.len() - suffix) {
        *item = true;
    }

    if m == 0 {
        // Pure insertion in the middle/end: all `a_mid` indices remain false.
    } else if n > 0 && m.saturating_mul(n) <= 2_000_000 {
        let mut dp = vec![vec![0usize; n + 1]; m + 1];
        for i in (0..m).rev() {
            for j in (0..n).rev() {
                if b_mid[i] == a_mid[j] {
                    dp[i][j] = 1 + dp[i + 1][j + 1];
                } else {
                    dp[i][j] = dp[i + 1][j].max(dp[i][j + 1]);
                }
            }
        }
        let (mut i, mut j) = (0usize, 0usize);
        while i < m && j < n {
            if b_mid[i] == a_mid[j] {
                matched_after[prefix + j] = true;
                i += 1;
                j += 1;
            } else if dp[i + 1][j] >= dp[i][j + 1] {
                i += 1;
            } else {
                j += 1;
            }
        }
    } else {
        // Bounded fallback for unusually huge files.
        let b_set: std::collections::HashSet<&str> = b_mid.iter().map(String::as_str).collect();
        for (j, line) in a_mid.iter().enumerate() {
            if b_set.contains(line.as_str()) {
                matched_after[prefix + j] = true;
            }
        }
    }

    let mut hunks = Vec::new();
    let mut idx = 0usize;
    while idx < after.len() {
        if matched_after[idx] {
            idx += 1;
            continue;
        }
        let start = idx;
        while idx < after.len() && !matched_after[idx] {
            idx += 1;
        }
        let end = idx;
        let added_lines = after[start..end].to_vec();
        if added_lines.iter().all(|l| l.trim().is_empty()) {
            continue;
        }
        let before_context = after[start.saturating_sub(3)..start].to_vec();
        let after_context = after[end..(end + 3).min(after.len())].to_vec();
        hunks.push(RcHunk {
            before_context,
            added_lines,
            after_context,
        });
    }

    hunks
}

fn find_hunk_removal_range(
    lines: &[String],
    before_context: &[String],
    added_lines: &[String],
    after_context: &[String],
) -> Option<std::ops::Range<usize>> {
    if added_lines.is_empty() || lines.len() < added_lines.len() {
        return None;
    }

    let matches_before = |idx: usize| -> bool {
        if before_context.is_empty() {
            idx == 0
        } else {
            idx >= before_context.len() && &lines[idx - before_context.len()..idx] == before_context
        }
    };
    let matches_after = |idx: usize| -> bool {
        let end = idx + added_lines.len();
        if after_context.is_empty() {
            end == lines.len()
        } else {
            end + after_context.len() <= lines.len()
                && &lines[end..end + after_context.len()] == after_context
        }
    };

    let exact_positions: Vec<usize> = lines
        .windows(added_lines.len())
        .enumerate()
        .filter_map(|(idx, win)| (win == added_lines).then_some(idx))
        .collect();

    if exact_positions.is_empty() {
        return None;
    }

    // 1. Both contexts match.
    let full_ctx: Vec<usize> = exact_positions
        .iter()
        .copied()
        .filter(|&idx| matches_before(idx) && matches_after(idx))
        .collect();
    if full_ctx.len() == 1 {
        let idx = full_ctx[0];
        return Some(idx..idx + added_lines.len());
    }

    // 2. One-sided non-empty context matches uniquely (e.g. an adjacent hunk was reverted first).
    let partial_ctx: Vec<usize> = exact_positions
        .iter()
        .copied()
        .filter(|&idx| {
            (!before_context.is_empty() && matches_before(idx))
                || (!after_context.is_empty() && matches_after(idx))
        })
        .collect();
    if partial_ctx.len() == 1 {
        let idx = partial_ctx[0];
        return Some(idx..idx + added_lines.len());
    }

    // 3. Unique exact match of `added_lines` anywhere in the RC file.
    if exact_positions.len() == 1 {
        let idx = exact_positions[0];
        return Some(idx..idx + added_lines.len());
    }

    None
}

fn expand_tilde(raw: &str, scope: &Scope) -> PathBuf {
    let home = scope
        .env
        .get("HOME")
        .filter(|h| !h.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(effective_home_dir);

    if raw == "~" {
        home
    } else if let Some(rest) = raw.strip_prefix("~/") {
        home.join(rest)
    } else {
        PathBuf::from(raw)
    }
}

fn dedup_paths(paths: Vec<PathBuf>) -> Vec<PathBuf> {
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::with_capacity(paths.len());
    for p in paths {
        if seen.insert(p.clone()) {
            out.push(p);
        }
    }
    out
}

fn extract_string_vec(val: Option<&serde_json::Value>) -> Vec<String> {
    val.and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|item| item.as_str().map(ToString::to_string))
                .collect()
        })
        .unwrap_or_default()
}

fn hash_hunk(rc_path: &str, hunk: &RcHunk) -> u64 {
    // Stable FNV-1a 64-bit hash so target_key is deterministic across processes.
    let mut h: u64 = 0xcbf29ce484222325;
    let feed = |h: &mut u64, bytes: &[u8]| {
        for &b in bytes {
            *h ^= u64::from(b);
            *h = h.wrapping_mul(0x100000001b3);
        }
        *h ^= 0xff;
        *h = h.wrapping_mul(0x100000001b3);
    };
    feed(&mut h, rc_path.as_bytes());
    for l in &hunk.before_context {
        feed(&mut h, l.as_bytes());
    }
    for l in &hunk.added_lines {
        feed(&mut h, l.as_bytes());
    }
    for l in &hunk.after_context {
        feed(&mut h, l.as_bytes());
    }
    h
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
    async fn detects_and_cleans_watchlist_entries_including_broken_symlinks() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path().join("home");
        let bin_dir = home.join(".local/bin");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::write(bin_dir.join("keep-tool"), "keep").unwrap();

        let provider =
            CurlShProvider::with_config(vec!["~/.local/bin".into()], vec!["~/.zshrc".into()], true);
        let mut scope = Scope {
            session_id: "sess-curl".into(),
            cwd: home.clone(),
            ..Default::default()
        };
        scope
            .env
            .insert("HOME".into(), home.to_string_lossy().into_owned());

        let before = provider
            .snapshot(&scope, &CommandIntent::ScriptInstall)
            .await
            .unwrap()
            .unwrap();

        // Installer adds a regular binary AND a broken symlink.
        let new_bin = bin_dir.join("ephemeral-cli");
        fs::write(&new_bin, "#!/bin/sh\necho hi\n").unwrap();
        let broken_link = bin_dir.join("broken-link");
        #[cfg(unix)]
        std::os::unix::fs::symlink(tmp.path().join("missing-target"), &broken_link).unwrap();

        let after = provider
            .snapshot(&scope, &CommandIntent::ScriptInstall)
            .await
            .unwrap()
            .unwrap();

        let findings = provider.diff(&before, &after).await.unwrap();
        assert_eq!(findings.len(), 2);
        assert!(findings.iter().all(|f| f.kind == ResourceKind::FsEntry));
        assert!(findings.iter().all(|f| f.confidence == Confidence::High));
        assert!(findings.iter().all(|f| f.risk_level == RiskLevel::Medium));

        let cleanup_ctx = CleanupContext::new(tmp.path().join("trash"));
        for item in &findings {
            let rec = to_record(item);
            let rcpt = provider
                .cleanup(&rec, CleanupMode::SoftTrash, &cleanup_ctx)
                .await
                .unwrap();
            assert_eq!(rcpt.status, ReceiptStatus::Success);
            assert_eq!(rcpt.action, CleanupAction::Trash);
            assert!(rcpt.trash_path.is_some());
        }

        assert!(bin_dir.join("keep-tool").exists());
        assert!(!new_bin.exists());
        assert!(fs::symlink_metadata(&broken_link).is_err());
    }

    #[tokio::test]
    async fn multi_hunk_rc_diff_revert_and_user_edit_safety_abort() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path().join("home");
        fs::create_dir_all(&home).unwrap();
        let zshrc = home.join(".zshrc");
        fs::write(
            &zshrc,
            "export EDITOR=vim\nexport LANG=en_US.UTF-8\nalias ll='ls -la'\n",
        )
        .unwrap();

        let provider = CurlShProvider::with_config(vec![], vec!["~/.zshrc".into()], true);
        let mut scope = Scope {
            session_id: "sess-rc".into(),
            cwd: home.clone(),
            ..Default::default()
        };
        scope
            .env
            .insert("HOME".into(), home.to_string_lossy().into_owned());

        let before = provider
            .snapshot(&scope, &CommandIntent::ScriptInstall)
            .await
            .unwrap()
            .unwrap();

        // Simulate installer inserting two separate hunks into .zshrc
        fs::write(
            &zshrc,
            "export EDITOR=vim\n# bun\nexport BUN_INSTALL=\"$HOME/.bun\"\nexport LANG=en_US.UTF-8\nalias ll='ls -la'\n# custom tool\nexport PATH=\"$HOME/.local/bin:$PATH\"\n",
        )
        .unwrap();

        let after = provider
            .snapshot(&scope, &CommandIntent::ScriptInstall)
            .await
            .unwrap()
            .unwrap();

        let findings = provider.diff(&before, &after).await.unwrap();
        assert_eq!(findings.len(), 2);
        assert!(findings.iter().all(|f| f.kind == ResourceKind::RcHunk));
        assert!(findings.iter().all(|f| f.risk_level == RiskLevel::High));
        assert!(
            findings
                .iter()
                .all(|f| f.target_key.starts_with("rc_hunk:"))
        );

        let trash_dir = tmp.path().join("trash");
        let cleanup_ctx = CleanupContext::new(trash_dir.clone());

        // Revert hunk 1
        let rec1 = to_record(&findings[0]);
        let rcpt1 = provider
            .cleanup(&rec1, CleanupMode::SoftTrash, &cleanup_ctx)
            .await
            .unwrap();
        assert_eq!(rcpt1.status, ReceiptStatus::Success);
        assert_eq!(rcpt1.action, CleanupAction::RevertHunk);
        assert!(rcpt1.trash_path.is_some());

        // User edits hunk 2 before cleanup -> safety abort must refuse to modify .zshrc
        let edited_content = fs::read_to_string(&zshrc)
            .unwrap()
            .replace("# custom tool", "# user customized comment");
        fs::write(&zshrc, &edited_content).unwrap();

        let rec2 = to_record(&findings[1]);
        let aborted = provider
            .cleanup(&rec2, CleanupMode::SoftTrash, &cleanup_ctx)
            .await
            .unwrap();
        assert_eq!(aborted.status, ReceiptStatus::Failed);
        assert!(
            aborted
                .error_message
                .as_deref()
                .unwrap_or("")
                .contains("edited")
        );
        // Verify user's edited .zshrc was left untouched
        assert_eq!(fs::read_to_string(&zshrc).unwrap(), edited_content);

        // Verify hunk 1 can be restored via TrashManager::restore
        let outcome = cleanup_ctx.trash.restore(&rcpt1.id).unwrap();
        assert!(matches!(
            outcome,
            zeroside_core::RestoreOutcome::RestoredRcHunk { .. }
        ));
        let restored_rc = fs::read_to_string(&zshrc).unwrap();
        assert!(restored_rc.contains("export BUN_INSTALL=\"$HOME/.bun\""));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn cleanup_rc_hunk_preserves_permissions_and_follows_symlink() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = TempDir::new().unwrap();
        let home = tmp.path().join("home");
        let dotfiles = tmp.path().join("dotfiles");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&dotfiles).unwrap();

        let real_zshrc = dotfiles.join("zshrc");
        fs::write(&real_zshrc, "export EDITOR=vim\n").unwrap();
        fs::set_permissions(&real_zshrc, fs::Permissions::from_mode(0o600)).unwrap();

        let symlink_zshrc = home.join(".zshrc");
        std::os::unix::fs::symlink(&real_zshrc, &symlink_zshrc).unwrap();

        let provider = CurlShProvider::with_config(vec![], vec!["~/.zshrc".into()], true);
        let mut scope = Scope {
            session_id: "sess-rc-sym".into(),
            cwd: home.clone(),
            ..Default::default()
        };
        scope
            .env
            .insert("HOME".into(), home.to_string_lossy().into_owned());

        let before = provider
            .snapshot(&scope, &CommandIntent::ScriptInstall)
            .await
            .unwrap()
            .unwrap();

        fs::write(
            &real_zshrc,
            "export EDITOR=vim\nexport ADDED_BY_INSTALLER=1\n",
        )
        .unwrap();

        let after = provider
            .snapshot(&scope, &CommandIntent::ScriptInstall)
            .await
            .unwrap()
            .unwrap();

        let findings = provider.diff(&before, &after).await.unwrap();
        assert_eq!(findings.len(), 1);

        let cleanup_ctx = CleanupContext::new(tmp.path().join("trash"));
        let rcpt = provider
            .cleanup(
                &to_record(&findings[0]),
                CleanupMode::SoftTrash,
                &cleanup_ctx,
            )
            .await
            .unwrap();
        assert_eq!(rcpt.status, ReceiptStatus::Success);

        // Symlink itself must remain a symlink, target must be reverted, and mode 0o600 preserved.
        assert!(
            fs::symlink_metadata(&symlink_zshrc)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(
            fs::read_to_string(&real_zshrc).unwrap(),
            "export EDITOR=vim\n"
        );
        let mode = fs::metadata(&real_zshrc).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
}
