use crate::error::{CoreError, Result};
use crate::model::now_unix_secs;
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrashManifest {
    pub receipt_id: String,
    pub resource_id: String,
    pub kind: String,
    pub original_path: Option<PathBuf>,
    pub bundle_file: Option<PathBuf>,
    pub created_at: i64,
    pub metadata: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrashEntryInfo {
    pub receipt_id: String,
    pub resource_id: String,
    pub kind: String,
    pub original_path: Option<PathBuf>,
    pub bundle_file: Option<PathBuf>,
    pub created_at: i64,
    pub size_bytes: u64,
    pub entry_dir: PathBuf,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PruneReport {
    pub pruned_count: usize,
    pub freed_bytes: u64,
    pub pruned_receipt_ids: Vec<String>,
    pub skipped_count: usize,
}

#[derive(Debug, Clone)]
pub enum RestoreOutcome {
    RestoredPath {
        original_path: PathBuf,
    },
    GitBundleAvailable {
        bundle_path: PathBuf,
        original_path: Option<PathBuf>,
    },
    RestoredRcHunk {
        rc_path: PathBuf,
    },
}

/// Manages soft-deleted files, directories, and git bundle backups under `~/.zeroside/trash/`.
#[derive(Debug, Clone)]
pub struct TrashManager {
    root: PathBuf,
}

impl TrashManager {
    pub fn new(root: PathBuf) -> Self {
        Self { root }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Moves a file, directory, or symlink (including broken symlinks) into
    /// `~/.zeroside/trash/<receipt_id>/payload` with a manifest, using a crash-safe staging dir.
    pub fn quarantine_path(
        &self,
        receipt_id: &str,
        resource_id: &str,
        source: &Path,
        metadata: serde_json::Value,
    ) -> Result<PathBuf> {
        validate_receipt_id(receipt_id)?;
        if fs::symlink_metadata(source).is_err() {
            return Err(CoreError::InvalidValue(format!(
                "cannot quarantine missing path: {}",
                source.display()
            )));
        }

        fs::create_dir_all(&self.root)?;
        let entry_dir = self.root.join(receipt_id);
        if fs::symlink_metadata(&entry_dir).is_ok() {
            return Err(CoreError::InvalidValue(format!(
                "trash entry already exists for receipt `{receipt_id}`"
            )));
        }

        let staging_dir = self
            .root
            .join(format!("{receipt_id}.tmp.{}", ulid::Ulid::generate()));
        fs::create_dir_all(&staging_dir)?;

        let manifest = TrashManifest {
            receipt_id: receipt_id.to_string(),
            resource_id: resource_id.to_string(),
            kind: "path".to_string(),
            original_path: Some(source.to_path_buf()),
            bundle_file: None,
            created_at: now_unix_secs(),
            metadata,
        };
        if let Err(err) = write_manifest_atomic(&staging_dir, &manifest) {
            let _ = remove_dir_all_handling_readonly(&staging_dir);
            return Err(err);
        }

        let payload_dst = staging_dir.join("payload");
        if let Err(err) = move_entry(source, &payload_dst) {
            if fs::symlink_metadata(&payload_dst).is_err() {
                let _ = remove_dir_all_handling_readonly(&staging_dir);
            }
            return Err(err);
        }

        if let Err(err) = fs::rename(&staging_dir, &entry_dir) {
            if fs::symlink_metadata(source).is_err() && move_entry(&payload_dst, source).is_ok() {
                let _ = remove_dir_all_handling_readonly(&staging_dir);
            }
            return Err(CoreError::Io(err));
        }

        Ok(entry_dir)
    }

    /// Stores a Shell RC hunk revert backup in `~/.zeroside/trash/<receipt_id>/manifest.json`.
    pub fn quarantine_rc_hunk(
        &self,
        receipt_id: &str,
        resource_id: &str,
        rc_path: &Path,
        metadata: serde_json::Value,
    ) -> Result<PathBuf> {
        validate_receipt_id(receipt_id)?;
        let entry_dir = self.root.join(receipt_id);
        fs::create_dir_all(&entry_dir)?;

        let manifest = TrashManifest {
            receipt_id: receipt_id.to_string(),
            resource_id: resource_id.to_string(),
            kind: "rc_hunk".to_string(),
            original_path: Some(rc_path.to_path_buf()),
            bundle_file: None,
            created_at: now_unix_secs(),
            metadata,
        };
        write_manifest_atomic(&entry_dir, &manifest)?;
        Ok(entry_dir)
    }

    /// Reserves a quarantine directory and manifest for a `git bundle` backup before worktree removal.
    pub fn prepare_git_bundle(
        &self,
        receipt_id: &str,
        resource_id: &str,
        original_path: &Path,
        metadata: serde_json::Value,
    ) -> Result<(PathBuf, PathBuf)> {
        validate_receipt_id(receipt_id)?;
        let entry_dir = self.root.join(receipt_id);
        fs::create_dir_all(&entry_dir)?;
        let bundle_path = entry_dir.join("backup.bundle");

        let manifest = TrashManifest {
            receipt_id: receipt_id.to_string(),
            resource_id: resource_id.to_string(),
            kind: "git_bundle".to_string(),
            original_path: Some(original_path.to_path_buf()),
            bundle_file: Some(bundle_path.clone()),
            created_at: now_unix_secs(),
            metadata,
        };
        write_manifest_atomic(&entry_dir, &manifest)?;
        Ok((entry_dir, bundle_path))
    }

    /// Restores a previously quarantined item identified by its receipt ID.
    pub fn restore(&self, receipt_id: &str) -> Result<RestoreOutcome> {
        validate_receipt_id(receipt_id)?;
        let entry_dir = self.root.join(receipt_id);
        let manifest_path = entry_dir.join("manifest.json");
        if !manifest_path.exists() {
            return Err(CoreError::InvalidValue(format!(
                "no quarantine manifest found for receipt `{receipt_id}`"
            )));
        }
        let manifest: TrashManifest = serde_json::from_str(&fs::read_to_string(&manifest_path)?)?;

        match manifest.kind.as_str() {
            "path" => {
                let original_path = manifest.original_path.ok_or_else(|| {
                    CoreError::InvalidValue("manifest missing original_path".into())
                })?;
                if fs::symlink_metadata(&original_path).is_ok() {
                    return Err(CoreError::InvalidValue(format!(
                        "refusing to overwrite existing path: {}",
                        original_path.display()
                    )));
                }
                if let Some(parent) = original_path.parent() {
                    fs::create_dir_all(parent)?;
                }
                let payload_src = entry_dir.join("payload");
                move_entry(&payload_src, &original_path)?;
                let _ = remove_dir_all_handling_readonly(&entry_dir);
                Ok(RestoreOutcome::RestoredPath { original_path })
            }
            "git_bundle" => {
                let bundle_path = manifest
                    .bundle_file
                    .unwrap_or_else(|| entry_dir.join("backup.bundle"));
                if !bundle_path.exists() {
                    return Err(CoreError::InvalidValue(format!(
                        "backup bundle missing: {}",
                        bundle_path.display()
                    )));
                }
                Ok(RestoreOutcome::GitBundleAvailable {
                    bundle_path,
                    original_path: manifest.original_path,
                })
            }
            "rc_hunk" => {
                let rc_path = manifest.original_path.ok_or_else(|| {
                    CoreError::InvalidValue("rc_hunk manifest missing original_path".into())
                })?;
                let added_lines = parse_string_array(manifest.metadata.get("added_lines"))?;
                if added_lines.is_empty() {
                    return Err(CoreError::InvalidValue(
                        "rc_hunk manifest missing non-empty added_lines".into(),
                    ));
                }
                let before_context = parse_string_array(manifest.metadata.get("before_context"))?;
                let after_context = parse_string_array(manifest.metadata.get("after_context"))?;

                let existing = match fs::read_to_string(&rc_path) {
                    Ok(raw) => raw,
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => String::new(),
                    Err(err) => return Err(CoreError::Io(err)),
                };
                let mut lines: Vec<String> = existing.lines().map(ToString::to_string).collect();

                if !contains_subslice(&lines, &added_lines) {
                    let insert_at =
                        find_hunk_insertion_index(&lines, &before_context, &after_context);
                    lines.splice(insert_at..insert_at, added_lines);

                    let mut rendered = lines.join("\n");
                    if !rendered.is_empty() {
                        rendered.push('\n');
                    }
                    write_file_atomic_preserving_symlink(&rc_path, rendered.as_bytes())?;
                }

                let _ = remove_dir_all_handling_readonly(&entry_dir);
                Ok(RestoreOutcome::RestoredRcHunk { rc_path })
            }
            other => Err(CoreError::InvalidValue(format!(
                "unsupported trash manifest kind: {other}"
            ))),
        }
    }

    /// Recovers or cleans aged `.tmp.*` staging directories in the trash root.
    ///
    /// Never deletes any `.tmp.*` directory containing a `payload`. If an aged staging directory
    /// holds both a valid `manifest.json` and `payload`, it is recovered by renaming it to its
    /// final `entry_dir`. Only aged `.tmp.*` directories without `payload` are deleted.
    pub fn cleanup_incomplete_entries(&self, min_age_secs: u64) -> Result<usize> {
        if !self.root.exists() {
            return Ok(0);
        }

        let now = SystemTime::now();
        let min_age = Duration::from_secs(min_age_secs);
        let mut handled = 0usize;

        for dir_entry in fs::read_dir(&self.root)? {
            let Ok(dir_entry) = dir_entry else {
                continue;
            };
            let staging_dir = dir_entry.path();
            let Ok(meta) = fs::symlink_metadata(&staging_dir) else {
                continue;
            };
            if !meta.file_type().is_dir() {
                continue;
            }
            let Some(name) = staging_dir.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !name.contains(".tmp.") {
                continue;
            }

            let Ok(modified) = meta.modified() else {
                continue;
            };
            let age = now.duration_since(modified).unwrap_or(Duration::ZERO);
            if age < min_age {
                continue;
            }

            let has_payload = fs::symlink_metadata(staging_dir.join("payload")).is_ok();
            if has_payload {
                let manifest_path = staging_dir.join("manifest.json");
                if let Ok(raw) = fs::read_to_string(&manifest_path)
                    && let Ok(manifest) = serde_json::from_str::<TrashManifest>(&raw)
                    && validate_receipt_id(&manifest.receipt_id).is_ok()
                {
                    let target_dir = self.root.join(&manifest.receipt_id);
                    if fs::symlink_metadata(&target_dir).is_err()
                        && fs::rename(&staging_dir, &target_dir).is_ok()
                    {
                        handled += 1;
                    }
                }
                continue;
            }

            if remove_dir_all_handling_readonly(&staging_dir).is_ok() {
                handled += 1;
            }
        }

        Ok(handled)
    }

    /// Lists valid trash entries sorted newest-first (`created_at DESC`).
    ///
    /// Non-directory entries and entries with missing or corrupt `manifest.json` files
    /// are safely skipped.
    pub fn list_entries(&self) -> Result<Vec<TrashEntryInfo>> {
        let (entries, _) = self.scan_entries()?;
        Ok(entries)
    }

    /// Prunes expired trash entries older than `ttl_days` using the current wall-clock time.
    pub fn prune_expired(&self, ttl_days: u32) -> Result<PruneReport> {
        self.prune_expired_at(ttl_days, now_unix_secs())
    }

    /// Dry-run preview of `prune_expired` using the current wall-clock time.
    pub fn prune_expired_dry_run(&self, ttl_days: u32) -> Result<PruneReport> {
        self.prune_expired_dry_run_at(ttl_days, now_unix_secs())
    }

    /// Prunes expired trash entries relative to `now_unix`, treating `ttl_days == 0` as
    /// immediate expiry.
    pub fn prune_expired_at(&self, ttl_days: u32, now_unix: i64) -> Result<PruneReport> {
        self.prune_expired_with_options(ttl_days, now_unix, false)
    }

    /// Dry-run preview of `prune_expired_at` without deleting any files.
    pub fn prune_expired_dry_run_at(&self, ttl_days: u32, now_unix: i64) -> Result<PruneReport> {
        self.prune_expired_with_options(ttl_days, now_unix, true)
    }

    pub fn prune_expired_with_options(
        &self,
        ttl_days: u32,
        now_unix: i64,
        dry_run: bool,
    ) -> Result<PruneReport> {
        let (entries, mut skipped_count) = self.scan_entries()?;
        let ttl_secs = i64::from(ttl_days).saturating_mul(86_400);

        let mut report = PruneReport {
            pruned_count: 0,
            freed_bytes: 0,
            pruned_receipt_ids: Vec::new(),
            skipped_count: 0,
        };

        for entry in entries {
            let expired = ttl_days == 0 || now_unix.saturating_sub(entry.created_at) >= ttl_secs;
            if !expired {
                continue;
            }
            if !dry_run && remove_dir_all_handling_readonly(&entry.entry_dir).is_err() {
                skipped_count += 1;
                continue;
            }
            report.pruned_count += 1;
            report.freed_bytes = report.freed_bytes.saturating_add(entry.size_bytes);
            report.pruned_receipt_ids.push(entry.receipt_id);
        }

        report.skipped_count = skipped_count;
        Ok(report)
    }

    fn scan_entries(&self) -> Result<(Vec<TrashEntryInfo>, usize)> {
        if !self.root.exists() {
            return Ok((Vec::new(), 0));
        }

        let mut entries = Vec::new();
        let mut skipped_count = 0usize;

        for dir_entry in fs::read_dir(&self.root)? {
            let Ok(dir_entry) = dir_entry else {
                skipped_count += 1;
                continue;
            };
            let entry_dir = dir_entry.path();
            let Ok(meta) = fs::symlink_metadata(&entry_dir) else {
                skipped_count += 1;
                continue;
            };
            if !meta.file_type().is_dir() {
                skipped_count += 1;
                continue;
            }
            if entry_dir
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.contains(".tmp."))
            {
                continue;
            }

            let manifest_path = entry_dir.join("manifest.json");
            let Ok(raw) = fs::read_to_string(&manifest_path) else {
                skipped_count += 1;
                continue;
            };
            let Ok(manifest) = serde_json::from_str::<TrashManifest>(&raw) else {
                skipped_count += 1;
                continue;
            };

            let size_bytes = path_size_bytes(&entry_dir);
            entries.push(TrashEntryInfo {
                receipt_id: manifest.receipt_id,
                resource_id: manifest.resource_id,
                kind: manifest.kind,
                original_path: manifest.original_path,
                bundle_file: manifest.bundle_file,
                created_at: manifest.created_at,
                size_bytes,
                entry_dir,
            });
        }

        entries.sort_by(|a, b| {
            b.created_at
                .cmp(&a.created_at)
                .then_with(|| a.receipt_id.cmp(&b.receipt_id))
        });
        Ok((entries, skipped_count))
    }
}

fn path_size_bytes(path: &Path) -> u64 {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return 0;
    };
    let ft = meta.file_type();
    if ft.is_symlink() || ft.is_file() {
        return meta.len();
    }
    if ft.is_dir() {
        let Ok(rd) = fs::read_dir(path) else {
            return 0;
        };
        let mut total = 0u64;
        for entry in rd.flatten() {
            total = total.saturating_add(path_size_bytes(&entry.path()));
        }
        return total;
    }
    0
}

fn parse_string_array(val: Option<&serde_json::Value>) -> Result<Vec<String>> {
    let Some(val) = val else {
        return Ok(Vec::new());
    };
    if val.is_null() {
        return Ok(Vec::new());
    }
    let arr = val.as_array().ok_or_else(|| {
        CoreError::InvalidValue("expected string array in rc_hunk metadata".into())
    })?;
    arr.iter()
        .map(|item| {
            item.as_str().map(ToString::to_string).ok_or_else(|| {
                CoreError::InvalidValue("expected string element in rc_hunk metadata".into())
            })
        })
        .collect()
}

fn contains_subslice(haystack: &[String], needle: &[String]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

fn find_subslice(haystack: &[String], needle: &[String]) -> Option<usize> {
    if needle.is_empty() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn find_hunk_insertion_index(
    lines: &[String],
    before_context: &[String],
    after_context: &[String],
) -> usize {
    if !before_context.is_empty() && !after_context.is_empty() {
        let combined_len = before_context.len() + after_context.len();
        if lines.len() >= combined_len {
            for idx in 0..=(lines.len() - combined_len) {
                if &lines[idx..idx + before_context.len()] == before_context
                    && &lines[idx + before_context.len()..idx + combined_len] == after_context
                {
                    return idx + before_context.len();
                }
            }
        }
    }
    if let Some(idx) = find_subslice(lines, before_context) {
        return idx + before_context.len();
    }
    if let Some(idx) = find_subslice(lines, after_context) {
        return idx;
    }
    lines.len()
}

/// Rejects path-traversal or empty receipt identifiers.
pub fn validate_receipt_id(receipt_id: &str) -> Result<()> {
    if receipt_id.is_empty()
        || receipt_id == "."
        || receipt_id == ".."
        || receipt_id.contains(['/', '\\', '\0'])
    {
        return Err(CoreError::InvalidValue(format!(
            "invalid receipt id `{receipt_id}`"
        )));
    }
    Ok(())
}

fn write_manifest_atomic(entry_dir: &Path, manifest: &TrashManifest) -> Result<()> {
    let raw = serde_json::to_string_pretty(manifest)?;
    let tmp_path = entry_dir.join(format!("manifest.json.tmp.{}", ulid::Ulid::generate()));
    let write_res = (|| -> Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        file.write_all(raw.as_bytes())?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp_path, entry_dir.join("manifest.json")) {
        let _ = fs::remove_file(&tmp_path);
        return Err(CoreError::Io(err));
    }
    Ok(())
}

fn resolve_symlink_target(path: &Path) -> PathBuf {
    let mut current = path.to_path_buf();
    for _ in 0..16 {
        let Ok(meta) = fs::symlink_metadata(&current) else {
            break;
        };
        if !meta.file_type().is_symlink() {
            break;
        }
        let Ok(target) = fs::read_link(&current) else {
            break;
        };
        current = if target.is_absolute() {
            target
        } else if let Some(parent) = current.parent() {
            parent.join(target)
        } else {
            target
        };
    }
    current
}

fn write_file_atomic_preserving_symlink(path: &Path, contents: &[u8]) -> Result<()> {
    let target = resolve_symlink_target(path);
    if let Some(parent) = target.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let existing_perms = fs::metadata(&target).ok().map(|m| m.permissions());
    let file_name = target.file_name().and_then(|n| n.to_str()).unwrap_or("rc");
    let tmp_name = format!(".{file_name}.zeroside.tmp.{}", ulid::Ulid::generate());
    let tmp_path = match target.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(tmp_name),
        _ => PathBuf::from(tmp_name),
    };

    let write_res = (|| -> Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        file.write_all(contents)?;
        file.sync_all()?;
        if let Some(perms) = existing_perms {
            fs::set_permissions(&tmp_path, perms)?;
        }
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(err) = fs::rename(&tmp_path, &target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(CoreError::Io(err));
    }

    Ok(())
}

/// Moves a file, directory, or symlink, falling back to recursive copy + delete across filesystems (EXDEV).
fn move_entry(src: &Path, dst: &Path) -> Result<()> {
    match fs::rename(src, dst) {
        Ok(()) => Ok(()),
        Err(err) if is_cross_device(&err) => {
            let meta = fs::symlink_metadata(src)?;
            let file_type = meta.file_type();
            if file_type.is_symlink() {
                copy_symlink(src, dst)?;
                remove_file_handling_readonly(src)?;
            } else if file_type.is_dir() {
                copy_dir_recursive(src, dst)?;
                remove_dir_all_handling_readonly(src)?;
            } else {
                fs::copy(src, dst)?;
                if let Ok(f) = fs::File::open(dst) {
                    let _ = f.sync_all();
                }
                remove_file_handling_readonly(src)?;
            }
            Ok(())
        }
        Err(err) => Err(CoreError::Io(err)),
    }
}

fn copy_symlink(src: &Path, dst: &Path) -> Result<()> {
    let target = fs::read_link(src)?;
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&target, dst)?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = target;
        Err(CoreError::InvalidValue(
            "symlink restoration is only supported on unix platforms".into(),
        ))
    }
}

fn is_cross_device(err: &std::io::Error) -> bool {
    #[cfg(unix)]
    {
        err.raw_os_error() == Some(libc::EXDEV)
    }
    #[cfg(not(unix))]
    {
        let _ = err;
        false
    }
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<()> {
    let src_meta = fs::symlink_metadata(src)?;
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let src_path = entry.path();
        let meta = fs::symlink_metadata(&src_path)?;
        let file_type = meta.file_type();
        let dst_path = dst.join(entry.file_name());
        if file_type.is_symlink() {
            copy_symlink(&src_path, &dst_path)?;
        } else if file_type.is_dir() {
            copy_dir_recursive(&src_path, &dst_path)?;
        } else {
            fs::copy(&src_path, &dst_path)?;
            if let Ok(f) = fs::File::open(&dst_path) {
                let _ = f.sync_all();
            }
        }
    }
    fs::set_permissions(dst, src_meta.permissions())?;
    Ok(())
}

fn remove_file_handling_readonly(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
            #[cfg(unix)]
            if let Some(parent) = path.parent()
                && let Ok(meta) = fs::symlink_metadata(parent)
            {
                use std::os::unix::fs::PermissionsExt;
                let mut perms = meta.permissions();
                perms.set_mode(perms.mode() | 0o700);
                let _ = fs::set_permissions(parent, perms);
            }
            fs::remove_file(path).map_err(CoreError::Io)
        }
        Err(err) => Err(CoreError::Io(err)),
    }
}

fn remove_dir_all_handling_readonly(path: &Path) -> Result<()> {
    match fs::remove_dir_all(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
            make_tree_writable(path);
            fs::remove_dir_all(path).map_err(CoreError::Io)
        }
        Err(err) => Err(CoreError::Io(err)),
    }
}

#[cfg(unix)]
fn make_tree_writable(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let Ok(meta) = fs::symlink_metadata(path) else {
        return;
    };
    let ft = meta.file_type();
    if ft.is_symlink() {
        return;
    }
    if ft.is_dir() {
        let mut perms = meta.permissions();
        perms.set_mode(perms.mode() | 0o700);
        let _ = fs::set_permissions(path, perms);
        if let Ok(rd) = fs::read_dir(path) {
            for entry in rd.flatten() {
                make_tree_writable(&entry.path());
            }
        }
    } else if ft.is_file() {
        let mut perms = meta.permissions();
        perms.set_mode(perms.mode() | 0o200);
        let _ = fs::set_permissions(path, perms);
    }
}

#[cfg(not(unix))]
fn make_tree_writable(_path: &Path) {}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn quarantine_and_restore_directory_roundtrip() {
        let tmp = TempDir::new().unwrap();
        let trash = TrashManager::new(tmp.path().join("trash"));

        let target = tmp.path().join("ephemeral-dir");
        fs::create_dir_all(&target).unwrap();
        fs::write(target.join("hello.txt"), "zeroside").unwrap();

        let entry = trash
            .quarantine_path(
                "rcpt-1",
                "res-1",
                &target,
                serde_json::json!({"note": "test"}),
            )
            .unwrap();
        assert!(!target.exists());
        assert!(entry.join("manifest.json").exists());

        let outcome = trash.restore("rcpt-1").unwrap();
        assert!(matches!(outcome, RestoreOutcome::RestoredPath { .. }));
        assert_eq!(
            fs::read_to_string(target.join("hello.txt")).unwrap(),
            "zeroside"
        );
    }

    #[test]
    fn restore_refuses_to_clobber_existing_path() {
        let tmp = TempDir::new().unwrap();
        let trash = TrashManager::new(tmp.path().join("trash"));

        let target = tmp.path().join("file.txt");
        fs::write(&target, "original").unwrap();
        trash
            .quarantine_path("rcpt-2", "res-2", &target, serde_json::json!({}))
            .unwrap();

        // Recreate a new file at the original path.
        fs::write(&target, "newer-user-file").unwrap();
        let err = trash.restore("rcpt-2").unwrap_err();
        assert!(err.to_string().contains("refusing to overwrite"));
        assert_eq!(fs::read_to_string(&target).unwrap(), "newer-user-file");
    }

    #[cfg(unix)]
    #[test]
    fn quarantine_and_restore_broken_symlink_and_nested_symlink() {
        let tmp = TempDir::new().unwrap();
        let trash = TrashManager::new(tmp.path().join("trash"));

        let broken_link = tmp.path().join("broken-tool");
        let missing_target = tmp.path().join("does-not-exist");
        std::os::unix::fs::symlink(&missing_target, &broken_link).unwrap();
        assert!(!broken_link.exists());
        assert!(fs::symlink_metadata(&broken_link).is_ok());

        trash
            .quarantine_path("rcpt-sym", "res-sym", &broken_link, serde_json::json!({}))
            .unwrap();
        assert!(fs::symlink_metadata(&broken_link).is_err());

        let outcome = trash.restore("rcpt-sym").unwrap();
        assert!(matches!(outcome, RestoreOutcome::RestoredPath { .. }));
        assert_eq!(fs::read_link(&broken_link).unwrap(), missing_target);

        // Also verify copy_dir_recursive preserves broken symlinks without following targets.
        let src_dir = tmp.path().join("dir-with-symlink");
        fs::create_dir_all(&src_dir).unwrap();
        std::os::unix::fs::symlink(&missing_target, src_dir.join("nested-broken")).unwrap();
        let copied_dir = tmp.path().join("copied-dir");
        copy_dir_recursive(&src_dir, &copied_dir).unwrap();
        assert_eq!(
            fs::read_link(copied_dir.join("nested-broken")).unwrap(),
            missing_target
        );
    }

    #[test]
    fn quarantine_and_restore_rc_hunk_context_shifted_and_no_duplicates() {
        let tmp = TempDir::new().unwrap();
        let trash = TrashManager::new(tmp.path().join("trash"));
        let rc_path = tmp.path().join(".zshrc");

        // 1. Exact context restoration
        fs::write(&rc_path, "export EDITOR=vim\nalias ll='ls -la'\n").unwrap();
        trash
            .quarantine_rc_hunk(
                "rcpt-rc-1",
                "res-rc-1",
                &rc_path,
                serde_json::json!({
                    "before_context": ["export EDITOR=vim"],
                    "added_lines": ["# Added by agent", "export FOO=bar"],
                    "after_context": ["alias ll='ls -la'"],
                }),
            )
            .unwrap();
        let outcome = trash.restore("rcpt-rc-1").unwrap();
        assert!(matches!(
            outcome,
            RestoreOutcome::RestoredRcHunk { ref rc_path } if rc_path.ends_with(".zshrc")
        ));
        assert_eq!(
            fs::read_to_string(&rc_path).unwrap(),
            "export EDITOR=vim\n# Added by agent\nexport FOO=bar\nalias ll='ls -la'\n"
        );

        // 2. Duplicate avoidance when added_lines are already present
        trash
            .quarantine_rc_hunk(
                "rcpt-rc-2",
                "res-rc-2",
                &rc_path,
                serde_json::json!({
                    "before_context": ["export EDITOR=vim"],
                    "added_lines": ["# Added by agent", "export FOO=bar"],
                    "after_context": ["alias ll='ls -la'"],
                }),
            )
            .unwrap();
        trash.restore("rcpt-rc-2").unwrap();
        assert_eq!(
            fs::read_to_string(&rc_path).unwrap(),
            "export EDITOR=vim\n# Added by agent\nexport FOO=bar\nalias ll='ls -la'\n"
        );

        // 3. Fallback append when both contexts shifted
        fs::write(&rc_path, "export PATH=/usr/bin\n").unwrap();
        trash
            .quarantine_rc_hunk(
                "rcpt-rc-3",
                "res-rc-3",
                &rc_path,
                serde_json::json!({
                    "before_context": ["missing before"],
                    "added_lines": ["export AGENT_HOME=/opt/agent"],
                    "after_context": ["missing after"],
                }),
            )
            .unwrap();
        trash.restore("rcpt-rc-3").unwrap();
        assert_eq!(
            fs::read_to_string(&rc_path).unwrap(),
            "export PATH=/usr/bin\nexport AGENT_HOME=/opt/agent\n"
        );
    }

    fn write_test_trash_entry(
        trash: &TrashManager,
        receipt_id: &str,
        created_at: i64,
        payload_bytes: &[u8],
    ) {
        let entry_dir = trash.root().join(receipt_id);
        fs::create_dir_all(&entry_dir).unwrap();
        fs::write(entry_dir.join("payload"), payload_bytes).unwrap();
        let manifest = TrashManifest {
            receipt_id: receipt_id.to_string(),
            resource_id: format!("res-{receipt_id}"),
            kind: "path".to_string(),
            original_path: Some(PathBuf::from(format!("/tmp/orig/{receipt_id}"))),
            bundle_file: None,
            created_at,
            metadata: serde_json::json!({}),
        };
        write_manifest_atomic(&entry_dir, &manifest).unwrap();
    }

    #[test]
    fn list_entries_sorts_newest_first_and_skips_corrupt_entries() {
        let tmp = TempDir::new().unwrap();
        let trash = TrashManager::new(tmp.path().join("trash"));

        // Non-existent trash root returns empty vec cleanly
        assert!(trash.list_entries().unwrap().is_empty());

        write_test_trash_entry(&trash, "rcpt-old", 1_000, b"12345");
        write_test_trash_entry(&trash, "rcpt-new", 2_000, b"1234567890");

        // Stray file and corrupt manifest dir should be skipped without failing
        fs::write(trash.root().join("stray-file.txt"), b"ignore").unwrap();
        let corrupt_dir = trash.root().join("rcpt-corrupt");
        fs::create_dir_all(&corrupt_dir).unwrap();
        fs::write(corrupt_dir.join("manifest.json"), "{not valid json").unwrap();
        let missing_manifest_dir = trash.root().join("rcpt-missing-manifest");
        fs::create_dir_all(&missing_manifest_dir).unwrap();

        let entries = trash.list_entries().unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].receipt_id, "rcpt-new");
        assert_eq!(entries[1].receipt_id, "rcpt-old");
        assert!(entries[0].size_bytes >= 10);
        assert!(entries[1].size_bytes >= 5);
    }

    #[cfg(unix)]
    #[test]
    fn list_entries_measures_symlink_without_following_target() {
        let tmp = TempDir::new().unwrap();
        let trash = TrashManager::new(tmp.path().join("trash"));
        let large_outside = tmp.path().join("large-outside.bin");
        fs::write(&large_outside, vec![b'x'; 8192]).unwrap();

        let entry_dir = trash.root().join("rcpt-sym-size");
        fs::create_dir_all(&entry_dir).unwrap();
        std::os::unix::fs::symlink(&large_outside, entry_dir.join("payload")).unwrap();
        let manifest = TrashManifest {
            receipt_id: "rcpt-sym-size".into(),
            resource_id: "res-sym".into(),
            kind: "path".into(),
            original_path: Some(tmp.path().join("orig-link")),
            bundle_file: None,
            created_at: 5_000,
            metadata: serde_json::json!({}),
        };
        write_manifest_atomic(&entry_dir, &manifest).unwrap();

        let entries = trash.list_entries().unwrap();
        assert_eq!(entries.len(), 1);
        // Should only include manifest + symlink metadata length, NOT the 8192-byte outside target
        assert!(entries[0].size_bytes < 4096);
    }

    #[test]
    fn prune_expired_at_handles_ttl_zero_dry_run_and_corrupt_entries() {
        let tmp = TempDir::new().unwrap();
        let trash = TrashManager::new(tmp.path().join("trash"));
        let now = 10_000_000i64;

        // Non-existent trash root returns empty report
        let empty_report = trash.prune_expired_at(7, now).unwrap();
        assert_eq!(empty_report.pruned_count, 0);
        assert_eq!(empty_report.freed_bytes, 0);
        assert_eq!(empty_report.skipped_count, 0);

        // 10 days old (expired under ttl_days = 7)
        write_test_trash_entry(&trash, "rcpt-expired-10d", now - 10 * 86_400, b"aaaa");
        // Exactly 7 days old (expired under >= ttl_secs)
        write_test_trash_entry(&trash, "rcpt-expired-7d", now - 7 * 86_400, b"bbbbbb");
        // 2 days old (fresh under ttl_days = 7)
        write_test_trash_entry(&trash, "rcpt-fresh-2d", now - 2 * 86_400, b"cccccccc");

        // Corrupt entry and stray file -> counted in skipped_count
        let corrupt_dir = trash.root().join("rcpt-bad");
        fs::create_dir_all(&corrupt_dir).unwrap();
        fs::write(corrupt_dir.join("manifest.json"), "bad").unwrap();
        fs::write(trash.root().join("stray"), b"x").unwrap();

        // Dry-run preview must not delete anything
        let dry = trash.prune_expired_dry_run_at(7, now).unwrap();
        assert_eq!(dry.pruned_count, 2);
        assert_eq!(dry.skipped_count, 2);
        assert!(dry.freed_bytes > 0);
        assert!(trash.root().join("rcpt-expired-10d").exists());
        assert!(trash.root().join("rcpt-expired-7d").exists());
        assert!(trash.root().join("rcpt-fresh-2d").exists());

        // Real prune under ttl_days = 7 removes only the two expired entries
        let report = trash.prune_expired_at(7, now).unwrap();
        assert_eq!(report.pruned_count, 2);
        assert_eq!(report.skipped_count, 2);
        assert_eq!(report.freed_bytes, dry.freed_bytes);
        assert!(
            report
                .pruned_receipt_ids
                .contains(&"rcpt-expired-10d".to_string())
        );
        assert!(
            report
                .pruned_receipt_ids
                .contains(&"rcpt-expired-7d".to_string())
        );
        assert!(!trash.root().join("rcpt-expired-10d").exists());
        assert!(!trash.root().join("rcpt-expired-7d").exists());
        assert!(trash.root().join("rcpt-fresh-2d").exists());

        // ttl_days = 0 treats even fresh/future entries as immediately expired
        let report_zero = trash.prune_expired_at(0, now - 1000).unwrap();
        assert_eq!(report_zero.pruned_count, 1);
        assert_eq!(
            report_zero.pruned_receipt_ids,
            vec!["rcpt-fresh-2d".to_string()]
        );
        assert!(!trash.root().join("rcpt-fresh-2d").exists());
    }

    #[test]
    fn validate_receipt_id_rejects_traversal_and_special_names() {
        assert!(validate_receipt_id("01JABC123").is_ok());
        assert!(validate_receipt_id("rcpt-1_ok").is_ok());

        for bad in ["", ".", "..", "../etc", "a/b", "a\\b", "bad\0id"] {
            assert!(
                validate_receipt_id(bad).is_err(),
                "expected `{bad}` to be rejected"
            );
        }

        let tmp = TempDir::new().unwrap();
        let trash = TrashManager::new(tmp.path().join("trash"));
        let sample = tmp.path().join("sample.txt");
        fs::write(&sample, "data").unwrap();
        assert!(
            trash
                .quarantine_path("../escape", "res-1", &sample, serde_json::json!({}))
                .is_err()
        );
        assert!(trash.restore("../escape").is_err());
    }

    #[test]
    fn cleanup_incomplete_entries_recovers_staged_and_preserves_payload() {
        let tmp = TempDir::new().unwrap();
        let trash = TrashManager::new(tmp.path().join("trash"));
        fs::create_dir_all(trash.root()).unwrap();

        // 1. Aged empty staging dir -> removed
        let empty_tmp = trash.root().join("rcpt-empty.tmp.01TEST");
        fs::create_dir_all(&empty_tmp).unwrap();

        // 2. Aged staging dir with manifest only (no payload) -> removed
        let manifest_only_tmp = trash.root().join("rcpt-manifest-only.tmp.02TEST");
        fs::create_dir_all(&manifest_only_tmp).unwrap();
        write_manifest_atomic(
            &manifest_only_tmp,
            &TrashManifest {
                receipt_id: "rcpt-manifest-only".into(),
                resource_id: "res-1".into(),
                kind: "path".into(),
                original_path: Some(tmp.path().join("x")),
                bundle_file: None,
                created_at: 1_000,
                metadata: serde_json::json!({}),
            },
        )
        .unwrap();

        // 3. Aged staging dir with payload ONLY (missing/corrupt manifest) -> MUST NEVER BE DELETED!
        let payload_only_tmp = trash.root().join("rcpt-payload-only.tmp.03TEST");
        fs::create_dir_all(&payload_only_tmp).unwrap();
        fs::write(payload_only_tmp.join("payload"), b"precious user data").unwrap();

        // 4. Aged staging dir with valid manifest + payload -> recovered to final entry_dir
        let recoverable_tmp = trash.root().join("rcpt-recover.tmp.04TEST");
        fs::create_dir_all(&recoverable_tmp).unwrap();
        fs::write(recoverable_tmp.join("payload"), b"recovered data").unwrap();
        write_manifest_atomic(
            &recoverable_tmp,
            &TrashManifest {
                receipt_id: "rcpt-recover".into(),
                resource_id: "res-2".into(),
                kind: "path".into(),
                original_path: Some(tmp.path().join("recovered.txt")),
                bundle_file: None,
                created_at: 2_000,
                metadata: serde_json::json!({}),
            },
        )
        .unwrap();

        // With large min_age_secs, nothing is touched.
        assert_eq!(trash.cleanup_incomplete_entries(3600).unwrap(), 0);
        assert!(empty_tmp.exists());

        // With min_age_secs = 0: empty & manifest-only removed (2), recoverable recovered (1) -> 3;
        // payload-only staging dir is strictly preserved.
        let handled = trash.cleanup_incomplete_entries(0).unwrap();
        assert_eq!(handled, 3);
        assert!(!empty_tmp.exists());
        assert!(!manifest_only_tmp.exists());
        assert!(payload_only_tmp.join("payload").exists());
        assert!(!recoverable_tmp.exists());
        assert!(trash.root().join("rcpt-recover").join("payload").exists());

        // Recovered entry can be listed and restored normally.
        let outcome = trash.restore("rcpt-recover").unwrap();
        assert!(matches!(outcome, RestoreOutcome::RestoredPath { .. }));
        assert_eq!(
            fs::read(tmp.path().join("recovered.txt")).unwrap(),
            b"recovered data"
        );
    }

    #[cfg(unix)]
    #[test]
    fn copy_dir_recursive_and_remove_handle_readonly_entries() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = TempDir::new().unwrap();
        let src = tmp.path().join("readonly-tree");
        let nested = src.join("sub");
        fs::create_dir_all(&nested).unwrap();
        let ro_file = nested.join("secret.txt");
        fs::write(&ro_file, "immutable").unwrap();
        fs::set_permissions(&ro_file, fs::Permissions::from_mode(0o444)).unwrap();
        fs::set_permissions(&nested, fs::Permissions::from_mode(0o555)).unwrap();
        fs::set_permissions(&src, fs::Permissions::from_mode(0o555)).unwrap();

        let dst = tmp.path().join("copied-tree");
        copy_dir_recursive(&src, &dst).unwrap();

        assert_eq!(
            fs::read_to_string(dst.join("sub/secret.txt")).unwrap(),
            "immutable"
        );
        let dst_sub_mode = fs::symlink_metadata(dst.join("sub"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dst_sub_mode, 0o555);

        remove_dir_all_handling_readonly(&src).unwrap();
        remove_dir_all_handling_readonly(&dst).unwrap();
        assert!(!src.exists());
        assert!(!dst.exists());
    }

    #[cfg(unix)]
    #[test]
    fn restore_rc_hunk_preserves_symlink_and_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = TempDir::new().unwrap();
        let trash = TrashManager::new(tmp.path().join("trash"));

        let real_rc = tmp.path().join("dotfiles").join("zshrc");
        fs::create_dir_all(real_rc.parent().unwrap()).unwrap();
        fs::write(&real_rc, "export PATH=/usr/bin\n").unwrap();
        fs::set_permissions(&real_rc, fs::Permissions::from_mode(0o600)).unwrap();

        let rc_link = tmp.path().join(".zshrc");
        std::os::unix::fs::symlink(&real_rc, &rc_link).unwrap();

        trash
            .quarantine_rc_hunk(
                "rcpt-rc-sym",
                "res-rc-sym",
                &rc_link,
                serde_json::json!({
                    "before_context": ["export PATH=/usr/bin"],
                    "added_lines": ["export AGENT_VAR=1"],
                    "after_context": [],
                }),
            )
            .unwrap();

        trash.restore("rcpt-rc-sym").unwrap();
        assert!(
            fs::symlink_metadata(&rc_link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(
            fs::read_to_string(&real_rc).unwrap(),
            "export PATH=/usr/bin\nexport AGENT_VAR=1\n"
        );
        let mode = fs::metadata(&real_rc).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
}
