use crate::error::{CoreError, Result};
use crate::model::now_unix_secs;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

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
    /// `~/.zeroside/trash/<receipt_id>/payload` with a manifest.
    pub fn quarantine_path(
        &self,
        receipt_id: &str,
        resource_id: &str,
        source: &Path,
        metadata: serde_json::Value,
    ) -> Result<PathBuf> {
        if fs::symlink_metadata(source).is_err() {
            return Err(CoreError::InvalidValue(format!(
                "cannot quarantine missing path: {}",
                source.display()
            )));
        }

        let entry_dir = self.root.join(receipt_id);
        fs::create_dir_all(&entry_dir)?;

        let payload_dst = entry_dir.join("payload");
        move_entry(source, &payload_dst)?;

        let manifest = TrashManifest {
            receipt_id: receipt_id.to_string(),
            resource_id: resource_id.to_string(),
            kind: "path".to_string(),
            original_path: Some(source.to_path_buf()),
            bundle_file: None,
            created_at: now_unix_secs(),
            metadata,
        };
        write_manifest(&entry_dir, &manifest)?;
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
        write_manifest(&entry_dir, &manifest)?;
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
        write_manifest(&entry_dir, &manifest)?;
        Ok((entry_dir, bundle_path))
    }

    /// Restores a previously quarantined item identified by its receipt ID.
    pub fn restore(&self, receipt_id: &str) -> Result<RestoreOutcome> {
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
                let _ = fs::remove_dir_all(&entry_dir);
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

                    if let Some(parent) = rc_path.parent() {
                        fs::create_dir_all(parent)?;
                    }
                    let mut rendered = lines.join("\n");
                    if !rendered.is_empty() {
                        rendered.push('\n');
                    }
                    fs::write(&rc_path, rendered)?;
                }

                let _ = fs::remove_dir_all(&entry_dir);
                Ok(RestoreOutcome::RestoredRcHunk { rc_path })
            }
            other => Err(CoreError::InvalidValue(format!(
                "unsupported trash manifest kind: {other}"
            ))),
        }
    }
}

fn parse_string_array(val: Option<&serde_json::Value>) -> Result<Vec<String>> {
    let Some(val) = val else {
        return Ok(Vec::new());
    };
    if val.is_null() {
        return Ok(Vec::new());
    }
    let arr = val
        .as_array()
        .ok_or_else(|| CoreError::InvalidValue("expected string array in rc_hunk metadata".into()))?;
    arr.iter()
        .map(|item| {
            item.as_str()
                .map(ToString::to_string)
                .ok_or_else(|| CoreError::InvalidValue("expected string element in rc_hunk metadata".into()))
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

fn write_manifest(entry_dir: &Path, manifest: &TrashManifest) -> Result<()> {
    let raw = serde_json::to_string_pretty(manifest)?;
    fs::write(entry_dir.join("manifest.json"), raw)?;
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
                fs::remove_file(src)?;
            } else if file_type.is_dir() {
                copy_dir_recursive(src, dst)?;
                fs::remove_dir_all(src)?;
            } else {
                fs::copy(src, dst)?;
                fs::remove_file(src)?;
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
        }
    }
    Ok(())
}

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
            .quarantine_path("rcpt-1", "res-1", &target, serde_json::json!({"note": "test"}))
            .unwrap();
        assert!(!target.exists());
        assert!(entry.join("manifest.json").exists());

        let outcome = trash.restore("rcpt-1").unwrap();
        assert!(matches!(outcome, RestoreOutcome::RestoredPath { .. }));
        assert_eq!(fs::read_to_string(target.join("hello.txt")).unwrap(), "zeroside");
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
}
