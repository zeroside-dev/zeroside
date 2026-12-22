use anyhow::Result;
use clap::Subcommand;
use serde::Serialize;
use std::path::Path;
use zeroside_core::{TrashEntryInfo, TrashManager, ZerosideConfig, now_unix_secs, short_id};

#[derive(Debug, Subcommand)]
pub enum TrashCommand {
    /// List quarantined entries in trash and their expiry status.
    List,
    /// Permanently prune expired trash entries older than `--ttl-days`.
    Prune {
        /// Override configured `trash_ttl_days` threshold.
        #[arg(long)]
        ttl_days: Option<u32>,
        /// Preview which entries would be pruned without deleting files.
        #[arg(long)]
        dry_run: bool,
    },
}

#[derive(Debug, Clone, Serialize)]
struct TrashListEntry {
    #[serde(flatten)]
    entry: TrashEntryInfo,
    expired: bool,
    age_secs: i64,
}

pub fn handle_trash(
    action: TrashCommand,
    cfg: &ZerosideConfig,
    trash_dir: &Path,
    json: bool,
) -> Result<()> {
    let manager = TrashManager::new(trash_dir.to_path_buf());

    match action {
        TrashCommand::List => {
            let entries = manager.list_entries()?;
            let now = now_unix_secs();
            let list_entries: Vec<TrashListEntry> = entries
                .into_iter()
                .map(|entry| {
                    let age_secs = now.saturating_sub(entry.created_at);
                    let expired = is_entry_expired(entry.created_at, cfg.trash_ttl_days, now);
                    TrashListEntry {
                        entry,
                        expired,
                        age_secs,
                    }
                })
                .collect();

            if json {
                println!("{}", serde_json::to_string_pretty(&list_entries)?);
                return Ok(());
            }

            if list_entries.is_empty() {
                println!("Trash is empty ({}).", trash_dir.display());
                return Ok(());
            }

            println!(
                "  {:<8}  {:<10}  {:>6}  {:>9}  {:<8}  ORIGINAL PATH",
                "RECEIPT", "KIND", "AGE", "SIZE", "STATUS"
            );
            let mut total_bytes = 0u64;
            for item in &list_entries {
                total_bytes = total_bytes.saturating_add(item.entry.size_bytes);
                let orig = item
                    .entry
                    .original_path
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "-".to_string());
                let status = if item.expired { "expired" } else { "active" };
                println!(
                    "  {:<8}  {:<10}  {:>6}  {:>9}  {:<8}  {}",
                    short_id(&item.entry.receipt_id),
                    item.entry.kind,
                    format_age(item.age_secs),
                    crate::shared::format_bytes(item.entry.size_bytes),
                    status,
                    orig
                );
            }
            println!(
                "\nTotal: {} entry(ies), {} (TTL: {} day(s)).",
                list_entries.len(),
                crate::shared::format_bytes(total_bytes),
                cfg.trash_ttl_days
            );
        }
        TrashCommand::Prune { ttl_days, dry_run } => {
            let effective_ttl = ttl_days.unwrap_or(cfg.trash_ttl_days);
            let report = if dry_run {
                manager.prune_expired_dry_run(effective_ttl)?
            } else {
                manager.prune_expired(effective_ttl)?
            };

            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
                return Ok(());
            }

            let prefix = if dry_run {
                "[dry-run] Would prune"
            } else {
                "Pruned"
            };
            println!(
                "{} {} expired trash entry(ies) (TTL: {} day(s), {} freed, {} skipped).",
                prefix,
                report.pruned_count,
                effective_ttl,
                crate::shared::format_bytes(report.freed_bytes),
                report.skipped_count
            );
        }
    }

    Ok(())
}

fn is_entry_expired(created_at: i64, ttl_days: u32, now_unix: i64) -> bool {
    if ttl_days == 0 {
        return true;
    }
    let ttl_secs = i64::from(ttl_days).saturating_mul(86_400);
    now_unix.saturating_sub(created_at) >= ttl_secs
}

fn format_age(age_secs: i64) -> String {
    let secs = age_secs.max(0);
    if secs < 60 {
        format!("{secs}s")
    } else if secs < 3_600 {
        format!("{}m", secs / 60)
    } else if secs < 86_400 {
        format!("{}h", secs / 3_600)
    } else {
        format!("{}d", secs / 86_400)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;
    use zeroside_core::TrashManifest;

    #[test]
    fn expiry_and_age_helpers_behave_accurately() {
        assert!(is_entry_expired(1_000, 0, 1_000));
        assert!(is_entry_expired(1_000, 0, 500));
        assert!(!is_entry_expired(1_000, 7, 1_000 + 7 * 86_400 - 1));
        assert!(is_entry_expired(1_000, 7, 1_000 + 7 * 86_400));

        assert_eq!(format_age(-5), "0s");
        assert_eq!(format_age(42), "42s");
        assert_eq!(format_age(180), "3m");
        assert_eq!(format_age(7_200), "2h");
        assert_eq!(format_age(172_800), "2d");
    }

    #[test]
    fn handle_trash_list_and_prune_work_on_temp_dir() {
        let tmp = TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        let trash_dir = state_dir.join("trash");
        fs::create_dir_all(&trash_dir).unwrap();
        let cfg = ZerosideConfig::resolve(Some(state_dir)).unwrap();

        let entry_dir = trash_dir.join("rcpt-old");
        fs::create_dir_all(&entry_dir).unwrap();
        fs::write(entry_dir.join("payload"), b"payload-bytes").unwrap();
        let manifest = TrashManifest {
            receipt_id: "rcpt-old".into(),
            resource_id: "res-old".into(),
            kind: "path".into(),
            original_path: Some(tmp.path().join("old.tmp")),
            bundle_file: None,
            created_at: 1_000,
            metadata: serde_json::json!({}),
        };
        fs::write(
            entry_dir.join("manifest.json"),
            serde_json::to_string(&manifest).unwrap(),
        )
        .unwrap();

        handle_trash(TrashCommand::List, &cfg, &trash_dir, false).unwrap();
        handle_trash(
            TrashCommand::Prune {
                ttl_days: Some(7),
                dry_run: true,
            },
            &cfg,
            &trash_dir,
            false,
        )
        .unwrap();
        assert!(entry_dir.exists());

        handle_trash(
            TrashCommand::Prune {
                ttl_days: Some(7),
                dry_run: false,
            },
            &cfg,
            &trash_dir,
            false,
        )
        .unwrap();
        assert!(!entry_dir.exists());
    }

    #[test]
    fn handle_trash_handles_missing_trash_dir_in_list_and_prune() {
        let tmp = TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        let missing_trash = tmp.path().join("does-not-exist-trash");
        let cfg = ZerosideConfig::resolve(Some(state_dir)).unwrap();

        handle_trash(TrashCommand::List, &cfg, &missing_trash, true).unwrap();
        handle_trash(
            TrashCommand::Prune {
                ttl_days: None,
                dry_run: false,
            },
            &cfg,
            &missing_trash,
            true,
        )
        .unwrap();
        assert!(!missing_trash.exists());
    }
}
