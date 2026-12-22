use crate::{CleanupContext, ResourceProvider, ScanContext, Snapshot};
use anyhow::Result;
use async_trait::async_trait;
use std::path::{Path, PathBuf};
use zeroside_ast::CommandIntent;
use zeroside_core::{
    Attribution, CleanupAction, CleanupMode, CleanupReceipt, Confidence, DiscoveredResource,
    ReceiptStatus, ResourceKind, ResourceRecord, RiskLevel, Scope, effective_home_dir, new_id,
    now_unix_secs,
};

const DEFAULT_MIN_CACHE_BYTES: u64 = 100 * 1024 * 1024; // 100 MB

/// Provider for oversized ephemeral AI-agent tool caches (`~/.npm/_npx`, Playwright browsers, etc.).
pub struct CacheProvider {
    min_bytes: u64,
}

impl CacheProvider {
    pub fn new() -> Self {
        Self {
            min_bytes: DEFAULT_MIN_CACHE_BYTES,
        }
    }

    pub fn with_min_bytes(min_bytes: u64) -> Self {
        Self { min_bytes }
    }
}

impl Default for CacheProvider {
    fn default() -> Self {
        Self::new()
    }
}

struct KnownCache {
    label: &'static str,
    path: PathBuf,
    reason: &'static str,
}

fn known_agent_caches() -> Vec<KnownCache> {
    let home = effective_home_dir();
    #[cfg_attr(not(target_os = "macos"), allow(unused_mut))]
    let mut list = vec![
        KnownCache {
            label: "npm/_npx cache",
            path: home.join(".npm").join("_npx"),
            reason: "ephemeral `npx -y` packages (often MCP servers & one-off CLIs)",
        },
        KnownCache {
            label: "playwright browsers",
            path: home.join(".cache").join("ms-playwright"),
            reason: "cached headless browser binaries downloaded by Playwright",
        },
        KnownCache {
            label: "puppeteer browsers",
            path: home.join(".cache").join("puppeteer"),
            reason: "cached headless browser binaries downloaded by Puppeteer",
        },
        KnownCache {
            label: "uv ephemeral archive",
            path: home.join(".cache").join("uv").join("archive-v0"),
            reason: "cached `uvx` / `uv` ephemeral tool environments",
        },
    ];

    #[cfg(target_os = "macos")]
    list.push(KnownCache {
        label: "playwright browsers (macOS)",
        path: home.join("Library").join("Caches").join("ms-playwright"),
        reason: "cached headless browser binaries downloaded by Playwright",
    });

    list
}

#[async_trait]
impl ResourceProvider for CacheProvider {
    fn id(&self) -> &'static str {
        "cache"
    }

    async fn scan_orphans(&self, ctx: &ScanContext) -> Result<Vec<DiscoveredResource>> {
        if !ctx.include_global_roots {
            return Ok(Vec::new());
        }

        let min_bytes = self.min_bytes;
        let id = self.id().to_string();
        tokio::task::spawn_blocking(move || {
            let mut discovered = Vec::new();
            for cache in known_agent_caches() {
                if !cache.path.is_dir() {
                    continue;
                }
                let size = measure_dir_bytes(&cache.path);
                if size < min_bytes {
                    continue;
                }
                discovered.push(DiscoveredResource {
                    provider: id.clone(),
                    kind: ResourceKind::Cache,
                    target_key: cache.path.to_string_lossy().into_owned(),
                    display_name: cache.label.to_string(),
                    trigger_cmd: None,
                    confidence: Confidence::Heuristic,
                    risk_level: RiskLevel::Low,
                    attribution: Attribution::Heuristic,
                    session_id: None,
                    memory_bytes: 0,
                    disk_bytes: size,
                    reason: format!("{} ({})", cache.reason, cache.path.display()),
                    rollback_recipe: serde_json::json!({
                        "path": cache.path,
                        "label": cache.label,
                    }),
                });
            }
            Ok(discovered)
        })
        .await
        .map_err(|e| anyhow::anyhow!("cache scan task failed: {e}"))?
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
            .ok_or_else(|| anyhow::anyhow!("cache rollback_recipe missing `path`"))?;

        if !path.exists() {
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
                let (status, error_message) = match std::fs::remove_dir_all(&path) {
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

fn measure_dir_bytes(root: &Path) -> u64 {
    let mut stack = vec![root.to_path_buf()];
    let mut total = 0u64;
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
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

    #[test]
    fn measures_nested_directory_size() {
        let tmp = TempDir::new().unwrap();
        let nested = tmp.path().join("a").join("b");
        std::fs::create_dir_all(&nested).unwrap();
        std::fs::write(tmp.path().join("one.bin"), vec![0u8; 1024]).unwrap();
        std::fs::write(nested.join("two.bin"), vec![1u8; 2048]).unwrap();
        assert_eq!(measure_dir_bytes(tmp.path()), 3072);
    }
}
