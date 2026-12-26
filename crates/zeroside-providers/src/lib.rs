pub mod cache;
pub mod curl_sh;
pub mod declarative;
pub mod docker;
pub mod process;
pub mod simulator;
pub mod temp;
pub mod vm;
pub mod worktree;

pub use cache::CacheProvider;
pub use curl_sh::CurlShProvider;
pub use declarative::{DeclarativeProvider, DeclarativeProviderSpec};
pub use docker::DockerProvider;
pub use process::ProcessProvider;
pub use simulator::SimulatorProvider;
pub use temp::TempFileProvider;
pub use vm::VmProvider;
pub use worktree::WorktreeProvider;

use anyhow::Result;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use zeroside_ast::CommandIntent;
use zeroside_core::{
    CleanupMode, CleanupReceipt, DiscoveredResource, ResourceKind, ResourceRecord, RiskLevel,
    Scope, TrashManager,
};

#[derive(Debug, Clone, Default)]
pub struct ScanContext {
    pub repo_root: Option<PathBuf>,
    pub explicit_repo: bool,
    pub active_session_ids: Vec<String>,
    /// Live `(root_pid, root_pid_start_time)` pairs for active sessions so `ProcessProvider`
    /// never flags active agent processes, their descendants (e.g. MCP servers), or ancestors.
    pub active_root_pids: Vec<(u32, Option<u64>)>,
    /// Worktree directories currently in use by active sessions (or owned by active GC roots)
    /// so `WorktreeProvider`, `ProcessProvider`, and `DockerProvider` never treat them as stale.
    pub active_worktrees: Vec<PathBuf>,
    /// When true, scans host-wide agent worktree directories, sibling workspace repos with
    /// secondary worktrees, and ephemeral agent caches.
    pub include_global_roots: bool,
    /// Additional parent directories containing git repositories to scan for stale worktrees.
    pub workspace_dirs: Vec<PathBuf>,
    /// Populated automatically during `scan_filtered` so `ProcessProvider`, `DockerProvider`,
    /// and `TempFileProvider` can inspect clean/prunable stale git worktrees.
    pub stale_worktrees: Vec<PathBuf>,
    /// Populated automatically during `scan_filtered` with `RiskLevel::High` (dirty/unpushed/locked)
    /// worktrees so `ProcessProvider` and `DockerProvider` never auto-clean resources inside them.
    pub protected_worktrees: Vec<PathBuf>,
    /// Directory containing per-session `tmp/` and `prefix/` subdirectories.
    pub sessions_dir: Option<PathBuf>,
    /// Patterns for temporary files/directories flagged by `TempFileProvider`.
    pub temp_patterns: Vec<String>,
    /// Extra watchlist paths for `curl-sh` scanning.
    pub watchlist_paths: Vec<String>,
    /// Shell RC files monitored for installer-appended hunks.
    pub shell_rc_files: Vec<String>,
    /// Promoted resource `target_key`s to skip during scans.
    pub promoted_targets: HashSet<String>,
    /// Promoted ephemeral prefix directories that must not be removed as leftover prefixes.
    pub promoted_prefix_dirs: HashSet<PathBuf>,
}

#[derive(Debug, Clone)]
pub struct CleanupContext {
    pub trash: TrashManager,
}

impl CleanupContext {
    pub fn new(trash_dir: PathBuf) -> Self {
        Self {
            trash: TrashManager::new(trash_dir),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Snapshot {
    pub provider: String,
    pub captured_at: i64,
    #[serde(default)]
    pub scope: Scope,
    pub payload: serde_json::Value,
}

/// Unified contract for every built-in and declarative resource provider.
#[async_trait]
pub trait ResourceProvider: Send + Sync {
    fn id(&self) -> &'static str;

    /// Level 0: Zero-setup heuristic scan for orphan/leaked resources on the host.
    async fn scan_orphans(&self, ctx: &ScanContext) -> Result<Vec<DiscoveredResource>>;

    /// Level 1: Capture a lightweight baseline snapshot prior to a matching tool execution.
    async fn snapshot(&self, scope: &Scope, intent: &CommandIntent) -> Result<Option<Snapshot>>;

    /// Level 1: Compute the incremental side effects produced between two snapshots.
    async fn diff(&self, before: &Snapshot, after: &Snapshot) -> Result<Vec<DiscoveredResource>>;

    /// Execute safe cleanup (respecting DryRun, SoftTrash, and Force) and emit an audit receipt.
    async fn cleanup(
        &self,
        res: &ResourceRecord,
        mode: CleanupMode,
        ctx: &CleanupContext,
    ) -> Result<CleanupReceipt>;
}

pub struct ProviderRegistry {
    providers: Vec<Arc<dyn ResourceProvider>>,
}

impl ProviderRegistry {
    pub fn with_defaults() -> Self {
        Self::with_config(None)
    }

    pub fn with_config(extra_providers_dir: Option<&Path>) -> Self {
        Self::with_config_and_overrides(extra_providers_dir, &[], &[])
    }

    pub fn with_config_and_overrides(
        extra_providers_dir: Option<&Path>,
        extra_watchlist_paths: &[String],
        shell_rc_files: &[String],
    ) -> Self {
        let mut curl_sh_spec: Option<DeclarativeProviderSpec> = None;
        let mut pkg_specs: Vec<DeclarativeProviderSpec> = Vec::new();

        for spec in declarative::builtin_specs() {
            if spec.name == "curl-sh" {
                curl_sh_spec = Some(spec);
            } else {
                pkg_specs.push(spec);
            }
        }

        if let Some(dir) = extra_providers_dir {
            match DeclarativeProviderSpec::load_dir(dir) {
                Ok(user_specs) => {
                    for spec in user_specs {
                        if spec.name == "curl-sh" {
                            curl_sh_spec = Some(spec);
                        } else if let Some(existing) =
                            pkg_specs.iter_mut().find(|s| s.name == spec.name)
                        {
                            *existing = spec;
                        } else {
                            pkg_specs.push(spec);
                        }
                    }
                }
                Err(err) => {
                    tracing::warn!(
                        dir = %dir.display(),
                        error = %err,
                        "failed to load custom provider specs"
                    );
                }
            }
        }

        let curl_sh_spec = curl_sh_spec.unwrap_or_else(|| DeclarativeProviderSpec {
            name: "curl-sh".into(),
            kind: ResourceKind::FsEntry,
            risk_level: zeroside_core::RiskLevel::High,
            match_commands: vec![],
            ephemeral_env: Default::default(),
            snapshot_cmd: None,
            snapshot_format: None,
            uninstall_cmd: None,
            reverse_dep_cmd: None,
            watchlist_paths: Vec::new(),
            track_shell_rc: true,
        });
        let curl_sh_provider =
            CurlShProvider::with_overrides(curl_sh_spec, extra_watchlist_paths, shell_rc_files);

        let mut providers: Vec<Arc<dyn ResourceProvider>> = vec![
            Arc::new(WorktreeProvider::new()),
            Arc::new(ProcessProvider::new()),
            Arc::new(VmProvider::new()),
            Arc::new(DockerProvider::new()),
            Arc::new(SimulatorProvider::new()),
            Arc::new(TempFileProvider::new()),
            Arc::new(CacheProvider::new()),
            Arc::new(curl_sh_provider),
        ];

        for spec in pkg_specs {
            providers.push(Arc::new(DeclarativeProvider::new(spec)));
        }

        Self { providers }
    }

    pub fn all(&self) -> &[Arc<dyn ResourceProvider>] {
        &self.providers
    }

    pub fn get(&self, id: &str) -> Option<&dyn ResourceProvider> {
        self.providers
            .iter()
            .find(|p| p.id() == id)
            .map(AsRef::as_ref)
    }

    /// Scans all (or a single filtered) provider(s). When scanning all providers, worktrees run
    /// first so stale worktree paths can be cross-linked by `process`, `docker`, and `temp`,
    /// and the remaining matching providers run concurrently.
    pub async fn scan_all(&self, ctx: &ScanContext) -> Result<Vec<DiscoveredResource>> {
        self.scan_filtered(ctx, None).await
    }

    pub async fn scan_filtered(
        &self,
        ctx: &ScanContext,
        provider_filter: Option<&str>,
    ) -> Result<Vec<DiscoveredResource>> {
        let docker_available = if provider_filter == Some("docker") {
            docker::has_reachable_docker_daemon().await
        } else {
            true
        };
        self.scan_filtered_with_docker_availability(ctx, provider_filter, docker_available)
            .await
    }

    async fn scan_filtered_with_docker_availability(
        &self,
        ctx: &ScanContext,
        provider_filter: Option<&str>,
        docker_available: bool,
    ) -> Result<Vec<DiscoveredResource>> {
        if provider_filter == Some("docker") && !docker_available {
            tracing::debug!(
                "no running docker-compatible daemon detected; short-circuiting docker scan"
            );
            return Ok(Vec::new());
        }

        let mut effective_ctx = ctx.clone();
        let mut results = Vec::new();

        // Phase 1: Worktree provider populates `stale_worktrees` and `protected_worktrees`
        // for dependent providers (`process`, `docker`).
        // - Full `scan_orphans` runs when `provider_filter` is `None` or `Some("worktree")`.
        // - Lightweight `scan_worktree_context` (no disk-size traversal) runs when
        //   `provider_filter` is `Some("process")` or `Some("docker")`.
        // - `Some("temp")` skips Phase 1 completely.
        let include_worktree_results =
            provider_filter.is_none() || provider_filter == Some("worktree");
        let need_lightweight_worktree_context =
            matches!(provider_filter, Some("process" | "docker"));

        if include_worktree_results {
            if let Some(wt_provider) = self.get("worktree") {
                match wt_provider.scan_orphans(&effective_ctx).await {
                    Ok(mut items) => {
                        collect_worktree_context_paths(&items, &mut effective_ctx);
                        results.append(&mut items);
                    }
                    Err(err) => {
                        tracing::warn!(provider = "worktree", error = %err, "provider scan failed");
                    }
                }
            }
        } else if need_lightweight_worktree_context {
            let wt_provider = WorktreeProvider::new();
            match wt_provider.scan_worktree_context(&effective_ctx).await {
                Ok(items) => {
                    collect_worktree_context_paths(&items, &mut effective_ctx);
                }
                Err(err) => {
                    tracing::warn!(
                        provider = "worktree",
                        error = %err,
                        "worktree context scan failed"
                    );
                }
            }
        }

        // Phase 2: Run all remaining matching providers concurrently via JoinSet.
        let mut join_set = tokio::task::JoinSet::new();
        for provider in &self.providers {
            let id = provider.id();
            if id == "worktree" {
                continue;
            }
            if let Some(filter) = provider_filter
                && id != filter
            {
                continue;
            }
            let prov = Arc::clone(provider);
            let c = effective_ctx.clone();
            join_set.spawn(async move { (id, prov.scan_orphans(&c).await) });
        }

        while let Some(joined) = join_set.join_next().await {
            match joined {
                Ok((_, Ok(mut items))) => results.append(&mut items),
                Ok((id, Err(err))) => {
                    tracing::warn!(provider = id, error = %err, "provider scan failed");
                }
                Err(err) => {
                    tracing::warn!(error = %err, "provider scan task panicked");
                }
            }
        }

        if !effective_ctx.promoted_targets.is_empty() {
            results.retain(|item| !effective_ctx.promoted_targets.contains(&item.target_key));
        }

        sort_findings(&mut results);
        Ok(results)
    }

    /// Captures pre-execution snapshots for every provider matching any of `intents`.
    pub async fn snapshot_for_intents(
        &self,
        scope: &Scope,
        intents: &[CommandIntent],
    ) -> Vec<Snapshot> {
        let mut snapshots = Vec::new();
        let mut seen_providers: HashSet<&'static str> = HashSet::new();

        for provider in &self.providers {
            let id = provider.id();
            for intent in intents {
                if seen_providers.contains(id) {
                    break;
                }
                match provider.snapshot(scope, intent).await {
                    Ok(Some(mut snap)) => {
                        snap.scope = scope.clone();
                        snapshots.push(snap);
                        seen_providers.insert(id);
                    }
                    Ok(None) => {}
                    Err(err) => {
                        tracing::warn!(provider = id, error = %err, "snapshot failed");
                    }
                }
            }
        }

        snapshots
    }

    /// Captures post-execution snapshots for each `before` snapshot's provider and returns
    /// all discovered incremental side effects.
    pub async fn diff_snapshots(
        &self,
        before: &[Snapshot],
        scope: &Scope,
    ) -> Vec<DiscoveredResource> {
        let mut results = Vec::new();

        for before_snap in before {
            let Some(provider) = self.get(&before_snap.provider) else {
                continue;
            };
            let intent = default_intent_for_provider(&before_snap.provider);
            let after_snap = match provider.snapshot(scope, &intent).await {
                Ok(Some(mut snap)) => {
                    snap.scope = scope.clone();
                    snap
                }
                Ok(None) => continue,
                Err(err) => {
                    tracing::warn!(
                        provider = %before_snap.provider,
                        error = %err,
                        "post-execution snapshot failed"
                    );
                    continue;
                }
            };

            match provider.diff(before_snap, &after_snap).await {
                Ok(mut items) => {
                    for item in &mut items {
                        if item.session_id.is_none() && !scope.session_id.is_empty() {
                            item.session_id = Some(scope.session_id.clone());
                        }
                    }
                    results.append(&mut items);
                }
                Err(err) => {
                    tracing::warn!(
                        provider = %before_snap.provider,
                        error = %err,
                        "snapshot diff failed"
                    );
                }
            }
        }

        sort_findings(&mut results);
        results
    }
}

fn collect_worktree_context_paths(items: &[DiscoveredResource], ctx: &mut ScanContext) {
    for item in items {
        if item.kind == ResourceKind::Worktree {
            let path = PathBuf::from(&item.target_key);
            if item.risk_level == RiskLevel::High {
                if !ctx.protected_worktrees.contains(&path) {
                    ctx.protected_worktrees.push(path);
                }
            } else if !ctx.stale_worktrees.contains(&path) {
                ctx.stale_worktrees.push(path);
            }
        }
    }
}

fn default_intent_for_provider(provider_id: &str) -> CommandIntent {
    match provider_id {
        "docker" => CommandIntent::ContainerOp,
        "simulator" | "vm" => CommandIntent::SimulatorOp,
        "worktree" => CommandIntent::WorktreeOp,
        "curl-sh" => CommandIntent::ScriptInstall,
        other => CommandIntent::PkgInstall {
            manager: other.to_string(),
        },
    }
}

fn sort_findings(results: &mut [DiscoveredResource]) {
    results.sort_by(|a, b| {
        b.confidence
            .cmp(&a.confidence)
            .then_with(|| b.memory_bytes.cmp(&a.memory_bytes))
            .then_with(|| b.disk_bytes.cmp(&a.disk_bytes))
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn default_registry_includes_all_builtin_and_declarative_providers() {
        let reg = ProviderRegistry::with_defaults();
        for id in [
            "worktree",
            "process",
            "vm",
            "docker",
            "simulator",
            "temp",
            "cache",
            "curl-sh",
            "brew",
            "brew-cask",
            "npm-global",
            "uv-tool",
            "cargo-install",
            "go-install",
            "pnpm-global",
            "bun-global",
            "pipx",
        ] {
            assert!(reg.get(id).is_some(), "missing provider `{id}`");
        }
    }

    #[test]
    fn with_config_loads_and_overrides_declarative_providers() {
        let tmp = TempDir::new().unwrap();
        std::fs::write(
            tmp.path().join("brew.toml"),
            r#"
name = "brew"
kind = "global_package"
risk_level = "low"
match_commands = ["brew install"]
snapshot_cmd = "echo custom"
uninstall_cmd = "echo uninstall {target}"
"#,
        )
        .unwrap();
        std::fs::write(
            tmp.path().join("pipx.toml"),
            r#"
name = "pipx"
kind = "global_package"
risk_level = "low"
match_commands = ["pipx install"]
snapshot_cmd = "pipx list --short"
uninstall_cmd = "pipx uninstall {target}"
"#,
        )
        .unwrap();

        let reg = ProviderRegistry::with_config(Some(tmp.path()));
        assert!(reg.get("pipx").is_some());
        // Override didn't duplicate `brew` or `pipx`
        let brew_count = reg.all().iter().filter(|p| p.id() == "brew").count();
        assert_eq!(brew_count, 1);
        let pipx_count = reg.all().iter().filter(|p| p.id() == "pipx").count();
        assert_eq!(pipx_count, 1);
    }

    #[tokio::test]
    async fn snapshot_for_intents_and_diff_snapshots_assigns_session_id() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path().join("home");
        let bin_dir = home.join(".local/bin");
        std::fs::create_dir_all(&bin_dir).unwrap();

        let reg = ProviderRegistry::with_defaults();
        let mut scope = Scope {
            session_id: "sess-reg-diff".into(),
            cwd: home.clone(),
            ..Default::default()
        };
        scope
            .env
            .insert("HOME".into(), home.to_string_lossy().into_owned());

        let before = reg
            .snapshot_for_intents(&scope, &[CommandIntent::ScriptInstall])
            .await;
        assert_eq!(before.len(), 1);
        assert_eq!(before[0].provider, "curl-sh");

        let added = bin_dir.join("new-agent-tool");
        std::fs::write(&added, "bin").unwrap();

        let findings = reg.diff_snapshots(&before, &scope).await;
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].provider, "curl-sh");
        assert_eq!(findings[0].session_id.as_deref(), Some("sess-reg-diff"));
    }

    #[tokio::test]
    async fn scan_filtered_respects_promoted_targets_and_runs_temp_provider() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().join("project");
        std::fs::create_dir_all(&dir).unwrap();
        let tmp_file = dir.join("scratch.tmp");
        let promoted_file = dir.join("pinned.tmp");
        std::fs::write(&tmp_file, "a").unwrap();
        std::fs::write(&promoted_file, "b").unwrap();

        let reg = ProviderRegistry::with_defaults();
        let ctx = ScanContext {
            repo_root: Some(dir),
            explicit_repo: true,
            promoted_targets: HashSet::from([promoted_file
                .canonicalize()
                .unwrap()
                .to_string_lossy()
                .into_owned()]),
            ..Default::default()
        };

        let findings = reg.scan_filtered(&ctx, Some("temp")).await.unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].display_name, "scratch.tmp");
    }

    #[tokio::test]
    async fn with_config_and_overrides_wires_custom_watchlist_and_shell_rc_into_curl_sh() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path().join("home");
        let custom_bin = home.join("custom-bin");
        let custom_rc = home.join(".custom_profile");
        std::fs::create_dir_all(&custom_bin).unwrap();
        std::fs::write(&custom_rc, "export BASE=1\n").unwrap();

        let reg = ProviderRegistry::with_config_and_overrides(
            None,
            &["~/custom-bin".into()],
            &["~/.custom_profile".into()],
        );

        let mut scope = Scope {
            session_id: "sess-overrides".into(),
            cwd: home.clone(),
            ..Default::default()
        };
        scope
            .env
            .insert("HOME".into(), home.to_string_lossy().into_owned());

        let before = reg
            .snapshot_for_intents(&scope, &[CommandIntent::ScriptInstall])
            .await;
        assert_eq!(before.len(), 1);

        let installed_bin = custom_bin.join("custom-agent-cli");
        std::fs::write(&installed_bin, "#!/bin/sh\necho ok\n").unwrap();
        std::fs::write(
            &custom_rc,
            "export BASE=1\nexport AGENT_PATH=\"$HOME/custom-bin\"\n",
        )
        .unwrap();

        let findings = reg.diff_snapshots(&before, &scope).await;
        assert_eq!(findings.len(), 2);
        assert!(findings.iter().any(|f| f.kind == ResourceKind::FsEntry));
        assert!(findings.iter().any(|f| f.kind == ResourceKind::RcHunk));

        let curl_sh = reg.get("curl-sh").unwrap();
        let cleanup_ctx = CleanupContext::new(tmp.path().join("trash"));
        for item in &findings {
            let rec = ResourceRecord {
                id: zeroside_core::new_id(),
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
                created_at: zeroside_core::now_unix_secs(),
                updated_at: zeroside_core::now_unix_secs(),
            };
            let rcpt = curl_sh
                .cleanup(&rec, CleanupMode::SoftTrash, &cleanup_ctx)
                .await
                .unwrap();
            assert_eq!(rcpt.status, zeroside_core::ReceiptStatus::Success);
        }

        assert!(!installed_bin.exists());
        assert_eq!(
            std::fs::read_to_string(&custom_rc).unwrap(),
            "export BASE=1\n"
        );
    }

    #[tokio::test]
    async fn scan_filtered_routes_high_risk_worktree_to_protected_and_elevates_process_risk() {
        let tmp = TempDir::new().unwrap();
        let repo = tmp.path().join("repo");
        std::fs::create_dir_all(&repo).unwrap();

        let run_git = |dir: &Path, args: &[&str]| {
            let out = std::process::Command::new("git")
                .args(args)
                .current_dir(dir)
                .env("GIT_AUTHOR_NAME", "zeroside-test")
                .env("GIT_AUTHOR_EMAIL", "test@zeroside.dev")
                .env("GIT_COMMITTER_NAME", "zeroside-test")
                .env("GIT_COMMITTER_EMAIL", "test@zeroside.dev")
                .output()
                .unwrap();
            assert!(out.status.success(), "git {:?} failed", args);
        };

        run_git(&repo, &["init", "-b", "main"]);
        std::fs::write(repo.join("README.md"), "hello\n").unwrap();
        run_git(&repo, &["add", "."]);
        run_git(&repo, &["commit", "-m", "initial"]);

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
        std::fs::write(dirty_wt.join("uncommitted.txt"), "wip\n").unwrap();

        struct HelperGuard(std::process::Child);
        impl Drop for HelperGuard {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }

        let exe = std::env::current_exe().unwrap();
        let dirty_child = HelperGuard(
            std::process::Command::new(&exe)
                .args([
                    "--exact",
                    "process::tests::sleep_helper_subprocess",
                    "--ignored",
                ])
                .current_dir(&dirty_wt)
                .env("ZEROSIDE_TEST_HELPER", "1")
                .spawn()
                .unwrap(),
        );
        let clean_child = HelperGuard(
            std::process::Command::new(&exe)
                .args([
                    "--exact",
                    "process::tests::sleep_helper_subprocess",
                    "--ignored",
                ])
                .current_dir(&clean_wt)
                .env("ZEROSIDE_TEST_HELPER", "1")
                .spawn()
                .unwrap(),
        );
        tokio::time::sleep(std::time::Duration::from_millis(120)).await;

        let dirty_pid = dirty_child.0.id();
        let clean_pid = clean_child.0.id();

        let reg = ProviderRegistry::with_defaults();
        let ctx = ScanContext {
            repo_root: Some(repo.clone()),
            explicit_repo: true,
            ..Default::default()
        };
        let findings = reg.scan_filtered(&ctx, None).await.unwrap();

        let dirty_wt_canon = dirty_wt
            .canonicalize()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let clean_wt_canon = clean_wt
            .canonicalize()
            .unwrap()
            .to_string_lossy()
            .into_owned();

        let dirty_wt_finding = findings
            .iter()
            .find(|f| f.kind == ResourceKind::Worktree && f.target_key == dirty_wt_canon)
            .expect("dirty worktree should be scanned");
        assert_eq!(dirty_wt_finding.risk_level, RiskLevel::High);

        let clean_wt_finding = findings
            .iter()
            .find(|f| f.kind == ResourceKind::Worktree && f.target_key == clean_wt_canon)
            .expect("clean worktree should be scanned");
        assert_ne!(clean_wt_finding.risk_level, RiskLevel::High);

        let dirty_proc = findings
            .iter()
            .find(|f| {
                f.kind == ResourceKind::Process
                    && f.rollback_recipe.get("pid").and_then(|v| v.as_u64())
                        == Some(u64::from(dirty_pid))
            })
            .expect("process in dirty worktree should be detected");
        assert_eq!(
            dirty_proc.risk_level,
            RiskLevel::High,
            "process inside dirty/protected worktree must be RiskLevel::High, never Low"
        );

        let clean_proc = findings
            .iter()
            .find(|f| {
                f.kind == ResourceKind::Process
                    && f.rollback_recipe.get("pid").and_then(|v| v.as_u64())
                        == Some(u64::from(clean_pid))
            })
            .expect("process in clean stale worktree should be detected");
        assert_eq!(clean_proc.risk_level, RiskLevel::Low);

        // Filtering to `Some("process")` alone must STILL run Phase 1 worktree context
        // classification so `dirty_pid` stays `RiskLevel::High`, while returning only
        // `process` items (no `worktree` items).
        let proc_only_findings = reg.scan_filtered(&ctx, Some("process")).await.unwrap();
        assert!(
            proc_only_findings
                .iter()
                .all(|f| f.provider == "process" && f.kind == ResourceKind::Process),
            "expected only process items, got {proc_only_findings:?}"
        );
        let dirty_proc_filtered = proc_only_findings
            .iter()
            .find(|f| {
                f.rollback_recipe.get("pid").and_then(|v| v.as_u64()) == Some(u64::from(dirty_pid))
            })
            .expect("process in dirty worktree should be detected under process filter");
        assert_eq!(
            dirty_proc_filtered.risk_level,
            RiskLevel::High,
            "process inside dirty/protected worktree must stay RiskLevel::High under `--provider process`"
        );
        let clean_proc_filtered = proc_only_findings
            .iter()
            .find(|f| {
                f.rollback_recipe.get("pid").and_then(|v| v.as_u64()) == Some(u64::from(clean_pid))
            })
            .expect("process in clean stale worktree should be detected under process filter");
        assert_eq!(clean_proc_filtered.risk_level, RiskLevel::Low);
    }

    #[tokio::test]
    async fn scan_filtered_docker_short_circuits_and_temp_skips_worktrees() {
        let tmp = TempDir::new().unwrap();
        let repo = tmp.path().join("repo");
        std::fs::create_dir_all(&repo).unwrap();

        let run_git = |dir: &Path, args: &[&str]| {
            let out = std::process::Command::new("git")
                .args(args)
                .current_dir(dir)
                .env("GIT_AUTHOR_NAME", "zeroside-test")
                .env("GIT_AUTHOR_EMAIL", "test@zeroside.dev")
                .env("GIT_COMMITTER_NAME", "zeroside-test")
                .env("GIT_COMMITTER_EMAIL", "test@zeroside.dev")
                .output()
                .unwrap();
            assert!(out.status.success(), "git {:?} failed", args);
        };

        run_git(&repo, &["init", "-b", "main"]);
        std::fs::write(repo.join("README.md"), "hello\n").unwrap();
        run_git(&repo, &["add", "."]);
        run_git(&repo, &["commit", "-m", "initial"]);

        let merged_wt = tmp.path().join("wt-merged");
        run_git(
            &repo,
            &[
                "worktree",
                "add",
                "-b",
                "feat/merged",
                merged_wt.to_str().unwrap(),
            ],
        );
        std::fs::write(merged_wt.join("wt-only.tmp"), "inside worktree").unwrap();
        std::fs::write(repo.join("repo-only.tmp"), "inside repo").unwrap();

        let reg = ProviderRegistry::with_defaults();
        let ctx = ScanContext {
            repo_root: Some(repo),
            explicit_repo: true,
            ..Default::default()
        };

        // `--provider docker` when Docker daemon is unavailable returns empty immediately
        // without scanning worktrees.
        let docker_findings = reg
            .scan_filtered_with_docker_availability(&ctx, Some("docker"), false)
            .await
            .unwrap();
        assert!(docker_findings.is_empty());

        // `--provider temp` skips WorktreeProvider and does not walk stale worktrees.
        let temp_findings = reg.scan_filtered(&ctx, Some("temp")).await.unwrap();
        assert_eq!(temp_findings.len(), 1, "got {temp_findings:?}");
        assert_eq!(temp_findings[0].display_name, "repo-only.tmp");
    }
}
