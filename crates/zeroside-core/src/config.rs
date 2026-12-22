use crate::INTERNAL_ENV_KEY;
use crate::error::Result;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime};

/// Resolves the effective home directory, honoring `$HOME` before `dirs::home_dir()`
/// so isolated test environments work deterministically across macOS and Linux.
pub fn effective_home_dir() -> PathBuf {
    if let Some(home) = std::env::var_os("HOME")
        && !home.is_empty()
    {
        return PathBuf::from(home);
    }
    dirs::home_dir().unwrap_or_else(|| PathBuf::from("."))
}

fn default_temp_patterns() -> Vec<String> {
    vec![
        ".tmp".into(),
        "tmp".into(),
        ".agent-tmp".into(),
        ".claude-tmp".into(),
        ".codex-tmp".into(),
        ".zeroside-tmp".into(),
        "*.tmp".into(),
        "*.temp".into(),
        "*.agent.tmp".into(),
        "*.zeroside.tmp".into(),
        "*.heapsnapshot".into(),
        "*.cpuprofile".into(),
    ]
}

fn default_shell_rc_files() -> Vec<String> {
    vec![
        "~/.zshrc".into(),
        "~/.bashrc".into(),
        "~/.zprofile".into(),
        "~/.bash_profile".into(),
        "~/.profile".into(),
        "~/.config/fish/config.fish".into(),
    ]
}

fn default_session_ttl_secs() -> u64 {
    14_400
}

fn default_ledger_retention_days() -> u32 {
    30
}

fn canonicalize_lossy(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

fn merge_unique_list(dst: &mut Vec<String>, src: Option<Vec<String>>) {
    let Some(items) = src else {
        return;
    };
    let mut seen = HashSet::new();
    dst.retain(|item| !item.is_empty() && seen.insert(item.clone()));
    for item in items {
        if !item.is_empty() && seen.insert(item.clone()) {
            dst.push(item);
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ZerosideConfig {
    /// Base state directory (defaults to `~/.zeroside`).
    pub state_dir: PathBuf,
    /// Seconds to wait after a root PID disappears before considering it ended.
    pub session_grace_secs: u64,
    /// Seconds before an inactive hook-mode session (without a root PID) is considered stale.
    #[serde(default = "default_session_ttl_secs")]
    pub session_ttl_secs: u64,
    /// Days to retain quarantined items in `~/.zeroside/trash/` before permanent purge.
    pub trash_ttl_days: u32,
    /// Days to retain historical receipts, cleaned resources, and ended roots in the ledger.
    #[serde(default = "default_ledger_retention_days")]
    pub ledger_retention_days: u32,
    /// Route supported global package installs into per-session ephemeral prefixes.
    pub ephemeral_prefix: bool,
    /// Explicit resource target keys or package names immune to GC.
    pub pinned_targets: Vec<String>,
    /// File/directory patterns treated as temporary artifacts during R3 cleanup.
    #[serde(default = "default_temp_patterns")]
    pub temp_patterns: Vec<String>,
    /// Optional extra binary/install directories to monitor in `curl-sh` watchlist scans.
    #[serde(default)]
    pub watchlist_paths: Vec<String>,
    /// Shell RC files monitored for installer-appended hunks.
    #[serde(default = "default_shell_rc_files")]
    pub shell_rc_files: Vec<String>,
}

/// Repo-level `.zeroside.toml` overrides merged on top of host `ZerosideConfig`.
///
/// Intentionally omits `#[serde(deny_unknown_fields)]` and `state_dir` so an ignored
/// `state_dir` key or unknown key in `.zeroside.toml` never breaks parsing or redirects state.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ZerosideConfigOverride {
    pub session_grace_secs: Option<u64>,
    pub session_ttl_secs: Option<u64>,
    pub trash_ttl_days: Option<u32>,
    pub ledger_retention_days: Option<u32>,
    pub ephemeral_prefix: Option<bool>,
    pub pinned_targets: Option<Vec<String>>,
    pub temp_patterns: Option<Vec<String>>,
    pub watchlist_paths: Option<Vec<String>>,
    pub shell_rc_files: Option<Vec<String>>,
}

impl Default for ZerosideConfig {
    fn default() -> Self {
        let state_dir = effective_home_dir().join(".zeroside");
        Self {
            state_dir,
            session_grace_secs: 60,
            session_ttl_secs: default_session_ttl_secs(),
            trash_ttl_days: 7,
            ledger_retention_days: default_ledger_retention_days(),
            ephemeral_prefix: true,
            pinned_targets: Vec::new(),
            temp_patterns: default_temp_patterns(),
            watchlist_paths: Vec::new(),
            shell_rc_files: default_shell_rc_files(),
        }
    }
}

impl ZerosideConfig {
    pub fn ledger_path(&self) -> PathBuf {
        self.state_dir.join("ledger.db")
    }

    pub fn trash_dir(&self) -> PathBuf {
        self.state_dir.join("trash")
    }

    pub fn sessions_dir(&self) -> PathBuf {
        self.state_dir.join("sessions")
    }

    pub fn snapshots_dir(&self) -> PathBuf {
        self.state_dir.join("snapshots")
    }

    pub fn providers_dir(&self) -> PathBuf {
        self.state_dir.join("providers")
    }

    pub fn socket_path(&self) -> PathBuf {
        self.state_dir.join("run").join("zerosided.sock")
    }

    pub fn pid_path(&self) -> PathBuf {
        self.state_dir.join("run").join("zerosided.pid")
    }

    pub fn config_path(&self) -> PathBuf {
        self.state_dir.join("config.toml")
    }

    /// Returns the retention window (in seconds) before stale hook snapshot files are pruned.
    pub fn snapshots_retention_secs(&self) -> u64 {
        self.session_ttl_secs.max(3600)
    }

    pub fn load_or_default(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = std::fs::read_to_string(path)?;
        let cfg: Self = toml::from_str(&raw)?;
        Ok(cfg)
    }

    pub fn from_state_dir(state_dir: PathBuf) -> Result<Self> {
        let config_path = state_dir.join("config.toml");
        let mut cfg = Self::load_or_default(&config_path)?;
        cfg.state_dir = state_dir;
        Ok(cfg)
    }

    /// Resolves configuration using precedence:
    /// `cli_state_dir` > `ZEROSIDE_STATE_DIR` env var > `effective_home_dir().join(".zeroside")`.
    pub fn resolve(cli_state_dir: Option<PathBuf>) -> Result<Self> {
        let state_dir = cli_state_dir
            .or_else(|| {
                std::env::var_os("ZEROSIDE_STATE_DIR")
                    .filter(|v| !v.is_empty())
                    .map(PathBuf::from)
            })
            .unwrap_or_else(|| effective_home_dir().join(".zeroside"));
        Self::from_state_dir(state_dir)
    }

    /// Discovers a repo-level `.zeroside.toml` from `start_dir` while guarding against
    /// treating the user's home directory or filesystem root `/` as a project config.
    pub fn find_repo_config(start_dir: &Path) -> Option<PathBuf> {
        let canonical_home = canonicalize_lossy(&effective_home_dir());
        let search_dir = if start_dir.is_file() {
            start_dir.parent()?
        } else {
            start_dir
        };
        let canonical_start = canonicalize_lossy(search_dir);

        if let Ok(output) = Command::new("git")
            .args(["rev-parse", "--show-toplevel"])
            .current_dir(search_dir)
            .env(INTERNAL_ENV_KEY, "1")
            .output()
            && output.status.success()
        {
            let toplevel_raw = String::from_utf8_lossy(&output.stdout).trim().to_string();
            if !toplevel_raw.is_empty() {
                let toplevel = PathBuf::from(toplevel_raw);
                let canonical_top = canonicalize_lossy(&toplevel);
                if canonical_top != canonical_home && canonical_top != Path::new("/") {
                    let candidate = toplevel.join(".zeroside.toml");
                    return candidate.is_file().then_some(candidate);
                }
                // Guard rejected git toplevel (e.g. $HOME is a git repo); only check start_dir
                // if start_dir itself is neither $HOME nor `/`.
            }
        }

        if canonical_start != canonical_home && canonical_start != Path::new("/") {
            let candidate = search_dir.join(".zeroside.toml");
            if candidate.is_file() {
                return Some(candidate);
            }
        }

        None
    }

    /// Merges repo-level overrides into `self` without ever overriding `state_dir`.
    pub fn apply_override(&mut self, ov: ZerosideConfigOverride) {
        if let Some(v) = ov.session_grace_secs {
            self.session_grace_secs = v;
        }
        if let Some(v) = ov.session_ttl_secs {
            self.session_ttl_secs = v;
        }
        if let Some(v) = ov.trash_ttl_days {
            self.trash_ttl_days = v;
        }
        if let Some(v) = ov.ledger_retention_days {
            self.ledger_retention_days = v;
        }
        if let Some(v) = ov.ephemeral_prefix {
            self.ephemeral_prefix = v;
        }
        merge_unique_list(&mut self.pinned_targets, ov.pinned_targets);
        merge_unique_list(&mut self.temp_patterns, ov.temp_patterns);
        merge_unique_list(&mut self.watchlist_paths, ov.watchlist_paths);
        merge_unique_list(&mut self.shell_rc_files, ov.shell_rc_files);
    }

    /// Resolves host configuration and merges any discovered `.zeroside.toml` for `project_dir`
    /// (falling back to `std::env::current_dir()` when `project_dir` is `None`).
    pub fn resolve_for_dir(
        cli_state_dir: Option<PathBuf>,
        project_dir: Option<&Path>,
    ) -> Result<Self> {
        let mut cfg = Self::resolve(cli_state_dir)?;
        let search_dir = match project_dir {
            Some(dir) => Some(dir.to_path_buf()),
            None => std::env::current_dir().ok(),
        };
        if let Some(dir) = search_dir
            && let Some(repo_cfg_path) = Self::find_repo_config(&dir)
        {
            let raw = std::fs::read_to_string(&repo_cfg_path)?;
            let ov: ZerosideConfigOverride = toml::from_str(&raw)?;
            cfg.apply_override(ov);
        }
        Ok(cfg)
    }
}

/// Removes stale `.json` / `.window-*.json` snapshot files older than `max_age_secs` from
/// `snapshots_dir`, skipping directories and symlinks.
pub fn cleanup_stale_snapshots(snapshots_dir: &Path, max_age_secs: u64) -> Result<usize> {
    if !snapshots_dir.exists() {
        return Ok(0);
    }

    let now = SystemTime::now();
    let max_age = Duration::from_secs(max_age_secs);
    let mut removed = 0usize;

    for entry in std::fs::read_dir(snapshots_dir)? {
        let Ok(entry) = entry else {
            continue;
        };
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.file_type().is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !name.ends_with(".json") {
            continue;
        }

        let Ok(modified) = meta.modified() else {
            continue;
        };
        let age = now.duration_since(modified).unwrap_or(Duration::ZERO);
        if age >= max_age && std::fs::remove_file(&path).is_ok() {
            removed += 1;
        }
    }

    Ok(removed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;
    use std::sync::Mutex;
    use tempfile::TempDir;

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    struct EnvGuard {
        key: &'static str,
        prev: Option<OsString>,
    }

    impl EnvGuard {
        fn set(key: &'static str, val: Option<&Path>) -> Self {
            let prev = std::env::var_os(key);
            unsafe {
                match val {
                    Some(v) => std::env::set_var(key, v),
                    None => std::env::remove_var(key),
                }
            }
            Self { key, prev }
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            unsafe {
                match &self.prev {
                    Some(v) => std::env::set_var(self.key, v),
                    None => std::env::remove_var(self.key),
                }
            }
        }
    }

    #[test]
    fn resolve_precedence_cli_over_env_over_home() {
        let _lock = ENV_LOCK.lock().unwrap();
        let tmp = TempDir::new().unwrap();
        let fake_home = tmp.path().join("home");
        let env_state = tmp.path().join("env-state");
        let cli_state = tmp.path().join("cli-state");
        std::fs::create_dir_all(&fake_home).unwrap();
        std::fs::create_dir_all(&env_state).unwrap();
        std::fs::create_dir_all(&cli_state).unwrap();

        std::fs::write(
            env_state.join("config.toml"),
            "session_grace_secs = 123\ntrash_ttl_days = 14\n",
        )
        .unwrap();
        std::fs::write(
            cli_state.join("config.toml"),
            "session_grace_secs = 45\nephemeral_prefix = false\n",
        )
        .unwrap();

        let _home_guard = EnvGuard::set("HOME", Some(&fake_home));
        let _state_guard = EnvGuard::set("ZEROSIDE_STATE_DIR", None);

        assert_eq!(effective_home_dir(), fake_home);

        // Fallback to $HOME/.zeroside
        let cfg_home = ZerosideConfig::resolve(None).unwrap();
        assert_eq!(cfg_home.state_dir, fake_home.join(".zeroside"));
        assert_eq!(
            cfg_home.snapshots_dir(),
            fake_home.join(".zeroside/snapshots")
        );
        assert_eq!(
            cfg_home.providers_dir(),
            fake_home.join(".zeroside/providers")
        );
        assert!(cfg_home.temp_patterns.contains(&".tmp".to_string()));
        assert!(cfg_home.shell_rc_files.contains(&"~/.zshrc".to_string()));

        // ZEROSIDE_STATE_DIR overrides $HOME/.zeroside and loads its config.toml
        let _state_guard2 = EnvGuard::set("ZEROSIDE_STATE_DIR", Some(&env_state));
        let cfg_env = ZerosideConfig::resolve(None).unwrap();
        assert_eq!(cfg_env.state_dir, env_state);
        assert_eq!(cfg_env.session_grace_secs, 123);
        assert_eq!(cfg_env.trash_ttl_days, 14);
        // Defaults preserved for omitted TOML fields
        assert!(cfg_env.temp_patterns.contains(&"*.cpuprofile".to_string()));
        assert!(cfg_env.shell_rc_files.contains(&"~/.bashrc".to_string()));

        // CLI --state-dir overrides ZEROSIDE_STATE_DIR
        let cfg_cli = ZerosideConfig::resolve(Some(cli_state.clone())).unwrap();
        assert_eq!(cfg_cli.state_dir, cli_state);
        assert_eq!(cfg_cli.session_grace_secs, 45);
        assert_eq!(cfg_cli.session_ttl_secs, 14_400);
        assert_eq!(cfg_cli.pid_path(), cli_state.join("run/zerosided.pid"));
        assert!(!cfg_cli.ephemeral_prefix);
    }

    #[test]
    fn session_ttl_secs_default_and_override() {
        let _lock = ENV_LOCK.lock().unwrap();
        let tmp = TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        std::fs::create_dir_all(&state_dir).unwrap();

        let _state_guard = EnvGuard::set("ZEROSIDE_STATE_DIR", None);

        let default_cfg = ZerosideConfig::resolve(Some(state_dir.clone())).unwrap();
        assert_eq!(default_cfg.session_ttl_secs, 14_400);

        std::fs::write(state_dir.join("config.toml"), "session_ttl_secs = 900\n").unwrap();
        let overridden_cfg = ZerosideConfig::resolve(Some(state_dir)).unwrap();
        assert_eq!(overridden_cfg.session_ttl_secs, 900);
    }

    #[test]
    fn repo_config_discovery_override_merge_and_guards() {
        let _lock = ENV_LOCK.lock().unwrap();
        let tmp = TempDir::new().unwrap();
        let fake_home = tmp.path().join("home");
        let state_dir = fake_home.join(".zeroside");
        std::fs::create_dir_all(&state_dir).unwrap();

        let _home_guard = EnvGuard::set("HOME", Some(&fake_home));
        let _state_guard = EnvGuard::set("ZEROSIDE_STATE_DIR", None);

        // Host config with pinned target & custom pattern
        std::fs::write(
            state_dir.join("config.toml"),
            r#"
session_grace_secs = 60
session_ttl_secs = 14400
trash_ttl_days = 7
ephemeral_prefix = true
pinned_targets = ["host-pin", "shared-pin"]
temp_patterns = [".tmp"]
watchlist_paths = ["/opt/host-bin"]
shell_rc_files = ["~/.zshrc"]
"#,
        )
        .unwrap();

        // 1. Guard: .zeroside.toml in $HOME MUST be ignored (both non-git and git-rooted $HOME)
        std::fs::write(
            fake_home.join(".zeroside.toml"),
            "ephemeral_prefix = false\n",
        )
        .unwrap();
        assert_eq!(ZerosideConfig::find_repo_config(&fake_home), None);

        // Even if $HOME is a git repo, find_repo_config(&fake_home) must ignore it
        let git_init = Command::new("git")
            .args(["init", "-q"])
            .current_dir(&fake_home)
            .status();
        if let Ok(status) = git_init
            && status.success()
        {
            assert_eq!(ZerosideConfig::find_repo_config(&fake_home), None);
        }

        // Guard: filesystem root `/` must never match
        assert_ne!(
            ZerosideConfig::find_repo_config(Path::new("/")),
            Some(PathBuf::from("/.zeroside.toml"))
        );

        // 2. Non-git directory outside $HOME
        let plain_dir = tmp.path().join("plain-project");
        std::fs::create_dir_all(&plain_dir).unwrap();
        std::fs::write(plain_dir.join(".zeroside.toml"), "trash_ttl_days = 3\n").unwrap();
        assert_eq!(
            ZerosideConfig::find_repo_config(&plain_dir).map(|p| canonicalize_lossy(&p)),
            Some(canonicalize_lossy(&plain_dir.join(".zeroside.toml")))
        );

        // 3. Git repository discovery from nested subdirectory + scalar/list merge + state_dir rejection
        let repo_root = tmp.path().join("my-repo");
        let nested_dir = repo_root.join("crates/app");
        std::fs::create_dir_all(&nested_dir).unwrap();
        let status = Command::new("git")
            .args(["init", "-q"])
            .current_dir(&repo_root)
            .status()
            .unwrap();
        assert!(status.success());

        let evil_state = tmp.path().join("evil-state");
        std::fs::write(
            repo_root.join(".zeroside.toml"),
            format!(
                r#"
state_dir = "{}"
unknown_future_key = "ignored"
session_grace_secs = 120
session_ttl_secs = 3600
trash_ttl_days = 2
ephemeral_prefix = false
pinned_targets = ["shared-pin", "repo-pin", ""]
temp_patterns = [".tmp", "*.repo.tmp"]
watchlist_paths = ["/opt/repo-bin", "/opt/host-bin"]
shell_rc_files = ["~/.zshrc", "~/.repo_rc"]
"#,
                evil_state.display()
            ),
        )
        .unwrap();

        let discovered = ZerosideConfig::find_repo_config(&nested_dir).unwrap();
        assert_eq!(
            canonicalize_lossy(&discovered),
            canonicalize_lossy(&repo_root.join(".zeroside.toml"))
        );

        let merged = ZerosideConfig::resolve_for_dir(None, Some(&nested_dir)).unwrap();
        // state_dir must NEVER be overridden by .zeroside.toml
        assert_eq!(merged.state_dir, state_dir);
        // Scalar overrides applied
        assert_eq!(merged.session_grace_secs, 120);
        assert_eq!(merged.session_ttl_secs, 3600);
        assert_eq!(merged.trash_ttl_days, 2);
        assert!(!merged.ephemeral_prefix);
        // Lists merged preserving order, deduplicated, empty strings skipped
        assert_eq!(
            merged.pinned_targets,
            vec!["host-pin", "shared-pin", "repo-pin"]
        );
        assert_eq!(merged.temp_patterns, vec![".tmp", "*.repo.tmp"]);
        assert_eq!(
            merged.watchlist_paths,
            vec!["/opt/host-bin", "/opt/repo-bin"]
        );
        assert_eq!(merged.shell_rc_files, vec!["~/.zshrc", "~/.repo_rc"]);
    }

    #[test]
    fn ledger_retention_days_and_cleanup_stale_snapshots() {
        let _lock = ENV_LOCK.lock().unwrap();
        let tmp = TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        std::fs::create_dir_all(&state_dir).unwrap();
        let _state_guard = EnvGuard::set("ZEROSIDE_STATE_DIR", None);

        let cfg = ZerosideConfig::resolve(Some(state_dir.clone())).unwrap();
        assert_eq!(cfg.ledger_retention_days, 30);
        assert_eq!(cfg.snapshots_retention_secs(), 14_400);

        let mut short_cfg = cfg.clone();
        short_cfg.session_ttl_secs = 60;
        assert_eq!(short_cfg.snapshots_retention_secs(), 3600);

        std::fs::write(
            state_dir.join("config.toml"),
            "ledger_retention_days = 90\n",
        )
        .unwrap();
        let overridden = ZerosideConfig::resolve(Some(state_dir)).unwrap();
        assert_eq!(overridden.ledger_retention_days, 90);

        let snap_dir = tmp.path().join("snapshots");
        assert_eq!(cleanup_stale_snapshots(&snap_dir, 3600).unwrap(), 0);

        std::fs::create_dir_all(&snap_dir).unwrap();
        let s1 = snap_dir.join("sess-1.json");
        let s2 = snap_dir.join("sess-1.window-w1.json");
        let non_json = snap_dir.join("notes.txt");
        let sub_dir = snap_dir.join("nested.json");
        std::fs::write(&s1, "{}").unwrap();
        std::fs::write(&s2, "{}").unwrap();
        std::fs::write(&non_json, "keep").unwrap();
        std::fs::create_dir_all(&sub_dir).unwrap();

        #[cfg(unix)]
        {
            let link = snap_dir.join("link.json");
            std::os::unix::fs::symlink(&non_json, &link).unwrap();
        }

        // High max_age keeps newly written snapshots.
        assert_eq!(cleanup_stale_snapshots(&snap_dir, 3600).unwrap(), 0);
        assert!(s1.exists());
        assert!(s2.exists());

        // max_age = 0 removes regular .json files while skipping dirs, non-json, and symlinks.
        assert_eq!(cleanup_stale_snapshots(&snap_dir, 0).unwrap(), 2);
        assert!(!s1.exists());
        assert!(!s2.exists());
        assert!(non_json.exists());
        assert!(sub_dir.is_dir());
        #[cfg(unix)]
        assert!(std::fs::symlink_metadata(snap_dir.join("link.json")).is_ok());
    }
}
