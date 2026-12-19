use crate::error::Result;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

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

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ZerosideConfig {
    /// Base state directory (defaults to `~/.zeroside`).
    pub state_dir: PathBuf,
    /// Seconds to wait after a root PID disappears before considering it ended.
    pub session_grace_secs: u64,
    /// Days to retain quarantined items in `~/.zeroside/trash/` before permanent purge.
    pub trash_ttl_days: u32,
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

impl Default for ZerosideConfig {
    fn default() -> Self {
        let state_dir = effective_home_dir().join(".zeroside");
        Self {
            state_dir,
            session_grace_secs: 60,
            trash_ttl_days: 7,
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

    pub fn config_path(&self) -> PathBuf {
        self.state_dir.join("config.toml")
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
        assert_eq!(cfg_home.snapshots_dir(), fake_home.join(".zeroside/snapshots"));
        assert_eq!(cfg_home.providers_dir(), fake_home.join(".zeroside/providers"));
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
        assert!(!cfg_cli.ephemeral_prefix);
    }
}
