use crate::{CleanupContext, ResourceProvider, ScanContext, Snapshot};
use anyhow::Result;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;
use tokio::process::Command;
use zeroside_ast::CommandIntent;
use zeroside_core::{
    Attribution, CleanupAction, CleanupMode, CleanupReceipt, Confidence, DiscoveredResource,
    INTERNAL_ENV_KEY, ReceiptStatus, ResourceKind, ResourceRecord, RiskLevel, Scope, new_id,
    now_unix_secs,
};

const SNAPSHOT_TIMEOUT: Duration = Duration::from_secs(8);
const CMD_TIMEOUT: Duration = Duration::from_secs(30);

const BUILTIN_BREW_TOML: &str = include_str!("../../../providers/brew.toml");
const BUILTIN_BREW_CASK_TOML: &str = include_str!("../../../providers/brew-cask.toml");
const BUILTIN_NPM_GLOBAL_TOML: &str = include_str!("../../../providers/npm-global.toml");
const BUILTIN_UV_TOOL_TOML: &str = include_str!("../../../providers/uv-tool.toml");
const BUILTIN_CARGO_INSTALL_TOML: &str = include_str!("../../../providers/cargo-install.toml");
const BUILTIN_CURL_SH_TOML: &str = include_str!("../../../providers/curl-sh.toml");
const BUILTIN_GO_INSTALL_TOML: &str = include_str!("../../../providers/go-install.toml");
const BUILTIN_PNPM_GLOBAL_TOML: &str = include_str!("../../../providers/pnpm-global.toml");
const BUILTIN_BUN_GLOBAL_TOML: &str = include_str!("../../../providers/bun-global.toml");
const BUILTIN_PIPX_TOML: &str = include_str!("../../../providers/pipx.toml");

/// Declarative TOML provider spec for long-tail package managers and scripts (`providers/*.toml`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeclarativeProviderSpec {
    pub name: String,
    pub kind: ResourceKind,
    #[serde(default = "default_risk")]
    pub risk_level: RiskLevel,
    #[serde(default)]
    pub match_commands: Vec<String>,
    #[serde(default)]
    pub ephemeral_env: BTreeMap<String, String>,
    pub snapshot_cmd: Option<String>,
    #[serde(default)]
    pub snapshot_format: Option<String>,
    pub uninstall_cmd: Option<String>,
    #[serde(default)]
    pub reverse_dep_cmd: Option<String>,
    #[serde(default)]
    pub watchlist_paths: Vec<String>,
    #[serde(default)]
    pub track_shell_rc: bool,
}

fn default_risk() -> RiskLevel {
    RiskLevel::Medium
}

impl DeclarativeProviderSpec {
    pub fn from_toml_str(raw: &str) -> Result<Self> {
        Ok(toml::from_str(raw)?)
    }

    pub fn load_dir(dir: &Path) -> Result<Vec<Self>> {
        if !dir.exists() {
            return Ok(Vec::new());
        }
        let mut specs = Vec::new();
        for entry in std::fs::read_dir(dir)? {
            let path = entry?.path();
            if path.extension().and_then(|s| s.to_str()) == Some("toml") {
                let raw = std::fs::read_to_string(&path)?;
                specs.push(Self::from_toml_str(&raw)?);
            }
        }
        specs.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(specs)
    }
}

/// Returns all built-in TOML provider specifications embedded in the binary.
pub fn builtin_specs() -> Vec<DeclarativeProviderSpec> {
    [
        BUILTIN_BREW_TOML,
        BUILTIN_BREW_CASK_TOML,
        BUILTIN_NPM_GLOBAL_TOML,
        BUILTIN_UV_TOOL_TOML,
        BUILTIN_CARGO_INSTALL_TOML,
        BUILTIN_CURL_SH_TOML,
        BUILTIN_GO_INSTALL_TOML,
        BUILTIN_PNPM_GLOBAL_TOML,
        BUILTIN_BUN_GLOBAL_TOML,
        BUILTIN_PIPX_TOML,
    ]
    .into_iter()
    .filter_map(|raw| match DeclarativeProviderSpec::from_toml_str(raw) {
        Ok(spec) => Some(spec),
        Err(err) => {
            tracing::error!(error = %err, "failed to parse embedded provider TOML");
            None
        }
    })
    .collect()
}

fn intern_provider_id(name: &str) -> &'static str {
    static INTERNER: OnceLock<Mutex<HashMap<String, &'static str>>> = OnceLock::new();
    let map = INTERNER.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = map.lock().expect("provider id interner mutex poisoned");
    if let Some(&existing) = guard.get(name) {
        return existing;
    }
    let leaked: &'static str = Box::leak(name.to_string().into_boxed_str());
    guard.insert(name.to_string(), leaked);
    leaked
}

/// Runtime provider backed by a [`DeclarativeProviderSpec`].
pub struct DeclarativeProvider {
    id: &'static str,
    spec: DeclarativeProviderSpec,
}

impl DeclarativeProvider {
    pub fn new(spec: DeclarativeProviderSpec) -> Self {
        let id = intern_provider_id(&spec.name);
        Self { id, spec }
    }

    pub fn spec(&self) -> &DeclarativeProviderSpec {
        &self.spec
    }

    pub fn matches_intent(&self, intent: &CommandIntent) -> bool {
        match intent {
            CommandIntent::PkgInstall { manager } => {
                if self.spec.name == *manager {
                    return true;
                }
                if self.spec.name == "brew-cask" || manager == "brew-cask" {
                    return false;
                }
                self.spec.name.starts_with(&format!("{manager}-"))
                    || self
                        .spec
                        .match_commands
                        .iter()
                        .any(|cmd| cmd.split_whitespace().next() == Some(manager.as_str()))
            }
            _ => false,
        }
    }

    fn effective_env(&self, scope: &Scope) -> BTreeMap<String, String> {
        let mut env = scope.env.clone();
        if let Some(ref prefix) = scope.prefix_dir {
            let prefix_str = prefix.to_string_lossy();
            for (k, template) in &self.spec.ephemeral_env {
                env.entry(k.clone())
                    .or_insert_with(|| template.replace("{prefix}", &prefix_str));
            }
        }
        env
    }

    fn relevant_env(&self, scope: &Scope) -> BTreeMap<String, String> {
        let mut rel = BTreeMap::new();
        let prefix_str = scope.prefix_dir.as_ref().map(|p| p.to_string_lossy());
        for (k, template) in &self.spec.ephemeral_env {
            if let Some(v) = scope.env.get(k) {
                rel.insert(k.clone(), v.clone());
            } else if let Some(ref p) = prefix_str {
                rel.insert(k.clone(), template.replace("{prefix}", p));
            }
        }
        rel
    }
}

#[async_trait]
impl ResourceProvider for DeclarativeProvider {
    fn id(&self) -> &'static str {
        self.id
    }

    async fn scan_orphans(&self, _ctx: &ScanContext) -> Result<Vec<DiscoveredResource>> {
        // Declarative package providers operate via Level 1 pre/post hook & wrap snapshots.
        Ok(Vec::new())
    }

    async fn snapshot(&self, scope: &Scope, intent: &CommandIntent) -> Result<Option<Snapshot>> {
        if !self.matches_intent(intent) {
            return Ok(None);
        }
        let Some(ref snapshot_cmd) = self.spec.snapshot_cmd else {
            return Ok(None);
        };

        let env = self.effective_env(scope);
        let cwd = if !scope.cwd.as_os_str().is_empty() && scope.cwd.is_dir() {
            Some(scope.cwd.as_path())
        } else {
            None
        };

        let out = match run_shell_cmd(snapshot_cmd, &env, cwd, SNAPSHOT_TIMEOUT).await {
            Ok(o) => o,
            Err(err) => {
                tracing::debug!(provider = self.id, error = %err, "declarative snapshot failed to execute");
                return Ok(None);
            }
        };

        let format = self.spec.snapshot_format.as_deref().unwrap_or("lines");
        let stdout = String::from_utf8_lossy(&out.stdout);

        let Some(packages) = parse_snapshot_output(format, &stdout, out.status.success()) else {
            if out.status.code() != Some(127) {
                tracing::debug!(
                    provider = self.id,
                    status = ?out.status.code(),
                    "snapshot command produced no parseable output"
                );
            }
            return Ok(None);
        };

        let sorted: Vec<String> = packages.into_iter().collect();
        Ok(Some(Snapshot {
            provider: self.spec.name.clone(),
            captured_at: now_unix_secs(),
            scope: scope.clone(),
            payload: serde_json::json!({ "packages": sorted }),
        }))
    }

    async fn diff(&self, before: &Snapshot, after: &Snapshot) -> Result<Vec<DiscoveredResource>> {
        let before_pkgs = extract_packages(&before.payload);
        let after_pkgs = extract_packages(&after.payload);

        let relevant_env = self.relevant_env(&after.scope);
        let prefix_scoped = after.scope.prefix_dir.is_some() && !relevant_env.is_empty();
        let session_id = if after.scope.session_id.is_empty() {
            None
        } else {
            Some(after.scope.session_id.clone())
        };

        let mut discovered = Vec::new();
        for pkg in after_pkgs.difference(&before_pkgs) {
            let target_key = if prefix_scoped {
                let prefix_disp = after
                    .scope
                    .prefix_dir
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_default();
                format!("{}:{}@{}", self.spec.name, pkg, prefix_disp)
            } else {
                format!("{}:{}", self.spec.name, pkg)
            };

            let (confidence, attribution, reason) = if prefix_scoped {
                (
                    Confidence::Exact,
                    Attribution::Prefix,
                    format!(
                        "ephemeral package installed via {} in session prefix",
                        self.spec.name
                    ),
                )
            } else {
                (
                    Confidence::High,
                    Attribution::HookDiff,
                    format!("package installed via {} during session", self.spec.name),
                )
            };

            discovered.push(DiscoveredResource {
                provider: self.spec.name.clone(),
                kind: self.spec.kind,
                target_key,
                display_name: pkg.clone(),
                trigger_cmd: None,
                confidence,
                risk_level: self.spec.risk_level,
                attribution,
                session_id: session_id.clone(),
                memory_bytes: 0,
                disk_bytes: 0,
                reason,
                rollback_recipe: serde_json::json!({
                    "provider": self.spec.name,
                    "target": pkg,
                    "env": relevant_env,
                    "prefix_dir": after.scope.prefix_dir,
                }),
            });
        }

        Ok(discovered)
    }

    async fn cleanup(
        &self,
        res: &ResourceRecord,
        mode: CleanupMode,
        _ctx: &CleanupContext,
    ) -> Result<CleanupReceipt> {
        let receipt_id = new_id();
        if mode == CleanupMode::DryRun {
            return Ok(CleanupReceipt {
                id: receipt_id,
                resource_id: res.id.clone(),
                action: CleanupAction::Uninstall,
                trash_path: None,
                undo_recipe: None,
                status: ReceiptStatus::DryRun,
                error_message: None,
                executed_at: now_unix_secs(),
            });
        }

        let target = res
            .rollback_recipe
            .get("target")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow::anyhow!("declarative rollback_recipe missing `target`"))?;

        if self.spec.name == "go-install" && !is_safe_go_binary_target(target) {
            return Ok(CleanupReceipt {
                id: receipt_id,
                resource_id: res.id.clone(),
                action: CleanupAction::Uninstall,
                trash_path: None,
                undo_recipe: None,
                status: ReceiptStatus::Failed,
                error_message: Some(format!(
                    "refusing unsafe go-install target `{target}`: path traversal or separators are not allowed"
                )),
                executed_at: now_unix_secs(),
            });
        }

        let mut env = BTreeMap::new();
        if let Some(obj) = res.rollback_recipe.get("env").and_then(|v| v.as_object()) {
            for (k, v) in obj {
                if let Some(s) = v.as_str() {
                    env.insert(k.clone(), s.to_string());
                }
            }
        }

        let quoted_target = posix_shell_quote(target);

        // Reverse-dependency safety guard (e.g. `brew uses --installed {target}`).
        if mode != CleanupMode::Force
            && let Some(ref rev_template) = self.spec.reverse_dep_cmd
        {
            let rev_cmd = rev_template.replace("{target}", &quoted_target);
            match run_shell_cmd(&rev_cmd, &env, None, CMD_TIMEOUT).await {
                Ok(out) if out.status.success() => {
                    let deps = String::from_utf8_lossy(&out.stdout).trim().to_string();
                    if !deps.is_empty() {
                        let dep_list = deps.lines().collect::<Vec<_>>().join(", ");
                        return Ok(CleanupReceipt {
                            id: receipt_id,
                            resource_id: res.id.clone(),
                            action: CleanupAction::Uninstall,
                            trash_path: None,
                            undo_recipe: None,
                            status: ReceiptStatus::Failed,
                            error_message: Some(format!(
                                "refusing to uninstall `{target}`: still required by installed dependent(s): {dep_list}"
                            )),
                            executed_at: now_unix_secs(),
                        });
                    }
                }
                Ok(_) => {}
                Err(err) => {
                    tracing::debug!(provider = self.id, error = %err, "reverse_dep_cmd execution failed");
                }
            }
        }

        let Some(ref uninstall_template) = self.spec.uninstall_cmd else {
            return Ok(CleanupReceipt {
                id: receipt_id,
                resource_id: res.id.clone(),
                action: CleanupAction::Uninstall,
                trash_path: None,
                undo_recipe: None,
                status: ReceiptStatus::Failed,
                error_message: Some(format!(
                    "provider `{}` has no uninstall_cmd configured",
                    self.spec.name
                )),
                executed_at: now_unix_secs(),
            });
        };

        let uninstall_cmd = uninstall_template.replace("{target}", &quoted_target);
        let (status, error_message) =
            match run_shell_cmd(&uninstall_cmd, &env, None, CMD_TIMEOUT).await {
                Ok(out) if out.status.success() => (ReceiptStatus::Success, None),
                Ok(out) => {
                    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
                    let msg = if !stderr.is_empty() {
                        stderr
                    } else if !stdout.is_empty() {
                        stdout
                    } else {
                        format!("uninstall command exited with status {}", out.status)
                    };
                    (ReceiptStatus::Failed, Some(msg))
                }
                Err(err) => (ReceiptStatus::Failed, Some(err.to_string())),
            };

        Ok(CleanupReceipt {
            id: receipt_id,
            resource_id: res.id.clone(),
            action: CleanupAction::Uninstall,
            trash_path: None,
            undo_recipe: None,
            status,
            error_message,
            executed_at: now_unix_secs(),
        })
    }
}

async fn run_shell_cmd(
    script: &str,
    env: &BTreeMap<String, String>,
    cwd: Option<&Path>,
    timeout: Duration,
) -> Result<std::process::Output> {
    #[cfg(unix)]
    let shell = "/bin/sh";
    #[cfg(not(unix))]
    let shell = "sh";
    let mut cmd = Command::new(shell);
    cmd.arg("-c")
        .arg(script)
        .env(INTERNAL_ENV_KEY, "1")
        .kill_on_drop(true);

    for (k, v) in env {
        cmd.env(k, v);
    }
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }

    let out = tokio::time::timeout(timeout, cmd.output()).await??;
    Ok(out)
}

fn is_safe_go_binary_target(target: &str) -> bool {
    !target.is_empty()
        && target != "."
        && target != ".."
        && !target.contains("..")
        && !target.contains('/')
        && !target.contains('\\')
        && !target.contains('\0')
}

fn posix_shell_quote(s: &str) -> String {
    let escaped = s.replace('\'', "'\\''");
    format!("'{escaped}'")
}

fn extract_packages(payload: &serde_json::Value) -> BTreeSet<String> {
    payload
        .get("packages")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(ToString::to_string))
                .collect()
        })
        .unwrap_or_default()
}

pub(crate) fn parse_snapshot_output(
    format: &str,
    stdout: &str,
    exit_success: bool,
) -> Option<BTreeSet<String>> {
    match format {
        "npm_json" => {
            // `npm list -g --depth=0 --json` can exit non-zero (e.g. peer dep issues)
            // while still emitting valid JSON with `.dependencies`.
            let trimmed = stdout.trim();
            if trimmed.is_empty() {
                return None;
            }
            let val: serde_json::Value = serde_json::from_str(trimmed).ok()?;
            let mut pkgs = BTreeSet::new();
            if let Some(deps) = val.get("dependencies").and_then(|d| d.as_object()) {
                for key in deps.keys() {
                    pkgs.insert(key.clone());
                }
            }
            Some(pkgs)
        }
        "pnpm_json" => {
            // `pnpm list -g --depth=0 --json` emits either `[{"dependencies": {...}}]`
            // or `{"dependencies": {...}}` depending on pnpm version, and may exit non-zero
            // while still outputting valid JSON.
            let trimmed = stdout.trim();
            if trimmed.is_empty() {
                return None;
            }
            let val: serde_json::Value = serde_json::from_str(trimmed).ok()?;
            let mut pkgs = BTreeSet::new();
            match &val {
                serde_json::Value::Object(_) => {
                    if let Some(deps) = val.get("dependencies").and_then(|d| d.as_object()) {
                        for key in deps.keys() {
                            pkgs.insert(key.clone());
                        }
                    }
                    Some(pkgs)
                }
                serde_json::Value::Array(items) => {
                    for item in items {
                        if let Some(deps) = item.get("dependencies").and_then(|d| d.as_object()) {
                            for key in deps.keys() {
                                pkgs.insert(key.clone());
                            }
                        }
                    }
                    Some(pkgs)
                }
                _ => None,
            }
        }
        "bun_pm_ls" => {
            let trimmed_all = stdout.trim();
            if trimmed_all.starts_with('{') {
                let val: serde_json::Value = serde_json::from_str(trimmed_all).ok()?;
                let mut pkgs = BTreeSet::new();
                if let Some(deps) = val.get("dependencies").and_then(|d| d.as_object()) {
                    for key in deps.keys() {
                        pkgs.insert(key.clone());
                    }
                }
                return Some(pkgs);
            }
            if !exit_success {
                return None;
            }
            let mut pkgs = BTreeSet::new();
            for line in stdout.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty()
                    || trimmed.contains("node_modules")
                    || trimmed.contains("(empty)")
                {
                    continue;
                }
                let bytes = trimmed.as_bytes();
                let is_windows_drive = bytes.len() >= 3
                    && bytes[0].is_ascii_alphabetic()
                    && bytes[1] == b':'
                    && (bytes[2] == b'\\' || bytes[2] == b'/');
                if trimmed.starts_with('/') || trimmed.starts_with('~') || is_windows_drive {
                    continue;
                }

                let cleaned = trimmed.trim_start_matches(|c: char| {
                    c.is_whitespace() || matches!(c, '│' | '├' | '└' | '─' | '|' | '`' | '-')
                });
                let Some(tok) = cleaned.split_whitespace().next() else {
                    continue;
                };
                let pkg = match tok.rfind('@') {
                    Some(at_idx) if at_idx > 0 && tok.find('/').is_none_or(|s| at_idx > s + 1) => {
                        &tok[..at_idx]
                    }
                    _ => tok,
                };
                if !pkg.is_empty() {
                    pkgs.insert(pkg.to_string());
                }
            }
            Some(pkgs)
        }
        "pipx_short" => {
            if !exit_success {
                return None;
            }
            let mut pkgs = BTreeSet::new();
            for line in stdout.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let lower = trimmed.to_ascii_lowercase();
                if lower.contains("nothing has been installed with pipx")
                    || lower.contains("no packages")
                {
                    continue;
                }
                if let Some(name) = trimmed.split_whitespace().next() {
                    pkgs.insert(name.to_string());
                }
            }
            Some(pkgs)
        }
        "uv_tool_list" => {
            if !exit_success {
                return None;
            }
            let mut pkgs = BTreeSet::new();
            for line in stdout.lines() {
                if line.starts_with(char::is_whitespace) {
                    continue;
                }
                let trimmed = line.trim();
                if trimmed.is_empty()
                    || trimmed.starts_with('-')
                    || trimmed
                        .to_ascii_lowercase()
                        .starts_with("no tools installed")
                {
                    continue;
                }
                if let Some(name) = trimmed.split_whitespace().next() {
                    pkgs.insert(name.to_string());
                }
            }
            Some(pkgs)
        }
        "cargo_list" => {
            if !exit_success {
                return None;
            }
            let mut pkgs = BTreeSet::new();
            for line in stdout.lines() {
                if line.starts_with(char::is_whitespace) {
                    continue;
                }
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let Some(name) = trimmed.split_whitespace().next() {
                    let clean = name.trim_end_matches(':');
                    if !clean.is_empty() {
                        pkgs.insert(clean.to_string());
                    }
                }
            }
            Some(pkgs)
        }
        // "lines" or default
        _ => {
            if !exit_success {
                return None;
            }
            let mut pkgs = BTreeSet::new();
            for line in stdout.lines() {
                let trimmed = line.trim();
                if !trimmed.is_empty() {
                    pkgs.insert(trimmed.to_string());
                }
            }
            Some(pkgs)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use tempfile::TempDir;

    fn write_shim(dir: &Path, name: &str, script: &str) -> PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, script).unwrap();
        let mut perms = std::fs::metadata(&path).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&path, perms).unwrap();
        path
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
    fn loads_embedded_and_repo_declarative_providers() {
        let embedded = builtin_specs();
        assert_eq!(embedded.len(), 10);
        for expected in [
            "brew",
            "brew-cask",
            "npm-global",
            "uv-tool",
            "cargo-install",
            "curl-sh",
            "go-install",
            "pnpm-global",
            "bun-global",
            "pipx",
        ] {
            assert!(
                embedded.iter().any(|s| s.name == expected),
                "missing embedded spec `{expected}`"
            );
        }
        let brew = embedded.iter().find(|s| s.name == "brew").unwrap();
        assert_eq!(brew.snapshot_format.as_deref(), Some("lines"));
        assert_eq!(
            brew.reverse_dep_cmd.as_deref(),
            Some("brew uses --installed {target}")
        );

        let go_spec = embedded.iter().find(|s| s.name == "go-install").unwrap();
        assert_eq!(
            go_spec.ephemeral_env.get("GOBIN").map(String::as_str),
            Some("{prefix}/bin")
        );
        let pnpm_spec = embedded.iter().find(|s| s.name == "pnpm-global").unwrap();
        assert_eq!(pnpm_spec.snapshot_format.as_deref(), Some("pnpm_json"));
        let bun_spec = embedded.iter().find(|s| s.name == "bun-global").unwrap();
        assert_eq!(bun_spec.snapshot_format.as_deref(), Some("bun_pm_ls"));
        let pipx_spec = embedded.iter().find(|s| s.name == "pipx").unwrap();
        assert_eq!(pipx_spec.snapshot_format.as_deref(), Some("pipx_short"));

        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("providers");
        let specs = DeclarativeProviderSpec::load_dir(&dir).unwrap();
        assert!(specs.iter().any(|s| s.name == "brew"));
        assert!(specs.iter().any(|s| s.name == "brew-cask"));
        assert!(specs.iter().any(|s| s.name == "uv-tool"));
        assert!(specs.iter().any(|s| s.name == "npm-global"));
        assert!(specs.iter().any(|s| s.name == "cargo-install"));
        assert!(specs.iter().any(|s| s.name == "go-install"));
        assert!(specs.iter().any(|s| s.name == "pnpm-global"));
        assert!(specs.iter().any(|s| s.name == "bun-global"));
        assert!(specs.iter().any(|s| s.name == "pipx"));
    }

    #[test]
    fn parses_pnpm_json_bun_pm_ls_and_pipx_short() {
        // pnpm_json: array format (pnpm v8/v9), even on non-zero exit
        let pnpm_arr = r#"[{
            "name": "global",
            "dependencies": {
                "tsx": { "version": "4.19.0" },
                "@scope/cli": { "version": "1.2.3" }
            }
        }]"#;
        let pkgs = parse_snapshot_output("pnpm_json", pnpm_arr, false).unwrap();
        assert_eq!(pkgs.len(), 2);
        assert!(pkgs.contains("tsx"));
        assert!(pkgs.contains("@scope/cli"));

        // pnpm_json: object format & empty
        let pnpm_obj = r#"{"dependencies":{"turbo":{"version":"2.0.0"}}}"#;
        let obj_pkgs = parse_snapshot_output("pnpm_json", pnpm_obj, true).unwrap();
        assert_eq!(obj_pkgs, BTreeSet::from(["turbo".to_string()]));
        assert!(parse_snapshot_output("pnpm_json", "", false).is_none());
        assert_eq!(
            parse_snapshot_output("pnpm_json", "[]", true).unwrap(),
            BTreeSet::new()
        );

        // bun_pm_ls: headers, tree box-drawing, scoped @version, unscoped @version, (empty)
        let bun_out = "\
/Users/dev/.bun/install/global/node_modules (3)
~/.bun/install/global/node_modules
C:\\Users\\dev\\.bun\\install\\global\\node_modules
├── typescript@5.7.2
├── @anthropic-ai/claude-code@1.0.5
└── @acme/tool
│   (empty)
";
        let bun_pkgs = parse_snapshot_output("bun_pm_ls", bun_out, true).unwrap();
        assert_eq!(
            bun_pkgs,
            BTreeSet::from([
                "typescript".to_string(),
                "@anthropic-ai/claude-code".to_string(),
                "@acme/tool".to_string(),
            ])
        );
        let bun_empty =
            parse_snapshot_output("bun_pm_ls", "/tmp/bun/node_modules\n(empty)\n", true).unwrap();
        assert!(bun_empty.is_empty());
        assert!(parse_snapshot_output("bun_pm_ls", "command failed", false).is_none());
        let bun_json_fallback = parse_snapshot_output(
            "bun_pm_ls",
            r#"{"dependencies":{"cowsay":{"version":"1.0.0"}}}"#,
            false,
        )
        .unwrap();
        assert_eq!(bun_json_fallback, BTreeSet::from(["cowsay".to_string()]));

        // pipx_short: normal + empty messages
        let pipx_out = "black 24.10.0\nhttpie 3.2.4\n";
        let pipx_pkgs = parse_snapshot_output("pipx_short", pipx_out, true).unwrap();
        assert_eq!(
            pipx_pkgs,
            BTreeSet::from(["black".to_string(), "httpie".to_string()])
        );
        let pipx_empty1 = parse_snapshot_output(
            "pipx_short",
            "nothing has been installed with pipx. 😴\n",
            true,
        )
        .unwrap();
        assert!(pipx_empty1.is_empty());
        let pipx_empty2 =
            parse_snapshot_output("pipx_short", "No packages installed.\n", true).unwrap();
        assert!(pipx_empty2.is_empty());
    }

    #[test]
    fn parses_npm_json_even_on_nonzero_exit_and_uv_tool_list_and_cargo_list() {
        let npm_out = r#"{
            "name": "global",
            "dependencies": {
                "typescript": { "version": "5.6.0" },
                "@anthropic-ai/claude-code": { "version": "1.0.0" }
            }
        }"#;
        let npm_pkgs = parse_snapshot_output("npm_json", npm_out, false).unwrap();
        assert_eq!(npm_pkgs.len(), 2);
        assert!(npm_pkgs.contains("typescript"));
        assert!(npm_pkgs.contains("@anthropic-ai/claude-code"));

        let uv_empty =
            parse_snapshot_output("uv_tool_list", "No tools installed.\n", true).unwrap();
        assert!(uv_empty.is_empty());

        let uv_out = "ruff v0.8.1\n- ruff\nmypy v1.13.0\n- mypy\n- dmypy\n";
        let uv_pkgs = parse_snapshot_output("uv_tool_list", uv_out, true).unwrap();
        assert_eq!(uv_pkgs.len(), 2);
        assert!(uv_pkgs.contains("ruff"));
        assert!(uv_pkgs.contains("mypy"));

        let cargo_out = "ripgrep v14.1.1:\n    rg\nfd-find v10.2.0:\n    fd\n";
        let cargo_pkgs = parse_snapshot_output("cargo_list", cargo_out, true).unwrap();
        assert_eq!(cargo_pkgs.len(), 2);
        assert!(cargo_pkgs.contains("ripgrep"));
        assert!(cargo_pkgs.contains("fd-find"));
    }

    #[tokio::test]
    async fn brew_snapshot_diff_and_reverse_dep_guard() {
        let tmp = TempDir::new().unwrap();
        let state_file = tmp.path().join("brew-leaves.txt");
        std::fs::write(&state_file, "git\n").unwrap();
        let uninstall_log = tmp.path().join("uninstall.log");
        let deps_file = tmp.path().join("deps.txt");
        std::fs::write(&deps_file, "ffmpeg\n").unwrap();

        let shim = write_shim(
            tmp.path(),
            "fake-brew",
            &format!(
                r#"#!/bin/sh
case "$1" in
  leaves)
    cat "{}"
    ;;
  uses)
    cat "{}"
    ;;
  uninstall)
    echo "$2" >> "{}"
    grep -v -x "$2" "{}" > "{}.tmp" || true
    mv "{}.tmp" "{}"
    ;;
esac
"#,
                state_file.display(),
                deps_file.display(),
                uninstall_log.display(),
                state_file.display(),
                state_file.display(),
                state_file.display(),
                state_file.display()
            ),
        );

        let spec = DeclarativeProviderSpec {
            name: "brew".into(),
            kind: ResourceKind::GlobalPackage,
            risk_level: RiskLevel::Medium,
            match_commands: vec!["brew install".into()],
            ephemeral_env: BTreeMap::new(),
            snapshot_cmd: Some(format!("{} leaves", shim.display())),
            snapshot_format: Some("lines".into()),
            uninstall_cmd: Some(format!("{} uninstall {{target}}", shim.display())),
            reverse_dep_cmd: Some(format!("{} uses --installed {{target}}", shim.display())),
            watchlist_paths: Vec::new(),
            track_shell_rc: false,
        };
        let provider = DeclarativeProvider::new(spec);
        let scope = Scope {
            session_id: "sess-brew".into(),
            cwd: tmp.path().to_path_buf(),
            ..Default::default()
        };
        let intent = CommandIntent::PkgInstall {
            manager: "brew".into(),
        };

        let before = provider.snapshot(&scope, &intent).await.unwrap().unwrap();
        std::fs::write(&state_file, "git\nephemeral-jq\n").unwrap();
        let after = provider.snapshot(&scope, &intent).await.unwrap().unwrap();

        let diff = provider.diff(&before, &after).await.unwrap();
        assert_eq!(diff.len(), 1);
        assert_eq!(diff[0].target_key, "brew:ephemeral-jq");
        assert_eq!(diff[0].confidence, Confidence::High);

        let rec = to_record(&diff[0]);
        let cleanup_ctx = CleanupContext::new(tmp.path().join("trash"));

        // SoftTrash must fail because reverse_dep_cmd returns `ffmpeg`
        let blocked = provider
            .cleanup(&rec, CleanupMode::SoftTrash, &cleanup_ctx)
            .await
            .unwrap();
        assert_eq!(blocked.status, ReceiptStatus::Failed);
        assert!(
            blocked
                .error_message
                .as_deref()
                .unwrap_or("")
                .contains("ffmpeg")
        );
        assert!(!uninstall_log.exists());

        // Clear reverse dependency -> SoftTrash succeeds
        std::fs::write(&deps_file, "").unwrap();
        let removed = provider
            .cleanup(&rec, CleanupMode::SoftTrash, &cleanup_ctx)
            .await
            .unwrap();
        assert_eq!(removed.status, ReceiptStatus::Success);
        assert_eq!(std::fs::read_to_string(&state_file).unwrap(), "git\n");
    }

    #[tokio::test]
    async fn npm_prefix_scoped_snapshot_diff_and_cleanup() {
        let tmp = TempDir::new().unwrap();
        let prefix = tmp.path().join("session-prefix");
        let npm_prefix = prefix.join("npm");
        std::fs::create_dir_all(&npm_prefix).unwrap();
        let state_file = npm_prefix.join("installed.json");
        std::fs::write(
            &state_file,
            r#"{"dependencies":{"typescript":{"version":"5.0"}}}"#,
        )
        .unwrap();

        let shim = write_shim(
            tmp.path(),
            "fake-npm",
            r#"#!/bin/sh
STATE="$NPM_CONFIG_PREFIX/installed.json"
if [ "$1" = "list" ]; then
  cat "$STATE"
  exit 1
elif [ "$1" = "uninstall" ]; then
  echo '{"dependencies":{"typescript":{"version":"5.0"}}}' > "$STATE"
  exit 0
fi
"#,
        );

        let spec = DeclarativeProviderSpec {
            name: "npm-global".into(),
            kind: ResourceKind::GlobalPackage,
            risk_level: RiskLevel::Low,
            match_commands: vec!["npm install -g".into()],
            ephemeral_env: BTreeMap::from([("NPM_CONFIG_PREFIX".into(), "{prefix}/npm".into())]),
            snapshot_cmd: Some(format!("{} list -g --depth=0 --json", shim.display())),
            snapshot_format: Some("npm_json".into()),
            uninstall_cmd: Some(format!("{} uninstall -g {{target}}", shim.display())),
            reverse_dep_cmd: None,
            watchlist_paths: Vec::new(),
            track_shell_rc: false,
        };
        let provider = DeclarativeProvider::new(spec);
        let scope = Scope {
            session_id: "sess-npm".into(),
            cwd: tmp.path().to_path_buf(),
            prefix_dir: Some(prefix.clone()),
            ..Default::default()
        };
        let intent = CommandIntent::PkgInstall {
            manager: "npm".into(),
        };

        let before = provider.snapshot(&scope, &intent).await.unwrap().unwrap();
        std::fs::write(
            &state_file,
            r#"{"dependencies":{"typescript":{"version":"5.0"},"ephemeral-mcp":{"version":"0.1"}}}"#,
        )
        .unwrap();
        let after = provider.snapshot(&scope, &intent).await.unwrap().unwrap();

        let diff = provider.diff(&before, &after).await.unwrap();
        assert_eq!(diff.len(), 1);
        assert_eq!(
            diff[0].target_key,
            format!("npm-global:ephemeral-mcp@{}", prefix.display())
        );
        assert_eq!(diff[0].confidence, Confidence::Exact);
        assert_eq!(diff[0].attribution, Attribution::Prefix);
        assert_eq!(
            diff[0].rollback_recipe["env"]["NPM_CONFIG_PREFIX"].as_str(),
            Some(npm_prefix.to_string_lossy().as_ref())
        );

        let rec = to_record(&diff[0]);
        let cleanup_ctx = CleanupContext::new(tmp.path().join("trash"));
        let rcpt = provider
            .cleanup(&rec, CleanupMode::SoftTrash, &cleanup_ctx)
            .await
            .unwrap();
        assert_eq!(rcpt.status, ReceiptStatus::Success);
        let after_clean = std::fs::read_to_string(&state_file).unwrap();
        assert!(!after_clean.contains("ephemeral-mcp"));
        assert!(after_clean.contains("typescript"));
    }

    #[tokio::test]
    async fn go_install_prefix_snapshot_diff_cleanup_and_empty_gopath_safety() {
        let tmp = TempDir::new().unwrap();
        let prefix = tmp.path().join("session-prefix");
        let gobin = prefix.join("bin");
        std::fs::create_dir_all(&gobin).unwrap();
        std::fs::write(gobin.join("preexisting-go-tool"), "bin").unwrap();

        let go_spec = builtin_specs()
            .into_iter()
            .find(|s| s.name == "go-install")
            .unwrap();
        let provider = DeclarativeProvider::new(go_spec);
        let scope = Scope {
            session_id: "sess-go".into(),
            cwd: tmp.path().to_path_buf(),
            prefix_dir: Some(prefix.clone()),
            ..Default::default()
        };
        let intent = CommandIntent::PkgInstall {
            manager: "go".into(),
        };

        let before = provider.snapshot(&scope, &intent).await.unwrap().unwrap();
        std::fs::write(gobin.join("hey"), "bin").unwrap();
        let after = provider.snapshot(&scope, &intent).await.unwrap().unwrap();

        let diff = provider.diff(&before, &after).await.unwrap();
        assert_eq!(diff.len(), 1);
        assert_eq!(diff[0].display_name, "hey");
        assert_eq!(diff[0].confidence, Confidence::Exact);
        assert_eq!(diff[0].attribution, Attribution::Prefix);

        let rec = to_record(&diff[0]);
        let cleanup_ctx = CleanupContext::new(tmp.path().join("trash"));
        let rcpt = provider
            .cleanup(&rec, CleanupMode::SoftTrash, &cleanup_ctx)
            .await
            .unwrap();
        assert_eq!(rcpt.status, ReceiptStatus::Success);
        assert!(!gobin.join("hey").exists());
        assert!(gobin.join("preexisting-go-tool").exists());

        // Verify empty GOBIN/GOPATH guard never touches `/bin` when `go` is absent from PATH.
        let empty_bin_dir = tmp.path().join("empty-path");
        std::fs::create_dir_all(&empty_bin_dir).unwrap();
        let mut empty_scope = Scope {
            session_id: "sess-go-empty".into(),
            cwd: tmp.path().to_path_buf(),
            ..Default::default()
        };
        empty_scope.env.insert("GOBIN".into(), String::new());
        empty_scope.env.insert("GOPATH".into(), String::new());
        empty_scope
            .env
            .insert("PATH".into(), empty_bin_dir.to_string_lossy().into_owned());
        let snap = provider
            .snapshot(&empty_scope, &intent)
            .await
            .unwrap()
            .unwrap();
        let pkgs = extract_packages(&snap.payload);
        assert!(pkgs.is_empty(), "empty GOPATH must not list /bin: {pkgs:?}");
    }

    #[tokio::test]
    async fn pnpm_bun_and_pipx_shim_snapshot_diff_and_cleanup() {
        let tmp = TempDir::new().unwrap();
        let bin_dir = tmp.path().join("shims");
        std::fs::create_dir_all(&bin_dir).unwrap();
        let prefix = tmp.path().join("prefix");
        std::fs::create_dir_all(prefix.join("pnpm")).unwrap();
        std::fs::create_dir_all(prefix.join("bun")).unwrap();
        std::fs::create_dir_all(prefix.join("pipx")).unwrap();
        std::fs::create_dir_all(prefix.join("bin")).unwrap();

        // 1. pnpm shim
        let pnpm_state = prefix.join("pnpm").join("state.json");
        std::fs::write(
            &pnpm_state,
            r#"[{"dependencies":{"core-tool":{"version":"1.0"}}}]"#,
        )
        .unwrap();
        write_shim(
            &bin_dir,
            "pnpm",
            r#"#!/bin/sh
STATE="$PNPM_HOME/state.json"
if [ "$1" = "list" ]; then
  cat "$STATE"
elif [ "$1" = "remove" ]; then
  echo '[{"dependencies":{"core-tool":{"version":"1.0"}}}]' > "$STATE"
fi
"#,
        );

        // 2. bun shim
        let bun_state = prefix.join("bun").join("state.txt");
        std::fs::write(
            &bun_state,
            "/tmp/bun/node_modules (1)\n└── existing-bun@1.0.0\n",
        )
        .unwrap();
        write_shim(
            &bin_dir,
            "bun",
            r#"#!/bin/sh
STATE="$BUN_INSTALL/state.txt"
if [ "$1" = "pm" ] && [ "$2" = "ls" ]; then
  cat "$STATE"
elif [ "$1" = "remove" ]; then
  printf '/tmp/bun/node_modules (1)\n└── existing-bun@1.0.0\n' > "$STATE"
fi
"#,
        );

        // 3. pipx shim
        let pipx_state = prefix.join("pipx").join("state.txt");
        std::fs::write(&pipx_state, "nothing has been installed with pipx\n").unwrap();
        write_shim(
            &bin_dir,
            "pipx",
            r#"#!/bin/sh
STATE="$PIPX_HOME/state.txt"
if [ "$1" = "list" ]; then
  cat "$STATE"
elif [ "$1" = "uninstall" ]; then
  echo 'nothing has been installed with pipx' > "$STATE"
fi
"#,
        );

        let path_env = format!(
            "{}:{}",
            bin_dir.display(),
            std::env::var("PATH").unwrap_or_default()
        );
        let cleanup_ctx = CleanupContext::new(tmp.path().join("trash"));

        for (provider_name, manager, state_path, updated_state, expected_pkg) in [
            (
                "pnpm-global",
                "pnpm",
                &pnpm_state,
                r#"[{"dependencies":{"core-tool":{"version":"1.0"},"@scope/ephemeral":{"version":"2.0"}}}]"#,
                "@scope/ephemeral",
            ),
            (
                "bun-global",
                "bun",
                &bun_state,
                "/tmp/bun/node_modules (2)\n├── existing-bun@1.0.0\n└── @acme/bun-tool@0.3.1\n",
                "@acme/bun-tool",
            ),
            (
                "pipx",
                "pipx",
                &pipx_state,
                "pycowsay 0.0.0.2\n",
                "pycowsay",
            ),
        ] {
            let spec = builtin_specs()
                .into_iter()
                .find(|s| s.name == provider_name)
                .unwrap();
            let provider = DeclarativeProvider::new(spec);
            let mut scope = Scope {
                session_id: format!("sess-{provider_name}"),
                cwd: tmp.path().to_path_buf(),
                prefix_dir: Some(prefix.clone()),
                ..Default::default()
            };
            scope.env.insert("PATH".into(), path_env.clone());
            let intent = CommandIntent::PkgInstall {
                manager: manager.into(),
            };

            let before = provider.snapshot(&scope, &intent).await.unwrap().unwrap();
            std::fs::write(state_path, updated_state).unwrap();
            let after = provider.snapshot(&scope, &intent).await.unwrap().unwrap();
            let diff = provider.diff(&before, &after).await.unwrap();
            assert_eq!(diff.len(), 1, "expected 1 diff item for {provider_name}");
            assert_eq!(diff[0].display_name, expected_pkg);
            assert_eq!(diff[0].confidence, Confidence::Exact);
            assert_eq!(diff[0].attribution, Attribution::Prefix);

            let mut rec = to_record(&diff[0]);
            if let Some(env_obj) = rec
                .rollback_recipe
                .get_mut("env")
                .and_then(|v| v.as_object_mut())
            {
                env_obj.insert("PATH".into(), serde_json::json!(path_env.clone()));
            }
            let rcpt = provider
                .cleanup(&rec, CleanupMode::SoftTrash, &cleanup_ctx)
                .await
                .unwrap();
            assert_eq!(rcpt.status, ReceiptStatus::Success);
            let final_state = std::fs::read_to_string(state_path).unwrap();
            assert!(!final_state.contains(expected_pkg));
        }
    }

    #[test]
    fn brew_and_brew_cask_intents_are_disjoint() {
        let specs = builtin_specs();
        let brew =
            DeclarativeProvider::new(specs.iter().find(|s| s.name == "brew").unwrap().clone());
        let brew_cask = DeclarativeProvider::new(
            specs
                .iter()
                .find(|s| s.name == "brew-cask")
                .unwrap()
                .clone(),
        );

        let formula_intent = CommandIntent::PkgInstall {
            manager: "brew".into(),
        };
        let cask_intent = CommandIntent::PkgInstall {
            manager: "brew-cask".into(),
        };

        assert!(brew.matches_intent(&formula_intent));
        assert!(!brew_cask.matches_intent(&formula_intent));
        assert!(brew_cask.matches_intent(&cask_intent));
        assert!(!brew.matches_intent(&cask_intent));
    }

    #[tokio::test]
    async fn go_install_rejects_path_traversal_targets() {
        let tmp = TempDir::new().unwrap();
        let go_spec = builtin_specs()
            .into_iter()
            .find(|s| s.name == "go-install")
            .unwrap();
        let provider = DeclarativeProvider::new(go_spec);
        let cleanup_ctx = CleanupContext::new(tmp.path().join("trash"));

        for bad in ["../evil", "foo/bar", "..", ".", "", "a\\b"] {
            let rec = ResourceRecord {
                id: new_id(),
                provider: "go-install".into(),
                kind: ResourceKind::GlobalPackage,
                target_key: format!("go-install:{bad}"),
                display_name: bad.into(),
                trigger_cmd: None,
                confidence: Confidence::High,
                risk_level: RiskLevel::Low,
                state: zeroside_core::ResourceState::Active,
                memory_bytes: 0,
                disk_bytes: 0,
                rollback_recipe: serde_json::json!({
                    "provider": "go-install",
                    "target": bad,
                    "env": { "GOBIN": tmp.path().to_string_lossy() },
                }),
                created_at: now_unix_secs(),
                updated_at: now_unix_secs(),
            };
            let rcpt = provider
                .cleanup(&rec, CleanupMode::Force, &cleanup_ctx)
                .await
                .unwrap();
            assert_eq!(rcpt.status, ReceiptStatus::Failed, "bad target `{bad}`");
            assert!(
                rcpt.error_message
                    .as_deref()
                    .unwrap_or("")
                    .contains("unsafe go-install target")
            );
        }
    }
}
