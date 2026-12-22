use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashSet;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use zeroside_core::{
    CleanupAction, CleanupReceipt, Ledger, ReceiptStatus, ResourceRecord, ZerosideConfig,
    effective_home_dir, new_id, now_unix_secs, short_id,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GraduationStatus {
    Graduated,
    AlreadyLinked,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraduatedBinary {
    pub bin_name: String,
    pub source: PathBuf,
    pub destination: PathBuf,
    pub status: GraduationStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraduationCollision {
    pub bin_name: String,
    pub source: PathBuf,
    pub destination: PathBuf,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PromoteResult {
    #[serde(flatten)]
    pub resource: ResourceRecord,
    pub graduated_binaries: Vec<GraduatedBinary>,
    pub collisions: Vec<GraduationCollision>,
}

pub fn promote_targets(
    ledger: &Ledger,
    cfg: &ZerosideConfig,
    targets: &[String],
) -> Result<Vec<PromoteResult>> {
    let _ = cfg;
    let local_bin_dir = effective_home_dir().join(".local").join("bin");
    promote_targets_to_bin_dir_with_mode(ledger, targets, &local_bin_dir, false)
}

#[allow(dead_code)]
pub fn promote_targets_quiet(ledger: &Ledger, targets: &[String]) -> Result<Vec<PromoteResult>> {
    let local_bin_dir = effective_home_dir().join(".local").join("bin");
    promote_targets_quiet_in_bin_dir(ledger, targets, &local_bin_dir)
}

#[allow(dead_code)]
pub(crate) fn promote_targets_quiet_in_bin_dir(
    ledger: &Ledger,
    targets: &[String],
    bin_dir: &Path,
) -> Result<Vec<PromoteResult>> {
    promote_targets_to_bin_dir_with_mode(ledger, targets, bin_dir, true)
}

pub fn handle_promote(
    ledger: &Ledger,
    cfg: &ZerosideConfig,
    targets: &[String],
    json: bool,
) -> Result<()> {
    let results = promote_targets(ledger, cfg, targets)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&results)?);
        return Ok(());
    }

    for res in &results {
        println!(
            "Promoted {} [{}] `{}` — pinned permanently and immune to GC.",
            short_id(&res.resource.id),
            res.resource.provider,
            res.resource.display_name
        );
        for bin in &res.graduated_binaries {
            match bin.status {
                GraduationStatus::Graduated => {
                    println!(
                        "  graduated `{}`: {} -> {}",
                        bin.bin_name,
                        bin.destination.display(),
                        bin.source.display()
                    );
                }
                GraduationStatus::AlreadyLinked => {
                    println!(
                        "  already linked `{}`: {} -> {}",
                        bin.bin_name,
                        bin.destination.display(),
                        bin.source.display()
                    );
                }
            }
        }
        for col in &res.collisions {
            println!(
                "  collision `{}`: {} ({}) — left existing destination untouched",
                col.bin_name,
                col.destination.display(),
                col.reason
            );
        }
    }

    Ok(())
}

#[cfg_attr(not(test), allow(dead_code))]
fn promote_targets_to_bin_dir(
    ledger: &Ledger,
    _cfg: &ZerosideConfig,
    targets: &[String],
    local_bin_dir: &Path,
) -> Result<Vec<PromoteResult>> {
    promote_targets_to_bin_dir_with_mode(ledger, targets, local_bin_dir, false)
}

fn promote_targets_to_bin_dir_with_mode(
    ledger: &Ledger,
    targets: &[String],
    local_bin_dir: &Path,
    quiet: bool,
) -> Result<Vec<PromoteResult>> {
    let mut results = Vec::new();
    let mut missing = Vec::new();
    let mut seen_ids = HashSet::new();

    for target in targets {
        match ledger.promote_resource(target)? {
            Some(rec) => {
                if !seen_ids.insert(rec.id.clone()) {
                    continue;
                }
                let result = promote_single_resource(ledger, rec, local_bin_dir, quiet)?;
                results.push(result);
            }
            None => missing.push(target.as_str()),
        }
    }

    if !quiet {
        for m in &missing {
            eprintln!("Warning: no tracked resource matching `{m}` found in ledger");
        }
    }
    if results.is_empty() && !missing.is_empty() {
        bail!("no matching resources found to promote");
    }

    Ok(results)
}

fn promote_single_resource(
    ledger: &Ledger,
    rec: ResourceRecord,
    local_bin_dir: &Path,
    quiet: bool,
) -> Result<PromoteResult> {
    let prefix_dirs = resolve_prefix_dirs(ledger, &rec)?;
    let candidates = discover_candidate_binaries(&rec, &prefix_dirs);

    let mut graduated_binaries = Vec::new();
    let mut collisions = Vec::new();

    for (bin_name, src_bin) in candidates {
        let dst_bin = local_bin_dir.join(&bin_name);
        match graduate_binary(&bin_name, &src_bin, &dst_bin, local_bin_dir)? {
            GraduateOutcome::Graduated(entry) => graduated_binaries.push(entry),
            GraduateOutcome::Collision(col) => {
                if !quiet {
                    eprintln!(
                        "Warning: graduation collision for `{}` at {}: {} (skipping)",
                        col.bin_name,
                        col.destination.display(),
                        col.reason
                    );
                }
                collisions.push(col);
            }
        }
    }

    let graduated_links: Vec<&GraduatedBinary> = graduated_binaries
        .iter()
        .filter(|b| b.status == GraduationStatus::Graduated)
        .collect();
    let primary_prefix = prefix_dirs.first();

    let receipt = CleanupReceipt {
        id: new_id(),
        resource_id: rec.id.clone(),
        action: CleanupAction::Promote,
        trash_path: None,
        undo_recipe: Some(serde_json::json!({
            "graduated_links": graduated_links,
            "collisions": collisions,
            "prefix_dir": primary_prefix,
        })),
        status: ReceiptStatus::Success,
        error_message: None,
        executed_at: now_unix_secs(),
    };
    ledger.record_receipt(&receipt)?;

    Ok(PromoteResult {
        resource: rec,
        graduated_binaries,
        collisions,
    })
}

fn resolve_prefix_dirs(ledger: &Ledger, rec: &ResourceRecord) -> Result<Vec<PathBuf>> {
    let entity = rec
        .rollback_recipe
        .get("entity")
        .and_then(|v| v.as_str())
        .unwrap_or("");

    if rec.provider == "temp" && entity != "session_prefix" {
        return Ok(Vec::new());
    }

    let mut dirs = Vec::new();
    let mut seen = HashSet::new();
    let mut push_dir = |p: PathBuf| {
        if p.is_dir() && seen.insert(p.clone()) {
            dirs.push(p);
        }
    };

    if let Some(p) = rec
        .rollback_recipe
        .get("prefix_dir")
        .and_then(|v| v.as_str())
        .map(PathBuf::from)
    {
        push_dir(p);
    }

    if entity == "session_prefix"
        && let Some(p) = rec
            .rollback_recipe
            .get("path")
            .and_then(|v| v.as_str())
            .map(PathBuf::from)
    {
        push_dir(p);
    }

    for p in ledger.find_prefix_dirs_for_resource(&rec.id)? {
        push_dir(p);
    }

    Ok(dirs)
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ProviderDirs {
    root_dir: Option<PathBuf>,
    bin_dir: PathBuf,
}

fn discover_candidate_binaries(
    rec: &ResourceRecord,
    prefix_dirs: &[PathBuf],
) -> Vec<(String, PathBuf)> {
    let entity = rec
        .rollback_recipe
        .get("entity")
        .and_then(|v| v.as_str())
        .unwrap_or("");

    if rec.provider == "temp" {
        if entity != "session_prefix" {
            return Vec::new();
        }
        return discover_session_prefix_binaries(prefix_dirs);
    }

    let pkg_name = rec
        .rollback_recipe
        .get("target")
        .and_then(|v| v.as_str())
        .unwrap_or(&rec.display_name);
    let pkg_short_name = pkg_name.rsplit('/').next().unwrap_or(pkg_name);

    let mut provider_dirs = Vec::new();
    let mut seen_dirs = HashSet::new();
    let recipe_env = rec.rollback_recipe.get("env").and_then(|v| v.as_object());

    for prefix in prefix_dirs {
        if let Some(dirs) = provider_dirs_for_prefix(&rec.provider, recipe_env, Some(prefix))
            && seen_dirs.insert(dirs.clone())
        {
            provider_dirs.push(dirs);
        }
    }
    if provider_dirs.is_empty()
        && let Some(dirs) = provider_dirs_for_prefix(&rec.provider, recipe_env, None)
        && seen_dirs.insert(dirs.clone())
    {
        provider_dirs.push(dirs);
    }

    let mut candidates = Vec::new();
    let mut seen_paths = HashSet::new();
    for dirs in &provider_dirs {
        for (name, path) in discover_in_provider_dir(&rec.provider, pkg_name, pkg_short_name, dirs)
        {
            if seen_paths.insert(path.clone()) {
                candidates.push((name, path));
            }
        }
    }
    candidates.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    candidates
}

fn discover_session_prefix_binaries(prefix_dirs: &[PathBuf]) -> Vec<(String, PathBuf)> {
    let mut out = Vec::new();
    let mut seen_paths = HashSet::new();

    for prefix in prefix_dirs {
        let subdirs = [
            prefix.join("npm").join("bin"),
            prefix.join("pnpm"),
            prefix.join("bun").join("bin"),
            prefix.join("cargo").join("bin"),
            prefix.join("bin"),
        ];
        for dir in subdirs {
            for (name, path) in list_verified_executables(&dir) {
                if seen_paths.insert(path.clone()) {
                    out.push((name, path));
                }
            }
        }
    }

    out.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    out
}

fn provider_dirs_for_prefix(
    provider: &str,
    recipe_env: Option<&serde_json::Map<String, Value>>,
    prefix: Option<&Path>,
) -> Option<ProviderDirs> {
    let env_path = |key: &str| -> Option<PathBuf> {
        recipe_env
            .and_then(|m| m.get(key))
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
    };

    match provider {
        "npm-global" => {
            let root = prefix
                .map(|p| p.join("npm"))
                .or_else(|| env_path("NPM_CONFIG_PREFIX"))?;
            let bin_dir = root.join("bin");
            Some(ProviderDirs {
                root_dir: Some(root),
                bin_dir,
            })
        }
        "pnpm-global" => {
            let root = prefix
                .map(|p| p.join("pnpm"))
                .or_else(|| env_path("PNPM_HOME"))?;
            Some(ProviderDirs {
                bin_dir: root.clone(),
                root_dir: Some(root),
            })
        }
        "bun-global" => {
            let root = prefix
                .map(|p| p.join("bun"))
                .or_else(|| env_path("BUN_INSTALL"))?;
            let bin_dir = root.join("bin");
            Some(ProviderDirs {
                root_dir: Some(root),
                bin_dir,
            })
        }
        "cargo-install" => {
            let root = prefix
                .map(|p| p.join("cargo"))
                .or_else(|| env_path("CARGO_INSTALL_ROOT"))?;
            let bin_dir = root.join("bin");
            Some(ProviderDirs {
                root_dir: Some(root),
                bin_dir,
            })
        }
        "uv-tool" => {
            let bin_dir = prefix
                .map(|p| p.join("bin"))
                .or_else(|| env_path("UV_TOOL_BIN_DIR"))?;
            Some(ProviderDirs {
                root_dir: None,
                bin_dir,
            })
        }
        "pipx" => {
            let bin_dir = prefix
                .map(|p| p.join("bin"))
                .or_else(|| env_path("PIPX_BIN_DIR"))?;
            Some(ProviderDirs {
                root_dir: None,
                bin_dir,
            })
        }
        "go-install" => {
            let bin_dir = prefix
                .map(|p| p.join("bin"))
                .or_else(|| env_path("GOBIN"))?;
            Some(ProviderDirs {
                root_dir: None,
                bin_dir,
            })
        }
        _ => None,
    }
}

fn discover_in_provider_dir(
    provider: &str,
    pkg_name: &str,
    pkg_short_name: &str,
    dirs: &ProviderDirs,
) -> Vec<(String, PathBuf)> {
    if !dirs.bin_dir.is_dir() {
        return Vec::new();
    }

    let (metadata_found, meta_bins) =
        lookup_provider_metadata_bins(provider, pkg_name, pkg_short_name, dirs);

    if !meta_bins.is_empty() {
        return meta_bins;
    }

    let exact_path = dirs.bin_dir.join(pkg_short_name);
    if is_verified_executable(&exact_path) {
        return vec![(pkg_short_name.to_string(), exact_path)];
    }

    if !metadata_found {
        let all_execs = list_verified_executables(&dirs.bin_dir);
        if all_execs.len() == 1 {
            return all_execs;
        }
    }

    Vec::new()
}

fn lookup_provider_metadata_bins(
    provider: &str,
    pkg_name: &str,
    pkg_short_name: &str,
    dirs: &ProviderDirs,
) -> (bool, Vec<(String, PathBuf)>) {
    let Some(ref root_dir) = dirs.root_dir else {
        return (false, Vec::new());
    };

    match provider {
        "npm-global" | "pnpm-global" | "bun-global" => {
            let Some(pkg_json_path) = find_node_package_json(provider, root_dir, pkg_name) else {
                return (false, Vec::new());
            };
            let Ok(raw) = fs::read_to_string(&pkg_json_path) else {
                return (false, Vec::new());
            };
            let Ok(json) = serde_json::from_str::<Value>(&raw) else {
                return (false, Vec::new());
            };

            let mut bin_names = Vec::new();
            match json.get("bin") {
                Some(Value::String(_)) => {
                    bin_names.push(pkg_short_name.to_string());
                }
                Some(Value::Object(map)) => {
                    for key in map.keys() {
                        if let Some(file_name) = Path::new(key).file_name().and_then(|s| s.to_str())
                        {
                            bin_names.push(file_name.to_string());
                        }
                    }
                }
                _ => {}
            }

            let resolved = resolve_bin_names(&dirs.bin_dir, &bin_names);
            (true, resolved)
        }
        "cargo-install" => {
            let crates2_path = root_dir.join(".crates2.json");
            let Ok(raw) = fs::read_to_string(&crates2_path) else {
                return (false, Vec::new());
            };
            let Ok(json) = serde_json::from_str::<Value>(&raw) else {
                return (false, Vec::new());
            };
            let Some(installs) = json.get("installs").and_then(|v| v.as_object()) else {
                return (false, Vec::new());
            };

            let prefix_match = format!("{pkg_name} ");
            let mut bin_names = Vec::new();
            for (key, meta) in installs {
                if (key == pkg_name || key.starts_with(&prefix_match))
                    && let Some(bins) = meta.get("bins").and_then(|v| v.as_array())
                {
                    for item in bins {
                        if let Some(name) = item
                            .as_str()
                            .and_then(|s| Path::new(s).file_name())
                            .and_then(|s| s.to_str())
                        {
                            bin_names.push(name.to_string());
                        }
                    }
                }
            }

            let resolved = resolve_bin_names(&dirs.bin_dir, &bin_names);
            (true, resolved)
        }
        _ => (false, Vec::new()),
    }
}

fn find_node_package_json(provider: &str, root_dir: &Path, pkg_name: &str) -> Option<PathBuf> {
    let mut candidates = Vec::new();
    match provider {
        "npm-global" => {
            candidates.push(
                root_dir
                    .join("lib")
                    .join("node_modules")
                    .join(pkg_name)
                    .join("package.json"),
            );
            candidates.push(
                root_dir
                    .join("node_modules")
                    .join(pkg_name)
                    .join("package.json"),
            );
        }
        "pnpm-global" => {
            let global_dir = root_dir.join("global");
            if let Ok(entries) = fs::read_dir(&global_dir) {
                for entry in entries.flatten() {
                    candidates.push(
                        entry
                            .path()
                            .join("node_modules")
                            .join(pkg_name)
                            .join("package.json"),
                    );
                }
            }
            candidates.push(
                root_dir
                    .join("node_modules")
                    .join(pkg_name)
                    .join("package.json"),
            );
        }
        "bun-global" => {
            candidates.push(
                root_dir
                    .join("install")
                    .join("global")
                    .join("node_modules")
                    .join(pkg_name)
                    .join("package.json"),
            );
            candidates.push(
                root_dir
                    .join("node_modules")
                    .join(pkg_name)
                    .join("package.json"),
            );
        }
        _ => {}
    }

    candidates.into_iter().find(|p| p.is_file())
}

fn resolve_bin_names(bin_dir: &Path, names: &[String]) -> Vec<(String, PathBuf)> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for name in names {
        if !seen.insert(name.clone()) {
            continue;
        }
        let candidate = bin_dir.join(name);
        if is_verified_executable(&candidate) {
            out.push((name.clone(), candidate));
        }
    }
    out
}

fn list_verified_executables(dir: &Path) -> Vec<(String, PathBuf)> {
    if !dir.is_dir() {
        return Vec::new();
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if is_verified_executable(&path) {
            let name = entry.file_name().to_string_lossy().into_owned();
            out.push((name, path));
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

fn is_verified_executable(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        (meta.permissions().mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

enum GraduateOutcome {
    Graduated(GraduatedBinary),
    Collision(GraduationCollision),
}

fn graduate_binary(
    bin_name: &str,
    src_bin: &Path,
    dst_bin: &Path,
    local_bin_dir: &Path,
) -> Result<GraduateOutcome> {
    match fs::symlink_metadata(dst_bin) {
        Err(err) if err.kind() == ErrorKind::NotFound => {
            fs::create_dir_all(local_bin_dir).with_context(|| {
                format!(
                    "failed to create local bin dir `{}`",
                    local_bin_dir.display()
                )
            })?;
            create_binary_symlink(src_bin, dst_bin)?;
            Ok(GraduateOutcome::Graduated(GraduatedBinary {
                bin_name: bin_name.to_string(),
                source: src_bin.to_path_buf(),
                destination: dst_bin.to_path_buf(),
                status: GraduationStatus::Graduated,
            }))
        }
        Ok(meta) => {
            if meta.file_type().is_symlink() && symlink_points_to(dst_bin, src_bin) {
                Ok(GraduateOutcome::Graduated(GraduatedBinary {
                    bin_name: bin_name.to_string(),
                    source: src_bin.to_path_buf(),
                    destination: dst_bin.to_path_buf(),
                    status: GraduationStatus::AlreadyLinked,
                }))
            } else {
                Ok(GraduateOutcome::Collision(GraduationCollision {
                    bin_name: bin_name.to_string(),
                    source: src_bin.to_path_buf(),
                    destination: dst_bin.to_path_buf(),
                    reason: "destination already exists".to_string(),
                }))
            }
        }
        Err(err) => Ok(GraduateOutcome::Collision(GraduationCollision {
            bin_name: bin_name.to_string(),
            source: src_bin.to_path_buf(),
            destination: dst_bin.to_path_buf(),
            reason: err.to_string(),
        })),
    }
}

fn symlink_points_to(link_path: &Path, expected_src: &Path) -> bool {
    let Ok(raw_target) = fs::read_link(link_path) else {
        return false;
    };
    let resolved_target = if raw_target.is_absolute() {
        raw_target
    } else if let Some(parent) = link_path.parent() {
        parent.join(raw_target)
    } else {
        raw_target
    };
    if resolved_target == expected_src {
        return true;
    }
    match (
        fs::canonicalize(&resolved_target),
        fs::canonicalize(expected_src),
    ) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

fn create_binary_symlink(src: &Path, dst: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(src, dst).with_context(|| {
            format!(
                "failed to symlink `{}` -> `{}`",
                dst.display(),
                src.display()
            )
        })?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = (src, dst);
        bail!("binary graduation symlinks are only supported on Unix platforms");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;
    use zeroside_core::{
        Attribution, Confidence, GcRoot, OwnershipEdge, ResourceKind, ResourceState, RiskLevel,
        RootKind, RootStatus,
    };

    #[cfg(unix)]
    fn make_executable(path: &Path, content: &str) {
        use std::os::unix::fs::PermissionsExt;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, content).unwrap();
        let mut perms = fs::metadata(path).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(path, perms).unwrap();
    }

    #[cfg(unix)]
    fn make_non_executable(path: &Path, content: &str) {
        use std::os::unix::fs::PermissionsExt;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, content).unwrap();
        let mut perms = fs::metadata(path).unwrap().permissions();
        perms.set_mode(0o644);
        fs::set_permissions(path, perms).unwrap();
    }

    #[cfg(unix)]
    fn insert_pkg_resource(
        ledger: &Ledger,
        provider: &str,
        pkg: &str,
        prefix_dir: Option<&Path>,
    ) -> String {
        let now = now_unix_secs();
        let id = new_id();
        let recipe = match prefix_dir {
            Some(pfx) => serde_json::json!({
                "provider": provider,
                "target": pkg,
                "prefix_dir": pfx,
            }),
            None => serde_json::json!({
                "provider": provider,
                "target": pkg,
            }),
        };
        ledger
            .upsert_resource(&ResourceRecord {
                id: id.clone(),
                provider: provider.into(),
                kind: ResourceKind::GlobalPackage,
                target_key: format!("{provider}:{pkg}"),
                display_name: pkg.into(),
                trigger_cmd: None,
                confidence: Confidence::Exact,
                risk_level: RiskLevel::Low,
                state: ResourceState::Active,
                memory_bytes: 0,
                disk_bytes: 0,
                rollback_recipe: recipe,
                created_at: now,
                updated_at: now,
            })
            .unwrap()
    }

    #[cfg(unix)]
    #[test]
    fn promote_npm_uses_package_json_and_prevents_multi_package_leak() {
        let tmp = TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        let ledger = Ledger::open(&state_dir.join("ledger.db")).unwrap();
        let cfg = ZerosideConfig::resolve(Some(state_dir)).unwrap();

        let prefix = tmp.path().join("prefix");
        let local_bin = tmp.path().join("local_bin");

        let pkg_json_dir = prefix
            .join("npm")
            .join("lib")
            .join("node_modules")
            .join("@acme")
            .join("toolkit");
        fs::create_dir_all(&pkg_json_dir).unwrap();
        fs::write(
            pkg_json_dir.join("package.json"),
            r#"{"name":"@acme/toolkit","bin":{"acme-cli":"./cli.js","acme-fmt":"./fmt.js"}}"#,
        )
        .unwrap();

        let npm_bin = prefix.join("npm").join("bin");
        make_executable(&npm_bin.join("acme-cli"), "#!/bin/sh\n");
        make_executable(&npm_bin.join("acme-fmt"), "#!/bin/sh\n");
        // Another package's binary in the same prefix must NOT be graduated.
        make_executable(&npm_bin.join("unrelated-pkg"), "#!/bin/sh\n");

        let res_id = insert_pkg_resource(&ledger, "npm-global", "@acme/toolkit", Some(&prefix));

        let results =
            promote_targets_to_bin_dir(&ledger, &cfg, std::slice::from_ref(&res_id), &local_bin)
                .unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].resource.state, ResourceState::Promoted);
        assert_eq!(results[0].graduated_binaries.len(), 2);
        assert!(results[0].collisions.is_empty());

        assert_eq!(
            fs::read_link(local_bin.join("acme-cli")).unwrap(),
            npm_bin.join("acme-cli")
        );
        assert_eq!(
            fs::read_link(local_bin.join("acme-fmt")).unwrap(),
            npm_bin.join("acme-fmt")
        );
        assert!(fs::symlink_metadata(local_bin.join("unrelated-pkg")).is_err());

        // Idempotent re-promote reports AlreadyLinked without errors or collisions.
        let results2 =
            promote_targets_to_bin_dir(&ledger, &cfg, std::slice::from_ref(&res_id), &local_bin)
                .unwrap();
        assert!(
            results2[0]
                .graduated_binaries
                .iter()
                .all(|b| b.status == GraduationStatus::AlreadyLinked)
        );
        assert!(results2[0].collisions.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn promote_cargo_uses_crates2_json_and_skips_non_executable_or_broken_links() {
        let tmp = TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        let ledger = Ledger::open(&state_dir.join("ledger.db")).unwrap();
        let cfg = ZerosideConfig::resolve(Some(state_dir)).unwrap();

        let prefix = tmp.path().join("prefix");
        let local_bin = tmp.path().join("local_bin");
        let cargo_root = prefix.join("cargo");
        let cargo_bin = cargo_root.join("bin");
        fs::create_dir_all(&cargo_bin).unwrap();

        fs::write(
            cargo_root.join(".crates2.json"),
            r#"{"installs":{"ripgrep 14.1.0 (registry+https://github.com/rust-lang/crates.io-index)":{"bins":["rg","rg-broken","rg-noexec"]}}}"#,
        )
        .unwrap();

        make_executable(&cargo_bin.join("rg"), "#!/bin/sh\n");
        make_non_executable(&cargo_bin.join("rg-noexec"), "not executable");
        std::os::unix::fs::symlink(
            tmp.path().join("missing-target"),
            cargo_bin.join("rg-broken"),
        )
        .unwrap();
        make_executable(&cargo_bin.join("fd"), "#!/bin/sh\n");

        // Omit prefix_dir from rollback_recipe to also exercise find_prefix_dirs_for_resource!
        let res_id = insert_pkg_resource(&ledger, "cargo-install", "ripgrep", None);
        let now = now_unix_secs();
        ledger
            .upsert_root(&GcRoot {
                id: "sess-cargo".into(),
                kind: RootKind::Session,
                agent_type: Some("codex".into()),
                root_pid: None,
                repo_root: None,
                worktree_path: None,
                prefix_dir: Some(prefix.clone()),
                status: RootStatus::Ended,
                created_at: now,
                last_seen_at: now,
                ended_at: Some(now),
            })
            .unwrap();
        ledger
            .add_edge(&OwnershipEdge {
                root_id: "sess-cargo".into(),
                resource_id: res_id.clone(),
                attribution: Attribution::Prefix,
                created_at: now,
            })
            .unwrap();

        let results = promote_targets_to_bin_dir(&ledger, &cfg, &[res_id], &local_bin).unwrap();
        assert_eq!(results[0].graduated_binaries.len(), 1);
        assert_eq!(results[0].graduated_binaries[0].bin_name, "rg");
        assert!(fs::symlink_metadata(local_bin.join("rg")).is_ok());
        assert!(fs::symlink_metadata(local_bin.join("rg-noexec")).is_err());
        assert!(fs::symlink_metadata(local_bin.join("rg-broken")).is_err());
        assert!(fs::symlink_metadata(local_bin.join("fd")).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn promote_collision_protection_never_overwrites_existing_files_or_broken_links() {
        let tmp = TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        let ledger = Ledger::open(&state_dir.join("ledger.db")).unwrap();
        let cfg = ZerosideConfig::resolve(Some(state_dir)).unwrap();

        let prefix = tmp.path().join("prefix");
        let local_bin = tmp.path().join("local_bin");
        fs::create_dir_all(&local_bin).unwrap();

        let bin_dir = prefix.join("bin");
        make_executable(&bin_dir.join("mytool"), "#!/bin/sh\necho new\n");
        make_executable(&bin_dir.join("broken-coll"), "#!/bin/sh\necho new\n");

        // Pre-existing regular file and pre-existing broken symlink at destination.
        fs::write(local_bin.join("mytool"), "user original content").unwrap();
        std::os::unix::fs::symlink(
            tmp.path().join("nonexistent-bin"),
            local_bin.join("broken-coll"),
        )
        .unwrap();

        let now = now_unix_secs();
        let res_id = new_id();
        ledger
            .upsert_resource(&ResourceRecord {
                id: res_id.clone(),
                provider: "temp".into(),
                kind: ResourceKind::FsEntry,
                target_key: prefix.to_string_lossy().into_owned(),
                display_name: "session:sess-1/prefix".into(),
                trigger_cmd: None,
                confidence: Confidence::High,
                risk_level: RiskLevel::Low,
                state: ResourceState::Active,
                memory_bytes: 0,
                disk_bytes: 0,
                rollback_recipe: serde_json::json!({
                    "entity": "session_prefix",
                    "path": prefix,
                    "session_id": "sess-1",
                }),
                created_at: now,
                updated_at: now,
            })
            .unwrap();

        let results =
            promote_targets_to_bin_dir(&ledger, &cfg, std::slice::from_ref(&res_id), &local_bin)
                .unwrap();
        assert!(results[0].graduated_binaries.is_empty());
        assert_eq!(results[0].collisions.len(), 2);
        assert_eq!(
            fs::read_to_string(local_bin.join("mytool")).unwrap(),
            "user original content"
        );
        assert!(fs::symlink_metadata(local_bin.join("broken-coll")).is_ok());

        let receipts = ledger.list_recent_receipts(10).unwrap();
        assert_eq!(receipts.len(), 1);
        assert_eq!(receipts[0].action, CleanupAction::Promote);
        assert_eq!(receipts[0].resource_id, res_id);
        assert_eq!(receipts[0].status, ReceiptStatus::Success);
    }

    #[cfg(unix)]
    #[test]
    fn promote_fallback_graduates_only_single_executable_when_no_metadata_exists() {
        let tmp = TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        let ledger = Ledger::open(&state_dir.join("ledger.db")).unwrap();
        let cfg = ZerosideConfig::resolve(Some(state_dir)).unwrap();

        // 1. Single binary in go-install bin dir -> graduated via fallback.
        let pfx_single = tmp.path().join("pfx-single");
        let local_bin_1 = tmp.path().join("local_bin_1");
        make_executable(&pfx_single.join("bin").join("aliased-bin"), "#!/bin/sh\n");
        let res_single = insert_pkg_resource(
            &ledger,
            "go-install",
            "github.com/org/tool",
            Some(&pfx_single),
        );
        let r1 = promote_targets_to_bin_dir(&ledger, &cfg, &[res_single], &local_bin_1).unwrap();
        assert_eq!(r1[0].graduated_binaries.len(), 1);
        assert_eq!(r1[0].graduated_binaries[0].bin_name, "aliased-bin");

        // 2. Multiple binaries in go-install bin dir without exact match -> skipped safely.
        let pfx_multi = tmp.path().join("pfx-multi");
        let local_bin_2 = tmp.path().join("local_bin_2");
        make_executable(&pfx_multi.join("bin").join("tool-a"), "#!/bin/sh\n");
        make_executable(&pfx_multi.join("bin").join("tool-b"), "#!/bin/sh\n");
        let res_multi = insert_pkg_resource(
            &ledger,
            "go-install",
            "github.com/org/other",
            Some(&pfx_multi),
        );
        let r2 = promote_targets_to_bin_dir(&ledger, &cfg, &[res_multi], &local_bin_2).unwrap();
        assert!(r2[0].graduated_binaries.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn promote_quiet_mode_graduated_and_collision_returns_structured_results() {
        let tmp = TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        let ledger = Ledger::open(&state_dir.join("ledger.db")).unwrap();

        let prefix = tmp.path().join("prefix");
        let local_bin = tmp.path().join("local_bin");
        fs::create_dir_all(&local_bin).unwrap();
        make_executable(&prefix.join("bin").join("goodbin"), "#!/bin/sh\n");
        make_executable(&prefix.join("bin").join("collbin"), "#!/bin/sh\n");
        fs::write(local_bin.join("collbin"), "existing").unwrap();

        let now = now_unix_secs();
        let res_id = new_id();
        ledger
            .upsert_resource(&ResourceRecord {
                id: res_id.clone(),
                provider: "temp".into(),
                kind: ResourceKind::FsEntry,
                target_key: prefix.to_string_lossy().into_owned(),
                display_name: "session:sess-q/prefix".into(),
                trigger_cmd: None,
                confidence: Confidence::High,
                risk_level: RiskLevel::Low,
                state: ResourceState::Active,
                memory_bytes: 0,
                disk_bytes: 0,
                rollback_recipe: serde_json::json!({
                    "entity": "session_prefix",
                    "path": prefix,
                    "session_id": "sess-q",
                }),
                created_at: now,
                updated_at: now,
            })
            .unwrap();

        let results = promote_targets_to_bin_dir_with_mode(
            &ledger,
            &[res_id.clone(), "nonexistent-id".into()],
            &local_bin,
            true,
        )
        .unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].graduated_binaries.len(), 1);
        assert_eq!(results[0].graduated_binaries[0].bin_name, "goodbin");
        assert_eq!(results[0].collisions.len(), 1);
        assert_eq!(results[0].collisions[0].bin_name, "collbin");
        assert_eq!(
            ledger.get_resource(&res_id).unwrap().unwrap().state,
            ResourceState::Promoted
        );
    }
}
