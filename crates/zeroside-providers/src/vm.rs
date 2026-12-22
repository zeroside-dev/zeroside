use crate::{CleanupContext, ResourceProvider, ScanContext, Snapshot};
use anyhow::Result;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::process::Command;
use zeroside_ast::CommandIntent;
use zeroside_core::{
    Attribution, CleanupAction, CleanupMode, CleanupReceipt, Confidence, DiscoveredResource,
    INTERNAL_ENV_KEY, ReceiptStatus, ResourceKind, ResourceRecord, RiskLevel, Scope, new_id,
    now_unix_secs,
};

const PROBE_TIMEOUT: Duration = Duration::from_secs(5);
const STOP_TIMEOUT: Duration = Duration::from_secs(30);

/// Provider for local virtual machine runtimes (`limactl`, `colima`, `orbctl` / `orb`).
pub struct VmProvider {
    /// Optional binary directory override (used in isolated unit tests without mutating `PATH`).
    bin_dir: Option<PathBuf>,
}

impl VmProvider {
    pub fn new() -> Self {
        Self { bin_dir: None }
    }

    pub fn with_bin_dir(dir: PathBuf) -> Self {
        Self { bin_dir: Some(dir) }
    }

    fn resolve_bin(&self, name: &str) -> PathBuf {
        if let Some(ref dir) = self.bin_dir {
            dir.join(name)
        } else {
            PathBuf::from(name)
        }
    }

    async fn probe_all_running(&self) -> Vec<ProbedVm> {
        let mut vms = Vec::new();
        vms.extend(self.probe_lima().await);
        vms.extend(self.probe_colima().await);
        vms.extend(self.probe_orbstack().await);
        vms
    }

    async fn probe_lima(&self) -> Vec<ProbedVm> {
        let bin = self.resolve_bin("limactl");
        let Ok(out) = run_probe_cmd(&bin, &["list", "--json"]).await else {
            return Vec::new();
        };
        parse_lima_json(&out)
    }

    async fn probe_colima(&self) -> Vec<ProbedVm> {
        let bin = self.resolve_bin("colima");
        let Ok(out) = run_probe_cmd(&bin, &["list", "--json"]).await else {
            return Vec::new();
        };
        parse_colima_json(&out)
    }

    async fn probe_orbstack(&self) -> Vec<ProbedVm> {
        let orbctl = self.resolve_bin("orbctl");
        match run_probe_cmd(&orbctl, &["list", "-f", "json"]).await {
            Ok(out) => parse_orbstack_json(&out, false),
            Err(ProbeError::NotFound) => {
                let orb = self.resolve_bin("orb");
                match run_probe_cmd(&orb, &["list", "-f", "json"]).await {
                    Ok(out) => parse_orbstack_json(&out, true),
                    Err(_) => Vec::new(),
                }
            }
            Err(_) => Vec::new(),
        }
    }
}

impl Default for VmProvider {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct ProbedVm {
    runtime: String,
    name: String,
    status: String,
    memory_bytes: u64,
    disk_bytes: u64,
    #[serde(default)]
    use_orb_fallback: bool,
}

enum ProbeError {
    NotFound,
    Other,
}

async fn run_probe_cmd(bin: &Path, args: &[&str]) -> std::result::Result<String, ProbeError> {
    let mut cmd = Command::new(bin);
    cmd.args(args).env(INTERNAL_ENV_KEY, "1").kill_on_drop(true);

    let child_fut = cmd.output();
    match tokio::time::timeout(PROBE_TIMEOUT, child_fut).await {
        Ok(Ok(out)) if out.status.success() => {
            Ok(String::from_utf8_lossy(&out.stdout).into_owned())
        }
        Ok(Err(err)) if err.kind() == ErrorKind::NotFound => Err(ProbeError::NotFound),
        Ok(Ok(out)) => {
            tracing::debug!(
                bin = %bin.display(),
                code = ?out.status.code(),
                "vm probe command exited non-zero"
            );
            Err(ProbeError::Other)
        }
        Ok(Err(err)) => {
            tracing::debug!(bin = %bin.display(), error = %err, "vm probe command failed");
            Err(ProbeError::Other)
        }
        Err(_) => {
            tracing::warn!(bin = %bin.display(), "vm probe command timed out after 5s");
            Err(ProbeError::Other)
        }
    }
}

async fn run_stop_cmd(bin: &Path, args: &[&str]) -> std::result::Result<(), (ErrorKind, String)> {
    let mut cmd = Command::new(bin);
    cmd.args(args).env(INTERNAL_ENV_KEY, "1").kill_on_drop(true);

    match tokio::time::timeout(STOP_TIMEOUT, cmd.output()).await {
        Ok(Ok(out)) if out.status.success() => Ok(()),
        Ok(Ok(out)) => {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
            let msg = if !stderr.is_empty() {
                stderr
            } else if !stdout.is_empty() {
                stdout
            } else {
                format!("command exited with status {}", out.status)
            };
            Err((ErrorKind::Other, msg))
        }
        Ok(Err(err)) => Err((err.kind(), err.to_string())),
        Err(_) => Err((
            ErrorKind::TimedOut,
            "vm stop command timed out after 30s".into(),
        )),
    }
}

#[async_trait]
impl ResourceProvider for VmProvider {
    fn id(&self) -> &'static str {
        "vm"
    }

    async fn scan_orphans(&self, _ctx: &ScanContext) -> Result<Vec<DiscoveredResource>> {
        let vms = self.probe_all_running().await;
        Ok(vms
            .into_iter()
            .map(|vm| vm_to_resource(vm, Confidence::Heuristic, Attribution::Heuristic, None))
            .collect())
    }

    async fn snapshot(&self, scope: &Scope, intent: &CommandIntent) -> Result<Option<Snapshot>> {
        if !matches!(intent, CommandIntent::SimulatorOp) {
            return Ok(None);
        }
        let vms = self.probe_all_running().await;
        Ok(Some(Snapshot {
            provider: self.id().into(),
            captured_at: now_unix_secs(),
            scope: scope.clone(),
            payload: serde_json::json!({ "vms": vms }),
        }))
    }

    async fn diff(&self, before: &Snapshot, after: &Snapshot) -> Result<Vec<DiscoveredResource>> {
        let before_vms: Vec<ProbedVm> = before
            .payload
            .get("vms")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default();
        let after_vms: Vec<ProbedVm> = after
            .payload
            .get("vms")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default();

        let before_keys: HashSet<(String, String)> = before_vms
            .into_iter()
            .map(|v| (v.runtime, v.name))
            .collect();

        let session_id = if after.scope.session_id.is_empty() {
            None
        } else {
            Some(after.scope.session_id.clone())
        };

        let mut discovered = Vec::new();
        for vm in after_vms {
            if !before_keys.contains(&(vm.runtime.clone(), vm.name.clone())) {
                discovered.push(vm_to_resource(
                    vm,
                    Confidence::High,
                    Attribution::HookDiff,
                    session_id.clone(),
                ));
            }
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
                action: CleanupAction::VmStop,
                trash_path: None,
                undo_recipe: None,
                status: ReceiptStatus::DryRun,
                error_message: None,
                executed_at: now_unix_secs(),
            });
        }

        let runtime = res
            .rollback_recipe
            .get("runtime")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown");
        let name = res
            .rollback_recipe
            .get("name")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow::anyhow!("vm rollback_recipe missing `name`"))?;

        let result = match runtime {
            "lima" => {
                let bin = self.resolve_bin("limactl");
                run_stop_cmd(&bin, &["stop", name]).await
            }
            "colima" => {
                let bin = self.resolve_bin("colima");
                if name == "default" || name.is_empty() {
                    run_stop_cmd(&bin, &["stop"]).await
                } else {
                    run_stop_cmd(&bin, &["stop", "--profile", name]).await
                }
            }
            "orbstack" => {
                let prefer_orb =
                    res.rollback_recipe.get("orb_bin").and_then(|v| v.as_str()) == Some("orb");
                if prefer_orb {
                    let orb = self.resolve_bin("orb");
                    run_stop_cmd(&orb, &["stop", name]).await
                } else {
                    let orbctl = self.resolve_bin("orbctl");
                    match run_stop_cmd(&orbctl, &["stop", name]).await {
                        Err((ErrorKind::NotFound, _)) => {
                            let orb = self.resolve_bin("orb");
                            run_stop_cmd(&orb, &["stop", name]).await
                        }
                        other => other,
                    }
                }
            }
            other => Err((
                ErrorKind::InvalidInput,
                format!("unsupported vm runtime `{other}`"),
            )),
        };

        let (status, error_message) = match result {
            Ok(()) => (ReceiptStatus::Success, None),
            Err((_, msg)) => (ReceiptStatus::Failed, Some(msg)),
        };

        Ok(CleanupReceipt {
            id: receipt_id,
            resource_id: res.id.clone(),
            action: CleanupAction::VmStop,
            trash_path: None,
            undo_recipe: None,
            status,
            error_message,
            executed_at: now_unix_secs(),
        })
    }
}

fn vm_to_resource(
    vm: ProbedVm,
    confidence: Confidence,
    attribution: Attribution,
    session_id: Option<String>,
) -> DiscoveredResource {
    let orb_bin = if vm.use_orb_fallback { "orb" } else { "orbctl" };
    DiscoveredResource {
        provider: "vm".into(),
        kind: ResourceKind::Vm,
        target_key: format!("{}:{}", vm.runtime, vm.name),
        display_name: format!("{} ({})", vm.name, vm.runtime),
        trigger_cmd: None,
        confidence,
        risk_level: RiskLevel::Medium,
        attribution,
        session_id,
        memory_bytes: vm.memory_bytes,
        disk_bytes: vm.disk_bytes,
        reason: format!("running {} VM instance `{}`", vm.runtime, vm.name),
        rollback_recipe: serde_json::json!({
            "runtime": vm.runtime,
            "name": vm.name,
            "status": vm.status,
            "orb_bin": orb_bin,
        }),
    }
}

fn parse_json_objects(raw: &str) -> Vec<serde_json::Value> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) {
        return match val {
            serde_json::Value::Array(arr) => arr,
            serde_json::Value::Object(_) => vec![val],
            _ => Vec::new(),
        };
    }
    let mut items = Vec::new();
    for line in trimmed.lines() {
        let l = line.trim();
        if l.is_empty() {
            continue;
        }
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(l) {
            match val {
                serde_json::Value::Object(_) => items.push(val),
                serde_json::Value::Array(arr) => items.extend(arr),
                _ => {}
            }
        }
    }
    items
}

fn extract_status(val: &serde_json::Value) -> String {
    val.get("status")
        .or_else(|| val.get("state"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string()
}

fn is_running_status(status: &str) -> bool {
    status.eq_ignore_ascii_case("running")
}

fn parse_lima_json(raw: &str) -> Vec<ProbedVm> {
    parse_json_objects(raw)
        .into_iter()
        .filter_map(|val| {
            let name = val.get("name").and_then(|v| v.as_str())?.to_string();
            let status = extract_status(&val);
            if !is_running_status(&status) {
                return None;
            }
            let memory_bytes = val.get("memory").and_then(|v| v.as_u64()).unwrap_or(0);
            let disk_bytes = val.get("disk").and_then(|v| v.as_u64()).unwrap_or(0);
            Some(ProbedVm {
                runtime: "lima".into(),
                name,
                status,
                memory_bytes,
                disk_bytes,
                use_orb_fallback: false,
            })
        })
        .collect()
}

fn parse_colima_json(raw: &str) -> Vec<ProbedVm> {
    parse_json_objects(raw)
        .into_iter()
        .filter_map(|val| {
            let name = val
                .get("name")
                .or_else(|| val.get("profile"))
                .and_then(|v| v.as_str())
                .unwrap_or("default")
                .to_string();
            let status = extract_status(&val);
            if !is_running_status(&status) {
                return None;
            }
            let memory_bytes = val.get("memory").and_then(|v| v.as_u64()).unwrap_or(0);
            let disk_bytes = val.get("disk").and_then(|v| v.as_u64()).unwrap_or(0);
            Some(ProbedVm {
                runtime: "colima".into(),
                name,
                status,
                memory_bytes,
                disk_bytes,
                use_orb_fallback: false,
            })
        })
        .collect()
}

fn parse_orbstack_json(raw: &str, use_orb_fallback: bool) -> Vec<ProbedVm> {
    parse_json_objects(raw)
        .into_iter()
        .filter_map(|val| {
            let name = val.get("name").and_then(|v| v.as_str())?.to_string();
            let status = extract_status(&val);
            if !is_running_status(&status) {
                return None;
            }
            let memory_bytes = val.get("memory").and_then(|v| v.as_u64()).unwrap_or(0);
            let disk_bytes = val.get("disk").and_then(|v| v.as_u64()).unwrap_or(0);
            Some(ProbedVm {
                runtime: "orbstack".into(),
                name,
                status,
                memory_bytes,
                disk_bytes,
                use_orb_fallback,
            })
        })
        .collect()
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use tempfile::TempDir;

    fn write_shim(dir: &Path, name: &str, script: &str) {
        let path = dir.join(name);
        std::fs::write(&path, script).unwrap();
        let mut perms = std::fs::metadata(&path).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&path, perms).unwrap();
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
    fn parses_json_array_and_ndjson_outputs() {
        let lima_ndjson = r#"
{"name":"default","status":"Running","memory":4294967296,"disk":107374182400}
{"name":"stopped-vm","status":"Stopped","memory":2147483648,"disk":53687091200}
"#;
        let lima = parse_lima_json(lima_ndjson);
        assert_eq!(lima.len(), 1);
        assert_eq!(lima[0].name, "default");
        assert_eq!(lima[0].memory_bytes, 4_294_967_296);

        let orb_array = r#"[
            {"name":"ubuntu","state":"running","memory":1073741824},
            {"name":"debian","state":"stopped","memory":1073741824}
        ]"#;
        let orb = parse_orbstack_json(orb_array, false);
        assert_eq!(orb.len(), 1);
        assert_eq!(orb[0].name, "ubuntu");
        assert_eq!(orb[0].runtime, "orbstack");
    }

    #[tokio::test]
    async fn probes_and_stops_vms_with_mock_cli_shims() {
        let tmp = TempDir::new().unwrap();
        let bin_dir = tmp.path().join("bin");
        std::fs::create_dir_all(&bin_dir).unwrap();
        let stop_log = tmp.path().join("stops.log");
        let lima_state = tmp.path().join("lima.state");
        std::fs::write(&lima_state, "Running").unwrap();

        write_shim(
            &bin_dir,
            "limactl",
            &format!(
                "#!/bin/sh\nif [ \"$1\" = \"list\" ]; then\n  status=$(cat \"{}\")\n  echo '{{\"name\":\"agent-lima\",\"status\":\"'\"$status\"'\",\"memory\":2147483648}}'\nelif [ \"$1\" = \"stop\" ]; then\n  echo \"lima:$2\" >> \"{}\"\n  echo \"Stopped\" > \"{}\"\nfi\n",
                lima_state.display(),
                stop_log.display(),
                lima_state.display()
            ),
        );

        write_shim(
            &bin_dir,
            "colima",
            &format!(
                "#!/bin/sh\nif [ \"$1\" = \"list\" ]; then\n  echo '[{{\"name\":\"agent-prof\",\"status\":\"Running\",\"memory\":1073741824}}]'\nelif [ \"$1\" = \"stop\" ]; then\n  echo \"colima:$*\" >> \"{}\"\nfi\n",
                stop_log.display()
            ),
        );

        // Omit orbctl, provide fallback `orb`
        write_shim(
            &bin_dir,
            "orb",
            &format!(
                "#!/bin/sh\nif [ \"$1\" = \"list\" ]; then\n  echo '[{{\"name\":\"orb-dev\",\"state\":\"running\"}}]'\nelif [ \"$1\" = \"stop\" ]; then\n  echo \"orb:$2\" >> \"{}\"\nfi\n",
                stop_log.display()
            ),
        );

        let provider = VmProvider::with_bin_dir(bin_dir);
        let findings = provider
            .scan_orphans(&ScanContext::default())
            .await
            .unwrap();
        assert_eq!(findings.len(), 3);
        assert!(findings.iter().all(|f| f.kind == ResourceKind::Vm));
        assert!(
            findings
                .iter()
                .all(|f| f.confidence == Confidence::Heuristic)
        );

        let cleanup_ctx = CleanupContext::new(tmp.path().join("trash"));

        for item in &findings {
            let rec = to_record(item);
            let dry = provider
                .cleanup(&rec, CleanupMode::DryRun, &cleanup_ctx)
                .await
                .unwrap();
            assert_eq!(dry.status, ReceiptStatus::DryRun);

            let rcpt = provider
                .cleanup(&rec, CleanupMode::SoftTrash, &cleanup_ctx)
                .await
                .unwrap();
            assert_eq!(rcpt.action, CleanupAction::VmStop);
            assert_eq!(rcpt.status, ReceiptStatus::Success);
        }

        let logs = std::fs::read_to_string(&stop_log).unwrap();
        assert!(logs.contains("lima:agent-lima"));
        assert!(logs.contains("colima:stop --profile agent-prof"));
        assert!(logs.contains("orb:orb-dev"));

        // Verify snapshot + diff detects newly started VM
        let before = provider
            .snapshot(&Scope::default(), &CommandIntent::SimulatorOp)
            .await
            .unwrap()
            .unwrap();
        std::fs::write(&lima_state, "Running").unwrap();
        let after = provider
            .snapshot(&Scope::default(), &CommandIntent::SimulatorOp)
            .await
            .unwrap()
            .unwrap();
        let diff = provider.diff(&before, &after).await.unwrap();
        assert_eq!(diff.len(), 1);
        assert_eq!(diff[0].target_key, "lima:agent-lima");
        assert_eq!(diff[0].confidence, Confidence::High);
        assert_eq!(diff[0].attribution, Attribution::HookDiff);
    }
}
