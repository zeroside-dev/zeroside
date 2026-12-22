use crate::{CleanupContext, ResourceProvider, ScanContext, Snapshot};
use anyhow::Result;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::time::Duration;
use sysinfo::{ProcessRefreshKind, System, UpdateKind};
use tokio::process::Command;
use zeroside_ast::CommandIntent;
use zeroside_core::{
    Attribution, CleanupAction, CleanupMode, CleanupReceipt, Confidence, DiscoveredResource,
    INTERNAL_ENV_KEY, ReceiptStatus, ResourceKind, ResourceRecord, RiskLevel, Scope, new_id,
    now_unix_secs,
};

const PROBE_TIMEOUT: Duration = Duration::from_secs(5);
const CLEANUP_TIMEOUT: Duration = Duration::from_secs(30);

/// Provider for booted idle iOS Simulators (`xcrun simctl`), running Android Emulators (`adb`),
/// and idle `adb` fork-server daemons when zero devices are attached.
pub struct SimulatorProvider;

impl SimulatorProvider {
    pub fn new() -> Self {
        Self
    }
}

impl Default for SimulatorProvider {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
#[derive(Debug, Deserialize)]
struct SimctlListOutput {
    #[serde(default)]
    devices: HashMap<String, Vec<SimctlDevice>>,
}

#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
#[derive(Debug, Deserialize)]
struct SimctlDevice {
    udid: String,
    name: String,
    state: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct BootedIosSim {
    udid: String,
    name: String,
    runtime: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct RunningAndroidEmu {
    serial: String,
    detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SimulatorSnapshotPayload {
    ios: Vec<BootedIosSim>,
    android: Vec<RunningAndroidEmu>,
}

async fn probe_booted_ios() -> Vec<BootedIosSim> {
    #[cfg(target_os = "macos")]
    {
        let mut cmd = Command::new("xcrun");
        cmd.args(["simctl", "list", "devices", "booted", "-j"])
            .env(INTERNAL_ENV_KEY, "1")
            .kill_on_drop(true);
        if let Ok(Ok(out)) = tokio::time::timeout(PROBE_TIMEOUT, cmd.output()).await
            && out.status.success()
        {
            return parse_simctl_booted_json(&String::from_utf8_lossy(&out.stdout));
        }
    }
    Vec::new()
}

async fn probe_running_android() -> (Option<(u32, u64)>, Vec<RunningAndroidEmu>, usize) {
    let adb_server = tokio::task::spawn_blocking(find_running_adb_server)
        .await
        .ok()
        .flatten();
    if let Some((adb_pid, adb_mem)) = adb_server {
        let mut cmd = Command::new("adb");
        cmd.args(["devices", "-l"])
            .env(INTERNAL_ENV_KEY, "1")
            .kill_on_drop(true);
        if let Ok(Ok(out)) = tokio::time::timeout(PROBE_TIMEOUT, cmd.output()).await
            && out.status.success()
        {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let total_attached = count_attached_adb_devices(&stdout);
            let emus = parse_adb_emulators(&stdout);
            return (Some((adb_pid, adb_mem)), emus, total_attached);
        }
    }
    (None, Vec::new(), 0)
}

#[async_trait]
impl ResourceProvider for SimulatorProvider {
    fn id(&self) -> &'static str {
        "simulator"
    }

    async fn scan_orphans(&self, _ctx: &ScanContext) -> Result<Vec<DiscoveredResource>> {
        let mut discovered = Vec::new();

        // 1. macOS iOS Simulators via `xcrun simctl list devices booted -j`.
        for sim in probe_booted_ios().await {
            discovered.push(DiscoveredResource {
                provider: self.id().into(),
                kind: ResourceKind::Simulator,
                target_key: format!("ios-sim:{}", sim.udid),
                display_name: format!("{} ({})", sim.name, sim.runtime),
                trigger_cmd: None,
                confidence: Confidence::Heuristic,
                risk_level: RiskLevel::Medium,
                attribution: Attribution::Heuristic,
                session_id: None,
                memory_bytes: 0,
                disk_bytes: 0,
                reason: "booted iOS Simulator consuming host RAM/CPU".into(),
                rollback_recipe: serde_json::json!({
                    "platform": "ios",
                    "udid": sim.udid,
                    "name": sim.name,
                }),
            });
        }

        // 2. Android Emulators + idle `adb` server daemon.
        // Only invoke `adb devices` if an `adb` server is already running (avoid auto-starting `adb`!).
        let (adb_server, emus, total_attached) = probe_running_android().await;
        if let Some((adb_pid, adb_mem)) = adb_server {
            for emu in emus {
                discovered.push(DiscoveredResource {
                    provider: self.id().into(),
                    kind: ResourceKind::Emulator,
                    target_key: format!("android-emu:{}", emu.serial),
                    display_name: if emu.detail.is_empty() {
                        emu.serial.clone()
                    } else {
                        format!("{} ({})", emu.serial, emu.detail)
                    },
                    trigger_cmd: None,
                    confidence: Confidence::Heuristic,
                    risk_level: RiskLevel::Medium,
                    attribution: Attribution::Heuristic,
                    session_id: None,
                    memory_bytes: 0,
                    disk_bytes: 0,
                    reason: "running Android Emulator consuming host RAM/CPU".into(),
                    rollback_recipe: serde_json::json!({
                        "platform": "android",
                        "serial": emu.serial,
                    }),
                });
            }

            if total_attached == 0 {
                discovered.push(DiscoveredResource {
                    provider: self.id().into(),
                    kind: ResourceKind::Service,
                    target_key: format!("adb-server:{adb_pid}"),
                    display_name: format!("adb server (pid {adb_pid}, :5037)"),
                    trigger_cmd: Some("adb fork-server server".into()),
                    confidence: Confidence::Heuristic,
                    risk_level: RiskLevel::Low,
                    attribution: Attribution::Heuristic,
                    session_id: None,
                    memory_bytes: adb_mem,
                    disk_bytes: 0,
                    reason: "idle adb daemon listening on :5037 with 0 attached devices".into(),
                    rollback_recipe: serde_json::json!({
                        "platform": "adb-server",
                        "pid": adb_pid,
                    }),
                });
            }
        }

        Ok(discovered)
    }

    async fn snapshot(&self, scope: &Scope, intent: &CommandIntent) -> Result<Option<Snapshot>> {
        if !matches!(intent, CommandIntent::SimulatorOp) {
            return Ok(None);
        }
        let ios = probe_booted_ios().await;
        let (_, android, _) = probe_running_android().await;
        let payload = serde_json::to_value(SimulatorSnapshotPayload { ios, android })?;
        Ok(Some(Snapshot {
            provider: self.id().into(),
            captured_at: now_unix_secs(),
            scope: scope.clone(),
            payload,
        }))
    }

    async fn diff(&self, before: &Snapshot, after: &Snapshot) -> Result<Vec<DiscoveredResource>> {
        let before_payload: SimulatorSnapshotPayload =
            serde_json::from_value(before.payload.clone())?;
        let after_payload: SimulatorSnapshotPayload =
            serde_json::from_value(after.payload.clone())?;

        let before_ios: HashSet<String> = before_payload.ios.into_iter().map(|s| s.udid).collect();
        let before_android: HashSet<String> = before_payload
            .android
            .into_iter()
            .map(|e| e.serial)
            .collect();

        let session_id = if after.scope.session_id.is_empty() {
            None
        } else {
            Some(after.scope.session_id.clone())
        };

        let mut discovered = Vec::new();
        for sim in after_payload.ios {
            if before_ios.contains(&sim.udid) {
                continue;
            }
            discovered.push(DiscoveredResource {
                provider: self.id().into(),
                kind: ResourceKind::Simulator,
                target_key: format!("ios-sim:{}", sim.udid),
                display_name: format!("{} ({})", sim.name, sim.runtime),
                trigger_cmd: None,
                confidence: Confidence::High,
                risk_level: RiskLevel::Medium,
                attribution: Attribution::HookDiff,
                session_id: session_id.clone(),
                memory_bytes: 0,
                disk_bytes: 0,
                reason: "iOS Simulator booted during session".into(),
                rollback_recipe: serde_json::json!({
                    "platform": "ios",
                    "udid": sim.udid,
                    "name": sim.name,
                }),
            });
        }

        for emu in after_payload.android {
            if before_android.contains(&emu.serial) {
                continue;
            }
            discovered.push(DiscoveredResource {
                provider: self.id().into(),
                kind: ResourceKind::Emulator,
                target_key: format!("android-emu:{}", emu.serial),
                display_name: if emu.detail.is_empty() {
                    emu.serial.clone()
                } else {
                    format!("{} ({})", emu.serial, emu.detail)
                },
                trigger_cmd: None,
                confidence: Confidence::High,
                risk_level: RiskLevel::Medium,
                attribution: Attribution::HookDiff,
                session_id: session_id.clone(),
                memory_bytes: 0,
                disk_bytes: 0,
                reason: "Android Emulator started during session".into(),
                rollback_recipe: serde_json::json!({
                    "platform": "android",
                    "serial": emu.serial,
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
                action: CleanupAction::SimShutdown,
                trash_path: None,
                undo_recipe: None,
                status: ReceiptStatus::DryRun,
                error_message: None,
                executed_at: now_unix_secs(),
            });
        }

        let platform = res
            .rollback_recipe
            .get("platform")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown");

        let (status, error_message) = match platform {
            "ios" => {
                let udid = res
                    .rollback_recipe
                    .get("udid")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| {
                        anyhow::anyhow!("missing `udid` in simulator rollback_recipe")
                    })?;
                run_cleanup_cmd("xcrun", &["simctl", "shutdown", udid]).await
            }
            "android" => {
                let serial = res
                    .rollback_recipe
                    .get("serial")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| {
                        anyhow::anyhow!("missing `serial` in emulator rollback_recipe")
                    })?;
                run_cleanup_cmd("adb", &["-s", serial, "emu", "kill"]).await
            }
            "adb-server" => run_cleanup_cmd("adb", &["kill-server"]).await,
            other => (
                ReceiptStatus::Failed,
                Some(format!("unsupported simulator platform `{other}`")),
            ),
        };

        Ok(CleanupReceipt {
            id: receipt_id,
            resource_id: res.id.clone(),
            action: CleanupAction::SimShutdown,
            trash_path: None,
            undo_recipe: None,
            status,
            error_message,
            executed_at: now_unix_secs(),
        })
    }
}

async fn run_cleanup_cmd(bin: &str, args: &[&str]) -> (ReceiptStatus, Option<String>) {
    let mut cmd = Command::new(bin);
    cmd.args(args).env(INTERNAL_ENV_KEY, "1").kill_on_drop(true);
    match tokio::time::timeout(CLEANUP_TIMEOUT, cmd.output()).await {
        Ok(Ok(out)) if out.status.success() => (ReceiptStatus::Success, None),
        Ok(Ok(out)) => (
            ReceiptStatus::Failed,
            Some(String::from_utf8_lossy(&out.stderr).trim().to_string()),
        ),
        Ok(Err(err)) => (ReceiptStatus::Failed, Some(err.to_string())),
        Err(_) => (
            ReceiptStatus::Failed,
            Some(format!(
                "{bin} {:?} timed out after {:?}",
                args, CLEANUP_TIMEOUT
            )),
        ),
    }
}

/// Checks whether an `adb` server daemon is already running (avoiding `adb devices` auto-spawning one).
fn find_running_adb_server() -> Option<(u32, u64)> {
    let mut sys = System::new().ok()?;
    let refresh = ProcessRefreshKind::nothing()
        .with_cmd(UpdateKind::Always)
        .with_memory();
    crate::process::refresh_processes_with_retry(&mut sys, refresh);

    for (pid, proc_) in sys.processes() {
        let name = proc_.name().to_string_lossy();
        if name != "adb" {
            continue;
        }
        let cmd = proc_
            .cmd()
            .iter()
            .map(|s| s.to_string_lossy())
            .collect::<Vec<_>>()
            .join(" ");
        if cmd.contains("fork-server") || cmd.contains("nodaemon server") {
            return Some((pid.as_u32(), proc_.memory()));
        }
    }
    None
}

#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
fn parse_simctl_booted_json(raw: &str) -> Vec<BootedIosSim> {
    let Ok(parsed) = serde_json::from_str::<SimctlListOutput>(raw) else {
        return Vec::new();
    };
    let mut sims = Vec::new();
    for (runtime_key, devices) in parsed.devices {
        let short_runtime = runtime_key
            .rsplit('.')
            .next()
            .unwrap_or(&runtime_key)
            .replace('-', " ");
        for dev in devices {
            if dev.state.eq_ignore_ascii_case("Booted") {
                sims.push(BootedIosSim {
                    udid: dev.udid,
                    name: dev.name,
                    runtime: short_runtime.clone(),
                });
            }
        }
    }
    sims.sort_by(|a, b| a.name.cmp(&b.name));
    sims
}

fn count_attached_adb_devices(raw: &str) -> usize {
    raw.lines()
        .skip(1)
        .filter(|line| {
            let mut parts = line.split_whitespace();
            matches!(
                (parts.next(), parts.next()),
                (
                    Some(_),
                    Some("device" | "unauthorized" | "recovery" | "sideload")
                )
            )
        })
        .count()
}

fn parse_adb_emulators(raw: &str) -> Vec<RunningAndroidEmu> {
    let mut emus = Vec::new();
    for line in raw.lines().skip(1) {
        let trimmed = line.trim();
        if trimmed.is_empty() || !trimmed.starts_with("emulator-") {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(serial) = parts.next() else {
            continue;
        };
        let Some(state) = parts.next() else {
            continue;
        };
        if state != "device" && state != "offline" {
            continue;
        }
        let model = parts
            .find_map(|p| p.strip_prefix("model:"))
            .unwrap_or("")
            .to_string();
        emus.push(RunningAndroidEmu {
            serial: serial.to_string(),
            detail: model,
        });
    }
    emus
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_simctl_booted_json() {
        let sample = r#"{
            "devices": {
                "com.apple.CoreSimulator.SimRuntime.iOS-18-2": [
                    { "udid": "AAAA-1111", "name": "iPhone 16 Pro", "state": "Booted" },
                    { "udid": "BBBB-2222", "name": "iPhone SE", "state": "Shutdown" }
                ]
            }
        }"#;
        let sims = parse_simctl_booted_json(sample);
        assert_eq!(sims.len(), 1);
        assert_eq!(sims[0].udid, "AAAA-1111");
        assert_eq!(sims[0].name, "iPhone 16 Pro");
        assert_eq!(sims[0].runtime, "iOS 18 2");
    }

    #[test]
    fn parses_adb_emulator_lines_ignoring_usb_devices() {
        let sample = "\
List of devices attached
emulator-5554          device product:sdk_gphone64_arm64 model:Pixel_8_API_35 transport_id:1
R5CW123456A            device usb:1-1 model:SM_S918B transport_id:2
";
        assert_eq!(count_attached_adb_devices(sample), 2);
        let emus = parse_adb_emulators(sample);
        assert_eq!(emus.len(), 1);
        assert_eq!(emus[0].serial, "emulator-5554");
        assert_eq!(emus[0].detail, "Pixel_8_API_35");

        let empty = "List of devices attached\n\n";
        assert_eq!(count_attached_adb_devices(empty), 0);
    }
}
