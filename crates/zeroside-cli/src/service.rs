use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use zeroside_core::{INTERNAL_ENV_KEY, ZerosideConfig, effective_home_dir};

pub const LAUNCHD_LABEL: &str = "dev.zeroside.daemon";
pub const LAUNCHD_PLIST_NAME: &str = "dev.zeroside.daemon.plist";
pub const SYSTEMD_UNIT_NAME: &str = "zerosided.service";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceConfig {
    pub zeroside_bin: PathBuf,
    pub state_dir: PathBuf,
    pub db_path: Option<PathBuf>,
    pub trash_dir: Option<PathBuf>,
    pub poll_interval_ms: u64,
    pub no_docker_events: bool,
    pub log_path: PathBuf,
}

impl ServiceConfig {
    pub fn from_cli(
        cfg: &ZerosideConfig,
        db_override: Option<PathBuf>,
        trash_override: Option<PathBuf>,
        poll_interval_ms: u64,
        no_docker_events: bool,
    ) -> Self {
        let zeroside_bin = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("zeroside"));
        let log_path = cfg.state_dir.join("run").join("zerosided.log");
        Self {
            zeroside_bin,
            state_dir: cfg.state_dir.clone(),
            db_path: db_override,
            trash_dir: trash_override,
            poll_interval_ms: poll_interval_ms.max(10),
            no_docker_events,
            log_path,
        }
    }

    pub fn program_args(&self) -> Vec<String> {
        let mut args = vec![
            self.zeroside_bin.to_string_lossy().into_owned(),
            "--state-dir".to_string(),
            self.state_dir.to_string_lossy().into_owned(),
        ];
        if let Some(ref db) = self.db_path {
            args.push("--db".to_string());
            args.push(db.to_string_lossy().into_owned());
        }
        if let Some(ref trash) = self.trash_dir {
            args.push("--trash-dir".to_string());
            args.push(trash.to_string_lossy().into_owned());
        }
        args.push("daemon".to_string());
        args.push("run".to_string());
        args.push("--poll-interval-ms".to_string());
        args.push(self.poll_interval_ms.to_string());
        if self.no_docker_events {
            args.push("--no-docker-events".to_string());
        }
        args
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceBackend {
    Launchd,
    SystemdUser,
    Unsupported,
}

impl ServiceBackend {
    pub fn current() -> Self {
        #[cfg(target_os = "macos")]
        {
            Self::Launchd
        }
        #[cfg(target_os = "linux")]
        {
            Self::SystemdUser
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            Self::Unsupported
        }
    }

    pub fn unit_filename(&self) -> &'static str {
        match self {
            Self::Launchd => LAUNCHD_PLIST_NAME,
            Self::SystemdUser | Self::Unsupported => SYSTEMD_UNIT_NAME,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceInstallOutcome {
    pub backend: ServiceBackend,
    pub unit_path: PathBuf,
    pub custom_service_dir: bool,
    pub printed_only: bool,
    pub manager_invoked: bool,
    pub changed: bool,
    pub unit_contents: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceUninstallOutcome {
    pub backend: ServiceBackend,
    pub unit_path: PathBuf,
    pub custom_service_dir: bool,
    pub removed: bool,
    pub manager_invoked: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceStatusReport {
    pub backend: ServiceBackend,
    pub unit_path: PathBuf,
    pub custom_service_dir: bool,
    pub installed: bool,
    pub active: Option<bool>,
    pub manager_status: Option<String>,
}

pub fn default_service_dir(backend: ServiceBackend) -> Result<PathBuf> {
    let home = effective_home_dir();
    match backend {
        ServiceBackend::Launchd => Ok(home.join("Library").join("LaunchAgents")),
        ServiceBackend::SystemdUser => Ok(home.join(".config").join("systemd").join("user")),
        ServiceBackend::Unsupported => {
            bail!("system daemon service installation is supported on macOS and Linux only")
        }
    }
}

pub fn resolve_unit_path(backend: ServiceBackend, service_dir: Option<&Path>) -> Result<PathBuf> {
    let dir = match service_dir {
        Some(custom) => custom.to_path_buf(),
        None => default_service_dir(backend)?,
    };
    Ok(dir.join(backend.unit_filename()))
}

/// Renders a deterministic macOS LaunchAgent property list (`dev.zeroside.daemon.plist`).
pub fn render_launchd_plist(cfg: &ServiceConfig) -> String {
    let args_xml = cfg
        .program_args()
        .into_iter()
        .map(|arg| format!("        <string>{}</string>", escape_xml(&arg)))
        .collect::<Vec<_>>()
        .join("\n");

    let run_dir = cfg
        .log_path
        .parent()
        .unwrap_or(&cfg.state_dir)
        .to_string_lossy()
        .into_owned();
    let log_path = cfg.log_path.to_string_lossy().into_owned();

    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{label}</string>
    <key>ProgramArguments</key>
    <array>
{args_xml}
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>WorkingDirectory</key>
    <string>{working_dir}</string>
    <key>StandardOutPath</key>
    <string>{log_path}</string>
    <key>StandardErrorPath</key>
    <string>{log_path}</string>
</dict>
</plist>
"#,
        label = escape_xml(LAUNCHD_LABEL),
        args_xml = args_xml,
        working_dir = escape_xml(&run_dir),
        log_path = escape_xml(&log_path),
    )
}

/// Renders a deterministic Linux `systemd --user` unit (`zerosided.service`).
pub fn render_systemd_unit(cfg: &ServiceConfig) -> String {
    let exec_start = cfg
        .program_args()
        .into_iter()
        .map(|arg| quote_systemd_arg(&arg))
        .collect::<Vec<_>>()
        .join(" ");

    format!(
        r#"[Unit]
Description=zeroside background session & resource garbage collector
After=default.target

[Service]
Type=simple
ExecStart={exec_start}
Restart=on-failure
RestartSec=5

[Install]
WantedBy=default.target
"#
    )
}

pub fn render_service_unit(backend: ServiceBackend, cfg: &ServiceConfig) -> Result<String> {
    match backend {
        ServiceBackend::Launchd => Ok(render_launchd_plist(cfg)),
        ServiceBackend::SystemdUser => Ok(render_systemd_unit(cfg)),
        ServiceBackend::Unsupported => {
            bail!("system daemon service rendering is supported on macOS and Linux only")
        }
    }
}

pub fn install_service(
    cfg: &ZerosideConfig,
    svc_cfg: &ServiceConfig,
    service_dir: Option<&Path>,
    print_only: bool,
) -> Result<ServiceInstallOutcome> {
    let backend = ServiceBackend::current();
    let custom_service_dir = service_dir.is_some();
    let unit_path = resolve_unit_path(backend, service_dir)?;
    let unit_contents = render_service_unit(backend, svc_cfg)?;

    if print_only {
        return Ok(ServiceInstallOutcome {
            backend,
            unit_path,
            custom_service_dir,
            printed_only: true,
            manager_invoked: false,
            changed: false,
            unit_contents,
        });
    }

    if let Some(run_dir) = svc_cfg.log_path.parent() {
        fs::create_dir_all(run_dir).with_context(|| {
            format!(
                "failed to create daemon run directory `{}`",
                run_dir.display()
            )
        })?;
    }
    if let Some(parent) = unit_path.parent() {
        fs::create_dir_all(parent).with_context(|| {
            format!("failed to create service directory `{}`", parent.display())
        })?;
    }

    let previous = fs::read_to_string(&unit_path).ok();
    let changed = previous.as_deref() != Some(unit_contents.as_str());
    if changed {
        write_atomic(&unit_path, unit_contents.as_bytes())
            .with_context(|| format!("failed to write service unit `{}`", unit_path.display()))?;
    }

    let mut manager_invoked = false;
    if !custom_service_dir {
        let _ = cfg;
        activate_service_with_manager(backend, &unit_path)?;
        manager_invoked = true;
    }

    Ok(ServiceInstallOutcome {
        backend,
        unit_path,
        custom_service_dir,
        printed_only: false,
        manager_invoked,
        changed,
        unit_contents,
    })
}

pub fn uninstall_service(service_dir: Option<&Path>) -> Result<ServiceUninstallOutcome> {
    let backend = ServiceBackend::current();
    let custom_service_dir = service_dir.is_some();
    let unit_path = resolve_unit_path(backend, service_dir)?;

    let mut manager_invoked = false;
    if !custom_service_dir {
        deactivate_service_with_manager(backend, &unit_path);
        manager_invoked = true;
    }

    let removed = if unit_path.exists() {
        fs::remove_file(&unit_path)
            .with_context(|| format!("failed to remove service unit `{}`", unit_path.display()))?;
        true
    } else {
        false
    };

    Ok(ServiceUninstallOutcome {
        backend,
        unit_path,
        custom_service_dir,
        removed,
        manager_invoked,
    })
}

pub fn inspect_service_status(service_dir: Option<&Path>) -> ServiceStatusReport {
    let backend = ServiceBackend::current();
    let custom_service_dir = service_dir.is_some();
    let unit_path = match resolve_unit_path(backend, service_dir) {
        Ok(path) => path,
        Err(err) => {
            return ServiceStatusReport {
                backend,
                unit_path: PathBuf::new(),
                custom_service_dir,
                installed: false,
                active: None,
                manager_status: Some(err.to_string()),
            };
        }
    };

    let installed = unit_path.is_file();
    let (active, manager_status) = if custom_service_dir {
        (
            None,
            Some("custom service-dir (service manager bypassed)".into()),
        )
    } else if !installed {
        (Some(false), Some("unit file not installed".into()))
    } else {
        probe_service_manager_status(backend)
    };

    ServiceStatusReport {
        backend,
        unit_path,
        custom_service_dir,
        installed,
        active,
        manager_status,
    }
}

fn activate_service_with_manager(backend: ServiceBackend, unit_path: &Path) -> Result<()> {
    match backend {
        ServiceBackend::Launchd => {
            #[cfg(target_os = "macos")]
            {
                let domain = launchd_gui_domain();
                let _ = run_service_cmd(
                    "launchctl",
                    &["bootout", &domain, &unit_path.to_string_lossy()],
                );
                let out = run_service_cmd(
                    "launchctl",
                    &["bootstrap", &domain, &unit_path.to_string_lossy()],
                )?;
                if !out.status.success() {
                    let stderr = String::from_utf8_lossy(&out.stderr);
                    bail!("launchctl bootstrap failed: {}", stderr.trim());
                }
                Ok(())
            }
            #[cfg(not(target_os = "macos"))]
            {
                let _ = unit_path;
                Ok(())
            }
        }
        ServiceBackend::SystemdUser => {
            #[cfg(target_os = "linux")]
            {
                let reload = run_service_cmd("systemctl", &["--user", "daemon-reload"])?;
                if !reload.status.success() {
                    let stderr = String::from_utf8_lossy(&reload.stderr);
                    bail!("systemctl --user daemon-reload failed: {}", stderr.trim());
                }
                let enable = run_service_cmd(
                    "systemctl",
                    &["--user", "enable", "--now", SYSTEMD_UNIT_NAME],
                )?;
                if !enable.status.success() {
                    let stderr = String::from_utf8_lossy(&enable.stderr);
                    bail!("systemctl --user enable --now failed: {}", stderr.trim());
                }
                Ok(())
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = unit_path;
                Ok(())
            }
        }
        ServiceBackend::Unsupported => {
            bail!("unsupported OS for daemon service installation")
        }
    }
}

fn deactivate_service_with_manager(backend: ServiceBackend, unit_path: &Path) {
    match backend {
        ServiceBackend::Launchd => {
            #[cfg(target_os = "macos")]
            {
                let domain = launchd_gui_domain();
                let _ = run_service_cmd(
                    "launchctl",
                    &["bootout", &domain, &unit_path.to_string_lossy()],
                );
            }
            #[cfg(not(target_os = "macos"))]
            {
                let _ = unit_path;
            }
        }
        ServiceBackend::SystemdUser => {
            #[cfg(target_os = "linux")]
            {
                let _ = unit_path;
                let _ = run_service_cmd(
                    "systemctl",
                    &["--user", "disable", "--now", SYSTEMD_UNIT_NAME],
                );
                let _ = run_service_cmd("systemctl", &["--user", "daemon-reload"]);
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = unit_path;
            }
        }
        ServiceBackend::Unsupported => {}
    }
}

fn probe_service_manager_status(backend: ServiceBackend) -> (Option<bool>, Option<String>) {
    match backend {
        ServiceBackend::Launchd => {
            #[cfg(target_os = "macos")]
            {
                let target = format!("{}/{}", launchd_gui_domain(), LAUNCHD_LABEL);
                match run_service_cmd("launchctl", &["print", &target]) {
                    Ok(out) if out.status.success() => (Some(true), Some("loaded".into())),
                    Ok(out) => {
                        let msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
                        (
                            Some(false),
                            Some(if msg.is_empty() {
                                "not loaded".into()
                            } else {
                                msg
                            }),
                        )
                    }
                    Err(err) => (None, Some(err.to_string())),
                }
            }
            #[cfg(not(target_os = "macos"))]
            {
                (None, None)
            }
        }
        ServiceBackend::SystemdUser => {
            #[cfg(target_os = "linux")]
            {
                match run_service_cmd("systemctl", &["--user", "is-active", SYSTEMD_UNIT_NAME]) {
                    Ok(out) => {
                        let status = String::from_utf8_lossy(&out.stdout).trim().to_string();
                        (
                            Some(out.status.success()),
                            Some(if status.is_empty() {
                                "unknown".into()
                            } else {
                                status
                            }),
                        )
                    }
                    Err(err) => (None, Some(err.to_string())),
                }
            }
            #[cfg(not(target_os = "linux"))]
            {
                (None, None)
            }
        }
        ServiceBackend::Unsupported => (None, Some("unsupported platform".into())),
    }
}

#[cfg(target_os = "macos")]
fn launchd_gui_domain() -> String {
    let uid = unsafe { libc::geteuid() };
    format!("gui/{uid}")
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn run_service_cmd(program: &str, args: &[&str]) -> Result<std::process::Output> {
    Command::new(program)
        .args(args)
        .env(INTERNAL_ENV_KEY, "1")
        .output()
        .with_context(|| format!("failed to execute `{program}`"))
}

fn escape_xml(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

fn quote_systemd_arg(arg: &str) -> String {
    if !arg.is_empty()
        && arg.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/' | b':' | b'=')
        })
    {
        return arg.to_string();
    }
    let escaped = arg.replace('\\', "\\\\").replace('"', "\\\"");
    format!("\"{escaped}\"")
}

fn write_atomic(path: &Path, contents: &[u8]) -> Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("service");
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}", std::process::id()));

    let write_res = (|| -> Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp_path)?;
        file.write_all(contents)?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err.into());
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn sample_service_config(state_dir: &Path) -> ServiceConfig {
        ServiceConfig {
            zeroside_bin: PathBuf::from("/usr/local/bin/zeroside"),
            state_dir: state_dir.to_path_buf(),
            db_path: Some(state_dir.join("custom & ledger.db")),
            trash_dir: None,
            poll_interval_ms: 1500,
            no_docker_events: true,
            log_path: state_dir.join("run/zerosided.log"),
        }
    }

    #[test]
    fn render_launchd_plist_is_deterministic_and_xml_escaped() {
        let svc = sample_service_config(Path::new("/tmp/zeroside state"));
        let plist = render_launchd_plist(&svc);
        assert!(plist.contains("<string>dev.zeroside.daemon</string>"));
        assert!(plist.contains("<string>/usr/local/bin/zeroside</string>"));
        assert!(plist.contains("<string>/tmp/zeroside state</string>"));
        assert!(plist.contains("<string>/tmp/zeroside state/custom &amp; ledger.db</string>"));
        assert!(plist.contains("<string>--no-docker-events</string>"));
        assert!(plist.contains("<key>RunAtLoad</key>\n    <true/>"));
        assert!(plist.contains("<key>KeepAlive</key>\n    <true/>"));
        assert_eq!(plist, render_launchd_plist(&svc));
    }

    #[test]
    fn render_systemd_unit_is_deterministic_and_quotes_paths() {
        let svc = sample_service_config(Path::new("/tmp/zeroside state"));
        let unit = render_systemd_unit(&svc);
        assert!(unit.contains("[Unit]"));
        assert!(unit.contains("[Service]"));
        assert!(
            unit.contains("ExecStart=/usr/local/bin/zeroside --state-dir \"/tmp/zeroside state\"")
        );
        assert!(unit.contains("\"/tmp/zeroside state/custom & ledger.db\""));
        assert!(unit.contains("--poll-interval-ms 1500 --no-docker-events"));
        assert!(unit.contains("Restart=on-failure"));
        assert!(unit.contains("[Install]\nWantedBy=default.target"));
        assert_eq!(unit, render_systemd_unit(&svc));
    }

    #[test]
    fn custom_service_dir_install_status_uninstall_never_invokes_system_manager() {
        let tmp = TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        let service_dir = tmp.path().join("services");
        let cfg = ZerosideConfig::resolve(Some(state_dir.clone())).unwrap();
        let svc = ServiceConfig::from_cli(&cfg, None, None, 2000, false);

        // --print does not write files.
        let printed = install_service(&cfg, &svc, Some(&service_dir), true).unwrap();
        assert!(printed.printed_only);
        assert!(!printed.manager_invoked);
        assert!(!printed.unit_path.exists());

        // Real install into custom --service-dir writes file without invoking launchctl/systemctl.
        let installed = install_service(&cfg, &svc, Some(&service_dir), false).unwrap();
        assert!(!installed.printed_only);
        assert!(installed.custom_service_dir);
        assert!(!installed.manager_invoked);
        assert!(installed.changed);
        assert!(installed.unit_path.is_file());

        // Idempotent reinstall reports changed == false.
        let reinstalled = install_service(&cfg, &svc, Some(&service_dir), false).unwrap();
        assert!(!reinstalled.changed);

        // Inspect status inside custom dir.
        let status = inspect_service_status(Some(&service_dir));
        assert!(status.custom_service_dir);
        assert!(status.installed);
        assert_eq!(status.unit_path, installed.unit_path);
        assert!(status.active.is_none());

        // Uninstall removes the unit file without invoking launchctl/systemctl.
        let uninstalled = uninstall_service(Some(&service_dir)).unwrap();
        assert!(uninstalled.custom_service_dir);
        assert!(!uninstalled.manager_invoked);
        assert!(uninstalled.removed);
        assert!(!installed.unit_path.exists());

        let status_after = inspect_service_status(Some(&service_dir));
        assert!(!status_after.installed);
    }
}
