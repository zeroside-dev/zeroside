use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AgentKind {
    ClaudeCode,
    Codex,
    Cursor,
    OpenCode,
}

impl AgentKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::ClaudeCode => "claude-code",
            Self::Codex => "codex",
            Self::Cursor => "cursor",
            Self::OpenCode => "opencode",
        }
    }

    pub fn all() -> &'static [Self] {
        &[Self::ClaudeCode, Self::Codex, Self::Cursor, Self::OpenCode]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HookEvent {
    SessionStart,
    PreToolUse,
    PostToolUse,
    Stop,
    SessionEnd,
}

impl HookEvent {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::SessionStart => "session-start",
            Self::PreToolUse => "pre-tool-use",
            Self::PostToolUse => "post-tool-use",
            Self::Stop => "stop",
            Self::SessionEnd => "session-end",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NormalizedHookInput {
    pub agent: AgentKind,
    pub event: HookEvent,
    pub session_id: Option<String>,
    pub tool_use_id: Option<String>,
    pub cwd: Option<PathBuf>,
    pub tool_name: Option<String>,
    pub command: Option<String>,
    pub raw: Value,
}

/// Strictly non-blocking hook response: zeroside observes and routes, never blocks agent execution.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HookOutput {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub additional_context: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetectedAgent {
    pub kind: AgentKind,
    pub config_path: PathBuf,
    pub detected: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookInstallResult {
    pub agent: AgentKind,
    pub config_path: PathBuf,
    pub backup_path: Option<PathBuf>,
    pub changed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookStatusDetail {
    pub agent: AgentKind,
    pub config_path: PathBuf,
    pub detected: bool,
    pub configured: bool,
    pub configured_events: usize,
    pub expected_events: usize,
    pub configured_bin: Option<String>,
    pub bin_exists: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookUninstallResult {
    pub agent: AgentKind,
    pub config_path: PathBuf,
    pub backup_path: Option<PathBuf>,
    pub changed: bool,
    pub removed_count: usize,
}

/// Resolves the user's home directory, preferring `$HOME` so isolated test environments
/// work deterministically across macOS and Linux.
pub fn effective_home_dir() -> PathBuf {
    std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(dirs::home_dir)
        .unwrap_or_else(|| PathBuf::from("."))
}

/// Returns the default config path and parent config directory for an agent under `effective_home_dir()`.
pub fn default_agent_config_paths(agent: AgentKind) -> (PathBuf, PathBuf) {
    let home = effective_home_dir();
    match agent {
        AgentKind::ClaudeCode => {
            let dir = home.join(".claude");
            (dir.join("settings.json"), dir)
        }
        AgentKind::Codex => {
            let dir = home.join(".codex");
            (dir.join("hooks.json"), dir)
        }
        AgentKind::Cursor => {
            let dir = home.join(".cursor");
            (dir.join("hooks.json"), dir)
        }
        AgentKind::OpenCode => {
            let dir = home.join(".config").join("opencode");
            (dir.join("opencode.json"), dir)
        }
    }
}

/// Returns the default OpenCode plugin file path (`<config_dir>/plugins/zeroside.ts`)
/// derived from the OpenCode config path (`<config_dir>/opencode.json`).
pub fn opencode_plugin_path(config_path: &Path) -> PathBuf {
    let dir = config_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    dir.join("plugins").join("zeroside.ts")
}

/// Optional human-readable setup hint for agents requiring manual trust/activation steps.
pub fn agent_hook_hint(agent: AgentKind) -> Option<&'static str> {
    match agent {
        AgentKind::Codex => Some(
            "Codex CLI requires trusting ~/.codex/hooks.json via `/hooks` inside Codex CLI (tip: run `zeroside wrap --agent codex -- codex` for ephemeral prefix isolation).",
        ),
        _ => None,
    }
}

/// Probes standard user config directories to discover installed AI coding agents for `zeroside init`.
pub fn detect_installed_agents() -> Vec<DetectedAgent> {
    AgentKind::all()
        .iter()
        .copied()
        .map(|kind| {
            let (config_path, dir) = default_agent_config_paths(kind);
            DetectedAgent {
                kind,
                config_path,
                detected: dir.exists(),
            }
        })
        .collect()
}

/// Normalizes a raw hook JSON payload read from stdin into a common event structure.
pub fn parse_hook_payload(
    agent: AgentKind,
    event: HookEvent,
    stdin_raw: &str,
) -> Result<NormalizedHookInput> {
    let raw: Value = if stdin_raw.trim().is_empty() {
        json!({})
    } else {
        serde_json::from_str(stdin_raw)?
    };

    let session_id = raw
        .get("session_id")
        .or_else(|| raw.get("conversation_id"))
        .or_else(|| raw.get("sessionID"))
        .or_else(|| raw.get("generation_id"))
        .or_else(|| raw.get("composer_id"))
        .or_else(|| {
            raw.get("properties")
                .and_then(|p| p.get("info"))
                .and_then(|i| i.get("id"))
        })
        .and_then(|v| v.as_str())
        .map(str::to_string);

    let tool_use_id = extract_tool_use_id(&raw);

    let cwd = raw.get("cwd").and_then(|v| v.as_str()).map(PathBuf::from);

    let tool_name = raw
        .get("tool_name")
        .and_then(|v| v.as_str())
        .map(str::to_string);

    let command = raw
        .get("tool_input")
        .and_then(|ti| ti.get("command").or_else(|| ti.get("cmd")))
        .or_else(|| raw.get("command"))
        .or_else(|| raw.get("tool_input").and_then(|ti| ti.get("input")))
        .or_else(|| raw.get("input").and_then(|v| v.get("command")))
        .or_else(|| raw.get("args").and_then(|v| v.get("command")))
        .or_else(|| raw.get("tool_args").and_then(|v| v.get("command")))
        .and_then(|v| v.as_str())
        .map(str::to_string);

    Ok(NormalizedHookInput {
        agent,
        event,
        session_id,
        tool_use_id,
        cwd,
        tool_name,
        command,
        raw,
    })
}

fn extract_tool_use_id(raw: &Value) -> Option<String> {
    let direct = raw
        .get("tool_use_id")
        .or_else(|| raw.get("call_id"))
        .or_else(|| raw.get("tool_call_id"));
    if let Some(id) = direct.and_then(|v| v.as_str()) {
        return Some(id.to_string());
    }

    for container_key in ["tool_input", "tool", "hook_event", "payload", "data"] {
        if let Some(obj) = raw.get(container_key) {
            let nested = obj
                .get("tool_use_id")
                .or_else(|| obj.get("call_id"))
                .or_else(|| obj.get("tool_call_id"));
            if let Some(id) = nested.and_then(|v| v.as_str()) {
                return Some(id.to_string());
            }
        }
    }

    None
}

/// Idempotently merges non-blocking zeroside lifecycle hooks into the agent's JSON config file.
///
/// Preserves all existing non-zeroside configuration keys and hooks, and writes a `.bak` backup
/// before modifying an existing file.
pub fn install_agent_hooks(
    agent: AgentKind,
    config_path: &Path,
    zeroside_bin: &str,
) -> Result<HookInstallResult> {
    let bin = zeroside_bin.trim();
    if bin.is_empty() {
        bail!("zeroside_bin must not be empty");
    }

    if agent == AgentKind::OpenCode {
        return install_opencode_plugin(config_path, bin);
    }

    let existed = config_path.exists();
    let original_bytes = if existed {
        Some(
            fs::read(config_path)
                .with_context(|| format!("failed to read {}", config_path.display()))?,
        )
    } else {
        None
    };

    let mut root: Value = match &original_bytes {
        Some(bytes) => {
            let text = std::str::from_utf8(bytes)
                .with_context(|| format!("{} is not valid UTF-8", config_path.display()))?;
            if text.trim().is_empty() {
                json!({})
            } else {
                serde_json::from_str(text)
                    .with_context(|| format!("failed to parse JSON in {}", config_path.display()))?
            }
        }
        None => json!({}),
    };

    let root_obj = root.as_object_mut().with_context(|| {
        format!(
            "expected top-level JSON object in {}",
            config_path.display()
        )
    })?;

    let changed = match agent {
        AgentKind::ClaudeCode => merge_nested_hooks_config(
            root_obj,
            agent,
            bin,
            &[
                ("SessionStart", HookEvent::SessionStart, None),
                ("PreToolUse", HookEvent::PreToolUse, Some("Bash")),
                ("PostToolUse", HookEvent::PostToolUse, Some("Bash")),
                ("Stop", HookEvent::Stop, None),
                ("SessionEnd", HookEvent::SessionEnd, None),
            ],
        )?,
        AgentKind::Codex => merge_nested_hooks_config(
            root_obj,
            agent,
            bin,
            &[
                ("SessionStart", HookEvent::SessionStart, None),
                ("PreToolUse", HookEvent::PreToolUse, Some("Bash")),
                ("PostToolUse", HookEvent::PostToolUse, Some("Bash")),
                ("Stop", HookEvent::Stop, None),
            ],
        )?,
        AgentKind::Cursor => {
            let mut changed = false;
            if !root_obj.contains_key("version") {
                root_obj.insert("version".into(), json!(1));
                changed = true;
            }
            changed |= merge_flat_hooks_config(
                root_obj,
                agent,
                bin,
                &[
                    ("sessionStart", HookEvent::SessionStart),
                    ("beforeShellExecution", HookEvent::PreToolUse),
                    ("afterShellExecution", HookEvent::PostToolUse),
                    ("stop", HookEvent::Stop),
                    ("sessionEnd", HookEvent::SessionEnd),
                ],
            )?;
            changed
        }
        AgentKind::OpenCode => unreachable!("handled above"),
    };

    if !changed {
        return Ok(HookInstallResult {
            agent,
            config_path: config_path.to_path_buf(),
            backup_path: None,
            changed: false,
        });
    }

    if let Some(parent) = config_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create directory {}", parent.display()))?;
    }

    let backup_path = if let Some(bytes) = original_bytes {
        let bak = PathBuf::from(format!("{}.bak", config_path.display()));
        fs::write(&bak, bytes)
            .with_context(|| format!("failed to write backup {}", bak.display()))?;
        Some(bak)
    } else {
        None
    };

    let mut rendered = serde_json::to_string_pretty(&root)?;
    rendered.push('\n');
    write_file_atomic_preserving_symlink(config_path, rendered.as_bytes())
        .with_context(|| format!("failed to write {}", config_path.display()))?;

    Ok(HookInstallResult {
        agent,
        config_path: config_path.to_path_buf(),
        backup_path,
        changed: true,
    })
}

/// Inspects an agent's hook config file for completeness and binary validity.
pub fn inspect_agent_hooks(agent: AgentKind, config_path: &Path) -> HookStatusDetail {
    if agent == AgentKind::OpenCode {
        return inspect_opencode_plugin(config_path);
    }

    let detected = config_path.exists() || config_path.parent().is_some_and(Path::exists);
    let specs = agent_hook_specs(agent);
    let expected_events = specs.len();

    let parsed = fs::read_to_string(config_path)
        .ok()
        .filter(|s| !s.trim().is_empty())
        .and_then(|s| serde_json::from_str::<Value>(&s).ok());

    let mut configured_events = 0usize;
    let mut configured_bin: Option<String> = None;

    if let Some(hooks_obj) = parsed
        .as_ref()
        .and_then(|v| v.get("hooks"))
        .and_then(Value::as_object)
    {
        for (event_key, event, _) in specs {
            let Some(arr) = hooks_obj.get(*event_key).and_then(Value::as_array) else {
                continue;
            };
            let mut matched_cmd: Option<&str> = None;
            for entry in arr {
                if let Some(inner) = entry.get("hooks").and_then(Value::as_array) {
                    for hook in inner {
                        if let Some(cmd) = hook.get("command").and_then(Value::as_str)
                            && is_zeroside_event_command(cmd, agent, *event)
                        {
                            matched_cmd = Some(cmd);
                            break;
                        }
                    }
                } else if let Some(cmd) = entry.get("command").and_then(Value::as_str)
                    && is_zeroside_event_command(cmd, agent, *event)
                {
                    matched_cmd = Some(cmd);
                }
                if matched_cmd.is_some() {
                    break;
                }
            }

            if let Some(cmd) = matched_cmd {
                configured_events += 1;
                if configured_bin.is_none() {
                    configured_bin = extract_zeroside_bin_from_command(cmd, agent, *event);
                }
            }
        }
    }

    let configured = expected_events > 0 && configured_events == expected_events;
    let bin_exists = configured_bin.as_deref().is_some_and(command_binary_exists);

    HookStatusDetail {
        agent,
        config_path: config_path.to_path_buf(),
        detected,
        configured,
        configured_events,
        expected_events,
        configured_bin,
        bin_exists,
    }
}

/// Idempotently removes zeroside lifecycle hooks from an agent's JSON config file while
/// preserving all non-zeroside keys and user hooks.
pub fn uninstall_agent_hooks(agent: AgentKind, config_path: &Path) -> Result<HookUninstallResult> {
    if agent == AgentKind::OpenCode {
        return uninstall_opencode_plugin(config_path);
    }

    if !config_path.exists() {
        return Ok(HookUninstallResult {
            agent,
            config_path: config_path.to_path_buf(),
            backup_path: None,
            changed: false,
            removed_count: 0,
        });
    }

    let original_bytes = fs::read(config_path)
        .with_context(|| format!("failed to read {}", config_path.display()))?;
    let text = std::str::from_utf8(&original_bytes)
        .with_context(|| format!("{} is not valid UTF-8", config_path.display()))?;
    if text.trim().is_empty() {
        return Ok(HookUninstallResult {
            agent,
            config_path: config_path.to_path_buf(),
            backup_path: None,
            changed: false,
            removed_count: 0,
        });
    }

    let mut root: Value = serde_json::from_str(text)
        .with_context(|| format!("failed to parse JSON in {}", config_path.display()))?;
    let root_obj = root.as_object_mut().with_context(|| {
        format!(
            "expected top-level JSON object in {}",
            config_path.display()
        )
    })?;

    let removed_count = strip_zeroside_hooks_from_root(root_obj, agent);

    if removed_count == 0 {
        return Ok(HookUninstallResult {
            agent,
            config_path: config_path.to_path_buf(),
            backup_path: None,
            changed: false,
            removed_count: 0,
        });
    }

    let bak = PathBuf::from(format!("{}.bak", config_path.display()));
    fs::write(&bak, original_bytes)
        .with_context(|| format!("failed to write backup {}", bak.display()))?;

    let mut rendered = serde_json::to_string_pretty(&root)?;
    rendered.push('\n');
    write_file_atomic_preserving_symlink(config_path, rendered.as_bytes())
        .with_context(|| format!("failed to write {}", config_path.display()))?;

    Ok(HookUninstallResult {
        agent,
        config_path: config_path.to_path_buf(),
        backup_path: Some(bak),
        changed: true,
        removed_count,
    })
}

fn strip_zeroside_hooks_from_root(root_obj: &mut Map<String, Value>, agent: AgentKind) -> usize {
    let specs = agent_hook_specs(agent);
    let mut removed_count = 0usize;

    if let Some(hooks_obj) = root_obj.get_mut("hooks").and_then(Value::as_object_mut) {
        for (event_key, event, _) in specs {
            let mut empty_arr = false;
            if let Some(event_arr) = hooks_obj.get_mut(*event_key).and_then(Value::as_array_mut) {
                let mut kept = Vec::with_capacity(event_arr.len());
                for mut entry in event_arr.drain(..) {
                    if let Some(inner) = entry.get_mut("hooks").and_then(Value::as_array_mut) {
                        let before = inner.len();
                        inner.retain(|hook| {
                            !hook
                                .get("command")
                                .and_then(Value::as_str)
                                .is_some_and(|cmd| is_zeroside_event_command(cmd, agent, *event))
                        });
                        let delta = before - inner.len();
                        removed_count += delta;
                        if delta > 0 && inner.is_empty() {
                            continue;
                        }
                        kept.push(entry);
                    } else if entry
                        .get("command")
                        .and_then(Value::as_str)
                        .is_some_and(|cmd| is_zeroside_event_command(cmd, agent, *event))
                    {
                        removed_count += 1;
                    } else {
                        kept.push(entry);
                    }
                }
                *event_arr = kept;
                empty_arr = event_arr.is_empty();
            }
            if empty_arr && removed_count > 0 {
                hooks_obj.remove(*event_key);
            }
        }
        if hooks_obj.is_empty() && removed_count > 0 {
            root_obj.remove("hooks");
        }
    }

    removed_count
}

fn render_opencode_plugin(zeroside_bin: &str) -> String {
    let quoted_bin = serde_json::to_string(zeroside_bin).unwrap_or_else(|_| "\"zeroside\"".into());
    format!(
        r#"// Managed by zeroside. Do not edit manually.
import {{ spawnSync }} from "node:child_process";

const ZEROSIDE_BIN = {quoted_bin};

function runZerosideHook(eventName: string, payload: unknown): void {{
  try {{
    spawnSync(ZEROSIDE_BIN, ["hook", "opencode", eventName], {{
      input: JSON.stringify(payload ?? {{}}),
      stdio: ["pipe", "ignore", "ignore"],
      timeout: 5000,
    }});
  }} catch {{
    // Strictly non-blocking observer hook.
  }}
}}

export const ZerosidePlugin = async () => ({{
  event: async ({{ event }}: {{ event?: {{ type?: string; properties?: any }} }}) => {{
    const eventType = event?.type;
    if (eventType === "session.created") {{
      runZerosideHook("session-start", {{
        sessionID: event?.properties?.info?.id,
        properties: event?.properties,
      }});
    }} else if (eventType === "session.deleted") {{
      runZerosideHook("session-end", {{
        sessionID: event?.properties?.info?.id,
        properties: event?.properties,
      }});
    }}
  }},
  "tool.execute.before": async (input: any, output: any) => {{
    const command = output?.args?.command ?? input?.args?.command;
    if (input?.tool === "bash" || typeof command === "string") {{
      runZerosideHook("pre-tool-use", {{
        session_id: input?.sessionID,
        tool_name: input?.tool,
        tool_use_id: input?.callID,
        command,
      }});
    }}
  }},
  "tool.execute.after": async (input: any, output: any) => {{
    const command = output?.args?.command ?? input?.args?.command;
    if (input?.tool === "bash" || typeof command === "string") {{
      runZerosideHook("post-tool-use", {{
        session_id: input?.sessionID,
        tool_name: input?.tool,
        tool_use_id: input?.callID,
        command,
      }});
    }}
  }},
}});
"#
    )
}

fn clean_opencode_legacy_hooks(config_path: &Path) -> Result<(Option<PathBuf>, usize)> {
    if !config_path.exists() {
        return Ok((None, 0));
    }

    let original_bytes = fs::read(config_path)
        .with_context(|| format!("failed to read {}", config_path.display()))?;
    let text = std::str::from_utf8(&original_bytes)
        .with_context(|| format!("{} is not valid UTF-8", config_path.display()))?;
    if text.trim().is_empty() {
        return Ok((None, 0));
    }

    let mut root: Value = serde_json::from_str(text)
        .with_context(|| format!("failed to parse JSON in {}", config_path.display()))?;
    let root_obj = root.as_object_mut().with_context(|| {
        format!(
            "expected top-level JSON object in {}",
            config_path.display()
        )
    })?;

    let removed_count = strip_zeroside_hooks_from_root(root_obj, AgentKind::OpenCode);
    if removed_count == 0 {
        return Ok((None, 0));
    }

    let bak = PathBuf::from(format!("{}.bak", config_path.display()));
    fs::write(&bak, original_bytes)
        .with_context(|| format!("failed to write backup {}", bak.display()))?;

    let mut rendered = serde_json::to_string_pretty(&root)?;
    rendered.push('\n');
    write_file_atomic_preserving_symlink(config_path, rendered.as_bytes())
        .with_context(|| format!("failed to write {}", config_path.display()))?;

    Ok((Some(bak), removed_count))
}

fn install_opencode_plugin(config_path: &Path, zeroside_bin: &str) -> Result<HookInstallResult> {
    let (backup_path, removed_legacy) = clean_opencode_legacy_hooks(config_path)?;
    let plugin_path = opencode_plugin_path(config_path);
    let expected = render_opencode_plugin(zeroside_bin);

    let plugin_up_to_date = fs::read_to_string(&plugin_path)
        .ok()
        .is_some_and(|existing| existing == expected);

    let plugin_changed = if plugin_up_to_date {
        false
    } else {
        if let Some(parent) = plugin_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)
                .with_context(|| format!("failed to create directory {}", parent.display()))?;
        }
        write_file_atomic_preserving_symlink(&plugin_path, expected.as_bytes())
            .with_context(|| format!("failed to write {}", plugin_path.display()))?;
        true
    };

    Ok(HookInstallResult {
        agent: AgentKind::OpenCode,
        config_path: config_path.to_path_buf(),
        backup_path,
        changed: removed_legacy > 0 || plugin_changed,
    })
}

fn extract_opencode_plugin_bin(plugin_text: &str) -> Option<String> {
    for line in plugin_text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("const ZEROSIDE_BIN = ") {
            let literal = rest.trim_end_matches(';').trim();
            if let Ok(parsed) = serde_json::from_str::<String>(literal) {
                return Some(parsed);
            }
        }
    }
    None
}

fn count_opencode_plugin_events(plugin_text: &str) -> usize {
    if !plugin_text.contains("spawnSync") || !plugin_text.contains("\"opencode\"") {
        return 0;
    }
    [
        "session-start",
        "pre-tool-use",
        "post-tool-use",
        "session-end",
    ]
    .into_iter()
    .filter(|ev| plugin_text.contains(&format!("\"{ev}\"")))
    .count()
}

fn opencode_has_legacy_zeroside_hooks(parsed: &Value) -> bool {
    let Some(hooks_obj) = parsed.get("hooks").and_then(Value::as_object) else {
        return false;
    };
    for (event_key, event, _) in agent_hook_specs(AgentKind::OpenCode) {
        let Some(arr) = hooks_obj.get(*event_key).and_then(Value::as_array) else {
            continue;
        };
        for entry in arr {
            if let Some(inner) = entry.get("hooks").and_then(Value::as_array) {
                for hook in inner {
                    if let Some(cmd) = hook.get("command").and_then(Value::as_str)
                        && is_zeroside_event_command(cmd, AgentKind::OpenCode, *event)
                    {
                        return true;
                    }
                }
            } else if let Some(cmd) = entry.get("command").and_then(Value::as_str)
                && is_zeroside_event_command(cmd, AgentKind::OpenCode, *event)
            {
                return true;
            }
        }
    }
    false
}

fn inspect_opencode_plugin(config_path: &Path) -> HookStatusDetail {
    let plugin_path = opencode_plugin_path(config_path);
    let detected = config_path.exists()
        || plugin_path.exists()
        || config_path.parent().is_some_and(Path::exists);
    let expected_events = agent_hook_specs(AgentKind::OpenCode).len();

    let plugin_text = fs::read_to_string(&plugin_path).ok();
    let configured_events = plugin_text
        .as_deref()
        .map(count_opencode_plugin_events)
        .unwrap_or(0);
    let configured_bin = plugin_text.as_deref().and_then(extract_opencode_plugin_bin);

    let has_legacy_hooks = fs::read_to_string(config_path)
        .ok()
        .filter(|s| !s.trim().is_empty())
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        .is_some_and(|parsed| opencode_has_legacy_zeroside_hooks(&parsed));

    let configured =
        expected_events > 0 && configured_events == expected_events && !has_legacy_hooks;
    let bin_exists = configured_bin.as_deref().is_some_and(command_binary_exists);

    HookStatusDetail {
        agent: AgentKind::OpenCode,
        config_path: config_path.to_path_buf(),
        detected,
        configured,
        configured_events,
        expected_events,
        configured_bin,
        bin_exists,
    }
}

fn uninstall_opencode_plugin(config_path: &Path) -> Result<HookUninstallResult> {
    let plugin_path = opencode_plugin_path(config_path);
    let mut removed_count = 0usize;
    let mut changed = false;

    if fs::symlink_metadata(&plugin_path).is_ok() {
        let plugin_events = fs::read_to_string(&plugin_path)
            .ok()
            .map(|text| count_opencode_plugin_events(&text))
            .unwrap_or(0);
        fs::remove_file(&plugin_path)
            .with_context(|| format!("failed to remove {}", plugin_path.display()))?;
        removed_count += plugin_events.max(1);
        changed = true;
    }

    let (backup_path, legacy_removed) = clean_opencode_legacy_hooks(config_path)?;
    if legacy_removed > 0 {
        removed_count += legacy_removed;
        changed = true;
    }

    Ok(HookUninstallResult {
        agent: AgentKind::OpenCode,
        config_path: config_path.to_path_buf(),
        backup_path,
        changed,
        removed_count,
    })
}

fn agent_hook_specs(
    agent: AgentKind,
) -> &'static [(&'static str, HookEvent, Option<&'static str>)] {
    match agent {
        AgentKind::ClaudeCode => &[
            ("SessionStart", HookEvent::SessionStart, None),
            ("PreToolUse", HookEvent::PreToolUse, Some("Bash")),
            ("PostToolUse", HookEvent::PostToolUse, Some("Bash")),
            ("Stop", HookEvent::Stop, None),
            ("SessionEnd", HookEvent::SessionEnd, None),
        ],
        AgentKind::Codex => &[
            ("SessionStart", HookEvent::SessionStart, None),
            ("PreToolUse", HookEvent::PreToolUse, Some("Bash")),
            ("PostToolUse", HookEvent::PostToolUse, Some("Bash")),
            ("Stop", HookEvent::Stop, None),
        ],
        AgentKind::Cursor => &[
            ("sessionStart", HookEvent::SessionStart, None),
            ("beforeShellExecution", HookEvent::PreToolUse, None),
            ("afterShellExecution", HookEvent::PostToolUse, None),
            ("stop", HookEvent::Stop, None),
            ("sessionEnd", HookEvent::SessionEnd, None),
        ],
        AgentKind::OpenCode => &[
            ("session.created", HookEvent::SessionStart, None),
            ("tool.execute.before", HookEvent::PreToolUse, None),
            ("tool.execute.after", HookEvent::PostToolUse, None),
            ("session.deleted", HookEvent::SessionEnd, None),
        ],
    }
}

fn extract_zeroside_bin_from_command(
    cmd: &str,
    agent: AgentKind,
    event: HookEvent,
) -> Option<String> {
    let suffix = format!("hook {} {}", agent.as_str(), event.as_str());
    let pos = cmd.find(&suffix)?;
    let raw_prefix = cmd[..pos].trim();
    if raw_prefix.is_empty() {
        return None;
    }
    if let Some(stripped) = raw_prefix
        .strip_prefix('\'')
        .and_then(|s| s.strip_suffix('\''))
    {
        return Some(stripped.replace("'\\''", "'"));
    }
    if let Some(stripped) = raw_prefix
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
    {
        return Some(stripped.to_string());
    }
    Some(raw_prefix.to_string())
}

fn command_binary_exists(bin: &str) -> bool {
    if bin.is_empty() {
        return false;
    }
    if bin.contains('/') || bin.contains('\\') {
        return Path::new(bin).is_file();
    }
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&path_var).any(|dir| dir.join(bin).is_file())
}

static ATOMIC_WRITE_SEQ: AtomicU64 = AtomicU64::new(0);

fn resolve_symlink_target(path: &Path) -> PathBuf {
    let mut current = path.to_path_buf();
    for _ in 0..16 {
        let Ok(meta) = fs::symlink_metadata(&current) else {
            break;
        };
        if !meta.file_type().is_symlink() {
            break;
        }
        let Ok(target) = fs::read_link(&current) else {
            break;
        };
        current = if target.is_absolute() {
            target
        } else if let Some(parent) = current.parent() {
            parent.join(target)
        } else {
            target
        };
    }
    current
}

fn write_file_atomic_preserving_symlink(path: &Path, contents: &[u8]) -> Result<()> {
    let target = resolve_symlink_target(path);
    if let Some(parent) = target.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let existing_perms = fs::metadata(&target).ok().map(|m| m.permissions());
    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("config");
    let seq = ATOMIC_WRITE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(".{file_name}.zeroside.tmp.{}.{seq}", std::process::id());
    let tmp_path = match target.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(tmp_name),
        _ => PathBuf::from(tmp_name),
    };

    let write_res = (|| -> Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        file.write_all(contents)?;
        file.sync_all()?;
        if let Some(perms) = existing_perms {
            fs::set_permissions(&tmp_path, perms)?;
        }
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(err) = fs::rename(&tmp_path, &target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err.into());
    }

    Ok(())
}

fn format_hook_command(zeroside_bin: &str, agent: AgentKind, event: HookEvent) -> String {
    let quoted_bin = if zeroside_bin.bytes().all(|b| {
        b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/' | b':' | b'+' | b'@')
    }) {
        zeroside_bin.to_string()
    } else {
        format!("'{}'", zeroside_bin.replace('\'', "'\\''"))
    };
    format!("{quoted_bin} hook {} {}", agent.as_str(), event.as_str())
}

fn is_zeroside_event_command(cmd: &str, agent: AgentKind, event: HookEvent) -> bool {
    let suffix = format!("hook {} {}", agent.as_str(), event.as_str());
    let Some(pos) = cmd.find(&suffix) else {
        return false;
    };
    let prefix = cmd[..pos].trim();
    let tail = cmd[pos + suffix.len()..].trim();
    tail.is_empty() && prefix.to_ascii_lowercase().contains("zeroside")
}

fn ensure_object_field<'a>(
    obj: &'a mut Map<String, Value>,
    key: &str,
) -> Result<&'a mut Map<String, Value>> {
    if !obj.contains_key(key) {
        obj.insert(key.to_string(), Value::Object(Map::new()));
    }
    obj.get_mut(key)
        .and_then(Value::as_object_mut)
        .with_context(|| format!("expected `{key}` to be a JSON object"))
}

fn ensure_array_field<'a>(
    obj: &'a mut Map<String, Value>,
    key: &str,
) -> Result<&'a mut Vec<Value>> {
    if !obj.contains_key(key) {
        obj.insert(key.to_string(), Value::Array(Vec::new()));
    }
    obj.get_mut(key)
        .and_then(Value::as_array_mut)
        .with_context(|| format!("expected `{key}` to be a JSON array"))
}

/// Merges Claude Code / Codex style hooks (`hooks.<EventName>` -> `[ { matcher?, hooks: [ { type: "command", command } ] } ]`).
fn merge_nested_hooks_config(
    root_obj: &mut Map<String, Value>,
    agent: AgentKind,
    zeroside_bin: &str,
    specs: &[(&str, HookEvent, Option<&str>)],
) -> Result<bool> {
    let mut changed = false;
    let hooks_obj = ensure_object_field(root_obj, "hooks")?;

    for (event_key, event, matcher) in specs {
        let expected_cmd = format_hook_command(zeroside_bin, agent, *event);
        let event_arr = ensure_array_field(hooks_obj, event_key)?;

        let mut found = false;
        for entry in event_arr.iter_mut() {
            if let Some(inner_hooks) = entry.get_mut("hooks").and_then(Value::as_array_mut) {
                for hook in inner_hooks.iter_mut() {
                    if let Some(cmd_val) = hook.get_mut("command")
                        && let Some(cmd_str) = cmd_val.as_str()
                        && is_zeroside_event_command(cmd_str, agent, *event)
                    {
                        found = true;
                        if cmd_str != expected_cmd {
                            *cmd_val = Value::String(expected_cmd.clone());
                            changed = true;
                        }
                    }
                }
            } else if let Some(cmd_val) = entry.get_mut("command")
                && let Some(cmd_str) = cmd_val.as_str()
                && is_zeroside_event_command(cmd_str, agent, *event)
            {
                found = true;
                if cmd_str != expected_cmd {
                    *cmd_val = Value::String(expected_cmd.clone());
                    changed = true;
                }
            }
        }

        if !found {
            let mut entry = Map::new();
            if let Some(m) = matcher {
                entry.insert("matcher".into(), Value::String((*m).to_string()));
            }
            entry.insert(
                "hooks".into(),
                json!([{
                    "type": "command",
                    "command": expected_cmd,
                }]),
            );
            event_arr.push(Value::Object(entry));
            changed = true;
        }
    }

    Ok(changed)
}

/// Merges Cursor / OpenCode style hooks (`hooks.<eventKey>` -> `[ { command } ]`).
fn merge_flat_hooks_config(
    root_obj: &mut Map<String, Value>,
    agent: AgentKind,
    zeroside_bin: &str,
    specs: &[(&str, HookEvent)],
) -> Result<bool> {
    let mut changed = false;
    let hooks_obj = ensure_object_field(root_obj, "hooks")?;

    for (event_key, event) in specs {
        let expected_cmd = format_hook_command(zeroside_bin, agent, *event);
        let event_arr = ensure_array_field(hooks_obj, event_key)?;

        let mut found = false;
        for entry in event_arr.iter_mut() {
            if let Some(cmd_val) = entry.get_mut("command")
                && let Some(cmd_str) = cmd_val.as_str()
                && is_zeroside_event_command(cmd_str, agent, *event)
            {
                found = true;
                if cmd_str != expected_cmd {
                    *cmd_val = Value::String(expected_cmd.clone());
                    changed = true;
                }
            }
        }

        if !found {
            event_arr.push(json!({ "command": expected_cmd }));
            changed = true;
        }
    }

    Ok(changed)
}

/// Appends `export KEY='VALUE'` lines safely to a POSIX env file (such as `$CLAUDE_ENV_FILE`).
pub fn append_env_file(env_file: &Path, vars: &[(String, String)]) -> Result<()> {
    if vars.is_empty() {
        return Ok(());
    }

    for (key, _) in vars {
        if !is_valid_posix_env_key(key) {
            bail!("invalid environment variable name `{key}`");
        }
    }

    if let Some(parent) = env_file.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create directory {}", parent.display()))?;
    }

    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(env_file)
        .with_context(|| format!("failed to open env file {}", env_file.display()))?;

    for (key, value) in vars {
        let escaped = value.replace('\'', "'\\''");
        writeln!(file, "export {key}='{escaped}'")?;
    }

    Ok(())
}

fn is_valid_posix_env_key(key: &str) -> bool {
    let mut bytes = key.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return false;
    }
    bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

const MAX_ANCESTOR_HOPS: usize = 8;

#[derive(Debug, Clone)]
pub struct ProcessAncestorInfo {
    pub pid: u32,
    pub ppid: u32,
    pub name: String,
    pub cmd: String,
}

/// Walks the process parent chain starting at `start_pid` (up to 8 hops) to locate a known
/// parent AI coding agent executable.
///
/// Transient shell/wrapper executables (`sh`, `bash`, `zsh`, `dash`, `fish`, `ksh`, `env`,
/// `sudo`, `timeout`, `zeroside`) are skipped, and matching is performed strictly on the
/// normalized executable basename (`name` or `cmd[0]`) — never arbitrary cmdline arguments.
pub fn find_agent_ancestor_pid_in_chain(
    agent: AgentKind,
    start_pid: u32,
    processes: &[ProcessAncestorInfo],
) -> Option<u32> {
    find_agent_ancestor_pid_in_chain_with_exe(agent, start_pid, processes, &HashMap::new())
}

fn find_agent_ancestor_pid_in_chain_with_exe(
    agent: AgentKind,
    start_pid: u32,
    processes: &[ProcessAncestorInfo],
    exe_by_pid: &HashMap<u32, String>,
) -> Option<u32> {
    if start_pid <= 1 {
        return None;
    }

    let by_pid: HashMap<u32, &ProcessAncestorInfo> = processes.iter().map(|p| (p.pid, p)).collect();
    let mut visited = HashSet::new();
    let mut current_pid = start_pid;

    for _ in 0..MAX_ANCESTOR_HOPS {
        if current_pid <= 1 || !visited.insert(current_pid) {
            break;
        }
        let Some(proc_info) = by_pid.get(&current_pid) else {
            break;
        };

        let argv0 = extract_argv0(&proc_info.cmd);
        let name_base = normalize_exe_basename(&proc_info.name);
        let cmd_base = argv0.as_deref().and_then(normalize_exe_basename);
        let exe_path = exe_by_pid.get(&proc_info.pid).map(String::as_str);
        let exe_base = exe_path.and_then(normalize_exe_basename);

        if name_base.as_deref().is_some_and(is_test_runner_boundary)
            || cmd_base.as_deref().is_some_and(is_test_runner_boundary)
            || exe_base.as_deref().is_some_and(is_test_runner_boundary)
        {
            break;
        }

        let is_wrapper = name_base.as_deref().is_some_and(is_transient_wrapper_exe)
            || cmd_base.as_deref().is_some_and(is_transient_wrapper_exe)
            || exe_base.as_deref().is_some_and(is_transient_wrapper_exe);

        if !is_wrapper {
            let direct_match = name_base
                .as_deref()
                .is_some_and(|b| matches_agent_exe(agent, b))
                || cmd_base
                    .as_deref()
                    .is_some_and(|b| matches_agent_exe(agent, b))
                || exe_base
                    .as_deref()
                    .is_some_and(|b| matches_agent_exe(agent, b))
                || argv0
                    .as_deref()
                    .is_some_and(|a0| matches_agent_argv0_path(agent, a0))
                || exe_path.is_some_and(|ep| matches_agent_argv0_path(agent, ep));

            let is_bun = matches!(name_base.as_deref(), Some("bun"))
                || matches!(cmd_base.as_deref(), Some("bun"))
                || matches!(exe_base.as_deref(), Some("bun"));
            let runtime_script_match =
                (is_js_or_cursor_runtime(agent, name_base.as_deref(), cmd_base.as_deref())
                    || exe_base.as_deref().is_some_and(is_js_runtime_basename))
                    && extract_js_runtime_script_arg(&proc_info.cmd, is_bun)
                        .as_deref()
                        .is_some_and(|script| matches_runtime_script_for_agent(agent, script));

            if direct_match || runtime_script_match {
                return Some(proc_info.pid);
            }
        }

        if proc_info.ppid == current_pid {
            break;
        }
        current_pid = proc_info.ppid;
    }

    None
}

/// Safely resolves the parent-agent PID for a hook invocation.
///
/// Resolution order:
/// 1. Explicit payload fields (`agent_pid` / `pid` / `parent_pid`) if valid `u32 > 1`.
/// 2. `ZEROSIDE_AGENT_PID` environment variable if valid `u32 > 1`.
/// 3. Live process-tree ancestor walk via `sysinfo::System` up to 8 hops, matching only known
///    agent executable basenames and never returning transient shell/wrapper PIDs.
pub fn detect_agent_ancestor_pid(agent: AgentKind, raw_payload: &Value) -> Option<u32> {
    if let Some(pid) = ["agent_pid", "pid", "parent_pid"]
        .into_iter()
        .find_map(|key| raw_payload.get(key).and_then(parse_valid_pid_value))
    {
        return Some(pid);
    }

    if let Ok(env_val) = std::env::var("ZEROSIDE_AGENT_PID")
        && let Some(pid) = parse_valid_pid_str(&env_val)
    {
        return Some(pid);
    }

    detect_agent_ancestor_pid_live(agent)
}

fn detect_agent_ancestor_pid_live(agent: AgentKind) -> Option<u32> {
    let mut sys = System::new().ok()?;
    let refresh = ProcessRefreshKind::nothing()
        .with_cmd(UpdateKind::Always)
        .with_exe(UpdateKind::Always);
    for attempt in 0..6u64 {
        sys.refresh_processes_specifics(ProcessesToUpdate::All, true, refresh);
        if !sys.processes().is_empty() {
            break;
        }
        if attempt + 1 < 6 {
            std::thread::sleep(Duration::from_millis(10 * (attempt + 1)));
        }
    }

    let self_pid = std::process::id();
    let start_pid = sys
        .process(Pid::from_u32(self_pid))
        .and_then(|p| p.parent())
        .map(|p| p.as_u32())?;
    if start_pid <= 1 {
        return None;
    }

    let mut chain = Vec::with_capacity(MAX_ANCESTOR_HOPS);
    let mut exe_by_pid = HashMap::with_capacity(MAX_ANCESTOR_HOPS);
    let mut visited = HashSet::new();
    let mut current_pid = start_pid;

    for _ in 0..MAX_ANCESTOR_HOPS {
        if current_pid <= 1 || !visited.insert(current_pid) {
            break;
        }
        let Some(proc_) = sys.process(Pid::from_u32(current_pid)) else {
            break;
        };
        let ppid = proc_.parent().map(|p| p.as_u32()).unwrap_or(0);
        if let Some(exe) = proc_.exe() {
            let exe_s = exe.to_string_lossy().into_owned();
            if !exe_s.is_empty() {
                exe_by_pid.insert(current_pid, exe_s);
            }
        }
        chain.push(ProcessAncestorInfo {
            pid: current_pid,
            ppid,
            name: proc_.name().to_string_lossy().into_owned(),
            cmd: format_sysinfo_cmd(proc_.cmd()),
        });
        if ppid == current_pid {
            break;
        }
        current_pid = ppid;
    }

    find_agent_ancestor_pid_in_chain_with_exe(agent, start_pid, &chain, &exe_by_pid)
}

fn parse_valid_pid_value(val: &Value) -> Option<u32> {
    if let Some(n) = val.as_u64() {
        return u32::try_from(n).ok().filter(|&p| p > 1);
    }
    val.as_str().and_then(parse_valid_pid_str)
}

fn parse_valid_pid_str(raw: &str) -> Option<u32> {
    raw.trim().parse::<u32>().ok().filter(|&p| p > 1)
}

fn format_sysinfo_cmd(cmd: &[OsString]) -> String {
    let mut out = String::new();
    for (idx, part) in cmd.iter().enumerate() {
        if idx > 0 {
            out.push(' ');
        }
        let s = part.to_string_lossy();
        if s.is_empty()
            || s.chars()
                .any(|ch| ch.is_whitespace() || ch == '"' || ch == '\'')
        {
            out.push('\'');
            for ch in s.chars() {
                if ch == '\'' {
                    out.push_str("'\\''");
                } else {
                    out.push(ch);
                }
            }
            out.push('\'');
        } else {
            out.push_str(&s);
        }
    }
    out
}

fn extract_argv0(cmd: &str) -> Option<String> {
    next_shell_token(cmd).map(|(tok, _)| tok)
}

fn next_shell_token(input: &str) -> Option<(String, &str)> {
    let trimmed = input.trim_start();
    if trimmed.is_empty() {
        return None;
    }

    let mut token = String::new();
    let mut quote: Option<char> = None;
    let mut chars = trimmed.char_indices().peekable();
    let mut end_offset = trimmed.len();

    while let Some((idx, ch)) = chars.next() {
        match quote {
            None => {
                if ch.is_whitespace() {
                    end_offset = idx;
                    break;
                }
                if ch == '\'' || ch == '"' {
                    quote = Some(ch);
                } else if ch == '\\'
                    && chars
                        .peek()
                        .is_some_and(|&(_, next)| next == '\'' || next == '"')
                {
                    let (_, escaped) = chars.next().unwrap();
                    token.push(escaped);
                } else {
                    token.push(ch);
                }
            }
            Some('\'') => {
                if ch == '\'' {
                    quote = None;
                } else {
                    token.push(ch);
                }
            }
            Some('"') => {
                if ch == '"' {
                    quote = None;
                } else if ch == '\\' && chars.peek().is_some_and(|&(_, next)| next == '"') {
                    let (_, escaped) = chars.next().unwrap();
                    token.push(escaped);
                } else {
                    token.push(ch);
                }
            }
            Some(_) => unreachable!(),
        }
    }

    Some((token, &trimmed[end_offset..]))
}

fn is_js_runtime_flag_taking_value(flag: &str, is_bun: bool) -> bool {
    matches!(
        flag,
        "-r" | "--require"
            | "--import"
            | "--loader"
            | "--experimental-loader"
            | "-C"
            | "--conditions"
            | "--env-file"
            | "--env-file-if-exists"
            | "--input-type"
            | "--title"
            | "--redirect-warnings"
            | "--diagnostic-dir"
            | "--openssl-config"
            | "--tls-cipher-list"
            | "--icu-data-dir"
            | "--v8-pool-size"
            | "--secure-heap"
            | "--secure-heap-min"
            | "--heapsnapshot-signal"
            | "--watch-path"
            | "--cpu-prof-dir"
            | "--cpu-prof-name"
            | "--cpu-prof-interval"
            | "--heap-prof-dir"
            | "--heap-prof-name"
            | "--heap-prof-interval"
            | "--experimental-policy"
            | "--policy-integrity"
            | "--preload"
            | "--cwd"
            | "--tsconfig-override"
            | "--define"
            | "--origin"
            | "--port"
            | "--main-fields"
            | "--extension-order"
    ) || (is_bun && matches!(flag, "-c" | "--config" | "-d" | "-l" | "-p"))
}

fn extract_js_runtime_script_arg(cmd: &str, is_bun: bool) -> Option<String> {
    let (_, mut rest) = next_shell_token(cmd)?;
    let mut saw_bun_run = false;
    while let Some((tok, next_rest)) = next_shell_token(rest) {
        rest = next_rest;
        if tok == "--" {
            return next_shell_token(rest).map(|(after, _)| after);
        }
        if tok.starts_with('-') {
            let is_inline_eval = matches!(tok.as_str(), "-e" | "--eval" | "--print")
                || tok.starts_with("--eval=")
                || tok.starts_with("--print=")
                || (!tok.starts_with("--") && tok.starts_with("-e") && tok.len() > 2)
                || (!is_bun
                    && (tok == "-p"
                        || (!tok.starts_with("--") && tok.starts_with("-p") && tok.len() > 2)));
            if is_inline_eval {
                return None;
            }
            if !tok.contains('=')
                && is_js_runtime_flag_taking_value(&tok, is_bun)
                && let Some((val_tok, after_val)) = next_shell_token(rest)
                && !val_tok.starts_with('-')
            {
                rest = after_val;
            }
            continue;
        }
        if is_bun && !saw_bun_run && tok == "run" {
            saw_bun_run = true;
            continue;
        }
        return Some(tok);
    }
    None
}

fn matches_agent_argv0_path(agent: AgentKind, argv0: &str) -> bool {
    let norm = argv0.replace('\\', "/").to_ascii_lowercase();
    match agent {
        AgentKind::ClaudeCode => norm.contains("/.local/share/claude/versions/"),
        AgentKind::Cursor => norm.contains("/.local/share/cursor-agent/"),
        AgentKind::Codex | AgentKind::OpenCode => false,
    }
}

fn is_js_runtime_basename(base: &str) -> bool {
    base == "node"
        || base == "nodejs"
        || base == "bun"
        || (base.starts_with("node")
            && !base[4..].is_empty()
            && base[4..]
                .bytes()
                .all(|c| c.is_ascii_digit() || c == b'.' || c == b'-'))
}

fn normalize_exe_basename(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_matches(|c| c == '"' || c == '\'');
    if trimmed.is_empty() {
        return None;
    }
    let base = trimmed
        .rsplit(['/', '\\'])
        .find(|seg| !seg.is_empty())?
        .to_ascii_lowercase();
    let stripped = base.strip_suffix(".exe").unwrap_or(&base);
    if stripped.is_empty() {
        None
    } else {
        Some(stripped.to_string())
    }
}

fn is_transient_wrapper_exe(base: &str) -> bool {
    let trimmed = base.trim_start_matches('-');
    matches!(
        trimmed,
        "sh" | "bash" | "zsh" | "dash" | "fish" | "ksh" | "env" | "sudo" | "timeout" | "zeroside"
    )
}

fn is_test_runner_boundary(base: &str) -> bool {
    matches!(base, "cargo" | "cargo-nextest")
}

fn is_js_or_cursor_runtime(
    agent: AgentKind,
    name_base: Option<&str>,
    cmd_base: Option<&str>,
) -> bool {
    let is_js = |b: Option<&str>| b.is_some_and(is_js_runtime_basename);
    is_js(name_base)
        || is_js(cmd_base)
        || (agent == AgentKind::Cursor && matches!(cmd_base, Some("agent")))
}

fn matches_runtime_script_for_agent(agent: AgentKind, script: &str) -> bool {
    let script_base = normalize_exe_basename(script);
    let script_norm = script.replace('\\', "/").to_ascii_lowercase();
    match agent {
        AgentKind::ClaudeCode => {
            matches!(script_base.as_deref(), Some("claude" | "claude-code"))
                || script_norm.contains("/@anthropic-ai/claude-code/")
                || script_norm.contains("/.local/share/claude/versions/")
        }
        AgentKind::Codex => {
            matches!(script_base.as_deref(), Some("codex"))
                || script_norm.contains("/@openai/codex/")
        }
        AgentKind::Cursor => {
            matches!(script_base.as_deref(), Some("cursor-agent"))
                || script_norm.contains("/cursor-agent/")
                || script_norm.contains("/cursor-cli/")
        }
        AgentKind::OpenCode => {
            matches!(script_base.as_deref(), Some("opencode"))
                || script_norm.contains("/opencode-ai/")
        }
    }
}

fn matches_agent_exe(agent: AgentKind, base: &str) -> bool {
    match agent {
        AgentKind::ClaudeCode => base == "claude" || base.starts_with("claude-"),
        AgentKind::Codex => base == "codex" || base.starts_with("codex-"),
        AgentKind::Cursor => {
            base == "cursor"
                || base == "cursor-agent"
                || base == "cursor helper"
                || base.starts_with("cursor-")
                || base.starts_with("cursor ")
        }
        AgentKind::OpenCode => base == "opencode" || base.starts_with("opencode-"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn normalizes_claude_pre_tool_use_payload() {
        let payload = r#"{
            "session_id": "sess-123",
            "tool_use_id": "toolu_01ABC",
            "cwd": "/tmp/demo",
            "tool_name": "Bash",
            "tool_input": { "command": "brew install jq" }
        }"#;
        let parsed =
            parse_hook_payload(AgentKind::ClaudeCode, HookEvent::PreToolUse, payload).unwrap();
        assert_eq!(parsed.session_id.as_deref(), Some("sess-123"));
        assert_eq!(parsed.tool_use_id.as_deref(), Some("toolu_01ABC"));
        assert_eq!(parsed.tool_name.as_deref(), Some("Bash"));
        assert_eq!(parsed.command.as_deref(), Some("brew install jq"));
    }

    #[test]
    fn extracts_call_id_and_nested_tool_use_id() {
        let codex_payload = r#"{
            "conversation_id": "conv-42",
            "call_id": "call_999",
            "command": "npm install -g tsx"
        }"#;
        let parsed_codex =
            parse_hook_payload(AgentKind::Codex, HookEvent::PreToolUse, codex_payload).unwrap();
        assert_eq!(parsed_codex.session_id.as_deref(), Some("conv-42"));
        assert_eq!(parsed_codex.tool_use_id.as_deref(), Some("call_999"));
        assert_eq!(parsed_codex.command.as_deref(), Some("npm install -g tsx"));

        let nested_payload = r#"{
            "session_id": "sess-9",
            "tool_input": { "call_id": "nested_123", "cmd": "ls -la" }
        }"#;
        let parsed_nested =
            parse_hook_payload(AgentKind::Cursor, HookEvent::PreToolUse, nested_payload).unwrap();
        assert_eq!(parsed_nested.tool_use_id.as_deref(), Some("nested_123"));
        assert_eq!(parsed_nested.command.as_deref(), Some("ls -la"));
    }

    #[test]
    fn install_agent_hooks_idempotent_with_backup_and_preserves_user_config() {
        let dir = TempDir::new().unwrap();
        let claude_path = dir.path().join(".claude").join("settings.json");
        fs::create_dir_all(claude_path.parent().unwrap()).unwrap();
        let original = r#"{
  "model": "claude-sonnet-4-5",
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Write",
        "hooks": [
          { "type": "command", "command": "prettier --write" }
        ]
      }
    ]
  }
}
"#;
        fs::write(&claude_path, original).unwrap();

        let first = install_agent_hooks(AgentKind::ClaudeCode, &claude_path, "zeroside").unwrap();
        assert!(first.changed);
        let bak_path = first.backup_path.expect("expected .bak backup path");
        assert!(bak_path.exists());
        assert_eq!(fs::read_to_string(&bak_path).unwrap(), original);

        let updated: Value =
            serde_json::from_str(&fs::read_to_string(&claude_path).unwrap()).unwrap();
        assert_eq!(updated["model"], "claude-sonnet-4-5");
        let pre_hooks = updated["hooks"]["PreToolUse"].as_array().unwrap();
        assert_eq!(pre_hooks.len(), 2);
        assert_eq!(pre_hooks[0]["matcher"], "Write");
        assert_eq!(
            pre_hooks[1]["hooks"][0]["command"],
            "zeroside hook claude-code pre-tool-use"
        );
        assert_eq!(
            updated["hooks"]["SessionStart"][0]["hooks"][0]["command"],
            "zeroside hook claude-code session-start"
        );

        // Second install with same binary is idempotent (no changes, no new backup).
        fs::remove_file(&bak_path).unwrap();
        let second = install_agent_hooks(AgentKind::ClaudeCode, &claude_path, "zeroside").unwrap();
        assert!(!second.changed);
        assert!(second.backup_path.is_none());
        assert!(!bak_path.exists());
    }

    #[test]
    fn install_agent_hooks_supports_codex_cursor_opencode() {
        let dir = TempDir::new().unwrap();

        let codex_path = dir.path().join(".codex").join("hooks.json");
        let res_codex =
            install_agent_hooks(AgentKind::Codex, &codex_path, "/usr/local/bin/zeroside").unwrap();
        assert!(res_codex.changed);
        assert!(res_codex.backup_path.is_none());
        let codex_json: Value =
            serde_json::from_str(&fs::read_to_string(&codex_path).unwrap()).unwrap();
        assert_eq!(
            codex_json["hooks"]["PreToolUse"][0]["hooks"][0]["command"],
            "/usr/local/bin/zeroside hook codex pre-tool-use"
        );
        assert!(
            !install_agent_hooks(AgentKind::Codex, &codex_path, "/usr/local/bin/zeroside")
                .unwrap()
                .changed
        );

        let cursor_path = dir.path().join(".cursor").join("hooks.json");
        let res_cursor = install_agent_hooks(AgentKind::Cursor, &cursor_path, "zeroside").unwrap();
        assert!(res_cursor.changed);
        let cursor_json: Value =
            serde_json::from_str(&fs::read_to_string(&cursor_path).unwrap()).unwrap();
        assert_eq!(cursor_json["version"], 1);
        assert_eq!(
            cursor_json["hooks"]["beforeShellExecution"][0]["command"],
            "zeroside hook cursor pre-tool-use"
        );
        assert!(
            !install_agent_hooks(AgentKind::Cursor, &cursor_path, "zeroside")
                .unwrap()
                .changed
        );

        let opencode_path = dir
            .path()
            .join(".config")
            .join("opencode")
            .join("opencode.json");
        fs::create_dir_all(opencode_path.parent().unwrap()).unwrap();
        fs::write(
            &opencode_path,
            r#"{
  "$schema": "https://opencode.ai/config.json",
  "hooks": {
    "session.created": [{ "command": "zeroside hook opencode session-start" }],
    "tool.execute.before": [{ "command": "zeroside hook opencode pre-tool-use" }],
    "custom": [{ "command": "echo keep-me" }]
  }
}"#,
        )
        .unwrap();
        let res_oc = install_agent_hooks(AgentKind::OpenCode, &opencode_path, "zeroside").unwrap();
        assert!(res_oc.changed);
        assert!(res_oc.backup_path.is_some());
        let oc_json: Value =
            serde_json::from_str(&fs::read_to_string(&opencode_path).unwrap()).unwrap();
        assert_eq!(oc_json["$schema"], "https://opencode.ai/config.json");
        assert!(oc_json["hooks"].get("session.created").is_none());
        assert!(oc_json["hooks"].get("tool.execute.before").is_none());
        assert_eq!(oc_json["hooks"]["custom"][0]["command"], "echo keep-me");

        let plugin_path = opencode_plugin_path(&opencode_path);
        assert!(plugin_path.is_file());
        let plugin_src = fs::read_to_string(&plugin_path).unwrap();
        assert!(plugin_src.contains("import { spawnSync } from \"node:child_process\";"));
        assert!(plugin_src.contains("export const ZerosidePlugin = async () =>"));
        assert!(plugin_src.contains("session.created"));
        assert!(plugin_src.contains("session.deleted"));
        assert!(plugin_src.contains("tool.execute.before"));
        assert!(plugin_src.contains("tool.execute.after"));
        assert!(plugin_src.contains("output?.args?.command ?? input?.args?.command"));
        assert!(
            !install_agent_hooks(AgentKind::OpenCode, &opencode_path, "zeroside")
                .unwrap()
                .changed
        );
    }

    #[test]
    fn append_env_file_escapes_single_quotes_and_appends() {
        let dir = TempDir::new().unwrap();
        let env_path = dir.path().join("nested").join("claude.env");

        append_env_file(
            &env_path,
            &[
                ("ZEROSIDE_SESSION_ID".into(), "01JABC".into()),
                ("TRICKY_VAR".into(), "a'b $(rm -rf /) \"x\"".into()),
            ],
        )
        .unwrap();

        append_env_file(&env_path, &[("SECOND_VAR".into(), "ok".into())]).unwrap();

        let contents = fs::read_to_string(&env_path).unwrap();
        assert_eq!(
            contents,
            "export ZEROSIDE_SESSION_ID='01JABC'\nexport TRICKY_VAR='a'\\''b $(rm -rf /) \"x\"'\nexport SECOND_VAR='ok'\n"
        );

        assert!(append_env_file(&env_path, &[("BAD KEY".into(), "1".into())]).is_err());
    }

    static AGENT_PID_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    struct EnvVarGuard {
        key: &'static str,
        prev: Option<OsString>,
    }

    impl EnvVarGuard {
        fn set(key: &'static str, value: &str) -> Self {
            let prev = std::env::var_os(key);
            // SAFETY: serialized via `AGENT_PID_ENV_LOCK` across all tests touching this env var.
            unsafe { std::env::set_var(key, value) };
            Self { key, prev }
        }

        fn unset(key: &'static str) -> Self {
            let prev = std::env::var_os(key);
            // SAFETY: serialized via `AGENT_PID_ENV_LOCK` across all tests touching this env var.
            unsafe { std::env::remove_var(key) };
            Self { key, prev }
        }
    }

    impl Drop for EnvVarGuard {
        fn drop(&mut self) {
            match &self.prev {
                Some(v) => {
                    // SAFETY: serialized via `AGENT_PID_ENV_LOCK` across all tests touching this env var.
                    unsafe { std::env::set_var(self.key, v) };
                }
                None => {
                    // SAFETY: serialized via `AGENT_PID_ENV_LOCK` across all tests touching this env var.
                    unsafe { std::env::remove_var(self.key) };
                }
            }
        }
    }

    #[test]
    fn find_agent_ancestor_skips_zsh_wrapper_and_finds_agent() {
        let procs = vec![
            ProcessAncestorInfo {
                pid: 400,
                ppid: 300,
                name: "zeroside".into(),
                cmd: "/usr/local/bin/zeroside hook claude-code session-start".into(),
            },
            ProcessAncestorInfo {
                pid: 300,
                ppid: 200,
                name: "zsh".into(),
                cmd: "-zsh -c zeroside hook claude-code session-start".into(),
            },
            ProcessAncestorInfo {
                pid: 200,
                ppid: 1,
                name: "claude".into(),
                cmd: "/opt/homebrew/bin/claude --dangerously-skip-permissions".into(),
            },
        ];

        assert_eq!(
            find_agent_ancestor_pid_in_chain(AgentKind::ClaudeCode, 400, &procs),
            Some(200)
        );
        // Also works for codex, cursor (including Cursor Helper / .exe), and opencode.
        let multi = vec![
            ProcessAncestorInfo {
                pid: 10,
                ppid: 20,
                name: "sh".into(),
                cmd: "sh -c zeroside".into(),
            },
            ProcessAncestorInfo {
                pid: 20,
                ppid: 30,
                name: "Cursor Helper".into(),
                cmd: "\"/Applications/Cursor.app/Contents/Frameworks/Cursor Helper.app/Contents/MacOS/Cursor Helper\" --type=renderer".into(),
            },
            ProcessAncestorInfo {
                pid: 30,
                ppid: 40,
                name: "codex-x86_64".into(),
                cmd: "C:\\tools\\codex.exe".into(),
            },
            ProcessAncestorInfo {
                pid: 40,
                ppid: 1,
                name: "node".into(),
                cmd: "/usr/local/bin/opencode serve".into(),
            },
        ];
        assert_eq!(
            find_agent_ancestor_pid_in_chain(AgentKind::Cursor, 10, &multi),
            Some(20)
        );
        assert_eq!(
            find_agent_ancestor_pid_in_chain(AgentKind::Codex, 10, &multi),
            Some(30)
        );
        assert_eq!(
            find_agent_ancestor_pid_in_chain(AgentKind::OpenCode, 10, &multi),
            Some(40)
        );
    }

    #[test]
    fn find_agent_ancestor_ignores_false_positive_cmdline_args() {
        let procs = vec![
            ProcessAncestorInfo {
                pid: 500,
                ppid: 400,
                name: "bash".into(),
                cmd: "/bin/bash -c 'echo claude && /usr/bin/claude-fake'".into(),
            },
            ProcessAncestorInfo {
                pid: 400,
                ppid: 300,
                name: "python3".into(),
                cmd: "python3 /tmp/claude/runner.py --agent=claude".into(),
            },
            ProcessAncestorInfo {
                pid: 300,
                ppid: 200,
                name: "env".into(),
                cmd: "env AGENT=codex bash /tmp/codex".into(),
            },
            ProcessAncestorInfo {
                pid: 200,
                ppid: 1,
                name: "my-claude".into(),
                cmd: "/usr/local/bin/my-claude --not-real-claude".into(),
            },
        ];

        assert_eq!(
            find_agent_ancestor_pid_in_chain(AgentKind::ClaudeCode, 500, &procs),
            None
        );
        assert_eq!(
            find_agent_ancestor_pid_in_chain(AgentKind::Codex, 500, &procs),
            None
        );

        // Node/Bun-launched agent packages and Cursor CLI `agent` symlink DO match,
        // while unrelated Node MCP servers (`codegraph-remote`) and `cargo` test boundaries do NOT.
        let node_codex = vec![
            ProcessAncestorInfo {
                pid: 602,
                ppid: 601,
                name: "sh".into(),
                cmd: "/bin/sh -c zeroside hook codex session-start".into(),
            },
            ProcessAncestorInfo {
                pid: 601,
                ppid: 1,
                name: "node".into(),
                cmd: "/opt/homebrew/bin/node --no-warnings /Users/u/.npm/lib/node_modules/@openai/codex/bin/codex.js".into(),
            },
        ];
        assert_eq!(
            find_agent_ancestor_pid_in_chain(AgentKind::Codex, 602, &node_codex),
            Some(601)
        );
        assert_eq!(
            find_agent_ancestor_pid_in_chain(AgentKind::ClaudeCode, 602, &node_codex),
            None
        );

        let cursor_agent_symlink = vec![
            ProcessAncestorInfo {
                pid: 702,
                ppid: 701,
                name: "sh".into(),
                cmd: "/bin/sh -c zeroside hook cursor session-start".into(),
            },
            ProcessAncestorInfo {
                pid: 701,
                ppid: 1,
                name: "node".into(),
                cmd: "/Users/u/.local/bin/agent --disable-sigusr1 --use-system-ca /Users/u/.local/share/cursor-agent/versions/2026.12.10/index.js acp".into(),
            },
        ];
        assert_eq!(
            find_agent_ancestor_pid_in_chain(AgentKind::Cursor, 702, &cursor_agent_symlink),
            Some(701)
        );

        // Node/Bun value-taking flags (-r, --require, --import, --preload, bun run) and
        // direct resolved versioned Claude binary paths must also resolve accurately.
        let node_preload_claude = vec![
            ProcessAncestorInfo {
                pid: 752,
                ppid: 751,
                name: "zsh".into(),
                cmd: "zsh -c zeroside hook claude-code session-start".into(),
            },
            ProcessAncestorInfo {
                pid: 751,
                ppid: 1,
                name: "node".into(),
                cmd: format_sysinfo_cmd(&[
                    OsString::from("/opt/homebrew/bin/node"),
                    OsString::from("-r"),
                    OsString::from("/Users/u/My Preloads/preload.js"),
                    OsString::from("--import"),
                    OsString::from("./otel.mjs"),
                    OsString::from(
                        "/Users/u/Library/Application Support/@anthropic-ai/claude-code/cli.js",
                    ),
                    OsString::from("-p"),
                    OsString::from("mcp-server"),
                ]),
            },
        ];
        assert_eq!(
            find_agent_ancestor_pid_in_chain(AgentKind::ClaudeCode, 752, &node_preload_claude),
            Some(751)
        );

        let bun_run_codex = vec![
            ProcessAncestorInfo {
                pid: 762,
                ppid: 761,
                name: "sh".into(),
                cmd: "sh -c zeroside hook codex session-start".into(),
            },
            ProcessAncestorInfo {
                pid: 761,
                ppid: 1,
                name: "bun".into(),
                cmd: "bun run --preload ./hook.ts /Users/u/.bun/install/global/node_modules/@openai/codex/bin/codex.js".into(),
            },
        ];
        assert_eq!(
            find_agent_ancestor_pid_in_chain(AgentKind::Codex, 762, &bun_run_codex),
            Some(761)
        );

        let resolved_claude_version_bin = vec![
            ProcessAncestorInfo {
                pid: 772,
                ppid: 771,
                name: "zsh".into(),
                cmd: "zsh -c zeroside hook claude-code session-start".into(),
            },
            ProcessAncestorInfo {
                pid: 771,
                ppid: 1,
                name: "2.1.76".into(),
                cmd: "/Users/u/.local/share/claude/versions/2.1.76 --input-format stream-json"
                    .into(),
            },
        ];
        assert_eq!(
            find_agent_ancestor_pid_in_chain(
                AgentKind::ClaudeCode,
                772,
                &resolved_claude_version_bin
            ),
            Some(771)
        );

        let cargo_boundary = vec![
            ProcessAncestorInfo {
                pid: 804,
                ppid: 803,
                name: "e2e_v03-1234".into(),
                cmd: "target/debug/deps/e2e_v03-1234".into(),
            },
            ProcessAncestorInfo {
                pid: 803,
                ppid: 802,
                name: "cargo".into(),
                cmd: "cargo test --workspace".into(),
            },
            ProcessAncestorInfo {
                pid: 802,
                ppid: 1,
                name: "claude".into(),
                cmd: "/opt/homebrew/bin/claude".into(),
            },
        ];
        assert_eq!(
            find_agent_ancestor_pid_in_chain(AgentKind::ClaudeCode, 804, &cargo_boundary),
            None
        );
    }

    #[test]
    fn find_agent_ancestor_guards_cycles_and_hop_limit() {
        let cyclic = vec![
            ProcessAncestorInfo {
                pid: 100,
                ppid: 200,
                name: "zsh".into(),
                cmd: "zsh".into(),
            },
            ProcessAncestorInfo {
                pid: 200,
                ppid: 100,
                name: "bash".into(),
                cmd: "bash".into(),
            },
        ];
        assert_eq!(
            find_agent_ancestor_pid_in_chain(AgentKind::ClaudeCode, 100, &cyclic),
            None
        );

        // Agent at hop 9 (beyond 8-hop limit) is not reached.
        let mut deep_chain = Vec::new();
        for i in 0..8u32 {
            deep_chain.push(ProcessAncestorInfo {
                pid: 100 + i,
                ppid: 101 + i,
                name: "zsh".into(),
                cmd: "zsh".into(),
            });
        }
        deep_chain.push(ProcessAncestorInfo {
            pid: 108,
            ppid: 1,
            name: "claude".into(),
            cmd: "claude".into(),
        });
        assert_eq!(
            find_agent_ancestor_pid_in_chain(AgentKind::ClaudeCode, 100, &deep_chain),
            None
        );

        // Agent at hop 8 (index 7) IS reached.
        deep_chain[7].name = "claude-code".into();
        deep_chain[7].cmd = "/usr/local/bin/claude-code".into();
        assert_eq!(
            find_agent_ancestor_pid_in_chain(AgentKind::ClaudeCode, 100, &deep_chain),
            Some(107)
        );
    }

    #[test]
    fn find_agent_ancestor_returns_none_when_missing_or_root_pid() {
        let procs = vec![ProcessAncestorInfo {
            pid: 50,
            ppid: 1,
            name: "tmux".into(),
            cmd: "tmux: server".into(),
        }];
        assert_eq!(
            find_agent_ancestor_pid_in_chain(AgentKind::ClaudeCode, 50, &procs),
            None
        );
        assert_eq!(
            find_agent_ancestor_pid_in_chain(AgentKind::ClaudeCode, 1, &procs),
            None
        );
        assert_eq!(
            find_agent_ancestor_pid_in_chain(AgentKind::ClaudeCode, 0, &procs),
            None
        );
    }

    #[test]
    fn detect_agent_ancestor_pid_checks_payload_env_and_live_fallback() {
        let _lock = AGENT_PID_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _env_clear = EnvVarGuard::unset("ZEROSIDE_AGENT_PID");

        // 1. Payload fields take priority (agent_pid > pid > parent_pid) and reject <= 1.
        assert_eq!(
            detect_agent_ancestor_pid(
                AgentKind::ClaudeCode,
                &json!({ "agent_pid": 4242, "pid": 5555, "parent_pid": 6666 })
            ),
            Some(4242)
        );
        assert_eq!(
            detect_agent_ancestor_pid(
                AgentKind::Codex,
                &json!({ "agent_pid": 1, "pid": 5555, "parent_pid": 6666 })
            ),
            Some(5555)
        );
        assert_eq!(
            detect_agent_ancestor_pid(AgentKind::Cursor, &json!({ "parent_pid": "7777" })),
            Some(7777)
        );

        // 2. ZEROSIDE_AGENT_PID env var fallback when payload has no valid PID.
        {
            let _env_set = EnvVarGuard::set("ZEROSIDE_AGENT_PID", "8888");
            assert_eq!(
                detect_agent_ancestor_pid(AgentKind::OpenCode, &json!({ "pid": 0 })),
                Some(8888)
            );
        }
        {
            let _env_invalid = EnvVarGuard::set("ZEROSIDE_AGENT_PID", "1");
            let detected = detect_agent_ancestor_pid(AgentKind::OpenCode, &json!({}));
            assert_ne!(detected, Some(1));
            assert_ne!(detected, Some(std::process::id()));
        }

        // 3. Live fallback with no payload/env never returns self or a transient shell/test PID;
        // in standard test runners without an agent ancestor, returns None.
        let mut sys = System::new().unwrap();
        sys.refresh_processes_specifics(
            ProcessesToUpdate::All,
            true,
            ProcessRefreshKind::nothing().with_cmd(UpdateKind::Always),
        );
        let parent_pid = sys
            .process(Pid::from_u32(std::process::id()))
            .and_then(|p| p.parent())
            .map(|p| p.as_u32());
        let live = detect_agent_ancestor_pid(AgentKind::OpenCode, &json!({}));
        assert_ne!(live, Some(std::process::id()));
        assert_ne!(live, Some(1));
        if let Some(ppid) = parent_pid
            && let Some(parent_proc) = sys.process(Pid::from_u32(ppid))
        {
            let parent_name = parent_proc.name().to_string_lossy().to_ascii_lowercase();
            if !parent_name.starts_with("opencode") {
                assert_ne!(live, Some(ppid));
            }
        }
        if !sys.processes().values().any(|p| {
            let n = p.name().to_string_lossy().to_ascii_lowercase();
            let c = p
                .cmd()
                .first()
                .map(|s| s.to_string_lossy().to_ascii_lowercase())
                .unwrap_or_default();
            n.contains("opencode") || c.contains("opencode")
        }) {
            assert_eq!(live, None);
        }
    }

    #[test]
    fn parse_hook_payload_supports_agent_aliases_and_preserves_precedence() {
        let opencode = r#"{
            "sessionID": "oc-11",
            "properties": { "info": { "id": "fallback-id" } },
            "args": { "command": "pnpm add -g tsx" }
        }"#;
        let parsed_oc =
            parse_hook_payload(AgentKind::OpenCode, HookEvent::PreToolUse, opencode).unwrap();
        assert_eq!(parsed_oc.session_id.as_deref(), Some("oc-11"));
        assert_eq!(parsed_oc.command.as_deref(), Some("pnpm add -g tsx"));

        let opencode_nested = r#"{
            "properties": { "info": { "id": "oc-prop-22" } },
            "tool_args": { "command": "cargo install ripgrep" }
        }"#;
        let parsed_nested =
            parse_hook_payload(AgentKind::OpenCode, HookEvent::PreToolUse, opencode_nested)
                .unwrap();
        assert_eq!(parsed_nested.session_id.as_deref(), Some("oc-prop-22"));
        assert_eq!(
            parsed_nested.command.as_deref(),
            Some("cargo install ripgrep")
        );

        let cursor_gen = r#"{
            "generation_id": "gen-33",
            "composer_id": "comp-44",
            "input": { "command": "npm install -g eslint" }
        }"#;
        let parsed_cursor =
            parse_hook_payload(AgentKind::Cursor, HookEvent::PreToolUse, cursor_gen).unwrap();
        assert_eq!(parsed_cursor.session_id.as_deref(), Some("gen-33"));
        assert_eq!(
            parsed_cursor.command.as_deref(),
            Some("npm install -g eslint")
        );

        let composer_only = r#"{
            "composer_id": "comp-44",
            "tool_input": { "input": "uv tool install ruff" }
        }"#;
        let parsed_comp =
            parse_hook_payload(AgentKind::Cursor, HookEvent::PreToolUse, composer_only).unwrap();
        assert_eq!(parsed_comp.session_id.as_deref(), Some("comp-44"));
        assert_eq!(parsed_comp.command.as_deref(), Some("uv tool install ruff"));

        // Precedence preserved: session_id > conversation_id > aliases; tool_input.command > command > aliases.
        let precedence = r#"{
            "session_id": "primary-sess",
            "sessionID": "alias-sess",
            "tool_input": { "command": "primary-cmd", "input": "alias-input" },
            "command": "top-cmd",
            "args": { "command": "args-cmd" }
        }"#;
        let parsed_prec =
            parse_hook_payload(AgentKind::ClaudeCode, HookEvent::PreToolUse, precedence).unwrap();
        assert_eq!(parsed_prec.session_id.as_deref(), Some("primary-sess"));
        assert_eq!(parsed_prec.command.as_deref(), Some("primary-cmd"));
    }

    #[test]
    fn inspect_and_uninstall_hooks_preserves_user_hooks_and_is_idempotent() {
        let dir = TempDir::new().unwrap();
        let fake_bin = dir.path().join("zeroside");
        fs::write(&fake_bin, "#!/bin/sh\nexit 0\n").unwrap();
        let bin_str = fake_bin.to_string_lossy().to_string();

        // 1. ClaudeCode: install alongside user hook, inspect, partial edit, uninstall
        let claude_path = dir.path().join(".claude").join("settings.json");
        fs::create_dir_all(claude_path.parent().unwrap()).unwrap();
        fs::write(
            &claude_path,
            r#"{
  "model": "claude-sonnet-4-5",
  "hooks": {
    "PreToolUse": [
      { "matcher": "Write", "hooks": [{ "type": "command", "command": "prettier --write" }] }
    ]
  }
}
"#,
        )
        .unwrap();

        install_agent_hooks(AgentKind::ClaudeCode, &claude_path, &bin_str).unwrap();
        let detail = inspect_agent_hooks(AgentKind::ClaudeCode, &claude_path);
        assert!(detail.detected);
        assert!(detail.configured);
        assert_eq!(detail.configured_events, 5);
        assert_eq!(detail.expected_events, 5);
        assert_eq!(detail.configured_bin.as_deref(), Some(bin_str.as_str()));
        assert!(detail.bin_exists);

        // Partial hook removal breaks configured=true
        let mut partial: Value =
            serde_json::from_str(&fs::read_to_string(&claude_path).unwrap()).unwrap();
        partial["hooks"].as_object_mut().unwrap().remove("Stop");
        fs::write(
            &claude_path,
            serde_json::to_string_pretty(&partial).unwrap(),
        )
        .unwrap();
        let partial_detail = inspect_agent_hooks(AgentKind::ClaudeCode, &claude_path);
        assert!(!partial_detail.configured);
        assert_eq!(partial_detail.configured_events, 4);

        // Uninstall removes remaining zeroside hooks but preserves model & user PreToolUse hook
        let unres = uninstall_agent_hooks(AgentKind::ClaudeCode, &claude_path).unwrap();
        assert!(unres.changed);
        assert_eq!(unres.removed_count, 4);
        assert!(unres.backup_path.is_some());

        let after: Value =
            serde_json::from_str(&fs::read_to_string(&claude_path).unwrap()).unwrap();
        assert_eq!(after["model"], "claude-sonnet-4-5");
        let pre = after["hooks"]["PreToolUse"].as_array().unwrap();
        assert_eq!(pre.len(), 1);
        assert_eq!(pre[0]["hooks"][0]["command"], "prettier --write");
        assert!(after["hooks"].get("SessionStart").is_none());

        // Idempotent second uninstall
        let unres2 = uninstall_agent_hooks(AgentKind::ClaudeCode, &claude_path).unwrap();
        assert!(!unres2.changed);
        assert_eq!(unres2.removed_count, 0);
        assert!(unres2.backup_path.is_none());

        // 2. Cursor flat hooks uninstall removes empty hooks object cleanly
        let cursor_path = dir.path().join(".cursor").join("hooks.json");
        install_agent_hooks(AgentKind::Cursor, &cursor_path, "/nonexistent/zeroside").unwrap();
        let cursor_detail = inspect_agent_hooks(AgentKind::Cursor, &cursor_path);
        assert!(cursor_detail.configured);
        assert!(!cursor_detail.bin_exists);
        let cursor_un = uninstall_agent_hooks(AgentKind::Cursor, &cursor_path).unwrap();
        assert!(cursor_un.changed);
        assert_eq!(cursor_un.removed_count, 5);
        let cursor_after: Value =
            serde_json::from_str(&fs::read_to_string(&cursor_path).unwrap()).unwrap();
        assert_eq!(cursor_after["version"], 1);
        assert!(cursor_after.get("hooks").is_none());
        // 3. OpenCode plugin install, inspect (including stale legacy hooks), and uninstall without opencode.json
        let oc_dir = dir.path().join(".config").join("opencode");
        let oc_cfg = oc_dir.join("opencode.json");
        fs::create_dir_all(&oc_dir).unwrap();
        fs::write(
            &oc_cfg,
            r#"{
  "$schema": "https://opencode.ai/config.json",
  "hooks": {
    "session.created": [{ "command": "zeroside hook opencode session-start" }]
  }
}"#,
        )
        .unwrap();

        // Stale legacy hooks without plugin -> configured=false
        let oc_stale = inspect_agent_hooks(AgentKind::OpenCode, &oc_cfg);
        assert!(!oc_stale.configured);
        assert_eq!(oc_stale.configured_events, 0);

        let oc_inst = install_agent_hooks(AgentKind::OpenCode, &oc_cfg, &bin_str).unwrap();
        assert!(oc_inst.changed);
        assert!(oc_inst.backup_path.is_some());
        let oc_after_inst: Value =
            serde_json::from_str(&fs::read_to_string(&oc_cfg).unwrap()).unwrap();
        assert!(oc_after_inst.get("hooks").is_none());
        assert_eq!(oc_after_inst["$schema"], "https://opencode.ai/config.json");

        let oc_detail = inspect_agent_hooks(AgentKind::OpenCode, &oc_cfg);
        assert!(oc_detail.detected);
        assert!(oc_detail.configured);
        assert_eq!(oc_detail.configured_events, 4);
        assert_eq!(oc_detail.expected_events, 4);
        assert_eq!(oc_detail.configured_bin.as_deref(), Some(bin_str.as_str()));
        assert!(oc_detail.bin_exists);

        // Even if opencode.json is deleted, uninstall still removes plugins/zeroside.ts
        fs::remove_file(&oc_cfg).unwrap();
        let oc_un = uninstall_agent_hooks(AgentKind::OpenCode, &oc_cfg).unwrap();
        assert!(oc_un.changed);
        assert_eq!(oc_un.removed_count, 4);
        assert!(!opencode_plugin_path(&oc_cfg).exists());
        let oc_un2 = uninstall_agent_hooks(AgentKind::OpenCode, &oc_cfg).unwrap();
        assert!(!oc_un2.changed);
        assert_eq!(oc_un2.removed_count, 0);
    }

    #[cfg(unix)]
    #[test]
    fn install_and_uninstall_preserve_symlink_target() {
        let dir = TempDir::new().unwrap();

        // 1. OpenCode symlinked opencode.json: legacy hooks cleanup preserves symlink target.
        let real_oc = dir.path().join("dotfiles").join("opencode.json");
        fs::create_dir_all(real_oc.parent().unwrap()).unwrap();
        fs::write(
            &real_oc,
            r#"{
  "$schema": "https://opencode.ai/config.json",
  "hooks": {
    "session.created": [{ "command": "zeroside hook opencode session-start" }]
  }
}"#,
        )
        .unwrap();

        let link_oc = dir
            .path()
            .join(".config")
            .join("opencode")
            .join("opencode.json");
        fs::create_dir_all(link_oc.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&real_oc, &link_oc).unwrap();

        let oc_res = install_agent_hooks(AgentKind::OpenCode, &link_oc, "zeroside").unwrap();
        assert!(oc_res.changed);
        assert!(
            fs::symlink_metadata(&link_oc)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        let cleaned_oc: Value =
            serde_json::from_str(&fs::read_to_string(&real_oc).unwrap()).unwrap();
        assert!(cleaned_oc.get("hooks").is_none());
        assert!(opencode_plugin_path(&link_oc).is_file());

        let oc_un = uninstall_agent_hooks(AgentKind::OpenCode, &link_oc).unwrap();
        assert!(oc_un.changed);
        assert!(!opencode_plugin_path(&link_oc).exists());
        assert!(
            fs::symlink_metadata(&link_oc)
                .unwrap()
                .file_type()
                .is_symlink()
        );

        // 2. Cursor symlinked hooks.json: install & uninstall both preserve symlink target.
        let real_cursor = dir.path().join("dotfiles").join("cursor-hooks.json");
        fs::write(&real_cursor, r#"{"version":1}"#).unwrap();
        let link_cursor = dir.path().join(".cursor").join("hooks.json");
        fs::create_dir_all(link_cursor.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&real_cursor, &link_cursor).unwrap();

        let cur_res = install_agent_hooks(AgentKind::Cursor, &link_cursor, "zeroside").unwrap();
        assert!(cur_res.changed);
        assert!(
            fs::symlink_metadata(&link_cursor)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        let installed_cur: Value =
            serde_json::from_str(&fs::read_to_string(&real_cursor).unwrap()).unwrap();
        assert!(installed_cur["hooks"]["beforeShellExecution"].is_array());

        let cur_un = uninstall_agent_hooks(AgentKind::Cursor, &link_cursor).unwrap();
        assert!(cur_un.changed);
        assert!(
            fs::symlink_metadata(&link_cursor)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        let uninstalled_cur: Value =
            serde_json::from_str(&fs::read_to_string(&real_cursor).unwrap()).unwrap();
        assert!(uninstalled_cur.get("hooks").is_none());
    }

    #[test]
    fn ancestor_js_runtime_handles_mid_token_quotes_inline_eval_and_exe_fallback() {
        let formatted = format_sysinfo_cmd(&[
            OsString::from("/opt/homebrew/bin/node"),
            OsString::from("--title=\"my app\""),
            OsString::from("--define=FOO='bar baz'"),
            OsString::from("-r"),
            OsString::from("/Users/Jack Wang/preload.js"),
            OsString::from("/Users/Jack Wang/.npm/@anthropic-ai/claude-code/cli.js"),
        ]);
        let chain = vec![
            ProcessAncestorInfo {
                pid: 300,
                ppid: 200,
                name: "zsh".into(),
                cmd: "zsh -c zeroside".into(),
            },
            ProcessAncestorInfo {
                pid: 200,
                ppid: 1,
                name: "node".into(),
                cmd: formatted,
            },
        ];
        assert_eq!(
            find_agent_ancestor_pid_in_chain(AgentKind::ClaudeCode, 300, &chain),
            Some(200)
        );

        // Inline `node -e` / `--eval` with trailing agent path as `process.argv` data must NOT match.
        for eval_cmd in [
            "node -e 'console.log(process.argv[1])' /usr/local/lib/node_modules/@anthropic-ai/claude-code/cli.js",
            "node --eval=1 /usr/local/lib/node_modules/@anthropic-ai/claude-code/cli.js",
            "node -p '1' /opt/homebrew/lib/node_modules/@openai/codex/bin/codex.js",
        ] {
            let eval_chain = vec![ProcessAncestorInfo {
                pid: 201,
                ppid: 1,
                name: "node".into(),
                cmd: eval_cmd.into(),
            }];
            assert_eq!(
                find_agent_ancestor_pid_in_chain(AgentKind::ClaudeCode, 201, &eval_chain),
                None,
                "inline eval `{eval_cmd}` must not match ClaudeCode"
            );
            assert_eq!(
                find_agent_ancestor_pid_in_chain(AgentKind::Codex, 201, &eval_chain),
                None,
                "inline eval `{eval_cmd}` must not match Codex"
            );
        }

        // Native `~/.local/share/claude/versions/<ver>` binary whose `process.title` mutated `cmd[0]`
        // is still recognized via `exe_by_pid`.
        let mutated_chain = vec![ProcessAncestorInfo {
            pid: 202,
            ppid: 1,
            name: "2.1.357".into(),
            cmd: "my-custom-session-title".into(),
        }];
        let exe_map = HashMap::from([(
            202u32,
            "/Users/u/.local/share/claude/versions/2.1.357".to_string(),
        )]);
        assert_eq!(
            find_agent_ancestor_pid_in_chain_with_exe(
                AgentKind::ClaudeCode,
                202,
                &mutated_chain,
                &exe_map,
            ),
            Some(202)
        );
    }
}
