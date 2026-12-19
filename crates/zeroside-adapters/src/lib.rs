use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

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
        .and_then(|v| v.as_str())
        .map(str::to_string);

    let tool_use_id = extract_tool_use_id(&raw);

    let cwd = raw
        .get("cwd")
        .and_then(|v| v.as_str())
        .map(PathBuf::from);

    let tool_name = raw
        .get("tool_name")
        .and_then(|v| v.as_str())
        .map(str::to_string);

    let command = raw
        .get("tool_input")
        .and_then(|ti| ti.get("command").or_else(|| ti.get("cmd")))
        .or_else(|| raw.get("command"))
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
        AgentKind::OpenCode => merge_flat_hooks_config(
            root_obj,
            agent,
            bin,
            &[
                ("session.created", HookEvent::SessionStart),
                ("tool.execute.before", HookEvent::PreToolUse),
                ("tool.execute.after", HookEvent::PostToolUse),
                ("session.deleted", HookEvent::SessionEnd),
            ],
        )?,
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
    fs::write(config_path, rendered)
        .with_context(|| format!("failed to write {}", config_path.display()))?;

    Ok(HookInstallResult {
        agent,
        config_path: config_path.to_path_buf(),
        backup_path,
        changed: true,
    })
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

        let updated: Value = serde_json::from_str(&fs::read_to_string(&claude_path).unwrap()).unwrap();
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
        let res_codex = install_agent_hooks(AgentKind::Codex, &codex_path, "/usr/local/bin/zeroside").unwrap();
        assert!(res_codex.changed);
        assert!(res_codex.backup_path.is_none());
        let codex_json: Value = serde_json::from_str(&fs::read_to_string(&codex_path).unwrap()).unwrap();
        assert_eq!(
            codex_json["hooks"]["PreToolUse"][0]["hooks"][0]["command"],
            "/usr/local/bin/zeroside hook codex pre-tool-use"
        );
        assert!(!install_agent_hooks(AgentKind::Codex, &codex_path, "/usr/local/bin/zeroside").unwrap().changed);

        let cursor_path = dir.path().join(".cursor").join("hooks.json");
        let res_cursor = install_agent_hooks(AgentKind::Cursor, &cursor_path, "zeroside").unwrap();
        assert!(res_cursor.changed);
        let cursor_json: Value = serde_json::from_str(&fs::read_to_string(&cursor_path).unwrap()).unwrap();
        assert_eq!(cursor_json["version"], 1);
        assert_eq!(
            cursor_json["hooks"]["beforeShellExecution"][0]["command"],
            "zeroside hook cursor pre-tool-use"
        );
        assert!(!install_agent_hooks(AgentKind::Cursor, &cursor_path, "zeroside").unwrap().changed);

        let opencode_path = dir.path().join(".config").join("opencode").join("opencode.json");
        fs::create_dir_all(opencode_path.parent().unwrap()).unwrap();
        fs::write(&opencode_path, r#"{"$schema": "https://opencode.ai/config.json"}"#).unwrap();
        let res_oc = install_agent_hooks(AgentKind::OpenCode, &opencode_path, "zeroside").unwrap();
        assert!(res_oc.changed);
        assert!(res_oc.backup_path.is_some());
        let oc_json: Value = serde_json::from_str(&fs::read_to_string(&opencode_path).unwrap()).unwrap();
        assert_eq!(oc_json["$schema"], "https://opencode.ai/config.json");
        assert_eq!(
            oc_json["hooks"]["tool.execute.before"][0]["command"],
            "zeroside hook opencode pre-tool-use"
        );
        assert!(!install_agent_hooks(AgentKind::OpenCode, &opencode_path, "zeroside").unwrap().changed);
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
}
