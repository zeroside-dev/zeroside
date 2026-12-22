use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

pub fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn new_id() -> String {
    ulid::Ulid::generate().to_string()
}

/// Returns a short, high-entropy display handle for a ULID by taking its trailing random characters
/// (ULIDs encode timestamps in the first 10 characters, so leading prefixes collide within a second).
pub fn short_id(id: &str) -> &str {
    let len = id.len();
    if len <= 8 { id } else { &id[len - 8..] }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RootKind {
    Session,
    Worktree,
    UserPin,
}

impl RootKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Session => "session",
            Self::Worktree => "worktree",
            Self::UserPin => "user_pin",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "session" => Some(Self::Session),
            "worktree" => Some(Self::Worktree),
            "user_pin" => Some(Self::UserPin),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RootStatus {
    Active,
    Ended,
    Crashed,
    Cleaned,
}

impl RootStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Ended => "ended",
            Self::Crashed => "crashed",
            Self::Cleaned => "cleaned",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "active" => Some(Self::Active),
            "ended" => Some(Self::Ended),
            "crashed" => Some(Self::Crashed),
            "cleaned" => Some(Self::Cleaned),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GcRoot {
    pub id: String,
    pub kind: RootKind,
    pub agent_type: Option<String>,
    pub root_pid: Option<u32>,
    pub repo_root: Option<PathBuf>,
    pub worktree_path: Option<PathBuf>,
    pub prefix_dir: Option<PathBuf>,
    pub status: RootStatus,
    pub created_at: i64,
    pub last_seen_at: i64,
    pub ended_at: Option<i64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceKind {
    Process,
    Port,
    Container,
    ComposeStack,
    Volume,
    Simulator,
    Emulator,
    Worktree,
    GitBranch,
    Network,
    EphemeralPrefix,
    GlobalPackage,
    FsEntry,
    Cache,
    RcHunk,
    Service,
    Vm,
}

impl ResourceKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Process => "process",
            Self::Port => "port",
            Self::Container => "container",
            Self::ComposeStack => "compose_stack",
            Self::Volume => "volume",
            Self::Simulator => "simulator",
            Self::Emulator => "emulator",
            Self::Worktree => "worktree",
            Self::GitBranch => "git_branch",
            Self::Network => "network",
            Self::EphemeralPrefix => "ephemeral_prefix",
            Self::GlobalPackage => "global_package",
            Self::FsEntry => "fs_entry",
            Self::Cache => "cache",
            Self::RcHunk => "rc_hunk",
            Self::Service => "service",
            Self::Vm => "vm",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "process" => Some(Self::Process),
            "port" => Some(Self::Port),
            "container" => Some(Self::Container),
            "compose_stack" => Some(Self::ComposeStack),
            "volume" => Some(Self::Volume),
            "simulator" => Some(Self::Simulator),
            "emulator" => Some(Self::Emulator),
            "worktree" => Some(Self::Worktree),
            "git_branch" => Some(Self::GitBranch),
            "network" => Some(Self::Network),
            "ephemeral_prefix" => Some(Self::EphemeralPrefix),
            "global_package" => Some(Self::GlobalPackage),
            "fs_entry" => Some(Self::FsEntry),
            "cache" => Some(Self::Cache),
            "rc_hunk" => Some(Self::RcHunk),
            "service" => Some(Self::Service),
            "vm" => Some(Self::Vm),
            _ => None,
        }
    }
}

impl std::fmt::Display for ResourceKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for ResourceKind {
    type Err = crate::error::CoreError;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        Self::parse(s).ok_or_else(|| {
            crate::error::CoreError::InvalidValue(format!("unknown resource kind: {s}"))
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    Heuristic,
    Medium,
    High,
    Exact,
}

impl Confidence {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Heuristic => "heuristic",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Exact => "exact",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "heuristic" => Some(Self::Heuristic),
            "medium" => Some(Self::Medium),
            "high" => Some(Self::High),
            "exact" => Some(Self::Exact),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskLevel {
    Low,
    Medium,
    High,
}

impl RiskLevel {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "low" => Some(Self::Low),
            "medium" => Some(Self::Medium),
            "high" => Some(Self::High),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceState {
    Active,
    Quarantined,
    Cleaned,
    Promoted,
    Ignored,
}

impl ResourceState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Quarantined => "quarantined",
            Self::Cleaned => "cleaned",
            Self::Promoted => "promoted",
            Self::Ignored => "ignored",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "active" => Some(Self::Active),
            "quarantined" => Some(Self::Quarantined),
            "cleaned" => Some(Self::Cleaned),
            "promoted" => Some(Self::Promoted),
            "ignored" => Some(Self::Ignored),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Attribution {
    EnvCookie,
    Cgroup,
    Prefix,
    CwdMatch,
    HookDiff,
    DockerEvent,
    Heuristic,
    Pin,
}

impl Attribution {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::EnvCookie => "env_cookie",
            Self::Cgroup => "cgroup",
            Self::Prefix => "prefix",
            Self::CwdMatch => "cwd_match",
            Self::HookDiff => "hook_diff",
            Self::DockerEvent => "docker_event",
            Self::Heuristic => "heuristic",
            Self::Pin => "pin",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "env_cookie" => Some(Self::EnvCookie),
            "cgroup" => Some(Self::Cgroup),
            "prefix" => Some(Self::Prefix),
            "cwd_match" => Some(Self::CwdMatch),
            "hook_diff" => Some(Self::HookDiff),
            "docker_event" => Some(Self::DockerEvent),
            "heuristic" => Some(Self::Heuristic),
            "pin" => Some(Self::Pin),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResourceRecord {
    pub id: String,
    pub provider: String,
    pub kind: ResourceKind,
    pub target_key: String,
    pub display_name: String,
    pub trigger_cmd: Option<String>,
    pub confidence: Confidence,
    pub risk_level: RiskLevel,
    pub state: ResourceState,
    pub memory_bytes: u64,
    pub disk_bytes: u64,
    pub rollback_recipe: serde_json::Value,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredResource {
    pub provider: String,
    pub kind: ResourceKind,
    pub target_key: String,
    pub display_name: String,
    pub trigger_cmd: Option<String>,
    pub confidence: Confidence,
    pub risk_level: RiskLevel,
    pub attribution: Attribution,
    pub session_id: Option<String>,
    pub memory_bytes: u64,
    pub disk_bytes: u64,
    pub reason: String,
    pub rollback_recipe: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OwnershipEdge {
    pub root_id: String,
    pub resource_id: String,
    pub attribution: Attribution,
    pub created_at: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CleanupMode {
    DryRun,
    SoftTrash,
    Force,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CleanupAction {
    Kill,
    Uninstall,
    Trash,
    RevertHunk,
    DockerDown,
    SimShutdown,
    VmStop,
    WorktreeRemove,
    Promote,
}

impl CleanupAction {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Kill => "kill",
            Self::Uninstall => "uninstall",
            Self::Trash => "trash",
            Self::RevertHunk => "revert_hunk",
            Self::DockerDown => "docker_down",
            Self::SimShutdown => "sim_shutdown",
            Self::VmStop => "vm_stop",
            Self::WorktreeRemove => "worktree_remove",
            Self::Promote => "promote",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "kill" => Some(Self::Kill),
            "uninstall" => Some(Self::Uninstall),
            "trash" => Some(Self::Trash),
            "revert_hunk" => Some(Self::RevertHunk),
            "docker_down" => Some(Self::DockerDown),
            "sim_shutdown" => Some(Self::SimShutdown),
            "vm_stop" => Some(Self::VmStop),
            "worktree_remove" => Some(Self::WorktreeRemove),
            "promote" => Some(Self::Promote),
            _ => None,
        }
    }
}

impl std::fmt::Display for CleanupAction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for CleanupAction {
    type Err = crate::error::CoreError;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        Self::parse(s).ok_or_else(|| {
            crate::error::CoreError::InvalidValue(format!("unknown cleanup action: {s}"))
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReceiptStatus {
    Success,
    DryRun,
    Failed,
    Undone,
}

impl ReceiptStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::DryRun => "dry_run",
            Self::Failed => "failed",
            Self::Undone => "undone",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "success" => Some(Self::Success),
            "dry_run" => Some(Self::DryRun),
            "failed" => Some(Self::Failed),
            "undone" => Some(Self::Undone),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanupReceipt {
    pub id: String,
    pub resource_id: String,
    pub action: CleanupAction,
    pub trash_path: Option<PathBuf>,
    pub undo_recipe: Option<serde_json::Value>,
    pub status: ReceiptStatus,
    pub error_message: Option<String>,
    pub executed_at: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Scope {
    pub session_id: String,
    pub cwd: PathBuf,
    pub repo_root: Option<PathBuf>,
    pub worktree_path: Option<PathBuf>,
    #[serde(default)]
    pub prefix_dir: Option<PathBuf>,
    #[serde(default)]
    pub env: std::collections::BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerHealth {
    pub ok: bool,
    pub schema_version: u32,
    pub journal_mode: String,
    pub db_bytes: u64,
    pub details: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceStateCounts {
    pub active_unreachable: usize,
    pub quarantined: usize,
    pub promoted: usize,
    pub cleaned: usize,
    pub ignored: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerPruneReport {
    pub deleted_receipts: usize,
    pub deleted_resources: usize,
    pub deleted_roots: usize,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    #[test]
    fn resource_kind_vm_and_cleanup_action_vm_stop_roundtrip() {
        assert_eq!(ResourceKind::Vm.as_str(), "vm");
        assert_eq!(ResourceKind::Vm.to_string(), "vm");
        assert_eq!(ResourceKind::from_str("vm").unwrap(), ResourceKind::Vm);
        assert!(ResourceKind::from_str("nonexistent_kind").is_err());

        assert_eq!(CleanupAction::VmStop.as_str(), "vm_stop");
        assert_eq!(CleanupAction::VmStop.to_string(), "vm_stop");
        assert_eq!(
            CleanupAction::from_str("vm_stop").unwrap(),
            CleanupAction::VmStop
        );
        assert!(CleanupAction::from_str("nonexistent_action").is_err());
    }

    #[test]
    fn resource_kind_network_roundtrip() {
        assert_eq!(ResourceKind::Network.as_str(), "network");
        assert_eq!(ResourceKind::Network.to_string(), "network");
        assert_eq!(
            ResourceKind::from_str("network").unwrap(),
            ResourceKind::Network
        );
    }

    #[test]
    fn scope_serde_backward_compatibility() {
        let legacy_json = r#"{
            "session_id": "sess-123",
            "cwd": "/tmp/project",
            "repo_root": "/tmp/project",
            "worktree_path": null
        }"#;
        let scope: Scope = serde_json::from_str(legacy_json).unwrap();
        assert_eq!(scope.session_id, "sess-123");
        assert_eq!(scope.cwd, PathBuf::from("/tmp/project"));
        assert_eq!(scope.repo_root, Some(PathBuf::from("/tmp/project")));
        assert_eq!(scope.worktree_path, None);
        assert_eq!(scope.prefix_dir, None);
        assert!(scope.env.is_empty());

        let mut full_scope = Scope {
            session_id: "sess-456".into(),
            cwd: PathBuf::from("/tmp/wt"),
            repo_root: None,
            worktree_path: Some(PathBuf::from("/tmp/wt")),
            prefix_dir: Some(PathBuf::from("/tmp/prefix")),
            env: Default::default(),
        };
        full_scope
            .env
            .insert("NPM_CONFIG_PREFIX".into(), "/tmp/prefix/npm".into());
        let encoded = serde_json::to_string(&full_scope).unwrap();
        let decoded: Scope = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded.prefix_dir, Some(PathBuf::from("/tmp/prefix")));
        assert_eq!(
            decoded.env.get("NPM_CONFIG_PREFIX").map(String::as_str),
            Some("/tmp/prefix/npm")
        );
    }
}
