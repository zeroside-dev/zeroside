use crate::{CleanupContext, ResourceProvider, ScanContext, Snapshot};
use anyhow::Result;
use async_trait::async_trait;
use bollard::Docker;
use bollard::query_parameters::{
    ListContainersOptionsBuilder, ListVolumesOptionsBuilder, RemoveContainerOptionsBuilder,
    RemoveVolumeOptionsBuilder, StopContainerOptionsBuilder,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::time::Duration;
use zeroside_ast::CommandIntent;
use zeroside_core::{
    Attribution, CleanupAction, CleanupMode, CleanupReceipt, Confidence, DiscoveredResource,
    ReceiptStatus, ResourceKind, ResourceRecord, RiskLevel, Scope, effective_home_dir, new_id,
    now_unix_secs,
};

pub const ZEROSIDE_DOCKER_LABEL: &str = "com.zeroside.session";
const COMPOSE_WORKDIR_LABEL: &str = "com.docker.compose.project.working_dir";

/// Provider for Docker / OrbStack / Colima / Podman containers and dangling volumes.
pub struct DockerProvider;

impl DockerProvider {
    pub fn new() -> Self {
        Self
    }
}

impl Default for DockerProvider {
    fn default() -> Self {
        Self::new()
    }
}

async fn connect_docker_best_effort() -> Option<Docker> {
    if let Some(host) = std::env::var_os("DOCKER_HOST")
        && !host.is_empty()
    {
        if let Ok(client) = Docker::connect_with_defaults()
            && let Ok(Ok(_)) =
                tokio::time::timeout(Duration::from_secs(2), client.ping()).await
        {
            return Some(client);
        }
        return None;
    }

    let mut candidates: Vec<Docker> = Vec::new();
    if let Ok(d) = Docker::connect_with_current_context() {
        candidates.push(d);
    }
    if let Ok(d) = Docker::connect_with_local_defaults() {
        candidates.push(d);
    }

    #[cfg(unix)]
    {
        let home = effective_home_dir();
        let sock_paths = vec![
            PathBuf::from("/var/run/docker.sock"),
            home.join(".orbstack/run/docker.sock"),
            home.join(".colima/default/docker.sock"),
            home.join(".docker/run/docker.sock"),
        ];
        for sock in sock_paths {
            if sock.exists()
                && let Ok(d) = Docker::connect_with_socket(
                    &sock.to_string_lossy(),
                    5,
                    bollard::API_DEFAULT_VERSION,
                )
            {
                candidates.push(d);
            }
        }
    }

    for client in candidates {
        if let Ok(Ok(_)) = tokio::time::timeout(Duration::from_secs(2), client.ping()).await {
            return Some(client);
        }
    }
    None
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SnapContainer {
    id: String,
    name: String,
    image: String,
    state: String,
    command: Option<String>,
    disk_bytes: u64,
    session_label: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DockerSnapshotPayload {
    containers: Vec<SnapContainer>,
    volumes: Vec<String>,
}

#[async_trait]
impl ResourceProvider for DockerProvider {
    fn id(&self) -> &'static str {
        "docker"
    }

    async fn scan_orphans(&self, ctx: &ScanContext) -> Result<Vec<DiscoveredResource>> {
        let Some(docker) = connect_docker_best_effort().await else {
            tracing::debug!("no running docker-compatible daemon detected; skipping docker scan");
            return Ok(Vec::new());
        };

        let stale_worktrees: Vec<PathBuf> = ctx
            .stale_worktrees
            .iter()
            .map(|p| p.canonicalize().unwrap_or_else(|_| p.clone()))
            .collect();

        let mut discovered = Vec::new();

        // 1. Inspect containers.
        let list_opts = ListContainersOptionsBuilder::default().all(true).build();
        if let Ok(containers) = docker.list_containers(Some(list_opts)).await {
            for c in containers {
                let Some(id) = c.id.clone() else {
                    continue;
                };
                let short_id = &id[..id.len().min(12)];
                let name = c
                    .names
                    .as_deref()
                    .and_then(|n| n.first())
                    .map(|s| s.trim_start_matches('/').to_string())
                    .unwrap_or_else(|| short_id.to_string());
                let image = c.image.clone().unwrap_or_else(|| "unknown".into());
                let state_str = c
                    .state
                    .as_ref()
                    .map(|s| format!("{s:?}").to_ascii_lowercase())
                    .unwrap_or_default();
                let labels = c.labels.clone().unwrap_or_default();
                let disk_bytes = c.size_rw.unwrap_or(0).max(0) as u64;

                // Rule A: Tagged with `com.zeroside.session` whose session ended.
                if let Some(sid) = labels.get(ZEROSIDE_DOCKER_LABEL) {
                    if !ctx.active_session_ids.contains(sid) {
                        discovered.push(DiscoveredResource {
                            provider: self.id().into(),
                            kind: ResourceKind::Container,
                            target_key: format!("container:{id}"),
                            display_name: format!("{name} ({image})"),
                            trigger_cmd: c.command.clone(),
                            confidence: Confidence::Exact,
                            risk_level: RiskLevel::Medium,
                            attribution: Attribution::DockerEvent,
                            session_id: Some(sid.clone()),
                            memory_bytes: 0,
                            disk_bytes,
                            reason: format!(
                                "container tagged by ended zeroside session ({state_str})"
                            ),
                            rollback_recipe: serde_json::json!({
                                "entity": "container",
                                "container_id": id,
                                "name": name,
                                "state": state_str,
                            }),
                        });
                    }
                    continue;
                }

                // Rule B: Compose container whose working_dir was deleted or belongs to a stale worktree.
                if let Some(wd) = labels.get(COMPOSE_WORKDIR_LABEL) {
                    let wd_path = PathBuf::from(wd);
                    let canonical_wd = wd_path
                        .canonicalize()
                        .unwrap_or_else(|_| wd_path.clone());
                    let in_stale_wt = stale_worktrees
                        .iter()
                        .any(|wt| canonical_wd.starts_with(wt));
                    if !wd_path.exists() || in_stale_wt {
                        let reason = if !wd_path.exists() {
                            format!("compose project directory no longer exists ({wd})")
                        } else {
                            format!("compose container anchored in stale worktree ({wd})")
                        };
                        discovered.push(DiscoveredResource {
                            provider: self.id().into(),
                            kind: ResourceKind::Container,
                            target_key: format!("container:{id}"),
                            display_name: format!("{name} ({image})"),
                            trigger_cmd: c.command.clone(),
                            confidence: Confidence::High,
                            risk_level: RiskLevel::Medium,
                            attribution: Attribution::CwdMatch,
                            session_id: None,
                            memory_bytes: 0,
                            disk_bytes,
                            reason,
                            rollback_recipe: serde_json::json!({
                                "entity": "container",
                                "container_id": id,
                                "name": name,
                                "state": state_str,
                            }),
                        });
                        continue;
                    }
                }

                // Rule C: Exited or dead containers left behind.
                if state_str == "exited" || state_str == "dead" {
                    discovered.push(DiscoveredResource {
                        provider: self.id().into(),
                        kind: ResourceKind::Container,
                        target_key: format!("container:{id}"),
                        display_name: format!("{name} ({image})"),
                        trigger_cmd: c.command.clone(),
                        confidence: Confidence::Heuristic,
                        risk_level: RiskLevel::Low,
                        attribution: Attribution::Heuristic,
                        session_id: None,
                        memory_bytes: 0,
                        disk_bytes,
                        reason: format!("stopped container ({state_str})"),
                        rollback_recipe: serde_json::json!({
                            "entity": "container",
                            "container_id": id,
                            "name": name,
                            "state": state_str,
                        }),
                    });
                }
            }
        }

        // 2. Inspect dangling volumes.
        let mut vol_filters: HashMap<String, Vec<String>> = HashMap::new();
        vol_filters.insert("dangling".into(), vec!["true".into()]);
        let vol_opts = ListVolumesOptionsBuilder::default()
            .filters(&vol_filters)
            .build();
        if let Ok(resp) = docker.list_volumes(Some(vol_opts)).await {
            for vol in resp.volumes.unwrap_or_default() {
                let anon = is_anonymous_volume_name(&vol.name);
                let disk_bytes = vol
                    .usage_data
                    .as_ref()
                    .map(|u| u.size.max(0) as u64)
                    .unwrap_or(0);
                let short_name = if anon {
                    format!("anon-vol:{}", &vol.name[..12])
                } else {
                    vol.name.clone()
                };
                discovered.push(DiscoveredResource {
                    provider: self.id().into(),
                    kind: ResourceKind::Volume,
                    target_key: format!("volume:{}", vol.name),
                    display_name: short_name,
                    trigger_cmd: None,
                    confidence: Confidence::Heuristic,
                    // Protect named volumes as High Risk (ReportOnly by default).
                    risk_level: if anon {
                        RiskLevel::Medium
                    } else {
                        RiskLevel::High
                    },
                    attribution: Attribution::Heuristic,
                    session_id: None,
                    memory_bytes: 0,
                    disk_bytes,
                    reason: if anon {
                        "dangling anonymous docker volume".into()
                    } else {
                        "dangling named docker volume (may hold user data)".into()
                    },
                    rollback_recipe: serde_json::json!({
                        "entity": "volume",
                        "volume_name": vol.name,
                        "anonymous": anon,
                    }),
                });
            }
        }

        Ok(discovered)
    }

    async fn snapshot(&self, scope: &Scope, intent: &CommandIntent) -> Result<Option<Snapshot>> {
        if !matches!(intent, CommandIntent::ContainerOp) {
            return Ok(None);
        }
        let Some(docker) = connect_docker_best_effort().await else {
            return Ok(None);
        };

        let mut containers = Vec::new();
        let list_opts = ListContainersOptionsBuilder::default().all(true).build();
        if let Ok(list) = docker.list_containers(Some(list_opts)).await {
            for c in list {
                let Some(id) = c.id.clone() else {
                    continue;
                };
                let short_id = &id[..id.len().min(12)];
                let name = c
                    .names
                    .as_deref()
                    .and_then(|n| n.first())
                    .map(|s| s.trim_start_matches('/').to_string())
                    .unwrap_or_else(|| short_id.to_string());
                let image = c.image.clone().unwrap_or_else(|| "unknown".into());
                let state = c
                    .state
                    .as_ref()
                    .map(|s| format!("{s:?}").to_ascii_lowercase())
                    .unwrap_or_default();
                let session_label = c
                    .labels
                    .as_ref()
                    .and_then(|l| l.get(ZEROSIDE_DOCKER_LABEL))
                    .cloned();
                let disk_bytes = c.size_rw.unwrap_or(0).max(0) as u64;
                containers.push(SnapContainer {
                    id,
                    name,
                    image,
                    state,
                    command: c.command,
                    disk_bytes,
                    session_label,
                });
            }
        }

        let mut volumes = Vec::new();
        let vol_opts = ListVolumesOptionsBuilder::default().build();
        if let Ok(resp) = docker.list_volumes(Some(vol_opts)).await {
            for vol in resp.volumes.unwrap_or_default() {
                volumes.push(vol.name);
            }
        }

        let payload = serde_json::to_value(DockerSnapshotPayload {
            containers,
            volumes,
        })?;

        Ok(Some(Snapshot {
            provider: self.id().into(),
            captured_at: now_unix_secs(),
            scope: scope.clone(),
            payload,
        }))
    }

    async fn diff(&self, before: &Snapshot, after: &Snapshot) -> Result<Vec<DiscoveredResource>> {
        let before_payload: DockerSnapshotPayload =
            serde_json::from_value(before.payload.clone())?;
        let after_payload: DockerSnapshotPayload = serde_json::from_value(after.payload.clone())?;

        let before_cids: HashSet<String> = before_payload
            .containers
            .into_iter()
            .map(|c| c.id)
            .collect();
        let before_vols: HashSet<String> = before_payload.volumes.into_iter().collect();

        let session_id = if after.scope.session_id.is_empty() {
            None
        } else {
            Some(after.scope.session_id.clone())
        };

        let mut discovered = Vec::new();
        for c in after_payload.containers {
            if before_cids.contains(&c.id) {
                continue;
            }
            let exact_session = c
                .session_label
                .as_deref()
                .is_some_and(|s| !after.scope.session_id.is_empty() && s == after.scope.session_id);
            discovered.push(DiscoveredResource {
                provider: self.id().into(),
                kind: ResourceKind::Container,
                target_key: format!("container:{}", c.id),
                display_name: format!("{} ({})", c.name, c.image),
                trigger_cmd: c.command,
                confidence: if exact_session {
                    Confidence::Exact
                } else {
                    Confidence::High
                },
                risk_level: RiskLevel::Medium,
                attribution: Attribution::HookDiff,
                session_id: c.session_label.or_else(|| session_id.clone()),
                memory_bytes: 0,
                disk_bytes: c.disk_bytes,
                reason: format!("container created during session ({})", c.state),
                rollback_recipe: serde_json::json!({
                    "entity": "container",
                    "container_id": c.id,
                    "name": c.name,
                    "state": c.state,
                }),
            });
        }

        for vname in after_payload.volumes {
            if before_vols.contains(&vname) {
                continue;
            }
            let anon = is_anonymous_volume_name(&vname);
            let short_name = if anon {
                format!("anon-vol:{}", &vname[..12])
            } else {
                vname.clone()
            };
            discovered.push(DiscoveredResource {
                provider: self.id().into(),
                kind: ResourceKind::Volume,
                target_key: format!("volume:{vname}"),
                display_name: short_name,
                trigger_cmd: None,
                confidence: Confidence::High,
                risk_level: if anon {
                    RiskLevel::Medium
                } else {
                    RiskLevel::High
                },
                attribution: Attribution::HookDiff,
                session_id: session_id.clone(),
                memory_bytes: 0,
                disk_bytes: 0,
                reason: "docker volume created during session".into(),
                rollback_recipe: serde_json::json!({
                    "entity": "volume",
                    "volume_name": vname,
                    "anonymous": anon,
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
                action: CleanupAction::DockerDown,
                trash_path: None,
                undo_recipe: None,
                status: ReceiptStatus::DryRun,
                error_message: None,
                executed_at: now_unix_secs(),
            });
        }

        let Some(docker) = connect_docker_best_effort().await else {
            return Ok(CleanupReceipt {
                id: receipt_id,
                resource_id: res.id.clone(),
                action: CleanupAction::DockerDown,
                trash_path: None,
                undo_recipe: None,
                status: ReceiptStatus::Failed,
                error_message: Some("no running docker-compatible daemon found".into()),
                executed_at: now_unix_secs(),
            });
        };

        let entity = res
            .rollback_recipe
            .get("entity")
            .and_then(|v| v.as_str())
            .unwrap_or("container");

        let outcome = match entity {
            "container" => {
                let cid = res
                    .rollback_recipe
                    .get("container_id")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| anyhow::anyhow!("missing container_id in rollback_recipe"))?;
                let stop_opts = StopContainerOptionsBuilder::default().t(5).build();
                let _ = docker.stop_container(cid, Some(stop_opts)).await;
                let rm_opts = RemoveContainerOptionsBuilder::default()
                    .force(mode == CleanupMode::Force)
                    .v(false)
                    .build();
                docker.remove_container(cid, Some(rm_opts)).await
            }
            "volume" => {
                let vname = res
                    .rollback_recipe
                    .get("volume_name")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| anyhow::anyhow!("missing volume_name in rollback_recipe"))?;
                let rm_opts = RemoveVolumeOptionsBuilder::default()
                    .force(mode == CleanupMode::Force)
                    .build();
                docker.remove_volume(vname, Some(rm_opts)).await
            }
            other => {
                return Ok(CleanupReceipt {
                    id: receipt_id,
                    resource_id: res.id.clone(),
                    action: CleanupAction::DockerDown,
                    trash_path: None,
                    undo_recipe: None,
                    status: ReceiptStatus::Failed,
                    error_message: Some(format!("unsupported docker entity `{other}`")),
                    executed_at: now_unix_secs(),
                });
            }
        };

        let (status, error_message) = match outcome {
            Ok(()) => (ReceiptStatus::Success, None),
            Err(err) => (ReceiptStatus::Failed, Some(err.to_string())),
        };

        Ok(CleanupReceipt {
            id: receipt_id,
            resource_id: res.id.clone(),
            action: CleanupAction::DockerDown,
            trash_path: None,
            undo_recipe: None,
            status,
            error_message,
            executed_at: now_unix_secs(),
        })
    }
}

fn is_anonymous_volume_name(name: &str) -> bool {
    name.len() == 64 && name.bytes().all(|b| b.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distinguishes_anonymous_and_named_volumes() {
        let sha_like = "a".repeat(64);
        assert!(is_anonymous_volume_name(&sha_like));
        assert!(!is_anonymous_volume_name("postgres_dev_data"));
        assert!(!is_anonymous_volume_name("short_hex_deadbeef"));
    }

    #[tokio::test]
    async fn diff_detects_new_containers_and_volumes() {
        let provider = DockerProvider::new();
        let scope = Scope {
            session_id: "sess-docker".into(),
            cwd: PathBuf::from("/tmp"),
            ..Default::default()
        };
        let before = Snapshot {
            provider: "docker".into(),
            captured_at: 1,
            scope: scope.clone(),
            payload: serde_json::json!({
                "containers": [{
                    "id": "existing123",
                    "name": "preexisting",
                    "image": "alpine",
                    "state": "running",
                    "command": null,
                    "disk_bytes": 0,
                    "session_label": null
                }],
                "volumes": ["pre_vol"]
            }),
        };
        let after = Snapshot {
            provider: "docker".into(),
            captured_at: 2,
            scope: scope.clone(),
            payload: serde_json::json!({
                "containers": [
                    {
                        "id": "existing123",
                        "name": "preexisting",
                        "image": "alpine",
                        "state": "running",
                        "command": null,
                        "disk_bytes": 0,
                        "session_label": null
                    },
                    {
                        "id": "new456",
                        "name": "agent-db",
                        "image": "postgres:16",
                        "state": "running",
                        "command": "postgres",
                        "disk_bytes": 1024,
                        "session_label": "sess-docker"
                    }
                ],
                "volumes": ["pre_vol", "named_agent_vol"]
            }),
        };

        let findings = provider.diff(&before, &after).await.unwrap();
        assert_eq!(findings.len(), 2);
        let c = findings
            .iter()
            .find(|f| f.kind == ResourceKind::Container)
            .unwrap();
        assert_eq!(c.confidence, Confidence::Exact);
        assert_eq!(c.target_key, "container:new456");

        let v = findings
            .iter()
            .find(|f| f.kind == ResourceKind::Volume)
            .unwrap();
        assert_eq!(v.risk_level, RiskLevel::High);
        assert_eq!(v.target_key, "volume:named_agent_vol");
    }
}
