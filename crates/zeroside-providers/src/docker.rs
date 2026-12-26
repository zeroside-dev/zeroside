use crate::{CleanupContext, ResourceProvider, ScanContext, Snapshot};
use anyhow::Result;
use async_trait::async_trait;
use bollard::Docker;
use bollard::models::{EventMessage, EventMessageTypeEnum};
use bollard::query_parameters::{
    EventsOptionsBuilder, ListContainersOptionsBuilder, ListNetworksOptions,
    ListVolumesOptionsBuilder, RemoveContainerOptionsBuilder, RemoveVolumeOptionsBuilder,
    StopContainerOptionsBuilder,
};
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use zeroside_ast::CommandIntent;
use zeroside_core::{
    Attribution, CleanupAction, CleanupMode, CleanupReceipt, Confidence, DiscoveredResource,
    ReceiptStatus, ResourceKind, ResourceRecord, RiskLevel, Scope, effective_home_dir, new_id,
    now_unix_secs,
};

pub const ZEROSIDE_DOCKER_LABEL: &str = "com.zeroside.session";
const COMPOSE_WORKDIR_LABEL: &str = "com.docker.compose.project.working_dir";
const DOCKER_LIST_TIMEOUT: Duration = Duration::from_secs(10);
const DOCKER_CLEANUP_TIMEOUT: Duration = Duration::from_secs(30);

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

pub async fn has_reachable_docker_daemon() -> bool {
    connect_docker_best_effort().await.is_some()
}

pub async fn connect_docker_best_effort() -> Option<Docker> {
    let docker_host = std::env::var_os("DOCKER_HOST").filter(|v| !v.is_empty());
    let docker_context = std::env::var_os("DOCKER_CONTEXT").filter(|v| !v.is_empty());
    let home = effective_home_dir();
    connect_docker_best_effort_with(docker_host, docker_context, &home).await
}

async fn connect_docker_best_effort_with(
    docker_host: Option<std::ffi::OsString>,
    docker_context: Option<std::ffi::OsString>,
    home: &std::path::Path,
) -> Option<Docker> {
    if docker_host.is_some() {
        if let Ok(client) = Docker::connect_with_defaults()
            && let Ok(Ok(_)) = tokio::time::timeout(Duration::from_secs(2), client.ping()).await
        {
            return Some(client);
        }
        return None;
    }

    let mut candidates: Vec<Docker> = Vec::new();
    let has_context_cfg = docker_context.is_some() || has_docker_context_config(home);

    #[cfg(unix)]
    {
        let existing_sockets: Vec<PathBuf> = known_docker_socket_paths(home)
            .into_iter()
            .filter(|p| p.exists())
            .collect();

        if !has_context_cfg && existing_sockets.is_empty() {
            return None;
        }

        if has_context_cfg && let Ok(d) = Docker::connect_with_current_context() {
            candidates.push(d);
        }
        if std::path::Path::new("/var/run/docker.sock").exists()
            && let Ok(d) = Docker::connect_with_local_defaults()
        {
            candidates.push(d);
        }
        for sock in existing_sockets {
            if let Ok(d) = Docker::connect_with_socket(
                &sock.to_string_lossy(),
                5,
                bollard::API_DEFAULT_VERSION,
            ) {
                candidates.push(d);
            }
        }
    }

    #[cfg(not(unix))]
    {
        if has_context_cfg && let Ok(d) = Docker::connect_with_current_context() {
            candidates.push(d);
        }
        if let Ok(d) = Docker::connect_with_local_defaults() {
            candidates.push(d);
        }
    }

    for client in candidates {
        if let Ok(Ok(_)) = tokio::time::timeout(Duration::from_secs(2), client.ping()).await {
            return Some(client);
        }
    }
    None
}

fn has_docker_context_config(home: &std::path::Path) -> bool {
    home.join(".docker/config.json").is_file() || home.join(".docker/contexts").is_dir()
}

#[cfg(unix)]
fn known_docker_socket_paths(home: &std::path::Path) -> Vec<PathBuf> {
    let mut paths = vec![
        PathBuf::from("/var/run/docker.sock"),
        home.join(".orbstack/run/docker.sock"),
        home.join(".colima/default/docker.sock"),
        home.join(".docker/run/docker.sock"),
        home.join(".rd/docker.sock"),
    ];
    if let Some(xdg) = std::env::var_os("XDG_RUNTIME_DIR")
        && !xdg.is_empty()
    {
        let xdg_path = PathBuf::from(xdg);
        paths.push(xdg_path.join("docker.sock"));
        paths.push(xdg_path.join("podman/podman.sock"));
    }
    paths
}

/// Returns `true` when a Docker Engine event represents container termination/removal or
/// volume destruction relevant to orphan/session reconciliation.
pub fn is_relevant_docker_event(event: &EventMessage) -> bool {
    let is_target_type = matches!(
        event.typ,
        Some(EventMessageTypeEnum::CONTAINER | EventMessageTypeEnum::VOLUME)
    );
    if !is_target_type {
        return false;
    }
    matches!(event.action.as_deref(), Some("die" | "destroy"))
}

/// Spawns a best-effort background task subscribing to Docker container/volume `die`/`destroy`
/// events and notifying `tx` via `try_send(())`.
///
/// Updates `connected_flag` to reflect live stream connectivity and backs off gracefully when
/// no Docker-compatible daemon is reachable. Returns `None` if called outside a Tokio runtime.
pub fn spawn_docker_event_watcher(
    tx: tokio::sync::mpsc::Sender<()>,
    connected_flag: Arc<AtomicBool>,
) -> Option<tokio::task::JoinHandle<()>> {
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        connected_flag.store(false, Ordering::Relaxed);
        return None;
    };

    Some(handle.spawn(async move {
        let mut backoff = Duration::from_secs(5);
        const MAX_BACKOFF: Duration = Duration::from_secs(60);

        loop {
            if tx.is_closed() {
                connected_flag.store(false, Ordering::Relaxed);
                break;
            }

            let Some(docker) = connect_docker_best_effort().await else {
                connected_flag.store(false, Ordering::Relaxed);
                tokio::select! {
                    _ = tx.closed() => break,
                    _ = tokio::time::sleep(backoff) => {}
                }
                backoff = (backoff * 2).min(MAX_BACKOFF);
                continue;
            };

            connected_flag.store(true, Ordering::Relaxed);
            backoff = Duration::from_secs(5);

            let mut filters: HashMap<&str, Vec<&str>> = HashMap::new();
            filters.insert("type", vec!["container", "volume"]);
            filters.insert("event", vec!["die", "destroy"]);
            let opts = EventsOptionsBuilder::default().filters(&filters).build();

            let mut stream = std::pin::pin!(docker.events(Some(opts)));
            loop {
                tokio::select! {
                    _ = tx.closed() => {
                        connected_flag.store(false, Ordering::Relaxed);
                        return;
                    }
                    item = stream.next() => {
                        match item {
                            Some(Ok(ev)) => {
                                if is_relevant_docker_event(&ev) {
                                    let _ = tx.try_send(());
                                }
                            }
                            Some(Err(err)) => {
                                tracing::debug!(error = %err, "docker event stream error; backing off");
                                connected_flag.store(false, Ordering::Relaxed);
                                break;
                            }
                            None => {
                                tracing::debug!("docker event stream ended; backing off");
                                connected_flag.store(false, Ordering::Relaxed);
                                break;
                            }
                        }
                    }
                }
            }

            tokio::select! {
                _ = tx.closed() => break,
                _ = tokio::time::sleep(backoff) => {}
            }
            backoff = (backoff * 2).min(MAX_BACKOFF);
        }
    }))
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
    #[serde(default)]
    compose_working_dir: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SnapNetwork {
    id: String,
    name: String,
    driver: Option<String>,
    session_label: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DockerSnapshotPayload {
    containers: Vec<SnapContainer>,
    volumes: Vec<String>,
    #[serde(default)]
    networks: Vec<SnapNetwork>,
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

        let active_worktrees = crate::worktree::collect_active_worktree_roots(ctx);
        let stale_worktrees: Vec<PathBuf> = ctx
            .stale_worktrees
            .iter()
            .map(|p| crate::worktree::canonicalize_lossy(p))
            .filter(|wt| !crate::worktree::is_worktree_in_active_use(wt, &active_worktrees))
            .collect();
        let protected_worktrees: Vec<PathBuf> = ctx
            .protected_worktrees
            .iter()
            .map(|p| crate::worktree::canonicalize_lossy(p))
            .collect();

        let mut discovered = Vec::new();
        let mut used_networks: HashSet<String> = HashSet::new();

        // 1. Inspect containers.
        let list_opts = ListContainersOptionsBuilder::default().all(true).build();
        if let Ok(Ok(containers)) =
            tokio::time::timeout(DOCKER_LIST_TIMEOUT, docker.list_containers(Some(list_opts))).await
        {
            for c in containers {
                if let Some(ns) = c.network_settings.as_ref()
                    && let Some(nets) = ns.networks.as_ref()
                {
                    for (net_name, ep) in nets {
                        used_networks.insert(net_name.clone());
                        if let Some(ref nid) = ep.network_id
                            && !nid.is_empty()
                        {
                            used_networks.insert(nid.clone());
                        }
                    }
                }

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
                let compose_wd = labels.get(COMPOSE_WORKDIR_LABEL).cloned();
                let in_active_wt = compose_wd.as_deref().is_some_and(|wd| {
                    crate::worktree::is_path_in_active_worktree(
                        std::path::Path::new(wd),
                        &active_worktrees,
                    )
                });
                let in_protected_wt = compose_wd.as_deref().is_some_and(|wd| {
                    let canonical_wd =
                        crate::worktree::canonicalize_lossy(std::path::Path::new(wd));
                    protected_worktrees
                        .iter()
                        .any(|wt| canonical_wd.starts_with(wt))
                });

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
                            risk_level: if in_protected_wt || in_active_wt {
                                RiskLevel::High
                            } else {
                                RiskLevel::Medium
                            },
                            attribution: Attribution::DockerEvent,
                            session_id: Some(sid.clone()),
                            memory_bytes: 0,
                            disk_bytes,
                            reason: format!(
                                "container tagged by ended zeroside session ({state_str})"
                            ),
                            rollback_recipe: build_container_recipe(
                                &id,
                                &name,
                                &state_str,
                                compose_wd.as_deref(),
                            ),
                        });
                    }
                    continue;
                }

                // Rule B: Compose container whose working_dir was deleted or belongs to a stale/protected worktree.
                if let Some(ref wd) = compose_wd {
                    if in_active_wt {
                        continue;
                    }
                    let wd_path = PathBuf::from(wd);
                    let canonical_wd = crate::worktree::canonicalize_lossy(&wd_path);
                    let in_stale_wt = stale_worktrees
                        .iter()
                        .any(|wt| canonical_wd.starts_with(wt));
                    if !wd_path.exists() || in_stale_wt || in_protected_wt {
                        let (risk_level, reason) = if in_protected_wt {
                            (
                                RiskLevel::High,
                                format!(
                                    "compose container anchored in protected worktree ({wd}) (git safety gate)"
                                ),
                            )
                        } else if !wd_path.exists() {
                            (
                                RiskLevel::Medium,
                                format!("compose project directory no longer exists ({wd})"),
                            )
                        } else {
                            (
                                RiskLevel::Medium,
                                format!("compose container anchored in stale worktree ({wd})"),
                            )
                        };
                        discovered.push(DiscoveredResource {
                            provider: self.id().into(),
                            kind: ResourceKind::Container,
                            target_key: format!("container:{id}"),
                            display_name: format!("{name} ({image})"),
                            trigger_cmd: c.command.clone(),
                            confidence: Confidence::High,
                            risk_level,
                            attribution: Attribution::CwdMatch,
                            session_id: None,
                            memory_bytes: 0,
                            disk_bytes,
                            reason,
                            rollback_recipe: build_container_recipe(
                                &id,
                                &name,
                                &state_str,
                                compose_wd.as_deref(),
                            ),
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
                        risk_level: if in_protected_wt {
                            RiskLevel::High
                        } else {
                            RiskLevel::Low
                        },
                        attribution: Attribution::Heuristic,
                        session_id: None,
                        memory_bytes: 0,
                        disk_bytes,
                        reason: format!("stopped container ({state_str})"),
                        rollback_recipe: build_container_recipe(
                            &id,
                            &name,
                            &state_str,
                            compose_wd.as_deref(),
                        ),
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
        if let Ok(Ok(resp)) =
            tokio::time::timeout(DOCKER_LIST_TIMEOUT, docker.list_volumes(Some(vol_opts))).await
        {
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

        // 3. Inspect dangling or session-labeled Docker networks.
        if let Ok(Ok(networks)) = tokio::time::timeout(
            DOCKER_LIST_TIMEOUT,
            docker.list_networks(None::<ListNetworksOptions>),
        )
        .await
        {
            for net in networks {
                let Some(id) = net.id.clone().filter(|s| !s.is_empty()) else {
                    continue;
                };
                let Some(name) = net.name.clone().filter(|s| !s.is_empty()) else {
                    continue;
                };
                if is_builtin_docker_network(&name) {
                    continue;
                }
                let labels = net.labels.clone().unwrap_or_default();
                let in_use = used_networks.contains(&name) || used_networks.contains(&id);

                if let Some(sid) = labels.get(ZEROSIDE_DOCKER_LABEL) {
                    if !ctx.active_session_ids.contains(sid) {
                        discovered.push(DiscoveredResource {
                            provider: self.id().into(),
                            kind: ResourceKind::Network,
                            target_key: format!("network:{id}"),
                            display_name: name.clone(),
                            trigger_cmd: None,
                            confidence: Confidence::Exact,
                            risk_level: RiskLevel::Medium,
                            attribution: Attribution::DockerEvent,
                            session_id: Some(sid.clone()),
                            memory_bytes: 0,
                            disk_bytes: 0,
                            reason: "docker network tagged by ended zeroside session".into(),
                            rollback_recipe: serde_json::json!({
                                "entity": "network",
                                "network_id": id,
                                "name": name,
                                "driver": net.driver,
                            }),
                        });
                    }
                    continue;
                }

                if !in_use {
                    discovered.push(DiscoveredResource {
                        provider: self.id().into(),
                        kind: ResourceKind::Network,
                        target_key: format!("network:{id}"),
                        display_name: name.clone(),
                        trigger_cmd: None,
                        confidence: Confidence::Heuristic,
                        risk_level: RiskLevel::Medium,
                        attribution: Attribution::Heuristic,
                        session_id: None,
                        memory_bytes: 0,
                        disk_bytes: 0,
                        reason: "dangling unused docker network".into(),
                        rollback_recipe: serde_json::json!({
                            "entity": "network",
                            "network_id": id,
                            "name": name,
                            "driver": net.driver,
                        }),
                    });
                }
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
        if let Ok(Ok(list)) =
            tokio::time::timeout(DOCKER_LIST_TIMEOUT, docker.list_containers(Some(list_opts))).await
        {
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
                let compose_working_dir = c
                    .labels
                    .as_ref()
                    .and_then(|l| l.get(COMPOSE_WORKDIR_LABEL))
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
                    compose_working_dir,
                });
            }
        }

        let mut volumes = Vec::new();
        let vol_opts = ListVolumesOptionsBuilder::default().build();
        if let Ok(Ok(resp)) =
            tokio::time::timeout(DOCKER_LIST_TIMEOUT, docker.list_volumes(Some(vol_opts))).await
        {
            for vol in resp.volumes.unwrap_or_default() {
                volumes.push(vol.name);
            }
        }

        let mut networks = Vec::new();
        if let Ok(Ok(net_list)) = tokio::time::timeout(
            DOCKER_LIST_TIMEOUT,
            docker.list_networks(None::<ListNetworksOptions>),
        )
        .await
        {
            for net in net_list {
                let Some(id) = net.id.filter(|s| !s.is_empty()) else {
                    continue;
                };
                let Some(name) = net.name.filter(|s| !s.is_empty()) else {
                    continue;
                };
                if is_builtin_docker_network(&name) {
                    continue;
                }
                let session_label = net
                    .labels
                    .as_ref()
                    .and_then(|l| l.get(ZEROSIDE_DOCKER_LABEL))
                    .cloned();
                networks.push(SnapNetwork {
                    id,
                    name,
                    driver: net.driver,
                    session_label,
                });
            }
        }

        let payload = serde_json::to_value(DockerSnapshotPayload {
            containers,
            volumes,
            networks,
        })?;

        Ok(Some(Snapshot {
            provider: self.id().into(),
            captured_at: now_unix_secs(),
            scope: scope.clone(),
            payload,
        }))
    }

    async fn diff(&self, before: &Snapshot, after: &Snapshot) -> Result<Vec<DiscoveredResource>> {
        let before_payload: DockerSnapshotPayload = serde_json::from_value(before.payload.clone())?;
        let after_payload: DockerSnapshotPayload = serde_json::from_value(after.payload.clone())?;

        let before_cids: HashSet<String> = before_payload
            .containers
            .into_iter()
            .map(|c| c.id)
            .collect();
        let before_vols: HashSet<String> = before_payload.volumes.into_iter().collect();
        let before_nets: HashSet<String> =
            before_payload.networks.into_iter().map(|n| n.id).collect();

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
                rollback_recipe: build_container_recipe(
                    &c.id,
                    &c.name,
                    &c.state,
                    c.compose_working_dir.as_deref(),
                ),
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

        for net in after_payload.networks {
            if before_nets.contains(&net.id) || is_builtin_docker_network(&net.name) {
                continue;
            }
            let exact_session = net
                .session_label
                .as_deref()
                .is_some_and(|s| !after.scope.session_id.is_empty() && s == after.scope.session_id);
            discovered.push(DiscoveredResource {
                provider: self.id().into(),
                kind: ResourceKind::Network,
                target_key: format!("network:{}", net.id),
                display_name: net.name.clone(),
                trigger_cmd: None,
                confidence: if exact_session {
                    Confidence::Exact
                } else {
                    Confidence::High
                },
                risk_level: RiskLevel::Medium,
                attribution: Attribution::HookDiff,
                session_id: net.session_label.or_else(|| session_id.clone()),
                memory_bytes: 0,
                disk_bytes: 0,
                reason: "docker network created during session".into(),
                rollback_recipe: serde_json::json!({
                    "entity": "network",
                    "network_id": net.id,
                    "name": net.name,
                    "driver": net.driver,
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

        let outcome: std::result::Result<(), String> = match entity {
            "container" => {
                let cid = res
                    .rollback_recipe
                    .get("container_id")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| anyhow::anyhow!("missing container_id in rollback_recipe"))?;
                let stop_opts = StopContainerOptionsBuilder::default().t(5).build();
                let _ = tokio::time::timeout(
                    DOCKER_CLEANUP_TIMEOUT,
                    docker.stop_container(cid, Some(stop_opts)),
                )
                .await;
                let rm_opts = RemoveContainerOptionsBuilder::default()
                    .force(mode == CleanupMode::Force)
                    .v(false)
                    .build();
                match tokio::time::timeout(
                    DOCKER_CLEANUP_TIMEOUT,
                    docker.remove_container(cid, Some(rm_opts)),
                )
                .await
                {
                    Ok(res) => res.map_err(|e| e.to_string()),
                    Err(_) => Err(format!(
                        "docker remove_container timed out after {:?}",
                        DOCKER_CLEANUP_TIMEOUT
                    )),
                }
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
                match tokio::time::timeout(
                    DOCKER_CLEANUP_TIMEOUT,
                    docker.remove_volume(vname, Some(rm_opts)),
                )
                .await
                {
                    Ok(res) => res.map_err(|e| e.to_string()),
                    Err(_) => Err(format!(
                        "docker remove_volume timed out after {:?}",
                        DOCKER_CLEANUP_TIMEOUT
                    )),
                }
            }
            "network" => {
                let net_id = res
                    .rollback_recipe
                    .get("network_id")
                    .or_else(|| res.rollback_recipe.get("name"))
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| anyhow::anyhow!("missing network_id in rollback_recipe"))?;
                match tokio::time::timeout(DOCKER_CLEANUP_TIMEOUT, docker.remove_network(net_id))
                    .await
                {
                    Ok(res) => res.map_err(|e| e.to_string()),
                    Err(_) => Err(format!(
                        "docker remove_network timed out after {:?}",
                        DOCKER_CLEANUP_TIMEOUT
                    )),
                }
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
            Err(err) => (ReceiptStatus::Failed, Some(err)),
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

fn is_builtin_docker_network(name: &str) -> bool {
    matches!(
        name,
        "bridge" | "host" | "none" | "ingress" | "docker_gwbridge"
    )
}

fn build_container_recipe(
    container_id: &str,
    name: &str,
    state: &str,
    compose_working_dir: Option<&str>,
) -> serde_json::Value {
    let mut map = serde_json::Map::new();
    map.insert("entity".into(), serde_json::json!("container"));
    map.insert("container_id".into(), serde_json::json!(container_id));
    map.insert("name".into(), serde_json::json!(name));
    map.insert("state".into(), serde_json::json!(state));
    if let Some(wd) = compose_working_dir {
        map.insert("compose_working_dir".into(), serde_json::json!(wd));
    }
    serde_json::Value::Object(map)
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

    #[test]
    fn filters_relevant_docker_events() {
        use bollard::models::EventActor;

        let labeled_die = EventMessage {
            typ: Some(EventMessageTypeEnum::CONTAINER),
            action: Some("die".into()),
            actor: Some(EventActor {
                id: Some("cid123".into()),
                attributes: Some(HashMap::from([(
                    ZEROSIDE_DOCKER_LABEL.into(),
                    "sess-1".into(),
                )])),
            }),
            ..Default::default()
        };
        assert!(is_relevant_docker_event(&labeled_die));

        let vol_destroy = EventMessage {
            typ: Some(EventMessageTypeEnum::VOLUME),
            action: Some("destroy".into()),
            ..Default::default()
        };
        assert!(is_relevant_docker_event(&vol_destroy));

        let exec_die = EventMessage {
            typ: Some(EventMessageTypeEnum::CONTAINER),
            action: Some("exec_die".into()),
            ..Default::default()
        };
        assert!(!is_relevant_docker_event(&exec_die));

        let image_pull = EventMessage {
            typ: Some(EventMessageTypeEnum::IMAGE),
            action: Some("destroy".into()),
            ..Default::default()
        };
        assert!(!is_relevant_docker_event(&image_pull));
    }

    #[tokio::test]
    async fn watcher_exits_cleanly_when_receiver_dropped() {
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        let connected = Arc::new(AtomicBool::new(false));
        let handle = spawn_docker_event_watcher(tx, Arc::clone(&connected))
            .expect("should spawn inside tokio runtime");
        drop(rx);
        tokio::time::timeout(Duration::from_secs(4), handle)
            .await
            .expect("watcher should exit promptly after receiver drop")
            .expect("watcher task should not panic");
        assert!(!connected.load(Ordering::Relaxed));
    }

    #[tokio::test]
    async fn diff_detects_new_networks_and_preserves_compose_working_dir() {
        let provider = DockerProvider::new();
        let scope = Scope {
            session_id: "sess-net".into(),
            cwd: PathBuf::from("/tmp"),
            ..Default::default()
        };
        let before = Snapshot {
            provider: "docker".into(),
            captured_at: 1,
            scope: scope.clone(),
            payload: serde_json::json!({
                "containers": [],
                "volumes": [],
                "networks": [{
                    "id": "pre-net",
                    "name": "existing-net",
                    "driver": "bridge",
                    "session_label": null
                }]
            }),
        };
        let after = Snapshot {
            provider: "docker".into(),
            captured_at: 2,
            scope: scope.clone(),
            payload: serde_json::json!({
                "containers": [{
                    "id": "compose-c1",
                    "name": "web",
                    "image": "nginx",
                    "state": "running",
                    "command": null,
                    "disk_bytes": 0,
                    "session_label": "sess-net",
                    "compose_working_dir": "/tmp/my-compose-proj"
                }],
                "volumes": [],
                "networks": [
                    {
                        "id": "pre-net",
                        "name": "existing-net",
                        "driver": "bridge",
                        "session_label": null
                    },
                    {
                        "id": "net-123",
                        "name": "agent_default",
                        "driver": "bridge",
                        "session_label": "sess-net"
                    },
                    {
                        "id": "builtin-bridge",
                        "name": "bridge",
                        "driver": "bridge",
                        "session_label": null
                    }
                ]
            }),
        };

        let findings = provider.diff(&before, &after).await.unwrap();
        assert_eq!(findings.len(), 2);

        let container = findings
            .iter()
            .find(|f| f.kind == ResourceKind::Container)
            .unwrap();
        assert_eq!(
            container.rollback_recipe["compose_working_dir"].as_str(),
            Some("/tmp/my-compose-proj")
        );

        let net = findings
            .iter()
            .find(|f| f.kind == ResourceKind::Network)
            .unwrap();
        assert_eq!(net.target_key, "network:net-123");
        assert_eq!(net.display_name, "agent_default");
        assert_eq!(net.confidence, Confidence::Exact);
        assert_eq!(net.rollback_recipe["entity"].as_str(), Some("network"));
        assert_eq!(net.rollback_recipe["network_id"].as_str(), Some("net-123"));

        assert!(is_builtin_docker_network("bridge"));
        assert!(is_builtin_docker_network("host"));
        assert!(is_builtin_docker_network("none"));
        assert!(is_builtin_docker_network("ingress"));
        assert!(is_builtin_docker_network("docker_gwbridge"));
        assert!(!is_builtin_docker_network("agent_default"));
    }

    #[tokio::test]
    async fn connect_docker_best_effort_short_circuits_when_no_sockets_or_context() {
        let tmp = tempfile::TempDir::new().unwrap();
        let fake_home = tmp.path().join("empty-home");
        std::fs::create_dir_all(&fake_home).unwrap();

        assert!(!has_docker_context_config(&fake_home));

        // When no DOCKER_HOST/DOCKER_CONTEXT, no ~/.docker config, and no /var/run/docker.sock
        // (or if /var/run/docker.sock doesn't exist), it short-circuits immediately.
        let started = std::time::Instant::now();
        let res = connect_docker_best_effort_with(None, None, &fake_home).await;
        if !std::path::Path::new("/var/run/docker.sock").exists() {
            assert!(res.is_none());
            assert!(
                started.elapsed() < Duration::from_millis(500),
                "expected immediate short-circuit, took {:?}",
                started.elapsed()
            );
        }
    }
}
