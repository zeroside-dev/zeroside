use crate::error::{CoreError, Result};
use crate::model::{
    Attribution, CleanupAction, CleanupReceipt, Confidence, DiscoveredResource, GcRoot,
    OwnershipEdge, ReceiptStatus, ResourceKind, ResourceRecord, ResourceState, RiskLevel, RootKind,
    RootStatus, new_id, now_unix_secs,
};
use rusqlite::{Connection, OptionalExtension, params};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::Duration;

const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS gc_roots (
    id              TEXT PRIMARY KEY,
    kind            TEXT NOT NULL,
    agent_type      TEXT,
    root_pid        INTEGER,
    repo_root       TEXT,
    worktree_path   TEXT,
    prefix_dir      TEXT,
    status          TEXT NOT NULL,
    created_at      INTEGER NOT NULL,
    last_seen_at    INTEGER NOT NULL,
    ended_at        INTEGER
);

CREATE TABLE IF NOT EXISTS resources (
    id              TEXT PRIMARY KEY,
    provider        TEXT NOT NULL,
    kind            TEXT NOT NULL,
    target_key      TEXT NOT NULL,
    display_name    TEXT NOT NULL,
    trigger_cmd     TEXT,
    confidence      TEXT NOT NULL,
    risk_level      TEXT NOT NULL,
    state           TEXT NOT NULL,
    memory_bytes    INTEGER NOT NULL DEFAULT 0,
    disk_bytes      INTEGER NOT NULL DEFAULT 0,
    rollback_recipe TEXT NOT NULL,
    created_at      INTEGER NOT NULL,
    updated_at      INTEGER NOT NULL,
    UNIQUE(provider, target_key)
);

CREATE TABLE IF NOT EXISTS ownership_edges (
    root_id         TEXT NOT NULL REFERENCES gc_roots(id) ON DELETE CASCADE,
    resource_id     TEXT NOT NULL REFERENCES resources(id) ON DELETE CASCADE,
    attribution     TEXT NOT NULL,
    created_at      INTEGER NOT NULL,
    PRIMARY KEY (root_id, resource_id)
);

CREATE TABLE IF NOT EXISTS cleanup_receipts (
    id              TEXT PRIMARY KEY,
    resource_id     TEXT NOT NULL REFERENCES resources(id),
    action          TEXT NOT NULL,
    trash_path      TEXT,
    undo_recipe     TEXT,
    status          TEXT NOT NULL,
    error_message   TEXT,
    executed_at     INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_gc_roots_status ON gc_roots(status);
CREATE INDEX IF NOT EXISTS idx_resources_state ON resources(state);
CREATE INDEX IF NOT EXISTS idx_edges_resource ON ownership_edges(resource_id);
"#;

pub struct Ledger {
    conn: Connection,
}

impl Ledger {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(path)?;
        Self::init(conn)
    }

    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        Self::init(conn)
    }

    fn init(conn: Connection) -> Result<Self> {
        conn.busy_timeout(Duration::from_secs(5))?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.execute_batch(SCHEMA_SQL)?;
        Ok(Self { conn })
    }

    pub fn upsert_root(&self, root: &GcRoot) -> Result<()> {
        self.conn.execute(
            r#"
            INSERT INTO gc_roots (
                id, kind, agent_type, root_pid, repo_root, worktree_path,
                prefix_dir, status, created_at, last_seen_at, ended_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
            ON CONFLICT(id) DO UPDATE SET
                agent_type    = COALESCE(excluded.agent_type, gc_roots.agent_type),
                root_pid      = COALESCE(excluded.root_pid, gc_roots.root_pid),
                repo_root     = COALESCE(excluded.repo_root, gc_roots.repo_root),
                worktree_path = COALESCE(excluded.worktree_path, gc_roots.worktree_path),
                prefix_dir    = COALESCE(excluded.prefix_dir, gc_roots.prefix_dir),
                status        = excluded.status,
                last_seen_at  = excluded.last_seen_at,
                ended_at      = COALESCE(excluded.ended_at, gc_roots.ended_at)
            "#,
            params![
                root.id,
                root.kind.as_str(),
                root.agent_type,
                root.root_pid.map(i64::from),
                root.repo_root.as_ref().map(|p| p.to_string_lossy().into_owned()),
                root.worktree_path.as_ref().map(|p| p.to_string_lossy().into_owned()),
                root.prefix_dir.as_ref().map(|p| p.to_string_lossy().into_owned()),
                root.status.as_str(),
                root.created_at,
                root.last_seen_at,
                root.ended_at,
            ],
        )?;
        Ok(())
    }

    pub fn mark_root_status(&self, root_id: &str, status: RootStatus) -> Result<bool> {
        let now = now_unix_secs();
        let ended_at = match status {
            RootStatus::Ended | RootStatus::Crashed | RootStatus::Cleaned => Some(now),
            RootStatus::Active => None,
        };
        let changed = self.conn.execute(
            r#"
            UPDATE gc_roots
            SET status = ?2, last_seen_at = ?3, ended_at = COALESCE(?4, ended_at)
            WHERE id = ?1
            "#,
            params![root_id, status.as_str(), now, ended_at],
        )?;
        Ok(changed > 0)
    }

    pub fn get_root(&self, root_id: &str) -> Result<Option<GcRoot>> {
        let row = self
            .conn
            .query_row(
                "SELECT id, kind, agent_type, root_pid, repo_root, worktree_path, prefix_dir, status, created_at, last_seen_at, ended_at FROM gc_roots WHERE id = ?1",
                params![root_id],
                Self::map_root,
            )
            .optional()?;
        match row {
            Some(parsed) => Ok(Some(parsed?)),
            None => Ok(None),
        }
    }

    pub fn touch_root(&self, root_id: &str) -> Result<bool> {
        let now = now_unix_secs();
        let changed = self.conn.execute(
            "UPDATE gc_roots SET last_seen_at = ?2 WHERE id = ?1",
            params![root_id, now],
        )?;
        Ok(changed > 0)
    }

    /// Transitions active session roots whose `root_pid` is no longer alive and whose
    /// `(now - last_seen_at) >= grace_secs` to `RootStatus::Crashed` with `ended_at = now`.
    pub fn reconcile_dead_roots<F>(&self, is_pid_alive: F, grace_secs: u64) -> Result<usize>
    where
        F: Fn(u32) -> bool,
    {
        let now = now_unix_secs();
        let grace = grace_secs as i64;
        let active_roots = self.list_roots(Some(RootStatus::Active))?;
        let mut transitioned = 0usize;

        for root in active_roots {
            if root.kind != RootKind::Session {
                continue;
            }
            let Some(pid) = root.root_pid else {
                continue;
            };
            if (now - root.last_seen_at) >= grace && !is_pid_alive(pid) {
                let changed = self.conn.execute(
                    r#"
                    UPDATE gc_roots
                    SET status = ?2, ended_at = ?3
                    WHERE id = ?1 AND status = 'active'
                    "#,
                    params![root.id, RootStatus::Crashed.as_str(), now],
                )?;
                if changed > 0 {
                    transitioned += 1;
                }
            }
        }

        Ok(transitioned)
    }

    /// Returns true if another active session root (besides `exclude_session_id`) exists,
    /// indicating a concurrent global install window across sessions.
    pub fn has_other_active_session(&self, exclude_session_id: &str) -> Result<bool> {
        let exists: bool = self.conn.query_row(
            r#"
            SELECT EXISTS(
                SELECT 1 FROM gc_roots
                WHERE kind = 'session' AND status = 'active' AND id != ?1
            )
            "#,
            params![exclude_session_id],
            |row| row.get(0),
        )?;
        Ok(exists)
    }

    /// Returns promoted/ignored `target_key`/`display_name` values and any `prefix_dir` paths
    /// of roots owning promoted/ignored items.
    pub fn list_promoted_targets(&self) -> Result<(HashSet<String>, HashSet<PathBuf>)> {
        let mut targets = HashSet::new();
        let mut stmt = self.conn.prepare(
            r#"
            SELECT target_key, display_name
            FROM resources r
            WHERE r.state IN ('promoted', 'ignored')
               OR EXISTS (
                   SELECT 1
                   FROM ownership_edges e
                   INNER JOIN gc_roots g ON g.id = e.root_id
                   WHERE e.resource_id = r.id
                     AND g.kind = 'user_pin'
                     AND g.status = 'active'
               )
            "#,
        )?;
        let rows = stmt
            .query_map([], |row| {
                let key: String = row.get(0)?;
                let name: String = row.get(1)?;
                Ok((key, name))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        for (key, name) in rows {
            targets.insert(key);
            targets.insert(name);
        }

        let mut prefixes = HashSet::new();
        let mut prefix_stmt = self.conn.prepare(
            r#"
            SELECT DISTINCT g.prefix_dir
            FROM gc_roots g
            INNER JOIN ownership_edges e ON e.root_id = g.id
            INNER JOIN resources r ON r.id = e.resource_id
            WHERE g.prefix_dir IS NOT NULL
              AND (
                  r.state IN ('promoted', 'ignored')
                  OR EXISTS (
                      SELECT 1
                      FROM ownership_edges e2
                      INNER JOIN gc_roots g2 ON g2.id = e2.root_id
                      WHERE e2.resource_id = r.id
                        AND g2.kind = 'user_pin'
                        AND g2.status = 'active'
                  )
              )
            "#,
        )?;
        let prefix_rows = prefix_stmt
            .query_map([], |row| row.get::<_, String>(0))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        for p in prefix_rows {
            prefixes.insert(PathBuf::from(p));
        }

        Ok((targets, prefixes))
    }

    pub fn list_roots(&self, status_filter: Option<RootStatus>) -> Result<Vec<GcRoot>> {
        let mut out = Vec::new();
        let (sql, filter_param) = match status_filter {
            Some(status) => (
                "SELECT id, kind, agent_type, root_pid, repo_root, worktree_path, prefix_dir, status, created_at, last_seen_at, ended_at FROM gc_roots WHERE status = ?1 ORDER BY created_at DESC",
                Some(status.as_str()),
            ),
            None => (
                "SELECT id, kind, agent_type, root_pid, repo_root, worktree_path, prefix_dir, status, created_at, last_seen_at, ended_at FROM gc_roots ORDER BY created_at DESC",
                None,
            ),
        };

        let mut stmt = self.conn.prepare(sql)?;
        let rows = if let Some(status_str) = filter_param {
            stmt.query_map(params![status_str], Self::map_root)?
                .collect::<std::result::Result<Vec<_>, _>>()?
        } else {
            stmt.query_map([], Self::map_root)?
                .collect::<std::result::Result<Vec<_>, _>>()?
        };
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn upsert_resource(&self, resource: &ResourceRecord) -> Result<String> {
        let recipe_json = serde_json::to_string(&resource.rollback_recipe)?;
        self.conn.execute(
            r#"
            INSERT INTO resources (
                id, provider, kind, target_key, display_name, trigger_cmd,
                confidence, risk_level, state, memory_bytes, disk_bytes,
                rollback_recipe, created_at, updated_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)
            ON CONFLICT(provider, target_key) DO UPDATE SET
                display_name    = excluded.display_name,
                trigger_cmd     = COALESCE(excluded.trigger_cmd, resources.trigger_cmd),
                confidence      = excluded.confidence,
                risk_level      = excluded.risk_level,
                state           = CASE
                    WHEN resources.state IN ('promoted', 'ignored') THEN resources.state
                    ELSE excluded.state
                END,
                memory_bytes    = excluded.memory_bytes,
                disk_bytes      = excluded.disk_bytes,
                rollback_recipe = excluded.rollback_recipe,
                updated_at      = excluded.updated_at
            "#,
            params![
                resource.id,
                resource.provider,
                resource.kind.as_str(),
                resource.target_key,
                resource.display_name,
                resource.trigger_cmd,
                resource.confidence.as_str(),
                resource.risk_level.as_str(),
                resource.state.as_str(),
                resource.memory_bytes as i64,
                resource.disk_bytes as i64,
                recipe_json,
                resource.created_at,
                resource.updated_at,
            ],
        )?;

        let id: String = self.conn.query_row(
            "SELECT id FROM resources WHERE provider = ?1 AND target_key = ?2",
            params![resource.provider, resource.target_key],
            |r| r.get(0),
        )?;
        Ok(id)
    }

    pub fn add_edge(&self, edge: &OwnershipEdge) -> Result<()> {
        self.conn.execute(
            r#"
            INSERT OR IGNORE INTO ownership_edges (root_id, resource_id, attribution, created_at)
            VALUES (?1, ?2, ?3, ?4)
            "#,
            params![
                edge.root_id,
                edge.resource_id,
                edge.attribution.as_str(),
                edge.created_at,
            ],
        )?;
        Ok(())
    }

    pub fn set_resource_state(&self, resource_id: &str, state: ResourceState) -> Result<bool> {
        let changed = self.conn.execute(
            "UPDATE resources SET state = ?2, updated_at = ?3 WHERE id = ?1",
            params![resource_id, state.as_str(), now_unix_secs()],
        )?;
        Ok(changed > 0)
    }

    pub fn record_receipt(&self, receipt: &CleanupReceipt) -> Result<()> {
        let undo_json = receipt
            .undo_recipe
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?;
        self.conn.execute(
            r#"
            INSERT INTO cleanup_receipts (
                id, resource_id, action, trash_path, undo_recipe,
                status, error_message, executed_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
            "#,
            params![
                receipt.id,
                receipt.resource_id,
                receipt.action.as_str(),
                receipt.trash_path.as_ref().map(|p| p.to_string_lossy().into_owned()),
                undo_json,
                receipt.status.as_str(),
                receipt.error_message,
                receipt.executed_at,
            ],
        )?;
        Ok(())
    }

    /// Mark-and-Sweep GC query: returns active resources not reachable from any live GC Root.
    ///
    /// A resource is considered reachable (protected) if at least one `ownership_edges` entry
    /// points from a `gc_roots` row whose `status = 'active'` (including `user_pin` roots).
    pub fn find_unreachable_resources(&self) -> Result<Vec<ResourceRecord>> {
        let mut stmt = self.conn.prepare(
            r#"
            SELECT r.id, r.provider, r.kind, r.target_key, r.display_name, r.trigger_cmd,
                   r.confidence, r.risk_level, r.state, r.memory_bytes, r.disk_bytes,
                   r.rollback_recipe, r.created_at, r.updated_at
            FROM resources r
            WHERE r.state = 'active'
              AND NOT EXISTS (
                  SELECT 1
                  FROM ownership_edges e
                  INNER JOIN gc_roots root ON root.id = e.root_id
                  WHERE e.resource_id = r.id
                    AND root.status = 'active'
              )
            ORDER BY r.memory_bytes DESC, r.disk_bytes DESC, r.created_at ASC
            "#,
        )?;

        let rows = stmt
            .query_map([], Self::map_resource)?
            .collect::<std::result::Result<Vec<_>, _>>()?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Persists scan discoveries into the ownership graph, preserving `promoted`/`ignored` pins.
    pub fn sync_discovered(&self, findings: &[DiscoveredResource]) -> Result<Vec<ResourceRecord>> {
        let now = now_unix_secs();
        let mut records = Vec::with_capacity(findings.len());

        for item in findings {
            let candidate = ResourceRecord {
                id: new_id(),
                provider: item.provider.clone(),
                kind: item.kind,
                target_key: item.target_key.clone(),
                display_name: item.display_name.clone(),
                trigger_cmd: item.trigger_cmd.clone(),
                confidence: item.confidence,
                risk_level: item.risk_level,
                state: ResourceState::Active,
                memory_bytes: item.memory_bytes,
                disk_bytes: item.disk_bytes,
                rollback_recipe: item.rollback_recipe.clone(),
                created_at: now,
                updated_at: now,
            };

            let res_id = self.upsert_resource(&candidate)?;

            if let Some(session_id) = &item.session_id {
                // Ensure the referenced session root exists (marked ended if discovered post-mortem).
                self.conn.execute(
                    r#"
                    INSERT OR IGNORE INTO gc_roots (
                        id, kind, status, created_at, last_seen_at, ended_at
                    ) VALUES (?1, 'session', 'ended', ?2, ?2, ?2)
                    "#,
                    params![session_id, now],
                )?;
                self.add_edge(&OwnershipEdge {
                    root_id: session_id.clone(),
                    resource_id: res_id.clone(),
                    attribution: item.attribution,
                    created_at: now,
                })?;
            }

            if let Some(stored) = self.get_resource(&res_id)? {
                records.push(stored);
            }
        }

        Ok(records)
    }

    /// Looks up a resource by exact ID, unique ID prefix/suffix (including `short_id`), or `target_key`.
    pub fn find_resource(&self, query: &str) -> Result<Option<ResourceRecord>> {
        if let Some(exact) = self.get_resource(query)? {
            return Ok(Some(exact));
        }

        let mut stmt = self.conn.prepare(
            r#"
            SELECT id, provider, kind, target_key, display_name, trigger_cmd,
                   confidence, risk_level, state, memory_bytes, disk_bytes,
                   rollback_recipe, created_at, updated_at
            FROM resources
            WHERE target_key = ?1 OR id LIKE ?2 OR id LIKE ?3
            LIMIT 2
            "#,
        )?;
        let prefix = format!("{query}%");
        let suffix = format!("%{query}");
        let rows = stmt
            .query_map(params![query, prefix, suffix], Self::map_resource)?
            .collect::<std::result::Result<Vec<_>, _>>()?;

        match rows.len() {
            0 => Ok(None),
            1 => Ok(Some(rows.into_iter().next().unwrap()?)),
            _ => Err(CoreError::InvalidValue(format!(
                "ambiguous resource id `{query}`; provide more characters"
            ))),
        }
    }

    /// Graduates a resource to permanent host retention by linking it to the global `user_pin` root.
    pub fn promote_resource(&self, query: &str) -> Result<Option<ResourceRecord>> {
        let Some(res) = self.find_resource(query)? else {
            return Ok(None);
        };
        let now = now_unix_secs();
        let pin_root = GcRoot {
            id: "pin-global".to_string(),
            kind: RootKind::UserPin,
            agent_type: None,
            root_pid: None,
            repo_root: None,
            worktree_path: None,
            prefix_dir: None,
            status: RootStatus::Active,
            created_at: now,
            last_seen_at: now,
            ended_at: None,
        };
        self.upsert_root(&pin_root)?;
        self.add_edge(&OwnershipEdge {
            root_id: pin_root.id,
            resource_id: res.id.clone(),
            attribution: Attribution::Pin,
            created_at: now,
        })?;
        self.set_resource_state(&res.id, ResourceState::Promoted)?;
        self.get_resource(&res.id)
    }

    /// Looks up a cleanup receipt by exact ID or unique ID prefix/suffix (including `short_id`).
    pub fn get_receipt(&self, query: &str) -> Result<Option<CleanupReceipt>> {
        let mut stmt = self.conn.prepare(
            r#"
            SELECT id, resource_id, action, trash_path, undo_recipe,
                   status, error_message, executed_at
            FROM cleanup_receipts
            WHERE id = ?1 OR id LIKE ?2 OR id LIKE ?3
            LIMIT 2
            "#,
        )?;
        let prefix = format!("{query}%");
        let suffix = format!("%{query}");
        let rows = stmt
            .query_map(params![query, prefix, suffix], Self::map_receipt)?
            .collect::<std::result::Result<Vec<_>, _>>()?;

        match rows.len() {
            0 => Ok(None),
            1 => Ok(Some(rows.into_iter().next().unwrap()?)),
            _ => Err(CoreError::InvalidValue(format!(
                "ambiguous receipt id `{query}`; provide more characters"
            ))),
        }
    }

    pub fn mark_receipt_undone(&self, receipt_id: &str) -> Result<bool> {
        let changed = self.conn.execute(
            "UPDATE cleanup_receipts SET status = 'undone' WHERE id = ?1",
            params![receipt_id],
        )?;
        Ok(changed > 0)
    }

    pub fn list_recent_receipts(&self, limit: usize) -> Result<Vec<CleanupReceipt>> {
        let mut stmt = self.conn.prepare(
            r#"
            SELECT id, resource_id, action, trash_path, undo_recipe,
                   status, error_message, executed_at
            FROM cleanup_receipts
            ORDER BY executed_at DESC
            LIMIT ?1
            "#,
        )?;
        let rows = stmt
            .query_map(params![limit as i64], Self::map_receipt)?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Mark-and-Sweep GC query scoped to a specific ended session ID.
    pub fn find_unreachable_for_session(&self, session_id: &str) -> Result<Vec<ResourceRecord>> {
        let mut stmt = self.conn.prepare(
            r#"
            SELECT r.id, r.provider, r.kind, r.target_key, r.display_name, r.trigger_cmd,
                   r.confidence, r.risk_level, r.state, r.memory_bytes, r.disk_bytes,
                   r.rollback_recipe, r.created_at, r.updated_at
            FROM resources r
            INNER JOIN ownership_edges se ON se.resource_id = r.id AND se.root_id = ?1
            WHERE r.state = 'active'
              AND NOT EXISTS (
                  SELECT 1
                  FROM ownership_edges e
                  INNER JOIN gc_roots root ON root.id = e.root_id
                  WHERE e.resource_id = r.id
                    AND root.status = 'active'
              )
            ORDER BY r.memory_bytes DESC, r.disk_bytes DESC, r.created_at ASC
            "#,
        )?;

        let rows = stmt
            .query_map(params![session_id], Self::map_resource)?
            .collect::<std::result::Result<Vec<_>, _>>()?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn get_resource(&self, id: &str) -> Result<Option<ResourceRecord>> {
        let row = self
            .conn
            .query_row(
                r#"
                SELECT id, provider, kind, target_key, display_name, trigger_cmd,
                       confidence, risk_level, state, memory_bytes, disk_bytes,
                       rollback_recipe, created_at, updated_at
                FROM resources
                WHERE id = ?1
                "#,
                params![id],
                Self::map_resource,
            )
            .optional()?;
        match row {
            Some(parsed) => Ok(Some(parsed?)),
            None => Ok(None),
        }
    }

    fn map_root(row: &rusqlite::Row<'_>) -> rusqlite::Result<Result<GcRoot>> {
        let id: String = row.get(0)?;
        let kind_str: String = row.get(1)?;
        let agent_type: Option<String> = row.get(2)?;
        let root_pid: Option<i64> = row.get(3)?;
        let repo_root: Option<String> = row.get(4)?;
        let worktree_path: Option<String> = row.get(5)?;
        let prefix_dir: Option<String> = row.get(6)?;
        let status_str: String = row.get(7)?;
        let created_at: i64 = row.get(8)?;
        let last_seen_at: i64 = row.get(9)?;
        let ended_at: Option<i64> = row.get(10)?;

        Ok((|| {
            let kind = RootKind::parse(&kind_str)
                .ok_or_else(|| CoreError::InvalidValue(format!("unknown root kind: {kind_str}")))?;
            let status = RootStatus::parse(&status_str).ok_or_else(|| {
                CoreError::InvalidValue(format!("unknown root status: {status_str}"))
            })?;
            Ok(GcRoot {
                id,
                kind,
                agent_type,
                root_pid: root_pid.map(|p| p as u32),
                repo_root: repo_root.map(PathBuf::from),
                worktree_path: worktree_path.map(PathBuf::from),
                prefix_dir: prefix_dir.map(PathBuf::from),
                status,
                created_at,
                last_seen_at,
                ended_at,
            })
        })())
    }

    fn map_resource(row: &rusqlite::Row<'_>) -> rusqlite::Result<Result<ResourceRecord>> {
        let id: String = row.get(0)?;
        let provider: String = row.get(1)?;
        let kind_str: String = row.get(2)?;
        let target_key: String = row.get(3)?;
        let display_name: String = row.get(4)?;
        let trigger_cmd: Option<String> = row.get(5)?;
        let conf_str: String = row.get(6)?;
        let risk_str: String = row.get(7)?;
        let state_str: String = row.get(8)?;
        let memory_bytes: i64 = row.get(9)?;
        let disk_bytes: i64 = row.get(10)?;
        let recipe_raw: String = row.get(11)?;
        let created_at: i64 = row.get(12)?;
        let updated_at: i64 = row.get(13)?;

        Ok((|| {
            let kind = ResourceKind::parse(&kind_str).ok_or_else(|| {
                CoreError::InvalidValue(format!("unknown resource kind: {kind_str}"))
            })?;
            let confidence = Confidence::parse(&conf_str).ok_or_else(|| {
                CoreError::InvalidValue(format!("unknown confidence: {conf_str}"))
            })?;
            let risk_level = RiskLevel::parse(&risk_str).ok_or_else(|| {
                CoreError::InvalidValue(format!("unknown risk level: {risk_str}"))
            })?;
            let state = ResourceState::parse(&state_str).ok_or_else(|| {
                CoreError::InvalidValue(format!("unknown resource state: {state_str}"))
            })?;
            let rollback_recipe: serde_json::Value = serde_json::from_str(&recipe_raw)?;

            Ok(ResourceRecord {
                id,
                provider,
                kind,
                target_key,
                display_name,
                trigger_cmd,
                confidence,
                risk_level,
                state,
                memory_bytes: memory_bytes.max(0) as u64,
                disk_bytes: disk_bytes.max(0) as u64,
                rollback_recipe,
                created_at,
                updated_at,
            })
        })())
    }

    fn map_receipt(row: &rusqlite::Row<'_>) -> rusqlite::Result<Result<CleanupReceipt>> {
        let id: String = row.get(0)?;
        let resource_id: String = row.get(1)?;
        let action_str: String = row.get(2)?;
        let trash_path: Option<String> = row.get(3)?;
        let undo_raw: Option<String> = row.get(4)?;
        let status_str: String = row.get(5)?;
        let error_message: Option<String> = row.get(6)?;
        let executed_at: i64 = row.get(7)?;

        Ok((|| {
            let action = CleanupAction::parse(&action_str).ok_or_else(|| {
                CoreError::InvalidValue(format!("unknown cleanup action: {action_str}"))
            })?;
            let status = ReceiptStatus::parse(&status_str).ok_or_else(|| {
                CoreError::InvalidValue(format!("unknown receipt status: {status_str}"))
            })?;
            let undo_recipe = undo_raw
                .as_deref()
                .map(serde_json::from_str)
                .transpose()?;

            Ok(CleanupReceipt {
                id,
                resource_id,
                action,
                trash_path: trash_path.map(PathBuf::from),
                undo_recipe,
                status,
                error_message,
                executed_at,
            })
        })())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_root(id: &str, kind: RootKind, status: RootStatus) -> GcRoot {
        let now = now_unix_secs();
        GcRoot {
            id: id.to_string(),
            kind,
            agent_type: Some("claude".to_string()),
            root_pid: Some(4242),
            repo_root: None,
            worktree_path: None,
            prefix_dir: None,
            status,
            created_at: now,
            last_seen_at: now,
            ended_at: None,
        }
    }

    fn sample_resource(provider: &str, key: &str, mem: u64) -> ResourceRecord {
        let now = now_unix_secs();
        ResourceRecord {
            id: new_id(),
            provider: provider.to_string(),
            kind: ResourceKind::Process,
            target_key: key.to_string(),
            display_name: format!("{provider}:{key}"),
            trigger_cmd: Some("npm run dev".to_string()),
            confidence: Confidence::Exact,
            risk_level: RiskLevel::Low,
            state: ResourceState::Active,
            memory_bytes: mem,
            disk_bytes: 0,
            rollback_recipe: serde_json::json!({ "pid": 9999 }),
            created_at: now,
            updated_at: now,
        }
    }

    #[test]
    fn mark_and_sweep_respects_reference_counting_and_pins() {
        let ledger = Ledger::open_in_memory().unwrap();
        let now = now_unix_secs();

        let root_a = sample_root("sess-a", RootKind::Session, RootStatus::Active);
        let root_b = sample_root("sess-b", RootKind::Session, RootStatus::Active);
        let user_pin = sample_root("pin-global", RootKind::UserPin, RootStatus::Active);
        ledger.upsert_root(&root_a).unwrap();
        ledger.upsert_root(&root_b).unwrap();
        ledger.upsert_root(&user_pin).unwrap();

        let exclusive_id = ledger
            .upsert_resource(&sample_resource("process", "pid:1001", 500_000))
            .unwrap();
        let shared_id = ledger
            .upsert_resource(&sample_resource("brew", "formula:ffmpeg", 0))
            .unwrap();
        let pinned_id = ledger
            .upsert_resource(&sample_resource("brew", "formula:jq", 0))
            .unwrap();

        // exclusive -> sess-a only
        ledger
            .add_edge(&OwnershipEdge {
                root_id: "sess-a".into(),
                resource_id: exclusive_id.clone(),
                attribution: Attribution::EnvCookie,
                created_at: now,
            })
            .unwrap();

        // shared -> sess-a AND sess-b
        for root_id in ["sess-a", "sess-b"] {
            ledger
                .add_edge(&OwnershipEdge {
                    root_id: root_id.into(),
                    resource_id: shared_id.clone(),
                    attribution: Attribution::HookDiff,
                    created_at: now,
                })
                .unwrap();
        }

        // pinned -> sess-a AND user_pin
        ledger
            .add_edge(&OwnershipEdge {
                root_id: "sess-a".into(),
                resource_id: pinned_id.clone(),
                attribution: Attribution::HookDiff,
                created_at: now,
            })
            .unwrap();
        ledger
            .add_edge(&OwnershipEdge {
                root_id: "pin-global".into(),
                resource_id: pinned_id.clone(),
                attribution: Attribution::Pin,
                created_at: now,
            })
            .unwrap();

        // All roots active -> nothing unreachable.
        assert!(ledger.find_unreachable_resources().unwrap().is_empty());

        // End sess-a -> only exclusive_id becomes unreachable; shared & pinned remain protected.
        ledger.mark_root_status("sess-a", RootStatus::Ended).unwrap();
        let candidates = ledger.find_unreachable_resources().unwrap();
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].id, exclusive_id);

        // End sess-b -> shared_id also becomes unreachable; pinned_id stays protected.
        ledger.mark_root_status("sess-b", RootStatus::Ended).unwrap();
        let candidates = ledger.find_unreachable_resources().unwrap();
        let ids: Vec<&str> = candidates.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(ids, vec![exclusive_id.as_str(), shared_id.as_str()]);
    }

    #[test]
    fn promote_persists_across_resync_and_receipt_prefix_lookup() {
        let ledger = Ledger::open_in_memory().unwrap();
        let findings = vec![DiscoveredResource {
            provider: "brew".into(),
            kind: ResourceKind::GlobalPackage,
            target_key: "formula:jq".into(),
            display_name: "jq".into(),
            trigger_cmd: Some("brew install jq".into()),
            confidence: Confidence::High,
            risk_level: RiskLevel::Medium,
            attribution: Attribution::HookDiff,
            session_id: Some("sess-old".into()),
            memory_bytes: 0,
            disk_bytes: 1_000_000,
            reason: "installed in ended session".into(),
            rollback_recipe: serde_json::json!({ "formula": "jq" }),
        }];

        let synced = ledger.sync_discovered(&findings).unwrap();
        assert_eq!(synced.len(), 1);
        let id = synced[0].id.clone();

        // Promote using short prefix of ULID.
        let promoted = ledger.promote_resource(&id[..8]).unwrap().unwrap();
        assert_eq!(promoted.state, ResourceState::Promoted);

        // Re-syncing the same finding keeps it promoted and excluded from unreachable GC candidates.
        let resynced = ledger.sync_discovered(&findings).unwrap();
        assert_eq!(resynced[0].state, ResourceState::Promoted);
        assert!(ledger.find_unreachable_resources().unwrap().is_empty());

        // Receipt lookup by prefix + mark_undone.
        let receipt_id = new_id();
        ledger
            .record_receipt(&CleanupReceipt {
                id: receipt_id.clone(),
                resource_id: id,
                action: CleanupAction::Trash,
                trash_path: Some(PathBuf::from("/tmp/trash/item")),
                undo_recipe: None,
                status: ReceiptStatus::Success,
                error_message: None,
                executed_at: now_unix_secs(),
            })
            .unwrap();

        let fetched = ledger.get_receipt(&receipt_id[..8]).unwrap().unwrap();
        assert_eq!(fetched.id, receipt_id);
        assert_eq!(fetched.status, ReceiptStatus::Success);
        assert!(ledger.mark_receipt_undone(&receipt_id).unwrap());
        assert_eq!(
            ledger.get_receipt(&receipt_id).unwrap().unwrap().status,
            ReceiptStatus::Undone
        );
    }

    #[test]
    fn reconcile_dead_roots_respects_grace_and_pid_liveness() {
        let ledger = Ledger::open_in_memory().unwrap();
        let now = now_unix_secs();

        // Dead PID, past grace window -> should transition to Crashed
        let mut dead_old = sample_root("sess-dead-old", RootKind::Session, RootStatus::Active);
        dead_old.root_pid = Some(1001);
        dead_old.last_seen_at = now - 120;
        ledger.upsert_root(&dead_old).unwrap();

        // Dead PID, within grace window -> should remain Active
        let mut dead_fresh = sample_root("sess-dead-fresh", RootKind::Session, RootStatus::Active);
        dead_fresh.root_pid = Some(1002);
        dead_fresh.last_seen_at = now - 5;
        ledger.upsert_root(&dead_fresh).unwrap();

        // Alive PID, past grace window -> should remain Active
        let mut alive_old = sample_root("sess-alive-old", RootKind::Session, RootStatus::Active);
        alive_old.root_pid = Some(1003);
        alive_old.last_seen_at = now - 300;
        ledger.upsert_root(&alive_old).unwrap();

        // Non-session root (UserPin) with no/dead PID -> should remain Active
        let mut pin_root = sample_root("pin-global", RootKind::UserPin, RootStatus::Active);
        pin_root.root_pid = Some(1004);
        pin_root.last_seen_at = now - 300;
        ledger.upsert_root(&pin_root).unwrap();

        let changed = ledger
            .reconcile_dead_roots(|pid| pid == 1003, 60)
            .unwrap();
        assert_eq!(changed, 1);

        let r_dead_old = ledger.get_root("sess-dead-old").unwrap().unwrap();
        assert_eq!(r_dead_old.status, RootStatus::Crashed);
        assert!(r_dead_old.ended_at.is_some());

        assert_eq!(
            ledger.get_root("sess-dead-fresh").unwrap().unwrap().status,
            RootStatus::Active
        );
        assert_eq!(
            ledger.get_root("sess-alive-old").unwrap().unwrap().status,
            RootStatus::Active
        );
        assert_eq!(
            ledger.get_root("pin-global").unwrap().unwrap().status,
            RootStatus::Active
        );

        // touch_root updates last_seen_at; verify concurrent active session check
        assert!(ledger.touch_root("sess-dead-fresh").unwrap());
        assert!(!ledger.touch_root("nonexistent-root").unwrap());
        assert!(ledger.has_other_active_session("sess-dead-fresh").unwrap());
        ledger
            .mark_root_status("sess-alive-old", RootStatus::Ended)
            .unwrap();
        assert!(!ledger.has_other_active_session("sess-dead-fresh").unwrap());
    }

    #[test]
    fn list_promoted_targets_returns_keys_names_and_owner_prefixes() {
        let ledger = Ledger::open_in_memory().unwrap();
        let now = now_unix_secs();

        let mut sess_promoted = sample_root("sess-p", RootKind::Session, RootStatus::Ended);
        sess_promoted.prefix_dir = Some(PathBuf::from("/tmp/zeroside/sess-p/prefix"));
        ledger.upsert_root(&sess_promoted).unwrap();

        let mut sess_unpromoted = sample_root("sess-u", RootKind::Session, RootStatus::Ended);
        sess_unpromoted.prefix_dir = Some(PathBuf::from("/tmp/zeroside/sess-u/prefix"));
        ledger.upsert_root(&sess_unpromoted).unwrap();

        let res_promoted = ledger
            .upsert_resource(&ResourceRecord {
                id: new_id(),
                provider: "npm-global".into(),
                kind: ResourceKind::GlobalPackage,
                target_key: "npm-global:typescript@/tmp/zeroside/sess-p/prefix".into(),
                display_name: "typescript".into(),
                trigger_cmd: Some("npm install -g typescript".into()),
                confidence: Confidence::Exact,
                risk_level: RiskLevel::Low,
                state: ResourceState::Active,
                memory_bytes: 0,
                disk_bytes: 1024,
                rollback_recipe: serde_json::json!({ "target": "typescript" }),
                created_at: now,
                updated_at: now,
            })
            .unwrap();
        ledger
            .add_edge(&OwnershipEdge {
                root_id: "sess-p".into(),
                resource_id: res_promoted.clone(),
                attribution: Attribution::Prefix,
                created_at: now,
            })
            .unwrap();
        ledger.promote_resource(&res_promoted).unwrap();

        let res_ignored = ledger
            .upsert_resource(&ResourceRecord {
                id: new_id(),
                provider: "brew".into(),
                kind: ResourceKind::GlobalPackage,
                target_key: "brew:jq".into(),
                display_name: "jq".into(),
                trigger_cmd: None,
                confidence: Confidence::High,
                risk_level: RiskLevel::Medium,
                state: ResourceState::Ignored,
                memory_bytes: 0,
                disk_bytes: 512,
                rollback_recipe: serde_json::json!({}),
                created_at: now,
                updated_at: now,
            })
            .unwrap();
        let _ = res_ignored;

        let res_active = ledger
            .upsert_resource(&ResourceRecord {
                id: new_id(),
                provider: "npm-global".into(),
                kind: ResourceKind::GlobalPackage,
                target_key: "npm-global:ephemeral-pkg".into(),
                display_name: "ephemeral-pkg".into(),
                trigger_cmd: None,
                confidence: Confidence::Exact,
                risk_level: RiskLevel::Low,
                state: ResourceState::Active,
                memory_bytes: 0,
                disk_bytes: 256,
                rollback_recipe: serde_json::json!({}),
                created_at: now,
                updated_at: now,
            })
            .unwrap();
        ledger
            .add_edge(&OwnershipEdge {
                root_id: "sess-u".into(),
                resource_id: res_active,
                attribution: Attribution::Prefix,
                created_at: now,
            })
            .unwrap();

        let (targets, prefixes) = ledger.list_promoted_targets().unwrap();
        assert!(targets.contains("npm-global:typescript@/tmp/zeroside/sess-p/prefix"));
        assert!(targets.contains("typescript"));
        assert!(targets.contains("brew:jq"));
        assert!(targets.contains("jq"));
        assert!(!targets.contains("ephemeral-pkg"));
        assert!(!targets.contains("npm-global:ephemeral-pkg"));

        assert!(prefixes.contains(&PathBuf::from("/tmp/zeroside/sess-p/prefix")));
        assert!(!prefixes.contains(&PathBuf::from("/tmp/zeroside/sess-u/prefix")));
    }
}
