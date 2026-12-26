use crate::error::{CoreError, Result};
use crate::model::{
    Attribution, CleanupAction, CleanupReceipt, Confidence, DiscoveredResource, GcRoot,
    LedgerHealth, LedgerPruneReport, OwnershipEdge, ReceiptStatus, ResourceKind, ResourceRecord,
    ResourceState, ResourceStateCounts, RiskLevel, RootKind, RootStatus, new_id, now_unix_secs,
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

struct TxGuard<'a> {
    conn: &'a Connection,
    committed: bool,
}

impl<'a> TxGuard<'a> {
    fn begin_immediate(conn: &'a Connection) -> Result<Self> {
        conn.execute_batch("BEGIN IMMEDIATE;")?;
        Ok(Self {
            conn,
            committed: false,
        })
    }

    fn commit(mut self) -> Result<()> {
        self.conn.execute_batch("COMMIT;")?;
        self.committed = true;
        Ok(())
    }
}

impl Drop for TxGuard<'_> {
    fn drop(&mut self) {
        if !self.committed {
            let _ = self.conn.execute_batch("ROLLBACK;");
        }
    }
}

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
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.pragma_update(None, "temp_store", "MEMORY")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;

        {
            let tx = TxGuard::begin_immediate(&conn)?;
            conn.execute_batch(SCHEMA_SQL)?;

            let user_version: u32 =
                conn.pragma_query_value(None, "user_version", |row| row.get(0))?;
            let has_start_time: bool = conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM pragma_table_info('gc_roots') WHERE name = 'root_pid_start_time')",
                [],
                |row| row.get(0),
            )?;
            if !has_start_time {
                conn.execute_batch("ALTER TABLE gc_roots ADD COLUMN root_pid_start_time INTEGER;")?;
            }
            conn.execute_batch(
                "CREATE INDEX IF NOT EXISTS idx_receipts_executed_at ON cleanup_receipts(executed_at);
                 CREATE INDEX IF NOT EXISTS idx_receipts_resource_id ON cleanup_receipts(resource_id);",
            )?;
            if user_version < 2 {
                conn.pragma_update(None, "user_version", 2)?;
            }
            tx.commit()?;
        }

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
                agent_type          = COALESCE(excluded.agent_type, gc_roots.agent_type),
                root_pid            = excluded.root_pid,
                root_pid_start_time = CASE
                    WHEN gc_roots.status = 'active'
                         AND excluded.root_pid IS NOT NULL
                         AND excluded.root_pid = gc_roots.root_pid
                        THEN gc_roots.root_pid_start_time
                    ELSE NULL
                END,
                repo_root           = COALESCE(excluded.repo_root, gc_roots.repo_root),
                worktree_path       = COALESCE(excluded.worktree_path, gc_roots.worktree_path),
                prefix_dir          = excluded.prefix_dir,
                status              = excluded.status,
                last_seen_at        = excluded.last_seen_at,
                ended_at            = CASE
                    WHEN excluded.status = 'active' THEN excluded.ended_at
                    ELSE COALESCE(excluded.ended_at, gc_roots.ended_at)
                END
            "#,
            params![
                root.id,
                root.kind.as_str(),
                root.agent_type,
                root.root_pid.map(i64::from),
                root.repo_root
                    .as_ref()
                    .map(|p| p.to_string_lossy().into_owned()),
                root.worktree_path
                    .as_ref()
                    .map(|p| p.to_string_lossy().into_owned()),
                root.prefix_dir
                    .as_ref()
                    .map(|p| p.to_string_lossy().into_owned()),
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
            SET status = ?2,
                last_seen_at = ?3,
                ended_at = CASE
                    WHEN ?2 = 'active' THEN NULL
                    ELSE COALESCE(?4, ended_at)
                END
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
            r#"
            UPDATE gc_roots
            SET last_seen_at = ?2,
                ended_at = CASE
                    WHEN status = 'active' THEN NULL
                    ELSE ended_at
                END
            WHERE id = ?1
            "#,
            params![root_id, now],
        )?;
        Ok(changed > 0)
    }

    pub fn set_root_pid_start_time(&self, root_id: &str, start_time: u64) -> Result<()> {
        let st = i64::try_from(start_time).unwrap_or(i64::MAX);
        self.conn.execute(
            "UPDATE gc_roots SET root_pid_start_time = ?2 WHERE id = ?1",
            params![root_id, st],
        )?;
        Ok(())
    }

    pub fn get_root_pid_start_time(&self, root_id: &str) -> Result<Option<u64>> {
        let val: Option<Option<i64>> = self
            .conn
            .query_row(
                "SELECT root_pid_start_time FROM gc_roots WHERE id = ?1",
                params![root_id],
                |row| row.get(0),
            )
            .optional()?;
        Ok(val.flatten().and_then(|v| u64::try_from(v).ok()))
    }

    /// Transitions active session roots whose `root_pid` is no longer alive and whose
    /// `(now - last_seen_at) >= grace_secs` to `RootStatus::Crashed` with `ended_at = now`.
    pub fn reconcile_dead_roots<F>(&self, is_pid_alive: F, grace_secs: u64) -> Result<usize>
    where
        F: Fn(u32) -> bool,
    {
        self.reconcile_dead_roots_with_ttl(is_pid_alive, grace_secs, None)
    }

    /// Transitions active session roots to `RootStatus::Crashed` (`ended_at = now`) when:
    /// - `root_pid` is `Some(pid)` and `now.saturating_sub(last_seen_at) >= grace_secs && !is_pid_alive(pid)`
    /// - `root_pid` is `None` (hook-mode session without a captured agent PID), `session_ttl_secs` is
    ///   `Some(ttl)`, and `now.saturating_sub(last_seen_at) >= ttl`.
    pub fn reconcile_dead_roots_with_ttl<F>(
        &self,
        is_pid_alive: F,
        grace_secs: u64,
        session_ttl_secs: Option<u64>,
    ) -> Result<usize>
    where
        F: Fn(u32) -> bool,
    {
        self.reconcile_dead_roots_with_pid_check(
            |pid, _start_time| is_pid_alive(pid),
            grace_secs,
            session_ttl_secs,
        )
    }

    /// Like `reconcile_dead_roots_with_ttl`, passing each root's persisted `root_pid_start_time`
    /// to `is_alive(pid, start_time)` to guard against OS PID reuse.
    pub fn reconcile_dead_roots_with_pid_check<F>(
        &self,
        is_alive: F,
        grace_secs: u64,
        session_ttl_secs: Option<u64>,
    ) -> Result<usize>
    where
        F: Fn(u32, Option<u64>) -> bool,
    {
        let tx = TxGuard::begin_immediate(&self.conn)?;
        let now = now_unix_secs();
        let grace = i64::try_from(grace_secs).unwrap_or(i64::MAX);
        let ttl_opt = session_ttl_secs.map(|ttl| i64::try_from(ttl).unwrap_or(i64::MAX));

        let mut stmt = self.conn.prepare(
            "SELECT id, root_pid, root_pid_start_time, last_seen_at
             FROM gc_roots
             WHERE kind = 'session' AND status = 'active'",
        )?;
        let rows = stmt
            .query_map([], |row| {
                let id: String = row.get(0)?;
                let root_pid: Option<i64> = row.get(1)?;
                let start_time: Option<i64> = row.get(2)?;
                let last_seen_at: i64 = row.get(3)?;
                Ok((id, root_pid, start_time, last_seen_at))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        drop(stmt);

        let mut transitioned = 0usize;
        for (id, root_pid, start_time, last_seen_at) in rows {
            let elapsed = now.saturating_sub(last_seen_at);
            let should_crash = match root_pid.and_then(|p| u32::try_from(p).ok()) {
                Some(pid) => {
                    let expected_start = start_time.and_then(|s| u64::try_from(s).ok());
                    elapsed >= grace && !is_alive(pid, expected_start)
                }
                None => ttl_opt.is_some_and(|ttl| elapsed >= ttl),
            };
            if should_crash {
                let changed = self.conn.execute(
                    r#"
                    UPDATE gc_roots
                    SET status = ?2, ended_at = ?3
                    WHERE id = ?1 AND status = 'active'
                    "#,
                    params![id, RootStatus::Crashed.as_str(), now],
                )?;
                if changed > 0 {
                    transitioned += 1;
                }
            }
        }

        tx.commit()?;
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
    /// of roots or resource recipes owning promoted/ignored items.
    pub fn list_promoted_targets(&self) -> Result<(HashSet<String>, HashSet<PathBuf>)> {
        let mut targets = HashSet::new();
        let mut prefixes = HashSet::new();
        let mut stmt = self.conn.prepare(
            r#"
            SELECT target_key, display_name, rollback_recipe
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
                let recipe_raw: String = row.get(2)?;
                Ok((key, name, recipe_raw))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        for (key, name, recipe_raw) in rows {
            targets.insert(key);
            targets.insert(name);
            if let Ok(recipe) = serde_json::from_str::<serde_json::Value>(&recipe_raw) {
                if let Some(pfx) = recipe
                    .get("prefix_dir")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                {
                    prefixes.insert(PathBuf::from(pfx));
                }
                if recipe.get("entity").and_then(|v| v.as_str()) == Some("session_prefix")
                    && let Some(pfx) = recipe
                        .get("path")
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.is_empty())
                {
                    prefixes.insert(PathBuf::from(pfx));
                }
            }
        }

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

    /// Returns `(root_pid, root_pid_start_time)` for all active session roots with a non-null PID.
    pub fn list_active_root_pids(&self) -> Result<Vec<(u32, Option<u64>)>> {
        let mut stmt = self.conn.prepare(
            r#"
            SELECT root_pid, root_pid_start_time
            FROM gc_roots
            WHERE kind = 'session' AND status = 'active' AND root_pid IS NOT NULL
            "#,
        )?;
        let rows = stmt
            .query_map([], |row| {
                let pid_raw: i64 = row.get(0)?;
                let st_raw: Option<i64> = row.get(1)?;
                Ok((pid_raw, st_raw))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;

        let mut out = Vec::with_capacity(rows.len());
        for (pid_raw, st_raw) in rows {
            if let Ok(pid) = u32::try_from(pid_raw)
                && pid > 1
            {
                let st = st_raw.and_then(|v| u64::try_from(v).ok());
                out.push((pid, st));
            }
        }
        Ok(out)
    }

    /// Returns worktree paths referenced by active `gc_roots` (`worktree_path`) or by
    /// `worktree` resources reachable from an active `gc_roots` entry via `ownership_edges`.
    pub fn list_active_owned_worktrees(&self) -> Result<Vec<PathBuf>> {
        let mut seen = HashSet::new();
        let mut out = Vec::new();

        let mut root_stmt = self.conn.prepare(
            r#"
            SELECT worktree_path
            FROM gc_roots
            WHERE status = 'active' AND worktree_path IS NOT NULL
            "#,
        )?;
        let root_rows = root_stmt
            .query_map([], |row| row.get::<_, String>(0))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        for raw in root_rows {
            if !raw.is_empty() && seen.insert(raw.clone()) {
                out.push(PathBuf::from(raw));
            }
        }

        let mut edge_stmt = self.conn.prepare(
            r#"
            SELECT DISTINCT r.target_key, r.rollback_recipe
            FROM resources r
            INNER JOIN ownership_edges e ON e.resource_id = r.id
            INNER JOIN gc_roots g ON g.id = e.root_id
            WHERE g.status = 'active'
              AND r.kind = 'worktree'
              AND r.state != 'cleaned'
            "#,
        )?;
        let edge_rows = edge_stmt
            .query_map([], |row| {
                let target_key: String = row.get(0)?;
                let recipe_raw: String = row.get(1)?;
                Ok((target_key, recipe_raw))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;

        for (target_key, recipe_raw) in edge_rows {
            let extracted = serde_json::from_str::<serde_json::Value>(&recipe_raw)
                .ok()
                .and_then(|v| {
                    v.get("worktree_path")
                        .and_then(|p| p.as_str())
                        .map(str::to_string)
                })
                .filter(|s| !s.is_empty())
                .unwrap_or(target_key);
            if !extracted.is_empty() && seen.insert(extracted.clone()) {
                out.push(PathBuf::from(extracted));
            }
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
                receipt
                    .trash_path
                    .as_ref()
                    .map(|p| p.to_string_lossy().into_owned()),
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
        let tx = TxGuard::begin_immediate(&self.conn)?;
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

        tx.commit()?;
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
        let tx = TxGuard::begin_immediate(&self.conn)?;
        let Some(res) = self.find_resource(query)? else {
            tx.commit()?;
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
        let updated = self.get_resource(&res.id)?;
        tx.commit()?;
        Ok(updated)
    }

    /// Reverses `promote_resource` by removing the `pin-global` ownership edge and restoring
    /// a `Promoted` resource back to `Active`.
    pub fn unpromote_resource(&self, resource_id: &str) -> Result<Option<ResourceRecord>> {
        let tx = TxGuard::begin_immediate(&self.conn)?;
        let Some(res) = self.find_resource(resource_id)? else {
            tx.commit()?;
            return Ok(None);
        };
        self.conn.execute(
            "DELETE FROM ownership_edges WHERE root_id = 'pin-global' AND resource_id = ?1",
            params![res.id],
        )?;
        self.conn.execute(
            "UPDATE resources SET state = 'active', updated_at = ?2 WHERE id = ?1 AND state = 'promoted'",
            params![res.id, now_unix_secs()],
        )?;
        let updated = self.get_resource(&res.id)?;
        tx.commit()?;
        Ok(updated)
    }

    /// Marks an `Active` (or already `Ignored`) resource as `Ignored` without creating a receipt.
    pub fn ignore_resource(&self, query: &str) -> Result<Option<ResourceRecord>> {
        let tx = TxGuard::begin_immediate(&self.conn)?;
        let Some(res) = self.find_resource(query)? else {
            tx.commit()?;
            return Ok(None);
        };
        self.conn.execute(
            "UPDATE resources SET state = 'ignored', updated_at = ?2 WHERE id = ?1 AND state IN ('active', 'ignored')",
            params![res.id, now_unix_secs()],
        )?;
        let updated = self.get_resource(&res.id)?;
        tx.commit()?;
        Ok(updated)
    }

    /// Restores an `Ignored` resource back to `Active` without creating a receipt.
    pub fn unignore_resource(&self, query: &str) -> Result<Option<ResourceRecord>> {
        let tx = TxGuard::begin_immediate(&self.conn)?;
        let Some(res) = self.find_resource(query)? else {
            tx.commit()?;
            return Ok(None);
        };
        self.conn.execute(
            "UPDATE resources SET state = 'active', updated_at = ?2 WHERE id = ?1 AND state = 'ignored'",
            params![res.id, now_unix_secs()],
        )?;
        let updated = self.get_resource(&res.id)?;
        tx.commit()?;
        Ok(updated)
    }

    /// Runs `PRAGMA quick_check` and collects schema/journal/size metadata.
    pub fn check_integrity(&self) -> Result<LedgerHealth> {
        let mut stmt = self.conn.prepare("PRAGMA quick_check")?;
        let check_rows = stmt
            .query_map([], |row| row.get::<_, String>(0))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let ok = check_rows.len() == 1 && check_rows[0].eq_ignore_ascii_case("ok");
        let details = if check_rows.is_empty() {
            "quick_check returned no rows".to_string()
        } else {
            check_rows.join("; ")
        };

        let schema_version: u32 = self
            .conn
            .pragma_query_value(None, "user_version", |row| row.get(0))?;
        let journal_mode: String = self
            .conn
            .pragma_query_value(None, "journal_mode", |row| row.get(0))?;
        let page_count: i64 = self
            .conn
            .pragma_query_value(None, "page_count", |row| row.get(0))?;
        let page_size: i64 = self
            .conn
            .pragma_query_value(None, "page_size", |row| row.get(0))?;
        let db_bytes = (page_count.max(0) as u64).saturating_mul(page_size.max(0) as u64);

        Ok(LedgerHealth {
            ok,
            schema_version,
            journal_mode,
            db_bytes,
            details,
        })
    }

    /// Returns exact SQL resource counts across lifecycle states.
    pub fn count_resources_by_state(&self) -> Result<ResourceStateCounts> {
        let counts = self.conn.query_row(
            r#"
            SELECT
                COALESCE(SUM(CASE WHEN r.state = 'active' AND NOT EXISTS (
                    SELECT 1
                    FROM ownership_edges e
                    INNER JOIN gc_roots root ON root.id = e.root_id
                    WHERE e.resource_id = r.id
                      AND root.status = 'active'
                ) THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN r.state = 'quarantined' THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN r.state = 'promoted' THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN r.state = 'cleaned' THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN r.state = 'ignored' THEN 1 ELSE 0 END), 0)
            FROM resources r
            "#,
            [],
            |row| {
                let active_unreachable: i64 = row.get(0)?;
                let quarantined: i64 = row.get(1)?;
                let promoted: i64 = row.get(2)?;
                let cleaned: i64 = row.get(3)?;
                let ignored: i64 = row.get(4)?;
                Ok(ResourceStateCounts {
                    active_unreachable: active_unreachable.max(0) as usize,
                    quarantined: quarantined.max(0) as usize,
                    promoted: promoted.max(0) as usize,
                    cleaned: cleaned.max(0) as usize,
                    ignored: ignored.max(0) as usize,
                })
            },
        )?;
        Ok(counts)
    }

    /// Prunes old receipts, cleaned resources, and ended/crashed session roots in FK-safe order.
    pub fn prune_history(&self, retention_days: u32) -> Result<LedgerPruneReport> {
        let tx = TxGuard::begin_immediate(&self.conn)?;
        let retention_secs = i64::from(retention_days).saturating_mul(86_400);
        let cutoff = now_unix_secs().saturating_sub(retention_secs);

        let deleted_receipts = self.conn.execute(
            r#"
            DELETE FROM cleanup_receipts
            WHERE executed_at < ?1
              AND (
                  status IN ('undone', 'dry_run', 'failed')
                  OR resource_id IN (
                      SELECT id FROM resources
                      WHERE state = 'cleaned' AND updated_at < ?1
                  )
              )
            "#,
            params![cutoff],
        )?;

        let deleted_resources = self.conn.execute(
            r#"
            DELETE FROM resources
            WHERE state = 'cleaned'
              AND updated_at < ?1
              AND NOT EXISTS (
                  SELECT 1 FROM cleanup_receipts cr
                  WHERE cr.resource_id = resources.id
              )
            "#,
            params![cutoff],
        )?;

        let deleted_roots = self.conn.execute(
            r#"
            DELETE FROM gc_roots
            WHERE kind = 'session'
              AND status IN ('ended', 'crashed', 'cleaned')
              AND COALESCE(ended_at, last_seen_at) < ?1
              AND NOT EXISTS (
                  SELECT 1
                  FROM ownership_edges e
                  INNER JOIN resources r ON r.id = e.resource_id
                  WHERE e.root_id = gc_roots.id
                    AND r.state IN ('active', 'promoted', 'quarantined', 'ignored')
              )
            "#,
            params![cutoff],
        )?;

        tx.commit()?;
        Ok(LedgerPruneReport {
            deleted_receipts,
            deleted_resources,
            deleted_roots,
        })
    }

    /// Queries distinct `gc_roots.prefix_dir` paths linked to `resource_id` via `ownership_edges`.
    pub fn find_prefix_dirs_for_resource(&self, resource_id: &str) -> Result<Vec<PathBuf>> {
        let mut stmt = self.conn.prepare(
            r#"
            SELECT DISTINCT g.prefix_dir
            FROM gc_roots g
            INNER JOIN ownership_edges e ON e.root_id = g.id
            WHERE e.resource_id = ?1
              AND g.prefix_dir IS NOT NULL
            ORDER BY g.created_at DESC
            "#,
        )?;
        let rows = stmt
            .query_map(params![resource_id], |row| row.get::<_, String>(0))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows.into_iter().map(PathBuf::from).collect())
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
            let undo_recipe = undo_raw.as_deref().map(serde_json::from_str).transpose()?;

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
        ledger
            .mark_root_status("sess-a", RootStatus::Ended)
            .unwrap();
        let candidates = ledger.find_unreachable_resources().unwrap();
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].id, exclusive_id);

        // End sess-b -> shared_id also becomes unreachable; pinned_id stays protected.
        ledger
            .mark_root_status("sess-b", RootStatus::Ended)
            .unwrap();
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

        let changed = ledger.reconcile_dead_roots(|pid| pid == 1003, 60).unwrap();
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

    #[test]
    fn reconcile_dead_roots_with_ttl_handles_pidless_hook_sessions() {
        let ledger = Ledger::open_in_memory().unwrap();
        let now = now_unix_secs();

        // Hook session (root_pid: None), stale past TTL -> Crashed
        let mut hook_stale = sample_root("hook-stale", RootKind::Session, RootStatus::Active);
        hook_stale.root_pid = None;
        hook_stale.last_seen_at = now - 3600;
        ledger.upsert_root(&hook_stale).unwrap();

        // Hook session (root_pid: None), fresh within TTL -> Active
        let mut hook_fresh = sample_root("hook-fresh", RootKind::Session, RootStatus::Active);
        hook_fresh.root_pid = None;
        hook_fresh.last_seen_at = now - 60;
        ledger.upsert_root(&hook_fresh).unwrap();

        // Alive PID session, past TTL -> remains Active because PID is alive
        let mut pid_alive = sample_root("pid-alive", RootKind::Session, RootStatus::Active);
        pid_alive.root_pid = Some(5555);
        pid_alive.last_seen_at = now - 7200;
        ledger.upsert_root(&pid_alive).unwrap();

        // With None TTL, pidless hook sessions remain Active
        let changed_no_ttl = ledger
            .reconcile_dead_roots_with_ttl(|pid| pid == 5555, 60, None)
            .unwrap();
        assert_eq!(changed_no_ttl, 0);
        assert_eq!(
            ledger.get_root("hook-stale").unwrap().unwrap().status,
            RootStatus::Active
        );

        // With Some(1800) TTL, only hook-stale transitions to Crashed
        let changed_with_ttl = ledger
            .reconcile_dead_roots_with_ttl(|pid| pid == 5555, 60, Some(1800))
            .unwrap();
        assert_eq!(changed_with_ttl, 1);

        let r_stale = ledger.get_root("hook-stale").unwrap().unwrap();
        assert_eq!(r_stale.status, RootStatus::Crashed);
        assert!(r_stale.ended_at.is_some());

        assert_eq!(
            ledger.get_root("hook-fresh").unwrap().unwrap().status,
            RootStatus::Active
        );
        assert_eq!(
            ledger.get_root("pid-alive").unwrap().unwrap().status,
            RootStatus::Active
        );

        // TTL = 0 expires hook-fresh immediately on reconcile
        let changed_zero = ledger
            .reconcile_dead_roots_with_ttl(|pid| pid == 5555, 60, Some(0))
            .unwrap();
        assert_eq!(changed_zero, 1);
        assert_eq!(
            ledger.get_root("hook-fresh").unwrap().unwrap().status,
            RootStatus::Crashed
        );
    }

    #[test]
    fn find_prefix_dirs_and_unpromote_resource_roundtrip() {
        let ledger = Ledger::open_in_memory().unwrap();
        let now = now_unix_secs();

        let mut sess_1 = sample_root("sess-prefix-1", RootKind::Session, RootStatus::Ended);
        sess_1.prefix_dir = Some(PathBuf::from("/tmp/zeroside/sess-1/prefix"));
        ledger.upsert_root(&sess_1).unwrap();

        let mut sess_2 = sample_root("sess-prefix-2", RootKind::Session, RootStatus::Ended);
        sess_2.prefix_dir = Some(PathBuf::from("/tmp/zeroside/sess-2/prefix"));
        sess_2.created_at = now + 10;
        ledger.upsert_root(&sess_2).unwrap();

        let mut sess_no_prefix =
            sample_root("sess-no-prefix", RootKind::Session, RootStatus::Ended);
        sess_no_prefix.prefix_dir = None;
        ledger.upsert_root(&sess_no_prefix).unwrap();

        let res_id = ledger
            .upsert_resource(&ResourceRecord {
                id: new_id(),
                provider: "npm-global".into(),
                kind: ResourceKind::GlobalPackage,
                target_key: "npm-global:mytool".into(),
                display_name: "mytool".into(),
                trigger_cmd: Some("npm install -g mytool".into()),
                confidence: Confidence::Exact,
                risk_level: RiskLevel::Low,
                state: ResourceState::Active,
                memory_bytes: 0,
                disk_bytes: 2048,
                rollback_recipe: serde_json::json!({ "target": "mytool" }),
                created_at: now,
                updated_at: now,
            })
            .unwrap();

        for root_id in ["sess-prefix-1", "sess-prefix-2", "sess-no-prefix"] {
            ledger
                .add_edge(&OwnershipEdge {
                    root_id: root_id.into(),
                    resource_id: res_id.clone(),
                    attribution: Attribution::Prefix,
                    created_at: now,
                })
                .unwrap();
        }

        let prefixes = ledger.find_prefix_dirs_for_resource(&res_id).unwrap();
        assert_eq!(
            prefixes,
            vec![
                PathBuf::from("/tmp/zeroside/sess-2/prefix"),
                PathBuf::from("/tmp/zeroside/sess-1/prefix"),
            ]
        );
        assert!(
            ledger
                .find_prefix_dirs_for_resource("missing-resource")
                .unwrap()
                .is_empty()
        );

        // Promote -> resource becomes Promoted and is protected from GC
        let promoted = ledger.promote_resource(&res_id).unwrap().unwrap();
        assert_eq!(promoted.state, ResourceState::Promoted);
        assert!(ledger.find_unreachable_resources().unwrap().is_empty());

        // Unpromote -> pin-global edge removed, resource restored to Active, and GC finds it again
        let unpromoted = ledger.unpromote_resource(&res_id).unwrap().unwrap();
        assert_eq!(unpromoted.state, ResourceState::Active);
        let unreachable = ledger.find_unreachable_resources().unwrap();
        assert_eq!(unreachable.len(), 1);
        assert_eq!(unreachable[0].id, res_id);

        // Unpromoting missing resource returns None
        assert!(
            ledger
                .unpromote_resource("missing-resource")
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn v1_to_v2_migration_adds_column_indexes_and_version() {
        let tmp = tempfile::TempDir::new().unwrap();
        let db_path = tmp.path().join("legacy-v1.db");

        // Create a v1 database without root_pid_start_time, new indexes, or user_version = 2.
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(SCHEMA_SQL).unwrap();
            conn.execute(
                "INSERT INTO gc_roots (id, kind, root_pid, status, created_at, last_seen_at)
                 VALUES ('sess-v1', 'session', 1234, 'active', 100, 100)",
                [],
            )
            .unwrap();
        }

        let ledger = Ledger::open(&db_path).unwrap();
        let health = ledger.check_integrity().unwrap();
        assert!(health.ok);
        assert_eq!(health.schema_version, 2);
        assert!(health.journal_mode.eq_ignore_ascii_case("wal"));
        assert!(health.db_bytes > 0);

        assert_eq!(ledger.get_root_pid_start_time("sess-v1").unwrap(), None);
        ledger.set_root_pid_start_time("sess-v1", 987654).unwrap();
        assert_eq!(
            ledger.get_root_pid_start_time("sess-v1").unwrap(),
            Some(987654)
        );
    }

    #[test]
    fn ignore_unignore_and_count_resources_by_state() {
        let ledger = Ledger::open_in_memory().unwrap();
        let now = now_unix_secs();

        let active_root = sample_root("sess-live", RootKind::Session, RootStatus::Active);
        let ended_root = sample_root("sess-done", RootKind::Session, RootStatus::Ended);
        ledger.upsert_root(&active_root).unwrap();
        ledger.upsert_root(&ended_root).unwrap();

        let r_reachable = ledger
            .upsert_resource(&sample_resource("process", "pid:1", 100))
            .unwrap();
        let r_unreach = ledger
            .upsert_resource(&sample_resource("process", "pid:2", 200))
            .unwrap();
        let r_prom = ledger
            .upsert_resource(&sample_resource("brew", "jq", 0))
            .unwrap();
        let r_quar = ledger
            .upsert_resource(&sample_resource("temp", "/tmp/a", 0))
            .unwrap();
        let r_clean = ledger
            .upsert_resource(&sample_resource("temp", "/tmp/b", 0))
            .unwrap();

        ledger
            .add_edge(&OwnershipEdge {
                root_id: "sess-live".into(),
                resource_id: r_reachable,
                attribution: Attribution::EnvCookie,
                created_at: now,
            })
            .unwrap();
        ledger
            .add_edge(&OwnershipEdge {
                root_id: "sess-done".into(),
                resource_id: r_unreach.clone(),
                attribution: Attribution::EnvCookie,
                created_at: now,
            })
            .unwrap();

        ledger.promote_resource(&r_prom).unwrap();
        ledger
            .set_resource_state(&r_quar, ResourceState::Quarantined)
            .unwrap();
        ledger
            .set_resource_state(&r_clean, ResourceState::Cleaned)
            .unwrap();

        // Ignore r_unreach without creating any receipt (also verify short_id lookup).
        let ignored = ledger
            .ignore_resource(crate::model::short_id(&r_unreach))
            .unwrap()
            .unwrap();
        assert_eq!(ignored.state, ResourceState::Ignored);
        assert!(ledger.list_recent_receipts(10).unwrap().is_empty());

        // Re-syncing keeps Ignored state intact.
        ledger
            .sync_discovered(&[DiscoveredResource {
                provider: "process".into(),
                kind: ResourceKind::Process,
                target_key: "pid:2".into(),
                display_name: "process:pid:2".into(),
                trigger_cmd: None,
                confidence: Confidence::Exact,
                risk_level: RiskLevel::Low,
                attribution: Attribution::EnvCookie,
                session_id: Some("sess-done".into()),
                memory_bytes: 200,
                disk_bytes: 0,
                reason: "test".into(),
                rollback_recipe: serde_json::json!({"pid": 2}),
            }])
            .unwrap();
        assert_eq!(
            ledger.get_resource(&r_unreach).unwrap().unwrap().state,
            ResourceState::Ignored
        );

        let counts = ledger.count_resources_by_state().unwrap();
        assert_eq!(
            counts,
            ResourceStateCounts {
                active_unreachable: 0,
                quarantined: 1,
                promoted: 1,
                cleaned: 1,
                ignored: 1,
            }
        );

        // Unignore restores Active state without creating a receipt.
        let unignored = ledger.unignore_resource(&r_unreach).unwrap().unwrap();
        assert_eq!(unignored.state, ResourceState::Active);
        assert!(ledger.list_recent_receipts(10).unwrap().is_empty());

        let counts_after = ledger.count_resources_by_state().unwrap();
        assert_eq!(counts_after.active_unreachable, 1);
        assert_eq!(counts_after.ignored, 0);
    }

    #[test]
    fn reconcile_with_pid_check_detects_pid_reuse() {
        let ledger = Ledger::open_in_memory().unwrap();
        let now = now_unix_secs();

        let mut root = sample_root("sess-reuse", RootKind::Session, RootStatus::Active);
        root.root_pid = Some(4321);
        root.last_seen_at = now - 120;
        ledger.upsert_root(&root).unwrap();
        ledger
            .set_root_pid_start_time("sess-reuse", 111_222)
            .unwrap();

        let changed = ledger
            .reconcile_dead_roots_with_pid_check(
                |pid, start_time| pid == 4321 && start_time == Some(111_222),
                60,
                None,
            )
            .unwrap();
        assert_eq!(changed, 0);

        // Different start time simulates OS PID reuse -> transitions to Crashed.
        let changed_reused = ledger
            .reconcile_dead_roots_with_pid_check(
                |pid, start_time| pid == 4321 && start_time == Some(999_999),
                60,
                None,
            )
            .unwrap();
        assert_eq!(changed_reused, 1);
        assert_eq!(
            ledger.get_root("sess-reuse").unwrap().unwrap().status,
            RootStatus::Crashed
        );
    }

    #[test]
    fn prune_history_is_fk_safe_and_preserves_pins_and_non_cleaned_resources() {
        let ledger = Ledger::open_in_memory().unwrap();
        let now = now_unix_secs();
        let old_ts = now - 40 * 86_400;

        let mut old_ended_root =
            sample_root("sess-old-ended", RootKind::Session, RootStatus::Ended);
        old_ended_root.created_at = old_ts;
        old_ended_root.last_seen_at = old_ts;
        old_ended_root.ended_at = Some(old_ts);
        ledger.upsert_root(&old_ended_root).unwrap();

        let mut old_pinned_owner =
            sample_root("sess-old-kept", RootKind::Session, RootStatus::Ended);
        old_pinned_owner.created_at = old_ts;
        old_pinned_owner.last_seen_at = old_ts;
        old_pinned_owner.ended_at = Some(old_ts);
        ledger.upsert_root(&old_pinned_owner).unwrap();

        let mut user_pin = sample_root("pin-global", RootKind::UserPin, RootStatus::Active);
        user_pin.created_at = old_ts;
        user_pin.last_seen_at = old_ts;
        ledger.upsert_root(&user_pin).unwrap();

        let mut cleaned_old = sample_resource("temp", "old-clean", 0);
        cleaned_old.state = ResourceState::Cleaned;
        cleaned_old.created_at = old_ts;
        cleaned_old.updated_at = old_ts;
        let cleaned_old_id = ledger.upsert_resource(&cleaned_old).unwrap();
        ledger
            .add_edge(&OwnershipEdge {
                root_id: "sess-old-ended".into(),
                resource_id: cleaned_old_id.clone(),
                attribution: Attribution::EnvCookie,
                created_at: old_ts,
            })
            .unwrap();
        ledger
            .record_receipt(&CleanupReceipt {
                id: "rcpt-old-clean".into(),
                resource_id: cleaned_old_id.clone(),
                action: CleanupAction::Trash,
                trash_path: None,
                undo_recipe: None,
                status: ReceiptStatus::Success,
                error_message: None,
                executed_at: old_ts,
            })
            .unwrap();

        // Quarantined resource with an old DryRun receipt + recent Success receipt.
        let mut quar = sample_resource("temp", "still-quar", 0);
        quar.state = ResourceState::Quarantined;
        quar.created_at = old_ts;
        quar.updated_at = old_ts;
        let quar_id = ledger.upsert_resource(&quar).unwrap();
        ledger
            .add_edge(&OwnershipEdge {
                root_id: "sess-old-kept".into(),
                resource_id: quar_id.clone(),
                attribution: Attribution::EnvCookie,
                created_at: old_ts,
            })
            .unwrap();
        ledger
            .record_receipt(&CleanupReceipt {
                id: "rcpt-old-dry".into(),
                resource_id: quar_id.clone(),
                action: CleanupAction::Trash,
                trash_path: None,
                undo_recipe: None,
                status: ReceiptStatus::DryRun,
                error_message: None,
                executed_at: old_ts,
            })
            .unwrap();
        ledger
            .record_receipt(&CleanupReceipt {
                id: "rcpt-new-success".into(),
                resource_id: quar_id.clone(),
                action: CleanupAction::Trash,
                trash_path: None,
                undo_recipe: None,
                status: ReceiptStatus::Success,
                error_message: None,
                executed_at: now - 60,
            })
            .unwrap();

        // Promoted resource linked to pin-global must remain intact.
        let prom_id = ledger
            .upsert_resource(&sample_resource("brew", "pinned-tool", 0))
            .unwrap();
        ledger.promote_resource(&prom_id).unwrap();

        let report = ledger.prune_history(30).unwrap();
        assert_eq!(report.deleted_receipts, 2);
        assert_eq!(report.deleted_resources, 1);
        assert_eq!(report.deleted_roots, 1);

        assert!(ledger.get_resource(&cleaned_old_id).unwrap().is_none());
        assert!(ledger.get_root("sess-old-ended").unwrap().is_none());
        assert!(ledger.get_resource(&quar_id).unwrap().is_some());
        assert!(ledger.get_receipt("rcpt-new-success").unwrap().is_some());
        assert!(ledger.get_root("sess-old-kept").unwrap().is_some());
        assert!(ledger.get_root("pin-global").unwrap().is_some());
        assert!(ledger.get_resource(&prom_id).unwrap().is_some());
    }

    #[test]
    fn concurrent_ledger_writers_succeed_without_busy_errors() {
        let tmp = tempfile::TempDir::new().unwrap();
        let db_path = tmp.path().join("concurrent.db");
        // Initialize schema once first.
        let _ = Ledger::open(&db_path).unwrap();

        let handles: Vec<_> = (0..4)
            .map(|worker| {
                let path = db_path.clone();
                std::thread::spawn(move || {
                    let ledger = Ledger::open(&path).unwrap();
                    for i in 0..10 {
                        let sid = format!("sess-{worker}-{i}");
                        let finding = DiscoveredResource {
                            provider: "temp".into(),
                            kind: ResourceKind::FsEntry,
                            target_key: format!("/tmp/work-{worker}-{i}"),
                            display_name: format!("work-{worker}-{i}"),
                            trigger_cmd: None,
                            confidence: Confidence::Exact,
                            risk_level: RiskLevel::Low,
                            attribution: Attribution::EnvCookie,
                            session_id: Some(sid),
                            memory_bytes: 0,
                            disk_bytes: 64,
                            reason: "concurrent test".into(),
                            rollback_recipe: serde_json::json!({}),
                        };
                        ledger.sync_discovered(&[finding]).unwrap();
                    }
                })
            })
            .collect();

        for h in handles {
            h.join().unwrap();
        }

        let ledger = Ledger::open(&db_path).unwrap();
        let counts = ledger.count_resources_by_state().unwrap();
        assert_eq!(counts.active_unreachable, 40);
        assert!(ledger.check_integrity().unwrap().ok);
    }

    #[test]
    fn reactivating_ended_root_clears_ended_at_and_refreshes_pid_and_worktrees() {
        let ledger = Ledger::open_in_memory().unwrap();
        let now = now_unix_secs();

        ledger
            .upsert_root(&GcRoot {
                id: "sess-resume".into(),
                kind: RootKind::Session,
                agent_type: Some("claude-code".into()),
                root_pid: Some(11111),
                repo_root: Some(PathBuf::from("/tmp/repo/.agents/worktrees/wt-1")),
                worktree_path: None,
                prefix_dir: None,
                status: RootStatus::Active,
                created_at: now - 100,
                last_seen_at: now - 100,
                ended_at: None,
            })
            .unwrap();
        ledger.set_root_pid_start_time("sess-resume", 5000).unwrap();
        assert_eq!(
            ledger.list_active_root_pids().unwrap(),
            vec![(11111, Some(5000))]
        );

        ledger
            .mark_root_status("sess-resume", RootStatus::Ended)
            .unwrap();
        assert!(
            ledger
                .get_root("sess-resume")
                .unwrap()
                .unwrap()
                .ended_at
                .is_some()
        );
        assert!(ledger.list_active_root_pids().unwrap().is_empty());

        // Resume with a new PID and resolved common repo_root + worktree_path:
        // ended_at must reset to None and stale root_pid_start_time from old PID must clear.
        ledger
            .upsert_root(&GcRoot {
                id: "sess-resume".into(),
                kind: RootKind::Session,
                agent_type: Some("claude-code".into()),
                root_pid: Some(22222),
                repo_root: Some(PathBuf::from("/tmp/repo")),
                worktree_path: Some(PathBuf::from("/tmp/repo/.agents/worktrees/wt-1")),
                prefix_dir: None,
                status: RootStatus::Active,
                created_at: now - 100,
                last_seen_at: now,
                ended_at: None,
            })
            .unwrap();

        let resumed = ledger.get_root("sess-resume").unwrap().unwrap();
        assert_eq!(resumed.status, RootStatus::Active);
        assert_eq!(resumed.ended_at, None);
        assert_eq!(resumed.root_pid, Some(22222));
        assert_eq!(resumed.repo_root, Some(PathBuf::from("/tmp/repo")));
        assert_eq!(
            resumed.worktree_path,
            Some(PathBuf::from("/tmp/repo/.agents/worktrees/wt-1"))
        );
        assert_eq!(ledger.get_root_pid_start_time("sess-resume").unwrap(), None);

        // Link an active hook-diff worktree resource as well and verify list_active_owned_worktrees.
        let wt_res_id = ledger
            .upsert_resource(&ResourceRecord {
                id: new_id(),
                provider: "worktree".into(),
                kind: ResourceKind::Worktree,
                target_key: "/tmp/repo/.agents/worktrees/wt-diff".into(),
                display_name: "wt-diff [agent/diff]".into(),
                trigger_cmd: None,
                confidence: Confidence::High,
                risk_level: RiskLevel::Medium,
                state: ResourceState::Active,
                memory_bytes: 0,
                disk_bytes: 0,
                rollback_recipe: serde_json::json!({
                    "repo_root": "/tmp/repo",
                    "worktree_path": "/tmp/repo/.agents/worktrees/wt-diff",
                }),
                created_at: now,
                updated_at: now,
            })
            .unwrap();
        ledger
            .add_edge(&OwnershipEdge {
                root_id: "sess-resume".into(),
                resource_id: wt_res_id,
                attribution: Attribution::HookDiff,
                created_at: now,
            })
            .unwrap();

        let active_wts = ledger.list_active_owned_worktrees().unwrap();
        assert!(active_wts.contains(&PathBuf::from("/tmp/repo/.agents/worktrees/wt-1")));
        assert!(active_wts.contains(&PathBuf::from("/tmp/repo/.agents/worktrees/wt-diff")));

        // Ended session resumed without a detected PID must not inherit dead PID 22222.
        ledger
            .mark_root_status("sess-resume", RootStatus::Ended)
            .unwrap();
        ledger
            .upsert_root(&GcRoot {
                id: "sess-resume".into(),
                kind: RootKind::Session,
                agent_type: Some("claude-code".into()),
                root_pid: None,
                repo_root: None,
                worktree_path: None,
                prefix_dir: None,
                status: RootStatus::Active,
                created_at: now - 100,
                last_seen_at: now + 1,
                ended_at: None,
            })
            .unwrap();
        let hook_only = ledger.get_root("sess-resume").unwrap().unwrap();
        assert_eq!(hook_only.status, RootStatus::Active);
        assert_eq!(hook_only.ended_at, None);
        assert_eq!(hook_only.root_pid, None);

        // Legacy active row carrying a stale non-null `ended_at` must heal on `touch_root`.
        ledger
            .upsert_root(&GcRoot {
                id: "sess-legacy-ended-at".into(),
                kind: RootKind::Session,
                agent_type: Some("claude-code".into()),
                root_pid: Some(33333),
                repo_root: Some(PathBuf::from("/tmp/repo")),
                worktree_path: None,
                prefix_dir: None,
                status: RootStatus::Active,
                created_at: now - 100,
                last_seen_at: now - 50,
                ended_at: Some(now - 60),
            })
            .unwrap();
        assert_eq!(
            ledger
                .get_root("sess-legacy-ended-at")
                .unwrap()
                .unwrap()
                .ended_at,
            Some(now - 60)
        );
        assert!(ledger.touch_root("sess-legacy-ended-at").unwrap());
        assert_eq!(
            ledger
                .get_root("sess-legacy-ended-at")
                .unwrap()
                .unwrap()
                .ended_at,
            None
        );
    }

    #[test]
    fn upsert_root_clears_dead_active_pid_and_stale_prefix_dir_on_non_prefix_resume() {
        let ledger = Ledger::open_in_memory().unwrap();
        let now = now_unix_secs();

        // 1. Existing active root whose old PID died inside `session_grace_secs` (still `status = 'active'`):
        // when a new hook invocation filters out the dead PID and passes `root_pid = None`,
        // `upsert_root` must clear both `root_pid` and `root_pid_start_time` so `reconcile_dead_roots`
        // does not mark the active session `Crashed` after 60s.
        ledger
            .upsert_root(&GcRoot {
                id: "sess-grace-race".into(),
                kind: RootKind::Session,
                agent_type: Some("claude-code".into()),
                root_pid: Some(44444),
                repo_root: Some(PathBuf::from("/tmp/repo")),
                worktree_path: Some(PathBuf::from("/tmp/repo/.agents/worktrees/wt-1")),
                prefix_dir: Some(PathBuf::from(
                    "/tmp/zeroside/sessions/sess-grace-race/prefix",
                )),
                status: RootStatus::Active,
                created_at: now - 120,
                last_seen_at: now - 10,
                ended_at: None,
            })
            .unwrap();
        ledger
            .set_root_pid_start_time("sess-grace-race", 7777)
            .unwrap();

        // Same live PID on an active root preserves `root_pid_start_time`.
        ledger
            .upsert_root(&GcRoot {
                id: "sess-grace-race".into(),
                kind: RootKind::Session,
                agent_type: Some("claude-code".into()),
                root_pid: Some(44444),
                repo_root: Some(PathBuf::from("/tmp/repo")),
                worktree_path: Some(PathBuf::from("/tmp/repo/.agents/worktrees/wt-1")),
                prefix_dir: Some(PathBuf::from(
                    "/tmp/zeroside/sessions/sess-grace-race/prefix",
                )),
                status: RootStatus::Active,
                created_at: now - 120,
                last_seen_at: now - 5,
                ended_at: None,
            })
            .unwrap();
        assert_eq!(
            ledger.get_root_pid_start_time("sess-grace-race").unwrap(),
            Some(7777)
        );

        // Now old PID 44444 died and a wrapped/unmatched resumption passes `root_pid = None`
        // (and `prefix_dir = None` without wrap/CLAUDE_ENV_FILE), backdated 90s (> 60s grace, < 1800s TTL):
        ledger
            .upsert_root(&GcRoot {
                id: "sess-grace-race".into(),
                kind: RootKind::Session,
                agent_type: Some("claude-code".into()),
                root_pid: None,
                repo_root: Some(PathBuf::from("/tmp/repo")),
                worktree_path: Some(PathBuf::from("/tmp/repo/.agents/worktrees/wt-1")),
                prefix_dir: None,
                status: RootStatus::Active,
                created_at: now - 120,
                last_seen_at: now - 90,
                ended_at: None,
            })
            .unwrap();

        let refreshed = ledger.get_root("sess-grace-race").unwrap().unwrap();
        assert_eq!(refreshed.status, RootStatus::Active);
        assert_eq!(refreshed.root_pid, None);
        assert_eq!(refreshed.prefix_dir, None);
        assert_eq!(
            ledger.get_root_pid_start_time("sess-grace-race").unwrap(),
            None
        );

        let crashed = ledger
            .reconcile_dead_roots_with_pid_check(|_pid, _st| false, 60, Some(1800))
            .unwrap();
        assert_eq!(
            crashed, 0,
            "session migrated to PID-less TTL mode must not crash at 90s (< 1800s TTL)"
        );
        assert_eq!(
            ledger.get_root("sess-grace-race").unwrap().unwrap().status,
            RootStatus::Active
        );

        // 2. Ended session that had a `prefix_dir` (and a promoted package inside that prefix)
        // resumed without wrap / CLAUDE_ENV_FILE clears `gc_roots.prefix_dir` while
        // `list_promoted_targets` still protects the promoted package's `prefix_dir` via recipe.
        let old_prefix = PathBuf::from("/tmp/zeroside/sessions/sess-old-pfx/prefix");
        ledger
            .upsert_root(&GcRoot {
                id: "sess-old-pfx".into(),
                kind: RootKind::Session,
                agent_type: Some("claude-code".into()),
                root_pid: Some(55555),
                repo_root: Some(PathBuf::from("/tmp/repo")),
                worktree_path: None,
                prefix_dir: Some(old_prefix.clone()),
                status: RootStatus::Ended,
                created_at: now - 300,
                last_seen_at: now - 200,
                ended_at: Some(now - 200),
            })
            .unwrap();
        let pkg_id = ledger
            .upsert_resource(&ResourceRecord {
                id: new_id(),
                provider: "npm-global".into(),
                kind: ResourceKind::GlobalPackage,
                target_key: format!("npm-global:mycli@{}", old_prefix.display()),
                display_name: "mycli".into(),
                trigger_cmd: Some("npm i -g mycli".into()),
                confidence: Confidence::Exact,
                risk_level: RiskLevel::Low,
                state: ResourceState::Active,
                memory_bytes: 0,
                disk_bytes: 128,
                rollback_recipe: serde_json::json!({
                    "target": "mycli",
                    "prefix_dir": old_prefix,
                }),
                created_at: now - 250,
                updated_at: now - 250,
            })
            .unwrap();
        ledger
            .add_edge(&OwnershipEdge {
                root_id: "sess-old-pfx".into(),
                resource_id: pkg_id.clone(),
                attribution: Attribution::Prefix,
                created_at: now - 250,
            })
            .unwrap();
        ledger.promote_resource(&pkg_id).unwrap();

        // Resume `sess-old-pfx` without prefix injection (`prefix_dir: None`):
        ledger
            .upsert_root(&GcRoot {
                id: "sess-old-pfx".into(),
                kind: RootKind::Session,
                agent_type: Some("claude-code".into()),
                root_pid: Some(66666),
                repo_root: Some(PathBuf::from("/tmp/repo")),
                worktree_path: None,
                prefix_dir: None,
                status: RootStatus::Active,
                created_at: now - 300,
                last_seen_at: now,
                ended_at: None,
            })
            .unwrap();

        let resumed_no_pfx = ledger.get_root("sess-old-pfx").unwrap().unwrap();
        assert_eq!(resumed_no_pfx.prefix_dir, None);
        let (_, protected_prefixes) = ledger.list_promoted_targets().unwrap();
        assert!(
            protected_prefixes.contains(&old_prefix),
            "promoted package recipe must continue protecting old prefix dir"
        );
    }
}
