use anyhow::Result;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::path::PathBuf;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use zeroside_core::{
    Ledger, PolicyDecision, PolicyEngine, ResourceRecord, RootKind, RootStatus, TrashManager,
    ZerosideConfig,
};
use zeroside_providers::CleanupContext;

const MCP_PROTOCOL_VERSION: &str = "2024-11-05";

const JSONRPC_PARSE_ERROR: i64 = -32700;
const JSONRPC_INVALID_REQUEST: i64 = -32600;
const JSONRPC_METHOD_NOT_FOUND: i64 = -32601;
const JSONRPC_INVALID_PARAMS: i64 = -32602;

#[derive(Debug, Clone)]
pub struct McpContext {
    pub cfg: ZerosideConfig,
    pub cli_state_dir: Option<PathBuf>,
    pub db_path: PathBuf,
    pub trash_dir: PathBuf,
}

impl McpContext {
    pub fn from_cli(
        cli_state_dir: Option<PathBuf>,
        db_override: Option<PathBuf>,
        trash_override: Option<PathBuf>,
    ) -> Result<Self> {
        let cfg = ZerosideConfig::resolve_for_dir(cli_state_dir.clone(), None)?;
        let db_path = db_override.unwrap_or_else(|| cfg.ledger_path());
        let trash_dir = trash_override.unwrap_or_else(|| cfg.trash_dir());
        Ok(Self {
            cfg,
            cli_state_dir,
            db_path,
            trash_dir,
        })
    }
}

#[derive(Debug)]
enum ToolCallError {
    InvalidParams(String),
    Execution(anyhow::Error),
}

impl From<anyhow::Error> for ToolCallError {
    fn from(err: anyhow::Error) -> Self {
        Self::Execution(err)
    }
}

impl From<zeroside_core::CoreError> for ToolCallError {
    fn from(err: zeroside_core::CoreError) -> Self {
        Self::Execution(err.into())
    }
}

#[derive(Debug, Deserialize)]
struct ZerosideScanArgs {
    #[serde(default)]
    repo: Option<String>,
    #[serde(default)]
    providers: Option<Vec<String>>,
    #[serde(default)]
    local_only: Option<bool>,
    #[serde(default)]
    save: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct ZerosideStatusArgs {
    #[serde(default)]
    include_resources: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct ZerosideCleanArgs {
    #[serde(default)]
    apply: Option<bool>,
    #[serde(default)]
    include_review: Option<bool>,
    #[serde(default)]
    providers: Option<Vec<String>>,
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default)]
    resource_id: Option<String>,
    #[serde(default)]
    repo: Option<String>,
    #[serde(default)]
    no_rescan: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct ZerosidePromoteArgs {
    targets: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct ZerosideReceiptsArgs {
    #[serde(default)]
    limit: Option<usize>,
}

#[derive(Debug, Deserialize)]
struct ZerosideUndoArgs {
    receipt_id: String,
}

#[derive(Debug, Serialize)]
struct ScanItemEntry {
    #[serde(flatten)]
    record: ResourceRecord,
    policy_decision: PolicyDecision,
    reason: String,
}

#[derive(Debug, Serialize)]
struct CleanCandidateSummary {
    id: String,
    provider: String,
    display_name: String,
    confidence: zeroside_core::Confidence,
    risk_level: zeroside_core::RiskLevel,
    policy_decision: PolicyDecision,
}

#[derive(Debug, Serialize)]
struct SessionCounts {
    active: usize,
    ended: usize,
    crashed: usize,
    cleaned: usize,
    total: usize,
}

#[derive(Debug, Serialize)]
struct ResourceCounts {
    active_unreachable: usize,
    quarantined: usize,
    promoted: usize,
    cleaned: usize,
    ignored: usize,
}

#[derive(Debug, Serialize)]
struct TrashSummary {
    entry_count: usize,
    total_bytes: u64,
}

pub async fn handle_mcp(
    cli_state_dir: Option<PathBuf>,
    db_override: Option<PathBuf>,
    trash_override: Option<PathBuf>,
) -> Result<()> {
    let ctx = McpContext::from_cli(cli_state_dir, db_override, trash_override)?;
    let stdin = tokio::io::stdin();
    let mut reader = BufReader::new(stdin).lines();
    let mut stdout = tokio::io::stdout();

    while let Some(line) = reader.next_line().await? {
        if let Some(resp) = process_jsonrpc_line(&line, &ctx).await {
            let encoded = serde_json::to_string(&resp)?;
            stdout.write_all(encoded.as_bytes()).await?;
            stdout.write_all(b"\n").await?;
            stdout.flush().await?;
        }
    }

    Ok(())
}

pub async fn process_jsonrpc_line(line: &str, ctx: &McpContext) -> Option<Value> {
    if line.trim().is_empty() {
        return None;
    }

    let val: Value = match serde_json::from_str(line) {
        Ok(v) => v,
        Err(err) => {
            return Some(jsonrpc_error(
                Value::Null,
                JSONRPC_PARSE_ERROR,
                &format!("Parse error: {err}"),
            ));
        }
    };

    let Some(obj) = val.as_object() else {
        return Some(jsonrpc_error(
            Value::Null,
            JSONRPC_INVALID_REQUEST,
            "Invalid Request: expected JSON object",
        ));
    };

    // Inspect raw object for `"id"` key presence:
    // - `"id"` present (including `"id": null`) => Request (must emit response echoing `"id"`)
    // - `"id"` absent => Notification (must omit response)
    let id_opt = obj.get("id").cloned();

    if let Some(version) = obj.get("jsonrpc")
        && version.as_str() != Some("2.0")
    {
        return id_opt.map(|id| {
            jsonrpc_error(
                id,
                JSONRPC_INVALID_REQUEST,
                "Invalid Request: `jsonrpc` must be \"2.0\"",
            )
        });
    }

    let Some(method) = obj.get("method").and_then(|v| v.as_str()) else {
        return id_opt.map(|id| {
            jsonrpc_error(
                id,
                JSONRPC_INVALID_REQUEST,
                "Invalid Request: missing string `method`",
            )
        });
    };

    let id = id_opt?;

    match method {
        "initialize" => Some(jsonrpc_result(
            id,
            json!({
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {
                    "tools": {
                        "listChanged": false
                    }
                },
                "serverInfo": {
                    "name": "zeroside",
                    "version": env!("CARGO_PKG_VERSION")
                }
            }),
        )),
        "notifications/initialized" => Some(jsonrpc_result(id, json!({}))),
        "ping" => Some(jsonrpc_result(id, json!({}))),
        "tools/list" => Some(jsonrpc_result(id, json!({ "tools": tool_definitions() }))),
        "tools/call" => Some(handle_tools_call(id, obj.get("params"), ctx).await),
        other => Some(jsonrpc_error(
            id,
            JSONRPC_METHOD_NOT_FOUND,
            &format!("Method not found: {other}"),
        )),
    }
}

async fn handle_tools_call(id: Value, params: Option<&Value>, ctx: &McpContext) -> Value {
    let Some(params_obj) = params.and_then(|v| v.as_object()) else {
        return jsonrpc_error(
            id,
            JSONRPC_INVALID_PARAMS,
            "Invalid params: `params` must be an object",
        );
    };

    let Some(tool_name) = params_obj
        .get("name")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return jsonrpc_error(
            id,
            JSONRPC_INVALID_PARAMS,
            "Invalid params: missing non-empty `params.name`",
        );
    };

    let arguments = match params_obj.get("arguments") {
        None | Some(Value::Null) => Value::Object(Map::new()),
        Some(v @ Value::Object(_)) => v.clone(),
        Some(_) => {
            return jsonrpc_error(
                id,
                JSONRPC_INVALID_PARAMS,
                "Invalid params: `params.arguments` must be an object",
            );
        }
    };

    let outcome = match tool_name {
        "zeroside_scan" => call_zeroside_scan(arguments, ctx).await,
        "zeroside_status" => call_zeroside_status(arguments, ctx).await,
        "zeroside_clean" => call_zeroside_clean(arguments, ctx).await,
        "zeroside_promote" => call_zeroside_promote(arguments, ctx).await,
        "zeroside_receipts" => call_zeroside_receipts(arguments, ctx).await,
        "zeroside_undo" => call_zeroside_undo(arguments, ctx).await,
        unknown => Err(ToolCallError::InvalidParams(format!(
            "unknown tool `{unknown}`"
        ))),
    };

    match outcome {
        Ok(payload) => jsonrpc_result(id, mcp_tool_text_response(&payload, false)),
        Err(ToolCallError::InvalidParams(msg)) => jsonrpc_error(id, JSONRPC_INVALID_PARAMS, &msg),
        Err(ToolCallError::Execution(err)) => {
            let payload = json!({ "error": err.to_string() });
            jsonrpc_result(id, mcp_tool_text_response(&payload, true))
        }
    }
}

fn parse_tool_args<T: for<'de> Deserialize<'de>>(
    arguments: Value,
) -> std::result::Result<T, ToolCallError> {
    serde_json::from_value(arguments)
        .map_err(|err| ToolCallError::InvalidParams(format!("Invalid tool arguments: {err}")))
}

fn resolve_effective_config(
    ctx: &McpContext,
    repo_path: Option<&PathBuf>,
) -> Result<ZerosideConfig> {
    match repo_path {
        Some(repo) => Ok(ZerosideConfig::resolve_for_dir(
            ctx.cli_state_dir.clone(),
            Some(repo),
        )?),
        None => Ok(ctx.cfg.clone()),
    }
}

fn trim_non_empty(raw: Option<String>) -> Option<String> {
    raw.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

async fn call_zeroside_scan(
    arguments: Value,
    ctx: &McpContext,
) -> std::result::Result<Value, ToolCallError> {
    let args: ZerosideScanArgs = parse_tool_args(arguments)?;
    let repo_path = trim_non_empty(args.repo).map(PathBuf::from);
    let eff_cfg = resolve_effective_config(ctx, repo_path.as_ref())?;

    let ledger = Ledger::open(&ctx.db_path)?;
    let reconciled = ledger.reconcile_dead_roots_with_pid_check(
        crate::shared::is_pid_alive_with_start,
        eff_cfg.session_grace_secs,
        Some(eff_cfg.session_ttl_secs),
    )?;

    let registry = crate::shared::build_providers(&eff_cfg);
    let provider_filters =
        crate::shared::normalize_provider_filters(args.providers.unwrap_or_default());
    let explicit_repo = repo_path.is_some();
    let local_only = args.local_only.unwrap_or(false);
    let include_global = !local_only && !explicit_repo;
    let effective_repo_filter = repo_path.as_deref();
    let save = args.save.unwrap_or(true);

    let findings = crate::shared::run_host_scan(
        &ledger,
        &registry,
        &eff_cfg,
        repo_path.clone(),
        explicit_repo,
        Vec::new(),
        include_global,
        &provider_filters,
    )
    .await?;

    let assembled = crate::shared::assemble_scan_records(
        &ledger,
        &eff_cfg,
        &findings,
        crate::shared::ScanAssemblyOptions {
            repo_filter: effective_repo_filter,
            provider_filters: &provider_filters,
            include_global,
            no_save: !save,
        },
    )?;

    let total_memory_bytes: u64 = assembled.records.iter().map(|r| r.memory_bytes).sum();
    let total_disk_bytes: u64 = assembled.records.iter().map(|r| r.disk_bytes).sum();
    let policy = PolicyEngine::new();

    let items: Vec<ScanItemEntry> = assembled
        .records
        .into_iter()
        .map(|record| {
            let policy_decision = policy.evaluate(record.confidence, record.risk_level);
            let reason = assembled
                .reasons_by_key
                .get(&(record.provider.clone(), record.target_key.clone()))
                .cloned()
                .unwrap_or_else(|| crate::shared::fallback_reason(&record));
            ScanItemEntry {
                record,
                policy_decision,
                reason,
            }
        })
        .collect();

    Ok(json!({
        "reconciled_sessions": reconciled,
        "saved": save,
        "total_count": items.len(),
        "skipped_promoted": assembled.skipped_promoted,
        "total_memory_bytes": total_memory_bytes,
        "total_disk_bytes": total_disk_bytes,
        "items": items,
    }))
}

async fn call_zeroside_status(
    arguments: Value,
    ctx: &McpContext,
) -> std::result::Result<Value, ToolCallError> {
    let args: ZerosideStatusArgs = parse_tool_args(arguments)?;
    let include_resources = args.include_resources.unwrap_or(false);

    let ledger = Ledger::open(&ctx.db_path)?;
    let reconciled = ledger.reconcile_dead_roots_with_pid_check(
        crate::shared::is_pid_alive_with_start,
        ctx.cfg.session_grace_secs,
        Some(ctx.cfg.session_ttl_secs),
    )?;

    let roots = ledger.list_roots(None)?;
    let mut sessions = SessionCounts {
        active: 0,
        ended: 0,
        crashed: 0,
        cleaned: 0,
        total: 0,
    };
    for root in roots {
        if root.kind != RootKind::Session {
            continue;
        }
        sessions.total += 1;
        match root.status {
            RootStatus::Active => sessions.active += 1,
            RootStatus::Ended => sessions.ended += 1,
            RootStatus::Crashed => sessions.crashed += 1,
            RootStatus::Cleaned => sessions.cleaned += 1,
        }
    }

    let state_counts = ledger.count_resources_by_state()?;
    let trash = TrashManager::new(ctx.trash_dir.clone());
    let trash_entries = trash.list_entries()?;
    let trash_total_bytes: u64 = trash_entries.iter().map(|e| e.size_bytes).sum();

    let resource_counts = ResourceCounts {
        active_unreachable: state_counts.active_unreachable,
        quarantined: state_counts.quarantined,
        promoted: state_counts.promoted,
        cleaned: state_counts.cleaned,
        ignored: state_counts.ignored,
    };

    let trash_summary = TrashSummary {
        entry_count: trash_entries.len(),
        total_bytes: trash_total_bytes,
    };

    let daemon_status = crate::daemon::query_daemon_status(&ctx.cfg).await;

    let mut resp = json!({
        "reconciled_sessions": reconciled,
        "sessions": sessions,
        "resources": resource_counts,
        "trash": trash_summary,
        "daemon": daemon_status,
    });

    if include_resources && let Some(obj) = resp.as_object_mut() {
        let unreachable = ledger.find_unreachable_resources()?;
        obj.insert(
            "unreachable_resources".to_string(),
            serde_json::to_value(&unreachable).map_err(anyhow::Error::from)?,
        );
    }

    Ok(resp)
}

async fn call_zeroside_clean(
    arguments: Value,
    ctx: &McpContext,
) -> std::result::Result<Value, ToolCallError> {
    if let Some(force_val) = arguments.get("force") {
        let is_truthy = match force_val {
            Value::Bool(b) => *b,
            Value::Number(n) => n.as_i64() != Some(0) && n.as_f64() != Some(0.0),
            Value::String(s) => {
                let lower = s.trim().to_ascii_lowercase();
                !lower.is_empty() && lower != "false" && lower != "0" && lower != "no"
            }
            Value::Null => false,
            Value::Array(_) | Value::Object(_) => true,
        };
        if is_truthy {
            return Err(ToolCallError::InvalidParams(
                "MCP zeroside_clean refuses force mode; PolicyEngine and Git Safety Gate are strictly enforced"
                    .into(),
            ));
        }
    }

    let args: ZerosideCleanArgs = parse_tool_args(arguments)?;
    let repo_path = trim_non_empty(args.repo).map(PathBuf::from);
    let session_id = trim_non_empty(args.session_id);
    let resource_id = trim_non_empty(args.resource_id);
    let apply = args.apply.unwrap_or(false);
    let include_review = args.include_review.unwrap_or(false);
    let no_rescan = args.no_rescan.unwrap_or(false);

    let eff_cfg = resolve_effective_config(ctx, repo_path.as_ref())?;
    let ledger = Ledger::open(&ctx.db_path)?;
    let _ = ledger.reconcile_dead_roots_with_pid_check(
        crate::shared::is_pid_alive_with_start,
        eff_cfg.session_grace_secs,
        Some(eff_cfg.session_ttl_secs),
    )?;

    let registry = crate::shared::build_providers(&eff_cfg);
    let provider_filters =
        crate::shared::normalize_provider_filters(args.providers.unwrap_or_default());
    let cleanup_ctx = CleanupContext::new(ctx.trash_dir.clone());

    if !no_rescan && resource_id.is_none() {
        let explicit_repo = repo_path.is_some();
        let include_global = !explicit_repo;
        let findings = crate::shared::run_host_scan(
            &ledger,
            &registry,
            &eff_cfg,
            repo_path.clone(),
            explicit_repo,
            Vec::new(),
            include_global,
            &provider_filters,
        )
        .await?;
        let _ = ledger.sync_discovered(&findings)?;
    }

    let candidates = crate::shared::assemble_clean_candidates(
        &ledger,
        &eff_cfg,
        crate::shared::CleanCandidateFilter {
            provider_filters: &provider_filters,
            session_id: session_id.as_deref(),
            resource_id: resource_id.as_deref(),
            repo_filter: repo_path.as_deref(),
            force: false,
        },
    )?;

    let policy = PolicyEngine::new();
    let candidate_summaries: Vec<CleanCandidateSummary> = candidates
        .iter()
        .map(|rec| CleanCandidateSummary {
            id: rec.id.clone(),
            provider: rec.provider.clone(),
            display_name: rec.display_name.clone(),
            confidence: rec.confidence,
            risk_level: rec.risk_level,
            policy_decision: policy.evaluate(rec.confidence, rec.risk_level),
        })
        .collect();

    let report = crate::shared::execute_clean_candidates(
        &ledger,
        &registry,
        &cleanup_ctx,
        &candidates,
        crate::shared::CleanExecutionOptions {
            apply,
            include_review,
            allow_prompt_review_by_id: resource_id.is_some(),
            force: false,
        },
    )
    .await?;

    let trash_prune = if apply {
        match TrashManager::new(ctx.trash_dir.clone()).prune_expired(eff_cfg.trash_ttl_days) {
            Ok(pruned) => Some(pruned),
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    "automatic trash prune failed after mcp zeroside_clean"
                );
                None
            }
        }
    } else {
        None
    };

    Ok(json!({
        "apply": apply,
        "candidate_count": candidate_summaries.len(),
        "candidates": candidate_summaries,
        "receipts": report.receipts,
        "skipped": report.skipped,
        "trash_prune": trash_prune,
    }))
}

async fn call_zeroside_promote(
    arguments: Value,
    ctx: &McpContext,
) -> std::result::Result<Value, ToolCallError> {
    let args: ZerosidePromoteArgs = parse_tool_args(arguments)?;
    let targets: Vec<String> = args
        .targets
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if targets.is_empty() {
        return Err(ToolCallError::InvalidParams(
            "`targets` must be a non-empty array of resource identifiers".into(),
        ));
    }

    let ledger = Ledger::open(&ctx.db_path)?;
    let promoted = crate::promote::promote_targets(&ledger, &ctx.cfg, &targets)?;
    Ok(json!({
        "count": promoted.len(),
        "promoted": promoted,
    }))
}

async fn call_zeroside_receipts(
    arguments: Value,
    ctx: &McpContext,
) -> std::result::Result<Value, ToolCallError> {
    let args: ZerosideReceiptsArgs = parse_tool_args(arguments)?;
    let limit = args.limit.unwrap_or(20);
    if limit == 0 {
        return Err(ToolCallError::InvalidParams(
            "`limit` must be at least 1".into(),
        ));
    }

    let ledger = Ledger::open(&ctx.db_path)?;
    let receipts = ledger.list_recent_receipts(limit)?;
    Ok(json!({
        "count": receipts.len(),
        "receipts": receipts,
    }))
}

async fn call_zeroside_undo(
    arguments: Value,
    ctx: &McpContext,
) -> std::result::Result<Value, ToolCallError> {
    let args: ZerosideUndoArgs = parse_tool_args(arguments)?;
    let receipt_id = args.receipt_id.trim().to_string();
    if receipt_id.is_empty() {
        return Err(ToolCallError::InvalidParams(
            "`receipt_id` must be a non-empty string".into(),
        ));
    }

    let ledger = Ledger::open(&ctx.db_path)?;
    let outcome =
        crate::shared::execute_undo_with_trash_dir(&ledger, &ctx.trash_dir, &receipt_id).await?;
    Ok(serde_json::to_value(&outcome).map_err(anyhow::Error::from)?)
}

fn jsonrpc_result(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
}

fn jsonrpc_error(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message,
        }
    })
}

fn mcp_tool_text_response(payload: &Value, is_error: bool) -> Value {
    let text = serde_json::to_string_pretty(payload).unwrap_or_else(|_| payload.to_string());
    json!({
        "content": [
            {
                "type": "text",
                "text": text
            }
        ],
        "isError": is_error
    })
}

fn tool_definitions() -> Vec<Value> {
    vec![
        json!({
            "name": "zeroside_scan",
            "description": "Scan the host or a specific repository for orphaned AI coding agent side effects (processes, worktrees, containers, temp files, caches, global packages) and optionally persist findings to the ledger.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "repo": {
                        "type": "string",
                        "description": "Optional repository directory path to scope git worktree and temp scanning (also applies .zeroside.toml overrides)."
                    },
                    "providers": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Optional list of provider IDs to scan (e.g. [\"worktree\", \"temp\", \"process\"])."
                    },
                    "local_only": {
                        "type": "boolean",
                        "description": "Skip global workspace roots and ephemeral agent caches; scan only local processes and current repo."
                    },
                    "save": {
                        "type": "boolean",
                        "description": "Persist discovered candidates into the SQLite ledger (defaults to true)."
                    }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "zeroside_status",
            "description": "Report zeroside ledger status: active/ended/crashed session counts, active/quarantined/promoted resource counts, quarantine trash usage, and daemon status.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "include_resources": {
                        "type": "boolean",
                        "description": "Include the list of unreachable active resources in the response (defaults to false)."
                    }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "zeroside_clean",
            "description": "Preview (dry-run) or execute policy-safe cleanup (AutoClean / SoftTrash) for unreachable agent side effects. Force mode is strictly forbidden in MCP.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "apply": {
                        "type": "boolean",
                        "description": "Execute cleanup actions instead of dry-run preview (defaults to false)."
                    },
                    "include_review": {
                        "type": "boolean",
                        "description": "Include PromptReview items in SoftTrash cleanup when apply is true (defaults to false)."
                    },
                    "providers": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Optional list of provider IDs to filter cleanup candidates."
                    },
                    "session_id": {
                        "type": "string",
                        "description": "Restrict cleanup candidates to a specific session ID."
                    },
                    "resource_id": {
                        "type": "string",
                        "description": "Target a specific resource by ID, ID prefix/suffix, or target key."
                    },
                    "repo": {
                        "type": "string",
                        "description": "Optional repository directory path for scoped worktree/temp scan and .zeroside.toml overrides."
                    },
                    "no_rescan": {
                        "type": "boolean",
                        "description": "Use existing ledger entries without running a fresh host scan first (defaults to false)."
                    }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "zeroside_promote",
            "description": "Promote one or more tracked resources to permanent host retention (pinning in SQLite and graduating ephemeral-prefix binaries to ~/.local/bin with collision protection).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "targets": {
                        "type": "array",
                        "items": { "type": "string" },
                        "minItems": 1,
                        "description": "Non-empty list of resource IDs, ID prefixes/suffixes, or target keys to promote."
                    }
                },
                "required": ["targets"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "zeroside_receipts",
            "description": "List recent cleanup and promotion receipts from the ledger (useful for finding receipt IDs for zeroside_undo).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "Maximum number of recent receipts to return (defaults to 20)."
                    }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "zeroside_undo",
            "description": "Restore a quarantined resource, revert a shell RC hunk removal, unpromote a graduated package, or inspect a git bundle backup by receipt ID.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "receipt_id": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Receipt ID or unique ID prefix/suffix returned by a previous clean or promote."
                    }
                },
                "required": ["receipt_id"],
                "additionalProperties": false
            }
        }),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;
    use zeroside_core::{
        CleanupAction, CleanupReceipt, Confidence, GcRoot, OwnershipEdge, ReceiptStatus,
        ResourceKind, ResourceState, RiskLevel, new_id, now_unix_secs,
    };

    fn test_ctx(tmp: &TempDir) -> McpContext {
        let state_dir = tmp.path().join("state");
        std::fs::create_dir_all(&state_dir).unwrap();
        McpContext::from_cli(Some(state_dir), None, None).unwrap()
    }

    #[tokio::test]
    async fn empty_and_whitespace_lines_are_ignored() {
        let tmp = TempDir::new().unwrap();
        let ctx = test_ctx(&tmp);
        assert!(process_jsonrpc_line("", &ctx).await.is_none());
        assert!(process_jsonrpc_line("   \t\r  ", &ctx).await.is_none());
    }

    #[tokio::test]
    async fn initialize_returns_expected_mcp_capabilities() {
        let tmp = TempDir::new().unwrap();
        let ctx = test_ctx(&tmp);

        let resp = process_jsonrpc_line(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}"#,
            &ctx,
        )
        .await
        .expect("initialize must return a response");

        assert_eq!(resp["jsonrpc"], "2.0");
        assert_eq!(resp["id"], 1);
        assert_eq!(resp["result"]["protocolVersion"], "2024-11-05");
        assert_eq!(
            resp["result"]["capabilities"]["tools"]["listChanged"],
            false
        );
        assert_eq!(resp["result"]["serverInfo"]["name"], "zeroside");
        assert_eq!(
            resp["result"]["serverInfo"]["version"],
            env!("CARGO_PKG_VERSION")
        );
    }

    #[tokio::test]
    async fn notifications_without_id_emit_no_response() {
        let tmp = TempDir::new().unwrap();
        let ctx = test_ctx(&tmp);

        assert!(
            process_jsonrpc_line(
                r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
                &ctx
            )
            .await
            .is_none()
        );
        assert!(
            process_jsonrpc_line(
                r#"{"jsonrpc":"2.0","method":"notifications/cancelled"}"#,
                &ctx
            )
            .await
            .is_none()
        );
    }

    #[tokio::test]
    async fn request_with_null_id_echoes_null_id() {
        let tmp = TempDir::new().unwrap();
        let ctx = test_ctx(&tmp);

        let resp = process_jsonrpc_line(r#"{"jsonrpc":"2.0","id":null,"method":"ping"}"#, &ctx)
            .await
            .expect("request with explicit null id must emit a response");

        assert_eq!(resp["jsonrpc"], "2.0");
        assert!(resp.get("id").is_some());
        assert_eq!(resp["id"], Value::Null);
        assert_eq!(resp["result"], json!({}));
    }

    #[tokio::test]
    async fn invalid_json_returns_parse_error_with_null_id() {
        let tmp = TempDir::new().unwrap();
        let ctx = test_ctx(&tmp);

        let resp = process_jsonrpc_line("{not valid json", &ctx)
            .await
            .expect("invalid JSON must return -32700");

        assert_eq!(resp["id"], Value::Null);
        assert_eq!(resp["error"]["code"], -32700);
    }

    #[tokio::test]
    async fn unknown_method_returns_method_not_found() {
        let tmp = TempDir::new().unwrap();
        let ctx = test_ctx(&tmp);

        let resp = process_jsonrpc_line(
            r#"{"jsonrpc":"2.0","id":"req-9","method":"resources/list"}"#,
            &ctx,
        )
        .await
        .expect("unknown method must return -32601");

        assert_eq!(resp["id"], "req-9");
        assert_eq!(resp["error"]["code"], -32601);
    }

    #[tokio::test]
    async fn ping_returns_empty_object() {
        let tmp = TempDir::new().unwrap();
        let ctx = test_ctx(&tmp);

        let resp = process_jsonrpc_line(r#"{"jsonrpc":"2.0","id":42,"method":"ping"}"#, &ctx)
            .await
            .unwrap();

        assert_eq!(resp["id"], 42);
        assert_eq!(resp["result"], json!({}));
    }

    #[tokio::test]
    async fn tools_list_exposes_all_six_tools_and_omits_force_from_clean_schema() {
        let tmp = TempDir::new().unwrap();
        let ctx = test_ctx(&tmp);

        let resp = process_jsonrpc_line(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#, &ctx)
            .await
            .unwrap();

        let tools = resp["result"]["tools"].as_array().unwrap();
        let names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
        assert_eq!(
            names,
            vec![
                "zeroside_scan",
                "zeroside_status",
                "zeroside_clean",
                "zeroside_promote",
                "zeroside_receipts",
                "zeroside_undo",
            ]
        );

        let clean_tool = tools
            .iter()
            .find(|t| t["name"] == "zeroside_clean")
            .unwrap();
        assert!(
            clean_tool["inputSchema"]["properties"]
                .get("force")
                .is_none(),
            "force must never appear in zeroside_clean schema"
        );
    }

    #[tokio::test]
    async fn tools_call_rejects_unknown_tool_and_missing_name_with_32602() {
        let tmp = TempDir::new().unwrap();
        let ctx = test_ctx(&tmp);

        let unknown = process_jsonrpc_line(
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"zeroside_destroy"}}"#,
            &ctx,
        )
        .await
        .unwrap();
        assert_eq!(unknown["error"]["code"], -32602);

        let missing = process_jsonrpc_line(
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{}}"#,
            &ctx,
        )
        .await
        .unwrap();
        assert_eq!(missing["error"]["code"], -32602);
    }

    #[tokio::test]
    async fn zeroside_clean_rejects_truthy_force_with_32602() {
        let tmp = TempDir::new().unwrap();
        let ctx = test_ctx(&tmp);

        for force_json in [r#"true"#, r#"1"#, r#""true""#] {
            let line = format!(
                r#"{{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{{"name":"zeroside_clean","arguments":{{"force":{force_json},"apply":true}}}}}}"#
            );
            let resp = process_jsonrpc_line(&line, &ctx).await.unwrap();
            assert_eq!(resp["id"], 5);
            assert_eq!(resp["error"]["code"], -32602);
            let msg = resp["error"]["message"].as_str().unwrap();
            assert!(msg.contains("refuses force mode"));
        }
    }

    #[tokio::test]
    async fn zeroside_promote_and_undo_validate_required_params() {
        let tmp = TempDir::new().unwrap();
        let ctx = test_ctx(&tmp);

        let promote_empty = process_jsonrpc_line(
            r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"zeroside_promote","arguments":{"targets":[]}}}"#,
            &ctx,
        )
        .await
        .unwrap();
        assert_eq!(promote_empty["error"]["code"], -32602);

        let undo_empty = process_jsonrpc_line(
            r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"zeroside_undo","arguments":{"receipt_id":"   "}}}"#,
            &ctx,
        )
        .await
        .unwrap();
        assert_eq!(undo_empty["error"]["code"], -32602);
    }

    #[tokio::test]
    async fn status_receipts_and_dry_run_clean_work_against_isolated_ledger() {
        let tmp = TempDir::new().unwrap();
        let ctx = test_ctx(&tmp);
        let ledger = Ledger::open(&ctx.db_path).unwrap();
        let now = now_unix_secs();

        ledger
            .upsert_root(&GcRoot {
                id: "sess-ended".into(),
                kind: RootKind::Session,
                agent_type: Some("codex".into()),
                root_pid: None,
                repo_root: None,
                worktree_path: None,
                prefix_dir: None,
                status: RootStatus::Ended,
                created_at: now - 100,
                last_seen_at: now - 100,
                ended_at: Some(now - 50),
            })
            .unwrap();

        let temp_file = tmp.path().join("orphan.tmp");
        std::fs::write(&temp_file, "junk").unwrap();
        let res_id = ledger
            .upsert_resource(&ResourceRecord {
                id: new_id(),
                provider: "temp".into(),
                kind: ResourceKind::FsEntry,
                target_key: temp_file.to_string_lossy().into_owned(),
                display_name: "orphan.tmp".into(),
                trigger_cmd: None,
                confidence: Confidence::Exact,
                risk_level: RiskLevel::Low,
                state: ResourceState::Active,
                memory_bytes: 0,
                disk_bytes: 4,
                rollback_recipe: json!({ "path": temp_file }),
                created_at: now,
                updated_at: now,
            })
            .unwrap();
        ledger
            .add_edge(&OwnershipEdge {
                root_id: "sess-ended".into(),
                resource_id: res_id.clone(),
                attribution: zeroside_core::Attribution::HookDiff,
                created_at: now,
            })
            .unwrap();

        let rcpt_id = new_id();
        ledger
            .record_receipt(&CleanupReceipt {
                id: rcpt_id.clone(),
                resource_id: res_id,
                action: CleanupAction::Trash,
                trash_path: None,
                undo_recipe: None,
                status: ReceiptStatus::Success,
                error_message: None,
                executed_at: now,
            })
            .unwrap();

        let status_resp = process_jsonrpc_line(
            r#"{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"zeroside_status","arguments":{"include_resources":true}}}"#,
            &ctx,
        )
        .await
        .unwrap();
        assert_eq!(status_resp["result"]["isError"], false);
        let status_body: Value = serde_json::from_str(
            status_resp["result"]["content"][0]["text"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(status_body["sessions"]["ended"], 1);
        assert_eq!(status_body["resources"]["active_unreachable"], 1);
        assert!(status_body["unreachable_resources"].is_array());

        let receipts_resp = process_jsonrpc_line(
            r#"{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"zeroside_receipts","arguments":{"limit":5}}}"#,
            &ctx,
        )
        .await
        .unwrap();
        assert_eq!(receipts_resp["result"]["isError"], false);
        let receipts_body: Value = serde_json::from_str(
            receipts_resp["result"]["content"][0]["text"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(receipts_body["count"], 1);
        assert_eq!(receipts_body["receipts"][0]["id"], rcpt_id);

        let clean_dry_resp = process_jsonrpc_line(
            r#"{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"zeroside_clean","arguments":{"no_rescan":true,"providers":["temp"]}}}"#,
            &ctx,
        )
        .await
        .unwrap();
        assert_eq!(clean_dry_resp["result"]["isError"], false);
        let clean_body: Value = serde_json::from_str(
            clean_dry_resp["result"]["content"][0]["text"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(clean_body["apply"], false);
        assert_eq!(clean_body["candidate_count"], 1);
        assert!(temp_file.exists());
    }

    #[tokio::test]
    async fn zeroside_status_reports_exact_counts_across_all_resource_states() {
        let tmp = TempDir::new().unwrap();
        let ctx = test_ctx(&tmp);
        let ledger = Ledger::open(&ctx.db_path).unwrap();
        let now = now_unix_secs();

        let make_res = |key: &str, state: ResourceState| ResourceRecord {
            id: new_id(),
            provider: "temp".into(),
            kind: ResourceKind::FsEntry,
            target_key: key.into(),
            display_name: key.into(),
            trigger_cmd: None,
            confidence: Confidence::Exact,
            risk_level: RiskLevel::Low,
            state,
            memory_bytes: 0,
            disk_bytes: 0,
            rollback_recipe: json!({}),
            created_at: now,
            updated_at: now,
        };

        ledger
            .upsert_resource(&make_res("active-1", ResourceState::Active))
            .unwrap();
        ledger
            .upsert_resource(&make_res("quar-1", ResourceState::Quarantined))
            .unwrap();
        ledger
            .upsert_resource(&make_res("prom-1", ResourceState::Promoted))
            .unwrap();
        ledger
            .upsert_resource(&make_res("prom-2", ResourceState::Promoted))
            .unwrap();
        ledger
            .upsert_resource(&make_res("clean-1", ResourceState::Cleaned))
            .unwrap();
        ledger
            .upsert_resource(&make_res("ign-1", ResourceState::Ignored))
            .unwrap();

        let resp = process_jsonrpc_line(
            r#"{"jsonrpc":"2.0","id":99,"method":"tools/call","params":{"name":"zeroside_status","arguments":{}}}"#,
            &ctx,
        )
        .await
        .unwrap();
        let body: Value =
            serde_json::from_str(resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(body["resources"]["active_unreachable"], 1);
        assert_eq!(body["resources"]["quarantined"], 1);
        assert_eq!(body["resources"]["promoted"], 2);
        assert_eq!(body["resources"]["cleaned"], 1);
        assert_eq!(body["resources"]["ignored"], 1);
    }
}
