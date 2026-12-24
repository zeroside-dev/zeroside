---
name: zeroside
description: Host-native garbage collector for AI coding agents. Use via `zeroside mcp` or the `zeroside` CLI to inspect, safely soft-trash, promote, ignore, and undo leftover background processes, VMs/containers/networks/simulators, ephemeral packages, stale git worktrees & branches, and temp files.
---

# zeroside Agent Skill

`zeroside` is a host-native garbage collector that tracks and safely reclaims side effects left behind by AI coding agents across three domains:

- **R1 — VMs, Containers/Networks/Simulators & Orphan Processes**: `process`, `vm` (`limactl`, `colima`, `orbctl`/`orb`), `docker` (containers, dangling/named volumes, dangling/session networks), and `simulator` (`xcrun simctl`, `adb`).
- **R2 — Ephemeral One-Off Dependencies**: `curl-sh`, `brew`, `brew-cask`, `npm-global`, `pnpm-global`, `bun-global`, `uv-tool`, `pipx`, `cargo-install`, `go-install`.
- **R3 — Git Worktrees, Branches & Temporary Files**: `worktree` (checkouts, metadata, and orphaned `agent/*` local branches), `temp`, and `cache` (oversized agent caches >= 100 MB).

All cleanup flows enforce `PolicyEngine` (`Confidence × RiskLevel`) and non-destructive recovery (`~/.zeroside/trash/` crash-safe quarantine, atomic Shell RC hunk reversal, and `git bundle` worktree backups).

---

## 1. MCP Server Setup (`zeroside mcp`)

`zeroside mcp` runs a line-delimited JSON-RPC 2.0 MCP server over `stdin`/`stdout` (all diagnostics go strictly to `stderr`).

Supported MCP lifecycle & RPC methods:
- `initialize`
- `notifications/initialized`
- `ping`
- `tools/list`
- `tools/call`

### Example MCP Client Configuration

```json
{
  "mcpServers": {
    "zeroside": {
      "command": "zeroside",
      "args": ["mcp"]
    }
  }
}
```

You may pass global state overrides before `mcp` if needed (for example, `["--state-dir", "/path/to/.zeroside", "mcp"]`).

---

## 2. MCP Tools Reference

`zeroside mcp` exposes **6 tools**:

### 1. `zeroside_scan`
Scan the host or a specific repository for leftover agent side effects, reconciling dead or stale sessions first (with PID `start_time` reuse protection).

- **Parameters**:
  - `repo` (`string`, optional): Restrict worktree and temp inspection to a repository path (also loads `.zeroside.toml` overrides when present).
  - `providers` (`string[]`, optional): Filter to specific provider names (e.g. `["worktree", "temp", "process"]`).
  - `local_only` (`boolean`, optional): Skip global workspace/worktree graveyards and caches.
  - `save` (`boolean`, optional, default `true`): Persist discovered resources into `~/.zeroside/ledger.db`.

### 2. `zeroside_status`
Inspect current ledger counts (active/ended/crashed/cleaned sessions, exact SQL resource counts for `active_unreachable`/`quarantined`/`promoted`/`cleaned`/`ignored`), trash usage, and `zeroside daemon` status.

- **Parameters**:
  - `include_resources` (`boolean`, optional): Include active unreachable resource records in the response.

### 3. `zeroside_clean`
Preview or execute policy-safe `SoftTrash` cleanup. **Dry-run is the default** (`apply: false`).

- **Parameters**:
  - `apply` (`boolean`, optional, default `false`): When `false`, returns a dry-run preview without modifying anything. When `true`, executes cleanup strictly in `SoftTrash` mode.
  - `include_review` (`boolean`, optional, default `false`): Include `PromptReview` candidates (such as VMs, simulators, `brew`/`brew-cask`/`curl-sh` items, clean merged worktrees, and merged `agent/*` branches) while keeping `SoftTrash` and all safety gates active.
  - `providers` (`string[]`, optional): Restrict cleanup to specific providers.
  - `session_id` (`string`, optional): Restrict cleanup to resources owned by a specific session.
  - `resource_id` (`string`, optional): Target a specific resource by ID, prefix, or target key.
  - `repo` (`string`, optional): Scope fresh scan and `.zeroside.toml` resolution to a repository.
  - `no_rescan` (`boolean`, optional, default `false`): Clean from existing ledger state without running a fresh scan first.
- **Hard constraint**: `force` is intentionally omitted from the MCP schema; passing `"force": true` is rejected with JSON-RPC `-32602`.

### 4. `zeroside_promote`
Permanently pin one or more tracked resources so they are immune to garbage collection, and graduate binaries installed inside an ephemeral session prefix (`~/.zeroside/sessions/<sid>/prefix/...`) to `~/.local/bin` via symlinks with collision protection.

- **Parameters**:
  - `targets` (`string[]`, required, non-empty): Resource IDs, ID prefixes/suffixes, or target keys (e.g. `["npm-global:tsx"]`).

### 5. `zeroside_receipts`
List recent cleanup and promotion receipts (useful for finding `receipt_id` values for `zeroside_undo`).

- **Parameters**:
  - `limit` (`integer`, optional, default `20`): Maximum number of recent receipts to return.

### 6. `zeroside_undo`
Restore a soft-trashed file/directory, re-insert a reverted Shell RC hunk, remove graduated symlinks and unpin a `Promote` receipt, or display `git bundle` recovery instructions for a removed worktree.

- **Parameters**:
  - `receipt_id` (`string`, required): Full or prefix receipt ID from `zeroside_clean` or `zeroside_receipts`.

---

## 3. CLI Equivalents

| Operation | MCP Tool | CLI Equivalent |
| :--- | :--- | :--- |
| Host diagnostics | — | `zeroside doctor [--json]` |
| Scan host / repo | `zeroside_scan` | `zeroside scan [--repo <PATH>] [--workspace <PATH>...] [--provider <NAME>] [--local-only] [--no-save]` |
| Inspect status | `zeroside_status` | `zeroside doctor` / `zeroside daemon status` / `zeroside trash list` |
| Dry-run / soft-trash clean | `zeroside_clean` | `zeroside clean [--apply --yes] [--include-review] [--provider <NAME>] [--session <ID>] [--id <ID>] [--repo <PATH>] [--no-rescan]` |
| Promote & graduate binaries | `zeroside_promote` | `zeroside promote <TARGETS>...` |
| Ignore / unignore resources | — | `zeroside ignore <TARGETS>...` / `zeroside unignore <TARGETS>...` |
| View receipts | `zeroside_receipts` | `zeroside receipts [--limit <N>]` |
| Undo receipt | `zeroside_undo` | `zeroside undo <RECEIPT_ID>` |
| Interactive TUI | — | `zeroside ui [--repo <PATH>] [--workspace <PATH>...] [--provider <NAME>] [--local-only] [--no-rescan]` |
| Isolated session wrap | — | `zeroside wrap [--agent <NAME>] [--no-ephemeral-prefix] [--no-cgroup] -- <CMD...>` |
| Background daemon | — | `zeroside daemon [run \| start \| stop \| status]` |
| OS service (`launchd`/`systemd`) | — | `zeroside daemon <install [--print \| --service-dir <DIR>] \| uninstall [--service-dir <DIR>] \| service-status [--service-dir <DIR>]>` |
| Trash TTL management | — | `zeroside trash list` / `zeroside trash prune [--ttl-days <N>] [--dry-run]` |
| Agent lifecycle hooks | — | `zeroside init [--check \| --uninstall] [--agent <NAME>]` / `zeroside hook <AGENT> <EVENT>` |

Notes on `wrap`, `hook`, and `daemon`:
- `zeroside wrap` isolates installs into per-session prefixes (`NPM_CONFIG_PREFIX`, `PNPM_HOME`, `BUN_INSTALL`, `CARGO_INSTALL_ROOT`, `UV_TOOL_DIR`, `UV_TOOL_BIN_DIR`, `PIPX_HOME`, `PIPX_BIN_DIR`, `GOBIN`, `XDG_BIN_HOME`), forwards `SIGINT`/`SIGTERM` cleanly to the wrapped child, and on Linux when `systemd-run --user --scope` is available, launches the command inside a `zeroside-<session_id>.scope` cgroup v2 scope (disable with `--no-cgroup`).
- `zeroside hook` is strictly non-blocking (errors warn to `stderr` and exit `0` with `{}`, or `{"permission":"allow"}` for Cursor `beforeShellExecution`).
- `zeroside daemon` watches active session PIDs (`kqueue` `EVFILT_PROC` on macOS, `pidfd` with polling fallback on Linux) with `root_pid_start_time` reuse guards, optionally listens to Docker Engine events, links session `repo_root` worktrees for `process`/`docker` safety without walking whole repos for `temp`, performs grace-period policy-safe `SoftTrash` GC (`AutoClean` / `SoftTrash` only), and periodically prunes expired trash, incomplete staging dirs, stale snapshots, and old ledger history (`ledger_retention_days`).

---

## 4. Recommended Safe Workflow

Follow this order whenever cleaning up after an agent run:

1. **Check & Inspect (`zeroside_scan` / `zeroside_status` / `zeroside doctor`)**:
   Run `zeroside_scan` (with `repo` when working inside a project) to reconcile dead/stale sessions and classify candidates.
2. **Dry-run preview (`zeroside_clean` with `apply: false`)**:
   Review what `PolicyEngine` classifies as `AutoClean`, `SoftTrash`, `PromptReview`, or `ReportOnly`.
3. **Keep or suppress wanted items (`zeroside_promote` / `zeroside ignore`)**:
   Before cleaning, promote any one-off package or session binary the user wants to keep permanently (pinned in SQLite and symlinked into `~/.local/bin`), or use `zeroside ignore` for items that should be excluded from future scans without pinning.
4. **Apply safe cleanup (`zeroside_clean` with `apply: true`)**:
   Execute `SoftTrash` cleanup. Only enable `include_review: true` or pass a specific `resource_id` after confirming the target is safe to stop or remove.
5. **Recover if needed (`zeroside_receipts` → `zeroside_undo`)**:
   Check receipt IDs and undo any unintended removal immediately.

---

## 5. Repo-Level `.zeroside.toml` Overrides

Projects can commit a `.zeroside.toml` at the git repository root (or working directory) to customize project behavior on top of `~/.zeroside/config.toml`:

```toml
session_grace_secs = 60
session_ttl_secs = 14400
trash_ttl_days = 7
ledger_retention_days = 30
ephemeral_prefix = true

pinned_targets = ["npm-global:typescript"]
temp_patterns = ["*.agent-cache"]
watchlist_paths = []
shell_rc_files = []
```

Merge and security semantics:
- **Scalar fields** (`session_grace_secs`, `session_ttl_secs`, `trash_ttl_days`, `ledger_retention_days`, `ephemeral_prefix`) replace the base value when specified.
- **List fields** (`pinned_targets`, `temp_patterns`, `watchlist_paths`, `shell_rc_files`) append new entries and deduplicate, preserving host-level safety pins.
- **Security invariant**: `.zeroside.toml` can **never** override `state_dir` (any `state_dir` key in a repo config is ignored).

---

## 6. Strict Safety Rules for Agents

1. **Never bypass `PolicyEngine` or `Git Safety Gate`**:
   Do not attempt to pass `force: true` to `zeroside_clean` (it is rejected with `-32602`) and never run `zeroside clean --force` autonomously on dirty, unpushed/unmerged, or locked git worktrees or unmerged `agent/*` branches.
2. **Respect protected worktrees & linked processes**:
   Dirty, unpushed/unmerged, or locked worktrees—and any processes or containers running inside them—are elevated to `RiskLevel::High` (`ReportOnly`/`PromptReview`). Report them to the user or recover commits from the trash `git bundle` rather than forcing deletion.
3. **Always dry-run before applying**:
   Run `zeroside_clean` with `apply: false` first and verify targets before calling with `apply: true`.
4. **Never overwrite colliding `~/.local/bin` binaries**:
   `zeroside_promote` reports collisions without overwriting pre-existing user binaries; surface collision warnings to the user rather than deleting existing files.
5. **Isolate tests and avoid polluting host configs**:
   When running CLI checks or daemon service tests, always pass an isolated `--state-dir` (and `--service-dir` for `daemon install|uninstall`) or `--no-save`, and never modify `~/.claude`, `~/.codex`, `~/.cursor`, `~/.config/opencode`, `~/.zeroside`, `~/Library/LaunchAgents`, or `~/.config/systemd/user` without explicit user intent.
6. **Never manually delete `~/.zeroside/` internals**:
   Use `zeroside trash prune` / `zeroside_undo` instead of `rm -rf` on `~/.zeroside/trash` or `~/.zeroside/ledger.db` so receipts, staging manifests, and rollback metadata stay consistent.
