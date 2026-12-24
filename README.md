# zeroside

**Host-native garbage collector for AI coding agents.**

AI coding agents (Claude Code, Codex CLI, Cursor, OpenCode, etc.) routinely leave behind host-level side effects after a task finishes or a session crashes: lingering background servers, VMs/containers/simulators, one-off global dependencies, stale `git worktree` checkouts, and temporary scratch files. `zeroside` tracks and safely reclaims these side effects without breaking your host environment.

---

## Core Positioning

`zeroside` focuses strictly on three side-effect domains:

1. **R1 — VMs, Containers/Simulators & Long-Running Orphan Processes**
   Reclaims CPU and RAM from zombie MCP servers, headless browsers, leaked dev servers, containers/volumes/networks, iOS Simulators / Android Emulators, and local VMs (`limactl`, `colima`, `orbctl`/`orb`) left behind after sessions end or crash.
2. **R2 — Ephemeral One-Off Dependencies**
   Tracks and removes one-off project dependencies across multiple install channels (`curl | sh` scripts + Shell RC edits, Homebrew formulae & casks, `npm -g`, `pnpm -g`, `bun -g`, `uv tool`, `pipx`, `cargo install`, `go install`), with per-session ephemeral prefix isolation, reverse-dependency protection, permanent `promote` (with `~/.local/bin` binary graduation), `ignore`/`unignore` suppression, and `undo` recovery.
3. **R3 — Git Worktrees & Temporary Files**
   Cleans up leftover `git worktree` checkouts, orphaned `agent/*` local branches, and stale `.git/worktrees` metadata, and removes untracked workspace/session temporary files and directories—while protecting dirty/unpushed/locked worktrees, unmerged branches, git-tracked files, and non-temporary files.

---

## Installation & Build

### Option 1: Prebuilt Release Binary (`scripts/install.sh`)

Install the latest tagged release for macOS (`aarch64-apple-darwin`, `x86_64-apple-darwin`) or Linux (`x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`) with automatic SHA256 verification against `SHA256SUMS.txt`:

```bash
curl -fsSL https://raw.githubusercontent.com/zeroside-dev/zeroside/main/scripts/install.sh | sh
```

Supported environment variables and flags on [`scripts/install.sh`](scripts/install.sh):
- `ZEROSIDE_VERSION` / `--version <VER>` — Release version or tag to install (default: `latest`)
- `ZEROSIDE_INSTALL_DIR` / `--install-dir <DIR>` — Destination binary directory (default: `$HOME/.local/bin`)
- `ZEROSIDE_REPO` / `--repo <OWNER/REPO>` — GitHub repository slug (default: `zeroside-dev/zeroside`)
- `-h`, `--help` — Print usage instructions

### Option 2: Build from Source

Requirements:
- Rust toolchain (`edition = "2024"`, `rust-version = "1.95"` in `Cargo.toml`)
- `git` available on `PATH`

From the repository root:

```bash
# Build the release binary
cargo build --release

# Or install `zeroside` onto your PATH (~/.cargo/bin)
cargo install --path crates/zeroside-cli

# Verify installation and inspect available commands
zeroside --help
```

You can also run directly from source without installing:

```bash
cargo run --bin zeroside -- --help
```

---

## Quickstart & Daily Usage

### 1. Zero-Setup Scan, Diagnostics & Safe Preview

Start by checking host health (`doctor`) or scanning your host (read-only, persists discoveries to the SQLite ledger unless `--no-save` is passed):

```bash
# Run read-only diagnostics on ledger integrity, trash, hooks, daemon, service, and external tools
zeroside doctor
zeroside doctor --json

# Scan host processes, VMs, containers/networks, simulators, stale worktrees, temp files, and caches
zeroside scan

# Scope scan to a specific repository (disables global workspace/cache roots and merges .zeroside.toml)
zeroside scan --repo /path/to/repo

# Scan local processes and current repo only
zeroside scan --local-only

# Machine-readable JSON output
zeroside scan --json
```

Preview what `zeroside clean` would do (**dry-run is the default**):

```bash
zeroside clean
```

Open the interactive multi-select TUI wizard to inspect, clean, promote, ignore, or undo items across all providers:

```bash
zeroside ui
# Or immediately open from the last scan without rescanning:
zeroside ui --no-rescan
# Or launch interactive mode via clean:
zeroside clean -i
```

#### Interactive TUI Keybindings (`zeroside ui`)

| Key(s) | Action |
| :--- | :--- |
| `↑` / `↓` or `j` / `k` | Move cursor |
| `Space` | Toggle item selection and advance cursor |
| `a` | Toggle all items in the current filter tab |
| `s` | Select safe (`AutoClean` / `SoftTrash`) items in the current view |
| `n` | Clear all selections |
| `Tab` / `→` / `l`, `BackTab` / `←` / `h`, `1`–`9` | Switch provider filter tab (horizontally scrollable window) |
| `g` | Toggle list grouping between `Flat` and `Session / Worktree` |
| `c` or `Enter` | Review and batch-clean selected (or focused) items (`y`/`Enter` safe `SoftTrash`, `f` force, `b`/`n`/`Esc` back) |
| `p` | Review and batch-promote selected (or focused) items permanently (with `~/.local/bin` binary graduation) |
| `i` | Ignore selected (or focused) items in the ledger (excluded from future scans & GC) |
| `u` | Undo the most recent undoable receipt (or display `git clone` bundle instructions) |
| `r` | Quietly rescan the host in-place |
| `?` | Open help and full-detail resource inspector overlay (including JSON `rollback_recipe`) |
| `q`, `Esc`, or `Ctrl-C` | Exit TUI and print a copyable closing summary |

---

### 2. R1 — VMs, Containers, Simulators & Orphan Processes

`zeroside` detects and cleans R1 resources via four built-in native providers:

- **`process`**: Detects processes tagged with `ZEROSIDE_SESSION_ID` whose session ended/crashed, Linux processes inside `zeroside-<session_id>.scope` cgroups v2 (`/proc/<pid>/cgroup`), processes whose CWD is inside a stale/deleted worktree, and heuristic orphan PID-1 MCP servers, headless browsers, or dev servers with listening ports. Processes running inside dirty/unpushed/locked `protected_worktrees` are elevated to `RiskLevel::High` so they are never auto-killed. Explicitly excludes editors and terminal emulators (`code`, `cursor`, `zed`, `vim`, `nvim`, `emacs`, `tmux`, `ssh`, `sshd`, `wezterm`, `kitty`, `alacritty`, `ghostty`) from dev-server heuristics. Uses graceful `SIGTERM` → grace poll → `SIGKILL` with process `start_time` PID-reuse guards, while protecting `pid <= 1`, ancestor PIDs, active sessions, and `ZEROSIDE_INTERNAL=1` probes.
- **`vm`**: Probes running local VMs via `limactl list --json`, `colima list --json`, and `orbctl list -f json` (falling back to `orb`) with bounded `5s` probe / `30s` stop timeouts and stops selected instances via `limactl stop` / `colima stop` / `orbctl stop` (`VmStop`).
- **`docker`**: Connects to Docker/OrbStack/Colima/Podman (honoring explicit `DOCKER_HOST` when set) with bounded `10s` list / `30s` cleanup timeouts to find session-labeled containers (`com.zeroside.session`), Compose containers anchored in stale or missing `com.docker.compose.project.working_dir` directories (recording `compose_working_dir` for `--repo` filtering and elevating containers inside `protected_worktrees` to `RiskLevel::High`), exited/dead containers, dangling anonymous/named volumes, and dangling or session-labeled Docker networks (`ResourceKind::Network`, excluding built-in `bridge`, `host`, `none`, `ingress`, `docker_gwbridge`).
- **`simulator`**: Probes booted macOS iOS Simulators (`xcrun simctl`) and running Android Emulators / idle `adb fork-server` processes (`adb`) with bounded `5s` probe / `30s` cleanup timeouts.

Daily commands:

```bash
# Scan only processes or VMs
zeroside scan --provider process
zeroside scan --provider vm

# Clean policy-safe AutoClean / SoftTrash items
zeroside clean --apply --yes

# Include PromptReview items (such as running VMs or simulators) in non-interactive cleanup
zeroside clean --apply --yes --include-review

# Wrap an ad-hoc agent run so all descendant processes are tagged with ZEROSIDE_SESSION_ID
zeroside wrap --agent claude-code -- claude
```

#### `zeroside wrap` & Linux Cgroups v2 Isolation

`zeroside wrap` tags child processes with `ZEROSIDE_SESSION_ID`, sets `TMPDIR` and ephemeral prefixes (unless `--no-ephemeral-prefix` is passed), records `root_pid_start_time` for PID-reuse-safe reconciliation, forwards `SIGINT`/`SIGTERM` cleanly to the wrapped child process so Ctrl-C never orphans the session root, and on Linux automatically wraps the wrapped command inside `systemd-run --user --scope --quiet --unit zeroside-<session_id> -- <cmd>` when a systemd user scope bus is available:

- Processes spawned inside the scope remain attributable via `/proc/<pid>/cgroup` even if they strip environment variables (`clearenv()`).
- On macOS or headless/non-systemd Linux containers, `zeroside wrap` seamlessly falls back to direct child execution.
- Pass `--no-cgroup` to opt out of `systemd-run` on Linux.

#### Background Daemon & System Service (`zeroside daemon`)

For automated monitoring of active sessions, PID exits, Docker events, and periodic garbage collection:

```bash
# Run in the foreground (default when no subcommand is given)
zeroside daemon
zeroside daemon run --poll-interval-ms 2000

# Start (detached via setsid), inspect, or stop a background daemon
zeroside daemon start
zeroside daemon status --json
zeroside daemon stop

# Install, inspect, or uninstall a user-level OS service (macOS launchd / Linux systemd --user)
zeroside daemon install --print
zeroside daemon install
zeroside daemon service-status
zeroside daemon uninstall

# Write or inspect the unit file in a custom directory without calling launchctl/systemctl
zeroside daemon install --service-dir /tmp/test-services
zeroside daemon service-status --service-dir /tmp/test-services
zeroside daemon uninstall --service-dir /tmp/test-services
```

`zeroside daemon` behavior:
- **Single-instance lock & hardened IPC**: Acquires an exclusive non-blocking `flock` lock on `<state_dir>/run/zerosided.pid`, logs to `<state_dir>/run/zerosided.log`, detaches with `setsid()` on `daemon start`, sets `0600` permissions on `<state_dir>/run/zerosided.sock` (validating platform `sun_path` length limits), and enforces a `30s` idle read timeout and bounded concurrency (`32` connections) for NDJSON IPC (`ping`, `status`, `reconcile_now`, `shutdown`).
- **OS-native PID monitoring & reuse protection**: Watches active session `root_pid`s using `kqueue` (`EVFILT_PROC` / `NOTE_EXIT`) on macOS and `pidfd_open` (with transparent polling fallback) on Linux, verifying `root_pid_start_time` against OS process start times alongside `session_ttl_secs` expiration for PID-less hook sessions.
- **Docker Engine events**: Best-effort subscription to Docker `die`/`destroy` container and volume events via `bollard` (disable with `--no-docker-events`).
- **Policy-safe GC, worktree linking & retention pruning**: Reconciles exited sessions after `session_grace_secs`, runs `WorktreeProvider` per distinct session `repo_root` solely to feed `stale_worktrees` and `protected_worktrees` into `process`/`docker` scans (without walking whole repos for `temp`), cleans only `AutoClean`/`SoftTrash` candidates strictly in `SoftTrash` mode (never `PromptReview`, `ReportOnly`, or `Force`), and periodically prunes expired trash (`trash_ttl_days`), incomplete trash staging dirs, stale hook snapshots, and aged ledger history (`ledger_retention_days`).
- **OS service management**: `daemon install` renders and registers `~/Library/LaunchAgents/dev.zeroside.daemon.plist` via `launchctl` on macOS and `~/.config/systemd/user/zerosided.service` via `systemctl --user` on Linux (or prints/writes to `--service-dir` cleanly for inspection or packaging).

#### Cooperative Agent MCP Server (`zeroside mcp`) & `SKILL.md`

AI coding agents can inspect and clean up their own side effects safely via the built-in stdio JSON-RPC 2.0 MCP server (`zeroside mcp`), paired with [`SKILL.md`](SKILL.md):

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

`zeroside mcp` implements `initialize`, `notifications/initialized`, `ping`, `tools/list`, and `tools/call`, exposing 6 tools:
- `zeroside_scan` — Reconcile stale sessions, scan host or `repo` (applying `.zeroside.toml`), and optionally persist to SQLite.
- `zeroside_status` — Report session counts, exact SQL resource state counts (`active_unreachable`, `quarantined`, `promoted`, `cleaned`, `ignored`), trash entry count/bytes, and daemon status.
- `zeroside_clean` — Dry-run (`apply: false` default) or `SoftTrash` cleanup (`apply: true`) enforcing `PolicyEngine` and `Git Safety Gate`; `force` is excluded from the schema and passing `"force": true` is rejected with JSON-RPC `-32602`.
- `zeroside_promote` — Pin resources in SQLite and graduate ephemeral-prefix binaries to `~/.local/bin` with collision protection.
- `zeroside_receipts` — List recent cleanup and promotion receipts.
- `zeroside_undo` — Restore quarantined files, re-insert reverted RC hunks, unpromote graduated symlinks, or show `git bundle` recovery instructions.

See [`SKILL.md`](SKILL.md) for the complete agent skill guide and safety rules.

---

### 3. R2 — Ephemeral One-Off Dependencies

One-off dependencies are tracked at execution time (Level 1) via **agent lifecycle hooks** (`init` + `hook`) or **session wrapping** (`wrap`).

#### Setup via Agent Hooks (`init` / `hook`)

`zeroside init` detects installed coding agents and idempotently merges or uninstalls non-blocking hooks in their configuration files (creating a `.bak` backup and writing atomically while preserving symlink targets):

- **Claude Code** (`~/.claude/settings.json`)
- **Codex CLI** (`~/.codex/hooks.json` — requires trusting/enabling hooks via `/hooks` inside Codex CLI; use `zeroside wrap --agent codex -- codex` for ephemeral prefix isolation)
- **Cursor** (`~/.cursor/hooks.json` — `beforeShellExecution` returns `{"permission":"allow"}`)
- **OpenCode** (`~/.config/opencode/plugins/zeroside.ts` plugin; automatically cleans legacy top-level `"hooks"` from `~/.config/opencode/opencode.json`)

```bash
# Check agent detection and hook configuration completeness/binary health without modifying files
zeroside init --check

# Install hooks for all detected agents
zeroside init

# Or target a specific agent
zeroside init --agent claude-code

# Remove zeroside hooks cleanly while preserving existing user settings and hooks
zeroside init --uninstall
```

During a hooked session (strictly **non-blocking**—hook errors warn to `stderr` and still exit `0` with `{}` or `{"permission":"allow"}` for Cursor `beforeShellExecution`):
- `SessionStart`: Safely detects the parent-agent PID (`agent_pid`/`pid`/`parent_pid` payload, `ZEROSIDE_AGENT_PID`, or up to 8 ancestor hops via `sysinfo` skipping transient shells/wrappers—returning `None` rather than a shell PID when none matches), persists `root_pid_start_time`, registers the active session root in the ledger, and writes `ZEROSIDE_SESSION_ID`, `TMPDIR`, and ephemeral prefix variables to `$CLAUDE_ENV_FILE` (when provided). `prefix_dir` is recorded only when ephemeral env vars are actually injected into the session (`$CLAUDE_ENV_FILE` or running inside `zeroside wrap`), keeping `prefix_dir: None` otherwise so global package snapshotters inspect the real host root.
- `PreToolUse`: Runs `zeroside-ast` (`brush-parser`) on the shell command. Read-only commands take a fast path (`{}`, or `{"permission":"allow"}` for Cursor `beforeShellExecution`); matching install/script/container/worktree/VM/simulator operations capture a baseline snapshot. If `SessionStart` did not run beforehand, lazy `PreToolUse` creates `sessions/<id>/tmp` only (`prefix_dir: None`) so package snapshotters continue inspecting the real host root.
- `PostToolUse`: Captures a post-execution snapshot, computes the diff, downgrades confidence if concurrent sessions are active, and stores discovered side effects in the ledger so `zeroside scan` and `zeroside clean` surface them.
- `Stop` / `SessionEnd`: Marks the session root as ended.

Hook sessions where no parent agent PID could be captured (`root_pid: None`) expire automatically into `Crashed` once `last_seen_at` exceeds `session_ttl_secs` (default `14400` seconds / 4 hours).

#### Ephemeral Prefix Isolation (`zeroside wrap` & `CLAUDE_ENV_FILE`)

Running an agent through `zeroside wrap` (or `SessionStart` with `$CLAUDE_ENV_FILE`) creates an isolated session directory (`~/.zeroside/sessions/<session_id>/`) with `TMPDIR` and per-session ephemeral prefixes (unless `--no-ephemeral-prefix` or `ephemeral_prefix = false` is configured):

- `NPM_CONFIG_PREFIX=<prefix>/npm`
- `PNPM_HOME=<prefix>/pnpm`
- `BUN_INSTALL=<prefix>/bun`
- `CARGO_INSTALL_ROOT=<prefix>/cargo`
- `UV_TOOL_DIR=<prefix>/uv/tools` and `UV_TOOL_BIN_DIR=<prefix>/bin`
- `PIPX_HOME=<prefix>/pipx` and `PIPX_BIN_DIR=<prefix>/bin`
- `GOBIN=<prefix>/bin` and `XDG_BIN_HOME=<prefix>/bin`
- Prepends `<prefix>/npm/bin`, `<prefix>/cargo/bin`, `<prefix>/pnpm`, `<prefix>/bun/bin`, and `<prefix>/bin` to `PATH`

Pre-existing host packages outside the session prefix remain untouched.

#### All 17 Built-in Resource Providers

In addition to the 6 core native providers (`process`, `vm`, `docker`, `simulator`, `worktree`, `temp`) and the oversized agent-cache provider (`cache`, >= 100 MB under `~/.npm/_npx`, Playwright/Puppeteer browsers, `uv/archive-v0`), `zeroside` embeds **10 declarative TOML specs** under `providers/*.toml` (`curl-sh` + 9 package-manager providers):

| Provider | Trigger Commands | How Tracking & Cleanup Work |
| :--- | :--- | :--- |
| **`curl-sh`** | `curl \| sh`, `wget \| bash`, `sh <(curl ...)`, `make install`, direct `*install*.sh` scripts | Snapshots watchlist directories (`~/.local/bin`, `/usr/local/bin`, `/opt/homebrew/bin`, `$XDG_BIN_HOME`) and Shell RC files (`~/.zshrc`, `~/.bashrc`, `~/.zprofile`, `~/.bash_profile`, `~/.profile`, `~/.config/fish/config.fish`). Diffs detect new files/symlinks (`FsEntry`) and newly appended contiguous RC blocks (`RcHunk`). Cleanup quarantines files and atomically reverts only the added RC lines (`RevertHunk`), aborting safely if the user edited those lines. |
| **`brew`** | `brew install`, `brew tap`, `brew reinstall` | Snapshots `brew leaves` before/after. Uninstalls via `brew uninstall <target>` after checking `brew uses --installed <target>` so shared/required dependencies are protected (unless `--force`). |
| **`brew-cask`** | `brew install --cask`, `brew reinstall --cask` | Snapshots `brew list --cask` before/after (routed distinctly by `zeroside-ast` so formula installs don't probe casks) and uninstalls via `brew uninstall --cask <target>`. |
| **`npm-global`** | `npm install -g`, `npm i -g`, `npm install --global` | Snapshots `npm list -g --depth=0 --json` (scoped to `NPM_CONFIG_PREFIX` when wrapped) and uninstalls via `npm uninstall -g <target>`. |
| **`pnpm-global`** | `pnpm add -g`, `pnpm install -g`, `pnpm add --global`, `pnpm i -g` | Snapshots `pnpm list -g --depth=0 --json` (scoped to `PNPM_HOME` when wrapped) and uninstalls via `pnpm remove -g <target>`. |
| **`bun-global`** | `bun add -g`, `bun install -g`, `bun add --global`, `bun i -g` | Snapshots `bun pm ls -g` (scoped to `BUN_INSTALL` when wrapped) and uninstalls via `bun remove -g <target>`. |
| **`uv-tool`** | `uv tool install` | Snapshots `uv tool list` (scoped to `UV_TOOL_DIR` / `UV_TOOL_BIN_DIR` when wrapped) and uninstalls via `uv tool uninstall <target>`. |
| **`pipx`** | `pipx install` | Snapshots `pipx list --short` (scoped to `PIPX_HOME` / `PIPX_BIN_DIR` when wrapped) and uninstalls via `pipx uninstall <target>`. |
| **`cargo-install`** | `cargo install` | Snapshots `cargo install --list` (scoped to `CARGO_INSTALL_ROOT` when wrapped) and uninstalls via `cargo uninstall <target>`. |
| **`go-install`** | `go install` | Snapshots `$GOBIN` (falling back to `go env GOBIN` / `$(go env GOPATH)/bin`) and removes the installed binary on cleanup (rejecting `/` or `..` path traversal). |

You can also add custom TOML providers or override built-in ones in `~/.zeroside/providers/*.toml`.

#### Promoting, Ignoring & Undoing Resources

If you decide to keep a package, binary, or session prefix permanently—or suppress a resource from future scans without pinning it:

```bash
# Pin in SQLite and graduate ephemeral-prefix binaries to ~/.local/bin
zeroside promote jq
zeroside promote a1b2c3d4

# Suppress a resource from future scan/clean without creating a receipt or graduating binaries
zeroside ignore <target_or_id>
zeroside unignore <target_or_id>
```

When promoting an ephemeral-prefix package or `session_prefix`:
- `zeroside promote` pins the resource in SQLite and discovers verified executable binaries inside the session prefix (using package metadata such as `package.json` `bin` or `.crates2.json` first, then exact name match, then conservative single-binary or `session_prefix` fallback).
- Each executable is symlinked into `~/.local/bin/<bin>` with `symlink_metadata` collision protection: already-linked targets are idempotent, while any pre-existing file, directory, or conflicting symlink at `~/.local/bin/<bin>` is never overwritten and is reported as a collision warning.
- A `Promote` receipt is recorded in SQLite so `zeroside undo <receipt_id>` can cleanly remove only the graduated symlinks still pointing to the prefix and unpin the resource.

To inspect or undo quarantined/promoted receipts:

```bash
# Find recent receipt IDs
zeroside receipts

# Restore quarantined path, re-insert RC hunk, unpromote symlinks, or show git bundle recovery
zeroside undo <receipt_id>
```

#### Managing Trash TTL (`zeroside trash`)

Quarantined payloads in `~/.zeroside/trash/` use crash-safe staged writes (`manifest.json` written atomically before moving the payload, `EXDEV` cross-filesystem support preserving permissions, and receipt ID path-traversal validation) and expire after `trash_ttl_days` (default `7`):

```bash
# List quarantined entries, ages, sizes, and expiry status
zeroside trash list

# Preview expired entries that would be removed
zeroside trash prune --dry-run

# Prune expired entries (or override TTL)
zeroside trash prune
zeroside trash prune --ttl-days 0
```

`zeroside clean --apply --yes` and `zeroside daemon` also automatically prune expired trash entries in the background (best-effort, never aborting cleanup).

---

### 4. R3 — Git Worktrees & Temporary Files

#### Git Worktree & Branch Cleanup (`worktree`)

- Discovers secondary worktrees in the current/specified repository (`--repo`), sibling workspace repos (`--workspace`), global agent worktree graveyards (`~/.codex/worktrees`, `~/.claude/worktrees`, etc.), and orphaned `agent/*` local branches (`ResourceKind::GitBranch`) not checked out in any worktree.
- **Git Safety Gate**: Before removing any worktree or branch, `zeroside` inspects `git status --porcelain=v2 -b`, unmerged local commits (including branches with **no upstream configured** via `git rev-list`), and `locked` worktree status. Dirty, unpushed/unmerged, or locked worktrees (and unmerged `agent/*` branches) are assigned `RiskLevel::High` and **refused** during normal cleanup unless `--force` is explicitly provided. Safe branch cleanup uses `git branch -d` (`-D` only in `Force` mode).
- **Metadata & Backup**: Terminates linked processes whose CWD is inside the target worktree, creates a `git bundle` backup in `~/.zeroside/trash/<receipt_id>/backup.bundle` before removal, runs `git worktree remove`, and prunes stale `.git/worktrees/<name>` metadata (`git worktree prune`) for missing/prunable worktrees.
- Running `zeroside undo <receipt_id>` on a removed worktree prints the preserved `git bundle` path and `git clone` command to recover its commits.

#### Temporary Files & Directories (`temp`)

- Scans `--repo` (or the git repository root) for **untracked** files and directories matching configured `temp_patterns` (`.tmp`, `tmp`, `.agent-tmp`, `.claude-tmp`, `.codex-tmp`, `.zeroside-tmp`, `*.tmp`, `*.temp`, `*.agent.tmp`, `*.zeroside.tmp`, `*.heapsnapshot`, `*.cpuprofile`), plus global agent temporary directories (`~/.codex/.tmp`, `~/.claude/.tmp`, `~/.cursor/.tmp`, `~/.opencode/.tmp`, `~/.t3/.tmp`) when global roots are enabled.
- Protects git-tracked files (even if named `*.tmp` or inside `tmp/`), untracked non-temporary user files, symlinks, and VCS/build/dependency directories (`.git/`, `target/`, `node_modules/`, `.venv/`, `.gradle/`, `build/`, `Pods/`, `DerivedData/`, `.next/`, `dist/`, etc.).
- Also cleans ended sessions' `tmp/` directories and unpromoted `prefix/` directories under `~/.zeroside/sessions/`.
- In `SoftTrash` mode, temporary artifacts are moved into `~/.zeroside/trash/` and can be restored with `zeroside undo`.

```bash
# Scan and clean worktrees + temp files for a specific repository
zeroside scan --repo /path/to/repo
zeroside clean --repo /path/to/repo --apply --yes --include-review
```

---

## Safety Model & Policy Matrix

### `Confidence × RiskLevel` Policy Matrix

`PolicyEngine` evaluates every resource using its attribution `Confidence` and `RiskLevel`:

| Confidence \ RiskLevel | `Low` | `Medium` | `High` |
| :--- | :--- | :--- | :--- |
| **`Exact`** (env cookie, cgroup, ephemeral prefix) | `AutoClean` | `SoftTrash` | `PromptReview` |
| **`High`** (hook diff, stale worktree, untracked temp) | `AutoClean` | `PromptReview` | `PromptReview` |
| **`Medium`** (concurrent session window) | `PromptReview` | `PromptReview` | `ReportOnly` |
| **`Heuristic`** (untagged PID-1, running VM/sim) | `PromptReview` | `PromptReview` | `ReportOnly` |

### `zeroside clean` Execution Modes

- **Default (no `--apply`)**: Dry-run preview only; no files, processes, VMs, containers, or packages are modified.
- **`--apply --yes`**: Cleans `AutoClean` and `SoftTrash` candidates using non-destructive `SoftTrash` mode (files/RC hunks quarantined to `~/.zeroside/trash/`, worktrees backed up to `git bundle`, Git Safety Gate and `brew uses` checks enforced). Skips `PromptReview` and `ReportOnly`.
- **`--apply --yes --include-review`**: Also includes `PromptReview` candidates (VMs, simulators, `brew`/`brew-cask`/`curl-sh` items, clean merged worktrees, merged `agent/*` branches) while keeping `SoftTrash` mode and all non-destructive safety guards active.
- **`--apply --yes --force`**: Includes `ReportOnly` items and executes in `Force` mode, bypassing non-destructive guards (Git Safety Gate, `brew uses`, and permanent deletion without trash quarantine). Use with caution.
- **`--id <ID>`**: Targets a single resource (including `PromptReview` items) in `SoftTrash` mode unless `--force` is passed.
- **`-i` / `--interactive` (or `zeroside ui`)**: Opens the interactive TUI to review, clean, `promote`, `ignore`, or `undo` selected items.

### State Directory, Quarantine & Configuration

By default, `zeroside` stores state in `~/.zeroside/`:
- `ledger.db` — SQLite WAL ledger (`PRAGMA user_version = 2`, `BEGIN IMMEDIATE` write transactions, `gc_roots` with `root_pid_start_time`, `resources`, `ownership_edges`, `cleanup_receipts`)
- `trash/` — Crash-safe quarantine payloads, RC hunk manifests, and `git bundle` backups (default `trash_ttl_days = 7`)
- `sessions/` — Per-session `tmp/` and ephemeral `prefix/` directories
- `snapshots/` — Transient Pre/Post hook snapshot files (pruned after `max(session_ttl_secs, 3600)`)
- `providers/` — Custom user `*.toml` declarative provider specs
- `run/` — Daemon runtime files (`zerosided.pid`, `0600` `zerosided.sock`, `zerosided.log`)
- `config.toml` — Host configuration overrides:
  - `session_grace_secs` (default `60`)
  - `session_ttl_secs` (default `14400`)
  - `trash_ttl_days` (default `7`)
  - `ledger_retention_days` (default `30`, governs `prune_history` retention of historical receipts, cleaned resources, and ended roots)
  - `ephemeral_prefix` (default `true`)
  - `pinned_targets`, `temp_patterns`, `watchlist_paths`, `shell_rc_files`

State directory precedence:

```text
--state-dir <PATH>  >  ZEROSIDE_STATE_DIR  >  $HOME/.zeroside
```

(`--db` and `--trash-dir` can also override the SQLite ledger and trash directory paths directly.)

#### Repo-Level `.zeroside.toml` Overrides

Commands operating on a project directory (`scan`, `clean`, `ui`, `wrap`, `hook`, `daemon`, `trash`, `promote`, and `zeroside_scan` / `zeroside_clean` in `mcp`) automatically discover `.zeroside.toml` at the git repository root (or working directory) and merge it over the host `config.toml`:
- **Scalar fields** (`session_grace_secs`, `session_ttl_secs`, `trash_ttl_days`, `ledger_retention_days`, `ephemeral_prefix`) replace the host setting when present.
- **List fields** (`pinned_targets`, `temp_patterns`, `watchlist_paths`, `shell_rc_files`) append new entries and deduplicate preserving order, so project overrides never strip host safety pins.
- **Security guards**: `$HOME` and `/` are never treated as project configs (even if `$HOME` is a git repo), and `.zeroside.toml` can **never** override `state_dir`.

---

## CLI Reference

Global options (available on all subcommands):

- `--json` — Emit machine-readable JSON output
- `--state-dir <STATE_DIR>` — Override base state directory (`env: ZEROSIDE_STATE_DIR`)
- `--db <DB>` — Override SQLite ledger path
- `--trash-dir <TRASH_DIR>` — Override quarantine trash directory path
- `-v, --verbose` — Enable debug tracing to stderr

Subcommands:

- `zeroside scan [--repo <PATH>] [--workspace <PATH>...] [--provider <NAME>] [--local-only] [--no-save]`
- `zeroside clean [--apply] [-i|--interactive] [-y|--yes] [--include-review] [--force] [--provider <NAME>] [--session <ID>] [--id <ID>] [--repo <PATH>] [--no-rescan]`
- `zeroside ui [--repo <PATH>] [--workspace <PATH>...] [--provider <NAME>] [--local-only] [--no-rescan] [--force]`
- `zeroside wrap [--agent <NAME>] [--no-ephemeral-prefix] [--no-cgroup] -- <CMD...>`
- `zeroside init [--check] [--uninstall] [--agent <claude-code|codex|cursor|opencode>...]`
- `zeroside hook <AGENT> <session-start|pre-tool-use|post-tool-use|stop|session-end>`
- `zeroside promote <TARGETS>...`
- `zeroside ignore <TARGETS>...`
- `zeroside unignore <TARGETS>...`
- `zeroside doctor`
- `zeroside receipts [--limit <N>]`
- `zeroside undo <RECEIPT_ID>`
- `zeroside trash <list | prune [--ttl-days <N>] [--dry-run]>`
- `zeroside daemon [run [--poll-interval-ms <N>] [--no-docker-events] | start [--poll-interval-ms <N>] [--no-docker-events] | stop | status | install [--poll-interval-ms <N>] [--no-docker-events] [--service-dir <DIR>] [--print] | uninstall [--service-dir <DIR>] | service-status [--service-dir <DIR>]]`
- `zeroside mcp`

---

## CI/CD, Releases & Automated Tests

GitHub Actions workflows under `.github/workflows/`:
- [`.github/workflows/ci.yml`](.github/workflows/ci.yml) — Runs on `push` (`main`) and `pull_request` across `macos-15-intel` and `ubuntu-latest`: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo test --workspace`.
- [`.github/workflows/release.yml`](.github/workflows/release.yml) — Runs on `v*` tags and `workflow_dispatch`, builds cross-platform binaries (`aarch64-apple-darwin`, `x86_64-apple-darwin`, `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`), packages `zeroside`, `LICENSE`, `README.md`, and `SKILL.md` into `zeroside-<tag>-<target>.tar.gz`, generates `SHA256SUMS.txt`, and publishes GitHub Releases.

Run the full check suite locally from the repository root:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

See [`docs/architecture.md`](docs/architecture.md) for the full internal design, ownership graph schema, and safety architecture.
