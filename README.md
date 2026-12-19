# zeroside

**Host-native garbage collector for AI coding agents.**

AI coding agents (Claude Code, Codex CLI, Cursor, OpenCode, etc.) routinely leave behind host-level side effects after a task finishes or a session crashes: lingering background servers, VMs/containers/simulators, one-off global dependencies, stale `git worktree` checkouts, and temporary scratch files. `zeroside` tracks and safely reclaims these side effects without breaking your host environment.

---

## Core Positioning

`zeroside` focuses strictly on three side-effect domains:

1. **R1 — VMs, Containers/Simulators & Long-Running Orphan Processes**
   Reclaims CPU and RAM from zombie MCP servers, headless browsers, leaked dev servers, containers/volumes, iOS Simulators / Android Emulators, and local VMs (`limactl`, `colima`, `orbctl`/`orb`) left behind after sessions end or crash.
2. **R2 — Ephemeral One-Off Dependencies**
   Tracks and removes one-off project dependencies across multiple install channels (`curl | sh` scripts + Shell RC edits, Homebrew, `npm -g`, `uv tool`, `cargo install`), with per-session ephemeral prefix isolation, reverse-dependency protection, permanent `promote`, and `undo` recovery.
3. **R3 — Git Worktrees & Temporary Files**
   Cleans up leftover `git worktree` checkouts, prunes stale `.git/worktrees` metadata, and removes untracked workspace/session temporary files and directories—while protecting dirty/unpushed worktrees, git-tracked files, and non-temporary files.

---

## Build & Installation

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

### 1. Zero-Setup Scan & Safe Preview

Start by scanning your host (read-only, persists discoveries to the SQLite ledger unless `--no-save` is passed):

```bash
# Scan host processes, VMs, containers, simulators, stale worktrees, temp files, and caches
zeroside scan

# Scope scan to a specific repository (disables global workspace/cache roots)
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

Open the interactive multi-select TUI wizard to inspect, clean, or promote items across all providers:

```bash
zeroside ui
# Or immediately open from the last scan without rescanning:
zeroside ui --no-rescan
# Or launch interactive mode via clean:
zeroside clean -i
```

---

### 2. R1 — VMs, Containers, Simulators & Orphan Processes

`zeroside` detects and cleans R1 resources via four built-in providers:

- **`process`**: Detects processes tagged with `ZEROSIDE_SESSION_ID` whose session ended/crashed, processes whose CWD is a stale/deleted worktree, and heuristic orphan PID-1 MCP servers, headless browsers, or dev servers with listening ports. Uses graceful `SIGTERM` → grace poll → `SIGKILL` with process `start_time` PID-reuse guards, while protecting `pid <= 1`, ancestor PIDs, active sessions, and `ZEROSIDE_INTERNAL=1` probes.
- **`vm`**: Probes running local VMs via `limactl list --json`, `colima list --json`, and `orbctl list -f json` (falling back to `orb`) and stops selected instances via `limactl stop` / `colima stop` / `orbctl stop` (`VmStop`).
- **`docker`**: Connects to Docker/OrbStack/Colima/Podman (honoring explicit `DOCKER_HOST` when set) to find session-labeled containers, compose containers anchored in stale worktrees, exited containers, and dangling anonymous volumes.
- **`simulator`**: Probes booted macOS iOS Simulators (`xcrun simctl`) and running Android Emulators / idle `adb fork-server` processes (`adb`).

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

> **Note on `daemon` and `mcp`**: `zeroside daemon` and `zeroside mcp` are currently reserved CLI subcommands scheduled for v0.3. For automated tracking today, use `zeroside init` (lifecycle hooks) or `zeroside wrap`.

---

### 3. R2 — Ephemeral One-Off Dependencies

One-off dependencies are tracked at execution time (Level 1) via **agent lifecycle hooks** (`init` + `hook`) or **session wrapping** (`wrap`).

#### Setup via Agent Hooks (`init` / `hook`)

`zeroside init` detects installed coding agents and idempotently merges non-blocking hooks into their configuration files (creating a `.bak` backup before modifying existing files):

- **Claude Code** (`~/.claude/settings.json`)
- **Codex CLI** (`~/.codex/hooks.json`)
- **Cursor** (`~/.cursor/hooks.json`)
- **OpenCode** (`~/.config/opencode/opencode.json`)

```bash
# Check agent detection and hook status without modifying any files
zeroside init --check

# Install hooks for all detected agents
zeroside init

# Or target a specific agent
zeroside init --agent claude-code
```

During a hooked session:
- `SessionStart`: Registers the active session root in the ledger and writes `ZEROSIDE_SESSION_ID`, `TMPDIR`, and ephemeral prefix variables to `$CLAUDE_ENV_FILE` (when provided).
- `PreToolUse`: Runs `zeroside-ast` (`brush-parser`) on the shell command. Read-only commands take a fast path (`{}`); matching install/script/container/worktree/VM operations capture a baseline snapshot.
- `PostToolUse`: Captures a post-execution snapshot, computes the diff, downgrades confidence if concurrent sessions are active, and stores discovered side effects in the ledger so `zeroside scan` and `zeroside clean` surface them.
- `Stop` / `SessionEnd`: Marks the session root as ended.

#### Ephemeral Prefix Isolation (`zeroside wrap`)

Running an agent through `zeroside wrap` creates an isolated session directory (`~/.zeroside/sessions/<session_id>/`) with `TMPDIR` and per-session ephemeral prefixes (unless `--no-ephemeral-prefix` is passed):

- `NPM_CONFIG_PREFIX=<prefix>/npm`
- `PNPM_HOME=<prefix>/pnpm`
- `CARGO_INSTALL_ROOT=<prefix>/cargo`
- `UV_TOOL_DIR=<prefix>/uv/tools` and `UV_TOOL_BIN_DIR=<prefix>/bin`
- `PIPX_HOME=<prefix>/pipx` and `PIPX_BIN_DIR=<prefix>/bin`
- `GOBIN=<prefix>/bin` and `XDG_BIN_HOME=<prefix>/bin`
- Prepends those `bin` directories to `PATH`

Pre-existing host packages outside the session prefix remain untouched.

#### Supported Built-in Install Channels (`providers/*.toml`)

| Provider | Trigger Commands | How Tracking & Cleanup Work |
| :--- | :--- | :--- |
| **`curl-sh`** | `curl \| sh`, `curl \| bash`, `wget \| sh`, `wget \| bash`, `make install`, direct `*install*.sh` scripts | Snapshots watchlist directories (`~/.local/bin`, `/usr/local/bin`, `/opt/homebrew/bin`, `$XDG_BIN_HOME`) and Shell RC files (`~/.zshrc`, `~/.bashrc`, `~/.zprofile`, `~/.bash_profile`, `~/.profile`, `~/.config/fish/config.fish`). Diffs detect new files/symlinks (`FsEntry`) and newly appended contiguous RC blocks (`RcHunk`). Cleanup quarantines files and surgically reverts only the added RC lines (`RevertHunk`), aborting safely if the user edited those lines. |
| **`brew`** | `brew install`, `brew tap`, `brew reinstall` | Snapshots `brew leaves` before/after. Uninstalls via `brew uninstall <target>` after checking `brew uses --installed <target>` so shared/required dependencies are protected (unless `--force`). |
| **`npm-global`** | `npm install -g`, `npm i -g`, `npm install --global` | Snapshots `npm list -g --depth=0 --json` (scoped to `NPM_CONFIG_PREFIX` when wrapped) and uninstalls via `npm uninstall -g <target>`. |
| **`uv-tool`** | `uv tool install` | Snapshots `uv tool list` (scoped to `UV_TOOL_DIR` / `UV_TOOL_BIN_DIR` when wrapped) and uninstalls via `uv tool uninstall <target>`. |
| **`cargo-install`** | `cargo install` | Snapshots `cargo install --list` (scoped to `CARGO_INSTALL_ROOT` when wrapped) and uninstalls via `cargo uninstall <target>`. |

You can also add custom TOML providers or override built-in ones in `~/.zeroside/providers/*.toml`.

#### Promoting & Undoing Dependencies

If you decide to keep a package, binary, or session prefix permanently:

```bash
# Pin by resource ID, ID prefix, or target_key (e.g. `brew:jq` or package name)
zeroside promote jq
zeroside promote a1b2c3d4
```

To restore a quarantined file/binary or re-insert a reverted Shell RC hunk:

```bash
# Find recent receipt IDs
zeroside receipts

# Restore quarantined path or RC hunk
zeroside undo <receipt_id>
```

---

### 4. R3 — Git Worktrees & Temporary Files

#### Git Worktree Cleanup (`worktree`)

- Discovers secondary worktrees in the current/specified repository (`--repo`), sibling workspace repos (`--workspace`), and global agent worktree graveyards (`~/.codex/worktrees`, `~/.claude/worktrees`, etc.).
- **Git Safety Gate**: Before removing any worktree, `zeroside` inspects `git status` and ahead/unpushed commit counts. Dirty or unpushed worktrees are assigned `RiskLevel::High` (`ReportOnly` / `PromptReview`) and **refused** during normal cleanup unless `--force` is explicitly provided.
- **Metadata & Backup**: Terminates linked processes whose CWD is inside the target worktree, creates a `git bundle` backup in `~/.zeroside/trash/<receipt_id>/backup.bundle` before removal, runs `git worktree remove`, and prunes stale `.git/worktrees/<name>` metadata (`git worktree prune`) for missing/prunable worktrees.
- Running `zeroside undo <receipt_id>` on a removed worktree prints the preserved `git bundle` path and `git clone` command to recover its commits.

#### Temporary Files & Directories (`temp`)

- Scans `--repo` (or git repo root + stale worktrees) for **untracked** files and directories matching configured `temp_patterns` (`.tmp`, `tmp`, `.agent-tmp`, `.claude-tmp`, `.codex-tmp`, `.zeroside-tmp`, `*.tmp`, `*.temp`, `*.agent.tmp`, `*.zeroside.tmp`, `*.heapsnapshot`, `*.cpuprofile`).
- Protects git-tracked files (even if named `*.tmp` or inside `tmp/`), untracked non-temporary user files, symlinks, `.git/`, `target/`, `node_modules/`, and `.venv/`.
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
| **`Exact`** (env cookie, ephemeral prefix) | `AutoClean` | `SoftTrash` | `PromptReview` |
| **`High`** (hook diff, stale worktree, untracked temp) | `AutoClean` | `PromptReview` | `PromptReview` |
| **`Medium`** (concurrent session window) | `PromptReview` | `PromptReview` | `ReportOnly` |
| **`Heuristic`** (untagged PID-1, running VM/sim) | `PromptReview` | `PromptReview` | `ReportOnly` |

### `zeroside clean` Execution Modes

- **Default (no `--apply`)**: Dry-run preview only; no files, processes, VMs, containers, or packages are modified.
- **`--apply --yes`**: Cleans `AutoClean` and `SoftTrash` candidates using non-destructive `SoftTrash` mode (files/RC hunks quarantined to `~/.zeroside/trash/`, worktrees backed up to `git bundle`, Git Safety Gate and `brew uses` checks enforced). Skips `PromptReview` and `ReportOnly`.
- **`--apply --yes --include-review`**: Also includes `PromptReview` candidates (VMs, simulators, `brew`/`curl-sh` items, clean merged worktrees) while keeping `SoftTrash` mode and all non-destructive safety guards active.
- **`--apply --yes --force`**: Includes `ReportOnly` items and executes in `Force` mode, bypassing non-destructive guards (Git Safety Gate, `brew uses`, and permanent deletion without trash quarantine). Use with caution.
- **`--id <ID>`**: Targets a single resource (including `PromptReview` items) in `SoftTrash` mode unless `--force` is passed.
- **`-i` / `--interactive` (or `zeroside ui`)**: Opens the interactive TUI to review, clean, or `promote` selected items.

### State Directory, Quarantine & Configuration

By default, `zeroside` stores state in `~/.zeroside/`:
- `ledger.db` — SQLite WAL ledger (`gc_roots`, `resources`, `ownership_edges`, `cleanup_receipts`)
- `trash/` — Quarantine payloads, RC hunk manifests, and `git bundle` backups (default `trash_ttl_days = 7`)
- `sessions/` — Per-session `tmp/` and ephemeral `prefix/` directories
- `snapshots/` — Transient Pre/Post hook snapshot files
- `providers/` — Custom user `*.toml` declarative provider specs
- `config.toml` — Optional configuration overrides (`session_grace_secs`, `trash_ttl_days`, `ephemeral_prefix`, `pinned_targets`, `temp_patterns`, `watchlist_paths`, `shell_rc_files`)

State directory precedence:

```text
--state-dir <PATH>  >  ZEROSIDE_STATE_DIR  >  $HOME/.zeroside
```

(`--db` and `--trash-dir` can also override the SQLite ledger and trash directory paths directly.)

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
- `zeroside clean [--apply] [-y|--yes] [--include-review] [--force] [-i|--interactive] [--provider <NAME>] [--session <ID>] [--id <ID>] [--repo <PATH>] [--no-rescan]`
- `zeroside ui [--repo <PATH>] [--workspace <PATH>...] [--provider <NAME>] [--local-only] [--no-rescan] [--force]`
- `zeroside wrap [--agent <NAME>] [--no-ephemeral-prefix] -- <CMD...>`
- `zeroside init [--check] [--agent <claude-code|codex|cursor|opencode>...]`
- `zeroside hook <AGENT> <session-start|pre-tool-use|post-tool-use|stop|session-end>`
- `zeroside promote <TARGETS>...`
- `zeroside receipts [--limit <N>]`
- `zeroside undo <RECEIPT_ID>`
- `zeroside daemon` *(scheduled for v0.3)*
- `zeroside mcp` *(scheduled for v0.3)*

---

## Running Automated Tests

Run the full workspace unit and integration test suite from the repository root:

```bash
cargo test --workspace
```

Check compilation and lints across all workspace crates:

```bash
cargo build --workspace
cargo clippy --workspace
```
