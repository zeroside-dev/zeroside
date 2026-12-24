# zeroside Architecture

> **Host-Native Garbage Collector for AI Coding Agents**
> Track, contain, and safely clean up host side effects left behind by AI coding agents — zombie MCP servers, orphan dev servers, forgotten containers/networks & simulators, stale git worktrees & `agent/*` branches, and ephemeral global toolchains.

---

## 1. Problem Statement & Positioning

Developers increasingly run multiple AI coding agents natively on their workstations (Claude Code, Codex CLI, Cursor, OpenCode, and multi-agent orchestrators). Even when agents provide built-in sandboxes, real-world local workflows routinely leave behind substantial host side effects:

- **Zombie compute & ports**: orphaned dev servers (`vite`, `next`, `uvicorn`), leaked headless browsers (`playwright`/`chromium`), and **zombie MCP servers** (`PPID = 1`) consuming gigabytes of RAM after a session ends or crashes.
- **Forgotten virtualization & devices**: Compose/Docker containers, dangling networks, anonymous volumes, booted iOS Simulators, Android Emulators, and local VMs (`colima`, `orbstack`, `lima`).
- **Stale worktrees & workspaces**: abandoned `git worktree` checkouts, orphaned `agent/*` branches, and processes still holding handles inside them.
- **Ephemeral global dependencies**: one-off tools installed via `brew install`, `brew install --cask`, `npm install -g`, `pnpm add -g`, `bun add -g`, `uv tool install`, `pipx install`, `cargo install`, `go install`, or opaque `curl | sh` scripts that mutate `~/.local/bin` and `~/.zshrc`.

### Why Existing Agent Sandboxes Don't Solve This

| Sandbox Class | Examples | What It Solves | What It Leaves Behind |
| :--- | :--- | :--- | :--- |
| **Local OS Sandbox** | Claude Code Seatbelt/Bubblewrap, Codex Landlock | Security & blast-radius containment (preventing unauthorized writes/exfiltration) | Does **not** perform lifecycle GC. MCP servers often run outside the bash sandbox; macOS Seatbelt lacks PID namespaces/cgroups so backgrounded processes escape; worktrees & `/tmp` are writable by design; developers routinely use escape hatches (`dangerouslyDisableSandbox`, `docker.sock` passthrough) for Docker, Homebrew, simulators, and device debugging. |
| **Heavy Container / MicroVM Sandbox** | Cloud Agents, E2B, Docker Sandboxes, Devcontainers | Strong disposable isolation for pure Linux-contained workloads | Cannot run native macOS/iOS toolchains (Xcode, iOS Simulator, Metal/MLX) or USB devices cleanly; mounting host caches/sockets leaks side effects back; **forgotten containers and VMs themselves become host-side leaks**. |

### Core Design Principles

1. **Host-Native GC, Not a Security Sandbox**: `zeroside` is complementary to sandboxes. It is strictly **non-blocking** — it observes, routes ephemeral installs, and performs deterministic garbage collection without obstructing agent execution (errors during hooks warn to `stderr` and still exit `0` with `{}` or `{"permission":"allow"}` for Cursor `beforeShellExecution`).
2. **Cross-Agent Neutrality**: One unified host ledger across Claude Code, Codex CLI, Cursor, OpenCode, and raw CLI wrappers (`zeroside wrap`).
3. **Ledger-First & Reversible**: Never blindly `rm -rf` or `kill -9`. Every tracked side effect carries attribution confidence, risk level, crash-safe soft-delete quarantine (`~/.zeroside/trash/`), undo receipts, `ignore`/`unignore` suppression, and a `promote` path to graduate useful tools into permanent host installations.
4. **Zero-Root, Userspace-Only**: Works out of the box on macOS and Linux without root privileges, kernel extensions, or Apple Endpoint Security entitlements.

---

## 2. Scope & Side-Effect Taxonomy

Side effects are organized into prioritized resource domains:

| Priority | Domain | Target Resources | Primary Attribution | Cleanup Strategy |
| :--- | :--- | :--- | :--- | :--- |
| **P0** | **Runtime Compute** | Zombie MCP servers, escaped dev servers, file watchers, headless browsers, squatted localhost ports | Env cookie (`ZEROSIDE_SESSION_ID`), Linux cgroups v2 (`/proc/<pid>/cgroup`), CWD/PPID heuristics, OS port table (`listeners`) | Graceful `SIGTERM` -> grace timeout -> `SIGKILL` (with `start_time` reuse guard; editors/terminals excluded; protected-worktree processes elevated to `RiskLevel::High`) |
| **P0** | **Virtualization & Devices** | Docker/Compose-labeled containers, dangling/session networks, anonymous/named volumes, booted iOS Simulators, Android Emulators, local VMs | Docker Event Stream + `com.zeroside.session` & `com.docker.compose.project.working_dir` labels, Hook Pre/Post Diff, idle heuristics | Bollard container stop/remove + network/volume removal, `xcrun simctl shutdown`, `adb emu kill`, `limactl`/`colima`/`orbctl stop` (all bounded by timeouts) |
| **P0** | **Git Worktrees & Branches** | Agent-created worktrees, missing/prunable worktrees, orphaned `agent/*` branches, **and all processes/containers anchored in them** | Hook interception + `git worktree list --porcelain` + `git for-each-ref refs/heads/agent/` + process/container CWD matching | **Git Safety Gate** (dirty, unpushed/unmerged local commits even without upstream, locked worktrees) -> stop linked processes -> safe `git worktree remove` + `git bundle` backup; safe `git branch -d` (`-D` only with `--force`) |
| **P1** | **Ephemeral Toolchain** | `npm`/`pnpm`/`bun -g`, `uv tool`, `pipx`, `cargo`/`go install`, `brew` formulae/casks/taps, `curl \| sh` / `sh <(curl ...)` binaries & Shell RC edits | **Ephemeral Prefix routing** (O(1) isolation) + AST-triggered Pre/Post snapshot diff | Delete session prefix dir; native uninstall with leaf/reverse-dep check; atomic contextual hunk revert for `.zshrc`/`.bashrc`; `zeroside promote` to pin & graduate to `~/.local/bin` |
| **P2** | **Scratch Debris** | Untracked debug scripts, heap dumps, traces, session `tmp/` & unpromoted `prefix/` dirs, oversized agent caches, expired trash & stale snapshots | Configured `temp_patterns`, `trash_ttl_days`, `ledger_retention_days` | Soft-delete to crash-safe quarantine trash; automatic & CLI TTL pruning (`zeroside trash prune`) & ledger history pruning |

### Explicit Non-Goals (Keeping Architecture Lean)

- **No continuous whole-disk FS watcher (`FSEvents`/`fanotify`)**: High CPU overhead, high false-positive rate under concurrent editors/builds, and severe cross-session attribution noise. Targeted Pre/Post watchlist snapshots triggered by Shell AST analysis give far higher signal-to-noise.
- **No command blocking / policy enforcement**: Security approvals belong in the agent harness.
- **No silent deletion of user source code**: Tracked git files and dirty/unpushed/locked worktrees are protected by hard safety gates.

---

## 3. Core Model: GC Ownership Graph

Instead of a flat append-only log, `zeroside` models host state as a **directed ownership graph** (inspired by Kubernetes `OwnerReference` and Mark-and-Sweep GC):

```text
   [GC Roots (Live Anchors)]                  [Managed Resources (Host Assets)]
   =========================                  =================================

   (R1) Active Session (Claude #a1) --env_cookie--> [Process: next-server :3000 (1.8GB)]
                                    --env_cookie--> [Process: mcp-server-pg (420MB)]
                                    --prefix------> [Dir: ~/.zeroside/sessions/a1/prefix]
                                    --hook_diff---> [Brew Leaf: ffmpeg] <---+
                                                                            | (refcount = 2)
   (R2) Active Session (Codex #b2)  --hook_ref------------------------------+
                                    --docker_evt--> [Docker Container/Network: test-stack]
                                    --hook_diff---> [iOS Simulator: iPhone 16 Pro]

   (R3) Git Worktree (feat/auth)    --cwd_match---> [Process: vite :5173 (650MB)]
        (state: merged & clean)     --git_ref-----> [Branch: agent/feat-auth]

   (R4) User Pinned / Promoted      --pin---------> [Brew Leaf: jq] (immune to GC)
```

### Graph Primitives

1. **GC Roots (`gc_roots`)**:
   - `ActiveSession`: An agent session whose `root_pid` is alive (verified against `root_pid_start_time` within `session_grace_secs` after exit) or a hook-mode session (`root_pid = NULL`) whose `last_seen_at` heartbeat is within `session_ttl_secs` (default `14400`s / 4h).
   - `ProtectedWorktree`: A git worktree with uncommitted changes, unpushed/unmerged commits, or a `locked` flag (`protected_worktrees`).
   - `UserPinned`: Assets explicitly graduated via `zeroside promote` (`pin-global`) or matched by `pinned_targets`.
2. **Resource Nodes (`resources`)**:
   - Deduplicated host entities keyed by canonical `(provider, target_key)` (e.g., `process:12345:1734512000`, `docker:container:<id>`, `docker:network:<id>`, `worktree:/abs/path`, `worktree:branch:<repo>:<name>`, `brew:formula:ffmpeg`).
   - Carry `kind` (including `Network` and `GitBranch`; `ComposeStack` is also modeled in `ResourceKind`), `confidence`, `risk_level`, `state` (`active`, `quarantined`, `cleaned`, `promoted`, `ignored`), estimated memory/disk footprint, `trigger_cmd`, and a structured JSON `rollback_recipe`.
3. **Ownership Edges (`ownership_edges`)**:
   - Connect a `GC Root` (or scope resource like a `worktree`) to a `Resource Node` with an attribution mechanism (`env_cookie`, `cgroup`, `prefix`, `cwd_match`, `hook_diff`, `docker_event`, `heuristic`, `pin`).

### Mark-and-Sweep Semantics

1. **Refresh Roots (`reconcile_dead_roots_with_pid_check`)**:
   - Runs inside a `BEGIN IMMEDIATE` transaction.
   - For sessions with `root_pid = Some(pid)`: transitions to `crashed` when `now - last_seen_at >= session_grace_secs` and `!is_pid_alive_with_start(pid, root_pid_start_time)`.
   - For hook-mode sessions with `root_pid = None` (when no safe parent-agent PID was detected): transitions to `crashed` when `now - last_seen_at >= session_ttl_secs` so stale hook sessions never stay `active` indefinitely.
   - Re-evaluates git status for worktrees (separating `protected_worktrees` from `stale_worktrees`) and loads `UserPinned` roots / `pinned_targets`.
2. **Mark**: Traverse outward from all **live** GC Roots. Every reachable resource is `live` (protected by reference counting when multiple sessions share a tool or container).
3. **Sweep**: Any active (non-`ignored`, non-`promoted`) resource **not** reachable from any live GC Root becomes a GC candidate. The Policy Engine maps `(confidence, risk_level)` to an execution action (`AutoClean`, `SoftTrash`, `PromptReview`, or `ReportOnly`).

---

## 4. System Architecture (Single Binary, Multi-Mode)

`zeroside` ships as a **single static binary** with zero runtime dependencies, operating across multiple entrypoints over a shared core engine:

```text
                        +---------------------------------------+
                        |     Single Static Binary: zeroside    |
                        +---------------------------------------+
   +--------------+------------+---------------+----------------+--------------+
   |              |            |               |                |              |
[scan/clean/  [zeroside    [zeroside       [zeroside        [zeroside      [zeroside
 ui/promote/   hook]        daemon]         wrap]            mcp]           trash /
 ignore/undo/ (P99 <15ms)  (kqueue/pidfd,  (cgroup/prefix,  (JSON-RPC 2.0)  doctor]
 init]                      launchd/systemd) sig forward)
   |              |            |               |                |              |
   +--------------+------------+-------+-------+----------------+--------------+
                                       | (Direct SQLite WAL + NDJSON daemon IPC)
                                       v
          +-----------------------------------------------------------------+
          |                     zeroside-core (GC Engine)                   |
          |  1. Ownership Graph & SQLite WAL Ledger (v2, BEGIN IMMEDIATE)   |
          |  2. Shell AST Analyzer (brush-parser; 1-2ms read-only fastpath) |
          |  3. Policy Matrix, Git Safety Gate, Crash-Safe Trash & Undo     |
          |  4. Config & Repo `.zeroside.toml` Override Merger              |
          +--------------------------------+--------------------------------+
                                           |
          +--------------------------------v--------------------------------+
          |                  Resource Providers (17 Built-in)               |
          |  Native:           [worktree] [process] [vm] [docker]           |
          |                    [simulator] [temp] [cache]                   |
          |  Custom/Script:    [curl-sh]                                    |
          |  Declarative TOML: [brew] [brew-cask] [npm-global]              |
          |                    [pnpm-global] [bun-global] [uv-tool] [pipx]  |
          |                    [cargo-install] [go-install]                 |
          +-----------------------------------------------------------------+
```

### Three-Tier Adoption Funnel

| Tier | Entrypoint | Setup Required | Value Delivered |
| :--- | :--- | :--- | :--- |
| **Level 0: Zero-Setup** | `zeroside doctor`, `zeroside scan`, `zeroside clean -i`, `zeroside ui` | None | Immediately audits host readiness and surfaces zombie MCP servers, orphan dev servers, squatted ports, idle simulators, dangling Docker containers/volumes/networks, orphaned `agent/*` branches, and stale git worktrees already on the machine. |
| **Level 1: Native Hooks** | `zeroside init` (`--check` / `--uninstall`) | 1 command | Installs, inspects, or cleanly uninstalls lightweight adapters for **Claude Code**, **Codex CLI**, **Cursor**, and **OpenCode**. Injects `ZEROSIDE_SESSION_ID` + Ephemeral Prefix routing, captures safe parent-agent PIDs + `root_pid_start_time`, and computes Pre/Post diffs on side-effect commands with P99 < 15ms latency. |
| **Level 2: Daemon, Service & MCP** | `zeroside daemon` (`start`, `install` for `launchd`/`systemd --user`), `zeroside mcp` (+ `zeroside wrap`) | Optional | Watches root agent PIDs via `kqueue`/`pidfd`, subscribes to Docker Engine events, performs grace-period `SoftTrash` GC + periodic trash/snapshot/ledger pruning, and exposes 6 policy-enforced tools to cooperative agents via stdio MCP (`SKILL.md`). |

---

## 5. Attribution, Containment & Provider Safety

### Layer 1: Env Cookie, Cgroups v2 & Ephemeral Prefix Routing

1. **Process Attribution & Safety (`process.rs`)**:
   - **Env Cookie**: Each session receives a unique ULID in `ZEROSIDE_SESSION_ID`. Because POSIX `fork`/`exec` inherits environment variables, processes that double-fork, `nohup`, or `setsid` into `PPID = 1` remain attributable via `KERN_PROCARGS2` (`sysinfo` on macOS) or `/proc/<pid>/environ` (Linux).
   - **Linux Cgroups v2 (`cgroup.rs`)**: `zeroside wrap` probes `systemd-run --user --scope --quiet -- true` on Linux and, when available (and `--no-cgroup` is not passed), launches the wrapped command via `systemd-run --user --scope --quiet --unit zeroside-<session_id> -- <cmd>`. On non-systemd Linux or macOS, it falls back seamlessly. On Linux, `ProcessProvider` parses `/proc/<pid>/cgroup` (`extract_zeroside_session_from_cgroup`) and attributes orphaned scope processes with `Confidence::Exact` and `Attribution::Cgroup`, catching processes that call `clearenv()`.
   - **Protected vs Stale Worktrees (`providers/src/lib.rs`)**: `ProviderRegistry::scan_filtered` runs `WorktreeProvider` in Phase 1 and routes `RiskLevel::High` (dirty/unpushed/locked) worktrees into `ScanContext.protected_worktrees` while placing clean/prunable worktrees in `ScanContext.stale_worktrees`. `ProcessProvider` checks `protected_worktrees` **before** `stale_worktrees` and heuristics, elevating processes inside protected worktrees to `RiskLevel::High` so `AutoClean` or the background daemon never kills an active dev server inside dirty user work.
   - **Editor/Terminal Exclusion & PID Reuse**: Heuristic dev-server matching excludes editors and terminal emulators (`code`, `cursor`, `zed`, `vim`, `nvim`, `emacs`, `tmux`, `ssh`, `sshd`, `wezterm`, `kitty`, `alacritty`, `ghostty`). `get_pid_start_time` (via `/proc/<pid>/stat` + `/proc/stat` `btime` on Linux, `sysinfo` on macOS) and `is_pid_alive_with_start` guard both session root reconciliation and `SIGTERM`/`SIGKILL` termination against OS PID reuse.
   - **Self-exclusion**: Probe subprocesses spawned by `zeroside` set `ZEROSIDE_INTERNAL=1` and are ignored by all scanners.
2. **Safe Parent-Agent PID Capture & Lazy `PreToolUse`**:
   - On `SessionStart` and `PreToolUse` hook invocations, `zeroside-adapters` checks explicit payload fields (`agent_pid` / `pid` / `parent_pid`), then `ZEROSIDE_AGENT_PID`, then walks up to 8 process ancestors via `sysinfo`.
   - Transient shells and wrappers (`sh`, `bash`, `zsh`, `dash`, `fish`, `ksh`, `env`, `sudo`, `timeout`, `zeroside`) are skipped; matching inspects only the normalized executable basename against known agent binaries (`claude`/`claude-code`, `codex`, `cursor`/`cursor-agent`, `opencode`), returning `None` when no agent ancestor is found.
   - `SessionStart` and `wrap` persist `root_pid_start_time` in `gc_roots`. `SessionStart` records `prefix_dir = Some(...)` only when ephemeral prefix env vars are actually injected into the session (`$CLAUDE_ENV_FILE` succeeded or already running inside `zeroside wrap`); otherwise `prefix_dir` remains `None` so global package snapshots inspect the real host root instead of an empty unused prefix. When `SessionStart` did not run beforehand (for example, hooks installed mid-session), a lazy `PreToolUse` likewise initializes `sessions/<id>/tmp` only (`prefix_dir: None`).
   - `zeroside wrap` intercepts `SIGINT`/`SIGTERM`, forwards the signal to the wrapped child, waits for exit, marks `RootStatus::Ended` or `Crashed`, and completes `diff_snapshots`.
3. **Ephemeral Prefix Routing (Zero-Pollution Global Installs)**:
   - When enabled (`SessionStart` with `$CLAUDE_ENV_FILE`, or `zeroside wrap`), session initialization exports per-session prefix directories under `~/.zeroside/sessions/<sid>/prefix/` and prepends their bin directories to `PATH`:
     - `TMPDIR` -> `<session>/tmp`
     - `NPM_CONFIG_PREFIX` (`<prefix>/npm`), `PNPM_HOME` (`<prefix>/pnpm`), `BUN_INSTALL` (`<prefix>/bun`)
     - `CARGO_INSTALL_ROOT` (`<prefix>/cargo`), `GOBIN` (`<prefix>/bin`)
     - `UV_TOOL_DIR` (`<prefix>/uv/tools`), `UV_TOOL_BIN_DIR` (`<prefix>/bin`)
     - `PIPX_HOME` (`<prefix>/pipx`), `PIPX_BIN_DIR` (`<prefix>/bin`)
     - `XDG_BIN_HOME` (`<prefix>/bin`)
   - Tools installed via these ecosystems never pollute host global paths and can be cleaned in O(1) by removing the session directory — or graduated permanently with `zeroside promote <tool>`.

### Layer 2: Hook Fast-Path & Shell AST Targeted Diff

Hook invocations sit on the tool-execution critical path, are strictly non-blocking, and target **P99 < 15ms**:

1. **Fast-Path Classification (`zeroside-ast`)**: Parses shell commands with `brush-parser` (pure Rust, zero C dependencies) into a POSIX/Bash AST, accurately resolving pipelines (`curl ... | bash`), process substitutions (`sh <(curl ...)` / `bash <(wget ...)`), compound commands (`&&`, `;`), subshells, and inline env assignments.
   - Distinguishes `brew install --cask` / `brew reinstall --cask` into `CommandIntent::PkgInstall { manager: "brew-cask" }` so standard `brew install` formula runs do not trigger redundant `brew list --cask` probes.
   - Read-only / ordinary commands (`rg`, `ls`, `cat`, `git status`, `cargo test`) short-circuit in **1–2ms** without touching disk or running probes.
2. **Targeted Pre/Post Snapshots**: Only when an AST matches a side-effect intent (`PkgInstall`, `ScriptInstall`, `ContainerOp`, `SimulatorOp`, `WorktreeOp`, `ServiceOp`, `BackgroundProcess`) do the relevant providers capture a baseline snapshot in `PreToolUse` and compute `After - Before` in `PostToolUse`:
   - **Declarative Package Providers (`providers/*.toml`, `8s` snapshot / `30s` cleanup timeout)**: Covers `brew` (`brew leaves` + `brew uses --installed` reverse-dependency guard), `brew-cask` (`brew list --cask`), `npm-global`, `pnpm-global` (`pnpm_json`), `bun-global` (`bun_pm_ls`), `uv-tool`, `pipx` (`pipx_short`), `cargo-install`, and `go-install` (with path-traversal validation rejecting `/` or `..` in `{target}`).
   - **Opaque Scripts (`curl | sh`, `sh <(curl ...)`, `make install`)**: Snapshots a focused watchlist (`~/.local/bin`, `/usr/local/bin`, `/opt/homebrew/bin`, `$XDG_BIN_HOME`, and Shell RC files `~/.zshrc`, `~/.bashrc`, `~/.zprofile`, `~/.bash_profile`, `~/.profile`, `~/.config/fish/config.fish`). Captures newly created files/symlinks and exact contextual line hunks added to RC files, and performs atomic mode/symlink-preserving RC writes during cleanup.
   - **Concurrent Window Guard**: If multiple sessions execute global install intents within overlapping time windows, global diff attribution automatically downgrades confidence from `High` to `Medium`, forcing user confirmation before cleanup.
3. **Docker, Worktree, VM & Simulator Safety & Timeouts**:
   - **Docker (`docker.rs`)**: Attributes Compose containers via `com.docker.compose.project.working_dir` (writing `compose_working_dir` into `rollback_recipe` for `--repo` matching and checking `protected_worktrees`) and scans dangling/session-labeled networks (`ResourceKind::Network`, excluding `bridge`, `host`, `none`, `ingress`, `docker_gwbridge`). All Bollard API calls run under `10s` list / `30s` cleanup timeouts. Compose resources are managed via `com.docker.compose.project.working_dir` labels and Bollard container/volume/network operations rather than shelling out to `docker compose down`.
   - **Worktree (`worktree.rs`)**: Detects unmerged local commits even without a configured upstream (`git rev-list --count`), classifies `locked` worktrees as `RiskLevel::High`, scans orphaned `agent/*` local branches (`ResourceKind::GitBranch`, safe `git branch -d`, `-D` only with `--force`), and runs git commands with `GIT_TERMINAL_PROMPT=0` and `10s`/`60s` timeouts.
   - **VM & Simulator (`vm.rs`, `simulator.rs`)**: Wraps `limactl`/`colima`/`orbctl`/`xcrun`/`adb` subprocesses with `kill_on_drop(true)` and `5s` probe / `30s` cleanup timeouts.

### Layer 3: Agent Hook Adapter Matrix (`zeroside-adapters`)

`zeroside-adapters` provides `install_agent_hooks`, `inspect_agent_hooks` (checking expected events & configured binary existence), `uninstall_agent_hooks` (idempotent removal preserving user keys/hooks + `.bak` backup + atomic symlink-preserving write), and `parse_hook_payload` (supporting multi-agent aliases including `sessionID`, `generation_id`, `composer_id`, `properties.info.id` for session IDs, and `tool_input.input`, `input.command`, `args.command`, `tool_args.command` for commands).

| Agent | Integration Mechanism | Lifecycle Hooks | Env Injection |
| :--- | :--- | :--- | :--- |
| **Claude Code** | `~/.claude/settings.json` | `SessionStart`, `PreToolUse`, `PostToolUse`, `Stop`, `SessionEnd` | Writes session env exports to `$CLAUDE_ENV_FILE` during `SessionStart` |
| **Codex CLI** | `~/.codex/hooks.json` (enable/trust via `/hooks` in Codex CLI) | `SessionStart`, `PreToolUse`, `PostToolUse`, `Stop` | Hook metadata (`prefix_dir: None`); prefix env via `zeroside wrap` or `mcp` |
| **Cursor** | `~/.cursor/hooks.json` (`beforeShellExecution` returns `{"permission":"allow"}`) | `sessionStart`, `beforeShellExecution`, `afterShellExecution`, `stop`, `sessionEnd` | Hook JSON payload (`prefix_dir: None`) + `mcp` |
| **OpenCode** | `~/.config/opencode/plugins/zeroside.ts` (cleans legacy `"hooks"` in `opencode.json`) | `event` (`session.created`, `session.deleted`), `tool.execute.before`, `tool.execute.after` | TS plugin `spawnSync` JSON payload (`prefix_dir: None`) + `mcp` |
| **Other CLIs** | `zeroside wrap -- <cmd>` | Wrapper process lifecycle (forwards `SIGINT`/`SIGTERM`) | Inherited directly from wrapper process (+ Linux cgroup v2) |

---

## 6. Daemon, OS Service, Doctor, MCP, TUI & Storage Architecture

### Background Daemon (`crates/zeroside-cli/src/daemon.rs`) & System Service (`service.rs`)

- **Detachment, Locking & Hardened Socket**: `zeroside daemon start` detaches via `setsid()` (`pre_exec` on Unix). The daemon opens `<state_dir>/run/zerosided.pid` with `create(true).read(true).write(true)` (without truncating first), acquires `flock(LOCK_EX | LOCK_NB)`, writes its PID, removes any stale `<state_dir>/run/zerosided.sock` after validating platform `sun_path` length (`< 104` bytes on macOS, `< 108` on Linux), binds the socket with `0o600` permissions, and serves line-delimited NDJSON IPC (`ping`, `status`, `reconcile_now`, `shutdown`) bounded by a `32`-connection semaphore and a `30s` per-line read timeout.
- **Actor-Isolated SQLite Ownership**: `Ledger` (`rusqlite::Connection`, which is `!Sync`) is owned exclusively by the daemon main loop task; Unix socket accept tasks forward `DaemonRequest`s over `tokio::sync::mpsc` with `oneshot` reply channels.
- **Event-Driven PID & Docker Monitoring**:
  - **macOS**: `kqueue()` wrapped in `OwnedFd` + `AsyncFd`, registering `EVFILT_PROC` with `NOTE_EXIT` (`EV_ADD | EV_ONESHOT`) and draining all queued events before clearing readiness.
  - **Linux**: `SYS_pidfd_open` wrapped in `OwnedFd` + `AsyncFd`, removing readable `pidfd`s immediately to prevent level-triggered busy spins, with automatic fallback to periodic polling on `ENOSYS`/`EPERM`.
  - **Docker Engine (`crates/zeroside-providers/src/docker.rs`)**: `spawn_docker_event_watcher` subscribes via `bollard` (`EventsOptionsBuilder`) to `container`/`volume` `die` and `destroy` events and wakes the reconciliation loop when containers exit.
- **Scoped Worktree Linking & Safe Daemon GC**: Runs `WorktreeProvider` per distinct `repo_root` from active/ended session `gc_roots` solely to populate `stale_worktrees` and `protected_worktrees` for `process` and `docker`, while keeping `scan_ctx.repo_root = None` for `TempFileProvider` (avoiding periodic full-repo walks). Cleans only `PolicyDecision::AutoClean | PolicyDecision::SoftTrash` in `CleanupMode::SoftTrash` — never `PromptReview`, `ReportOnly`, or `Force`. On startup and hourly (`3600s`), prunes expired trash (`prune_expired`), recovers/cleans incomplete trash staging dirs (`cleanup_incomplete_entries(3600)`), removes stale hook snapshots (`cleanup_stale_snapshots`), and prunes aged ledger history (`prune_history(cfg.ledger_retention_days)`).
- **OS Service Integration (`service.rs`)**: `zeroside daemon install | uninstall | service-status` renders and manages `~/Library/LaunchAgents/dev.zeroside.daemon.plist` (`dev.zeroside.daemon`) via `launchctl` on macOS and `~/.config/systemd/user/zerosided.service` via `systemctl --user` on Linux. Passing `--print` outputs the unit/plist without writing files; passing `--service-dir <DIR>` writes/removes/inspects unit files in a custom directory without invoking `launchctl`/`systemctl`.

### Diagnostics (`crates/zeroside-cli/src/doctor.rs`) & Interactive TUI (`tui.rs`)

- **`zeroside doctor`**: Performs read-only diagnostics (`--json` supported) covering `config.toml`, SQLite integrity (`check_integrity` + `count_resources_by_state` + session summary), trash entries & incomplete `.tmp.*` staging dirs, snapshots directory count, daemon IPC/PID status, OS service status, all 4 agent hook configurations (`inspect_agent_hooks`), and bounded `2s` availability probes for external tools (`git`, `docker`, `brew`, `npm`, `cargo`, `uv`, `limactl`, `xcrun`, `adb`).
- **`zeroside ui` (`tui.rs`)**:
  - `TerminalGuard` installs a scoped panic hook that restores raw mode and leaves the alternate screen before printing panic output.
  - Responsive horizontally-scrolled `VisibleTabWindow` across `All` and all provider filter tabs (including `network` and `brew-cask`) with `◀`/`▶` overflow indicators.
  - Supports `g` grouping toggle (`Flat` vs `SessionWorktree`), quiet `r` rescan (`quiet = true`, zero `eprintln!` in raw mode), `p` wired to `promote_targets_quiet` (`~/.local/bin` graduation + collision warnings), `i` (`ledger.ignore_resource`), `u` (undo last receipt), `?` (help & full JSON `rollback_recipe` inspector), and resilient per-item cleanup error capture without crashing mid-batch.

### Stdio MCP Server (`crates/zeroside-cli/src/mcp.rs`)

- Implements line-delimited JSON-RPC 2.0 on `stdin`/`stdout` (all logs/tracing go strictly to `stderr`).
- Distinguishes Requests vs Notifications by inspecting raw `"id"` key presence (echoing `"id": null` when explicitly provided, omitting responses only when `"id"` is absent).
- Exposes 6 tools: `zeroside_scan`, `zeroside_status` (using exact SQL `ledger.count_resources_by_state()` including `ignored`), `zeroside_clean`, `zeroside_promote`, `zeroside_receipts`, and `zeroside_undo`.
- `zeroside_clean` defaults `apply` to `false` (dry-run), applies `.zeroside.toml` overrides when `repo` is given, enforces `PolicyEngine` and `Git Safety Gate` in `SoftTrash` mode, omits `force` from its JSON schema, and rejects any `"force": true` argument with JSON-RPC `-32602`.

### Storage Model (SQLite WAL Ledger, Schema v2)

Persisted at `~/.zeroside/ledger.db` with `busy_timeout = 5000ms`, `journal_mode = WAL`, `synchronous = NORMAL`, `temp_store = MEMORY`, and `foreign_keys = ON`. Schema creation, v1->v2 migration (`PRAGMA user_version = 2`), and all state-mutating operations (`sync_discovered`, `promote_resource`, `unpromote_resource`, `ignore_resource`, `unignore_resource`, `reconcile_dead_roots_with_pid_check`, `prune_history`) execute inside `BEGIN IMMEDIATE` transactions guarded by an RAII `TxGuard` rollback.

```sql
CREATE TABLE gc_roots (
    id                  TEXT PRIMARY KEY,      -- ULID (matches ZEROSIDE_SESSION_ID for sessions)
    kind                TEXT NOT NULL,         -- session | worktree | user_pin
    agent_type          TEXT,                  -- claude-code | codex | cursor | opencode | wrap
    root_pid            INTEGER,
    root_pid_start_time INTEGER,               -- OS process start time (added in v2) for PID reuse guard
    repo_root           TEXT,
    worktree_path       TEXT,
    prefix_dir          TEXT,
    status              TEXT NOT NULL,         -- active | ended | crashed | cleaned
    created_at          INTEGER NOT NULL,
    last_seen_at        INTEGER NOT NULL,
    ended_at            INTEGER
);

CREATE TABLE resources (
    id              TEXT PRIMARY KEY,          -- ULID
    provider        TEXT NOT NULL,             -- process | docker | worktree | simulator | brew | ...
    kind            TEXT NOT NULL,             -- process | port | container | network | volume | worktree | git_branch | ...
    target_key      TEXT NOT NULL,             -- canonical dedup key per provider
    display_name    TEXT NOT NULL,
    trigger_cmd     TEXT,
    confidence      TEXT NOT NULL,             -- exact | high | medium | heuristic
    risk_level      TEXT NOT NULL,             -- low | medium | high
    state           TEXT NOT NULL,             -- active | quarantined | cleaned | promoted | ignored
    memory_bytes    INTEGER NOT NULL DEFAULT 0,
    disk_bytes      INTEGER NOT NULL DEFAULT 0,
    rollback_recipe TEXT NOT NULL,             -- JSON recipe for cleanup / contextual revert
    created_at      INTEGER NOT NULL,
    updated_at      INTEGER NOT NULL,
    UNIQUE(provider, target_key)
);

CREATE TABLE ownership_edges (
    root_id         TEXT NOT NULL REFERENCES gc_roots(id) ON DELETE CASCADE,
    resource_id     TEXT NOT NULL REFERENCES resources(id) ON DELETE CASCADE,
    attribution     TEXT NOT NULL,             -- env_cookie | cgroup | prefix | cwd_match | hook_diff | docker_event | heuristic | pin
    created_at      INTEGER NOT NULL,
    PRIMARY KEY (root_id, resource_id)
);

CREATE TABLE cleanup_receipts (
    id              TEXT PRIMARY KEY,          -- ULID
    resource_id     TEXT NOT NULL REFERENCES resources(id),
    action          TEXT NOT NULL,             -- kill | uninstall | trash | revert_hunk | docker_down | sim_shutdown | worktree_remove | promote | vm_stop
    trash_path      TEXT,                      -- quarantine directory under ~/.zeroside/trash/<id>/
    undo_recipe     TEXT,                      -- JSON instructions for `zeroside undo`
    status          TEXT NOT NULL,             -- success | dry_run | failed | undone
    error_message   TEXT,
    executed_at     INTEGER NOT NULL
);
```

- **`prune_history(ledger_retention_days)`**: Executes FK-safe deletion in order inside `BEGIN IMMEDIATE`: (1) deletes expired `cleanup_receipts` (`undone`/`dry_run`/`failed` or referencing expired `cleaned` resources), (2) deletes expired `cleaned` `resources` with no remaining receipts (`ownership_edges` cascade via `ON DELETE CASCADE`), and (3) deletes expired ended/crashed/cleaned `session` `gc_roots` with no remaining `active`/`promoted`/`quarantined`/`ignored` resources. Never deletes `user_pin` roots or active/promoted/quarantined/ignored resources.

---

## 7. Safety Model, Config Overrides & Crash-Safe Trash

### Policy Matrix (`Confidence × Risk`)

Default decisions (with host configuration in `~/.zeroside/config.toml` and repo-level `.zeroside.toml` overrides):

| Confidence \ Risk | Low (Session prefix, `TMPDIR`, stateless orphan processes) | Medium (Unreferenced containers/networks, global pkgs, clean worktrees, merged `agent/*` branches) | High (Dirty/unpushed/locked worktrees, protected-worktree processes/containers, RC edits, named volumes) |
| :--- | :--- | :--- | :--- |
| **Exact** (Env cookie / cgroup / prefix) | `AutoClean` | `SoftTrash` | `PromptReview` |
| **High** (Exclusive hook snapshot diff) | `AutoClean` | `PromptReview` | `PromptReview` |
| **Medium / Heuristic** (Overlapping window / zero-setup scan) | `PromptReview` | `PromptReview` | `ReportOnly` |

### Hard Safety Fuses

1. **Crash-Safe Staged Quarantine & TTL Pruning (`~/.zeroside/trash/`)**:
   - `validate_receipt_id` rejects empty IDs, `.`, `..`, `/`, `\`, and `\0` to prevent path traversal.
   - `quarantine_path` creates `<receipt_id>.tmp.<ulid>`, writes `manifest.json` atomically (`manifest.json.tmp.<ulid>` -> `sync_all` -> `rename`) **before** moving the payload (`rename`, or `EXDEV` recursive copy preserving directory permissions and handling read-only entries), then renames the staging dir into `<receipt_id>` (rolling back payload on final rename error).
   - `cleanup_incomplete_entries` never deletes any `.tmp.*` directory containing a `payload`; it recovers aged staging directories holding both `manifest.json` and `payload` and cleans only aged payload-less `.tmp.*` remnants.
   - `zeroside undo <receipt_id>` restores original paths, permissions, or re-applies reverted config hunks (`write_file_atomic_preserving_symlink`). `TrashManager::list_entries` and `TrashManager::prune_expired` power `zeroside trash list|prune` and automatic expired-trash cleanup during `clean --apply` and `daemon`.
2. **Contextual Dotfile Hunk Revert**: Reverting `.zshrc`/`.bashrc` never overwrites the whole file. It matches exact added lines plus surrounding context and writes atomically preserving permissions and symlink targets; if the user subsequently edited the same block, automatic revert aborts safely and displays the diff.
3. **Git Safety Gate**: Before removing any worktree or branch, `zeroside` inspects `git status --porcelain=v2 -b`, unmerged local commits (even without an upstream tracking branch via `git rev-list`), and `locked` flags. Dirty, unpushed/unmerged, or locked worktrees (and unmerged `agent/*` branches) are never auto-deleted; users may skip them or archive a `git bundle` into quarantine first.
4. **Promote-to-Keep & Binary Graduation (`zeroside promote`)**: Graduates a tracked package or asset into a `UserPinned` root and symlinks verified binaries from its ephemeral session prefix into `~/.local/bin` with `symlink_metadata` collision protection (never overwriting existing user files). Records a `Promote` receipt so `zeroside undo` can cleanly remove the graduated symlinks and unpin the resource.
5. **Repo-Level `.zeroside.toml` Guards (`ZerosideConfig::resolve_for_dir`)**: Discovers `.zeroside.toml` via `git rev-parse --show-toplevel` (with `ZEROSIDE_INTERNAL=1`) or `project_dir`, ignores configs rooted at `$HOME` or `/`, replaces scalar fields (`session_grace_secs`, `session_ttl_secs`, `trash_ttl_days`, `ledger_retention_days`, `ephemeral_prefix`), appends/deduplicates list fields (`pinned_targets`, `temp_patterns`, `watchlist_paths`, `shell_rc_files`), and omits `state_dir` from `ZerosideConfigOverride` (without `deny_unknown_fields`) so a repository config can never redirect `state_dir`.

---

## 8. Technology Stack & Workspace Layout

### Why Rust

- **Native macOS/Linux OS introspection without CGO or subprocess churn**:
  - `sysinfo`: cross-platform process `environ()` (macOS `KERN_PROCARGS2` + Linux `/proc/<pid>/environ`), `cwd()`, `parent()`, `start_time()`, CPU, and RSS memory.
  - `listeners`: cross-platform `PID <-> listening socket/port` lookup without spawning `lsof`.
- **Pure-Rust Shell AST parsing**: `brush-parser` (used by Zed and Vite+) parses full POSIX/Bash syntax with zero C build dependencies.
- **Minimal resource footprint**: A tool designed to reclaim wasted CPU & RAM should itself launch in **~2ms** for hooks and idle at **~3–6MB RSS** as a daemon.
- **Pragmatic CLI delegation where native tools are canonical**:
  - **Git**: Shells out to `git worktree list --porcelain`, `git status --porcelain=v2`, `git rev-list`, and `git for-each-ref` rather than embedding `libgit2` (guarantees 100% parity with user git config, submodules, and worktree extensions).
  - **Simulators & VMs**: Uses `xcrun simctl`, `adb`, `limactl`, `colima`, and `orbctl`/`orb` with bounded timeouts.
  - **Containers & Networks**: Uses `bollard` over Docker-compatible Unix sockets (Docker Desktop, OrbStack, Colima, Podman).
- **Low-friction community extensibility**: Core OS probes live in Rust; long-tail package managers and scripts are defined as **Declarative TOML Provider Specs** under `providers/`, enabling community PRs without writing Rust.

### Cargo Workspace Topology

```text
zeroside/
├── Cargo.toml                  # Workspace manifest
├── LICENSE                     # MIT license
├── README.md                   # User guide & CLI reference
├── SKILL.md                    # Coding-agent MCP skill guide
├── .github/workflows/
│   ├── ci.yml                  # macOS & Ubuntu fmt/clippy/test workflow
│   └── release.yml             # Cross-platform tagged release & SHA256SUMS workflow
├── scripts/
│   └── install.sh              # POSIX sh release installer with SHA256 verification
├── docs/
│   └── architecture.md         # This document
├── providers/                  # Built-in declarative TOML provider specs (10 embedded specs)
│   ├── brew-cask.toml
│   ├── brew.toml
│   ├── bun-global.toml
│   ├── cargo-install.toml
│   ├── curl-sh.toml
│   ├── go-install.toml
│   ├── npm-global.toml
│   ├── pipx.toml
│   ├── pnpm-global.toml
│   └── uv-tool.toml
└── crates/
    ├── zeroside-core/          # Domain models, GC Ownership Graph, SQLite WAL ledger v2, Policy, Crash-Safe Trash/Undo, Config
    ├── zeroside-ast/           # Shell command intent analyzer powered by brush-parser
    ├── zeroside-providers/     # ResourceProvider trait, native providers (worktree/process/vm/docker/simulator/temp/cache), curl-sh & TOML loader
    ├── zeroside-adapters/      # Agent hook installers/inspectors/uninstallers, ancestor PID detector & JSON payload adapters
    └── zeroside-cli/           # Single binary CLI (scan, clean, receipts, init, hook, promote, ignore/unignore, doctor, undo, wrap, trash, daemon, ui, mcp, service)
        └── tests/              # Integration & E2E suites (e2e_cli, e2e_v03, regression_gate2, e2e_prod)
```

---

## 9. Initial Public Release (`0.1.0`)

`zeroside` `0.1.0` consolidates the full host-native GC stack into a single initial public release:

- **Core Engine & Safety Guarantees**:
  - `zeroside-core` GC Ownership Graph + SQLite WAL v2 ledger under `BEGIN IMMEDIATE`, `root_pid_start_time` PID-reuse guards, `check_integrity`, exact `count_resources_by_state`, `prune_history` (`ledger_retention_days`), `ignore`/`unignore`, crash-safe staged quarantine trash with incomplete entry recovery, and `zeroside undo`.
  - `PolicyEngine`, `protected_worktrees` vs `stale_worktrees` separation across `worktree`, `process`, and `docker` (with Fail-Closed git safety probing), unmerged local commit & `locked` Git Safety Gate, orphaned `agent/*` branch cleanup, Docker network & `compose_working_dir` attribution, and `.zeroside.toml` repo overrides.
- **Agent Hooks, Ephemeral Toolchain & Providers**:
  - `zeroside init` / `hook` for Claude Code, Codex CLI (`/hooks` trust flow), Cursor (`{"permission":"allow"}` for `beforeShellExecution`), and OpenCode (`~/.config/opencode/plugins/zeroside.ts`), with safe parent-agent PID capture, `session_ttl_secs` stale hook reconciliation, and injection-verified `prefix_dir` persistence.
  - `brush-parser` fast-path hook engine (`brew-cask` & `sh <(curl ...)` AST support), Ephemeral Prefix routing, `zeroside promote` binary graduation to `~/.local/bin`, `zeroside trash list|prune`, and declarative TOML provider specs (`brew`, `brew-cask`, `npm-global`, `pnpm-global`, `bun-global`, `uv-tool`, `pipx`, `cargo-install`, `go-install`, `curl-sh`).
- **Daemon, TUI, MCP & Release Automation**:
  - `zeroside daemon` (`kqueue`/`pidfd` root watching, `flock` PID lockfile, `setsid` detachment, hardened `0600` NDJSON UDS IPC, Docker Events stream, grace-period safe GC, periodic trash/snapshot/ledger pruning) and `zeroside daemon install|uninstall|service-status` (`launchd` / `systemd --user`).
  - `zeroside ui` interactive `ratatui` dashboard (`g` grouping, `p` binary graduation, `i`/`u`/`?`, panic guard, responsive tabs) and `zeroside doctor`.
  - `zeroside mcp` + `SKILL.md` (6 policy-safe tools), `zeroside wrap` with signal forwarding and Linux cgroups v2 (`systemd-run --user --scope`), GitHub Actions CI/Release workflows (`v0.1.0`), and `scripts/install.sh`.
