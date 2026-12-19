# zeroside Architecture

> **Host-Native Garbage Collector for AI Coding Agents**
> Track, contain, and safely clean up host side effects left behind by AI coding agents — zombie MCP servers, orphan dev servers, forgotten containers & simulators, stale git worktrees, and ephemeral global toolchains.

---

## 1. Problem Statement & Positioning

Developers increasingly run multiple AI coding agents natively on their workstations (Claude Code, Codex CLI, Cursor, OpenCode, and multi-agent orchestrators). Even when agents provide built-in sandboxes, real-world local workflows routinely leave behind substantial host side effects:

- **Zombie compute & ports**: orphaned dev servers (`vite`, `next`, `uvicorn`), leaked headless browsers (`playwright`/`chromium`), and **zombie MCP servers** (`PPID = 1`) consuming gigabytes of RAM after a session ends or crashes.
- **Forgotten virtualization & devices**: `docker compose up -d` stacks, anonymous volumes, booted iOS Simulators, Android Emulators, and local VMs (`colima`, `orbstack`, `lima`).
- **Stale worktrees & workspaces**: abandoned `git worktree` checkouts, temporary `agent/*` branches, and processes still holding handles inside them.
- **Ephemeral global dependencies**: one-off tools installed via `brew install`, `npm install -g`, `uv tool install`, `cargo install`, `go install`, or opaque `curl | sh` scripts that mutate `~/.local/bin` and `~/.zshrc`.

### Why Existing Agent Sandboxes Don't Solve This

| Sandbox Class | Examples | What It Solves | What It Leaves Behind |
| :--- | :--- | :--- | :--- |
| **Local OS Sandbox** | Claude Code Seatbelt/Bubblewrap, Codex Landlock | Security & blast-radius containment (preventing unauthorized writes/exfiltration) | Does **not** perform lifecycle GC. MCP servers often run outside the bash sandbox; macOS Seatbelt lacks PID namespaces/cgroups so backgrounded processes escape; worktrees & `/tmp` are writable by design; developers routinely use escape hatches (`dangerouslyDisableSandbox`, `docker.sock` passthrough) for Docker, Homebrew, simulators, and device debugging. |
| **Heavy Container / MicroVM Sandbox** | Cloud Agents, E2B, Docker Sandboxes, Devcontainers | Strong disposable isolation for pure Linux-contained workloads | Cannot run native macOS/iOS toolchains (Xcode, iOS Simulator, Metal/MLX) or USB devices cleanly; mounting host caches/sockets leaks side effects back; **forgotten containers and VMs themselves become host-side leaks**. |

### Core Design Principles

1. **Host-Native GC, Not a Security Sandbox**: `zeroside` is complementary to sandboxes. It is strictly **non-blocking** — it observes, routes ephemeral installs, and performs deterministic garbage collection without obstructing agent execution.
2. **Cross-Agent Neutrality**: One unified host ledger across Claude Code, Codex CLI, Cursor, OpenCode, and raw CLI wrappers.
3. **Ledger-First & Reversible**: Never blindly `rm -rf` or `kill -9`. Every tracked side effect carries attribution confidence, risk level, soft-delete quarantine (`~/.zeroside/trash/`), undo receipts, and a `promote` path to graduate useful tools into permanent host installations.
4. **Zero-Root, Userspace-Only**: Works out of the box on macOS and Linux without root privileges, kernel extensions, or Apple Endpoint Security entitlements.

---

## 2. Scope & Side-Effect Taxonomy

Side effects are organized into four prioritized resource domains:

| Priority | Domain | Target Resources | Primary Attribution | Cleanup Strategy |
| :--- | :--- | :--- | :--- | :--- |
| **P0** | **Runtime Compute** | Zombie MCP servers, escaped dev servers, file watchers, headless browsers, squatted localhost ports | Env cookie (`ZEROSIDE_SESSION_ID`), Linux cgroups v2, CWD/PPID heuristics, OS port table | Graceful `SIGTERM` -> grace timeout -> `SIGKILL` |
| **P0** | **Virtualization & Devices** | Docker/Compose containers, networks, anonymous volumes, booted iOS Simulators, Android Emulators, local VMs | Docker Event Stream + labels, Hook Pre/Post Diff, idle heuristics | Native shutdown (`docker compose down`, `xcrun simctl shutdown`, `adb emu kill`); named volumes prompt-only |
| **P0** | **Git Worktrees** | Agent-created worktrees, missing/prunable worktrees, temporary branches, **and all processes/ports anchored in them** | Hook interception + `git worktree list --porcelain` + process CWD matching | **Git Safety Gate** (dirty/unpushed/merged check) -> stop linked processes -> safe remove or `git bundle` backup |
| **P1** | **Ephemeral Toolchain** | `npm`/`pnpm`/`bun -g`, `uv tool`, `pipx`, `cargo`/`go install`, `brew` formulae/casks/taps, `curl \| sh` binaries & Shell RC edits | **Ephemeral Prefix routing** (O(1) isolation) + AST-triggered Pre/Post snapshot diff | Delete session prefix dir; native `brew uninstall` with leaf/reverse-dep check; contextual hunk revert for `.zshrc`/`.bashrc`; `zeroside promote` to keep |
| **P2** | **Scratch Debris (Optional)** | Untracked debug scripts, heap dumps, traces, oversized package caches (`~/.npm/_npx`) | Opt-in rules & TTL/size thresholds | Soft-delete to quarantine trash |

### Explicit Non-Goals (Keeping Architecture Lean)

- **No continuous whole-disk FS watcher (`FSEvents`/`fanotify`)**: High CPU overhead, high false-positive rate under concurrent editors/builds, and severe cross-session attribution noise. Targeted Pre/Post watchlist snapshots triggered by Shell AST analysis give far higher signal-to-noise.
- **No command blocking / policy enforcement**: Security approvals belong in the agent harness.
- **No silent deletion of user source code**: Tracked git files and dirty worktrees are protected by hard safety gates.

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
                                    --docker_evt--> [Docker Compose: test-stack]
                                    --hook_diff---> [iOS Simulator: iPhone 16 Pro]

   (R3) Git Worktree (feat/auth)    --cwd_match---> [Process: vite :5173 (650MB)]
        (state: merged & clean)     --git_ref-----> [Branch: agent/feat-auth]

   (R4) User Pinned / Promoted      --pin---------> [Brew Leaf: jq] (immune to GC)
```

### Graph Primitives

1. **GC Roots (`gc_roots`)**:
   - `ActiveSession`: An agent session whose root PID is alive (or has recent hook heartbeat within its TTL).
   - `ProtectedWorktree`: A git worktree with uncommitted changes, unpushed commits, or an unmerged branch.
   - `UserPinned`: Assets explicitly graduated via `zeroside promote` or matched by user allowlists.
2. **Resource Nodes (`resources`)**:
   - Deduplicated host entities keyed by canonical `(provider, target_key)` (e.g., `process:12345:1734512000`, `docker:container:<id>`, `worktree:/abs/path`, `brew:formula:ffmpeg`).
   - Carry `kind`, `confidence`, `risk_level`, `state`, estimated memory/disk footprint, `trigger_cmd`, and a structured JSON `rollback_recipe`.
3. **Ownership Edges (`ownership_edges`)**:
   - Connect a `GC Root` (or scope resource like a `worktree`) to a `Resource Node` with an attribution mechanism (`env_cookie`, `cgroup`, `cwd_match`, `hook_diff`, `docker_event`, `heuristic`, `pin`).

### Mark-and-Sweep Semantics

1. **Refresh Roots**: Verify liveness of all active sessions (via OS PID check / `kqueue` / `pidfd`), evaluate git status for worktrees, and load user pins. Dead sessions transition to `ended` / `crashed` after a configurable grace period.
2. **Mark**: Traverse outward from all **live** GC Roots. Every reachable resource is `live` (protected by reference counting when multiple sessions share a tool or container).
3. **Sweep**: Any active resource **not** reachable from any live GC Root becomes a GC candidate. The Policy Engine maps `(confidence, risk_level)` to an execution action (`AutoClean`, `SoftTrash`, `PromptReview`, or `ReportOnly`).

---

## 4. System Architecture (Single Binary, Multi-Mode)

`zeroside` ships as a **single static binary** with zero runtime dependencies, operating in five modes over a shared core engine:

```text
                        +---------------------------------------+
                        |     Single Static Binary: zeroside    |
                        +---------------------------------------+
          +----------------+---------------+---------------+----------------+
          |                |               |               |                |
    [scan/clean/ui/   [zeroside hook] [zeroside daemon] [zeroside wrap] [zeroside mcp]
     promote/undo]     (P99 < 10ms)    (optional bg)     (fallback)      (agent coop)
          |                |               |               |                |
          +----------------+-------+-------+---------------+----------------+
                                   | (UDS RPC -> Serverless SQLite WAL fallback)
                                   v
          +-----------------------------------------------------------------+
          |                     zeroside-core (GC Engine)                   |
          |  1. Ownership Graph & SQLite WAL Ledger (~/.zeroside/ledger.db) |
          |  2. Shell AST Analyzer (brush-parser; 1-2ms read-only fastpath) |
          |  3. Policy Matrix, Git Safety Gate, Quarantine Trash & Undo     |
          +--------------------------------+--------------------------------+
                                           |
          +--------------------------------v--------------------------------+
          |                  Resource Providers (Pluggable)                 |
          |  Built-in Native:  [process] [docker] [worktree] [simulator]    |
          |  Declarative TOML: [brew] [npm] [uv] [cargo] [go] [curl-sh] ... |
          +-----------------------------------------------------------------+
```

### Three-Tier Adoption Funnel

| Tier | Entrypoint | Setup Required | Value Delivered |
| :--- | :--- | :--- | :--- |
| **Level 0: Zero-Setup** | `zeroside scan`, `zeroside clean -i`, `zeroside ui` | None | Immediately surfaces zombie MCP servers, orphan dev servers, squatted ports, idle simulators, dangling Docker stacks, and stale git worktrees already on the machine. |
| **Level 1: Native Hooks** | `zeroside init` | 1 command | Installs lightweight adapters for **Claude Code**, **Codex CLI**, **Cursor**, and **OpenCode**. Injects `ZEROSIDE_SESSION_ID` + Ephemeral Prefix routing and captures Pre/Post diffs on side-effect commands with P99 < 15ms latency. |
| **Level 2: Background Daemon** | `zeroside daemon` (+ optional `zeroside mcp` / `zeroside wrap`) | Optional | Watches root agent PIDs via `kqueue`/`pidfd` to catch crashed or force-closed terminals, subscribes to Docker Engine events, and runs grace-period GC / desktop notifications. |

---

## 5. Attribution & Containment Mechanics

### Layer 1: Env Cookie & Ephemeral Prefix Routing

1. **Process Attribution via Env Cookie**:
   - Each session receives a unique ULID in `ZEROSIDE_SESSION_ID`.
   - Because POSIX `fork`/`exec` inherits environment variables, processes that double-fork, `nohup`, or `setsid` into `PPID = 1` remain 100% attributable by inspecting process environment blocks:
     - **macOS**: `KERN_PROCARGS2` via `sysinfo` (works for all same-UID non-SIP user processes such as `node`, `python`, `ruby`, `go`, `cargo`, `qemu` without root).
     - **Linux**: `/proc/<pid>/environ` + optional **cgroups v2** (`systemd-run --user --scope`) in `zeroside wrap` mode, which catches even processes that call `clearenv()`.
   - Self-exclusion: Any probe subprocess spawned by `zeroside` sets `ZEROSIDE_INTERNAL=1` and is ignored by all scanners.
2. **Ephemeral Prefix Routing (Zero-Pollution Global Installs)**:
   - When enabled, session initialization exports per-session prefix directories under `~/.zeroside/sessions/<sid>/prefix/` and prepends their `bin/` directories to `PATH`:
     - `TMPDIR` -> `<session>/tmp`
     - `NPM_CONFIG_PREFIX`, `PNPM_HOME`
     - `CARGO_INSTALL_ROOT`, `GOBIN`
     - `UV_TOOL_DIR`, `UV_TOOL_BIN_DIR`, `PIPX_HOME`, `PIPX_BIN_DIR`
     - `XDG_BIN_HOME`
   - Tools installed via these ecosystems never pollute host global paths and can be cleaned in O(1) by removing the session directory — or graduated permanently with `zeroside promote <tool>`.

### Layer 2: Hook Fast-Path & Shell AST Targeted Diff

Hook invocations sit on the tool-execution critical path and target **P99 < 15ms**:

1. **Fast-Path Classification**: `zeroside-ast` parses shell commands with `brush-parser` (pure Rust, zero C dependencies) into a POSIX/Bash AST, accurately resolving pipelines (`curl ... | bash`), compound commands (`&&`, `;`), subshells, and inline env assignments.
   - Read-only / ordinary commands (`rg`, `ls`, `cat`, `git status`, `cargo test`) short-circuit in **1–2ms** without touching disk or running probes.
2. **Targeted Pre/Post Snapshots**: Only when an AST matches a side-effect intent (`PkgInstall`, `ScriptInstall`, `ContainerOp`, `SimulatorOp`, `WorktreeOp`, `ServiceOp`, `BackgroundProcess`) do the relevant providers capture a lightweight baseline snapshot in `PreToolUse` and compute `After - Before` in `PostToolUse`:
   - **Homebrew**: Diffs `brew leaves`, `brew list --formula --versions`, `brew list --cask --versions`, and `brew tap`. Uninstall checks `brew uses --installed` so shared transitive dependencies are never broken.
   - **Opaque Scripts (`curl | sh`, `make install`)**: Snapshots a focused watchlist (`~/.local/bin`, `/usr/local/bin`, `/opt/homebrew/bin`, top-level `~/.*` directories, and Shell RC files `~/.zshrc`, `~/.bashrc`, `~/.zprofile`, `~/.bash_profile`, `~/.config/fish/config.fish`). Captures newly created files/dirs and exact contextual line hunks added to RC files.
   - **Concurrent Window Guard**: If multiple sessions execute global install intents within overlapping time windows, global diff attribution automatically downgrades confidence from `High` to `Medium`, forcing user confirmation before cleanup.

### Layer 3: Agent Hook Adapter Matrix

| Agent | Integration Mechanism | Lifecycle Hooks | Env Injection |
| :--- | :--- | :--- | :--- |
| **Claude Code** | `~/.claude/settings.json` or `.claude/settings.local.json` | `SessionStart`, `PreToolUse`, `PostToolUse`, `Stop`, `SessionEnd` | Writes session env exports to `$CLAUDE_ENV_FILE` during `SessionStart` |
| **Codex CLI** | `~/.codex/hooks.json` or `<repo>/.codex/hooks.json` | Session triggers, `PreToolUse`, `PostToolUse` (reminds user to approve via `/hooks`) | Hook metadata + prefix env wrapper |
| **Cursor** | `~/.cursor/hooks.json` or `.cursor/hooks.json` | `beforeShellExecution`, `afterShellExecution`, `beforeMCPExecution`, `afterMCPExecution`, `stop` | Hook JSON payload + prefix env |
| **OpenCode** | `opencode.json` + thin `@zeroside/opencode-plugin` bridge | `session.created`, `tool.execute.before/after`, `session.idle/deleted` | Plugin injects env directly into tool execution context |
| **Other CLIs** | `zeroside wrap -- <cmd>` | Wrapper process lifecycle (works on crash / `Ctrl+C`) | Inherited directly from wrapper process (+ Linux cgroup v2) |

---

## 6. Storage Model (SQLite WAL Ledger)

Persisted at `~/.zeroside/ledger.db` in SQLite **WAL mode** with `busy_timeout = 5000ms` so concurrent hooks, CLI invocations, and `zerosided` operate safely without file-lock corruption.

```sql
CREATE TABLE gc_roots (
    id              TEXT PRIMARY KEY,          -- ULID (matches ZEROSIDE_SESSION_ID for sessions)
    kind            TEXT NOT NULL,             -- session | worktree | user_pin
    agent_type      TEXT,                      -- claude | codex | cursor | opencode | wrap
    root_pid        INTEGER,
    repo_root       TEXT,
    worktree_path   TEXT,
    prefix_dir      TEXT,
    status          TEXT NOT NULL,             -- active | ended | crashed | cleaned
    created_at      INTEGER NOT NULL,
    last_seen_at    INTEGER NOT NULL,
    ended_at        INTEGER
);

CREATE TABLE resources (
    id              TEXT PRIMARY KEY,          -- ULID
    provider        TEXT NOT NULL,             -- process | docker | worktree | simulator | brew | ...
    kind            TEXT NOT NULL,             -- process | port | container | volume | worktree | pkg | fs_entry | rc_hunk | ...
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
    action          TEXT NOT NULL,             -- kill | uninstall | trash | revert_hunk | docker_down | sim_shutdown | worktree_remove | promote
    trash_path      TEXT,                      -- quarantine directory under ~/.zeroside/trash/<id>/
    undo_recipe     TEXT,                      -- JSON instructions for `zeroside undo`
    status          TEXT NOT NULL,             -- success | dry_run | failed | undone
    error_message   TEXT,
    executed_at     INTEGER NOT NULL
);
```

---

## 7. Safety Model & Policy Engine

### Policy Matrix (`Confidence × Risk`)

Default decisions (overridable in `~/.zeroside/config.toml` and repo-level `.zeroside.toml`):

| Confidence \ Risk | Low (Session prefix, `TMPDIR`, stateless orphan processes) | Medium (Unreferenced containers, global pkgs, clean worktrees) | High (Dirty worktrees, RC edits, named volumes, system services) |
| :--- | :--- | :--- | :--- |
| **Exact** (Env cookie / cgroup / prefix) | `AutoClean` | `SoftTrash` / `AutoClean` | `PromptReview` |
| **High** (Exclusive hook snapshot diff) | `AutoClean` | `SoftTrash` / `PromptReview` | `PromptReview` |
| **Medium / Heuristic** (Overlapping window / zero-setup scan) | `PromptReview` | `PromptReview` | `ReportOnly` |

### Hard Safety Fuses

1. **Soft-Delete Quarantine (`~/.zeroside/trash/`)**: File and directory deletions move assets into a timestamped quarantine folder alongside a manifest for 7 days by default. `zeroside undo <receipt_id>` restores original paths, permissions, or re-applies reverted config hunks.
2. **Contextual Dotfile Hunk Revert**: Reverting `.zshrc`/`.bashrc` never overwrites the whole file. It matches exact added lines plus surrounding context; if the user subsequently edited the same block, automatic revert aborts safely and displays the diff.
3. **Git Safety Gate**: Before removing any worktree, `zeroside` inspects `git status --porcelain=v2 -b` and upstream ahead counts. Dirty or unpushed worktrees are **never** auto-deleted; users may skip them or archive a `git bundle` into quarantine first.
4. **Promote-to-Keep (`zeroside promote`)**: Graduates a tracked package or asset into a `UserPinned` root (and optionally installs an ephemeral-prefix binary onto the host), permanently excluding it from GC.

---

## 8. Technology Stack & Workspace Layout

### Why Rust

- **Native macOS/Linux OS introspection without CGO or subprocess churn**:
  - `sysinfo`: cross-platform process `environ()` (macOS `KERN_PROCARGS2` + Linux `/proc/<pid>/environ`), `cwd()`, `parent()`, CPU, and RSS memory.
  - `listeners`: cross-platform `PID <-> listening socket/port` lookup without spawning `lsof`.
- **Pure-Rust Shell AST parsing**: `brush-parser` (used by Zed and Vite+) parses full POSIX/Bash syntax with zero C build dependencies.
- **Minimal resource footprint**: A tool designed to reclaim wasted CPU & RAM should itself launch in **~2ms** for hooks and idle at **~3–6MB RSS** as a daemon.
- **Pragmatic CLI delegation where native tools are canonical**:
  - **Git**: Shells out to `git worktree list --porcelain` and `git status --porcelain=v2` rather than embedding `libgit2` (guarantees 100% parity with user git config, submodules, and worktree extensions).
  - **Simulators**: Uses `xcrun simctl list devices booted -j` / `adb devices`.
  - **Containers**: Uses `bollard` over Docker-compatible Unix sockets (Docker Desktop, OrbStack, Colima, Podman).
- **Low-friction community extensibility**: Core OS probes live in Rust; long-tail package managers and scripts are defined as **Declarative TOML Provider Specs** under `providers/`, enabling community PRs without writing Rust.

### Cargo Workspace Topology

```text
zeroside/
├── Cargo.toml                  # Workspace manifest
├── docs/
│   └── architecture.md         # This document
├── providers/                  # Built-in declarative TOML provider specs
│   ├── brew.toml
│   ├── npm-global.toml
│   ├── uv-tool.toml
│   ├── cargo-install.toml
│   └── curl-sh.toml
└── crates/
    ├── zeroside-core/          # Domain models, GC Ownership Graph, SQLite WAL ledger, Policy, Trash/Undo, Config
    ├── zeroside-ast/           # Shell command intent analyzer powered by brush-parser
    ├── zeroside-providers/     # ResourceProvider trait, native providers (process/docker/worktree/simulator), TOML spec loader
    ├── zeroside-adapters/      # Agent hook installers & JSON payload adapters (Claude Code, Codex, Cursor, OpenCode)
    └── zeroside-cli/           # Single binary CLI entrypoint (scan, clean, init, hook, daemon, wrap, ui, promote, undo, mcp)
```

---

## 9. Delivery Roadmap

- **v0.1 — Zero-Setup GC (MVP)**
  - `zeroside-core` GC Ownership Graph + SQLite WAL ledger + quarantine trash & undo.
  - Native P0 providers: `process` (zombie MCP servers, orphan dev servers, squatted ports), `worktree` (linked process detection + Git Safety Gate), `docker` (orphaned containers/compose stacks), `simulator` (booted idle iOS Simulators & Android Emulators).
  - Commands: `zeroside scan`, `zeroside clean [--dry-run] [-i]`, `zeroside undo`.
- **v0.2 — Agent Workflow Hooks & Ephemeral Toolchain**
  - `zeroside init` for Claude Code, Codex CLI, Cursor, and OpenCode.
  - `brush-parser` fast-path hook engine + Ephemeral Prefix routing + `zeroside promote`.
  - Declarative TOML provider engine + Homebrew leaf diff + `curl | sh` watchlist & Shell RC hunk revert.
- **v0.3 — Daemon, TUI & Agent Cooperation**
  - `zeroside daemon` (`kqueue`/`pidfd` root watching, Docker Events stream, grace-period GC & notifications).
  - `zeroside ui` interactive `ratatui` dashboard grouped by Session & Worktree.
  - `zeroside mcp` + `SKILL.md` and `zeroside wrap` (with Linux cgroups v2 scope isolation).
