use anyhow::{Result, bail};
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, Borders, Cell, Clear, Paragraph, Row, Table, TableState, Tabs, Wrap,
};
use ratatui::{Frame, Terminal};
use std::collections::{HashMap, HashSet};
use std::io::{self, IsTerminal};
use std::path::PathBuf;
use std::time::Duration;
use zeroside_core::{
    CleanupMode, Ledger, PolicyDecision, PolicyEngine, ReceiptStatus, ResourceKind, ResourceRecord,
    ResourceState, short_id,
};
use zeroside_providers::{CleanupContext, ProviderRegistry, ScanContext};

const FILTER_TABS: &[(&str, Option<&str>)] = &[
    ("All", None),
    ("worktree", Some("worktree")),
    ("process", Some("process")),
    ("vm", Some("vm")),
    ("docker", Some("docker")),
    ("simulator", Some("simulator")),
    ("temp", Some("temp")),
    ("cache", Some("cache")),
    ("curl-sh", Some("curl-sh")),
    ("brew", Some("brew")),
    ("npm-global", Some("npm-global")),
    ("uv-tool", Some("uv-tool")),
    ("cargo-install", Some("cargo-install")),
];

#[derive(Debug, Clone)]
pub struct TuiItem {
    pub record: ResourceRecord,
    pub decision: PolicyDecision,
    pub reason: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    /// Stage 1/3: Filter and multi-select side effects.
    Select,
    /// Stage 2/3: Review grouped action plan before execution (can go back with `b`/`Esc`).
    ConfirmClean { force: bool },
    /// Stage 2/3: Review items to pin permanently before execution.
    ConfirmPromote,
}

#[derive(Debug, Clone, Default)]
pub struct TuiRunSummary {
    pub cleaned_items: Vec<String>,
    pub promoted_items: Vec<String>,
    pub failed_items: Vec<(String, String)>,
    pub undo_receipts: Vec<(String, String)>,
    pub reclaimed_mem_bytes: u64,
    pub reclaimed_disk_bytes: u64,
}

impl TuiRunSummary {
    pub fn has_activity(&self) -> bool {
        !self.cleaned_items.is_empty()
            || !self.promoted_items.is_empty()
            || !self.failed_items.is_empty()
    }

    /// Prints a crisp, wizard-style closing summary to normal terminal scrollback
    /// after leaving alternate screen so undo commands remain copyable.
    pub fn print_closing_summary(&self) {
        if !self.has_activity() {
            println!("zeroside: exited without making changes.");
            return;
        }
        println!();
        println!(
            "  ✓ zeroside session complete (reclaimed {} RAM, {} disk)",
            crate::format_bytes(self.reclaimed_mem_bytes),
            crate::format_bytes(self.reclaimed_disk_bytes)
        );
        if !self.cleaned_items.is_empty() {
            println!("  • Cleaned {} item(s):", self.cleaned_items.len());
            for name in &self.cleaned_items {
                println!("      - {name}");
            }
        }
        if !self.promoted_items.is_empty() {
            println!(
                "  • Promoted {} item(s) permanently:",
                self.promoted_items.len()
            );
            for name in &self.promoted_items {
                println!("      - {name}");
            }
        }
        if !self.undo_receipts.is_empty() {
            println!("  • Recoverable backups (quarantine trash / git bundle):");
            for (rcpt_short, name) in &self.undo_receipts {
                println!("      zeroside undo {rcpt_short}   # {name}");
            }
        }
        if !self.failed_items.is_empty() {
            println!("  ⚠ Still to handle by hand ({}):", self.failed_items.len());
            for (name, reason) in &self.failed_items {
                println!("      - {name}: {reason}");
            }
        }
        println!();
    }
}

/// Pure, unit-testable state machine backing the interactive batch wizard TUI.
pub struct AppState {
    pub items: Vec<TuiItem>,
    pub selected_ids: HashSet<String>,
    pub active_tab: usize,
    pub cursor: usize,
    pub stage: Stage,
    pub status_message: String,
    pub summary: TuiRunSummary,
}

impl AppState {
    pub fn new(items: Vec<TuiItem>, initial_provider: Option<&str>) -> Self {
        let active_tab = initial_provider
            .and_then(|p| FILTER_TABS.iter().position(|(_, f)| *f == Some(p)))
            .unwrap_or(0);

        // Pre-select safe AutoClean/SoftTrash candidates for fast one-key cleanup,
        // while keeping PromptReview/ReportOnly items unchecked until explicitly chosen.
        let mut selected_ids = HashSet::new();
        for item in &items {
            if matches!(
                item.decision,
                PolicyDecision::AutoClean | PolicyDecision::SoftTrash
            ) {
                selected_ids.insert(item.record.id.clone());
            }
        }

        let status_message = if selected_ids.is_empty() {
            "Space: toggle | a: all | s: safe | c/Enter: batch clean | p: batch promote | q: quit"
                .into()
        } else {
            format!(
                "Pre-selected {} safe AutoClean item(s). Space to toggle, Enter/c to review & clean, p to promote.",
                selected_ids.len()
            )
        };

        Self {
            items,
            selected_ids,
            active_tab,
            cursor: 0,
            stage: Stage::Select,
            status_message,
            summary: TuiRunSummary::default(),
        }
    }

    pub fn active_filter(&self) -> Option<&'static str> {
        FILTER_TABS.get(self.active_tab).and_then(|(_, f)| *f)
    }

    pub fn visible_indices(&self) -> Vec<usize> {
        let filter = self.active_filter();
        self.items
            .iter()
            .enumerate()
            .filter(|(_, item)| filter.is_none_or(|f| item.record.provider == f))
            .map(|(i, _)| i)
            .collect()
    }

    pub fn clamp_cursor(&mut self) {
        let len = self.visible_indices().len();
        if len == 0 {
            self.cursor = 0;
        } else if self.cursor >= len {
            self.cursor = len - 1;
        }
    }

    pub fn current_item(&self) -> Option<&TuiItem> {
        let visible = self.visible_indices();
        let idx = *visible.get(self.cursor)?;
        self.items.get(idx)
    }

    pub fn move_down(&mut self) {
        let len = self.visible_indices().len();
        if len > 0 {
            self.cursor = (self.cursor + 1) % len;
        }
    }

    pub fn move_up(&mut self) {
        let len = self.visible_indices().len();
        if len > 0 {
            self.cursor = if self.cursor == 0 {
                len - 1
            } else {
                self.cursor - 1
            };
        }
    }

    pub fn next_tab(&mut self) {
        self.active_tab = (self.active_tab + 1) % FILTER_TABS.len();
        self.cursor = 0;
        self.clamp_cursor();
    }

    pub fn prev_tab(&mut self) {
        self.active_tab = if self.active_tab == 0 {
            FILTER_TABS.len() - 1
        } else {
            self.active_tab - 1
        };
        self.cursor = 0;
        self.clamp_cursor();
    }

    pub fn set_tab(&mut self, tab: usize) {
        if tab < FILTER_TABS.len() {
            self.active_tab = tab;
            self.cursor = 0;
            self.clamp_cursor();
        }
    }

    pub fn toggle_current(&mut self) {
        if let Some(id) = self.current_item().map(|i| i.record.id.clone())
            && !self.selected_ids.remove(&id)
        {
            self.selected_ids.insert(id);
        }
    }

    /// Toggles selection of all items in the current filter view.
    pub fn toggle_all_visible(&mut self) {
        let visible_ids: Vec<String> = self
            .visible_indices()
            .into_iter()
            .map(|i| self.items[i].record.id.clone())
            .collect();
        if visible_ids.is_empty() {
            return;
        }
        let all_selected = visible_ids.iter().all(|id| self.selected_ids.contains(id));
        if all_selected {
            for id in visible_ids {
                self.selected_ids.remove(&id);
            }
            self.status_message = "Cleared selection in current view.".into();
        } else {
            let count = visible_ids.len();
            for id in visible_ids {
                self.selected_ids.insert(id);
            }
            self.status_message = format!("Selected all {count} item(s) in current view.");
        }
    }

    /// Replaces selection with only AutoClean / SoftTrash items in the current view.
    pub fn select_safe_visible(&mut self) {
        self.selected_ids.clear();
        for idx in self.visible_indices() {
            let item = &self.items[idx];
            if matches!(
                item.decision,
                PolicyDecision::AutoClean | PolicyDecision::SoftTrash
            ) {
                self.selected_ids.insert(item.record.id.clone());
            }
        }
        self.status_message = format!(
            "Selected {} safe AutoClean/SoftTrash item(s).",
            self.selected_ids.len()
        );
    }

    pub fn clear_selection(&mut self) {
        self.selected_ids.clear();
        self.status_message = "Cleared all selections.".into();
    }

    /// Returns all checked items, or (when none are checked) the item under the cursor.
    pub fn action_targets(&self) -> Vec<&TuiItem> {
        if !self.selected_ids.is_empty() {
            self.items
                .iter()
                .filter(|i| self.selected_ids.contains(&i.record.id))
                .collect()
        } else if let Some(cur) = self.current_item() {
            vec![cur]
        } else {
            Vec::new()
        }
    }

    pub fn action_target_ids(&self) -> Vec<String> {
        self.action_targets()
            .into_iter()
            .map(|i| i.record.id.clone())
            .collect()
    }

    pub fn selected_footprint(&self) -> (usize, u64, u64) {
        let mut count = 0usize;
        let mut mem = 0u64;
        let mut disk = 0u64;
        for item in &self.items {
            if self.selected_ids.contains(&item.record.id) {
                count += 1;
                mem = mem.saturating_add(item.record.memory_bytes);
                disk = disk.saturating_add(item.record.disk_bytes);
            }
        }
        (count, mem, disk)
    }

    pub fn remove_items(&mut self, ids: &HashSet<String>) {
        self.items.retain(|i| !ids.contains(&i.record.id));
        for id in ids {
            self.selected_ids.remove(id);
        }
        self.clamp_cursor();
    }

    pub fn count_for_filter(&self, filter: Option<&str>) -> usize {
        self.items
            .iter()
            .filter(|i| filter.is_none_or(|f| i.record.provider == f))
            .count()
    }
}

struct TerminalGuard;

impl TerminalGuard {
    fn enter() -> Result<Terminal<CrosstermBackend<io::Stdout>>> {
        enable_raw_mode()?;
        let mut stdout = io::stdout();
        execute!(stdout, EnterAlternateScreen)?;
        let backend = CrosstermBackend::new(stdout);
        let terminal = Terminal::new(backend)?;
        Ok(terminal)
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen);
    }
}

#[derive(Debug, Clone)]
pub struct TuiLaunchOptions {
    pub repo: Option<PathBuf>,
    pub explicit_repo: bool,
    pub workspace_dirs: Vec<PathBuf>,
    pub include_global_roots: bool,
    pub provider_filters: Vec<String>,
    pub no_rescan: bool,
    pub force_default: bool,
    pub sessions_dir: Option<PathBuf>,
    pub temp_patterns: Vec<String>,
    pub watchlist_paths: Vec<String>,
    pub shell_rc_files: Vec<String>,
    pub pinned_targets: Vec<String>,
}

pub async fn run_interactive_tui(
    ledger: &Ledger,
    registry: &ProviderRegistry,
    cleanup_ctx: &CleanupContext,
    opts: TuiLaunchOptions,
) -> Result<TuiRunSummary> {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        bail!(
            "interactive mode requires a TTY terminal (use `zeroside clean --apply --yes` for non-interactive cleanup)"
        );
    }

    let items = load_tui_items(ledger, registry, &opts).await?;
    let initial_provider = (opts.provider_filters.len() == 1)
        .then(|| opts.provider_filters[0].as_str());
    let mut app = AppState::new(items, initial_provider);

    {
        let _guard = TerminalGuard;
        let mut terminal = TerminalGuard::enter()?;

        loop {
            terminal.draw(|f| draw_ui(f, &app))?;

            if !event::poll(Duration::from_millis(120))? {
                continue;
            }
            let Event::Key(key) = event::read()? else {
                continue;
            };
            if key.kind != KeyEventKind::Press {
                continue;
            }

            if handle_key_event(key, &mut app, ledger, registry, cleanup_ctx, &opts).await? {
                break;
            }
        }
    }

    // Alternate screen is now restored — print crisp copyable closing summary into scrollback.
    app.summary.print_closing_summary();
    Ok(app.summary)
}

async fn handle_key_event(
    key: KeyEvent,
    app: &mut AppState,
    ledger: &Ledger,
    registry: &ProviderRegistry,
    cleanup_ctx: &CleanupContext,
    opts: &TuiLaunchOptions,
) -> Result<bool> {
    if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
        return Ok(true);
    }

    match app.stage {
        Stage::ConfirmClean { force } => {
            match key.code {
                KeyCode::Char('y') | KeyCode::Char('Y') | KeyCode::Enter => {
                    app.stage = Stage::Select;
                    execute_batch_clean(app, ledger, registry, cleanup_ctx, force).await?;
                }
                KeyCode::Char('f') | KeyCode::Char('F') => {
                    app.stage = Stage::Select;
                    execute_batch_clean(app, ledger, registry, cleanup_ctx, true).await?;
                }
                KeyCode::Char('b') | KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc => {
                    app.stage = Stage::Select;
                    app.status_message = "Returned to selection (no changes made).".into();
                }
                _ => {}
            }
            return Ok(false);
        }
        Stage::ConfirmPromote => {
            match key.code {
                KeyCode::Char('y') | KeyCode::Char('Y') | KeyCode::Enter => {
                    app.stage = Stage::Select;
                    execute_batch_promote(app, ledger)?;
                }
                KeyCode::Char('b') | KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc => {
                    app.stage = Stage::Select;
                    app.status_message = "Returned to selection (no changes made).".into();
                }
                _ => {}
            }
            return Ok(false);
        }
        Stage::Select => {}
    }

    match key.code {
        KeyCode::Char('q') | KeyCode::Esc => return Ok(true),
        KeyCode::Down | KeyCode::Char('j') => app.move_down(),
        KeyCode::Up | KeyCode::Char('k') => app.move_up(),
        KeyCode::Char(' ') => {
            app.toggle_current();
            app.move_down();
        }
        KeyCode::Char('a') => app.toggle_all_visible(),
        KeyCode::Char('s') => app.select_safe_visible(),
        KeyCode::Char('n') => app.clear_selection(),
        KeyCode::Tab | KeyCode::Right | KeyCode::Char('l') => app.next_tab(),
        KeyCode::BackTab | KeyCode::Left | KeyCode::Char('h') => app.prev_tab(),
        KeyCode::Char('1') => app.set_tab(0),
        KeyCode::Char('2') => app.set_tab(1),
        KeyCode::Char('3') => app.set_tab(2),
        KeyCode::Char('4') => app.set_tab(3),
        KeyCode::Char('5') => app.set_tab(4),
        KeyCode::Char('6') => app.set_tab(5),
        KeyCode::Char('7') => app.set_tab(6),
        KeyCode::Char('8') => app.set_tab(7),
        KeyCode::Char('9') => app.set_tab(8),
        KeyCode::Char('c') | KeyCode::Enter => {
            if app.action_target_ids().is_empty() {
                app.status_message = "Nothing selected to clean.".into();
            } else {
                app.stage = Stage::ConfirmClean {
                    force: opts.force_default,
                };
            }
        }
        KeyCode::Char('p') => {
            if app.action_target_ids().is_empty() {
                app.status_message = "Nothing selected to promote.".into();
            } else {
                app.stage = Stage::ConfirmPromote;
            }
        }
        KeyCode::Char('r') => {
            let mut rescan_opts = opts.clone();
            rescan_opts.no_rescan = false;
            let items = load_tui_items(ledger, registry, &rescan_opts).await?;
            let current_tab = app.active_tab;
            let prev_summary = app.summary.clone();
            *app = AppState::new(items, None);
            app.active_tab = current_tab;
            app.clamp_cursor();
            app.summary = prev_summary;
            app.status_message = format!("Rescanned host: {} candidate(s) found.", app.items.len());
        }
        _ => {}
    }

    Ok(false)
}

async fn execute_batch_clean(
    app: &mut AppState,
    ledger: &Ledger,
    registry: &ProviderRegistry,
    cleanup_ctx: &CleanupContext,
    force: bool,
) -> Result<()> {
    let target_ids = app.action_target_ids();
    let mut removed = HashSet::new();
    let mut ok_count = 0usize;
    let mut fail_count = 0usize;
    let mut last_undo: Option<String> = None;

    let mode = if force {
        CleanupMode::Force
    } else {
        CleanupMode::SoftTrash
    };

    for id in target_ids {
        let Some(item) = app.items.iter().find(|i| i.record.id == id).cloned() else {
            continue;
        };
        let Some(provider) = registry.get(&item.record.provider) else {
            fail_count += 1;
            app.summary.failed_items.push((
                item.record.display_name,
                format!("unknown provider `{}`", item.record.provider),
            ));
            continue;
        };

        let rcpt = provider.cleanup(&item.record, mode, cleanup_ctx).await?;
        ledger.record_receipt(&rcpt)?;

        if rcpt.status == ReceiptStatus::Success {
            let new_state = if rcpt.trash_path.is_some() {
                let short = short_id(&rcpt.id).to_string();
                last_undo = Some(short.clone());
                app.summary
                    .undo_receipts
                    .push((short, item.record.display_name.clone()));
                ResourceState::Quarantined
            } else {
                ResourceState::Cleaned
            };
            ledger.set_resource_state(&item.record.id, new_state)?;
            app.summary.reclaimed_mem_bytes = app
                .summary
                .reclaimed_mem_bytes
                .saturating_add(item.record.memory_bytes);
            app.summary.reclaimed_disk_bytes = app
                .summary
                .reclaimed_disk_bytes
                .saturating_add(item.record.disk_bytes);
            app.summary.cleaned_items.push(format!(
                "[{}] {}",
                item.record.provider, item.record.display_name
            ));
            removed.insert(item.record.id);
            ok_count += 1;
        } else {
            fail_count += 1;
            let err = rcpt
                .error_message
                .unwrap_or_else(|| "cleanup failed".into());
            app.summary
                .failed_items
                .push((item.record.display_name, err));
        }
    }

    app.remove_items(&removed);

    let mut msg = format!("✓ Batch clean: {ok_count} cleaned, {fail_count} failed.");
    if let Some(undo_id) = last_undo {
        msg.push_str(&format!(" Undo: `zeroside undo {undo_id}`"));
    }
    msg.push_str(" (Press 'q' for full summary)");
    app.status_message = msg;
    Ok(())
}

fn execute_batch_promote(app: &mut AppState, ledger: &Ledger) -> Result<()> {
    let target_ids = app.action_target_ids();
    let mut removed = HashSet::new();
    let mut promoted = 0usize;

    for id in target_ids {
        if let Some(rec) = ledger.promote_resource(&id)? {
            app.summary
                .promoted_items
                .push(format!("[{}] {}", rec.provider, rec.display_name));
            removed.insert(id);
            promoted += 1;
        }
    }

    app.remove_items(&removed);
    app.status_message = format!(
        "✓ Promoted {promoted} item(s) permanently — excluded from future GC. (Press 'q' for summary)"
    );
    Ok(())
}

async fn load_tui_items(
    ledger: &Ledger,
    registry: &ProviderRegistry,
    opts: &TuiLaunchOptions,
) -> Result<Vec<TuiItem>> {
    let mut reasons_by_key: HashMap<(String, String), String> = HashMap::new();

    let (mut promoted_targets, promoted_prefix_dirs) = ledger.list_promoted_targets()?;
    for pinned in &opts.pinned_targets {
        promoted_targets.insert(pinned.clone());
    }

    if !opts.no_rescan {
        eprintln!("zeroside: scanning host side effects...");
        let active_session_ids = ledger
            .list_roots(Some(zeroside_core::RootStatus::Active))?
            .into_iter()
            .map(|r| r.id)
            .collect();
        let repo_root = opts
            .repo
            .clone()
            .or_else(|| std::env::current_dir().ok());
        let ctx = ScanContext {
            repo_root,
            explicit_repo: opts.explicit_repo,
            active_session_ids,
            include_global_roots: opts.include_global_roots,
            workspace_dirs: opts.workspace_dirs.clone(),
            stale_worktrees: Vec::new(),
            sessions_dir: opts.sessions_dir.clone(),
            temp_patterns: opts.temp_patterns.clone(),
            watchlist_paths: opts.watchlist_paths.clone(),
            shell_rc_files: opts.shell_rc_files.clone(),
            promoted_targets: promoted_targets.clone(),
            promoted_prefix_dirs,
        };
        let mut findings = crate::scan_with_provider_filters(registry, &ctx, &opts.provider_filters)
            .await?;
        if opts.explicit_repo
            && let Some(ref repo_path) = opts.repo
        {
            findings.retain(|f| {
                crate::matches_repo_filter_parts(&f.provider, &f.rollback_recipe, repo_path)
            });
        }
        for f in &findings {
            reasons_by_key.insert(
                (f.provider.clone(), f.target_key.clone()),
                f.reason.clone(),
            );
        }
        let _ = ledger.sync_discovered(&findings)?;
    }

    let policy = PolicyEngine::new();
    let mut records = ledger.find_unreachable_resources()?;
    records.retain(|r| {
        if crate::is_pinned_record(r, &promoted_targets) {
            return false;
        }
        if !opts.provider_filters.is_empty()
            && !opts.provider_filters.iter().any(|p| p == &r.provider)
        {
            return false;
        }
        if !opts.include_global_roots && r.provider == "cache" {
            return false;
        }
        if let Some(ref repo_path) = opts.repo
            && !crate::matches_repo_filter(r, repo_path)
        {
            return false;
        }
        !crate::is_stale_missing_resource(r)
    });

    let items = records
        .into_iter()
        .map(|record| {
            let decision = policy.evaluate(record.confidence, record.risk_level);
            let reason = reasons_by_key
                .get(&(record.provider.clone(), record.target_key.clone()))
                .cloned()
                .unwrap_or_else(|| crate::fallback_reason(&record));
            TuiItem {
                record,
                decision,
                reason,
            }
        })
        .collect();

    Ok(items)
}

fn is_recoverable_item(item: &TuiItem) -> bool {
    matches!(
        item.record.kind,
        ResourceKind::Worktree
            | ResourceKind::Cache
            | ResourceKind::FsEntry
            | ResourceKind::EphemeralPrefix
            | ResourceKind::RcHunk
    )
}

fn draw_ui(f: &mut Frame<'_>, app: &AppState) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3), // Stage banner + live totals
            Constraint::Length(3), // Filter tabs
            Constraint::Min(8),    // Multi-select table
            Constraint::Length(7), // Focused item inspector
            Constraint::Length(3), // Status & keybindings
        ])
        .split(f.area());

    draw_header(f, chunks[0], app);
    draw_tabs(f, chunks[1], app);
    draw_table(f, chunks[2], app);
    draw_inspector(f, chunks[3], app);
    draw_footer(f, chunks[4], app);

    if app.stage != Stage::Select {
        draw_confirm_stage(f, app);
    }
}

fn draw_header(f: &mut Frame<'_>, area: Rect, app: &AppState) {
    let (sel_count, sel_mem, sel_disk) = app.selected_footprint();
    let total_mem: u64 = app.items.iter().map(|i| i.record.memory_bytes).sum();
    let total_disk: u64 = app.items.iter().map(|i| i.record.disk_bytes).sum();

    let stage_label = match app.stage {
        Stage::Select => "▸ Stage 1/3 · Select side effects",
        Stage::ConfirmClean { .. } => "▸ Stage 2/3 · Review & Confirm Clean",
        Stage::ConfirmPromote => "▸ Stage 2/3 · Review & Confirm Promote",
    };

    let line = Line::from(vec![
        Span::styled(
            " zeroside ",
            Style::default()
                .fg(Color::Black)
                .bg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!(" {stage_label}   "),
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(format!(
            "Total: {} ({} RAM, {} disk)  |  ",
            app.items.len(),
            crate::format_bytes(total_mem),
            crate::format_bytes(total_disk)
        )),
        Span::styled(
            format!(
                "Selected: {} ({} RAM, {} disk)",
                sel_count,
                crate::format_bytes(sel_mem),
                crate::format_bytes(sel_disk)
            ),
            Style::default()
                .fg(if sel_count > 0 {
                    Color::Green
                } else {
                    Color::DarkGray
                })
                .add_modifier(Modifier::BOLD),
        ),
    ]);

    let header = Paragraph::new(line)
        .block(Block::default().borders(Borders::ALL).title(" Host-Native Agent GC "));
    f.render_widget(header, area);
}

fn draw_tabs(f: &mut Frame<'_>, area: Rect, app: &AppState) {
    let titles: Vec<Line<'_>> = FILTER_TABS
        .iter()
        .enumerate()
        .map(|(idx, (label, filter))| {
            let count = app.count_for_filter(*filter);
            Line::from(format!("{}:{} ({})", idx + 1, label, count))
        })
        .collect();

    let tabs = Tabs::new(titles)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Filter (Tab / ←→ / 1-9) "),
        )
        .select(app.active_tab)
        .highlight_style(
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD | Modifier::UNDERLINED),
        );
    f.render_widget(tabs, area);
}

fn draw_table(f: &mut Frame<'_>, area: Rect, app: &AppState) {
    let visible = app.visible_indices();

    let header = Row::new([
        Cell::from("Sel"),
        Cell::from("ID"),
        Cell::from("Provider"),
        Cell::from("Resource"),
        Cell::from("RAM"),
        Cell::from("Disk"),
        Cell::from("Policy"),
    ])
    .style(
        Style::default()
            .fg(Color::Yellow)
            .add_modifier(Modifier::BOLD),
    );

    let rows: Vec<Row<'_>> = visible
        .iter()
        .map(|&idx| {
            let item = &app.items[idx];
            let checked = app.selected_ids.contains(&item.record.id);
            let check_cell = if checked {
                Cell::from("[x]").style(
                    Style::default()
                        .fg(Color::Green)
                        .add_modifier(Modifier::BOLD),
                )
            } else {
                Cell::from("[ ]").style(Style::default().fg(Color::DarkGray))
            };

            let policy_style = match item.decision {
                PolicyDecision::AutoClean | PolicyDecision::SoftTrash => {
                    Style::default().fg(Color::Green)
                }
                PolicyDecision::PromptReview => Style::default().fg(Color::Yellow),
                PolicyDecision::ReportOnly => Style::default().fg(Color::Red),
            };

            let provider_style = match item.record.provider.as_str() {
                "worktree" => Style::default().fg(Color::Magenta),
                "process" => Style::default().fg(Color::Cyan),
                "vm" => Style::default().fg(Color::LightCyan),
                "docker" => Style::default().fg(Color::Blue),
                "simulator" => Style::default().fg(Color::LightYellow),
                "temp" => Style::default().fg(Color::Yellow),
                "cache" => Style::default().fg(Color::LightGreen),
                "curl-sh" => Style::default().fg(Color::LightRed),
                "brew" | "npm-global" | "uv-tool" | "cargo-install" => {
                    Style::default().fg(Color::Green)
                }
                _ => Style::default(),
            };

            Row::new([
                check_cell,
                Cell::from(short_id(&item.record.id).to_string()),
                Cell::from(item.record.provider.clone()).style(provider_style),
                Cell::from(item.record.display_name.clone()),
                Cell::from(crate::format_bytes(item.record.memory_bytes)),
                Cell::from(crate::format_bytes(item.record.disk_bytes)),
                Cell::from(format!("{:?}", item.decision)).style(policy_style),
            ])
        })
        .collect();

    let widths = [
        Constraint::Length(4),
        Constraint::Length(9),
        Constraint::Length(10),
        Constraint::Min(26),
        Constraint::Length(10),
        Constraint::Length(10),
        Constraint::Length(13),
    ];

    let title = if visible.is_empty() {
        " Side Effects (clean!) ".to_string()
    } else {
        format!(" Side Effects ({}/{}) ", app.cursor + 1, visible.len())
    };

    let table = Table::new(rows, widths)
        .header(header)
        .block(Block::default().borders(Borders::ALL).title(title))
        .row_highlight_style(
            Style::default()
                .bg(Color::DarkGray)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("▶ ");

    let mut state = TableState::default();
    if !visible.is_empty() {
        state.select(Some(app.cursor));
    }
    f.render_stateful_widget(table, area, &mut state);
}

fn draw_inspector(f: &mut Frame<'_>, area: Rect, app: &AppState) {
    let lines = if let Some(item) = app.current_item() {
        let mut out = vec![
            Line::from(vec![
                Span::styled("Target: ", Style::default().add_modifier(Modifier::BOLD)),
                Span::raw(item.record.target_key.clone()),
            ]),
            Line::from(vec![
                Span::styled("Reason: ", Style::default().add_modifier(Modifier::BOLD)),
                Span::raw(item.reason.clone()),
            ]),
            Line::from(vec![
                Span::styled("Detail: ", Style::default().add_modifier(Modifier::BOLD)),
                Span::raw(format!(
                    "id={} | kind={} | confidence={:?} | risk={:?} | recoverable={}",
                    item.record.id,
                    item.record.kind.as_str(),
                    item.record.confidence,
                    item.record.risk_level,
                    if is_recoverable_item(item) {
                        "yes (trash/bundle)"
                    } else {
                        "no (process/service stop)"
                    }
                )),
            ]),
        ];
        if let Some(cmd) = &item.record.trigger_cmd {
            out.push(Line::from(vec![
                Span::styled("Cmd:    ", Style::default().add_modifier(Modifier::BOLD)),
                Span::raw(cmd.clone()),
            ]));
        }
        out
    } else {
        vec![Line::from(
            "No items in current filter view. Press Tab to switch or 'q' to finish.",
        )]
    };

    let inspector = Paragraph::new(lines)
        .wrap(Wrap { trim: true })
        .block(Block::default().borders(Borders::ALL).title(" Inspector "));
    f.render_widget(inspector, area);
}

fn draw_footer(f: &mut Frame<'_>, area: Rect, app: &AppState) {
    let text = vec![Line::from(vec![
        Span::styled(
            " Space ",
            Style::default().fg(Color::Black).bg(Color::White),
        ),
        Span::raw(" Toggle  "),
        Span::styled(" a ", Style::default().fg(Color::Black).bg(Color::White)),
        Span::raw(" All  "),
        Span::styled(" s ", Style::default().fg(Color::Black).bg(Color::White)),
        Span::raw(" Safe  "),
        Span::styled(" n ", Style::default().fg(Color::Black).bg(Color::White)),
        Span::raw(" None  "),
        Span::styled(
            " c/Enter ",
            Style::default().fg(Color::Black).bg(Color::Green),
        ),
        Span::raw(" Batch Clean  "),
        Span::styled(
            " p ",
            Style::default().fg(Color::Black).bg(Color::Cyan),
        ),
        Span::raw(" Batch Promote  "),
        Span::styled(" r ", Style::default().fg(Color::Black).bg(Color::White)),
        Span::raw(" Rescan  "),
        Span::styled(" q ", Style::default().fg(Color::Black).bg(Color::White)),
        Span::raw(" Quit"),
    ])];

    let footer = Paragraph::new(text).block(
        Block::default()
            .borders(Borders::ALL)
            .title(format!(" {} ", app.status_message)),
    );
    f.render_widget(footer, area);
}

fn draw_confirm_stage(f: &mut Frame<'_>, app: &AppState) {
    let area = centered_rect(76, 60, f.area());
    f.render_widget(Clear, area);

    let targets = app.action_targets();
    let count = targets.len();
    let mem: u64 = targets.iter().map(|i| i.record.memory_bytes).sum();
    let disk: u64 = targets.iter().map(|i| i.record.disk_bytes).sum();

    let (title, body) = match app.stage {
        Stage::ConfirmClean { force } => {
            let recoverable = targets.iter().filter(|i| is_recoverable_item(i)).count();
            let irreversible = count.saturating_sub(recoverable);
            let high_risk = targets
                .iter()
                .filter(|i| i.decision == PolicyDecision::ReportOnly)
                .count();

            let mut lines = vec![
                Line::from(Span::styled(
                    format!(
                        "▸ Stage 2/3 · Review & Confirm Clean — {count} item(s) ({} RAM, {} disk)",
                        crate::format_bytes(mem),
                        crate::format_bytes(disk)
                    ),
                    Style::default()
                        .fg(Color::Cyan)
                        .add_modifier(Modifier::BOLD),
                )),
                Line::from(""),
                Line::from(format!(
                    "  • {recoverable} recoverable (moved to ~/.zeroside/trash/ or git-bundled for undo)"
                )),
                Line::from(format!(
                    "  • {irreversible} runtime stop (graceful process / container / daemon shutdown)"
                )),
            ];
            if high_risk > 0 && !force {
                lines.push(Line::from(Span::styled(
                    format!(
                        "  ⚠ {high_risk} protected item(s) (dirty worktree / named volume) will be skipped unless [f] Force."
                    ),
                    Style::default().fg(Color::Yellow),
                )));
            }
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                "Items to clean:",
                Style::default().add_modifier(Modifier::BOLD),
            )));
            for item in targets.iter().take(8) {
                lines.push(Line::from(format!(
                    "  - [{}] {} ({} disk)",
                    item.record.provider,
                    item.record.display_name,
                    crate::format_bytes(item.record.disk_bytes)
                )));
            }
            if count > 8 {
                lines.push(Line::from(format!("  ... and {} more item(s)", count - 8)));
            }
            lines.push(Line::from(""));
            lines.push(Line::from(vec![
                Span::styled(
                    " [y/Enter] Clean (Safe) ",
                    Style::default()
                        .fg(Color::Black)
                        .bg(Color::Green)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::raw("  "),
                Span::styled(
                    " [f] Force Clean ",
                    Style::default()
                        .fg(Color::Black)
                        .bg(Color::Red)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::raw("  "),
                Span::styled(
                    " [b/Esc] Back to Select ",
                    Style::default().fg(Color::Black).bg(Color::Gray),
                ),
            ]));
            (" Stage 2/3 · Confirm Batch Clean ", lines)
        }
        Stage::ConfirmPromote => {
            let mut lines = vec![
                Line::from(Span::styled(
                    format!("▸ Stage 2/3 · Review & Confirm Promote — {count} item(s)"),
                    Style::default()
                        .fg(Color::Cyan)
                        .add_modifier(Modifier::BOLD),
                )),
                Line::from(""),
                Line::from(
                    "  Promoted items are pinned permanently and excluded from future scans and GC:",
                ),
                Line::from(""),
            ];
            for item in targets.iter().take(10) {
                lines.push(Line::from(format!(
                    "  - [{}] {}",
                    item.record.provider, item.record.display_name
                )));
            }
            if count > 10 {
                lines.push(Line::from(format!("  ... and {} more item(s)", count - 10)));
            }
            lines.push(Line::from(""));
            lines.push(Line::from(vec![
                Span::styled(
                    " [y/Enter] Confirm Promote ",
                    Style::default()
                        .fg(Color::Black)
                        .bg(Color::Cyan)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::raw("  "),
                Span::styled(
                    " [b/Esc] Back to Select ",
                    Style::default().fg(Color::Black).bg(Color::Gray),
                ),
            ]));
            (" Stage 2/3 · Confirm Batch Promote ", lines)
        }
        Stage::Select => return,
    };

    let popup = Paragraph::new(body)
        .wrap(Wrap { trim: true })
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Cyan))
                .title(title),
        );
    f.render_widget(popup, area);
}

fn centered_rect(percent_x: u16, percent_y: u16, r: Rect) -> Rect {
    let vertical = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - percent_y) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage((100 - percent_y) / 2),
        ])
        .split(r);
    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(vertical[1])[1]
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeroside_core::{Confidence, RiskLevel, now_unix_secs};

    fn make_item(id: &str, provider: &str, decision: PolicyDecision, disk: u64) -> TuiItem {
        let now = now_unix_secs();
        TuiItem {
            record: ResourceRecord {
                id: id.into(),
                provider: provider.into(),
                kind: ResourceKind::Worktree,
                target_key: format!("/tmp/{id}"),
                display_name: id.into(),
                trigger_cmd: None,
                confidence: Confidence::High,
                risk_level: RiskLevel::Low,
                state: ResourceState::Active,
                memory_bytes: 0,
                disk_bytes: disk,
                rollback_recipe: serde_json::json!({}),
                created_at: now,
                updated_at: now,
            },
            decision,
            reason: "test".into(),
        }
    }

    #[test]
    fn batch_selection_filtering_and_footprint_calculations() {
        let items = vec![
            make_item("wt-empty-1", "worktree", PolicyDecision::AutoClean, 0),
            make_item("wt-merged-2", "worktree", PolicyDecision::PromptReview, 1_000),
            make_item("cache-npx-3", "cache", PolicyDecision::PromptReview, 2_000),
        ];

        let mut app = AppState::new(items, None);
        assert_eq!(app.stage, Stage::Select);
        assert_eq!(app.selected_ids.len(), 1);
        assert!(app.selected_ids.contains("wt-empty-1"));

        // Switch to cache tab and toggle all visible there.
        let cache_tab = FILTER_TABS
            .iter()
            .position(|(_, f)| *f == Some("cache"))
            .expect("cache tab must exist");
        app.set_tab(cache_tab);
        assert_eq!(app.visible_indices().len(), 1);
        app.toggle_all_visible();
        assert_eq!(app.selected_ids.len(), 2);
        assert_eq!(app.selected_footprint(), (2, 0, 2_000));

        // Verify new R1/R2/R3 filter tabs exist
        for expected in [
            "vm",
            "temp",
            "curl-sh",
            "brew",
            "npm-global",
            "uv-tool",
            "cargo-install",
            "worktree",
            "process",
            "docker",
            "simulator",
            "cache",
        ] {
            assert!(
                FILTER_TABS.iter().any(|(_, f)| *f == Some(expected)),
                "missing filter tab `{expected}`"
            );
        }

        // Back to All tab -> clear selection -> action falls back to cursor item.
        app.set_tab(0);
        app.clear_selection();
        assert_eq!(app.action_target_ids(), vec!["wt-empty-1".to_string()]);

        // Select all visible in All tab.
        app.toggle_all_visible();
        assert_eq!(app.selected_ids.len(), 3);
        assert_eq!(app.selected_footprint(), (3, 0, 3_000));

        // Select safe only -> drops PromptReview items.
        app.select_safe_visible();
        assert_eq!(app.selected_ids.len(), 1);
        assert!(app.selected_ids.contains("wt-empty-1"));
    }
}
