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
use std::panic::{self, PanicHookInfo};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use zeroside_core::{
    CleanupAction, CleanupMode, Ledger, PolicyDecision, PolicyEngine, ReceiptStatus, ResourceKind,
    ResourceRecord, ResourceState, RootKind, short_id,
};
use zeroside_providers::{CleanupContext, ProviderRegistry, ScanContext};

const FILTER_TABS: &[(&str, Option<&str>)] = &[
    ("All", None),
    ("worktree", Some("worktree")),
    ("process", Some("process")),
    ("vm", Some("vm")),
    ("docker", Some("docker")),
    ("network", Some("network")),
    ("simulator", Some("simulator")),
    ("temp", Some("temp")),
    ("cache", Some("cache")),
    ("curl-sh", Some("curl-sh")),
    ("brew", Some("brew")),
    ("brew-cask", Some("brew-cask")),
    ("npm-global", Some("npm-global")),
    ("pnpm-global", Some("pnpm-global")),
    ("bun-global", Some("bun-global")),
    ("uv-tool", Some("uv-tool")),
    ("pipx", Some("pipx")),
    ("cargo-install", Some("cargo-install")),
    ("go-install", Some("go-install")),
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
    /// Help & full-detail overlay modal (`?`, `Esc`, or `q` closes modal).
    HelpOverlay,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum GroupMode {
    #[default]
    Flat,
    SessionWorktree,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VisibleTabWindow {
    pub tabs: Vec<(usize, String)>,
    pub selected: usize,
    pub has_left_overflow: bool,
    pub has_right_overflow: bool,
}

#[derive(Debug, Clone, Default)]
pub struct TuiRunSummary {
    pub cleaned_items: Vec<String>,
    pub promoted_items: Vec<String>,
    pub graduated_binaries: Vec<String>,
    pub graduation_collisions: Vec<String>,
    pub ignored_items: Vec<String>,
    pub undone_receipts: Vec<String>,
    pub failed_items: Vec<(String, String)>,
    pub undo_receipts: Vec<(String, String)>,
    pub reclaimed_mem_bytes: u64,
    pub reclaimed_disk_bytes: u64,
}

impl TuiRunSummary {
    pub fn has_activity(&self) -> bool {
        !self.cleaned_items.is_empty()
            || !self.promoted_items.is_empty()
            || !self.ignored_items.is_empty()
            || !self.undone_receipts.is_empty()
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
            crate::shared::format_bytes(self.reclaimed_mem_bytes),
            crate::shared::format_bytes(self.reclaimed_disk_bytes)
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
        if !self.graduated_binaries.is_empty() {
            println!("  • Graduated binary symlink(s):");
            for bin in &self.graduated_binaries {
                println!("      - {bin}");
            }
        }
        if !self.graduation_collisions.is_empty() {
            println!("  ⚠ Graduation collision(s) skipped:");
            for col in &self.graduation_collisions {
                println!("      - {col}");
            }
        }
        if !self.ignored_items.is_empty() {
            println!("  • Ignored {} item(s):", self.ignored_items.len());
            for name in &self.ignored_items {
                println!("      - {name}");
            }
        }
        if !self.undone_receipts.is_empty() {
            println!("  • Undone receipt(s):");
            for u in &self.undone_receipts {
                println!("      - {u}");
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
    pub group_mode: GroupMode,
    pub session_groups: HashMap<String, String>,
    pub reported_bundle_receipts: HashSet<String>,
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
            "Space: toggle | g: group | i: ignore | u: undo | ?: help | c: clean | p: promote | q: quit"
                .into()
        } else {
            format!(
                "Pre-selected {} safe AutoClean item(s). Space: toggle, c/Enter: clean, p: promote, ?: help.",
                selected_ids.len()
            )
        };

        Self {
            items,
            selected_ids,
            active_tab,
            cursor: 0,
            stage: Stage::Select,
            group_mode: GroupMode::Flat,
            session_groups: HashMap::new(),
            reported_bundle_receipts: HashSet::new(),
            status_message,
            summary: TuiRunSummary::default(),
        }
    }

    pub fn set_session_groups(&mut self, groups: HashMap<String, String>) {
        self.session_groups = groups;
    }

    pub fn active_filter(&self) -> Option<&'static str> {
        FILTER_TABS.get(self.active_tab).and_then(|(_, f)| *f)
    }

    fn matches_filter(item: &TuiItem, filter: &str) -> bool {
        if filter == "network" {
            item.record.provider == "network" || item.record.kind == ResourceKind::Network
        } else {
            item.record.provider == filter
        }
    }

    pub fn item_group_label(&self, item: &TuiItem) -> String {
        if let Some(session_label) = self.session_groups.get(&item.record.id) {
            return session_label.clone();
        }
        if let Some(wt) = item
            .record
            .rollback_recipe
            .get("worktree_path")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
        {
            return format!("Worktree {}", short_path_label(wt));
        }
        if let Some(repo) = item
            .record
            .rollback_recipe
            .get("repo_root")
            .or_else(|| item.record.rollback_recipe.get("compose_working_dir"))
            .or_else(|| item.record.rollback_recipe.get("cwd"))
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
        {
            return format!("Repo {}", short_path_label(repo));
        }
        format!("Host ({})", item.record.provider)
    }

    pub fn visible_indices(&self) -> Vec<usize> {
        let filter = self.active_filter();
        let mut indices: Vec<usize> = self
            .items
            .iter()
            .enumerate()
            .filter(|(_, item)| filter.is_none_or(|f| Self::matches_filter(item, f)))
            .map(|(i, _)| i)
            .collect();

        if self.group_mode == GroupMode::SessionWorktree {
            indices.sort_by(|&a, &b| {
                let item_a = &self.items[a];
                let item_b = &self.items[b];
                self.item_group_label(item_a)
                    .cmp(&self.item_group_label(item_b))
                    .then_with(|| item_a.record.provider.cmp(&item_b.record.provider))
                    .then_with(|| item_a.record.display_name.cmp(&item_b.record.display_name))
                    .then_with(|| item_a.record.id.cmp(&item_b.record.id))
            });
        }

        indices
    }

    pub fn toggle_group_mode(&mut self) {
        let focused_id = self.current_item().map(|i| i.record.id.clone());
        self.group_mode = match self.group_mode {
            GroupMode::Flat => GroupMode::SessionWorktree,
            GroupMode::SessionWorktree => GroupMode::Flat,
        };
        if let Some(ref target_id) = focused_id {
            let visible = self.visible_indices();
            if let Some(pos) = visible
                .iter()
                .position(|&idx| self.items[idx].record.id == *target_id)
            {
                self.cursor = pos;
            } else {
                self.clamp_cursor();
            }
        } else {
            self.clamp_cursor();
        }
        self.status_message = match self.group_mode {
            GroupMode::Flat => "Grouping: Flat (press 'g' for Session / Worktree)".into(),
            GroupMode::SessionWorktree => {
                "Grouping: Session / Worktree (press 'g' for Flat)".into()
            }
        };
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

    /// Returns `All` (0), all non-empty provider tabs, and `active_tab` (if non-zero) in
    /// canonical `FILTER_TABS` order so responsive tab rendering never drops the active tab.
    pub fn candidate_tab_indices(&self) -> Vec<usize> {
        let mut out = Vec::new();
        for (idx, (_, filter)) in FILTER_TABS.iter().enumerate() {
            if idx == 0 || idx == self.active_tab || self.count_for_filter(*filter) > 0 {
                out.push(idx);
            }
        }
        out
    }

    pub fn next_tab(&mut self) {
        let has_non_empty_provider = FILTER_TABS
            .iter()
            .skip(1)
            .any(|(_, f)| self.count_for_filter(*f) > 0);
        if has_non_empty_provider {
            let candidates = self.candidate_tab_indices();
            if let Some(pos) = candidates.iter().position(|&i| i == self.active_tab) {
                self.active_tab = candidates[(pos + 1) % candidates.len()];
            } else {
                self.active_tab = 0;
            }
        } else {
            self.active_tab = (self.active_tab + 1) % FILTER_TABS.len();
        }
        self.cursor = 0;
        self.clamp_cursor();
    }

    pub fn prev_tab(&mut self) {
        let has_non_empty_provider = FILTER_TABS
            .iter()
            .skip(1)
            .any(|(_, f)| self.count_for_filter(*f) > 0);
        if has_non_empty_provider {
            let candidates = self.candidate_tab_indices();
            if let Some(pos) = candidates.iter().position(|&i| i == self.active_tab) {
                let prev = if pos == 0 {
                    candidates.len() - 1
                } else {
                    pos - 1
                };
                self.active_tab = candidates[prev];
            } else {
                self.active_tab = 0;
            }
        } else {
            self.active_tab = if self.active_tab == 0 {
                FILTER_TABS.len() - 1
            } else {
                self.active_tab - 1
            };
        }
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

    pub fn select_visible_tab(&mut self, one_based: usize) {
        let Some(pos) = one_based.checked_sub(1) else {
            return;
        };
        let candidates = self.candidate_tab_indices();
        if let Some(&tab_idx) = candidates.get(pos) {
            self.set_tab(tab_idx);
        }
    }

    /// Computes a horizontally scrolled slice of `candidate_tab_indices()` centered on
    /// `active_tab` so tab labels never clip silently on 80- or 120-column terminals.
    pub fn compute_visible_tab_window(&self, max_width: u16) -> VisibleTabWindow {
        let candidates = self.candidate_tab_indices();
        let active_pos = candidates
            .iter()
            .position(|&idx| idx == self.active_tab)
            .unwrap_or(0);

        let entries: Vec<(usize, String)> = candidates
            .iter()
            .enumerate()
            .map(|(vis_pos, &tab_idx)| {
                let (label, filter) = FILTER_TABS[tab_idx];
                let count = self.count_for_filter(filter);
                let formatted = if vis_pos < 9 {
                    format!("{}:{label} ({count})", vis_pos + 1)
                } else {
                    format!("{label} ({count})")
                };
                (tab_idx, formatted)
            })
            .collect();

        let width_budget = usize::from(max_width).max(1);
        let tab_cell_width = |label: &str| -> usize { label.chars().count() + 2 };
        let range_width = |start: usize, end: usize| -> usize {
            let count = end.saturating_sub(start);
            if count == 0 {
                return 0;
            }
            let left_arrow = if start > 0 { 4 } else { 0 }; // "◀" + padding + divider
            let right_arrow = if end < entries.len() { 4 } else { 0 };
            let tabs_sum: usize = entries[start..end]
                .iter()
                .map(|(_, text)| tab_cell_width(text))
                .sum();
            let dividers = count.saturating_sub(1) * 3;
            left_arrow + tabs_sum + dividers + right_arrow
        };

        if range_width(0, entries.len()) <= width_budget {
            return VisibleTabWindow {
                tabs: entries,
                selected: active_pos,
                has_left_overflow: false,
                has_right_overflow: false,
            };
        }

        let mut start = active_pos;
        let mut end = (active_pos + 1).min(entries.len());
        let mut prefer_left = false;

        loop {
            let can_left = start > 0 && range_width(start - 1, end) <= width_budget;
            let can_right = end < entries.len() && range_width(start, end + 1) <= width_budget;
            if !can_left && !can_right {
                break;
            }
            if prefer_left && can_left {
                start -= 1;
            } else if can_right {
                end += 1;
            } else if can_left {
                start -= 1;
            }
            prefer_left = !prefer_left;
        }

        let has_left_overflow = start > 0;
        let has_right_overflow = end < entries.len();
        let mut visible_tabs: Vec<(usize, String)> = entries[start..end].to_vec();

        // If even the single active tab exceeds a very narrow terminal, truncate its label so
        // `Tabs` never overflows `max_width`.
        if visible_tabs.len() == 1 {
            let reserved = (if has_left_overflow { 4 } else { 0 })
                + (if has_right_overflow { 4 } else { 0 })
                + 2;
            let label_budget = width_budget.saturating_sub(reserved).max(4);
            let (_, ref mut label) = visible_tabs[0];
            if label.chars().count() > label_budget {
                *label = crate::shared::truncate(label, label_budget);
            }
        }

        VisibleTabWindow {
            tabs: visible_tabs,
            selected: active_pos - start,
            has_left_overflow,
            has_right_overflow,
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
            .filter(|i| filter.is_none_or(|f| Self::matches_filter(i, f)))
            .count()
    }
}

fn short_path_label(raw: &str) -> String {
    let p = std::path::Path::new(raw);
    p.file_name()
        .and_then(|n| n.to_str())
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .unwrap_or_else(|| raw.to_string())
}

type PanicHook = Box<dyn Fn(&PanicHookInfo<'_>) + Send + Sync + 'static>;

fn install_scoped_panic_hook<F>(on_panic: F) -> (Arc<AtomicBool>, Arc<Mutex<Option<PanicHook>>>)
where
    F: Fn() + Send + Sync + 'static,
{
    let prev = panic::take_hook();
    let prev_slot = Arc::new(Mutex::new(Some(prev)));
    let prev_for_hook = Arc::clone(&prev_slot);
    let active = Arc::new(AtomicBool::new(true));
    let active_for_hook = Arc::clone(&active);

    panic::set_hook(Box::new(move |info| {
        if active_for_hook.load(Ordering::SeqCst) {
            on_panic();
        }
        if let Ok(guard) = prev_for_hook.lock()
            && let Some(ref prev_hook) = *guard
        {
            prev_hook(info);
        }
    }));

    (active, prev_slot)
}

fn restore_scoped_panic_hook(active: &AtomicBool, prev_slot: &Mutex<Option<PanicHook>>) {
    active.store(false, Ordering::SeqCst);
    if let Ok(mut guard) = prev_slot.lock()
        && let Some(prev_hook) = guard.take()
    {
        panic::set_hook(prev_hook);
    }
}

struct TerminalGuard {
    active: Arc<AtomicBool>,
    prev_hook: Arc<Mutex<Option<PanicHook>>>,
}

impl TerminalGuard {
    fn enter() -> Result<(Terminal<CrosstermBackend<io::Stdout>>, Self)> {
        let (active, prev_hook) = install_scoped_panic_hook(|| {
            let _ = disable_raw_mode();
            let _ = execute!(io::stdout(), LeaveAlternateScreen);
        });
        let guard = Self { active, prev_hook };
        enable_raw_mode()?;
        let mut stdout = io::stdout();
        execute!(stdout, EnterAlternateScreen)?;
        let backend = CrosstermBackend::new(stdout);
        let terminal = Terminal::new(backend)?;
        Ok((terminal, guard))
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen);
        restore_scoped_panic_hook(&self.active, &self.prev_hook);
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

    let items = load_tui_items(ledger, registry, &opts, false).await?;
    let initial_provider =
        (opts.provider_filters.len() == 1).then(|| opts.provider_filters[0].as_str());
    let mut app = AppState::new(items, initial_provider);
    app.set_session_groups(collect_session_group_labels(ledger));

    {
        let (mut terminal, _guard) = TerminalGuard::enter()?;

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
                    execute_batch_clean(app, ledger, registry, cleanup_ctx, force).await;
                }
                KeyCode::Char('f') | KeyCode::Char('F') => {
                    app.stage = Stage::Select;
                    execute_batch_clean(app, ledger, registry, cleanup_ctx, true).await;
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
                    execute_batch_promote(app, ledger);
                }
                KeyCode::Char('b') | KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc => {
                    app.stage = Stage::Select;
                    app.status_message = "Returned to selection (no changes made).".into();
                }
                _ => {}
            }
            return Ok(false);
        }
        Stage::HelpOverlay => {
            if matches!(
                key.code,
                KeyCode::Char('?') | KeyCode::Esc | KeyCode::Char('q')
            ) {
                app.stage = Stage::Select;
            }
            return Ok(false);
        }
        Stage::Select => {}
    }

    match key.code {
        KeyCode::Char('q') | KeyCode::Esc => return Ok(true),
        KeyCode::Char('?') => {
            app.stage = Stage::HelpOverlay;
        }
        KeyCode::Down | KeyCode::Char('j') => app.move_down(),
        KeyCode::Up | KeyCode::Char('k') => app.move_up(),
        KeyCode::Char(' ') => {
            app.toggle_current();
            app.move_down();
        }
        KeyCode::Char('a') => app.toggle_all_visible(),
        KeyCode::Char('s') => app.select_safe_visible(),
        KeyCode::Char('n') => app.clear_selection(),
        KeyCode::Char('g') => app.toggle_group_mode(),
        KeyCode::Tab | KeyCode::Right | KeyCode::Char('l') => app.next_tab(),
        KeyCode::BackTab | KeyCode::Left | KeyCode::Char('h') => app.prev_tab(),
        KeyCode::Char('1') => app.select_visible_tab(1),
        KeyCode::Char('2') => app.select_visible_tab(2),
        KeyCode::Char('3') => app.select_visible_tab(3),
        KeyCode::Char('4') => app.select_visible_tab(4),
        KeyCode::Char('5') => app.select_visible_tab(5),
        KeyCode::Char('6') => app.select_visible_tab(6),
        KeyCode::Char('7') => app.select_visible_tab(7),
        KeyCode::Char('8') => app.select_visible_tab(8),
        KeyCode::Char('9') => app.select_visible_tab(9),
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
        KeyCode::Char('i') => {
            execute_batch_ignore(app, ledger);
        }
        KeyCode::Char('u') => {
            execute_undo_last(app, ledger, registry, cleanup_ctx, opts).await;
        }
        KeyCode::Char('r') => {
            let mut rescan_opts = opts.clone();
            rescan_opts.no_rescan = false;
            match load_tui_items(ledger, registry, &rescan_opts, true).await {
                Ok(items) => {
                    let current_tab = app.active_tab;
                    let prev_group_mode = app.group_mode;
                    let prev_summary = app.summary.clone();
                    let prev_reported_bundles = app.reported_bundle_receipts.clone();
                    *app = AppState::new(items, None);
                    app.active_tab = current_tab;
                    app.group_mode = prev_group_mode;
                    app.set_session_groups(collect_session_group_labels(ledger));
                    app.clamp_cursor();
                    app.summary = prev_summary;
                    app.reported_bundle_receipts = prev_reported_bundles;
                    app.status_message =
                        format!("Rescanned host: {} candidate(s) found.", app.items.len());
                }
                Err(err) => {
                    app.status_message = format!("⚠ Rescan failed: {err}");
                }
            }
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
) {
    let target_ids = app.action_target_ids();
    let mut removed = HashSet::new();
    let mut ok_count = 0usize;
    let mut fail_count = 0usize;
    let mut first_error: Option<String> = None;
    let mut last_undo: Option<String> = None;

    let mode = if force {
        CleanupMode::Force
    } else {
        CleanupMode::SoftTrash
    };
    let active_guard = if force {
        None
    } else {
        crate::shared::capture_active_runtime_guard(ledger).ok()
    };

    for id in target_ids {
        let Some(item) = app.items.iter().find(|i| i.record.id == id).cloned() else {
            continue;
        };
        if active_guard
            .as_ref()
            .is_some_and(|g| crate::shared::is_active_protected_record(&item.record, g))
        {
            fail_count += 1;
            let err =
                "protected by active coding agent session; press 'f' (force) to override".into();
            if first_error.is_none() {
                first_error = Some(err);
            }
            app.summary.failed_items.push((
                item.record.display_name,
                "protected by active coding agent session; press 'f' (force) to override".into(),
            ));
            continue;
        }
        let Some(provider) = registry.get(&item.record.provider) else {
            fail_count += 1;
            let err = format!("unknown provider `{}`", item.record.provider);
            if first_error.is_none() {
                first_error = Some(err.clone());
            }
            app.summary
                .failed_items
                .push((item.record.display_name, err));
            continue;
        };

        let rcpt = match provider.cleanup(&item.record, mode, cleanup_ctx).await {
            Ok(rcpt) => rcpt,
            Err(err) => {
                fail_count += 1;
                let msg = err.to_string();
                if first_error.is_none() {
                    first_error = Some(msg.clone());
                }
                app.summary
                    .failed_items
                    .push((item.record.display_name, msg));
                continue;
            }
        };

        if let Err(err) = ledger.record_receipt(&rcpt) {
            fail_count += 1;
            let msg = format!("failed to record receipt: {err}");
            if first_error.is_none() {
                first_error = Some(msg.clone());
            }
            app.summary
                .failed_items
                .push((item.record.display_name, msg));
            continue;
        }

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
            if let Err(err) = ledger.set_resource_state(&item.record.id, new_state) {
                fail_count += 1;
                let msg = format!("failed to update state: {err}");
                if first_error.is_none() {
                    first_error = Some(msg.clone());
                }
                app.summary
                    .failed_items
                    .push((item.record.display_name, msg));
                continue;
            }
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
            if first_error.is_none() {
                first_error = Some(err.clone());
            }
            app.summary
                .failed_items
                .push((item.record.display_name, err));
        }
    }

    app.remove_items(&removed);

    let mut msg = if fail_count > 0 {
        let detail = first_error
            .as_deref()
            .map(|e| format!(" ({})", crate::shared::truncate(e, 48)))
            .unwrap_or_default();
        format!("⚠ Batch clean: {ok_count} cleaned, {fail_count} failed{detail}.")
    } else {
        format!("✓ Batch clean: {ok_count} cleaned, {fail_count} failed.")
    };
    if let Some(undo_id) = last_undo {
        msg.push_str(&format!(" Undo: `zeroside undo {undo_id}` (or press 'u')"));
    }
    msg.push_str(" (Press 'q' for full summary)");
    app.status_message = msg;
}

fn execute_batch_promote(app: &mut AppState, ledger: &Ledger) {
    let bin_dir = zeroside_core::effective_home_dir()
        .join(".local")
        .join("bin");
    execute_batch_promote_in_bin_dir(app, ledger, &bin_dir);
}

fn execute_batch_promote_in_bin_dir(app: &mut AppState, ledger: &Ledger, bin_dir: &Path) {
    let target_ids = app.action_target_ids();
    if target_ids.is_empty() {
        app.status_message = "Nothing selected to promote.".into();
        return;
    }

    let results =
        match crate::promote::promote_targets_quiet_in_bin_dir(ledger, &target_ids, bin_dir) {
            Ok(res) => res,
            Err(err) => {
                app.summary
                    .failed_items
                    .push(("promote".to_string(), err.to_string()));
                app.status_message = format!("⚠ Promote failed: {err}");
                return;
            }
        };

    let mut removed = HashSet::new();
    let mut graduated_names = Vec::new();
    let mut collision_names = Vec::new();

    for res in results {
        removed.insert(res.resource.id.clone());
        app.summary.promoted_items.push(format!(
            "[{}] {}",
            res.resource.provider, res.resource.display_name
        ));
        for bin in res.graduated_binaries {
            let entry = format!("{} -> {}", bin.bin_name, bin.destination.display());
            app.summary.graduated_binaries.push(entry);
            graduated_names.push(bin.bin_name);
        }
        for col in res.collisions {
            let entry = format!(
                "{} at {} ({})",
                col.bin_name,
                col.destination.display(),
                col.reason
            );
            app.summary.graduation_collisions.push(entry);
            collision_names.push(col.bin_name);
        }
    }

    let promoted = removed.len();
    app.remove_items(&removed);

    let mut msg = format!("✓ Promoted {promoted} item(s) permanently");
    if !graduated_names.is_empty() {
        msg.push_str(&format!("; graduated: {}", graduated_names.join(", ")));
    }
    if !collision_names.is_empty() {
        msg.push_str(&format!("; ⚠ collision(s): {}", collision_names.join(", ")));
    }
    msg.push_str(". (Press 'u' to undo or 'q' for summary)");
    app.status_message = msg;
}

fn execute_batch_ignore(app: &mut AppState, ledger: &Ledger) {
    let target_ids = app.action_target_ids();
    if target_ids.is_empty() {
        app.status_message = "Nothing selected to ignore.".into();
        return;
    }

    let mut removed = HashSet::new();
    let mut ignored_count = 0usize;
    let mut fail_count = 0usize;
    let mut first_error: Option<String> = None;

    for id in target_ids {
        match ledger.ignore_resource(&id) {
            Ok(Some(rec)) => {
                app.summary
                    .ignored_items
                    .push(format!("[{}] {}", rec.provider, rec.display_name));
                removed.insert(rec.id);
                ignored_count += 1;
            }
            Ok(None) => {
                fail_count += 1;
                let msg = format!("resource `{id}` not found in ledger");
                if first_error.is_none() {
                    first_error = Some(msg.clone());
                }
                app.summary.failed_items.push((id, msg));
            }
            Err(err) => {
                fail_count += 1;
                let msg = err.to_string();
                if first_error.is_none() {
                    first_error = Some(msg.clone());
                }
                app.summary.failed_items.push((id, msg));
            }
        }
    }

    app.remove_items(&removed);
    if fail_count > 0 {
        let detail = first_error
            .as_deref()
            .map(|e| format!(" ({})", crate::shared::truncate(e, 48)))
            .unwrap_or_default();
        app.status_message =
            format!("⚠ Ignored {ignored_count} item(s), {fail_count} failed{detail}.");
    } else {
        app.status_message =
            format!("✓ Ignored {ignored_count} item(s) — excluded from future scans & GC.");
    }
}

async fn execute_undo_last(
    app: &mut AppState,
    ledger: &Ledger,
    registry: &ProviderRegistry,
    cleanup_ctx: &CleanupContext,
    opts: &TuiLaunchOptions,
) {
    let receipts = match ledger.list_recent_receipts(50) {
        Ok(list) => list,
        Err(err) => {
            app.status_message = format!("⚠ Failed to query receipts: {err}");
            return;
        }
    };

    let Some(target_receipt) = receipts.into_iter().find(|r| {
        r.status == ReceiptStatus::Success
            && (r.action == CleanupAction::Promote || r.trash_path.is_some())
            && !app.reported_bundle_receipts.contains(&r.id)
    }) else {
        app.status_message = "No undoable receipts found in ledger.".into();
        return;
    };

    let receipt_short = short_id(&target_receipt.id).to_string();
    match crate::shared::execute_undo_with_trash_dir(
        ledger,
        cleanup_ctx.trash.root(),
        &target_receipt.id,
    )
    .await
    {
        Ok(outcome) => {
            if outcome.outcome.as_deref() == Some("git_bundle_available") {
                app.reported_bundle_receipts
                    .insert(target_receipt.id.clone());
                let bundle_hint = outcome
                    .bundle_path
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "-".into());
                app.status_message = format!(
                    "ℹ Receipt {receipt_short} git bundle preserved at {bundle_hint} (restore via `git clone`)."
                );
                return;
            }

            let detail = match outcome.outcome.as_deref() {
                Some("restored_path") => outcome
                    .original_path
                    .as_ref()
                    .map(|p| format!("restored `{}`", p.display()))
                    .unwrap_or_else(|| "restored path".into()),
                Some("restored_rc_hunk") => outcome
                    .rc_path
                    .as_ref()
                    .map(|p| format!("reverted RC hunk in `{}`", p.display()))
                    .unwrap_or_else(|| "reverted RC hunk".into()),
                Some("unpromoted") => format!(
                    "unpromoted (removed {} graduated symlink(s))",
                    outcome.removed_symlinks.len()
                ),
                _ => "undone".into(),
            };

            app.summary
                .undone_receipts
                .push(format!("{receipt_short}: {detail}"));

            let mut refresh_opts = opts.clone();
            refresh_opts.no_rescan = true;
            if let Ok(items) = load_tui_items(ledger, registry, &refresh_opts, true).await {
                let current_tab = app.active_tab;
                let prev_group_mode = app.group_mode;
                let prev_selected = app.selected_ids.clone();
                let prev_summary = app.summary.clone();
                let prev_bundles = app.reported_bundle_receipts.clone();
                *app = AppState::new(items, None);
                app.active_tab = current_tab;
                app.group_mode = prev_group_mode;
                app.selected_ids = prev_selected;
                app.set_session_groups(collect_session_group_labels(ledger));
                app.clamp_cursor();
                app.summary = prev_summary;
                app.reported_bundle_receipts = prev_bundles;
            }

            app.status_message = format!("✓ Undid receipt {receipt_short}: {detail}.");
        }
        Err(err) => {
            app.status_message = format!("⚠ Undo failed for {receipt_short}: {err}");
        }
    }
}

fn collect_session_group_labels(ledger: &Ledger) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let Ok(roots) = ledger.list_roots(None) else {
        return map;
    };
    for root in roots {
        if root.kind != RootKind::Session {
            continue;
        }
        let Ok(recs) = ledger.find_unreachable_for_session(&root.id) else {
            continue;
        };
        let agent = root.agent_type.as_deref().unwrap_or("session");
        let label = format!(
            "Session {} ({}, {})",
            short_id(&root.id),
            agent,
            root.status.as_str()
        );
        for rec in recs {
            map.entry(rec.id).or_insert_with(|| label.clone());
        }
    }
    map
}

async fn load_tui_items(
    ledger: &Ledger,
    registry: &ProviderRegistry,
    opts: &TuiLaunchOptions,
    quiet: bool,
) -> Result<Vec<TuiItem>> {
    let mut reasons_by_key: HashMap<(String, String), String> = HashMap::new();

    let (mut promoted_targets, promoted_prefix_dirs) = ledger.list_promoted_targets()?;
    for pinned in &opts.pinned_targets {
        promoted_targets.insert(pinned.clone());
    }

    if !opts.no_rescan {
        if !quiet {
            eprintln!("zeroside: scanning host side effects...");
        }
        let active_state = crate::shared::collect_active_scan_state(ledger)?;
        let repo_root = opts.repo.clone().or_else(|| std::env::current_dir().ok());
        let ctx = ScanContext {
            repo_root,
            explicit_repo: opts.explicit_repo,
            active_session_ids: active_state.active_session_ids,
            active_root_pids: active_state.active_root_pids,
            active_worktrees: active_state.active_worktrees,
            include_global_roots: opts.include_global_roots,
            workspace_dirs: opts.workspace_dirs.clone(),
            stale_worktrees: Vec::new(),
            protected_worktrees: Vec::new(),
            sessions_dir: opts.sessions_dir.clone(),
            temp_patterns: opts.temp_patterns.clone(),
            watchlist_paths: opts.watchlist_paths.clone(),
            shell_rc_files: opts.shell_rc_files.clone(),
            promoted_targets: promoted_targets.clone(),
            promoted_prefix_dirs,
        };
        let mut findings =
            crate::shared::scan_registry_with_filters(registry, &ctx, &opts.provider_filters)
                .await?;
        if opts.explicit_repo
            && let Some(ref repo_path) = opts.repo
        {
            findings.retain(|f| {
                crate::shared::matches_repo_filter_parts(&f.provider, &f.rollback_recipe, repo_path)
            });
        }
        for f in &findings {
            reasons_by_key.insert((f.provider.clone(), f.target_key.clone()), f.reason.clone());
        }
        let _ = ledger.sync_discovered(&findings)?;
    }

    let policy = PolicyEngine::new();
    let active_guard = crate::shared::capture_active_runtime_guard(ledger)?;
    let mut records = ledger.find_unreachable_resources()?;
    records.retain(|r| {
        if crate::shared::is_pinned_record(r, &promoted_targets) {
            return false;
        }
        if crate::shared::is_active_protected_record(r, &active_guard) {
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
            && !crate::shared::matches_repo_filter(r, repo_path)
        {
            return false;
        }
        !crate::shared::is_stale_missing_resource(r)
    });

    let items = records
        .into_iter()
        .map(|record| {
            let decision = policy.evaluate(record.confidence, record.risk_level);
            let reason = reasons_by_key
                .get(&(record.provider.clone(), record.target_key.clone()))
                .cloned()
                .unwrap_or_else(|| crate::shared::fallback_reason(&record));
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
    match item.record.kind {
        ResourceKind::Worktree
        | ResourceKind::Cache
        | ResourceKind::FsEntry
        | ResourceKind::EphemeralPrefix
        | ResourceKind::RcHunk => true,
        ResourceKind::Process
        | ResourceKind::Port
        | ResourceKind::Container
        | ResourceKind::ComposeStack
        | ResourceKind::Volume
        | ResourceKind::Simulator
        | ResourceKind::Emulator
        | ResourceKind::GitBranch
        | ResourceKind::Network
        | ResourceKind::GlobalPackage
        | ResourceKind::Service
        | ResourceKind::Vm => false,
    }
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

    match app.stage {
        Stage::ConfirmClean { .. } | Stage::ConfirmPromote => draw_confirm_stage(f, app),
        Stage::HelpOverlay => draw_help_overlay(f, app),
        Stage::Select => {}
    }
}

fn draw_header(f: &mut Frame<'_>, area: Rect, app: &AppState) {
    let (sel_count, sel_mem, sel_disk) = app.selected_footprint();
    let total_mem: u64 = app.items.iter().map(|i| i.record.memory_bytes).sum();
    let total_disk: u64 = app.items.iter().map(|i| i.record.disk_bytes).sum();

    let stage_label = match app.stage {
        Stage::Select => match app.group_mode {
            GroupMode::Flat => "▸ Stage 1/3 · Select [Flat]",
            GroupMode::SessionWorktree => "▸ Stage 1/3 · Select [Grouped]",
        },
        Stage::ConfirmClean { .. } => "▸ Stage 2/3 · Review & Confirm Clean",
        Stage::ConfirmPromote => "▸ Stage 2/3 · Review & Confirm Promote",
        Stage::HelpOverlay => "▸ Help & Full Detail",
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
            crate::shared::format_bytes(total_mem),
            crate::shared::format_bytes(total_disk)
        )),
        Span::styled(
            format!(
                "Selected: {} ({} RAM, {} disk)",
                sel_count,
                crate::shared::format_bytes(sel_mem),
                crate::shared::format_bytes(sel_disk)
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

    let header = Paragraph::new(line).block(
        Block::default()
            .borders(Borders::ALL)
            .title(" Host-Native Agent GC "),
    );
    f.render_widget(header, area);
}

fn draw_tabs(f: &mut Frame<'_>, area: Rect, app: &AppState) {
    let inner_width = area.width.saturating_sub(2);
    let window = app.compute_visible_tab_window(inner_width);
    let mut titles: Vec<Line<'_>> = Vec::new();
    let mut selected = window.selected;

    if window.has_left_overflow {
        titles.push(Line::from(Span::styled(
            "◀",
            Style::default().fg(Color::DarkGray),
        )));
        selected += 1;
    }

    for (_, label) in &window.tabs {
        titles.push(Line::from(label.clone()));
    }

    if window.has_right_overflow {
        titles.push(Line::from(Span::styled(
            "▶",
            Style::default().fg(Color::DarkGray),
        )));
    }

    let tabs = Tabs::new(titles)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Filter (Tab / ←→ / 1-9) "),
        )
        .select(selected)
        .highlight_style(
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD | Modifier::UNDERLINED),
        );
    f.render_widget(tabs, area);
}

fn build_item_row<'a>(item: &TuiItem, checked: bool) -> Row<'a> {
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
        PolicyDecision::AutoClean | PolicyDecision::SoftTrash => Style::default().fg(Color::Green),
        PolicyDecision::PromptReview => Style::default().fg(Color::Yellow),
        PolicyDecision::ReportOnly => Style::default().fg(Color::Red),
    };

    let provider_style = match item.record.provider.as_str() {
        "worktree" => Style::default().fg(Color::Magenta),
        "process" => Style::default().fg(Color::Cyan),
        "vm" => Style::default().fg(Color::LightCyan),
        "docker" | "network" => Style::default().fg(Color::Blue),
        "simulator" => Style::default().fg(Color::LightYellow),
        "temp" => Style::default().fg(Color::Yellow),
        "cache" => Style::default().fg(Color::LightGreen),
        "curl-sh" => Style::default().fg(Color::LightRed),
        "brew" | "brew-cask" | "npm-global" | "pnpm-global" | "bun-global" | "uv-tool" | "pipx"
        | "cargo-install" | "go-install" => Style::default().fg(Color::Green),
        _ => Style::default(),
    };

    Row::new([
        check_cell,
        Cell::from(short_id(&item.record.id).to_string()),
        Cell::from(item.record.provider.clone()).style(provider_style),
        Cell::from(item.record.display_name.clone()),
        Cell::from(crate::shared::format_bytes(item.record.memory_bytes)),
        Cell::from(crate::shared::format_bytes(item.record.disk_bytes)),
        Cell::from(format!("{:?}", item.decision)).style(policy_style),
    ])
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

    let mut rows: Vec<Row<'_>> = Vec::new();
    let mut selected_visual_row: Option<usize> = None;

    if app.group_mode == GroupMode::SessionWorktree {
        let mut last_group: Option<String> = None;
        for (item_pos, &idx) in visible.iter().enumerate() {
            let item = &app.items[idx];
            let group = app.item_group_label(item);
            if last_group.as_deref() != Some(group.as_str()) {
                rows.push(
                    Row::new([
                        Cell::from("──"),
                        Cell::from(""),
                        Cell::from("GROUP"),
                        Cell::from(group.clone()),
                        Cell::from(""),
                        Cell::from(""),
                        Cell::from(""),
                    ])
                    .style(
                        Style::default()
                            .fg(Color::Cyan)
                            .add_modifier(Modifier::BOLD),
                    ),
                );
                last_group = Some(group);
            }
            if item_pos == app.cursor {
                selected_visual_row = Some(rows.len());
            }
            let checked = app.selected_ids.contains(&item.record.id);
            rows.push(build_item_row(item, checked));
        }
    } else {
        for (item_pos, &idx) in visible.iter().enumerate() {
            let item = &app.items[idx];
            if item_pos == app.cursor {
                selected_visual_row = Some(rows.len());
            }
            let checked = app.selected_ids.contains(&item.record.id);
            rows.push(build_item_row(item, checked));
        }
    }

    let widths = [
        Constraint::Length(4),
        Constraint::Length(9),
        Constraint::Length(12),
        Constraint::Min(24),
        Constraint::Length(10),
        Constraint::Length(10),
        Constraint::Length(13),
    ];

    let mode_tag = match app.group_mode {
        GroupMode::Flat => "Flat",
        GroupMode::SessionWorktree => "Grouped",
    };
    let title = if visible.is_empty() {
        format!(" Side Effects (clean! · {mode_tag}) ")
    } else {
        format!(
            " Side Effects ({}/{} · {mode_tag}) ",
            app.cursor + 1,
            visible.len()
        )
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
        state.select(selected_visual_row);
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
        Span::raw(" Sel "),
        Span::styled(
            " a/s/n ",
            Style::default().fg(Color::Black).bg(Color::White),
        ),
        Span::raw(" All/Safe/Clr "),
        Span::styled(" g ", Style::default().fg(Color::Black).bg(Color::White)),
        Span::raw(" Group "),
        Span::styled(
            " c/Enter ",
            Style::default().fg(Color::Black).bg(Color::Green),
        ),
        Span::raw(" Clean "),
        Span::styled(" p ", Style::default().fg(Color::Black).bg(Color::Cyan)),
        Span::raw(" Promote "),
        Span::styled(" i ", Style::default().fg(Color::Black).bg(Color::Yellow)),
        Span::raw(" Ignore "),
        Span::styled(" u ", Style::default().fg(Color::Black).bg(Color::White)),
        Span::raw(" Undo "),
        Span::styled(" r ", Style::default().fg(Color::Black).bg(Color::White)),
        Span::raw(" Scan "),
        Span::styled(" ? ", Style::default().fg(Color::Black).bg(Color::White)),
        Span::raw(" Help "),
        Span::styled(" q ", Style::default().fg(Color::Black).bg(Color::White)),
        Span::raw(" Quit"),
    ])];

    let border_style = if app.status_message.starts_with('⚠') {
        Style::default().fg(Color::Yellow)
    } else {
        Style::default()
    };

    let footer = Paragraph::new(text).block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(border_style)
            .title(format!(" {} ", app.status_message)),
    );
    f.render_widget(footer, area);
}

fn draw_help_overlay(f: &mut Frame<'_>, app: &AppState) {
    let area = centered_rect(82, 78, f.area());
    f.render_widget(Clear, area);

    let mut lines = vec![
        Line::from(Span::styled(
            "Keybindings",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from("  ↑/↓ or j/k     Move cursor             Space          Toggle item & advance"),
        Line::from("  a / s / n      All / Safe / Clear       Tab/BackTab/←→ Switch provider tab"),
        Line::from(
            "  1-9            Jump to visible tab      g              Toggle Flat / Session-Worktree",
        ),
        Line::from(
            "  c / Enter      Review & batch clean     p              Review & batch promote",
        ),
        Line::from(
            "  i              Ignore selected item(s)  u              Undo last undoable receipt",
        ),
        Line::from("  r              Rescan host (quiet)      ? / Esc / q    Close help / Quit"),
        Line::from(""),
        Line::from(Span::styled(
            "Focused Item Full Detail",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        )),
    ];

    if let Some(item) = app.current_item() {
        lines.push(Line::from(format!("  ID:          {}", item.record.id)));
        lines.push(Line::from(format!(
            "  Provider:    {}  |  Kind: {}  |  Group: {}",
            item.record.provider,
            item.record.kind.as_str(),
            app.item_group_label(item)
        )));
        lines.push(Line::from(format!(
            "  Display:     {}",
            item.record.display_name
        )));
        lines.push(Line::from(format!(
            "  Target Key:  {}",
            item.record.target_key
        )));
        lines.push(Line::from(format!(
            "  Policy:      {:?} (confidence={:?}, risk={:?}, recoverable={})",
            item.decision,
            item.record.confidence,
            item.record.risk_level,
            is_recoverable_item(item)
        )));
        lines.push(Line::from(format!(
            "  Footprint:   {} RAM, {} disk",
            crate::shared::format_bytes(item.record.memory_bytes),
            crate::shared::format_bytes(item.record.disk_bytes)
        )));
        lines.push(Line::from(format!("  Reason:      {}", item.reason)));
        if let Some(ref cmd) = item.record.trigger_cmd {
            lines.push(Line::from(format!("  Trigger Cmd: {cmd}")));
        }
        let recipe = serde_json::to_string_pretty(&item.record.rollback_recipe)
            .unwrap_or_else(|_| item.record.rollback_recipe.to_string());
        lines.push(Line::from("  Recipe:"));
        for rline in recipe.lines().take(8) {
            lines.push(Line::from(format!("    {rline}")));
        }
    } else {
        lines.push(Line::from("  No item focused in the current view."));
    }

    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        " Press [?], [Esc], or [q] to close this overlay ",
        Style::default()
            .fg(Color::Black)
            .bg(Color::Cyan)
            .add_modifier(Modifier::BOLD),
    )));

    let popup = Paragraph::new(lines).wrap(Wrap { trim: false }).block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::Cyan))
            .title(" Help & Resource Inspector "),
    );
    f.render_widget(popup, area);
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
                        crate::shared::format_bytes(mem),
                        crate::shared::format_bytes(disk)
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
                    crate::shared::format_bytes(item.record.disk_bytes)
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
        Stage::Select | Stage::HelpOverlay => return,
    };

    let popup = Paragraph::new(body).wrap(Wrap { trim: true }).block(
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
    use tempfile::TempDir;
    use zeroside_core::{
        Attribution, Confidence, GcRoot, OwnershipEdge, RiskLevel, RootKind, RootStatus, new_id,
        now_unix_secs,
    };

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

    fn make_record(
        id: &str,
        provider: &str,
        kind: ResourceKind,
        target_key: &str,
        display_name: &str,
        recipe: serde_json::Value,
    ) -> ResourceRecord {
        let now = now_unix_secs();
        ResourceRecord {
            id: id.into(),
            provider: provider.into(),
            kind,
            target_key: target_key.into(),
            display_name: display_name.into(),
            trigger_cmd: None,
            confidence: Confidence::Exact,
            risk_level: RiskLevel::Low,
            state: ResourceState::Active,
            memory_bytes: 0,
            disk_bytes: 1024,
            rollback_recipe: recipe,
            created_at: now,
            updated_at: now,
        }
    }

    #[test]
    fn batch_selection_filtering_and_footprint_calculations() {
        let items = vec![
            make_item("wt-empty-1", "worktree", PolicyDecision::AutoClean, 0),
            make_item(
                "wt-merged-2",
                "worktree",
                PolicyDecision::PromptReview,
                1_000,
            ),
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

        // Verify all expected filter tabs exist including network and brew-cask
        for expected in [
            "vm",
            "temp",
            "curl-sh",
            "brew",
            "brew-cask",
            "npm-global",
            "pnpm-global",
            "bun-global",
            "uv-tool",
            "pipx",
            "cargo-install",
            "go-install",
            "worktree",
            "process",
            "docker",
            "network",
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

    #[test]
    fn responsive_tabs_never_overflow_80_or_120_cols_and_keep_active_visible() {
        let mut items: Vec<TuiItem> = FILTER_TABS
            .iter()
            .filter_map(|(_, f)| *f)
            .filter(|f| *f != "network")
            .enumerate()
            .map(|(i, prov)| {
                let mut item =
                    make_item(&format!("item-{i}"), prov, PolicyDecision::AutoClean, 100);
                if prov == "docker" {
                    item.record.kind = ResourceKind::Network;
                }
                item
            })
            .collect();

        // Also ensure network tab counts Docker Network items cleanly.
        let mut app = AppState::new(items.clone(), None);
        let network_tab = FILTER_TABS
            .iter()
            .position(|(_, f)| *f == Some("network"))
            .unwrap();
        let brew_cask_tab = FILTER_TABS
            .iter()
            .position(|(_, f)| *f == Some("brew-cask"))
            .unwrap();
        assert!(!is_recoverable_item(&items[3])); // network/container item

        for width in [78u16, 118u16] {
            for target_tab in [0, network_tab, brew_cask_tab, FILTER_TABS.len() - 1] {
                app.set_tab(target_tab);
                let win = app.compute_visible_tab_window(width);
                assert!(
                    win.tabs.iter().any(|(idx, _)| *idx == target_tab),
                    "active tab {target_tab} missing from window at width {width}"
                );
                assert_eq!(win.tabs[win.selected].0, target_tab);

                let rendered_len: usize = (if win.has_left_overflow { 4 } else { 0 })
                    + (if win.has_right_overflow { 4 } else { 0 })
                    + win
                        .tabs
                        .iter()
                        .map(|(_, s)| s.chars().count() + 2)
                        .sum::<usize>()
                    + win.tabs.len().saturating_sub(1) * 3;
                assert!(
                    rendered_len <= usize::from(width),
                    "tab window overflowed {width} cols: {rendered_len}"
                );
            }
        }

        // Sparse items: Tab/BackTab skips empty tabs intuitively.
        items.retain(|i| matches!(i.record.provider.as_str(), "worktree" | "brew-cask"));
        let mut sparse_app = AppState::new(items, None);
        assert_eq!(sparse_app.active_tab, 0);
        sparse_app.next_tab();
        assert_eq!(sparse_app.active_filter(), Some("worktree"));
        sparse_app.next_tab();
        assert_eq!(sparse_app.active_filter(), Some("brew-cask"));
        sparse_app.next_tab();
        assert_eq!(sparse_app.active_tab, 0);
        sparse_app.prev_tab();
        assert_eq!(sparse_app.active_filter(), Some("brew-cask"));
    }

    #[test]
    fn grouping_toggle_groups_by_session_and_worktree_preserving_cursor() {
        let mut item_a = make_item("a-host", "temp", PolicyDecision::AutoClean, 100);
        item_a.record.target_key = "/tmp/host.tmp".into();

        let mut item_b = make_item("b-sess", "process", PolicyDecision::AutoClean, 200);
        item_b.record.kind = ResourceKind::Process;

        let mut item_c = make_item("c-wt", "worktree", PolicyDecision::PromptReview, 300);
        item_c.record.rollback_recipe = serde_json::json!({
            "worktree_path": "/tmp/repo/.worktrees/agent-feat"
        });

        let mut app = AppState::new(vec![item_a, item_b, item_c], None);
        let mut groups = HashMap::new();
        groups.insert("b-sess".into(), "Session sess-123 (claude, ended)".into());
        app.set_session_groups(groups);

        // Focus b-sess in Flat mode (index 1), then toggle to SessionWorktree grouping.
        app.cursor = 1;
        assert_eq!(app.current_item().unwrap().record.id, "b-sess");

        app.toggle_group_mode();
        assert_eq!(app.group_mode, GroupMode::SessionWorktree);
        assert_eq!(app.current_item().unwrap().record.id, "b-sess");
        assert!(app.status_message.contains("Session / Worktree"));

        let grouped_ids: Vec<String> = app
            .visible_indices()
            .into_iter()
            .map(|i| app.items[i].record.id.clone())
            .collect();
        // Alphabetical group order: "Host (temp)" < "Session sess-123..." < "Worktree agent-feat"
        assert_eq!(grouped_ids, vec!["a-host", "b-sess", "c-wt"]);

        // Toggle back to Flat.
        app.toggle_group_mode();
        assert_eq!(app.group_mode, GroupMode::Flat);
    }

    #[tokio::test]
    async fn help_overlay_toggles_and_closes_without_quitting() {
        let tmp = TempDir::new().unwrap();
        let ledger = Ledger::open(&tmp.path().join("ledger.db")).unwrap();
        let registry = ProviderRegistry::with_defaults();
        let cleanup_ctx = CleanupContext::new(tmp.path().join("trash"));
        let opts = TuiLaunchOptions {
            repo: None,
            explicit_repo: false,
            workspace_dirs: Vec::new(),
            include_global_roots: false,
            provider_filters: Vec::new(),
            no_rescan: true,
            force_default: false,
            sessions_dir: None,
            temp_patterns: Vec::new(),
            watchlist_paths: Vec::new(),
            shell_rc_files: Vec::new(),
            pinned_targets: Vec::new(),
        };

        let mut app = AppState::new(
            vec![make_item("res-1", "temp", PolicyDecision::AutoClean, 512)],
            None,
        );

        let press = |code| KeyEvent::new(code, KeyModifiers::NONE);

        // `?` opens HelpOverlay
        let should_quit = handle_key_event(
            press(KeyCode::Char('?')),
            &mut app,
            &ledger,
            &registry,
            &cleanup_ctx,
            &opts,
        )
        .await
        .unwrap();
        assert!(!should_quit);
        assert_eq!(app.stage, Stage::HelpOverlay);

        // `q` inside HelpOverlay closes modal without quitting the app
        let should_quit = handle_key_event(
            press(KeyCode::Char('q')),
            &mut app,
            &ledger,
            &registry,
            &cleanup_ctx,
            &opts,
        )
        .await
        .unwrap();
        assert!(!should_quit);
        assert_eq!(app.stage, Stage::Select);

        // Re-open with `?`, close with `Esc`
        handle_key_event(
            press(KeyCode::Char('?')),
            &mut app,
            &ledger,
            &registry,
            &cleanup_ctx,
            &opts,
        )
        .await
        .unwrap();
        assert_eq!(app.stage, Stage::HelpOverlay);
        let should_quit = handle_key_event(
            press(KeyCode::Esc),
            &mut app,
            &ledger,
            &registry,
            &cleanup_ctx,
            &opts,
        )
        .await
        .unwrap();
        assert!(!should_quit);
        assert_eq!(app.stage, Stage::Select);
    }

    #[tokio::test]
    async fn ignore_key_and_undo_key_roundtrip_with_ledger_and_trash() {
        let tmp = TempDir::new().unwrap();
        let db_path = tmp.path().join("ledger.db");
        let trash_dir = tmp.path().join("trash");
        let ledger = Ledger::open(&db_path).unwrap();
        let registry = ProviderRegistry::with_defaults();
        let cleanup_ctx = CleanupContext::new(trash_dir.clone());
        let opts = TuiLaunchOptions {
            repo: None,
            explicit_repo: false,
            workspace_dirs: Vec::new(),
            include_global_roots: false,
            provider_filters: Vec::new(),
            no_rescan: true,
            force_default: false,
            sessions_dir: None,
            temp_patterns: Vec::new(),
            watchlist_paths: Vec::new(),
            shell_rc_files: Vec::new(),
            pinned_targets: Vec::new(),
        };

        // 1. Seed a real file on disk + resource in ledger for ignore + clean + undo tests.
        let scratch = tmp.path().join("scratch.tmp");
        std::fs::write(&scratch, "hello-zeroside").unwrap();
        let rec_ignore = make_record(
            &new_id(),
            "temp",
            ResourceKind::FsEntry,
            &scratch.to_string_lossy(),
            "scratch.tmp",
            serde_json::json!({ "entity": "temp_file", "path": scratch }),
        );
        ledger.upsert_resource(&rec_ignore).unwrap();

        let mut app = AppState::new(
            vec![TuiItem {
                record: rec_ignore.clone(),
                decision: PolicyDecision::AutoClean,
                reason: "temp".into(),
            }],
            None,
        );

        // Press `i` -> ignores resource in ledger and removes from visible TUI items.
        handle_key_event(
            KeyEvent::new(KeyCode::Char('i'), KeyModifiers::NONE),
            &mut app,
            &ledger,
            &registry,
            &cleanup_ctx,
            &opts,
        )
        .await
        .unwrap();
        assert!(app.items.is_empty());
        assert_eq!(
            ledger.get_resource(&rec_ignore.id).unwrap().unwrap().state,
            ResourceState::Ignored
        );
        assert_eq!(app.summary.ignored_items.len(), 1);

        // 2. Unignore and run clean -> quarantine -> press `u` to undo!
        ledger.unignore_resource(&rec_ignore.id).unwrap();
        let fresh_rec = ledger.get_resource(&rec_ignore.id).unwrap().unwrap();
        let mut app2 = AppState::new(
            vec![TuiItem {
                record: fresh_rec,
                decision: PolicyDecision::AutoClean,
                reason: "temp".into(),
            }],
            None,
        );
        execute_batch_clean(&mut app2, &ledger, &registry, &cleanup_ctx, false).await;
        assert!(!scratch.exists());
        assert!(app2.items.is_empty());
        assert_eq!(app2.summary.cleaned_items.len(), 1);

        // Press `u` -> restores `scratch.tmp` from quarantine and refreshes TUI items!
        handle_key_event(
            KeyEvent::new(KeyCode::Char('u'), KeyModifiers::NONE),
            &mut app2,
            &ledger,
            &registry,
            &cleanup_ctx,
            &opts,
        )
        .await
        .unwrap();
        assert!(scratch.is_file());
        assert_eq!(std::fs::read_to_string(&scratch).unwrap(), "hello-zeroside");
        assert_eq!(app2.items.len(), 1);
        assert_eq!(app2.items[0].record.id, rec_ignore.id);
        assert!(app2.status_message.contains("Undid receipt"));
    }

    #[tokio::test]
    async fn execute_batch_clean_contains_provider_errors_without_aborting() {
        let tmp = TempDir::new().unwrap();
        let ledger = Ledger::open(&tmp.path().join("ledger.db")).unwrap();
        let cleanup_ctx = CleanupContext::new(tmp.path().join("trash"));

        // `temp` provider returns Err(...) when rollback_recipe is missing `path`.
        let rec_cleanup_err = make_record(
            &new_id(),
            "temp",
            ResourceKind::FsEntry,
            "/tmp/broken-recipe",
            "broken-item",
            serde_json::json!({}),
        );
        // Unknown provider also triggers failure containment without returning Err.
        let rec_missing_prov = make_record(
            &new_id(),
            "nonexistent-provider",
            ResourceKind::FsEntry,
            "/tmp/ghost",
            "ghost-item",
            serde_json::json!({}),
        );
        let scratch = tmp.path().join("good.tmp");
        std::fs::write(&scratch, "ok").unwrap();
        let rec_good = make_record(
            &new_id(),
            "temp",
            ResourceKind::FsEntry,
            &scratch.to_string_lossy(),
            "good.tmp",
            serde_json::json!({ "entity": "temp_file", "path": scratch }),
        );
        ledger.upsert_resource(&rec_cleanup_err).unwrap();
        ledger.upsert_resource(&rec_missing_prov).unwrap();
        ledger.upsert_resource(&rec_good).unwrap();

        let registry = ProviderRegistry::with_defaults();
        let mut app = AppState::new(
            vec![
                TuiItem {
                    record: rec_cleanup_err,
                    decision: PolicyDecision::AutoClean,
                    reason: "test".into(),
                },
                TuiItem {
                    record: rec_missing_prov,
                    decision: PolicyDecision::AutoClean,
                    reason: "test".into(),
                },
                TuiItem {
                    record: rec_good,
                    decision: PolicyDecision::AutoClean,
                    reason: "test".into(),
                },
            ],
            None,
        );

        execute_batch_clean(&mut app, &ledger, &registry, &cleanup_ctx, false).await;
        assert_eq!(app.summary.failed_items.len(), 2);
        assert!(
            app.summary
                .failed_items
                .iter()
                .any(|(name, err)| name == "broken-item" && err.contains("missing `path`"))
        );
        assert_eq!(app.summary.cleaned_items.len(), 1);
        assert!(app.status_message.starts_with('⚠'));
        assert!(app.status_message.contains("1 cleaned, 2 failed"));
        assert!(!scratch.exists());
    }

    #[cfg(unix)]
    #[test]
    fn execute_batch_promote_graduates_binaries_and_surfaces_collisions() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = TempDir::new().unwrap();
        let local_bin = tmp.path().join("local-bin");
        std::fs::create_dir_all(&local_bin).unwrap();

        // Pre-populate a collision in local_bin/collide-bin
        std::fs::write(local_bin.join("collide-bin"), "existing-user-binary").unwrap();

        let prefix = tmp.path().join("session-prefix");
        let bin_dir = prefix.join("bin");
        std::fs::create_dir_all(&bin_dir).unwrap();
        for name in ["grad-bin", "collide-bin"] {
            let p = bin_dir.join(name);
            std::fs::write(&p, "#!/bin/sh\necho ok\n").unwrap();
            let mut perms = std::fs::metadata(&p).unwrap().permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&p, perms).unwrap();
        }

        let ledger = Ledger::open(&tmp.path().join("ledger.db")).unwrap();
        let now = now_unix_secs();
        let mut sess = GcRoot {
            id: "sess-prom".into(),
            kind: RootKind::Session,
            agent_type: Some("claude".into()),
            root_pid: None,
            repo_root: None,
            worktree_path: None,
            prefix_dir: Some(prefix.clone()),
            status: RootStatus::Ended,
            created_at: now,
            last_seen_at: now,
            ended_at: Some(now),
        };
        sess.prefix_dir = Some(prefix.clone());
        ledger.upsert_root(&sess).unwrap();

        let rec = make_record(
            &new_id(),
            "temp",
            ResourceKind::EphemeralPrefix,
            &prefix.to_string_lossy(),
            "session-prefix",
            serde_json::json!({
                "entity": "session_prefix",
                "path": prefix,
            }),
        );
        let res_id = ledger.upsert_resource(&rec).unwrap();
        ledger
            .add_edge(&OwnershipEdge {
                root_id: "sess-prom".into(),
                resource_id: res_id.clone(),
                attribution: Attribution::Prefix,
                created_at: now,
            })
            .unwrap();

        let mut app = AppState::new(
            vec![TuiItem {
                record: rec,
                decision: PolicyDecision::AutoClean,
                reason: "prefix".into(),
            }],
            None,
        );

        execute_batch_promote_in_bin_dir(&mut app, &ledger, &local_bin);

        assert!(app.items.is_empty());
        assert_eq!(app.summary.promoted_items.len(), 1);
        assert!(
            app.summary
                .graduated_binaries
                .iter()
                .any(|s| s.contains("grad-bin"))
        );
        assert!(
            app.summary
                .graduation_collisions
                .iter()
                .any(|s| s.contains("collide-bin"))
        );
        assert!(app.status_message.contains("graduated: grad-bin"));
        assert!(app.status_message.contains("collision(s): collide-bin"));
        assert!(
            std::fs::symlink_metadata(local_bin.join("grad-bin"))
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(
            std::fs::read_to_string(local_bin.join("collide-bin")).unwrap(),
            "existing-user-binary"
        );
        let receipts = ledger.list_recent_receipts(10).unwrap();
        assert_eq!(receipts.len(), 1);
        assert_eq!(receipts[0].action, CleanupAction::Promote);
    }

    #[test]
    fn draw_ui_renders_cleanly_at_80x24_and_120x30_across_modes_and_help() {
        use ratatui::backend::TestBackend;

        let items: Vec<TuiItem> = FILTER_TABS
            .iter()
            .filter_map(|(_, f)| *f)
            .filter(|f| *f != "network")
            .enumerate()
            .map(|(i, prov)| {
                let mut item =
                    make_item(&format!("item-{i}"), prov, PolicyDecision::AutoClean, 100);
                if prov == "docker" {
                    item.record.kind = ResourceKind::Network;
                }
                item
            })
            .collect();

        let mut app = AppState::new(items, None);
        let brew_cask_tab = FILTER_TABS
            .iter()
            .position(|(_, f)| *f == Some("brew-cask"))
            .unwrap();
        app.set_tab(brew_cask_tab);
        app.toggle_group_mode();

        for (w, h) in [(80u16, 24u16), (120u16, 30u16)] {
            let backend = TestBackend::new(w, h);
            let mut terminal = Terminal::new(backend).unwrap();
            app.stage = Stage::Select;
            terminal.draw(|f| draw_ui(f, &app)).unwrap();

            let buf_str: String = terminal
                .backend()
                .buffer()
                .content()
                .iter()
                .map(|c| c.symbol())
                .collect();
            assert!(
                buf_str.contains("brew-cask"),
                "active brew-cask tab must be rendered at {w}x{h}"
            );
            assert!(
                buf_str.contains("GROUP"),
                "grouped table header must render in SessionWorktree mode at {w}x{h}"
            );

            app.stage = Stage::HelpOverlay;
            terminal.draw(|f| draw_ui(f, &app)).unwrap();
            let help_str: String = terminal
                .backend()
                .buffer()
                .content()
                .iter()
                .map(|c| c.symbol())
                .collect();
            assert!(
                help_str.contains("Help & Resource Inspector"),
                "help overlay must render at {w}x{h}"
            );
        }
    }

    #[test]
    fn scoped_panic_hook_runs_cleanup_before_previous_hook_and_restores_cleanly() {
        let order = Arc::new(Mutex::new(Vec::<&'static str>::new()));
        let order_prev = Arc::clone(&order);

        let prev_saved = panic::take_hook();
        panic::set_hook(Box::new(move |_| {
            order_prev.lock().unwrap().push("prev");
        }));

        let order_cleanup = Arc::clone(&order);
        let (active, prev_slot) = install_scoped_panic_hook(move || {
            order_cleanup.lock().unwrap().push("cleanup");
        });

        let res = panic::catch_unwind(|| {
            panic!("simulated TUI panic");
        });
        assert!(res.is_err());

        restore_scoped_panic_hook(&active, &prev_slot);
        assert_eq!(*order.lock().unwrap(), vec!["cleanup", "prev"]);

        // Subsequent panic after restore only invokes `prev` (not `cleanup`).
        order.lock().unwrap().clear();
        let res2 = panic::catch_unwind(|| {
            panic!("post-restore panic");
        });
        assert!(res2.is_err());
        assert_eq!(*order.lock().unwrap(), vec!["prev"]);

        // Restore original Rust test panic hook.
        panic::set_hook(prev_saved);
    }
}
