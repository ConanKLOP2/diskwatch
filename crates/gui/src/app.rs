//! The egui application: Resource Monitor style panels, one per disk, in a dock the user can
//! rearrange freely (drag tabs to split, move, group or float them; `+` adds panels).

use crate::ai_panel::AiState;
use crate::alert_history::{AlertHistory, HistoryEntry};
use crate::alert_ux::{
    copied_visible, copy_full, copy_redacted, undo_for, undo_strip_ui, CopyHeader, Freeze, Undo,
    COPIED_MS,
};
use crate::alerts::{
    alert_view, alerts_section_ui, apply_alert_actions, banner_model, banner_ui,
    history_section_ui, ignored_section_ui, visible_history, AlertAction, AlertSink,
};
use crate::bridge_panel::{bridge_ui, real_start, BridgeState, BridgeStatus};
use crate::buildline::build_line;
use crate::clock::now_ms;
use crate::column_resize::{self, Col, Columns, Extra, Hidden, Table, Widths};
use crate::elevate::{feedback_text, relaunch_as_admin, Relaunch};
use crate::findings::{basis_for, findings_ui, Basis};
use crate::findings_keep::KeepLog;
use crate::graph_zoom::{graph, visible_peak};
use crate::i18n::{disk_title, etw_stats, t, Lang, Text};
use crate::layout::{
    findings_tab_title, fit_middle, needs_short_label, table_layout, toolbar_rows, Density,
    TableLayout, FILE_FIXED, GAP, PROC_FIXED, RESP_W,
};
use crate::level::{DiskNotice, Level};
use crate::model::{
    file_row_tsv, file_table_tsv, filter_files, filter_processes, next_snapshot, process_row_tsv,
    process_table_tsv, sort_files, sort_processes, FileCol, ProcCol, Sort,
};
use crate::profile_ui::{self, ProfileState};
use crate::report_build::build_report;
use crate::row_select::{
    file_link, process_link, FileId, Link, Menu, MenuTarget, ProcId, RowState, Selection,
};
use crate::row_ui::{self, RowEnv};
use crate::section_resize::{self as resize, Section, SectionHeights};
use crate::settings::{Appearance, Remember, Saved, Store};
use crate::settings_ui::{self, SheetModel};
use crate::source::{DiskInfo, DiskTables, EtwState, Snapshot, Source};
use crate::states::{self, table_empty_text, DataState};
use crate::theme::{pal, secondary};
use crate::units::{ByteColumn, ByteUnits};
use crate::view_opts::{
    active_switch, compact_count, cumulative_switch, direction_switch, direction_width,
    empty_message, switches, totals_note, view_tables, ViewChoice,
};
use crate::volume_tabs;
use diskwatch::live::{HelperPlan, Link as HelperLink};
use diskwatch::render::human_bytes;
use diskwatch_core::alert_log::{self, AlertLog};
use diskwatch_core::pid_text;
use diskwatch_core::profile::ProfileChoice;
use diskwatch_core::report::{analyze_redacted_with, analyze_with, Finding, Redaction, Thresholds};
use diskwatch_core::watch::Alert;
use eframe::egui::{self, Color32, RichText, Ui, ViewportBuilder, ViewportId};
use egui_dock::{DockArea, DockState, Node, NodeIndex, Style, SurfaceIndex, TabViewer};
use egui_extras::{Column, TableBuilder, TableRow};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

pub(crate) const WINDOWS: [u64; 4] = [5, 10, 30, 60];

/// Size of the small text (tags, badges, notes). egui's 9 pt is too small for Vietnamese: the
/// stacked accents run together.
const SMALL_TEXT: f32 = 11.5;

/// Use Segoe UI when present: egui's built-in font lacks some Vietnamese letters. The Chinese and
/// Japanese fonts are loaded when something painted needs them (D108).
pub fn install_fonts(ctx: &egui::Context) {
    crate::fonts::install(ctx);
    ctx.all_styles_mut(|style| {
        style.visuals.text_alpha_from_coverage = TEXT_COVERAGE;
        style.spacing.scroll = crate::theme::scroll_style();
        if let Some(small) = style.text_styles.get_mut(&egui::TextStyle::Small) {
            small.size = SMALL_TEXT;
        }
    });
}

/// Glyph coverage to alpha, in both themes: egui 0.31 used this for all text, and the later
/// per-theme defaults draw the small text thinner (D90).
const TEXT_COVERAGE: egui::epaint::AlphaFromCoverage = egui::epaint::AlphaFromCoverage::Gamma(0.55);

/// One dockable panel. Every kind can be opened any number of times per disk.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Pane {
    /// Table with every disk (like Resource Monitor's Storage).
    Storage,
    /// Everything of one disk: header, graph, filter, process and file tables.
    Disk(u32),
    /// Only the graph of one disk.
    Graph(u32),
    /// Only the process table of one disk.
    Processes(u32),
    /// Only the file table of one disk.
    Files(u32),
    /// Local anomaly rules over the current report.
    Findings,
    /// Opt-in AI analysis (never part of a preset).
    Ai,
    /// Opt-in MCP bridge to the unprivileged `diskwatch mcp` (never part of a preset).
    Bridge,
}

/// The panes of the "+" menu that do not belong to one disk, with their titles.
pub const ADD_MENU: [(Text, Pane); 4] = [
    (Text::PaneStorage, Pane::Storage),
    (Text::PaneFindings, Pane::Findings),
    (Text::PaneAi, Pane::Ai),
    (Text::PaneBridge, Pane::Bridge),
];

/// The title text of a pane that does not belong to one disk.
pub fn global_pane_text(pane: Pane) -> Option<Text> {
    ADD_MENU.iter().find(|(_, p)| *p == pane).map(|(t, _)| *t)
}

/// Panes that keep state under a fixed id: they can be open only once.
pub fn is_single_instance(pane: Pane) -> bool {
    matches!(pane, Pane::Findings | Pane::Ai | Pane::Bridge)
}

/// Panels with forms and long results: they need a big area, not the short top group.
pub fn needs_room(pane: Pane) -> bool {
    matches!(pane, Pane::Ai | Pane::Bridge)
}

/// The least size, in points, a panel keeps when the user drags a splitter. egui_dock's own
/// default is 175, which kept a short panel (the Storage table) far taller than its rows; 48
/// leaves the tab bar and about one row.
pub(crate) const MIN_PANE_EXTENT: f32 = 48.0;

/// The dock style: egui's look, with the splitters allowed to shrink a panel to
/// [`MIN_PANE_EXTENT`].
pub(crate) fn dock_style(egui_style: &egui::Style) -> Style {
    let mut style = Style::from_egui(egui_style);
    style.separator.extra = MIN_PANE_EXTENT;
    style
}

/// The group with most room: the first one holding a per-disk panel (disk, files or processes).
fn roomy_leaf(dock: &DockState<Pane>) -> Option<(SurfaceIndex, NodeIndex)> {
    let find = |want: fn(&Pane) -> bool| {
        dock.iter_all_tabs()
            .find(|(_, p)| want(p))
            .map(|(loc, _)| loc)
    };
    find(|p| matches!(p, Pane::Disk(_)))
        .or_else(|| find(|p| matches!(p, Pane::Files(_))))
        .or_else(|| find(|p| matches!(p, Pane::Processes(_))))
}

/// Show `pane`: select its tab when it is already open, otherwise add it to the focused group
/// (panels that need room go to the biggest group instead).
pub fn focus_or_add(dock: &mut DockState<Pane>, pane: Pane) {
    if let Some(loc) = dock.find_tab(&pane) {
        dock.set_active_tab(loc);
        dock.set_focused_node_and_surface((loc.0, loc.1));
    } else {
        if needs_room(pane) {
            if let Some(loc) = roomy_leaf(dock) {
                dock.set_focused_node_and_surface(loc);
            }
        }
        dock.push_to_focused_leaf(pane);
    }
}

/// Give the group holding `tab` this share of its parent split; returns the share it had.
/// `None` when the tab is missing or its group fills its surface alone.
pub fn set_tab_share(dock: &mut DockState<Pane>, tab: &Pane, share: f32) -> Option<f32> {
    let (surface, node, _) = dock.find_tab(tab)?;
    let parent = node.parent()?;
    let share = share.clamp(0.05, 0.95);
    match &mut dock[surface][parent] {
        Node::Vertical(split) | Node::Horizontal(split) => {
            let fraction = &mut split.fraction;
            let old = if node.is_left() {
                *fraction
            } else {
                1.0 - *fraction
            };
            *fraction = if node.is_left() { share } else { 1.0 - share };
            Some(old)
        }
        _ => None,
    }
}

/// Share the Findings group gets when the user presses "Expand".
const FINDINGS_EXPANDED_SHARE: f32 = 0.75;

/// Narrow window: the share of the room the group in focus gets, in every split around it.
const NARROW_FOCUS_SHARE: f32 = 0.78;

/// Narrow window (D61): one content area at a time. Give the group `node` `share` of every split
/// that contains it (the others keep their tab strip and the rest, and the user can still drag
/// the splitters).
pub fn prioritise_leaf(
    dock: &mut DockState<Pane>,
    surface: SurfaceIndex,
    node: NodeIndex,
    share: f32,
) {
    let share = share.clamp(0.05, 0.95);
    let mut cur = node;
    while let Some(parent) = cur.parent() {
        match &mut dock[surface][parent] {
            Node::Vertical(split) | Node::Horizontal(split) => {
                split.fraction = if cur.is_left() { share } else { 1.0 - share };
            }
            _ => break,
        }
        cur = parent;
    }
}

/// Share of the height of the whole window taken by the Storage / Findings group.
const TOP_GROUP_FRAC: f32 = 0.22;
/// Monitor preset: share of the left column for Storage / Findings, and of the rest for the
/// process table (the file table gets what remains).
const MONITOR_TOP_FRAC: f32 = 0.24;
const MONITOR_PROCS_FRAC: f32 = 0.4;

/// Ready-made arrangements; the user can start from one and change it freely.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Preset {
    /// All disks as tabs of one group.
    Tabs,
    /// One column per disk.
    SideBySide,
    /// Resource Monitor: tables stacked on the left, one graph per disk on the right.
    Monitor,
}

/// Build the dock of a preset for the given disk numbers.
pub fn preset(kind: Preset, disks: &[u32]) -> DockState<Pane> {
    let Some((&first, rest)) = disks.split_first() else {
        return DockState::new(vec![Pane::Storage, Pane::Findings]);
    };
    match kind {
        Preset::Tabs => {
            let mut state = DockState::new(disks.iter().map(|d| Pane::Disk(*d)).collect());
            state.main_surface_mut().split_above(
                NodeIndex::root(),
                TOP_GROUP_FRAC,
                vec![Pane::Storage, Pane::Findings],
            );
            state
        }
        Preset::SideBySide => {
            let mut state = DockState::new(vec![Pane::Disk(first)]);
            let tree = state.main_surface_mut();
            let [mut parent, _] = tree.split_above(
                NodeIndex::root(),
                TOP_GROUP_FRAC,
                vec![Pane::Storage, Pane::Findings],
            );
            for (i, d) in rest.iter().enumerate() {
                // `parent` keeps 1/remaining of the width; the new node gets the rest.
                let remaining = (rest.len() + 1 - i) as f32;
                let [_, new] = tree.split_right(parent, 1.0 / remaining, vec![Pane::Disk(*d)]);
                parent = new;
            }
            state
        }
        Preset::Monitor => {
            let mut state = DockState::new(vec![Pane::Files(first)]);
            let tree = state.main_surface_mut();
            let [left, mut right] =
                tree.split_right(NodeIndex::root(), 0.68, vec![Pane::Graph(first)]);
            for (i, d) in rest.iter().enumerate() {
                let remaining = (rest.len() + 1 - i) as f32;
                let [_, new] = tree.split_below(right, 1.0 / remaining, vec![Pane::Graph(*d)]);
                right = new;
            }
            // Storage on top with room for its rows, then the processes, then the files.
            // (`split_above` returns `[old, new]`; the old node keeps the lower part.)
            let [rest, _top] =
                tree.split_above(left, MONITOR_TOP_FRAC, vec![Pane::Storage, Pane::Findings]);
            tree.split_above(rest, MONITOR_PROCS_FRAC, vec![Pane::Processes(first)]);
            state
        }
    }
}

/// Per-disk UI state, shared by every panel of that disk.
pub(crate) struct PanelState {
    proc_sort: Sort<ProcCol>,
    file_sort: Sort<FileCol>,
    pub(crate) filter: String,
    /// Id of the filter box last interacted with (or first drawn) for this disk.
    filter_id: Option<egui::Id>,
    /// Pass number of the last interaction with that box; the highest wins Ctrl+F.
    filter_touched: u64,
    /// The pass each window last drew that box in: Ctrl+F takes only a box on screen.
    filter_drawn: HashMap<ViewportId, u64>,
    /// Section heights the user dragged (memory only unless "Remember settings" is on; D55, D59).
    sizes: SectionHeights,
    /// The heights the three sections had on screen in the last frame (graph, processes, files):
    /// what a drag redistributes (D62).
    shown: [f32; 3],
    /// Selected row, hidden processes, notices and the row menu (D60; memory only).
    pub(crate) rows: RowState,
    /// Graph time range, "Active only" and "Cumulative since start" (D73).
    pub(crate) view: ViewChoice,
    /// "Reset totals" was pressed.
    reset_totals: bool,
    /// The volume of this disk the tables are narrowed to (D100); `None` = the whole disk.
    pub(crate) volume: Option<Arc<str>>,
}

impl PanelState {
    fn with_prefs(sizes: SectionHeights, view: ViewChoice) -> Self {
        Self {
            sizes,
            view,
            ..Self::default()
        }
    }
}

impl Default for PanelState {
    fn default() -> Self {
        Self {
            proc_sort: Sort {
                col: ProcCol::Total,
                desc: true,
            },
            file_sort: Sort {
                col: FileCol::Total,
                desc: true,
            },
            filter: String::new(),
            filter_id: None,
            filter_touched: 0,
            filter_drawn: HashMap::new(),
            volume: None,
            sizes: SectionHeights::default(),
            shown: [
                resize::GRAPH_DEFAULT,
                resize::PROC_DEFAULT,
                resize::FILE_DEFAULT_MIN,
            ],
            rows: RowState::default(),
            view: ViewChoice::default(),
            reset_totals: false,
        }
    }
}

pub struct App {
    /// Shared with the bridge's pipe threads (read-only accessors only).
    source: Arc<Source>,
    /// This run was started with `--disk-io` (D67): the elevated copy is started with it too.
    disk_io: bool,
    /// Starts the elevated copy; a field so that tests never raise a UAC prompt.
    elevate: fn(bool, Lang) -> Relaunch,
    /// Makes the plan for the elevated helper (D75). Only `main` gives the real one, whose
    /// launcher raises the Windows prompt; without it nothing can be started.
    helper_plan: HelperMaker,
    snap: Snapshot,
    /// Freeze the live view (in memory only, off at every start).
    paused: bool,
    dock: DockState<Pane>,
    /// The dock is filled with the starting preset once the disks are known.
    preset: Option<Preset>,
    /// The layout last applied (the starting one or a toolbar pick): what Restore layout re-applies.
    current_preset: Preset,
    /// The bottom tip was hidden with its button (in memory only, back at every start).
    hint_dismissed: bool,
    window: u64,
    panels: HashMap<u32, PanelState>,
    /// The drive letters shown as panels of their own (D103), from the shown snapshot.
    volume_disks: Vec<DiskInfo>,
    /// Disks shown in an operating-system window of their own.
    detached: Vec<u32>,
    /// Draw only the windows of the detached disks (headless checks).
    #[cfg(test)]
    window_only: bool,
    lang: Lang,
    /// Which build runs (read once: the executable's file time does not change while it runs).
    build: diskwatch_core::buildinfo::BuildInfo,
    ai: AiState,
    /// The MCP bridge: off at every start, never remembered.
    bridge: BridgeState,
    /// Global switch: when off, no banner, no alert list, no taskbar flash.
    alerts_on: bool,
    /// Ask the operating system to flash the taskbar on a new alert.
    flash: bool,
    /// Append new alerts to the alert log (on by default; never in demo mode).
    log_on: bool,
    /// "Keep log" of the Findings pane (D79).
    keep: KeepLog,
    alert_log: Option<AlertLog>,
    /// Warning/Critical alerts that went away, kept in memory (bounded) so they stay visible.
    history: AlertHistory,
    /// The strip that follows a Dismiss or Ignore for a few seconds, with its Undo.
    undo: Option<Undo>,
    /// The strip that follows a layout button that replaced a customised layout.
    layout_undo: Option<LayoutUndo>,
    /// While the display is frozen: since when and how many new alerts arrived.
    freeze: Option<Freeze>,
    /// "Copied" is shown next to the copy buttons until this time (Unix ms).
    copied_until: Option<u64>,
    /// When the shown snapshot was taken (Unix ms; stays put while the display is frozen).
    snap_ms: u64,
    /// The averaging window the shown snapshot was taken with: its counts are only right over
    /// this one, also while the display is frozen and another window is picked.
    snap_window: u64,
    /// The level the shown rows were counted at: what the status bar says of a frozen display.
    snap_level: Level,
    /// When the source was last asked for a snapshot, and for what.
    taken: Option<(u64, SnapshotKey)>,
    /// Something changed what a snapshot holds: take one on the next frame.
    stale: bool,
    /// Alerts the user's own Hide or Ignore took out of the shown list (`true`: by an ignore),
    /// kept while frozen or while the Undo strip is up, so that Undo can put them back.
    frozen_out: Vec<(bool, Alert)>,
    /// The share the Findings group had before "Expand" (`Some` while expanded).
    findings_expanded: Option<f32>,
    /// The window is narrow (D61): one group at a time gets most of the room.
    was_narrow: bool,
    /// The group that last got that room (the priority is given again only when the focus moves).
    narrow_focus: Option<(SurfaceIndex, NodeIndex)>,
    /// One graph scale for every disk (default off: each graph scales to its own data).
    same_scale: bool,
    /// "Mark busy disks" (D134): colour and `!` marks for a disk over the alert thresholds.
    busy_colour: bool,
    /// The bar with the full path of the selected row (D136); on unless the user turns it off.
    details_bar: bool,
    /// Threshold profile: the choice, the disk-type detection and what the watchdog runs with.
    profile: ProfileState,
    /// The Settings sheet is open (or sliding in).
    settings_open: bool,
    /// The sheet just closed: the gear button takes the keyboard focus back on its next draw.
    focus_gear: bool,
    /// Light / dark choice, and the one last handed to egui.
    appearance: Appearance,
    applied_appearance: Option<Appearance>,
    /// Where the byte units of the tables are written (D82).
    units: ByteUnits,
    /// What the tables count (D100); the source follows it.
    level: Level,
    /// The update card (D114) and the thread that looks in the folder.
    update: crate::updater::Ui,
    update_watch: crate::updater::Watch,
    /// The dragged table columns (D86), as last drawn.
    widths: Widths,
    /// Widths read from the settings file, to be given to the tables.
    load_widths: bool,
    /// "Remember settings" (D59): off at every start unless the settings file exists.
    remember: Remember,
    /// Section heights last dragged on any disk (what "Remember settings" keeps and new panels
    /// start with), and what each panel had when it was last compared.
    size_pref: SectionHeights,
    sizes_seen: HashMap<u32, SectionHeights>,
    /// The same for the view choices of the panels (D73).
    view_pref: ViewChoice,
    views_seen: HashMap<u32, ViewChoice>,
    /// Values a command-line flag set for this run, with what the settings file held: the file
    /// keeps its own value until the user changes that choice (a flag is for one run).
    pins: Pins,
    /// "Copied" on the About card until this time (Unix ms).
    about_copied_until: Option<u64>,
    /// The "Export history..." action of the Settings sheet (D68).
    export: crate::export_ui::ExportState,
    /// Opens the settings folder (a hook so the checks never open a real window).
    open_folder: fn(&std::path::Path),
    /// Shows a file in its folder in Explorer (a hook so the checks never launch one).
    reveal: fn(&str) -> Result<(), String>,
}

/// A choice the command line fixed for this run, and the file's own value for it.
struct Pin<T> {
    run: T,
    file: Option<T>,
}

#[derive(Default)]
struct Pins {
    lang: Option<Pin<Lang>>,
    profile: Option<Pin<ProfileChoice>>,
    preset: Option<Pin<Preset>>,
}

/// Which choices the command line gave (those win over the settings file).
#[derive(Clone, Copy, Debug, Default)]
pub struct Given {
    pub lang: bool,
    pub profile: bool,
    pub preset: bool,
}

/// Open a folder in Explorer (the user pressed "Open folder").
fn open_in_explorer(dir: &std::path::Path) {
    use windows::core::{w, PCWSTR};
    use windows::Win32::UI::Shell::ShellExecuteW;
    use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
    // the folder may not exist yet (nothing was ever written): the click creates it
    let _ = std::fs::create_dir_all(dir);
    let mut path: Vec<u16> = dir.to_string_lossy().encode_utf16().collect();
    path.push(0);
    // SAFETY: both strings are NUL-terminated and outlive the call; no window handle is passed.
    unsafe {
        ShellExecuteW(
            None,
            w!("open"),
            PCWSTR(path.as_ptr()),
            PCWSTR::null(),
            PCWSTR::null(),
            SW_SHOWNORMAL,
        );
    }
}

/// The local findings for the current snapshot under the given thresholds.
fn findings_for(snap: &Snapshot, window: u64, thresholds: &Thresholds) -> Vec<Finding> {
    analyze_with(&build_report(snap, window), thresholds)
}

impl App {
    /// "Go to process" asked for the process table of a disk: bring the pane that has it forward,
    /// or open one when the disk has none on screen (a disk in a window of its own already shows
    /// its tables).
    fn reveal_process_panes(&mut self) {
        let asked: Vec<u32> = self
            .panels
            .iter_mut()
            .filter_map(|(d, p)| std::mem::take(&mut p.rows.reveal_procs).then_some(*d))
            .collect();
        for d in asked {
            if self.detached.contains(&d) {
                continue;
            }
            let shown = [Pane::Disk(d), Pane::Processes(d)]
                .into_iter()
                .find(|p| self.dock.find_tab(p).is_some());
            focus_or_add(&mut self.dock, shown.unwrap_or(Pane::Processes(d)));
        }
    }

    #[cfg(test)]
    pub fn new(
        demo: bool,
        preset: Preset,
        detached: Vec<u32>,
        lang: Lang,
        profile: ProfileChoice,
    ) -> Self {
        Self::new_with_options(
            demo,
            preset,
            detached,
            lang,
            profile,
            crate::source::SourceOptions::default(),
        )
    }

    /// `new` with source options (`--disk-io`, D67).
    pub fn new_with_options(
        demo: bool,
        preset: Preset,
        detached: Vec<u32>,
        lang: Lang,
        profile: ProfileChoice,
        options: crate::source::SourceOptions,
    ) -> Self {
        let mut app = Self::with_source(
            Arc::new(Source::with_options(demo, options)),
            demo,
            preset,
            detached,
            lang,
            profile,
        );
        app.disk_io = options.disk_io;
        app
    }

    /// The app on a source built by the caller (the UI checks use sources without any thread).
    fn with_source(
        source: Arc<Source>,
        demo: bool,
        preset: Preset,
        detached: Vec<u32>,
        lang: Lang,
        profile: ProfileChoice,
    ) -> Self {
        let window = 5;
        let level = source.level_status().wanted;
        let snap = source.snapshot(window);
        let update_watch = crate::updater::Watch::start(crate::updater::installed_dir());
        let bridge = BridgeState::new(Arc::clone(&source) as _, real_start())
            .with_update(update_watch.handle());
        let snap_level = source.level_status().active;
        Self {
            source,
            disk_io: false,
            elevate: relaunch_as_admin,
            helper_plan: Box::new(|| Err(std::io::Error::other("no helper launcher"))),
            snap_level,
            snap,
            paused: false,
            dock: DockState::new(vec![Pane::Storage]),
            preset: Some(preset),
            current_preset: preset,
            hint_dismissed: false,
            window,
            panels: HashMap::new(),
            volume_disks: Vec::new(),
            detached,
            #[cfg(test)]
            window_only: false,
            lang,
            build: diskwatch_core::buildinfo::current(),
            ai: AiState::default(),
            bridge,
            alerts_on: true,
            flash: true,
            log_on: !demo,
            keep: KeepLog::new(diskwatch_core::finding_log::default_path().filter(|_| !demo)),
            // Demo data is fake: it must never leave a log on the machine.
            alert_log: if demo {
                None
            } else {
                alert_log::default_path().map(|p| AlertLog::new(p, false))
            },
            history: AlertHistory::default(),
            undo: None,
            layout_undo: None,
            freeze: None,
            copied_until: None,
            snap_ms: now_ms(),
            snap_window: window,
            taken: None,
            stale: false,
            frozen_out: Vec::new(),
            findings_expanded: None,
            was_narrow: false,
            narrow_focus: None,
            same_scale: false,
            busy_colour: false,
            details_bar: true,
            profile: ProfileState::new(profile, demo),
            settings_open: false,
            focus_gear: false,
            appearance: Appearance::System,
            units: ByteUnits::default(),
            level,
            update: crate::updater::Ui::default(),
            update_watch,
            applied_appearance: None,
            widths: Widths::default(),
            load_widths: false,
            remember: Remember::new(None),
            size_pref: SectionHeights::default(),
            sizes_seen: HashMap::new(),
            view_pref: ViewChoice::default(),
            views_seen: HashMap::new(),
            pins: Pins::default(),
            about_copied_until: None,
            export: crate::export_ui::ExportState::default(),
            open_folder: open_in_explorer,
            reveal: row_ui::reveal_in_explorer,
        }
    }

    /// Load the fonts the language of the interface needs before the first frame (D108).
    pub fn preload_fonts(&self, ctx: &egui::Context) {
        crate::fonts::preload(ctx, Text::ALL.iter().map(|&k| t(self.lang, k)));
    }

    /// How the elevated helper is started (D75).
    pub fn with_helper(mut self, make: HelperMaker) -> Self {
        self.helper_plan = make;
        self
    }

    /// Start the helper (the user pressed the button, or `--connect-collector`). From here on
    /// the app may hold data a program without elevation could not read: the bridge to AI
    /// agents is stopped for the rest of the run.
    pub fn start_helper(&mut self, ctx: &egui::Context) {
        let source = Arc::clone(&self.source);
        let started = (self.helper_plan)().and_then(|plan| source.connect_helper(plan));
        match started {
            Ok(true) => {
                self.bridge.block();
                if !self.paused {
                    self.snap = self.source.snapshot(self.window);
                    self.volume_disks = volume_tabs::split(&mut self.snap);
                    self.snap_window = self.window;
                    self.snap_level = self.source.level_status().active;
                }
                self.stale = true;
            }
            // already starting or running
            Ok(false) => {}
            Err(e) => {
                diskwatch_core::error_log::log_error("gui", &format!("helper: {e}"));
                note(ctx, Text::HelperNotStarted, now_ms());
            }
        }
    }

    /// Attach the settings folder and read what the user chose to remember (D59). `given` says
    /// which choices the command line already made: those win for this run.
    pub fn with_settings(mut self, store: Option<Store>, given: Given) -> Self {
        self.remember = Remember::new(store);
        if let Some(saved) = self.remember.load() {
            self.apply_saved(&saved, given);
        }
        self
    }

    /// "Remember settings" is on unless the user turned it off (D128). Call after
    /// `with_settings`; never for the demo, which must not leave a file behind.
    pub fn remembering_by_default(mut self) -> Self {
        self.remember.on_by_default();
        self
    }

    /// Put the saved choices in place. Every field is optional and already validated.
    fn apply_saved(&mut self, s: &Saved, given: Given) {
        if given.lang {
            self.pins.lang = Some(Pin {
                run: self.lang,
                file: s.lang,
            });
        } else if let Some(l) = s.lang {
            self.lang = l;
        }
        if given.profile {
            self.pins.profile = Some(Pin {
                run: self.profile.choice,
                file: s.profile,
            });
        } else if let Some(c) = s.profile {
            self.profile.choice = c;
        }
        if given.preset {
            self.pins.preset = Some(Pin {
                run: self.current_preset,
                file: s.preset,
            });
        } else if let Some(p) = s.preset {
            self.current_preset = p;
            // the dock is only built once the disks are known
            if self.preset.is_some() {
                self.preset = Some(p);
            }
        }
        if let Some(a) = s.appearance {
            self.appearance = a;
        }
        if let Some(u) = s.units {
            self.units = u;
        }
        if let Some(l) = s.level {
            self.level = l;
        }
        if let Some(f) = &s.update_folder {
            self.update.folder.clone_from(f);
        }
        if let Some(e) = s.proc_columns {
            self.widths.processes = e;
        }
        if let Some(e) = s.file_columns {
            self.widths.files = e;
        }
        if let Some(h) = s.proc_hidden {
            self.widths.hidden_processes = h;
        }
        if let Some(h) = s.file_hidden {
            self.widths.hidden_files = h;
        }
        self.load_widths = true;
        if let Some(w) = s.window {
            self.window = w;
        }
        if let Some(b) = s.alerts_on {
            self.alerts_on = b;
        }
        if let Some(b) = s.flash {
            self.flash = b;
        }
        if let Some(b) = s.log_on {
            // never in demo mode (no log is attached there)
            self.log_on = b && self.alert_log.is_some();
        }
        if let Some(b) = s.keep_log {
            self.keep.set(b);
        }
        if let Some(b) = s.same_scale {
            self.same_scale = b;
        }
        if let Some(b) = s.show_tips {
            self.hint_dismissed = !b;
        }
        self.size_pref = s.sizes;
        if let Some(span) = s.graph_span {
            self.view_pref.span = span;
        }
        if let Some(b) = s.active_only {
            self.view_pref.active_only = b;
        }
        if let Some(b) = s.cumulative {
            self.view_pref.cumulative = b;
        }
        if let Some(d) = s.direction {
            self.view_pref.dir = d;
        }
        if let Some(b) = s.busy_colour {
            self.busy_colour = b;
        }
        if let Some(b) = s.details_bar {
            self.details_bar = b;
        }
    }

    /// Remember what the user changed about a panel's view, hand the totals switches and resets
    /// to the source and forget totals the shown snapshot must not keep.
    fn sync_views(&mut self, ctx: &egui::Context) {
        for (d, p) in &mut self.panels {
            let seen = self.views_seen.entry(*d).or_insert(self.view_pref);
            if p.view != *seen {
                *seen = p.view;
                self.view_pref = p.view;
                ctx.request_repaint();
            }
            let reset = std::mem::take(&mut p.reset_totals);
            if self.source.set_cumulative(*d, p.view.cumulative) || reset {
                self.stale = true;
            }
            if reset {
                self.source.reset_cumulative(*d);
                ctx.request_repaint();
            }
            if reset || !p.view.cumulative {
                if let Some(tb) = self.snap.tables.get_mut(d) {
                    tb.totals = None;
                }
                if let Some(tb) = volume_tabs::rows_mut(&mut self.snap.tables, *d) {
                    tb.totals = None;
                }
            }
        }
    }

    /// The user pressed "Export history..." and the gate approved `path` (D68): render the
    /// in-memory history, with file paths only when switched on, and write it there. Nothing is
    /// written when there is no history any more.
    fn export_history_to(&mut self, path: &std::path::Path) {
        let (format, paths) = (self.export.format, self.export.include_paths);
        if let Some(text) = self.source.export_history(format, paths) {
            self.export.save(path, &text);
        }
    }

    /// The choices "Remember settings" keeps: nothing but enums, numbers and switches.
    fn saved(&self) -> Saved {
        let mut s = Saved {
            lang: Some(self.lang),
            appearance: Some(self.appearance),
            units: Some(self.units),
            level: Some(self.level),
            proc_columns: Some(self.widths.processes).filter(|e| *e != Extra::default()),
            file_columns: Some(self.widths.files).filter(|e| *e != Extra::default()),
            proc_hidden: Some(self.widths.hidden_processes).filter(|h| *h != Hidden::default()),
            file_hidden: Some(self.widths.hidden_files).filter(|h| *h != Hidden::default()),
            profile: Some(self.profile.choice),
            window: Some(self.window),
            alerts_on: Some(self.alerts_on),
            flash: Some(self.flash),
            log_on: Some(self.log_on),
            keep_log: Some(self.keep.is_on()),
            same_scale: Some(self.same_scale),
            show_tips: Some(!self.hint_dismissed),
            sizes: self.size_pref,
            preset: Some(self.current_preset),
            graph_span: Some(self.view_pref.span),
            active_only: Some(self.view_pref.active_only),
            cumulative: Some(self.view_pref.cumulative),
            direction: Some(self.view_pref.dir),
            busy_colour: Some(self.busy_colour),
            details_bar: Some(self.details_bar),
            update_folder: Some(self.update.folder.trim().to_string()).filter(|f| !f.is_empty()),
        };
        // a flag fixed this choice for the run: the file keeps its value until it is changed
        if let Some(p) = &self.pins.lang {
            if self.lang == p.run {
                s.lang = p.file;
            }
        }
        if let Some(p) = &self.pins.profile {
            if self.profile.choice == p.run {
                s.profile = p.file;
            }
        }
        if let Some(p) = &self.pins.preset {
            if self.current_preset == p.run {
                s.preset = p.file;
            }
        }
        s
    }

    /// Detect the disk types when the set of disks changed and hand the profile in force to the
    /// watchdog when it changed (a choice by the user, or a new detection result).
    fn sync_profile(&mut self) {
        let disks = self.disk_ids();
        self.profile.refresh(&disks, &diskwatch_pdh::detect_nvme);
        if let Some(p) = self.profile.take_change() {
            self.source.set_profile(p);
            self.stale = true;
        }
        self.ai.thresholds = self.profile.thresholds();
    }

    /// In a narrow window the group in focus gets most of the room (once per change of focus, so
    /// dragging a splitter is respected). Wide again: nothing is touched.
    fn prioritise_for_narrow(&mut self, ctx: &egui::Context) {
        let narrow = crate::alerts::is_narrow(ctx);
        if narrow {
            let focus = self.dock.focused_leaf().or_else(|| roomy_leaf(&self.dock));
            if !self.was_narrow || focus != self.narrow_focus {
                if let Some((surface, node)) = focus {
                    prioritise_leaf(&mut self.dock, surface, node, NARROW_FOCUS_SHARE);
                }
                self.narrow_focus = focus;
            }
        } else {
            self.narrow_focus = None;
        }
        self.was_narrow = narrow;
    }

    /// An agent asked for the update (D115): show the user the same confirmation, once, and when
    /// they have decided the request is over.
    fn follow_agent_request(&mut self) {
        if self.update_watch.asked() && !self.update.agent_seen {
            self.update.asked_by_agent = true;
            self.update.agent_seen = true;
            self.settings_open = true;
        } else if self.update.agent_seen && !self.update.asked_by_agent {
            self.update_watch.clear_asked();
            self.update.agent_seen = false;
        }
    }

    /// Start the installer for the build that was found, then close this window (D114).
    fn install_update(&mut self, ctx: &egui::Context, found: &crate::updater::Found) {
        let crate::updater::Found::Newer(c) = found else {
            return;
        };
        let args = crate::updater::installer_args(
            &self.update.folder,
            c,
            std::process::id(),
            self.lang.code(),
        );
        match crate::updater::start_installer(&args) {
            Ok(()) => {
                self.update.failed = None;
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
            Err(e) => self.update.failed = Some(e),
        }
        self.update.confirming = false;
        self.update.asked_by_agent = false;
    }

    fn disk_ids(&self) -> Vec<u32> {
        self.snap.disks.iter().map(|d| d.disk).collect()
    }

    /// Lay the dock out as the given preset and remember it for Restore layout. The expanded
    /// Findings group is gone with the old dock, so the Expand button starts over.
    fn apply_preset(&mut self, kind: Preset) {
        let disks = volume_tabs::panel_ids(&self.snap.disks);
        // A layout the user arranged (panels closed, moved, resized) is about to be replaced:
        // keep it for a few seconds so one click brings it back.
        let customised = is_customised(&self.dock, self.current_preset, &disks, self.was_narrow);
        let old = customised.then(|| LayoutUndo {
            dock: self.dock.clone(),
            preset: self.current_preset,
            expanded: self.findings_expanded,
            to: kind,
            until_ms: now_ms().saturating_add(crate::alert_ux::UNDO_MS),
        });
        self.dock = preset(kind, &disks);
        self.current_preset = kind;
        self.findings_expanded = None;
        self.layout_undo = old;
    }

    /// Put back the layout the last preset change replaced.
    fn undo_layout(&mut self) {
        if let Some(u) = self.layout_undo.take() {
            self.dock = u.dock;
            self.current_preset = u.preset;
            self.findings_expanded = u.expanded;
        }
    }

    /// Ask Windows for an elevated copy. On success this window closes; otherwise the reason is
    /// kept for a while and shown next to the buttons (toolbar and table area).
    fn relaunch(&mut self, ctx: &egui::Context) {
        let outcome = (self.elevate)(self.disk_io, self.lang);
        if outcome == Relaunch::Started {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        } else {
            note_relaunch(ctx, outcome, now_ms());
        }
    }
}

#[cfg(test)]
#[path = "ui_check.rs"]
mod ui_check;

/// How long the "could not relaunch" note stays visible.
const RELAUNCH_NOTE_MS: u64 = 20_000;

fn relaunch_note_id() -> egui::Id {
    egui::Id::new("relaunch-note")
}

/// Remember why a relaunch did not start (nothing for a successful one).
fn note_relaunch(ctx: &egui::Context, outcome: Relaunch, now: u64) {
    if let Some(text) = feedback_text(outcome) {
        note(ctx, text, now);
    }
}

/// Show `text` next to the administrator buttons for a while.
fn note(ctx: &egui::Context, text: Text, now: u64) {
    let until = now.saturating_add(RELAUNCH_NOTE_MS);
    ctx.data_mut(|d| d.insert_temp(relaunch_note_id(), (text, until)));
}

/// The tooltip of a running helper: the warning, and what arrived too late, if anything.
fn helper_running_tip(lang: Lang, late: u64) -> String {
    let warning = t(lang, Text::HelperWarning);
    if late == 0 {
        return warning.to_string();
    }
    let late = states::fill(t(lang, Text::HelperLate), &[&late.to_string()]);
    format!("{warning}\n{late}")
}

/// Makes the plan for one start of the elevated helper (D75).
pub type HelperMaker = Box<dyn FnMut() -> std::io::Result<HelperPlan>>;

fn helper_request_id() -> egui::Id {
    egui::Id::new("helper-request")
}

/// A button that asks for the elevated helper; what it means is in its tooltip (and, in the
/// panels, written under it). Handled at the end of the frame, wherever the button was.
fn helper_button(ui: &mut Ui, lang: Lang, label: Text) {
    if ui
        .button(t(lang, label))
        .on_hover_text(t(lang, Text::HelperWarning))
        .clicked()
    {
        ui.ctx()
            .data_mut(|d| d.insert_temp(helper_request_id(), true));
    }
}

/// The button with the warning written under it.
fn helper_offer(ui: &mut Ui, lang: Lang, label: Text) {
    helper_button(ui, lang, label);
    ui.add(egui::Label::new(RichText::new(t(lang, Text::HelperWarning))).wrap());
}

fn take_helper_request(ctx: &egui::Context) -> bool {
    ctx.data_mut(|d| d.remove_temp::<bool>(helper_request_id()))
        .unwrap_or(false)
}

/// The note to show now, if the last relaunch did not start and the note has not expired.
fn relaunch_note(ctx: &egui::Context, now: u64) -> Option<Text> {
    let (text, until): (Text, u64) = ctx.data(|d| d.get_temp(relaunch_note_id()))?;
    copied_visible(Some(until), now).then_some(text)
}

/// The arrangement a layout button replaced, kept for a few seconds for its Undo.
struct LayoutUndo {
    dock: DockState<Pane>,
    preset: Preset,
    expanded: Option<f32>,
    /// The preset that replaced it (named in the strip).
    to: Preset,
    until_ms: u64,
}

/// The shape of a dock without screen positions: the tabs of every group in order and the split
/// fractions (to 1 %), so two docks compare equal exactly when the user would see the same
/// arrangement.
pub(crate) fn layout_signature(dock: &DockState<Pane>, with_fractions: bool) -> Vec<String> {
    dock.iter_all_nodes()
        .map(|(_, node)| match node {
            Node::Leaf(leaf) => format!("{:?}", leaf.tabs),
            Node::Vertical(split) if with_fractions => format!("v{:.2}", split.fraction),
            Node::Horizontal(split) if with_fractions => format!("h{:.2}", split.fraction),
            Node::Vertical(_) => "v".to_string(),
            Node::Horizontal(_) => "h".to_string(),
            Node::Empty => "-".to_string(),
        })
        .collect()
}

/// True when the dock no longer looks like the preset it was last given (a panel was closed,
/// added, moved or resized): what "Restore layout" would change. In a narrow window the sizes
/// do not count: the program resizes the groups itself there (`prioritise_leaf`).
fn is_customised(dock: &DockState<Pane>, kind: Preset, disks: &[u32], narrow: bool) -> bool {
    layout_signature(dock, !narrow) != layout_signature(&preset(kind, disks), !narrow)
}

/// The text of a layout preset (its toolbar button).
fn preset_text(kind: Preset) -> Text {
    match kind {
        Preset::Tabs => Text::ModeTabs,
        Preset::SideBySide => Text::ModeSide,
        Preset::Monitor => Text::ModeMonitor,
    }
}

/// What the dock needs to draw its tabs, plus what a tab may ask the app to do.
struct Viewer<'a> {
    snap: &'a Snapshot,
    /// Whole disks of which no graph is open while their drive letters have panels of their own.
    unshown: &'a [u32],
    units: ByteUnits,
    /// Alerts the user may see (empty when the switch is off), most severe first.
    alerts: &'a [Alert],
    alert_actions: &'a mut Vec<AlertAction>,
    /// Finished alerts, most recent first (empty when the switch is off).
    history: &'a [&'a HistoryEntry],
    /// "Clear history" was pressed.
    clear_history: &'a mut bool,
    keep: &'a mut KeepLog,
    /// Process images the user ignored (sorted), each with "Watch again".
    ignored: &'a [String],
    /// How long Dismiss hides an alert (the watchdog's snooze), for the button wording.
    snooze_secs: u64,
    /// "Show alerts" is off: the lists are empty on purpose.
    alerts_hidden: bool,
    /// Where the alert log is while logging is on.
    log_path: Option<&'a str>,
    /// Build text and capture time for the header of a copy.
    build_full: &'a str,
    captured_ms: u64,
    /// "Copied" is shown until this time.
    copied_until: &'a mut Option<u64>,
    /// The Findings group is expanded; the button then offers "Restore size".
    findings_expanded: bool,
    /// The Expand / Restore button was pressed.
    toggle_findings: &'a mut bool,
    /// Thresholds of the local rules (the profile in force) and the Findings header line.
    thresholds: &'a Thresholds,
    profile_line: &'a str,
    /// The explanation behind the profile (the `?` next to the profile line).
    profile_help: &'a str,
    /// What "no anomalies" is based on.
    basis: &'a Basis,
    /// How old the shown data is (grows while the display is frozen).
    age_ms: u64,
    ai: &'a mut AiState,
    bridge: &'a mut BridgeState,
    panels: &'a mut HashMap<u32, PanelState>,
    volume_disks: &'a [DiskInfo],
    lang: Lang,
    window: u64,
    /// One graph scale for every disk.
    same_scale: bool,
    /// "Mark busy disks" (D134): the tab titles of a busy disk carry a mark.
    busy_colour: bool,
    /// A tab asked to open this disk in its own window.
    detach: &'a mut Option<u32>,
    /// The user pressed "Restart as Administrator" in a panel.
    restart: &'a mut bool,
    /// Panels picked in a "+" menu, with the group they were picked in.
    added: &'a mut Vec<(SurfaceIndex, NodeIndex, Pane)>,
    /// Shows a file in its folder (the row menu).
    reveal: fn(&str) -> Result<(), String>,
}

impl<'a> Viewer<'a> {
    /// The result borrows the frame's data, not the viewer, so the panel state stays editable.
    fn disk(&self, d: u32) -> Option<&'a DiskInfo> {
        let snap = self.snap;
        let mut all = snap.disks.iter().chain(self.volume_disks);
        all.find(|x| x.disk == d)
    }

    /// With "Mark busy disks" on (D134): `!` or `!!` in front of the tab title of a disk that is
    /// over an alert threshold or has an alert of that severity, so a busy disk in a tab that is
    /// not in front is still seen. Empty otherwise.
    fn busy_prefix(&self, d: u32) -> &'static str {
        if !self.busy_colour {
            return "";
        }
        let busy = self
            .disk(d)
            .and_then(|x| crate::busy::Busy::of(x, self.thresholds).worst());
        let alert = disk_alert_summary(self.alerts, alert_disk(d)).map(|(sev, _)| sev);
        crate::busy::tab_prefix(busy.max(alert))
    }
}

impl TabViewer for Viewer<'_> {
    type Tab = Pane;

    fn title(&mut self, tab: &mut Pane) -> egui::WidgetText {
        let lang = self.lang;
        let label = |d: u32| {
            let l = self.disk(d).map(|x| x.label.clone()).unwrap_or_default();
            disk_title(lang, d, &l)
        };
        match *tab {
            Pane::Findings => {
                findings_tab_title(t(lang, Text::PaneFindings), self.alerts.len()).into()
            }
            Pane::Storage | Pane::Ai | Pane::Bridge => {
                let key = global_pane_text(*tab).unwrap_or(Text::PaneStorage);
                t(lang, key).into()
            }
            Pane::Disk(d) => format!("{}{}", self.busy_prefix(d), label(d)).into(),
            Pane::Graph(d) => format!(
                "{}{} · {}",
                self.busy_prefix(d),
                t(lang, Text::PaneGraph),
                label(d)
            )
            .into(),
            Pane::Processes(d) => format!(
                "{}{} · {}",
                self.busy_prefix(d),
                t(lang, Text::PaneProcesses),
                label(d)
            )
            .into(),
            Pane::Files(d) => format!(
                "{}{} · {}",
                self.busy_prefix(d),
                t(lang, Text::PaneFiles),
                label(d)
            )
            .into(),
        }
    }

    fn id(&mut self, tab: &mut Pane) -> egui::Id {
        egui::Id::new(("pane", *tab))
    }

    fn ui(&mut self, ui: &mut Ui, tab: &mut Pane) {
        let lang = self.lang;
        let window = self.window;
        let w = window.max(1) as f64;
        let Some(d) = (match *tab {
            Pane::Findings => {
                let findings = findings_for(self.snap, window, self.thresholds);
                let disks = &self.snap.disks;
                // The buttons stay above the scrolled list, so they are always reachable.
                ui.horizontal_wrapped(|ui| {
                    let size = if self.findings_expanded {
                        Text::RestorePane
                    } else {
                        Text::ExpandPane
                    };
                    if ui.button(t(lang, size)).clicked() {
                        *self.toggle_findings = true;
                    }
                    let header = CopyHeader {
                        build_full: self.build_full,
                        profile_line: self.profile_line,
                        captured_ms: self.captured_ms,
                        findings_basis: &self.basis.text,
                    };
                    if ui
                        .button(t(lang, Text::CopyAll))
                        .on_hover_text(t(lang, Text::CopyAllHint))
                        .clicked()
                    {
                        ui.ctx().copy_text(copy_full(
                            lang,
                            &header,
                            self.alerts,
                            self.history,
                            &findings,
                            disks,
                        ));
                        *self.copied_until = Some(now_ms().saturating_add(COPIED_MS));
                    }
                    if ui
                        .button(t(lang, Text::CopyNoPaths))
                        .on_hover_text(t(lang, Text::CopyNoPathsHint))
                        .clicked()
                    {
                        let safe = analyze_redacted_with(
                            &build_report(self.snap, window),
                            Redaction::default(),
                            self.thresholds,
                        );
                        ui.ctx().copy_text(copy_redacted(
                            lang,
                            &header,
                            self.alerts,
                            self.history,
                            &safe,
                            disks,
                        ));
                        *self.copied_until = Some(now_ms().saturating_add(COPIED_MS));
                    }
                    if copied_visible(*self.copied_until, now_ms()) {
                        ui.colored_label(pal(ui).ok, t(lang, Text::Copied));
                    }
                    let mut keep = self.keep.is_on();
                    if ui
                        .checkbox(&mut keep, t(lang, Text::KeepLog))
                        .on_hover_text(t(lang, Text::KeepLogHint))
                        .changed()
                    {
                        self.keep.set(keep);
                    }
                    ui.label(secondary(ui, self.profile_line));
                    profile_ui::info_button(ui, lang, self.profile_help);
                });
                ui.separator();
                egui::ScrollArea::vertical()
                    .id_salt(("pane-scroll", "findings"))
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        if self.alerts_hidden {
                            ui.add(
                                egui::Label::new(secondary(ui, t(lang, Text::AlertsHiddenNote)))
                                    .wrap(),
                            );
                            ui.add_space(6.0);
                        }
                        alerts_section_ui(
                            ui,
                            lang,
                            self.alerts,
                            disks,
                            self.snooze_secs,
                            self.alert_actions,
                        );
                        if history_section_ui(
                            ui,
                            lang,
                            self.history,
                            disks,
                            self.log_path,
                            self.snooze_secs,
                            self.alert_actions,
                        ) {
                            *self.clear_history = true;
                        }
                        ignored_section_ui(ui, lang, self.ignored, self.alert_actions);
                        if !self.alerts.is_empty() || !self.history.is_empty() {
                            ui.heading(t(lang, Text::FindingsSection));
                            ui.add_space(4.0);
                        }
                        findings_ui(ui, lang, &findings, disks, self.basis);
                        self.keep.ui(ui, lang, disks);
                    });
                return;
            }
            Pane::Ai => {
                let (snap, window) = (self.snap, window);
                scrolled(ui, "ai", |ui| {
                    self.ai.ui(ui, lang, &|| build_report(snap, window))
                });
                return;
            }
            Pane::Bridge => {
                scrolled(ui, "bridge", |ui| bridge_ui(ui, lang, self.bridge));
                return;
            }
            Pane::Storage => None,
            Pane::Disk(d) | Pane::Graph(d) | Pane::Processes(d) | Pane::Files(d) => Some(d),
        }) else {
            scrolled(ui, "storage", |ui| {
                storage_table(
                    ui,
                    lang,
                    &self.snap.disks,
                    self.alerts,
                    &self.snap.not_attributable,
                    self.detach,
                )
            });
            return;
        };
        let Some(disk) = self.disk(d) else {
            let state = states::data_state(&self.snap.etw, !self.snap.disks.is_empty(), false, 0);
            state_notice(ui, lang, &state, self.restart);
            let text = missing_panel_text(lang, d, &self.snap.disks)
                .unwrap_or_else(|| table_empty_text(lang, &state, "", window));
            ui.label(text);
            return;
        };
        let state = states::for_disk(
            &self.snap.etw,
            true,
            disk,
            self.snap.tables.get(&d),
            self.age_ms,
        );
        let tables = self.snap.tables.get(&d);
        let peers = peer_peak(
            &self.snap.disks,
            self.volume_disks,
            self.unshown,
            self.panels,
            d,
            self.same_scale,
        );
        let st = self.panels.entry(d).or_default();
        let mut env = RowEnv {
            alert_actions: &mut *self.alert_actions,
            reveal: self.reveal,
            units: self.units,
        };
        match *tab {
            Pane::Storage | Pane::Findings | Pane::Ai | Pane::Bridge => {}
            Pane::Disk(_) => {
                if disk_panel(
                    ui,
                    lang,
                    disk,
                    widest_label(&self.snap.disks),
                    tables,
                    st,
                    window,
                    &state,
                    true,
                    self.restart,
                    peers,
                    self.same_scale,
                    &mut env,
                ) {
                    *self.detach = Some(d);
                }
            }
            Pane::Graph(_) => {
                ui.horizontal_wrapped(|ui| {
                    let p = pal(ui);
                    ui.colored_label(
                        p.read,
                        format!("{} {}", t(lang, Text::ColRead), rate(disk.read_bps)),
                    );
                    ui.colored_label(
                        p.write,
                        format!("{} {}", t(lang, Text::ColWrite), rate(disk.write_bps)),
                    );
                });
                let h = graph_pane_height(ui.available_height());
                graph(ui, lang, disk, h, peers, self.same_scale, &mut st.view.span);
            }
            Pane::Processes(_) => {
                st.rows.drawing_whole = true;
                let id = egui::Id::new(("filter", d, "procs"));
                let empty =
                    single_table_head(ui, lang, st, id, tables, &state, self.restart, window);
                row_ui::details_bar(ui, lang, st, &mut env);
                let Some(tb) = tables.map(|t| view_tables(t, st.view)) else {
                    ui.label(secondary(ui, empty));
                    return;
                };
                let rows = visible_procs(&tb.procs, st);
                let h = (ui.available_height() - 6.0).max(80.0);
                process_table(
                    ui,
                    lang,
                    &rows,
                    &empty,
                    &mut st.proc_sort,
                    measure(st.view, w),
                    env.units,
                    h,
                    false,
                    &mut st.rows,
                );
                row_ui::menu(ui, lang, st, Some(&tb), &mut env);
            }
            Pane::Files(_) => {
                st.rows.drawing_whole = true;
                let id = egui::Id::new(("filter", d, "files"));
                let empty =
                    single_table_head(ui, lang, st, id, tables, &state, self.restart, window);
                row_ui::details_bar(ui, lang, st, &mut env);
                let Some(tb) = tables.map(|t| view_tables(t, st.view)) else {
                    ui.label(secondary(ui, empty));
                    return;
                };
                let rows = visible_files(&tb.files, st);
                let h = resize::file_default(ui.available_height());
                file_table(
                    ui,
                    lang,
                    &rows,
                    &empty,
                    &mut st.file_sort,
                    measure(st.view, w),
                    env.units,
                    h,
                    false,
                    &mut st.rows,
                );
                row_ui::menu(ui, lang, st, Some(&tb), &mut env);
            }
        }
    }

    fn add_popup(&mut self, ui: &mut Ui, surface: SurfaceIndex, node: NodeIndex) {
        let lang = self.lang;
        ui.set_min_width(180.0);
        ui.label(RichText::new(t(lang, Text::AddPanel)).strong());
        ui.horizontal_wrapped(|ui| {
            for (text, pane) in ADD_MENU {
                if ui.button(t(lang, text)).clicked() {
                    self.added.push((surface, node, pane));
                    ui.close();
                }
            }
        });
        for d in self.snap.disks.iter().chain(self.volume_disks) {
            ui.separator();
            ui.label(disk_title(self.lang, d.disk, &d.label));
            let kinds = [
                (Text::PaneDisk, Pane::Disk(d.disk)),
                (Text::PaneGraph, Pane::Graph(d.disk)),
                (Text::PaneProcesses, Pane::Processes(d.disk)),
                (Text::PaneFiles, Pane::Files(d.disk)),
            ];
            ui.horizontal_wrapped(|ui| {
                for (text, pane) in kinds {
                    if ui.small_button(t(lang, text)).clicked() {
                        self.added.push((surface, node, pane));
                        ui.close();
                    }
                }
            });
        }
    }
}

/// The text of a disk level notice.
fn disk_notice_text(notice: DiskNotice) -> Text {
    match notice {
        DiskNotice::Silent => Text::DiskSilentNotice,
        DiskNotice::NoFreeLogger => Text::DiskNoLoggerNotice,
        DiskNotice::Failed => Text::DiskFailedNotice,
        DiskNotice::Stopped => Text::DiskStoppedNotice,
        DiskNotice::Sampled => Text::DiskSampledNotice,
    }
}

fn disk_notice_ui(ui: &mut Ui, lang: Lang, notice: DiskNotice) {
    let text = RichText::new(t(lang, disk_notice_text(notice))).color(pal(ui).warn);
    ui.add(egui::Label::new(text).wrap());
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        // read before anything is drawn: Esc closes a popup while it is
        let popup_was_open = egui::Popup::is_any_open(ctx);
        // The level is one choice for every disk; the source restarts its trace when it changes.
        if self.source.level_status().wanted != self.level {
            self.source.set_level(self.level);
        }
        // Disk data changes about once a second, but egui draws at display rate while the mouse
        // moves: ask the source only when due or when what it would answer has changed.
        let key = (
            self.window,
            self.level,
            self.paused,
            self.source.etw_state(),
        );
        let now = now_ms();
        let changed =
            std::mem::take(&mut self.stale) || self.taken.as_ref().is_none_or(|(_, k)| *k != key);
        // consumed once: a frame that reuses the snapshot has no new alerts
        let mut new_alerts = Vec::new();
        if snapshot_due(self.taken.as_ref().map(|(at, _)| *at), now, changed) {
            self.taken = Some((now, key));
            new_alerts = self.take_snapshot();
        }
        if self.undo.as_ref().is_some_and(|u| u.expired(now_ms())) {
            self.undo = None;
        }
        if self
            .layout_undo
            .as_ref()
            .is_some_and(|u| now_ms() >= u.until_ms)
        {
            self.layout_undo = None;
        }
        let snooze_secs = self.source.snooze_secs();
        if std::mem::take(&mut self.load_widths) {
            self.widths.write(ctx);
        }
        if self.applied_appearance != Some(self.appearance) {
            ctx.set_theme(self.appearance.preference());
            self.applied_appearance = Some(self.appearance);
        }
        // every disk's panel starts with the section heights and view the user last chose
        for d in self.snap.disks.iter().chain(&self.volume_disks) {
            self.panels
                .entry(d.disk)
                .or_insert_with(|| PanelState::with_prefs(self.size_pref, self.view_pref));
        }
        ctx.request_repaint_after(Duration::from_millis(500));
        self.sync_profile();
        let view = alert_view(self.alerts_on, self.flash, &self.snap.alerts, &new_alerts);
        let alerts = view.visible;
        if self.log_on {
            if let Some(log) = &self.alert_log {
                // Best effort: a full disk or a locked file must not disturb the window.
                let _ = log.record(&new_alerts);
            }
        }
        if view.flash {
            ctx.send_viewport_cmd(egui::ViewportCommand::RequestUserAttention(
                egui::UserAttentionType::Informational,
            ));
        }
        // The checks draw a disk window alone: without a windowing backend egui would lay it
        // over the main window.
        #[cfg(test)]
        if self.window_only {
            let age_ms = now_ms().saturating_sub(self.snap_ms);
            self.disk_windows(ctx, age_ms, &alerts, snooze_secs);
            return;
        }
        let mut alert_actions = Vec::new();

        // Fill the dock with the starting preset as soon as the disks are known.
        if self.preset.is_some() && !self.snap.disks.is_empty() {
            if let Some(p) = self.preset.take() {
                self.dock = preset(p, &volume_tabs::panel_ids(&self.snap.disks));
            }
        }

        // Collect finished AI requests and start the automatic analysis when it is due (never
        // when it is off, which is the default).
        {
            let (snap, window) = (&self.snap, self.snap_window);
            self.ai.tick(
                std::time::Instant::now(),
                || build_report(snap, window),
                self.lang.code(),
                self.paused,
            );
        }

        focus_filter(ctx, &self.panels, None);
        egui::TopBottomPanel::top("top").show(ctx, |ui| self.top_bar(ui, ctx));
        if let Some(b) = banner_model(&alerts) {
            egui::TopBottomPanel::top("alert_banner").show(ctx, |ui| {
                alert_actions.extend(banner_ui(ui, self.lang, &b, snooze_secs));
            });
        }
        let mut layout_undo_pressed = false;
        if let Some(u) = &self.layout_undo {
            egui::TopBottomPanel::top("layout_undo").show(ctx, |ui| {
                let text = states::fill(
                    t(self.lang, Text::LayoutReplaced),
                    &[t(self.lang, preset_text(u.to))],
                );
                egui::Frame::new()
                    .fill(ui.visuals().faint_bg_color)
                    .inner_margin(egui::Margin::symmetric(8, 3))
                    .show(ui, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(text);
                            layout_undo_pressed =
                                ui.small_button(t(self.lang, Text::UndoButton)).clicked();
                        });
                    });
            });
        }
        let mut undo_pressed = false;
        if let Some(u) = &self.undo {
            egui::TopBottomPanel::top("alert_undo").show(ctx, |ui| {
                undo_pressed = undo_strip_ui(ui, self.lang, u);
            });
        }
        // A disk level that delivers nothing is said above the tables, not left empty (D112).
        if let Some(notice) = self.source.disk_notice() {
            egui::TopBottomPanel::top("disk_notice")
                .show(ctx, |ui| disk_notice_ui(ui, self.lang, notice));
        }
        if let Some(note) = relaunch_note(ctx, now_ms()) {
            egui::TopBottomPanel::top("relaunch_note").show(ctx, |ui| {
                ui.add(
                    egui::Label::new(RichText::new(t(self.lang, note)).color(pal(ui).err)).wrap(),
                );
            });
        }
        // the folder of the update card, looked at by its own thread (D114)
        self.update_watch.set_folder(&self.update.folder);
        let update_found = self.update_watch.found();
        self.follow_agent_request();
        let bline = build_line(
            self.lang,
            &self.build,
            crate::clock::started_ms(),
            diskwatch::localtime::offset_secs,
        );
        egui::TopBottomPanel::bottom("status").show(ctx, |ui| {
            ui.horizontal(|ui| {
                if matches!(self.snap.etw, EtwState::Demo) {
                    ui.label(t(self.lang, Text::DemoStats));
                } else {
                    if let Some((lost, dropped, unnamed, unmapped)) = self.snap.stats {
                        ui.label(etw_stats(self.lang, lost, dropped, unnamed, unmapped));
                    }
                }
                // Which level the tables count (D100): in the bar, so no room is taken from them.
                let level = self.source.level_status();
                let level_text = self.level_line(level);
                if let Some(text) = level_text {
                    ui.label(secondary(ui, t(self.lang, text)))
                        .on_hover_text(t(self.lang, Text::LevelDiskTip));
                }
                if matches!(update_found, crate::updater::Found::Newer(_)) {
                    ui.label(
                        RichText::new(t(self.lang, Text::UpdateStatusBar)).color(pal(ui).read),
                    );
                }
                if let Some(e) = self.source.pdh_error() {
                    ui.colored_label(
                        pal(ui).err,
                        format!("{}: {e}", t(self.lang, Text::PdhError)),
                    );
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    // Which build is this (D48): the rightmost and short; hover shows the
                    // details, a click copies them.
                    let b = &bline;
                    let shown = build_text_for(ui, &b.short, &b.compact);
                    // underlined like a link, with a hand under the pointer: it is clickable
                    // (copies the full text)
                    let r = ui.add(
                        egui::Label::new(
                            egui::RichText::new(shown)
                                .color(guidance_color(ui))
                                .underline(),
                        )
                        .truncate()
                        .sense(egui::Sense::click()),
                    );
                    let r = r
                        .on_hover_cursor(egui::CursorIcon::PointingHand)
                        .on_hover_text(format!(
                            "{}\n\n{}",
                            b.full,
                            t(self.lang, Text::BuildCopyHint)
                        ));
                    if r.clicked() {
                        ctx.copy_text(b.full.clone());
                    }
                    if !self.hint_dismissed {
                        ui.separator();
                        if small_btn(ui, t(self.lang, Text::HintDismiss)).clicked() {
                            self.hint_dismissed = true;
                        }
                        let hint = t(self.lang, Text::DragHint);
                        ui.add(
                            egui::Label::new(egui::RichText::new(hint).color(guidance_color(ui)))
                                .truncate(),
                        )
                        .on_hover_text(hint);
                    }
                });
            });
        });

        let mut detach = None;
        let mut restart = false;
        let mut added = Vec::new();
        let mut clear_history = false;
        let ignored = self.source.ignored_processes();
        if self.settings_open {
            // the sheet owns the keyboard: a row menu left open behind it would take its Enter
            // and arrow keys and run an entry on a row the user cannot see
            for st in self.panels.values_mut() {
                st.rows.menu = None;
                st.rows.open_menu = None;
            }
        }
        let mut toggle_findings = false;
        // The selector in the top bar may have changed the choice this frame.
        self.sync_profile();
        let thresholds = self.profile.thresholds();
        crate::busy::set(ctx, self.busy_colour.then(|| thresholds.clone()));
        row_ui::set_details_bar(ctx, self.details_bar);
        let profile_line =
            profile_ui::findings_line(self.lang, self.profile.choice, self.profile.resolved());
        let profile_help =
            profile_ui::explanation(self.lang, self.profile.choice, &self.profile.detection());
        let basis = basis_for(self.lang, self.snap_window, &self.snap);
        let age_ms = now_ms().saturating_sub(self.snap_ms);
        let unshown = unshown_disks(&self.volume_disks, &open_graphs(&self.dock, &self.detached));
        {
            let ended = visible_history(self.alerts_on, &self.history);
            let log_path: Option<String> = self
                .alert_log
                .as_ref()
                .filter(|_| self.log_on)
                .map(|l| l.path().to_string_lossy().into_owned());
            let mut viewer = Viewer {
                snap: &self.snap,
                unshown: &unshown,
                units: self.units,
                alerts: &alerts,
                alert_actions: &mut alert_actions,
                history: &ended,
                clear_history: &mut clear_history,
                keep: &mut self.keep,
                ignored: &ignored,
                snooze_secs,
                alerts_hidden: !self.alerts_on,
                log_path: log_path.as_deref(),
                build_full: &bline.full,
                captured_ms: self.snap_ms,
                copied_until: &mut self.copied_until,
                findings_expanded: self.findings_expanded.is_some(),
                toggle_findings: &mut toggle_findings,
                thresholds: &thresholds,
                profile_line: &profile_line,
                profile_help: &profile_help,
                basis: &basis,
                age_ms,
                ai: &mut self.ai,
                bridge: &mut self.bridge,
                panels: &mut self.panels,
                volume_disks: &self.volume_disks,
                lang: self.lang,
                window: self.snap_window,
                same_scale: self.same_scale,
                busy_colour: self.busy_colour,
                detach: &mut detach,
                restart: &mut restart,
                added: &mut added,
                reveal: self.reveal,
            };
            DockArea::new(&mut self.dock)
                .style(dock_style(ctx.style().as_ref()))
                .show_add_buttons(true)
                .show_add_popup(true)
                .show(ctx, &mut viewer);
        }
        if !self.settings_open && !popup_was_open && !egui::Popup::is_any_open(ctx) {
            row_ui::handle_keys(
                ctx,
                &mut self.panels,
                &self.snap.tables,
                None,
                &self.detached,
            );
        }
        self.reveal_process_panes();
        if clear_history {
            self.history.clear_ended();
        }
        if toggle_findings {
            match self.findings_expanded.take() {
                Some(old) => {
                    set_tab_share(&mut self.dock, &Pane::Findings, old);
                }
                None => {
                    self.findings_expanded =
                        set_tab_share(&mut self.dock, &Pane::Findings, FINDINGS_EXPANDED_SHARE);
                }
            }
        }
        if restart {
            self.relaunch(ctx);
        }
        if layout_undo_pressed {
            self.undo_layout();
        }
        if undo_pressed {
            if let Some(u) = self.undo.take() {
                alert_actions.extend(u.undo_actions());
            }
        } else if let Some(u) = undo_for(&alert_actions, &alerts, snooze_secs, now_ms()) {
            self.undo = Some(u);
        }
        self.note_alert_actions(&alert_actions);
        let fx = apply_alert_actions(
            alert_actions,
            &mut WatchSink {
                source: &self.source,
                history: &mut self.history,
            },
        );
        if fx.details {
            focus_or_add(&mut self.dock, Pane::Findings);
        }
        if let Some((disk, process)) = fx.show_on_disk {
            show_on_disk(
                &mut self.dock,
                &mut self.panels,
                &self.detached,
                disk,
                &process,
            );
        }
        self.prioritise_for_narrow(ctx);
        for (surface, node, pane) in added {
            // Single-instance panes keep state under a fixed id and are opened only once;
            // panes that need room go to the biggest group.
            if needs_room(pane) || (is_single_instance(pane) && self.dock.find_tab(&pane).is_some())
            {
                focus_or_add(&mut self.dock, pane);
                continue;
            }
            self.dock.set_focused_node_and_surface((surface, node));
            self.dock.push_to_focused_leaf(pane);
        }
        if let Some(d) = detach {
            if !self.detached.contains(&d) {
                self.detached.push(d);
            }
        }

        // Remember what the user changed in the panels: the last section heights dragged.
        for (d, p) in &self.panels {
            let seen = self.sizes_seen.entry(*d).or_insert(self.size_pref);
            if p.sizes != *seen {
                *seen = p.sizes;
                self.size_pref = p.sizes;
            }
        }

        // The Settings sheet (D59), above everything else.
        {
            let log_path = self
                .alert_log
                .as_ref()
                .map(|l| l.path().to_string_lossy().into_owned());
            let remember_path = self
                .remember
                .store()
                .map(|s| s.path().to_string_lossy().into_owned());
            let mut tips = !self.hint_dismissed;
            // The history is only asked about while the sheet is open (one short lock).
            let export_has_data = self.settings_open && self.source.has_history();
            let about_copied = copied_visible(self.about_copied_until, now_ms());
            let level_status = self.source.level_status();
            let mut model = SheetModel {
                lang: &mut self.lang,
                appearance: &mut self.appearance,
                units: &mut self.units,
                level: &mut self.level,
                level_status,
                update: &mut self.update,
                update_found: update_found.clone(),
                same_scale: &mut self.same_scale,
                busy_colour: &mut self.busy_colour,
                details_bar: &mut self.details_bar,
                show_tips: &mut tips,
                alerts_on: &mut self.alerts_on,
                flash: &mut self.flash,
                log_on: &mut self.log_on,
                log_path,
                profile: &mut self.profile,
                remember_on: self.remember.is_on(),
                remember_available: self.remember.available(),
                remember_failed: self.remember.failed,
                remember_path,
                about: &bline,
                copied: about_copied,
                export: &mut self.export,
                export_has_data,
            };
            let out = settings_ui::sheet(ctx, self.settings_open, &mut model);
            if out.install_update {
                self.install_update(ctx, &update_found);
            }
            self.hint_dismissed = !tips;
            if out.close {
                self.settings_open = false;
                self.focus_gear = true;
            }
            match out.remember {
                Some(true) => {
                    let now = self.saved();
                    self.remember.enable(&now);
                }
                Some(false) => self.remember.disable(),
                None => {}
            }
            if out.open_folder {
                if let Some(store) = self.remember.store() {
                    (self.open_folder)(store.dir());
                }
            }
            if let Some(path) = out.export_path {
                self.export_history_to(&path);
            }
            if out.copy_about {
                ctx.copy_text(bline.full.clone());
                self.about_copied_until = Some(now_ms().saturating_add(COPIED_MS));
            }
        }
        self.widths = Widths::read(ctx);
        if self.remember.is_on() {
            let now = self.saved();
            self.remember.tick(&now, now_ms());
        }

        self.disk_windows(ctx, age_ms, &alerts, snooze_secs);
        if take_helper_request(ctx) {
            self.start_helper(ctx);
        }
        self.sync_views(ctx);
        if self.stale {
            ctx.request_repaint();
        }
    }
}

impl App {
    /// The status bar line about the level of the rows on screen: those of a frozen display keep
    /// the level they were counted at.
    fn level_line(&self, now: crate::level::LevelStatus) -> Option<Text> {
        let shown = if self.paused {
            self.snap_level
        } else if now.restarting {
            return Some(Text::LevelRestarting);
        } else {
            now.active
        };
        (shown == Level::Disk).then_some(Text::LevelDiskLine)
    }

    /// Ask the source for a snapshot and take it in; returns the alerts that are new. The
    /// watchdog ticks and the history records also while paused: only the tables and graphs
    /// stay frozen.
    fn take_snapshot(&mut self) -> Vec<Alert> {
        let fresh = self.source.snapshot(self.window);
        let new_alerts = fresh.new_alerts.clone();
        // From the fresh data, not the shown one: a frozen display must not end or hide an alert,
        // and "Show alerts" off only hides the lists, so the history keeps recording.
        self.history.update(&fresh.alerts, now_ms());
        if self.keep.due(now_ms()) {
            let thresholds = self.profile.thresholds();
            let full = findings_for(&fresh, self.window, &thresholds);
            let redacted = analyze_redacted_with(
                &build_report(&fresh, self.window),
                Redaction::default(),
                &thresholds,
            );
            self.keep.sample(&full, &redacted, now_ms());
        }
        if let Some(f) = &mut self.freeze {
            f.note_new(new_alerts.len());
        }
        let mut shown = std::mem::replace(&mut self.snap, placeholder_snapshot());
        if self.paused {
            // totals switched on or reset while frozen: show them once, then they stay put
            for (d, tb) in &mut shown.tables {
                if tb.totals.is_none() {
                    tb.totals = fresh.tables.get(d).and_then(|f| f.totals.clone());
                }
                // and those of the volumes, which their own panels are copied from
                for (name, rows) in &mut tb.volumes {
                    if rows.totals.is_none() {
                        let new = fresh.tables.get(d).and_then(|f| {
                            f.volumes.iter().find(|(n, _)| n == name)?.1.totals.clone()
                        });
                        if new.is_some() {
                            Arc::make_mut(rows).totals = new;
                        }
                    }
                }
            }
        }
        self.snap = next_snapshot(self.paused, Some(shown), fresh);
        self.volume_disks = volume_tabs::split(&mut self.snap);
        if !self.paused {
            self.snap_ms = now_ms();
            self.snap_window = self.window;
            self.snap_level = self.source.level_status().active;
            // a Hide pressed while live can still be undone after the display is frozen
            if self.undo.is_none() {
                self.frozen_out.clear();
            }
        }
        new_alerts
    }

    /// What the user pressed on the alerts, before it is carried out: the next frame reads the
    /// data again, and a frozen list follows the user's own Hide, Ignore and Undo (only those).
    fn note_alert_actions(&mut self, actions: &[AlertAction]) {
        if actions.is_empty() {
            return;
        }
        self.stale = true;
        // also while live: the display may be frozen before the Undo
        apply_to_frozen(&mut self.snap.alerts, &mut self.frozen_out, actions);
    }

    /// Operating-system windows: one per detached disk.
    fn disk_windows(
        &mut self,
        ctx: &egui::Context,
        age_ms: u64,
        alerts: &[Alert],
        snooze_secs: u64,
    ) {
        let mut closed = Vec::new();
        let mut window_restart = false;
        let mut win_actions: Vec<AlertAction> = Vec::new();
        let reveal = self.reveal;
        let units = self.units;
        let notice = self.source.disk_notice();
        let unshown = unshown_disks(&self.volume_disks, &open_graphs(&self.dock, &self.detached));
        for d in self.detached.clone() {
            let mut all = self.snap.disks.iter().chain(&self.volume_disks);
            let Some(disk) = all.find(|x| x.disk == d) else {
                continue;
            };
            let snap = &self.snap;
            let panels = &mut self.panels;
            let window = self.snap_window;
            let same_scale = self.same_scale;
            let (volumes, unshown) = (&self.volume_disks, &unshown);
            let lang = self.lang;
            let title = format!("diskwatch - {}", disk_title(lang, disk.disk, &disk.label));
            let state = states::for_disk(&snap.etw, true, disk, snap.tables.get(&d), age_ms);
            ctx.show_viewport_immediate(
                ViewportId::from_hash_of(("disk-window", d)),
                ViewportBuilder::default()
                    .with_title(title)
                    .with_inner_size([760.0, 640.0]),
                |ctx, _class| {
                    focus_filter(ctx, panels, Some(d));
                    // read before the panel is drawn: Esc closes a popup while it is
                    let popup_was_open = egui::Popup::is_any_open(ctx);
                    if !popup_was_open {
                        row_ui::handle_keys(ctx, panels, &snap.tables, Some(d), &[]);
                    }
                    if let Some(notice) = notice {
                        egui::TopBottomPanel::top("disk_notice")
                            .show(ctx, |ui| disk_notice_ui(ui, lang, notice));
                    }
                    egui::CentralPanel::default().show(ctx, |ui| {
                        let peers = peer_peak(&snap.disks, volumes, unshown, panels, d, same_scale);
                        let st = panels.entry(d).or_default();
                        disk_panel(
                            ui,
                            lang,
                            disk,
                            widest_label(&snap.disks),
                            snap.tables.get(&d),
                            st,
                            window,
                            &state,
                            false,
                            &mut window_restart,
                            peers,
                            same_scale,
                            &mut RowEnv {
                                alert_actions: &mut win_actions,
                                reveal,
                                units,
                            },
                        );
                    });
                    if ctx.input(|i| i.viewport().close_requested()) {
                        closed.push(d);
                    }
                },
            );
        }
        self.detached.retain(|d| !closed.contains(d));
        if !win_actions.is_empty() {
            // the same effects as the ones from a docked panel (the undo strip included)
            if let Some(u) = undo_for(&win_actions, alerts, snooze_secs, now_ms()) {
                self.undo = Some(u);
            }
            self.note_alert_actions(&win_actions);
            apply_alert_actions(
                win_actions,
                &mut WatchSink {
                    source: &self.source,
                    history: &mut self.history,
                },
            );
        }
        if window_restart {
            self.relaunch(ctx);
        }
    }

    /// The toolbar: groups (label + control stay together) laid out in rows. Each group's width is
    /// measured and kept for the next frame, so the plan of rows (`toolbar_rows`) never splits a
    /// group, whatever the language or the window width.
    fn top_bar(&mut self, ui: &mut Ui, ctx: &egui::Context) {
        let id = egui::Id::new("toolbar-group-widths");
        let known: Vec<f32> = ctx.data(|d| d.get_temp(id)).unwrap_or_default();
        let rows = if known.len() == TOOLBAR_GROUPS {
            toolbar_rows(&known, ui.available_width(), TOOLBAR_GAP)
        } else {
            vec![TOOLBAR_GROUPS]
        };
        ui.spacing_mut().button_padding = egui::vec2(6.0, 3.0);
        let mut widths = Vec::with_capacity(TOOLBAR_GROUPS);
        let mut next = 0;
        ui.vertical(|ui| {
            for count in rows {
                ui.horizontal(|ui| {
                    for k in 0..count {
                        if k > 0 {
                            ui.separator();
                        }
                        let r = ui
                            .horizontal(|ui| {
                                ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Extend);
                                self.toolbar_group(ui, ctx, next)
                            })
                            .response;
                        widths.push(r.rect.width());
                        next += 1;
                    }
                });
            }
        });
        let changed = widths.len() != known.len()
            || widths.iter().zip(&known).any(|(a, b)| (a - b).abs() > 0.5);
        if changed {
            ctx.data_mut(|d| d.insert_temp(id, widths));
            ctx.request_repaint();
        }
    }

    fn toolbar_group(&mut self, ui: &mut Ui, ctx: &egui::Context, group: usize) {
        match group {
            0 => {
                ui.label(t(self.lang, Text::Layout));
                for (text, kind) in [
                    (Text::ModeTabs, Preset::Tabs),
                    (Text::ModeSide, Preset::SideBySide),
                    (Text::ModeMonitor, Preset::Monitor),
                ] {
                    if ui.button(t(self.lang, text)).clicked() {
                        self.apply_preset(kind);
                    }
                }
                let current = t(self.lang, preset_text(self.current_preset));
                let differs = is_customised(
                    &self.dock,
                    self.current_preset,
                    &volume_tabs::panel_ids(&self.snap.disks),
                    self.was_narrow,
                );
                let mut label = RichText::new(t(self.lang, Text::RestoreLayout));
                let mut tip = states::fill(t(self.lang, Text::RestoreLayoutHint), &[current]);
                if differs {
                    // a panel was closed or moved: make the way back stand out
                    label = label.color(crate::theme::pal(ui).link);
                    tip = format!(
                        "{}\n\n{}",
                        states::fill(t(self.lang, Text::RestoreLayoutDiffers), &[current]),
                        tip
                    );
                }
                if ui.button(label).on_hover_text(tip).clicked() {
                    self.apply_preset(self.current_preset);
                    self.hint_dismissed = false;
                }
            }
            1 => {
                let pause_text = if self.paused {
                    Text::Resume
                } else {
                    Text::Pause
                };
                if ui
                    .add(egui::Button::new(t(self.lang, pause_text)).selected(self.paused))
                    .on_hover_text(t(self.lang, Text::FreezeHint))
                    .clicked()
                {
                    self.paused = !self.paused;
                    self.freeze = self.paused.then(|| Freeze::new(self.snap_ms));
                }
                if let Some(f) = &self.freeze {
                    ui.label(
                        egui::RichText::new(f.text(self.lang)).color(ui.visuals().warn_fg_color),
                    );
                }
            }
            3 => {
                if ui.button(t(self.lang, Text::PaneAi)).clicked() {
                    focus_or_add(&mut self.dock, Pane::Ai);
                }
                let running = matches!(self.bridge.status(), BridgeStatus::Running(_));
                if ui
                    .button(bridge_button_label(running, t(self.lang, Text::PaneBridge)))
                    .clicked()
                {
                    focus_or_add(&mut self.dock, Pane::Bridge);
                }
            }
            2 => {
                ui.label(t(self.lang, Text::AvgWindow));
                let p = pal(ui);
                let labels: Vec<String> = WINDOWS
                    .iter()
                    .map(|w| window_label(self.lang, *w))
                    .collect();
                let color = ui.visuals().text_color();
                let widest = labels
                    .iter()
                    .map(|l| {
                        ui.painter()
                            .layout_no_wrap(l.clone(), egui::FontId::proportional(13.0), color)
                            .size()
                            .x
                    })
                    .fold(0.0_f32, f32::max);
                let selected = WINDOWS.iter().position(|w| *w == self.window).unwrap_or(0);
                if let Some(i) = settings_ui::segmented(
                    ui,
                    &p,
                    "window",
                    &labels,
                    selected,
                    (widest + 18.0) * labels.len() as f32,
                    24.0,
                ) {
                    self.window = WINDOWS[i];
                }
            }
            4 => {
                let p = pal(ui);
                let mut tip = t(self.lang, Text::SettingsTitle).to_string();
                if !self.alerts_on {
                    tip = format!("{tip}\n{}", t(self.lang, Text::SettingsDotAlerts));
                }
                if settings_ui::gear_button(
                    ui,
                    &p,
                    t(self.lang, Text::SettingsTitle),
                    &tip,
                    !self.alerts_on,
                    self.settings_open,
                    std::mem::take(&mut self.focus_gear),
                ) {
                    self.settings_open = !self.settings_open;
                }
            }
            _ => match &self.snap.etw.clone() {
                // all is well: a dot is enough (D96); trouble is still said in words
                EtwState::Running => {
                    status_dot(ui, t(self.lang, Text::EtwRunning));
                }
                EtwState::Demo => {
                    ui.colored_label(pal(ui).notice, t(self.lang, Text::Demo));
                }
                EtwState::NeedsAdmin => {
                    ui.colored_label(pal(ui).warn, t(self.lang, Text::NeedsAdmin));
                    if ui.button(t(self.lang, Text::RestartAdmin)).clicked() {
                        self.relaunch(ctx);
                    }
                    helper_button(ui, self.lang, Text::HelperButton);
                }
                EtwState::Helper(HelperLink::Connecting) => {
                    ui.colored_label(pal(ui).warn, t(self.lang, Text::HelperStarting))
                        .on_hover_text(t(self.lang, Text::HelperConnecting));
                }
                EtwState::Helper(HelperLink::Connected) => {
                    let text = format!(
                        "{}\n{}",
                        t(self.lang, Text::HelperRunning),
                        helper_running_tip(self.lang, self.snap.helper_late)
                    );
                    status_dot(ui, &text);
                }
                EtwState::Helper(HelperLink::Lost(fault)) => {
                    ui.colored_label(pal(ui).err, t(self.lang, Text::HelperNoData))
                        .on_hover_text(format!(
                            "{}\n({})",
                            t(self.lang, states::helper_fault_text(*fault)),
                            fault.text()
                        ));
                    helper_button(ui, self.lang, Text::HelperAgain);
                }
                EtwState::Failed(e) => {
                    ui.colored_label(
                        pal(ui).err,
                        format!("{}: {e}", t(self.lang, Text::EtwError)),
                    )
                    .on_hover_text(format!(
                        "{}
{}",
                        states::etw_advice(self.lang, e),
                        t(self.lang, Text::StateEtwFailedNext)
                    ));
                }
            },
        }
    }
}

/// Width of the hit area of the status dot.
const STATUS_DOT_W: f32 = 18.0;

/// The status of a working collector as a coloured dot (D96): the full text is the tooltip (also
/// shown while the dot has the keyboard focus) and the accessible name.
fn status_dot(ui: &mut Ui, text: &str) {
    let size = egui::vec2(STATUS_DOT_W, 24.0);
    let (rect, r) = ui.allocate_exact_size(size, egui::Sense::focusable_noninteractive());
    r.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Label, true, text));
    let p = pal(ui);
    ui.painter().circle_filled(rect.center(), 5.0, p.ok);
    crate::settings_ui::focus_ring(ui, &p, &r, rect, 6.0);
    if r.has_focus() {
        r.show_tooltip_text(text);
    }
    r.on_hover_text(text);
}

/// Number of unbreakable groups in the toolbar (see `toolbar_group`).
const TOOLBAR_GROUPS: usize = 6;
/// Space plus separator between two toolbar groups.
const TOOLBAR_GAP: f32 = 22.0;

/// An empty snapshot, only used to move the real one out of `App` for a moment.
fn placeholder_snapshot() -> Snapshot {
    crate::source::empty(EtwState::Demo)
}

/// What the mouse does on a table row (D60): a left click selects it (a second click deselects),
/// a right click selects it and opens the row menu at the pointer. `build(true)` gives the row
/// as the menu needs it (its target, the row and the whole table as text); `build(false)` skips
/// the table text, which only the menu uses.
fn row_clicks(
    resp: &egui::Response,
    rs: &mut RowState,
    direct: bool,
    build: impl FnOnce(bool) -> (MenuTarget, String, String),
) {
    // Shift+F10 asked for the menu of the selected row: it opens at that row once it is drawn
    if direct && rs.open_menu.is_some() {
        rs.open_menu = None;
        let (target, row_text, table_text) = build(true);
        rs.menu = Some(Menu {
            pos: row_rect(resp).left_bottom() + egui::vec2(24.0, 0.0),
            opened_pass: resp.ctx.cumulative_pass_nr(),
            image_path: row_ui::process_image_path_of(&target),
            target,
            row_text,
            table_text,
            cursor: Some(0),
        });
        return;
    }
    // the cells' responses reach into the gap below the row: a click there is not this row's
    if let Some(p) = resp.interact_pointer_pos() {
        if !row_rect(resp).expand2(egui::vec2(0.0, 2.0)).contains(p) {
            return;
        }
    }
    let pass = resp.ctx.cumulative_pass_nr();
    if resp.secondary_clicked() {
        let (target, row_text, table_text) = build(true);
        rs.select(target.selection(), pass);
        rs.menu = Some(Menu {
            pos: resp.interact_pointer_pos().unwrap_or(resp.rect.center()),
            opened_pass: pass,
            image_path: row_ui::process_image_path_of(&target),
            target,
            row_text,
            table_text,
            cursor: None,
        });
    } else if resp.clicked() {
        rs.menu = None;
        rs.toggle(build(false).0.selection(), pass);
    }
}

/// The rectangle of a table row: the cells' responses are taller than the row (they include the
/// gap to the next one), so the height is the row's own.
fn row_rect(resp: &egui::Response) -> egui::Rect {
    egui::Rect::from_min_size(resp.rect.min, egui::vec2(resp.rect.width(), ROW_H))
}

/// The soft tint of a row related to the selected one, drawn over the finished row (a tint with
/// alpha keeps the text readable in both themes; see `theme.rs`).
fn paint_link(ctx: &egui::Context, layer: egui::LayerId, clip: egui::Rect, row: egui::Rect) {
    let tint = crate::theme::Palette::of(ctx.style().visuals.dark_mode).row_link;
    let rect = row.expand2(egui::vec2(4.0, 1.0)).intersect(clip);
    if rect.is_positive() {
        ctx.layer_painter(layer)
            .with_clip_rect(clip)
            .rect_filled(rect, 0.0, tint);
    }
}

/// The bar at the left edge of the selected row (D64): the row itself is marked by this solid
/// bar, the related rows only by the soft tint, so the two never look alike.
fn paint_mark(ctx: &egui::Context, layer: egui::LayerId, clip: egui::Rect, row: egui::Rect) {
    let color = crate::theme::Palette::of(ctx.style().visuals.dark_mode).accent;
    // the bar stands in the margin just left of the row, so it never covers the first letter;
    // the clip only keeps it inside the table vertically (a scrolled-out row has no bar)
    let clip = clip.expand2(egui::vec2(SELECT_BAR_W + 2.0, 0.0));
    let bar = egui::Rect::from_min_size(
        row.left_top() - egui::vec2(SELECT_BAR_W + 1.0, 0.0),
        egui::vec2(SELECT_BAR_W, row.height()),
    )
    .intersect(clip);
    if bar.is_positive() {
        ctx.layer_painter(layer)
            .with_clip_rect(clip)
            .rect_filled(bar, 0.0, color);
    }
}

/// Width of the bar that marks the selected row.
const SELECT_BAR_W: f32 = 4.0;

/// Top-bar label of the bridge button: a dot shows that the bridge is serving data.
fn bridge_button_label(running: bool, name: &str) -> String {
    if running {
        format!("\u{25cf} {name}")
    } else {
        name.to_string()
    }
}

/// The notice above the tables for the states that need one: no Administrator rights (what is
/// missing, the UAC button and, after a refused or failed relaunch, why nothing happened), ETW
/// failed to start (the error and the next step) and stale data. Nothing for the other states:
/// their empty tables say it themselves.
fn state_notice(ui: &mut Ui, lang: Lang, state: &DataState, restart: &mut bool) {
    match state {
        DataState::NoAdmin => {
            egui::Frame::group(ui.style())
                .fill(pal(ui).warn_fill)
                .show(ui, |ui| {
                    ui.add(
                        egui::Label::new(
                            RichText::new(t(lang, Text::NeedsAdminPanel)).color(pal(ui).warn_text),
                        )
                        .wrap(),
                    );
                    if ui.button(t(lang, Text::RestartAdmin)).clicked() {
                        *restart = true;
                    }
                    helper_offer(ui, lang, Text::HelperButton);
                    note_line(ui, lang);
                });
        }
        DataState::HelperConnecting => {
            egui::Frame::group(ui.style())
                .fill(pal(ui).warn_fill)
                .show(ui, |ui| {
                    ui.add(
                        egui::Label::new(
                            RichText::new(t(lang, Text::HelperConnecting)).color(pal(ui).warn_text),
                        )
                        .wrap(),
                    );
                });
        }
        DataState::HelperLost(fault) => {
            egui::Frame::group(ui.style())
                .fill(pal(ui).err_fill)
                .show(ui, |ui| {
                    let why = t(lang, states::helper_fault_text(*fault));
                    ui.add(egui::Label::new(RichText::new(why).color(pal(ui).err)).wrap())
                        .on_hover_text(fault.text());
                    helper_offer(ui, lang, Text::HelperAgain);
                    note_line(ui, lang);
                });
        }
        DataState::EtwFailed(e) => {
            // The raw error is selectable and can be copied; the cause line follows the kind
            // of error; the last line says what keeps working.
            egui::Frame::group(ui.style())
                .fill(pal(ui).err_fill)
                .show(ui, |ui| {
                    ui.add(
                        egui::Label::new(
                            RichText::new(states::fill(t(lang, Text::StateEtwFailed), &[e]))
                                .color(pal(ui).err),
                        )
                        .selectable(true)
                        .wrap(),
                    );
                    ui.add(egui::Label::new(states::etw_advice(lang, e)).wrap());
                    ui.add(egui::Label::new(t(lang, Text::StateEtwFailedNext)).wrap());
                    let needs_admin = states::etw_error_kind(e) == states::EtwErrorKind::NeedsAdmin;
                    ui.horizontal_wrapped(|ui| {
                        if crate::alerts::recovery_btn(ui, t(lang, Text::StateCopyError)).clicked()
                        {
                            ui.ctx().copy_text(e.clone());
                        }
                        if needs_admin
                            && crate::alerts::recovery_btn(ui, t(lang, Text::RestartAdmin))
                                .clicked()
                        {
                            *restart = true;
                        }
                    });
                    if needs_admin {
                        helper_offer(ui, lang, Text::HelperButton);
                        note_line(ui, lang);
                    }
                });
        }
        DataState::Stale(age) => {
            ui.add(
                egui::Label::new(
                    RichText::new(states::fill(t(lang, Text::StateStale), &[&age.to_string()]))
                        .color(ui.visuals().warn_fg_color),
                )
                .wrap(),
            );
        }
        DataState::Starting | DataState::Idle | DataState::Active => {}
    }
}

/// Why the last administrator button did nothing, while that is still news.
fn note_line(ui: &mut Ui, lang: Lang) {
    if let Some(text) = relaunch_note(ui.ctx(), now_ms()) {
        ui.add(egui::Label::new(RichText::new(t(lang, text)).color(pal(ui).err)).wrap());
    }
}

/// Room the status bar keeps for its other items before the build line gives up its tail.
const BUILD_LINE_RESERVE: f32 = 260.0;

/// The build text that fits the room left in the status bar: the full short line, else just
/// version and commit (the details stay in the tooltip and in the copy).
fn build_text_for<'a>(ui: &Ui, short: &'a str, compact: &'a str) -> &'a str {
    let font = egui::TextStyle::Body.resolve(ui.style());
    let width = ui.fonts(|f| {
        f.layout_no_wrap(short.to_string(), font, Color32::WHITE)
            .size()
            .x
    });
    pick_build_text(width, ui.available_width(), short, compact)
}

/// `short` when it fits `available` (leaving `BUILD_LINE_RESERVE` for the rest), else `compact`.
fn pick_build_text<'a>(width: f32, available: f32, short: &'a str, compact: &'a str) -> &'a str {
    if width + BUILD_LINE_RESERVE <= available {
        short
    } else {
        compact
    }
}

/// Width of the clear button drawn inside the right end of the filter box.
const FILTER_X_W: f32 = 18.0;

/// Width of the filter box for the room left in the row: it shrinks with the panel (never
/// clipped) and stops growing at a comfortable size.
pub(crate) fn filter_width(available: f32) -> f32 {
    (available - 8.0).clamp(48.0, 220.0)
}

/// `text`, or as much of its start as fits `width` by `measure` with an ellipsis after it.
fn cut_end(text: &str, width: f32, measure: impl Fn(&str) -> f32) -> String {
    if measure(text) <= width {
        return text.to_string();
    }
    let mut start = text.to_string();
    while start.pop().is_some() {
        let cut = format!("{}\u{2026}", start.trim_end());
        if measure(&cut) <= width {
            return cut;
        }
    }
    String::new()
}

/// The filter box: Esc clears it while it has focus, Ctrl+F (see `focus_filter`) focuses it, and
/// a small x inside the box (shown while there is text) clears it with the mouse.
fn filter_edit(ui: &mut Ui, lang: Lang, st: &mut PanelState, id: egui::Id, width: f32) {
    let full_hint = t(lang, Text::FilterHint);
    let font = egui::TextStyle::Body.resolve(ui.style());
    let hint = cut_end(full_hint, width, |s| {
        ui.fonts(|f| {
            f.layout_no_wrap(s.to_string(), font.clone(), Color32::WHITE)
                .size()
                .x
        })
    });
    let cut = hint != full_hint;
    let out = egui::TextEdit::singleline(&mut st.filter)
        .id(id)
        .hint_text(hint)
        // keep the typed text clear of the x
        .margin(egui::Margin {
            left: 4,
            right: FILTER_X_W as i8,
            top: 2,
            bottom: 2,
        })
        .desired_width(width)
        .show(ui);
    let mut tip = format!(
        "{}\n{}",
        t(lang, Text::FilterShortcut),
        t(lang, Text::FilterSyntax)
    );
    if cut {
        tip = format!("{full_hint}\n{tip}");
    }
    let resp = out.response.on_hover_text(tip);
    // egui drops the focus at the start of the pass in which Esc is pressed, so the box that
    // just lost focus to Esc is the one to clear (and to give the focus back).
    if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Escape)) {
        st.filter.clear();
        st.rows.esc_pass = ui.ctx().cumulative_pass_nr();
        resp.request_focus();
    }
    let mut x_clicked = false;
    if !st.filter.is_empty() {
        let r = resp.rect;
        let rect = egui::Rect::from_min_max(
            egui::pos2(r.right() - FILTER_X_W, r.top() + 1.0),
            egui::pos2(r.right() - 1.0, r.bottom() - 1.0),
        );
        // placed, not put: the row goes on from the end of the box, with text or without
        let x = ui
            .place(rect, egui::Button::new("\u{d7}").frame(false).small())
            .on_hover_text(t(lang, Text::Clear))
            .on_hover_cursor(egui::CursorIcon::PointingHand);
        x_clicked = x.clicked();
    }
    if x_clicked {
        st.filter.clear();
        resp.request_focus();
    }
    st.filter_drawn
        .insert(ui.ctx().viewport_id(), ui.ctx().cumulative_pass_nr());
    if resp.has_focus() || resp.clicked() || x_clicked {
        st.filter_id = Some(id);
        st.filter_touched = ui.ctx().cumulative_pass_nr();
    } else if st.filter_id.is_none() {
        st.filter_id = Some(id);
    }
}

/// The process rows a disk's tables show: the filter text, then the processes the user hid
/// (table only, alerts are untouched), then the sort.
fn visible_procs(
    all: &[diskwatch_core::aggregate::ProcessRow],
    st: &PanelState,
) -> Vec<diskwatch_core::aggregate::ProcessRow> {
    let mut rows = filter_processes(all, &st.filter);
    rows.retain(|r| !crate::row_select::is_hidden(&st.rows.hidden, &r.process));
    sort_processes(&mut rows, st.proc_sort);
    rows
}

/// The file rows: as `visible_procs`; a hidden process takes its files out of the table too.
fn visible_files(
    all: &[diskwatch_core::aggregate::FileRow],
    st: &PanelState,
) -> Vec<diskwatch_core::aggregate::FileRow> {
    let mut rows = filter_files(all, &st.filter);
    rows.retain(|r| !crate::row_select::is_hidden(&st.rows.hidden, &r.process));
    sort_files(&mut rows, st.file_sort);
    rows
}

/// A small hint by the box (in a disk panel: on the row under its heading) when the text is not a
/// valid filter (D69). The tables then show
/// everything; the full message and the syntax are in the tooltip.
fn filter_error_hint(ui: &mut Ui, lang: Lang, text: &str) {
    let Some(why) = crate::model::filter_error(text) else {
        return;
    };
    let color = pal(ui).err;
    let msg = states::fill(t(lang, Text::FilterInvalid), &[&why]);
    ui.add(egui::Label::new(RichText::new(msg.clone()).small().color(color)).truncate())
        .on_hover_text(format!("{msg}\n{}", t(lang, Text::FilterSyntax)));
}

/// The filter box, the switches (D73) and the "(?)" hint of a pane with one table, wrapping in a
/// narrow one. A disk panel has them on the heading row of its process table (`procs_heading`).
fn filter_row(
    ui: &mut Ui,
    lang: Lang,
    st: &mut PanelState,
    id: egui::Id,
    tables: Option<&DiskTables>,
) {
    ui.horizontal_wrapped(|ui| {
        // the box gives way so that the switches and the "(?)" stay on its row where they can
        let rest = rest_of_filter_row(ui, lang);
        // the label and its box stay together
        ui.horizontal(|ui| {
            ui.label(t(lang, Text::Filter));
            let beside = ui.available_width() - rest;
            let width = if beside >= FILTER_MIN_W {
                filter_width(beside)
            } else {
                filter_width(ui.available_width())
            };
            filter_edit(ui, lang, st, id, width);
            filter_error_hint(ui, lang, &st.filter);
        });
        switches(ui, lang, &mut st.view);
        row_ui::help(ui, lang);
    });
    st.reset_totals |= totals_note(ui, lang, st.view, tables);
}

/// The room the switches and the "(?)" of `filter_row` take beside its box, the margins of the
/// box included.
fn rest_of_filter_row(ui: &Ui, lang: Lang) -> f32 {
    let font = egui::TextStyle::Button.resolve(ui.style());
    let sp = ui.spacing().item_spacing.x;
    let switches: f32 = [Text::ActiveOnly, Text::Cumulative]
        .into_iter()
        .map(|text| {
            let label = ui.fonts(|f| {
                f.layout_no_wrap(t(lang, text).to_string(), font.clone(), Color32::WHITE)
                    .size()
                    .x
            });
            ui.spacing().icon_width + ui.spacing().icon_spacing + label + sp
        })
        .sum();
    switches
        + crate::view_opts::direction_width(ui, lang)
        + sp
        + row_ui::HELP_SIZE
        + sp
        + FILTER_X_W
        + 4.0
}

/// The filter box Ctrl+F should focus, among those on screen in this window (drawn in the pass
/// before `pass`): the most recently used one, else any. With `only` set, just that disk's
/// panel (an operating-system window of its own).
fn filter_target(
    panels: &HashMap<u32, PanelState>,
    only: Option<u32>,
    (viewport, pass): (ViewportId, u64),
) -> Option<egui::Id> {
    panels
        .iter()
        .filter(|(d, _)| only.is_none_or(|o| **d == o))
        .filter(|(_, p)| {
            p.filter_drawn
                .get(&viewport)
                .is_some_and(|at| at.saturating_add(1) >= pass)
        })
        .filter_map(|(d, p)| {
            p.filter_id
                .map(|id| (p.filter_touched, std::cmp::Reverse(*d), id))
        })
        .max_by_key(|(touched, disk, _)| (*touched, *disk))
        .map(|(_, _, id)| id)
}

/// Ctrl+F (Cmd+F on macOS) focuses the filter box of the panel last used and closes any popup:
/// the next Esc then clears the filter it is in, not the filter behind a popup (D98).
fn focus_filter(ctx: &egui::Context, panels: &HashMap<u32, PanelState>, only: Option<u32>) {
    if ctx.input_mut(|i| i.consume_key(egui::Modifiers::COMMAND, egui::Key::F)) {
        let here = (ctx.viewport_id(), ctx.cumulative_pass_nr());
        if let Some(id) = filter_target(panels, only, here) {
            egui::Popup::close_all(ctx);
            ctx.memory_mut(|m| m.request_focus(id));
        }
    }
}

/// The alert buttons' effects: the watchdog, and the history so it can say why an alert ended.
struct WatchSink<'a> {
    source: &'a Source,
    history: &'a mut AlertHistory,
}

impl AlertSink for WatchSink<'_> {
    fn dismiss(&mut self, key: &str) {
        self.history.note_dismissed(key);
        self.source.dismiss_alert(key);
    }
    fn undismiss(&mut self, key: &str) {
        self.history.undo_dismissed(key);
        self.source.undismiss_alert(key);
    }
    fn ignore(&mut self, image: &str) {
        self.history.note_ignored(image);
        self.source.ignore_process(image);
    }
    fn unignore(&mut self, image: &str) {
        self.history.undo_ignored(
            image,
            crate::clock::now_ms().saturating_sub(crate::alert_ux::UNDO_MS),
        );
        self.source.unignore_process(image);
    }
}

/// "Show on disk": filter that disk's tables to the process name and bring its panel forward
/// (the disk panel, else its processes table, else a new disk panel; a disk in a window of its
/// own just gets the filter). Returns the pane that was focused.
fn show_on_disk(
    dock: &mut DockState<Pane>,
    panels: &mut HashMap<u32, PanelState>,
    detached: &[u32],
    disk: u32,
    process: &str,
) -> Option<Pane> {
    let st = panels.entry(disk).or_default();
    // Quoted when the name holds spaces or looks like `key=value`, so it is searched as text.
    st.filter = diskwatch_core::filter::quote_word(process);
    st.rows.show_filter = Some(st.filter.clone());
    for pane in [Pane::Disk(disk), Pane::Processes(disk)] {
        if dock.find_tab(&pane).is_some() {
            focus_or_add(dock, pane);
            return Some(pane);
        }
    }
    let volumes: Vec<(Pane, u32)> = dock
        .iter_all_tabs()
        .filter_map(|(_, p)| match *p {
            Pane::Disk(u) | Pane::Processes(u) => volume_tabs::parts(u)
                .filter(|(on, _)| *on == disk)
                .map(|_| (*p, u)),
            _ => None,
        })
        .collect();
    if let Some(&(first, _)) = volumes.first() {
        let filter = diskwatch_core::filter::quote_word(process);
        for &(_, u) in &volumes {
            let st = panels.entry(u).or_default();
            st.filter = filter.clone();
            st.rows.show_filter = Some(filter.clone());
        }
        focus_or_add(dock, first);
        return Some(first);
    }
    if detached.contains(&disk) {
        return None;
    }
    focus_or_add(dock, Pane::Disk(disk));
    Some(Pane::Disk(disk))
}

/// A pane body that scrolls (both ways) when it is taller or wider than the pane.
fn scrolled(ui: &mut Ui, id: &str, add: impl FnOnce(&mut Ui)) {
    egui::ScrollArea::both()
        .id_salt(("pane-scroll", id))
        .auto_shrink([false, false])
        .show(ui, add);
}

/// The worst severity among the visible alerts of `disk` and how many there are (`None` when
/// the disk has none).
fn disk_alert_summary(
    alerts: &[Alert],
    disk: u32,
) -> Option<(diskwatch_core::report::Severity, usize)> {
    let mut on_disk = alerts.iter().filter(|a| a.disk == disk).peekable();
    on_disk.peek()?;
    let (worst, n) = on_disk.fold(
        (diskwatch_core::report::Severity::Info, 0usize),
        |(w, n), a| (w.max(a.severity), n.saturating_add(1)),
    );
    Some((worst, n))
}

/// The text of a severity mark: `!!`, `!` or `i`.
fn severity_glyph(sev: diskwatch_core::report::Severity) -> &'static str {
    match sev {
        diskwatch_core::report::Severity::Critical => "!!",
        diskwatch_core::report::Severity::Warning => "!",
        diskwatch_core::report::Severity::Info => "i",
    }
}

/// A small rounded badge with the severity glyph in it, in the severity colour.
fn severity_mark(ui: &mut Ui, sev: diskwatch_core::report::Severity) -> egui::Response {
    let fill = crate::findings::severity_color(sev);
    ui.add(egui::Label::new(
        RichText::new(severity_glyph(sev))
            .strong()
            .small()
            .color(Color32::BLACK)
            .background_color(fill),
    ))
}

/// Every disk in one table; the button asks for a window of its own.
fn storage_table(
    ui: &mut Ui,
    lang: Lang,
    disks: &[DiskInfo],
    alerts: &[Alert],
    not_attributable: &diskwatch_core::KindTally,
    detach: &mut Option<u32>,
) {
    let widths = storage_widths(lang);
    let busy = crate::busy::get(ui.ctx());
    ui.push_id("storage", |ui| {
        // A cell never wraps: in a squeezed last column the button text would break
        // letter by letter and make the row hundreds of pixels tall, pushing the other disks
        // out of the pane. A table that is too wide scrolls sideways instead.
        ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Extend);
        let mut table = TableBuilder::new(ui)
            .striped(true)
            // the pane's own scroll area scrolls it; a nested vertical scroll hides rows
            .vscroll(false);
        for width in widths {
            // `auto`: as wide as the widest cell of any row, never under the starting width.
            // A fixed width would let a long cell push only the rest of ITS row to the right.
            // The starting width is also the suggestion: a right-aligned number fills whatever
            // it is offered, so with `Column::auto()` (which offers 100 points) the seven number
            // columns never shrank to their widths and the button was cut at 950.
            table = table.column(Column::auto_with_initial_suggestion(width).at_least(width));
        }
        table
            .column(Column::remainder().at_least(STORAGE_ACTION_MIN))
            .header(HEADER_H, |mut h| {
                for (i, text) in [
                    t(lang, Text::ColDisk),
                    t(lang, Text::ColVolumes),
                    t(lang, Text::ColRead),
                    t(lang, Text::ColWrite),
                    t(lang, Text::ColQueue),
                    t(lang, Text::ColResponse),
                    t(lang, Text::ColActive),
                    t(lang, Text::ColFree),
                    t(lang, Text::ColTotal),
                    "",
                ]
                .into_iter()
                .enumerate()
                {
                    h.col(|ui| {
                        let label = RichText::new(text).strong();
                        let tip = match i {
                            4 => Some(t(lang, Text::TipQueue)),
                            5 => Some(t(lang, Text::TipResponse)),
                            6 => Some(t(lang, Text::TipActive)),
                            _ => None,
                        };
                        let show = |ui: &mut Ui| {
                            let r = ui.label(label);
                            if let Some(tip) = tip {
                                r.on_hover_text(tip);
                            }
                        };
                        if STORAGE_NUMERIC.contains(&i) {
                            ui.with_layout(right_aligned(), show);
                        } else {
                            show(ui);
                        }
                    });
                }
            })
            .body(|mut body| {
                for d in disks {
                    let level = busy
                        .as_ref()
                        .map(|th| crate::busy::Busy::of(d, th))
                        .unwrap_or_default();
                    body.row(ROW_H + 2.0, |mut row| {
                        row.col(|ui| {
                            let title = disk_title(lang, d.disk, "");
                            match disk_alert_summary(alerts, d.disk) {
                                Some((sev, n)) => {
                                    // a mark with the severity as text (`!!` Critical, `!`
                                    // Warning, `i` Info) and the name in its colour: this disk
                                    // has an active alert (not told by colour alone, D62)
                                    let color = crate::findings::severity_text_color(ui, sev);
                                    let sev_name = t(lang, crate::findings::severity_text(sev));
                                    let tip = format!(
                                        "{sev_name}: {}",
                                        states::fill(
                                            t(lang, Text::StorageAlertTip),
                                            &[&n.to_string()],
                                        )
                                    );
                                    ui.horizontal(|ui| {
                                        ui.spacing_mut().item_spacing.x = 4.0;
                                        severity_mark(ui, sev).on_hover_text(&tip);
                                        ui.label(RichText::new(title).strong().color(color))
                                            .on_hover_text(&tip);
                                    });
                                }
                                None => {
                                    ui.label(primary(ui, title));
                                }
                            }
                        });
                        row.col(|ui| {
                            match crate::volumes::disk_row_tag(lang, &d.volumes) {
                                // a single volume that is not plain local, or spans disks
                                Some(tag) => {
                                    ui.horizontal(|ui| {
                                        ui.spacing_mut().item_spacing.x = 6.0;
                                        ui.label(primary(ui, d.label.clone()));
                                        let muted = guidance_color(ui);
                                        ui.label(
                                            RichText::new(format!("[{tag}]")).small().color(muted),
                                        );
                                    });
                                }
                                None => {
                                    ui.label(primary(ui, d.label.clone()));
                                }
                            }
                        });
                        row.col(|ui| {
                            let c = pal(ui).read;
                            num_colored(ui, c, rate(d.read_bps));
                        });
                        row.col(|ui| {
                            let c = pal(ui).write;
                            num_colored(ui, c, rate(d.write_bps));
                        });
                        row.col(|ui| {
                            num_busy(ui, format!("{:.2}", d.queue), level.queue);
                        });
                        row.col(|ui| {
                            num_busy(ui, format!("{:.1} ms", d.latency_ms), level.response);
                        });
                        row.col(|ui| {
                            num_busy(ui, percent(d.active_percent), level.active);
                        });
                        row.col(|ui| {
                            num(ui, space_text(d.space.map(|s| s.0)));
                        });
                        row.col(|ui| {
                            num(ui, space_text(d.space.map(|s| s.1)));
                        });
                        row.col(|ui| {
                            if open_window_button(ui, lang) {
                                *detach = Some(d.disk);
                            }
                        });
                    });
                    if crate::volumes::show_rows(&d.volumes) {
                        for v in &d.volumes {
                            body.row(ROW_H, |mut row| volume_row(&mut row, lang, v));
                        }
                    }
                }
            });
    });
    // One honest notice (D70): I/O on network, virtual or unidentified targets is in no disk's
    // numbers, so the table above does not add up to it.
    if let Some(text) = crate::volumes::not_attributable_notice(lang, not_attributable) {
        ui.add_space(6.0);
        let muted = guidance_color(ui);
        ui.add(egui::Label::new(RichText::new(text).small().color(muted)).wrap());
    }
}

/// A drive letter of a disk, in the same columns as the disk row (letter under `Volumes`).
fn volume_row(row: &mut egui_extras::TableRow<'_, '_>, lang: Lang, v: &crate::volumes::VolumeInfo) {
    row.col(|_| {});
    row.col(|ui| {
        let muted = guidance_color(ui);
        let text = match crate::volumes::tag(lang, &v.note) {
            Some(tag) => format!("  {}  [{tag}]", v.letter),
            None => format!("  {}", v.letter),
        };
        ui.label(RichText::new(text).color(muted));
    });
    row.col(|ui| {
        let c = pal(ui).read;
        num_colored(ui, c, rate(v.read_bps));
    });
    row.col(|ui| {
        let c = pal(ui).write;
        num_colored(ui, c, rate(v.write_bps));
    });
    row.col(|ui| num(ui, v.queue.map_or("-".to_string(), |q| format!("{q:.2}"))));
    row.col(|ui| {
        num(
            ui,
            v.latency_ms
                .map_or("-".to_string(), |l| format!("{l:.1} ms")),
        )
    });
    row.col(|_| {});
    row.col(|ui| num(ui, space_text(v.space.map(|s| s.0))));
    row.col(|ui| num(ui, space_text(v.space.map(|s| s.1))));
    row.col(|_| {});
}

/// `5s`, or `5 giây` in Vietnamese where the unit is a separate word.
fn window_label(lang: Lang, secs: u64) -> String {
    let sep = if lang == Lang::Vi { " " } else { "" };
    format!("{secs}{sep}{}", t(lang, Text::Seconds))
}

/// `62.4` -> `62 %` (halves round to even, as Rust formats them). Out-of-range values are
/// clamped, non-finite ones count as 0, and `None` (no data yet) shows `-`.
fn percent(v: Option<f64>) -> String {
    let Some(v) = v else {
        return "-".to_string();
    };
    let v = if v.is_finite() {
        v.clamp(0.0, 100.0)
    } else {
        0.0
    };
    format!("{v:.0} %")
}

/// Average response time as `1.9 ms`, or `-` when no operation was measured.
fn latency_text(c: &diskwatch_core::Counters) -> String {
    c.avg_latency_ms()
        .map_or_else(|| "-".to_string(), |ms| format!("{ms:.1} ms"))
}

/// Bytes as `1.5 GB`, or `-` when unknown.
fn space_text(bytes: Option<u64>) -> String {
    bytes.map_or_else(|| "-".to_string(), |b| human_bytes(b as f64))
}

/// Height of the graph in a pane of its own: what is left, within sensible bounds.
fn graph_pane_height(available: f32) -> f32 {
    (available - 6.0).clamp(60.0, 600.0)
}

fn rate(v: f64) -> String {
    format!("{}/s", human_bytes(v))
}

/// What the numbers of a table are: rates over `Some(window seconds)`, or `None` for the totals
/// of "Cumulative since start".
fn measure(view: ViewChoice, window_secs: f64) -> Option<f64> {
    (!view.cumulative).then_some(window_secs)
}

/// A byte count with its own unit (`/s` for a rate over `Some(window)`).
fn amount(bytes: u64, w: Option<f64>) -> String {
    ByteColumn::new(ByteUnits::Cell, w, std::iter::empty()).cell(bytes)
}

/// The byte columns Read, Write and Total of a table.
fn byte_columns<'a>(
    units: ByteUnits,
    w: Option<f64>,
    rows: impl Iterator<Item = &'a diskwatch_core::Counters> + Clone,
) -> [ByteColumn; 3] {
    [
        ByteColumn::new(units, w, rows.clone().map(|c| c.read_bytes)),
        ByteColumn::new(units, w, rows.clone().map(|c| c.write_bytes)),
        ByteColumn::new(units, w, rows.map(|c| c.bytes())),
    ]
}

/// A header with a unit line is taller.
pub(crate) fn header_height(units: ByteUnits) -> f32 {
    match units {
        ByteUnits::Cell => HEADER_H,
        _ => HEADER_H * 1.7,
    }
}

pub(crate) fn response_header(lang: Lang, units: ByteUnits) -> String {
    let label = t(lang, Text::ColResponse);
    match units {
        ByteUnits::Cell => label.to_string(),
        _ => format!("{label}\nms"),
    }
}

fn response_cell(c: &diskwatch_core::Counters, units: ByteUnits) -> String {
    match (units, c.avg_latency_ms()) {
        (ByteUnits::Cell, _) | (_, None) => latency_text(c),
        (_, Some(ms)) => format!("{ms:.1}"),
    }
}

/// The I/O operation column: per second, or the count.
fn operations(ops: u64, w: Option<f64>) -> String {
    match w {
        Some(w) => format!("{:.1}", ops as f64 / w),
        None => compact_count(ops),
    }
}

fn operations_header(lang: Lang, w: Option<f64>) -> &'static str {
    match w {
        Some(_) => "IOPS",
        None => t(lang, Text::ColOps),
    }
}

/// The empty-table message of the single-table panes.
fn panel_empty(
    lang: Lang,
    state: &DataState,
    st: &PanelState,
    window: u64,
    tables: Option<&DiskTables>,
) -> String {
    match tables {
        Some(all) => empty_message(lang, state, &st.filter, window, st.view, all),
        None => table_empty_text(lang, state, &st.filter, window),
    }
}

/// What stands above the table of a processes or files panel. Returns the text the table shows
/// when it has no rows.
#[allow(clippy::too_many_arguments)]
fn single_table_head(
    ui: &mut Ui,
    lang: Lang,
    st: &mut PanelState,
    id: egui::Id,
    tables: Option<&DiskTables>,
    state: &DataState,
    restart: &mut bool,
    window: u64,
) -> String {
    filter_row(ui, lang, st, id, tables);
    row_ui::chips(ui, lang, st);
    row_ui::applied_filter(ui, lang, st);
    row_ui::notice(ui, lang, st);
    state_notice(ui, lang, state, restart);
    panel_empty(lang, state, st, window, tables)
}

/// A disk panel narrower than this has the reconciliation row at the top of its scrolled body.
const RECONCILE_IN_BODY_BELOW: f32 = 300.0;
/// A panel narrower than this is a sliver: its header is in the scrolled body, laid out for the
/// width it has (`sliver_status`), and the reconciliation row goes under the graph.
const SLIVER_BELOW: f32 = 200.0;

/// Where the two header rows of a disk panel go, by its width.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum HeaderPlace {
    /// Both above the scrolled body.
    Above,
    SecondRowInBody,
    Sliver,
}

impl HeaderPlace {
    pub(crate) fn of(width: f32) -> Self {
        if width < SLIVER_BELOW {
            Self::Sliver
        } else if width < RECONCILE_IN_BODY_BELOW {
            Self::SecondRowInBody
        } else {
            Self::Above
        }
    }
}

/// One disk: header, graph, filter and the process and file tables. Returns true when the user
/// asks for a window of its own.
#[allow(clippy::too_many_arguments)]
fn disk_panel(
    ui: &mut Ui,
    lang: Lang,
    disk: &DiskInfo,
    widest_label: &str,
    tables: Option<&DiskTables>,
    st: &mut PanelState,
    window: u64,
    state: &DataState,
    can_detach: bool,
    restart: &mut bool,
    peers: f64,
    same_scale: bool,
    env: &mut RowEnv<'_>,
) -> bool {
    let mut detach = false;
    ui.push_id(("disk-panel", disk.disk), |ui| {
        // The disk name and its summary line stay in place while the body scrolls (D61).
        // In a very narrow panel the wrapped rows would leave the body no room: the second row,
        // and in a sliver the whole header, then head the body and scroll with it.
        let place = HeaderPlace::of(ui.available_width());
        if place != HeaderPlace::Sliver {
            detach = status_line(ui, lang, disk, widest_label, can_detach);
        }
        if place == HeaderPlace::Above {
            reconcile_line(ui, lang, disk);
        }
        // The visible height: the sections may add up to more than this (the body then scrolls).
        let viewport = resize::sane_viewport(ui.available_height());
        // Sideways too: a panel narrower than its tables can still reach every column (D95).
        egui::ScrollArea::both()
            .id_salt("disk-body")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                match place {
                    HeaderPlace::Above => {}
                    HeaderPlace::SecondRowInBody => reconcile_line(ui, lang, disk),
                    HeaderPlace::Sliver => detach = sliver_status(ui, lang, disk, can_detach),
                }
                disk_body(
                    ui,
                    lang,
                    disk,
                    tables,
                    st,
                    window,
                    state,
                    restart,
                    (peers, same_scale),
                    viewport,
                    place == HeaderPlace::Sliver,
                    env,
                )
            });
    });
    detach
}

/// The content of `disk_panel`, drawn inside its vertical scroll area.
#[allow(clippy::too_many_arguments)]
fn disk_body(
    ui: &mut Ui,
    lang: Lang,
    disk: &DiskInfo,
    tables: Option<&DiskTables>,
    st: &mut PanelState,
    window: u64,
    state: &DataState,
    restart: &mut bool,
    (peers, same_scale): (f64, bool),
    viewport: f32,
    reconcile_under_graph: bool,
    env: &mut RowEnv<'_>,
) {
    let top = ui.cursor().top();
    let width = ui.available_width();
    let gh = resize::graph_height(st.sizes.graph, viewport);
    graph(ui, lang, disk, gh, peers, same_scale, &mut st.view.span);
    st.shown[Section::Graph.index()] = gh;
    let mut splits = [resize::Split::None; 3];
    splits[Section::Graph.index()] = resize::handle(ui, lang, Section::Graph, gh, false);
    // in a sliver the long column of the second header row would push the graph out of view
    if reconcile_under_graph {
        ui.vertical(|ui| {
            ui.set_max_width(width);
            reconcile_line(ui, lang, disk);
        });
    }

    // The sections are always shown (empty when there is no data), so it is clear that
    // process and file tables exist; a notice explains why they are empty.
    state_notice(ui, lang, state, restart);
    let empty = DiskTables::default();
    let all = tables.unwrap_or(&empty);
    volume_choice(ui, lang, all, st);
    let all = volume_tables(all, st.volume.as_deref(), st.view);
    st.rows.drawing_whole = false;

    // The heading of the process table also holds the filter and the view switches (D96);
    // they act on both tables and stay when a section is closed.
    let mut tb = view_tables(all, st.view);
    let mut procs = visible_procs(&tb.procs, st);
    let mut procs_open = egui::collapsing_header::CollapsingState::load_with_default_open(
        ui.ctx(),
        ui.make_persistent_id("procs"),
        true,
    );
    let before = (st.filter.clone(), st.view, st.rows.hidden.clone());
    let title = states::counted_title(lang, Text::ProcessesHeader, procs.len(), state);
    let id = egui::Id::new(("filter", disk.disk, "panel"));
    let heading = procs_heading(ui, lang, st, id, &mut procs_open, &title);
    filter_error_hint(ui, lang, &st.filter);
    st.reset_totals |= totals_note(ui, lang, st.view, tables);
    row_ui::chips(ui, lang, st);
    row_ui::applied_filter(ui, lang, st);
    row_ui::notice(ui, lang, st);
    row_ui::details_bar(ui, lang, st, env);
    if before.0 != st.filter || before.1 != st.view || before.2 != st.rows.hidden {
        // the rows and the count in the heading were taken before the change
        tb = view_tables(all, st.view);
        procs = visible_procs(&tb.procs, st);
        ui.ctx().request_repaint();
    }
    let w = measure(st.view, window.max(1) as f64);
    let empty_msg = empty_message(lang, state, &st.filter, window, st.view, all);
    let files = visible_files(&tb.files, st);
    // One message for the panel when both tables are empty for the same reason (D62); a
    // table that is empty alone says it itself.
    let both_empty = procs.is_empty() && files.is_empty();
    if both_empty {
        ui.label(secondary(ui, &empty_msg));
    }
    let table_msg = if both_empty { "" } else { empty_msg.as_str() };
    let mut open = [true, false, false];

    procs_open.show_body_indented(&heading, ui, |ui| {
        open[Section::Procs.index()] = true;
        let over = st.sizes.procs;
        let nominal = resize::proc_height(over, viewport);
        let (lo, _) = resize::table_limits(viewport);
        let content = procs.len() as f32 * (ROW_H + ui.spacing().item_spacing.y);
        let shown = if over.is_some() {
            nominal
        } else {
            resize::shown_height(nominal, content, lo)
        };
        process_table(
            ui,
            lang,
            &procs,
            table_msg,
            &mut st.proc_sort,
            w,
            env.units,
            nominal,
            over.is_some(),
            &mut st.rows,
        );
        st.shown[Section::Procs.index()] = shown;
        splits[Section::Procs.index()] =
            resize::handle(ui, lang, Section::Procs, shown, over.is_some());
    });
    let files_title = states::counted_title(lang, Text::FilesHeader, files.len(), state);
    egui::CollapsingHeader::new(files_title)
        .id_salt("files")
        .default_open(true)
        .show(ui, |ui| {
            open[Section::Files.index()] = true;
            let over = st.sizes.files;
            // The room left in the visible window, as before the body could scroll.
            let avail = viewport - (ui.cursor().top() - top);
            let nominal = resize::file_height(over, avail, viewport);
            let (lo, _) = resize::table_limits(viewport);
            let content = files.len() as f32 * (ROW_H + ui.spacing().item_spacing.y);
            let shown = if over.is_some() {
                nominal
            } else {
                resize::shown_height(nominal, content, lo)
            };
            file_table(
                ui,
                lang,
                &files,
                table_msg,
                &mut st.file_sort,
                w,
                env.units,
                nominal,
                over.is_some(),
                &mut st.rows,
            );
            st.shown[Section::Files.index()] = shown;
            splits[Section::Files.index()] =
                resize::handle(ui, lang, Section::Files, shown, over.is_some());
        });
    // A handle trades height with the next open section below it (D62).
    for s in Section::ALL {
        let split = splits[s.index()];
        if split == resize::Split::None {
            continue;
        }
        let next = Section::ALL
            .into_iter()
            .skip(s.index() + 1)
            .find(|n| open[n.index()]);
        st.sizes.apply(s, split, next, st.shown, viewport);
        ui.ctx().request_repaint();
    }
    row_ui::menu(ui, lang, st, tables.map(|_| &*tb), env);
}

/// Space between the groups of the heading row of the process table.
const HEADING_GAP: f32 = 14.0;
/// The heading of a section wraps to no less than this.
const HEADING_MIN_WRAP: f32 = 130.0;
/// The narrowest filter box that stays on a row before the row breaks.
const FILTER_MIN_W: f32 = 150.0;

/// The heading row of the process table in a disk panel (D96): the heading that opens and closes
/// the section with the "(?)" hint, the filter box and the two view switches. A narrow panel puts
/// the groups on further rows. Returns the response of the heading (the body goes under it).
fn procs_heading(
    ui: &mut Ui,
    lang: Lang,
    st: &mut PanelState,
    id: egui::Id,
    open: &mut egui::collapsing_header::CollapsingState,
    title: &str,
) -> egui::Response {
    let font = egui::TextStyle::Button.resolve(ui.style());
    let text_w = |ui: &Ui, text: &str| {
        ui.fonts(|f| {
            f.layout_no_wrap(text.to_string(), font.clone(), Color32::WHITE)
                .size()
                .x
        })
    };
    let sp = ui.spacing().item_spacing.x;
    let avail = ui.available_width();
    let icon = ui.spacing().indent;
    let help_w = row_ui::HELP_SIZE + sp;
    let label_w = text_w(ui, t(lang, Text::Filter)) + sp;
    let switch_w = |ui: &Ui, text: Text| {
        ui.spacing().icon_width + ui.spacing().icon_spacing + text_w(ui, t(lang, text))
    };
    // the rows are planned with a long count, so that nothing moves while the count changes
    let long = format!("{} (0000)", t(lang, Text::ProcessesHeader));
    let widths = [
        icon + text_w(ui, &long).max(text_w(ui, title)) + help_w,
        label_w + FILTER_MIN_W,
        switch_w(ui, Text::ActiveOnly),
        switch_w(ui, Text::Cumulative),
        direction_width(ui, lang),
    ];
    let mut heading = None;
    let mut next = 0;
    for count in toolbar_rows(&widths, avail, HEADING_GAP) {
        let range = next..next + count;
        next += count;
        // what the filter box may take: the row less everything else on it
        let others: f32 = range
            .clone()
            .filter(|i| *i != 1)
            .map(|i| widths[i] + HEADING_GAP)
            .sum();
        ui.horizontal(|ui| {
            for (n, group) in range.enumerate() {
                if n > 0 {
                    ui.add_space((HEADING_GAP - sp).max(0.0));
                }
                match group {
                    0 => {
                        // never letter by letter: a sliver scrolls sideways instead
                        let wrap = (avail - icon - help_w).max(HEADING_MIN_WRAP);
                        let start = ui.cursor().left();
                        heading = Some(section_toggle(ui, open, title, wrap));
                        row_ui::help(ui, lang);
                        if widths[0] <= avail {
                            // up to the planned end, not by the difference of two text widths:
                            // that would round differently from one count to the next
                            let end = start + widths[0] + sp;
                            ui.add_space((end - ui.cursor().left()).max(0.0));
                        }
                    }
                    1 => {
                        // a panel narrower than the heading still gives the label its room
                        ui.label(t(lang, Text::Filter));
                        let width = filter_width(avail - others - label_w - FILTER_X_W - 4.0);
                        filter_edit(ui, lang, st, id, width);
                    }
                    2 => active_switch(ui, lang, &mut st.view),
                    3 => cumulative_switch(ui, lang, &mut st.view),
                    _ => direction_switch(ui, lang, &mut st.view),
                }
            }
        });
    }
    heading.expect("the first group is always drawn")
}

/// The clickable heading of a section that can be closed: the arrow and the title as one button.
fn section_toggle(
    ui: &mut Ui,
    open: &mut egui::collapsing_header::CollapsingState,
    title: &str,
    wrap: f32,
) -> egui::Response {
    let font = egui::TextStyle::Button.resolve(ui.style());
    let galley = ui
        .painter()
        .layout(title.to_string(), font, Color32::PLACEHOLDER, wrap);
    let icon = ui.spacing().indent;
    let size = egui::vec2(
        icon + galley.size().x,
        galley.size().y.max(ui.spacing().interact_size.y),
    );
    let (rect, r) = ui.allocate_exact_size(size, egui::Sense::click());
    if r.clicked() {
        open.toggle(ui);
    }
    r.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::CollapsingHeader, true, title));
    let color = ui.style().interact(&r).text_color();
    let mut arrow = r.clone();
    arrow.rect = egui::Rect::from_center_size(
        egui::pos2(rect.left() + icon / 2.0, rect.center().y),
        egui::Vec2::splat(ui.spacing().icon_width_inner),
    );
    egui::collapsing_header::paint_default_icon(ui, open.openness(ui.ctx()), &arrow);
    let at = egui::pos2(rect.left() + icon, rect.center().y - galley.size().y / 2.0);
    ui.painter().galley(at, galley, color);
    crate::settings_ui::focus_ring(ui, &pal(ui), &r, rect, 3.0);
    open.store(ui.ctx());
    r
}

/// Which of the two I/O colours a summary value uses.
#[derive(Clone, Copy)]
enum Tint {
    Read,
    Write,
}

/// One cell of the per-disk summary: label, value (with its unit) and the tooltip explaining it.
struct StatusCell {
    label: &'static str,
    value: String,
    color: Option<Tint>,
    /// How busy the number is (D134): the value then carries a `!` mark and a severity colour.
    busy: Option<diskwatch_core::report::Severity>,
    tip: Option<&'static str>,
}

/// The five summary cells in reading order. `sample` swaps the live numbers for worst-case ones
/// (`999.9 MB/s`, `100 %`), so the grid keeps the same shape while the values change.
fn status_cells(
    lang: Lang,
    disk: &DiskInfo,
    sample: bool,
    busy: Option<&Thresholds>,
) -> [StatusCell; 5] {
    let (read, write, active, queue, resp) = if sample {
        // with the option on, the worst case also holds the longest mark
        let m = |s: &str| {
            if busy.is_some() {
                format!("{s} !!")
            } else {
                s.to_string()
            }
        };
        (
            "999.9 MB/s".to_string(),
            "999.9 MB/s".to_string(),
            m("100 %"),
            m("99.99"),
            m("9999.9 ms"),
        )
    } else {
        (
            rate(disk.read_bps),
            rate(disk.write_bps),
            percent(disk.active_percent),
            format!("{:.2}", disk.queue),
            format!("{:.1} ms", disk.latency_ms),
        )
    };
    let level = match (sample, busy) {
        (false, Some(th)) => crate::busy::Busy::of(disk, th),
        _ => crate::busy::Busy::default(),
    };
    let (active, queue, resp) = (
        crate::busy::with_mark(&active, level.active),
        crate::busy::with_mark(&queue, level.queue),
        crate::busy::with_mark(&resp, level.response),
    );
    [
        StatusCell {
            label: t(lang, Text::ColRead),
            value: read,
            color: Some(Tint::Read),
            busy: None,
            tip: None,
        },
        StatusCell {
            label: t(lang, Text::ColWrite),
            value: write,
            color: Some(Tint::Write),
            busy: None,
            tip: None,
        },
        StatusCell {
            label: t(lang, Text::ColActive),
            value: active,
            color: None,
            busy: level.active,
            tip: Some(t(lang, Text::TipActive)),
        },
        StatusCell {
            label: t(lang, Text::ColQueue),
            value: queue,
            color: None,
            busy: level.queue,
            tip: Some(t(lang, Text::TipQueue)),
        },
        StatusCell {
            label: t(lang, Text::ColResponse),
            value: resp,
            color: None,
            busy: level.response,
            tip: Some(t(lang, Text::TipResponse)),
        },
    ]
}

/// The first header row of a disk panel (D96): the title, the five summary cells and, at the
/// right, the icon button for a window of its own. Every cell keeps its label, value and unit
/// together (it never wraps inside) and takes at least the width of a worst-case value, so the
/// rows do not change while the numbers do; in a narrow panel the cells go on to further rows,
/// never cut off. The rows are planned with the longest drive letters of any disk
/// (`widest_label`), so that panels of one width break their rows alike. Returns true when the
/// button was pressed.
fn status_line(
    ui: &mut Ui,
    lang: Lang,
    disk: &DiskInfo,
    widest_label: &str,
    can_detach: bool,
) -> bool {
    let body = egui::TextStyle::Body.resolve(ui.style());
    let heading = egui::TextStyle::Heading.resolve(ui.style());
    let inner = ui.spacing().item_spacing.x;
    let gap = inner * 2.0;
    let button = if can_detach { OPEN_ICON_W + inner } else { 0.0 };
    let avail = (ui.available_width() - button).max(0.0);
    let size_of = |ui: &Ui, text: &str, font: &egui::FontId| {
        ui.fonts(|f| {
            f.layout_no_wrap(text.to_string(), font.clone(), Color32::WHITE)
                .size()
        })
    };
    let title = disk_title(lang, disk.disk, &disk.label);
    let title_size = size_of(ui, &title, &heading);
    let busy = crate::busy::get(ui.ctx());
    let cell_w: Vec<f32> = status_cells(lang, disk, true, busy.as_ref())
        .iter()
        .map(|c| size_of(ui, c.label, &body).x + inner + size_of(ui, &c.value, &body).x)
        .collect();
    let planned = disk_title(lang, disk.disk, widest_label);
    let planned_w = size_of(ui, &planned, &heading).x.max(title_size.x);
    let mut widths = vec![planned_w.min(avail)];
    widths.extend(&cell_w);
    let rows = toolbar_rows(&widths, avail, gap);
    let row_h = title_size.y.max(OPEN_ICON_H);
    let cells = status_cells(lang, disk, false, busy.as_ref());
    let mut detach = false;
    ui.horizontal_top(|ui| {
        ui.vertical(|ui| {
            ui.set_width(avail);
            let mut next = 0;
            for count in rows {
                let size = egui::vec2(avail, row_h);
                let layout = egui::Layout::left_to_right(egui::Align::Center);
                ui.allocate_ui_with_layout(size, layout, |ui| {
                    ui.set_min_height(row_h);
                    ui.spacing_mut().item_spacing.x = gap;
                    for _ in 0..count {
                        if next == 0 {
                            // a very long list of drive letters wraps
                            ui.add(egui::Label::new(RichText::new(&title).heading()).wrap());
                        } else {
                            status_cell(ui, &cells[next - 1], cell_w[next - 1], inner);
                        }
                        next += 1;
                    }
                });
            }
        });
        if can_detach {
            detach = open_window_icon(ui, lang);
        }
    });
    detach
}

/// The longest drive-letter text of any disk, by which `status_line` plans its rows.
pub(crate) fn widest_label(disks: &[DiskInfo]) -> &str {
    disks
        .iter()
        .map(|d| d.label.as_str())
        .max_by_key(|l| l.chars().count())
        .unwrap_or("")
}

/// The header of a sliver, at the width it really has: the title wraps, the button for a window
/// of its own stands under it, and a value that does not fit beside its label goes below it, in
/// small text so that the graph stays near.
/// Returns true when the button was pressed.
fn sliver_status(ui: &mut Ui, lang: Lang, disk: &DiskInfo, can_detach: bool) -> bool {
    let width = ui.available_width();
    let mut detach = false;
    ui.vertical(|ui| {
        ui.set_max_width(width);
        let title = disk_title(lang, disk.disk, &disk.label);
        ui.add(egui::Label::new(RichText::new(title).heading()).wrap());
        if can_detach {
            detach = open_window_icon(ui, lang);
        }
        ui.spacing_mut().item_spacing.y = 1.0;
        ui.spacing_mut().interact_size.y = 0.0;
        let busy = crate::busy::get(ui.ctx());
        for c in &status_cells(lang, disk, false, busy.as_ref()) {
            let r = ui
                .horizontal_wrapped(|ui| {
                    let label = RichText::new(c.label).color(guidance_color(ui)).small();
                    ui.add(egui::Label::new(label).wrap());
                    ui.add(egui::Label::new(status_value(ui, c).small()).wrap());
                })
                .response;
            if let Some(tip) = c.tip {
                r.on_hover_text(tip);
            }
        }
    });
    detach
}

/// One summary cell, at least `width` wide.
fn status_cell(ui: &mut Ui, c: &StatusCell, width: f32, inner: f32) {
    let r = ui
        .horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = inner;
            ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Extend);
            ui.set_min_width(width);
            ui.label(RichText::new(c.label).color(guidance_color(ui)));
            ui.label(status_value(ui, c));
        })
        .response;
    if let Some(tip) = c.tip {
        r.on_hover_text(tip);
    }
}

fn status_value(ui: &Ui, c: &StatusCell) -> RichText {
    if let Some(sev) = c.busy {
        return RichText::new(&c.value).color(crate::findings::severity_text_color(ui, sev));
    }
    match c.color {
        Some(Tint::Read) => RichText::new(&c.value).color(pal(ui).read),
        Some(Tint::Write) => RichText::new(&c.value).color(pal(ui).write),
        None => primary(ui, c.value.clone()),
    }
}

/// Size of the icon button that opens a disk in a window of its own.
const OPEN_ICON_W: f32 = 28.0;
const OPEN_ICON_H: f32 = 22.0;

/// "Open in new window" as an icon (D96), painted so that no font needs a glyph for it: the text
/// is its tooltip and its accessible name.
fn open_window_icon(ui: &mut Ui, lang: Lang) -> bool {
    let full = t(lang, Text::OpenWindow);
    let size = egui::vec2(OPEN_ICON_W, OPEN_ICON_H);
    let (rect, r) = ui.allocate_exact_size(size, egui::Sense::click());
    r.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, true, full));
    let look = ui.style().interact(&r);
    let (fill, border, radius) = (look.weak_bg_fill, look.bg_stroke, look.corner_radius);
    let stroke = egui::Stroke::new(1.5_f32, ui.visuals().strong_text_color());
    let painter = ui.painter();
    painter.rect(rect, radius, fill, border, egui::StrokeKind::Inside);
    let c = rect.center();
    let at = |x: f32, y: f32| c + egui::vec2(x, y);
    // a window with its top right corner open, and an arrow leaving through it
    painter.add(egui::Shape::line(
        vec![
            at(-1.0, -4.0),
            at(-6.0, -4.0),
            at(-6.0, 6.0),
            at(4.0, 6.0),
            at(4.0, 1.0),
        ],
        stroke,
    ));
    painter.line_segment([at(-1.0, 1.0), at(6.0, -6.0)], stroke);
    painter.add(egui::Shape::line(
        vec![at(1.5, -6.0), at(6.0, -6.0), at(6.0, -1.5)],
        stroke,
    ));
    crate::settings_ui::focus_ring(ui, &pal(ui), &r, rect, 3.0);
    r.on_hover_text(full).clicked()
}

/// What a panel says whose disk or drive letter is not among the disks any more: "no activity"
/// would read as an idle drive. `None` while no disk is known at all (still starting).
fn missing_panel_text(lang: Lang, panel: u32, disks: &[DiskInfo]) -> Option<String> {
    if disks.is_empty() {
        return None;
    }
    let listed = |n: u32| disks.iter().any(|d| d.disk == n);
    Some(match volume_tabs::parts(panel) {
        Some((disk, _)) if listed(disk) => {
            states::fill(t(lang, Text::PanelLetterGone), &[&disk.to_string()])
        }
        _ => t(lang, Text::PanelDiskGone).to_string(),
    })
}

/// The tables of the chosen volume, or of the whole disk. The totals of "Cumulative since start"
/// are kept per disk, so with that switch on the choice is not used (D100).
pub(crate) fn volume_tables<'a>(
    all: &'a DiskTables,
    volume: Option<&str>,
    view: ViewChoice,
) -> &'a DiskTables {
    match volume.filter(|_| !view.cumulative) {
        Some(v) => all
            .volumes
            .iter()
            .find(|(name, _)| &**name == v)
            .map_or(all, |(_, rows)| rows),
        None => all,
    }
}

/// "Volume: All C: D:" above the tables of a disk that holds more than one volume (D100): their
/// processes and files, each on its own, though the disk is one.
fn volume_choice(ui: &mut Ui, lang: Lang, all: &DiskTables, st: &mut PanelState) {
    // a partition without a drive letter has no button, so it does not count (D141)
    if all.volumes.iter().filter(|(n, _)| n.ends_with(':')).count() < 2 {
        st.volume = None;
        return;
    }
    if st
        .volume
        .as_ref()
        .is_some_and(|v| !all.volumes.iter().any(|(n, _)| n == v))
    {
        st.volume = None;
    }
    let enabled = !st.view.cumulative;
    ui.horizontal_wrapped(|ui| {
        ui.label(secondary(ui, t(lang, Text::VolumeLabel)));
        let shown = ui.add_enabled_ui(enabled, |ui| {
            if ui
                .selectable_label(st.volume.is_none(), t(lang, Text::VolumeAll))
                .clicked()
            {
                st.volume = None;
            }
            for (name, _) in all.volumes.iter().filter(|(n, _)| n.ends_with(':')) {
                let on = st.volume.as_ref() == Some(name);
                if ui.selectable_label(on, &**name).clicked() {
                    st.volume = Some(Arc::clone(name));
                }
            }
        });
        shown
            .response
            .on_disabled_hover_text(t(lang, Text::VolumeCumulativeTip));
    });
}

/// One compact line under the summary: file-level against physical bytes (D67, D96). Hidden
/// while there is nothing to compare (no ETW, nothing measured yet). The full line
/// and the explanation are the tooltip (also shown while the line has the keyboard focus) and the
/// accessible name. A narrow panel wraps it between two values, and keeps the room that long
/// numbers would take, so the graph below does not move while the numbers change.
fn reconcile_line(ui: &mut Ui, lang: Lang, disk: &DiskInfo) {
    let Some(gap) = &disk.gap else {
        return;
    };
    let short = crate::i18n::reconcile_compact(lang, gap);
    let full = format!(
        "{}\n\n{}",
        crate::i18n::reconcile_summary(lang, gap),
        t(lang, Text::ReconTip)
    );
    let font = egui::TextStyle::Small.resolve(ui.style());
    let width = ui.available_width();
    let lines = |ui: &Ui, sample: bool| {
        pack_lines(
            &crate::i18n::reconcile_parts(lang, gap, sample),
            crate::i18n::RECON_SEP,
            width,
            |s| {
                ui.fonts(|f| {
                    f.layout_no_wrap(s.to_string(), font.clone(), Color32::WHITE)
                        .size()
                        .x
                })
            },
        )
    };
    let shown = lines(ui, false);
    let long = lines(ui, true);
    let reserved = ui.fonts(|f| f.layout(long, font.clone(), Color32::WHITE, width).size().y);
    let label = egui::Label::new(secondary(ui, shown).small())
        .wrap()
        .sense(egui::Sense::focusable_noninteractive());
    let r = ui.add(label);
    r.widget_info(|| {
        egui::WidgetInfo::labeled(egui::WidgetType::Label, true, format!("{short}\n{full}"))
    });
    if r.rect.height() < reserved {
        ui.add_space(reserved - r.rect.height());
    }
    crate::settings_ui::focus_ring(ui, &pal(ui), &r, r.rect, 3.0);
    if r.has_focus() {
        r.show_tooltip_text(&full);
    }
    r.on_hover_text(full);
}

/// `parts` joined with `sep` into lines no wider than `width` by `measure`, broken only between
/// two parts (a part wider than a line gets a line of its own and wraps there).
fn pack_lines(parts: &[String], sep: &str, width: f32, measure: impl Fn(&str) -> f32) -> String {
    let mut out = String::new();
    let mut line = String::new();
    for part in parts {
        if line.is_empty() {
            line.clone_from(part);
            continue;
        }
        let longer = format!("{line}{sep}{part}");
        if measure(&longer) <= width {
            line = longer;
        } else {
            out.push_str(&line);
            out.push('\n');
            line.clone_from(part);
        }
    }
    out.push_str(&line);
    out
}

/// What the header cells of the table being drawn need for their right-click menu (D133).
#[derive(Clone, Copy)]
struct HeaderMenu {
    table: Table,
    lang: Lang,
}

fn header_menu_id() -> egui::Id {
    egui::Id::new("header-menu")
}

/// The columns the menu lists, with their names.
fn column_menu_items(lang: Lang, table: Table) -> Vec<(Col, String)> {
    let mut v = Vec::new();
    if table == Table::Files {
        v.push((Col::Process, t(lang, Text::ColProcess).to_string()));
    }
    v.extend([
        (Col::Pid, "PID".to_string()),
        (Col::Read, t(lang, Text::ColRead).to_string()),
        (Col::Write, t(lang, Text::ColWrite).to_string()),
        (Col::Total, t(lang, Text::ColTotal).to_string()),
        (Col::Response, t(lang, Text::ColResponse).to_string()),
        (Col::Ops, "IOPS".to_string()),
    ]);
    v
}

/// The right-click menu of a column header: a check mark per column, and "Show all columns".
fn columns_menu(ui: &mut Ui, m: HeaderMenu) {
    let before = column_resize::hidden(ui.ctx(), m.table);
    let mut hid = before;
    ui.label(RichText::new(t(m.lang, Text::ColumnsMenu)).strong());
    for (col, label) in column_menu_items(m.lang, m.table) {
        let mut on = hid.shows(col);
        if ui.checkbox(&mut on, label).changed() {
            hid = hid.with(col, on);
        }
    }
    ui.separator();
    if ui
        .add_enabled(
            hid != Hidden::default(),
            egui::Button::new(t(m.lang, Text::ColumnsShowAll)),
        )
        .clicked()
    {
        hid = Hidden::default();
    }
    if hid != before {
        column_resize::set_hidden(ui.ctx(), m.table, hid);
    }
}

fn header_cell<C: Copy + PartialEq>(
    ui: &mut Ui,
    label: &str,
    col: C,
    sort: &mut Sort<C>,
    text_column: bool,
) {
    header_cell_tip(ui, label, col, sort, text_column, None);
}

fn header_cell_tip<C: Copy + PartialEq>(
    ui: &mut Ui,
    label: &str,
    col: C,
    sort: &mut Sort<C>,
    text_column: bool,
    tip: Option<&str>,
) {
    let arrow = if sort.col == col {
        if sort.desc {
            " ▼"
        } else {
            " ▲"
        }
    } else {
        ""
    };
    let button = egui::Button::new(RichText::new(format!("{label}{arrow}")).strong()).frame(false);
    let menu: Option<HeaderMenu> = ui.data(|d| d.get_temp(header_menu_id()));
    let show = |ui: &mut Ui| {
        let r = ui.add(button);
        let r = match tip {
            Some(tip) => r.on_hover_text(tip),
            None => r,
        };
        if let Some(m) = menu {
            r.context_menu(|ui| columns_menu(ui, m));
        }
        r.clicked()
    };
    let clicked = if text_column {
        show(ui)
    } else {
        ui.with_layout(right_aligned(), show).inner
    };
    if clicked {
        sort.click(col, text_column);
    }
}

/// Minimum width of the last Storage column (the button that opens a disk window).
const STORAGE_ACTION_MIN: f32 = 60.0;
/// Starting widths of the nine data columns (Disk .. Total). They fit the header and a typical
/// value (`465.7 GB`, `62.5 MB/s`) so the table needs no sideways scrolling in a ~860 px pane;
/// the Vietnamese "Mức hoạt động (%)" header needs the wide Active column.
pub(crate) fn storage_widths(lang: Lang) -> [f32; 9] {
    let active = match lang {
        Lang::Vi => 125.0,
        Lang::En => 76.0,
        _ => 88.0,
    };
    [72.0, 45.0, 72.0, 72.0, 52.0, 60.0, active, 66.0, 62.0]
}
/// Space egui puts between two table columns.
#[cfg(test)]
const STORAGE_COL_GAP: f32 = 8.0;
/// Pane width the Storage table must fit without sideways scrolling (Monitor layout, 1296 px).
#[cfg(test)]
const STORAGE_FIT_WIDTH: f32 = 860.0;

/// Sum of the nine widths, the button column and the gaps between all ten columns.
#[cfg(test)]
fn storage_min_width(lang: Lang) -> f32 {
    storage_widths(lang).iter().sum::<f32>() + STORAGE_BUTTON_FIT + STORAGE_COL_GAP * 10.0
}

/// Width the "Open in new window" button needs at most.
#[cfg(test)]
const STORAGE_BUTTON_FIT: f32 = 120.0;
const STORAGE_NUMERIC: [usize; 7] = [2, 3, 4, 5, 6, 7, 8];

fn right_aligned() -> egui::Layout {
    egui::Layout::right_to_left(egui::Align::Center)
}

/// Primary table text (names, paths, numbers): the brightest text colour of the theme.
fn primary(ui: &Ui, text: impl Into<String>) -> RichText {
    RichText::new(text.into()).color(ui.visuals().strong_text_color())
}

/// Guidance text that must stay readable but is not the main content (status bar, cues).
fn guidance_color(ui: &Ui) -> Color32 {
    pal(ui).muted
}

/// Height of a table row and of the header; two pixels more than egui's default for hit areas.
const ROW_H: f32 = 20.0;
const HEADER_H: f32 = 22.0;

/// A small button with a taller hit area than egui's `small_button`.
fn small_btn(ui: &mut Ui, text: &str) -> egui::Response {
    tall_btn(ui, text, ROW_H + 2.0)
}

/// A small button at least `height` points tall (the recovery buttons use 26).
pub(crate) fn tall_btn(ui: &mut Ui, text: &str, height: f32) -> egui::Response {
    ui.add(
        egui::Button::new(text)
            .small()
            .min_size(egui::vec2(0.0, height)),
    )
}

/// The "open in a new window" button: the full label when it fits, a short one (with the full
/// label as tooltip) when the space is narrow.
fn open_window_button(ui: &mut Ui, lang: Lang) -> bool {
    let full = t(lang, Text::OpenWindow);
    let font = egui::TextStyle::Button.resolve(ui.style());
    let text_w = ui.fonts(|f| {
        f.layout_no_wrap(full.to_string(), font, Color32::WHITE)
            .size()
            .x
    });
    let pad = ui.spacing().button_padding.x * 2.0 + 4.0;
    let shown = if needs_short_label(ui.available_width(), text_w, pad) {
        t(lang, Text::OpenWindowShort)
    } else {
        full
    };
    small_btn(ui, shown).on_hover_text(full).clicked()
}

/// A text cut in the MIDDLE to the width left in the cell, with the full text in the tooltip.
fn ellipsized(ui: &mut Ui, text: &str, hover: impl FnOnce() -> String, main: bool) {
    let font = egui::TextStyle::Body.resolve(ui.style());
    let avail = ui.available_width();
    let shown = fit_middle(text, avail, &|s: &str| {
        ui.fonts(|f| {
            f.layout_no_wrap(s.to_string(), font.clone(), Color32::WHITE)
                .size()
                .x
        })
    });
    let rich = if main {
        primary(ui, shown)
    } else {
        RichText::new(shown)
    };
    // not selectable: a selectable label takes the click, and the row under it would never be
    // selected (D60); the row menu and Ctrl+C copy instead
    ui.add(
        egui::Label::new(rich)
            .wrap_mode(egui::TextWrapMode::Extend)
            .selectable(false),
    )
    // laid out as `on_hover_text` does it, but the text is only built for the hovered cell
    .on_hover_ui(|ui| {
        ui.set_max_width(ui.spacing().tooltip_width);
        ui.add(egui::Label::new(hover()));
    });
}

/// A number in a table cell: right-aligned so digits line up for comparison.
fn num(ui: &mut Ui, text: String) {
    let rich = primary(ui, text);
    ui.with_layout(right_aligned(), |ui| {
        ui.add(egui::Label::new(rich).selectable(false))
    });
}

/// A number that is over an alert threshold (D134) gets the severity colour and its `!` mark.
fn num_busy(ui: &mut Ui, text: String, level: Option<diskwatch_core::report::Severity>) {
    match level {
        None => num(ui, text),
        Some(sev) => {
            let color = crate::findings::severity_text_color(ui, sev);
            num_colored(ui, color, crate::busy::with_mark(&text, level));
        }
    }
}

fn num_colored(ui: &mut Ui, color: Color32, text: String) {
    ui.with_layout(right_aligned(), |ui| ui.colored_label(color, text));
}

/// What a row's tooltip says: the full name, the process (if given) and the PID; Read and Write
/// when the column headers carry the units (D82); Total, response time and operations then too,
/// or when the table is too narrow to show every column.
#[allow(clippy::too_many_arguments)]
fn row_hover(
    lang: Lang,
    name: &str,
    process: Option<&str>,
    pid: u32,
    c: &diskwatch_core::Counters,
    w: Option<f64>,
    density: Density,
    units: ByteUnits,
) -> String {
    let mut s = name.to_string();
    if let Some(p) = process {
        s.push_str(&format!("\n{}: {p}", t(lang, Text::ColProcess)));
    }
    s.push_str(&format!("\nPID {}", pid_text(pid)));
    // numbers without a unit in the cells are given in full here
    if units != ByteUnits::Cell {
        s.push_str(&format!(
            "\n{} {}\n{} {}",
            t(lang, Text::ColRead),
            amount(c.read_bytes, w),
            t(lang, Text::ColWrite),
            amount(c.write_bytes, w)
        ));
    }
    if density != Density::Full || units != ByteUnits::Cell {
        s.push_str(&format!(
            "\n{} {}\n{} {}\n{} {}",
            t(lang, Text::ColTotal),
            amount(c.bytes(), w),
            t(lang, Text::ColResponse),
            latency_text(c),
            operations_header(lang, w),
            operations(c.ops(), w)
        ));
    }
    s
}

/// A one-line cue above a table that hides columns because the panel is narrow.
fn columns_cue(ui: &mut Ui, lang: Lang, density: Density) {
    if density != Density::Full {
        let text = RichText::new(format!("\u{2026} {}", t(lang, Text::ColumnsHidden)))
            .small()
            .color(guidance_color(ui));
        // one line, so that a narrow panel keeps its height for rows; a cut sentence shows
        // whole on hover
        ui.add(egui::Label::new(text).truncate());
    }
}

/// A subtle line above a table whose selected row is not in it (filtered out, hidden, or gone
/// for now): the selection is kept and shows again when the row returns.
fn not_in_view(ui: &mut Ui, lang: Lang) {
    ui.label(
        RichText::new(t(lang, Text::RowNotInView))
            .small()
            .color(guidance_color(ui)),
    );
}

/// The body height of a table: at most `height` (it shrinks to its rows) or, once the user
/// dragged a handle (`fixed`), exactly `height`, with room left under few rows.
fn fixed_body(tb: TableBuilder<'_>, height: f32, fixed: bool) -> TableBuilder<'_> {
    if fixed {
        tb.min_scrolled_height(height)
            .max_scroll_height(height)
            .auto_shrink([true, false])
    } else {
        tb.max_scroll_height(height)
    }
}

/// The width the columns of a table may use: its own vertical scroll bar stands beside them.
/// The room is kept with few rows too, so the columns do not move when the bar appears.
fn table_width(ui: &Ui) -> f32 {
    ui.available_width() - ui.spacing().scroll.allocated_width()
}

/// The PID and number columns of both tables, with their widths; `hid` takes out the ones the
/// user hid (D133).
fn number_columns(show_pid: bool, full: bool, hid: Hidden) -> Vec<(Col, f32)> {
    let mut shown = Vec::new();
    if show_pid && hid.shows(Col::Pid) {
        shown.push((Col::Pid, if full { 46.0 } else { 42.0 }));
    }
    for col in [Col::Read, Col::Write] {
        if hid.shows(col) {
            shown.push((col, if full { 80.0 } else { 76.0 }));
        }
    }
    if full {
        for (col, w) in [
            (Col::Total, 80.0),
            (Col::Response, RESP_W),
            (Col::Ops, 46.0),
        ] {
            if hid.shows(col) {
                shown.push((col, w));
            }
        }
    }
    shown
}

/// The room the hidden number columns give back to the name column: their widths and the gaps.
fn freed_width(show_pid: bool, full: bool, hid: Hidden) -> f32 {
    let all = number_columns(show_pid, full, Hidden::default());
    let now = number_columns(show_pid, full, hid);
    let sum = |v: &[(Col, f32)]| v.iter().map(|(_, w)| *w).sum::<f32>();
    let gone = u16::try_from(all.len().saturating_sub(now.len())).unwrap_or(0);
    sum(&all) - sum(&now) + GAP * f32::from(gone)
}

/// The cells under the Read, Write and, with room, Total, response time and operations columns.
fn counter_cells(
    row: &mut TableRow<'_, '_>,
    c: &diskwatch_core::Counters,
    [read, write, total]: &[ByteColumn; 3],
    (full, hid): (bool, Hidden),
    units: ByteUnits,
    w: Option<f64>,
) {
    if hid.shows(Col::Read) {
        row.col(|ui| {
            num(ui, read.cell(c.read_bytes));
        });
    }
    if hid.shows(Col::Write) {
        row.col(|ui| {
            num(ui, write.cell(c.write_bytes));
        });
    }
    if full {
        if hid.shows(Col::Total) {
            row.col(|ui| {
                num(ui, total.cell(c.bytes()));
            });
        }
        if hid.shows(Col::Response) {
            row.col(|ui| {
                num(ui, response_cell(c, units));
            });
        }
        if hid.shows(Col::Ops) {
            row.col(|ui| {
                num(ui, operations(c.ops(), w));
            });
        }
    }
}

/// Mark a drawn row that is the selected one, or related to it.
fn paint_row_link(
    link: Link,
    ctx: &egui::Context,
    layer: egui::LayerId,
    clip: egui::Rect,
    resp: &egui::Response,
) {
    if link == Link::Soft {
        paint_link(ctx, layer, clip, row_rect(resp));
    }
    if link == Link::Direct {
        paint_mark(ctx, layer, clip, row_rect(resp));
    }
}

#[allow(clippy::too_many_arguments)]
fn process_table(
    ui: &mut Ui,
    lang: Lang,
    rows: &[diskwatch_core::aggregate::ProcessRow],
    empty: &str,
    sort: &mut Sort<ProcCol>,
    w: Option<f64>,
    units: ByteUnits,
    height: f32,
    fixed: bool,
    rs: &mut RowState,
) {
    // Name + Read + Write always; PID, then Total + response + IOPS when there is room.
    let TableLayout { density, name_w } = table_layout(table_width(ui), PROC_FIXED);
    let full = density == Density::Full;
    let hid = column_resize::hidden(ui.ctx(), Table::Processes);
    let dense_pid = density != Density::Minimal;
    let show_pid = dense_pid && hid.shows(Col::Pid);
    let name_w = name_w + freed_width(dense_pid, full, hid);
    columns_cue(ui, lang, density);
    let bytes = byte_columns(units, w, rows.iter().map(|r| &r.counters));
    let [read, write, total] = &bytes;
    // The rows in view (what Up / Down step through) and where the selection stands (D60).
    rs.vis_procs = rows.iter().map(ProcId::of).collect();
    if matches!(&rs.sel, Some(Selection::Process(p)) if !rs.vis_procs.contains(p)) {
        not_in_view(ui, lang);
    }
    let scroll_to = match &rs.scroll_to {
        Some(Selection::Process(p)) => {
            let at = rows
                .iter()
                .position(|r| r.pid == p.pid && *r.process == *p.image);
            rs.scroll_to = None;
            at
        }
        _ => None,
    };
    let (ctx, layer) = (ui.ctx().clone(), ui.layer_id());
    ui.push_id("proc-table", |ui| {
        let shown = number_columns(dense_pid, full, hid);
        let cols = Columns::new(ui, Table::Processes, shown, name_w);
        let mut tb = TableBuilder::new(ui)
            .striped(true)
            .resizable(false)
            .sense(egui::Sense::click());
        if let Some(i) = scroll_to {
            tb = tb.scroll_to_row(i, Some(egui::Align::Center));
        }
        tb = fixed_body(tb, height, fixed).column(Column::exact(cols.name_w).clip(true));
        for w in cols.widths() {
            tb = tb.column(Column::exact(*w).clip(true));
        }
        ctx.data_mut(|d| {
            d.insert_temp(
                header_menu_id(),
                HeaderMenu {
                    table: Table::Processes,
                    lang,
                },
            );
        });
        tb.header(header_height(units), |mut h| {
            h.col(|ui| header_cell(ui, t(lang, Text::ColName), ProcCol::Image, sort, true));
            if show_pid {
                h.col(|ui| header_cell(ui, "PID", ProcCol::Pid, sort, false));
            }
            if hid.shows(Col::Read) {
                h.col(|ui| {
                    header_cell(
                        ui,
                        &read.header(t(lang, Text::ColRead)),
                        ProcCol::Read,
                        sort,
                        false,
                    )
                });
            }
            if hid.shows(Col::Write) {
                h.col(|ui| {
                    header_cell(
                        ui,
                        &write.header(t(lang, Text::ColWrite)),
                        ProcCol::Write,
                        sort,
                        false,
                    )
                });
            }
            if full && hid.shows(Col::Total) {
                h.col(|ui| {
                    header_cell(
                        ui,
                        &total.header(t(lang, Text::ColTotal)),
                        ProcCol::Total,
                        sort,
                        false,
                    )
                });
            }
            if full && hid.shows(Col::Response) {
                h.col(|ui| {
                    header_cell_tip(
                        ui,
                        &response_header(lang, units),
                        ProcCol::Response,
                        sort,
                        false,
                        Some(t(lang, Text::TipResponse)),
                    )
                });
            }
            if full && hid.shows(Col::Ops) {
                h.col(|ui| header_cell(ui, operations_header(lang, w), ProcCol::Iops, sort, false));
            }
        })
        .body(|mut body| {
            let clip = body.ui_mut().clip_rect();
            body.rows(ROW_H, rows.len(), |mut row| {
                let r = &rows[row.index()];
                let link = process_link(rs.sel.as_ref(), r.pid, &r.process);
                row.set_selected(link == Link::Direct);
                row.col(|ui| {
                    let hover = || {
                        row_hover(
                            lang,
                            &r.process,
                            None,
                            r.pid,
                            &r.counters,
                            w,
                            density,
                            units,
                        )
                    };
                    // ids follow the process, not the place in the sorted list
                    ui.push_id(("proc-row", r.pid, &*r.process), |ui| {
                        ellipsized(ui, &r.process, hover, true);
                    });
                });
                if show_pid {
                    row.col(|ui| {
                        num(ui, pid_text(r.pid));
                    });
                }
                counter_cells(&mut row, &r.counters, &bytes, (full, hid), units, w);
                let resp = row.response();
                paint_row_link(link, &ctx, layer, clip, &resp);
                row_clicks(&resp, rs, link == Link::Direct, |menu| {
                    let (row_text, table_text) = if menu {
                        (process_row_tsv(r), process_table_tsv(rows))
                    } else {
                        Default::default()
                    };
                    (MenuTarget::Process(ProcId::of(r)), row_text, table_text)
                });
            });
        });
        ctx.data_mut(|d| d.remove::<HeaderMenu>(header_menu_id()));
        cols.borders(ui, ui.min_rect().bottom());
        if rows.is_empty() && !empty.is_empty() {
            ui.label(secondary(ui, empty));
        }
    });
}

#[allow(clippy::too_many_arguments)]
fn file_table(
    ui: &mut Ui,
    lang: Lang,
    rows: &[diskwatch_core::aggregate::FileRow],
    empty: &str,
    sort: &mut Sort<FileCol>,
    w: Option<f64>,
    units: ByteUnits,
    height: f32,
    fixed: bool,
    rs: &mut RowState,
) {
    // Path + Read + Write always; the process and PID, then Total + response + IOPS, with room.
    let TableLayout {
        density,
        name_w: path_w,
    } = table_layout(table_width(ui), FILE_FIXED);
    let full = density == Density::Full;
    let hid = column_resize::hidden(ui.ctx(), Table::Files);
    let dense = density != Density::Minimal;
    let show_pid = dense && hid.shows(Col::Pid);
    let show_proc = dense && hid.shows(Col::Process);
    let proc_w = if full { 100.0_f32 } else { 84.0 };
    let proc_back = if dense && !show_proc {
        proc_w + GAP
    } else {
        0.0
    };
    let path_w = path_w + freed_width(dense, full, hid) + proc_back;
    columns_cue(ui, lang, density);
    let bytes = byte_columns(units, w, rows.iter().map(|r| &r.counters));
    let [read, write, total] = &bytes;
    rs.vis_files = rows.iter().map(FileId::of).collect();
    if matches!(&rs.sel, Some(Selection::File(f)) if !rs.vis_files.contains(f)) {
        not_in_view(ui, lang);
    }
    let scroll_to = match &rs.scroll_to {
        Some(Selection::File(f)) => {
            let at = rows
                .iter()
                .position(|r| r.pid == f.pid && *r.path == *f.path);
            rs.scroll_to = None;
            at
        }
        _ => None,
    };
    let (ctx, layer) = (ui.ctx().clone(), ui.layer_id());
    ui.push_id("file-table", |ui| {
        let mut shown = Vec::new();
        if show_proc {
            shown.push((Col::Process, proc_w));
        }
        shown.extend(number_columns(dense, full, hid));
        let cols = Columns::new(ui, Table::Files, shown, path_w);
        let mut tb = TableBuilder::new(ui)
            .striped(true)
            .resizable(false)
            .sense(egui::Sense::click());
        if let Some(i) = scroll_to {
            tb = tb.scroll_to_row(i, Some(egui::Align::Center));
        }
        tb = fixed_body(tb, height, fixed).column(Column::exact(cols.name_w).clip(true));
        for w in cols.widths() {
            tb = tb.column(Column::exact(*w).clip(true));
        }
        ctx.data_mut(|d| {
            d.insert_temp(
                header_menu_id(),
                HeaderMenu {
                    table: Table::Files,
                    lang,
                },
            );
        });
        tb.header(header_height(units), |mut h| {
            h.col(|ui| header_cell(ui, t(lang, Text::ColFile), FileCol::File, sort, true));
            if show_proc {
                h.col(|ui| {
                    header_cell(ui, t(lang, Text::ColProcess), FileCol::Process, sort, true)
                });
            }
            if show_pid {
                h.col(|ui| header_cell(ui, "PID", FileCol::Pid, sort, false));
            }
            if hid.shows(Col::Read) {
                h.col(|ui| {
                    header_cell(
                        ui,
                        &read.header(t(lang, Text::ColRead)),
                        FileCol::Read,
                        sort,
                        false,
                    )
                });
            }
            if hid.shows(Col::Write) {
                h.col(|ui| {
                    header_cell(
                        ui,
                        &write.header(t(lang, Text::ColWrite)),
                        FileCol::Write,
                        sort,
                        false,
                    )
                });
            }
            if full && hid.shows(Col::Total) {
                h.col(|ui| {
                    header_cell(
                        ui,
                        &total.header(t(lang, Text::ColTotal)),
                        FileCol::Total,
                        sort,
                        false,
                    )
                });
            }
            if full && hid.shows(Col::Response) {
                h.col(|ui| {
                    header_cell_tip(
                        ui,
                        &response_header(lang, units),
                        FileCol::Response,
                        sort,
                        false,
                        Some(t(lang, Text::TipResponse)),
                    )
                });
            }
            if full && hid.shows(Col::Ops) {
                h.col(|ui| header_cell(ui, operations_header(lang, w), FileCol::Iops, sort, false));
            }
        })
        .body(|mut body| {
            let clip = body.ui_mut().clip_rect();
            body.rows(ROW_H, rows.len(), |mut row| {
                let r = &rows[row.index()];
                let link = file_link(rs.sel.as_ref(), &r.path, r.pid, &r.process);
                row.set_selected(link == Link::Direct);
                row.col(|ui| {
                    let hover = || {
                        row_hover(
                            lang,
                            &r.path,
                            Some(&r.process),
                            r.pid,
                            &r.counters,
                            w,
                            density,
                            units,
                        )
                    };
                    // ids follow the file and its process, not the place in the sorted list
                    ui.push_id(("file-row", &*r.path, r.pid), |ui| {
                        ellipsized(ui, &r.path, hover, true);
                    });
                });
                if show_proc {
                    row.col(|ui| {
                        let hover = || format!("{} (PID {})", r.process, pid_text(r.pid));
                        ellipsized(ui, &r.process, hover, false);
                    });
                }
                if show_pid {
                    row.col(|ui| {
                        num(ui, pid_text(r.pid));
                    });
                }
                counter_cells(&mut row, &r.counters, &bytes, (full, hid), units, w);
                let resp = row.response();
                paint_row_link(link, &ctx, layer, clip, &resp);
                row_clicks(&resp, rs, link == Link::Direct, |menu| {
                    let (row_text, table_text) = if menu {
                        (file_row_tsv(r), file_table_tsv(rows))
                    } else {
                        Default::default()
                    };
                    let target = MenuTarget::File {
                        file: FileId::of(r),
                        process: r.process.to_string(),
                    };
                    (target, row_text, table_text)
                });
            });
        });
        ctx.data_mut(|d| d.remove::<HeaderMenu>(header_menu_id()));
        cols.borders(ui, ui.min_rect().bottom());
        if rows.is_empty() && !empty.is_empty() {
            ui.label(secondary(ui, empty));
        }
    });
}

/// How often the shown data is read again. Below the 500 ms idle repaint, which egui asks for
/// slightly early.
const SNAPSHOT_MS: u64 = 450;

/// What a snapshot depends on: window, level, paused, and where the data comes from.
type SnapshotKey = (u64, Level, bool, EtwState);

/// Whether to ask the source again: something `changed`, the last one (taken at `last`) is old,
/// or the clock went back.
fn snapshot_due(last: Option<u64>, now: u64, changed: bool) -> bool {
    changed || last.is_none_or(|at| now < at || now.saturating_sub(at) >= SNAPSHOT_MS)
}

/// The user's Hide, Ignore and Undo on the alert list of a frozen display. `out` keeps what was
/// taken out (`true`: by an ignore) so that the matching Undo can put it back.
fn apply_to_frozen(alerts: &mut Vec<Alert>, out: &mut Vec<(bool, Alert)>, actions: &[AlertAction]) {
    for action in actions {
        match action {
            AlertAction::Dismiss(key) => {
                let (gone, kept): (Vec<_>, Vec<_>) = std::mem::take(alerts)
                    .into_iter()
                    .partition(|a| a.key == *key);
                *alerts = kept;
                out.extend(gone.into_iter().map(|a| (false, a)));
            }
            AlertAction::Ignore(image) => {
                let (gone, kept): (Vec<_>, Vec<_>) = std::mem::take(alerts)
                    .into_iter()
                    .partition(|a| a.process.eq_ignore_ascii_case(image));
                *alerts = kept;
                out.extend(gone.into_iter().map(|a| (true, a)));
            }
            AlertAction::Undismiss(key) => {
                let (back, rest): (Vec<_>, Vec<_>) = std::mem::take(out)
                    .into_iter()
                    .partition(|(ignored, a)| !ignored && a.key == *key);
                *out = rest;
                alerts.extend(back.into_iter().map(|(_, a)| a));
            }
            AlertAction::Unignore(image) => {
                let (back, rest): (Vec<_>, Vec<_>) = std::mem::take(out)
                    .into_iter()
                    .partition(|(ignored, a)| *ignored && a.process.eq_ignore_ascii_case(image));
                *out = rest;
                alerts.extend(back.into_iter().map(|(_, a)| a));
            }
            AlertAction::ShowDetails | AlertAction::ShowOnDisk { .. } => {}
        }
    }
}

/// The disk an alert names for a panel: a drive letter panel belongs to its disk.
fn alert_disk(panel: u32) -> u32 {
    volume_tabs::parts(panel).map_or(panel, |(disk, _)| disk)
}

/// The panel numbers that have a graph on the dock or in a window of their own.
fn open_graphs(dock: &DockState<Pane>, detached: &[u32]) -> Vec<u32> {
    dock.iter_all_tabs()
        .filter_map(|(_, pane)| match pane {
            Pane::Disk(d) | Pane::Graph(d) => Some(*d),
            _ => None,
        })
        .chain(detached.iter().copied())
        .collect()
}

/// The whole disks whose drive letters have panels of their own and of which no graph is open.
fn unshown_disks(volumes: &[DiskInfo], open: &[u32]) -> Vec<u32> {
    volumes
        .iter()
        .filter_map(|v| volume_tabs::parts(v.disk).map(|(disk, _)| disk))
        .filter(|disk| !open.contains(disk))
        .collect()
}

/// For a graph scale shared by every disk: the highest rate the OTHER panels' graphs show (disks
/// and drive letters, without the `unshown` whole disks), each over its own time range. 0 when
/// each disk has its own scale.
fn peer_peak(
    disks: &[DiskInfo],
    volumes: &[DiskInfo],
    unshown: &[u32],
    panels: &HashMap<u32, PanelState>,
    disk: u32,
    same_scale: bool,
) -> f64 {
    if !same_scale {
        return 0.0;
    }
    disks
        .iter()
        .chain(volumes)
        .filter(|d| d.disk != disk && !unshown.contains(&d.disk))
        .map(|d| {
            let span = panels.get(&d.disk).map(|p| p.view.span).unwrap_or_default();
            visible_peak(d, span)
        })
        .fold(0.0, f64::max)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn hidden_columns_leave_the_number_columns_and_give_their_room_back() {
        let hid = Hidden::default()
            .with(Col::Read, false)
            .with(Col::Ops, false);
        let all = number_columns(true, true, Hidden::default());
        let now = number_columns(true, true, hid);
        assert_eq!(all.len(), 6);
        let cols: Vec<Col> = now.iter().map(|(c, _)| *c).collect();
        assert_eq!(
            cols,
            [Col::Pid, Col::Write, Col::Total, Col::Response],
            "Read and IOPS are gone, the rest keeps its order"
        );
        // Read (80) and IOPS (46), and the gap of each
        assert_eq!(freed_width(true, true, hid), 80.0 + 46.0 + 2.0 * GAP);
        assert_eq!(freed_width(true, true, Hidden::default()), 0.0);
        // a column that the narrow density already dropped frees nothing
        let hid_total = Hidden::default().with(Col::Total, false);
        assert_eq!(freed_width(true, false, hid_total), 0.0);
    }

    #[test]
    fn the_running_helper_tip_adds_what_arrived_late() {
        let warning = t(Lang::En, Text::HelperWarning);
        assert_eq!(helper_running_tip(Lang::En, 0), warning);
        let tip = helper_running_tip(Lang::En, 12);
        assert!(tip.starts_with(warning), "{tip}");
        assert!(
            tip.contains(
                "
12 operations"
            ),
            "{tip}"
        );
    }

    /// A snapshot with one disk whose average queue is `queue`.
    fn snap_with_queue(queue: f64) -> Snapshot {
        let mut snap = placeholder_snapshot();
        snap.disks.push(DiskInfo {
            gap: None,
            volumes: Vec::new(),
            disk: 0,
            label: "C:".into(),
            read_bps: 1.0,
            write_bps: 1.0,
            queue,
            latency_ms: 1.0,
            active_percent: Some(5.0),
            space: Some((1 << 30, 1 << 31)),
            older: Vec::new(),
            history: Vec::new(),
        });
        snap
    }

    #[test]
    fn findings_use_the_thresholds_of_the_chosen_profile() {
        use diskwatch_core::profile::Profile;
        use diskwatch_core::report::Severity;
        let snap = snap_with_queue(7.0);
        let standard = findings_for(&snap, 5, &Profile::Standard.thresholds());
        assert!(
            standard
                .iter()
                .any(|f| f.severity == Severity::Warning && f.title.contains("queue")),
            "{standard:?}"
        );
        let nvme = findings_for(&snap, 5, &Profile::Nvme.thresholds());
        assert!(!nvme.iter().any(|f| f.title.contains("queue")), "{nvme:?}");
        // and the unchanged default path is exactly the Standard profile
        assert_eq!(
            standard,
            analyze_with(&build_report(&snap, 5), &Thresholds::default())
        );
    }

    #[test]
    fn a_queue_above_the_nvme_levels_still_warns_on_nvme() {
        use diskwatch_core::profile::Profile;
        let snap = snap_with_queue(9.0);
        let nvme = findings_for(&snap, 5, &Profile::Nvme.thresholds());
        assert!(nvme.iter().any(|f| f.title.contains("queue")), "{nvme:?}");
    }

    fn panes(kind: Preset, disks: &[u32]) -> Vec<Pane> {
        preset(kind, disks)
            .iter_all_tabs()
            .map(|(_, p)| *p)
            .collect()
    }

    /// All text the Storage table draws in its settled frame, for `lang`.
    fn storage_texts(
        lang: Lang,
        disks: &[DiskInfo],
        counted: &diskwatch_core::KindTally,
    ) -> Vec<String> {
        use egui::{RawInput, Rect, Shape};
        fn texts(s: &Shape, out: &mut Vec<String>) {
            match s {
                Shape::Text(t) => out.push(t.galley.text().to_string()),
                Shape::Vec(v) => v.iter().for_each(|x| texts(x, out)),
                _ => {}
            }
        }
        let ctx = egui::Context::default();
        let mut all = Vec::new();
        for i in 0..4 {
            let input = RawInput {
                screen_rect: Some(Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::Vec2::new(900.0, 500.0),
                )),
                time: Some(0.1 * f64::from(i + 1)),
                ..Default::default()
            };
            let out = ctx.run(input, |c| {
                egui::CentralPanel::default().show(c, |ui| {
                    scrolled(ui, "storage", |ui| {
                        storage_table(ui, lang, disks, &[], counted, &mut None)
                    })
                });
            });
            all.clear();
            out.shapes.iter().for_each(|c| texts(&c.shape, &mut all));
        }
        all
    }

    fn disk_with(n: u32, volumes: Vec<crate::volumes::VolumeInfo>) -> DiskInfo {
        DiskInfo {
            gap: None,
            volumes,
            disk: n,
            label: "X:".into(),
            read_bps: 1.0,
            write_bps: 1.0,
            queue: 0.1,
            latency_ms: 1.0,
            active_percent: Some(5.0),
            space: Some((1 << 30, 1 << 31)),
            older: Vec::new(),
            history: Vec::new(),
        }
    }

    fn vinfo(
        letter: &str,
        kind: diskwatch_core::VolumeKind,
        spans: u32,
    ) -> crate::volumes::VolumeInfo {
        crate::volumes::VolumeInfo {
            graph: Default::default(),
            letter: letter.into(),
            read_bps: 0.0,
            write_bps: 0.0,
            queue: None,
            latency_ms: None,
            space: None,
            note: diskwatch_core::VolumeNote { kind, spans },
        }
    }

    #[test]
    fn storage_table_shows_kind_tags_and_one_notice_only_when_something_is_not_attributable() {
        use diskwatch_core::{KindTally, VolumeKind};
        let disks = vec![
            // one volume that is plain local: no tag, nothing to say
            disk_with(0, vec![vinfo("C:", VolumeKind::Local, 1)]),
            // one removable volume: the disk row carries the tag
            disk_with(1, vec![vinfo("E:", VolumeKind::Removable, 1)]),
            // several volumes: each volume row carries its own tag, the disk row none
            disk_with(
                2,
                vec![
                    vinfo("F:", VolumeKind::Local, 3),
                    vinfo("G:", VolumeKind::Virtual, 1),
                    vinfo("H:", VolumeKind::Unknown, 1),
                    vinfo("I:", VolumeKind::Unknown, 0),
                ],
            ),
        ];
        let mut counted = KindTally::default();
        counted.add(VolumeKind::Network, 3072);
        counted.add(VolumeKind::Virtual, 0);
        let texts = storage_texts(Lang::En, &disks, &counted);
        let has = |needle: &str| texts.iter().any(|t| t == needle);
        assert!(has("[removable]"), "{texts:?}");
        assert!(has("  F:  [local, spans 3 disks]"), "{texts:?}");
        assert!(has("  G:  [virtual]"), "{texts:?}");
        assert!(has("  H:  [unknown]"), "{texts:?}");
        // nothing known about a letter: no tag rather than a guess
        assert!(has("  I:"), "{texts:?}");
        assert!(!texts.iter().any(|t| t == "[local]"), "{texts:?}");
        let notice = crate::volumes::not_attributable_notice(Lang::En, &counted).unwrap();
        assert_eq!(
            texts.iter().filter(|t| **t == notice).count(),
            1,
            "{texts:?}"
        );
        // nothing counted: no notice at all
        let quiet = storage_texts(Lang::En, &disks, &KindTally::default());
        assert!(
            !quiet
                .iter()
                .any(|t| t.contains("not counted in any physical")),
            "{quiet:?}"
        );
        // the notice is translated
        let vi = storage_texts(Lang::Vi, &disks, &counted);
        let vi_notice = crate::volumes::not_attributable_notice(Lang::Vi, &counted).unwrap();
        assert!(vi.contains(&vi_notice), "{vi:?}");
        assert_ne!(vi_notice, notice);
    }

    /// The tag of a volume row is wider than the starting width of its column: the column must
    /// grow for every row, or only the volume rows are pushed to the right of their headers.
    #[test]
    fn storage_volume_rows_stay_in_the_columns_of_the_disk_row() {
        use egui::{RawInput, Rect, Shape};
        fn right_edges(s: &Shape, out: &mut Vec<(String, f32)>) {
            match s {
                Shape::Text(t) => {
                    out.push((t.galley.text().to_string(), t.pos.x + t.galley.rect.max.x));
                }
                Shape::Vec(v) => v.iter().for_each(|x| right_edges(x, out)),
                _ => {}
            }
        }
        use diskwatch_core::VolumeKind;
        for lang in [Lang::En, Lang::Vi, Lang::Zh, Lang::Ja] {
            let volume = |letter: &str| {
                let mut v = vinfo(letter, VolumeKind::Local, 3);
                v.space = Some((5 << 30, 7 << 30));
                v.queue = Some(0.25);
                v.latency_ms = Some(3.5);
                v
            };
            let disks = vec![disk_with(0, vec![volume("C:"), volume("D:")])];
            let ctx = egui::Context::default();
            let mut drawn = Vec::new();
            for i in 0..4 {
                let input = RawInput {
                    screen_rect: Some(Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::Vec2::new(1300.0, 400.0),
                    )),
                    time: Some(0.1 * f64::from(i + 1)),
                    ..Default::default()
                };
                let out = ctx.run(input, |c| {
                    egui::CentralPanel::default().show(c, |ui| {
                        scrolled(ui, "storage", |ui| {
                            storage_table(
                                ui,
                                lang,
                                &disks,
                                &[],
                                &diskwatch_core::KindTally::default(),
                                &mut None,
                            )
                        })
                    });
                });
                drawn.clear();
                out.shapes
                    .iter()
                    .for_each(|c| right_edges(&c.shape, &mut drawn));
            }
            let edge = |text: &str| {
                drawn
                    .iter()
                    .find(|(t, _)| t == text)
                    .unwrap_or_else(|| panic!("{lang:?}: {text} not drawn: {drawn:?}"))
                    .1
            };
            // queue and total space: the disk row against the first volume row
            for (disk, volume) in [
                ("0.10".to_string(), "0.25".to_string()),
                ("1.0 ms".to_string(), "3.5 ms".to_string()),
                (space_text(Some(1 << 31)), space_text(Some(7 << 30))),
            ] {
                let (a, b) = (edge(&disk), edge(&volume));
                assert!(
                    (a - b).abs() < 1.0,
                    "{lang:?}: {disk} at {a}, {volume} at {b}"
                );
            }
        }
    }

    #[test]
    fn small_text_stays_readable() {
        let ctx = egui::Context::default();
        install_fonts(&ctx);
        for theme in [egui::Theme::Dark, egui::Theme::Light] {
            let size = ctx.style_of(theme).text_styles[&egui::TextStyle::Small].size;
            assert!(size >= 11.0, "{theme:?}: {size}");
        }
    }

    #[test]
    fn storage_rows_stay_one_line_tall_in_a_narrow_pane() {
        use egui::{RawInput, Rect, Shape};
        fn disk_rows(s: &Shape, out: &mut Vec<(String, f32)>) {
            match s {
                Shape::Text(t) => out.push((t.galley.text().to_string(), t.pos.y)),
                Shape::Vec(v) => v.iter().for_each(|x| disk_rows(x, out)),
                _ => {}
            }
        }
        let disks: Vec<DiskInfo> = (0..3)
            .map(|n| DiskInfo {
                gap: None,
                volumes: Vec::new(),
                disk: n,
                label: "C:".into(),
                read_bps: 1.0,
                write_bps: 1.0,
                queue: 0.1,
                latency_ms: 1.0,
                active_percent: Some(5.0),
                space: Some((1 << 30, 1 << 31)),
                older: Vec::new(),
                history: Vec::new(),
            })
            .collect();
        let ctx = egui::Context::default();
        let mut rows = Vec::new();
        for i in 0..4 {
            let input = RawInput {
                screen_rect: Some(Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::Vec2::new(500.0, 400.0),
                )),
                time: Some(0.1 * f64::from(i + 1)),
                ..Default::default()
            };
            let out = ctx.run(input, |c| {
                egui::CentralPanel::default().show(c, |ui| {
                    scrolled(ui, "storage", |ui| {
                        storage_table(
                            ui,
                            Lang::En,
                            &disks,
                            &[],
                            &diskwatch_core::KindTally::default(),
                            &mut None,
                        )
                    })
                });
            });
            rows.clear();
            out.shapes
                .iter()
                .for_each(|c| disk_rows(&c.shape, &mut rows));
        }
        let y = |name: &str| {
            rows.iter()
                .find(|(t, _)| t == name)
                .unwrap_or_else(|| panic!("{name} not drawn: {rows:?}"))
                .1
        };
        let (first, last) = (
            y(&disk_title(Lang::En, 0, "")),
            y(&disk_title(Lang::En, 2, "")),
        );
        assert!(
            last - first < 2.0 * (ROW_H + 10.0),
            "rows far apart: {first} .. {last}"
        );
    }

    #[test]
    fn side_by_side_has_one_column_per_disk_and_a_storage_table() {
        let p = panes(Preset::SideBySide, &[0, 1, 2]);
        assert_eq!(p.len(), 5);
        assert!(p.contains(&Pane::Storage));
        assert!(p.contains(&Pane::Findings));
        for d in 0..3 {
            assert_eq!(p.iter().filter(|x| **x == Pane::Disk(d)).count(), 1);
        }
    }

    #[test]
    fn tabs_preset_groups_all_disks_in_one_node() {
        let state = preset(Preset::Tabs, &[0, 1, 2]);
        let p: Vec<Pane> = state.iter_all_tabs().map(|(_, p)| *p).collect();
        assert_eq!(p.len(), 5);
        let disk_nodes: HashSet<_> = state
            .iter_all_tabs()
            .filter(|(_, p)| matches!(p, Pane::Disk(_)))
            .map(|((s, n), _)| (s, n))
            .collect();
        assert_eq!(disk_nodes.len(), 1, "disk tabs must share one group");
    }

    #[test]
    fn monitor_preset_has_tables_left_and_a_graph_per_disk() {
        let p = panes(Preset::Monitor, &[0, 1]);
        assert_eq!(p.len(), 6);
        for want in [
            Pane::Storage,
            Pane::Findings,
            Pane::Processes(0),
            Pane::Files(0),
            Pane::Graph(0),
            Pane::Graph(1),
        ] {
            assert!(p.contains(&want), "missing {want:?}");
        }
    }

    #[test]
    fn presets_survive_zero_one_and_many_disks() {
        for kind in [Preset::Tabs, Preset::SideBySide, Preset::Monitor] {
            assert_eq!(panes(kind, &[]), vec![Pane::Storage, Pane::Findings]);
            assert!(panes(kind, &[7]).contains(&Pane::Storage));
            assert!(panes(kind, &[7]).contains(&Pane::Findings));
            assert!(
                !panes(kind, &[7]).contains(&Pane::Ai),
                "AI is never a preset pane"
            );
            let ids: Vec<u32> = (0..12).collect();
            let all = panes(kind, &ids);
            for d in &ids {
                let has_disk_view = all.iter().any(
                    |p| matches!(*p, Pane::Disk(x) | Pane::Graph(x) | Pane::Files(x) if x == *d),
                );
                assert!(has_disk_view, "{kind:?}: disk {d} has no panel");
            }
        }
    }

    #[test]
    fn findings_is_the_second_tab_next_to_storage_in_every_preset() {
        for kind in [Preset::Tabs, Preset::SideBySide, Preset::Monitor] {
            for disks in [&[][..], &[0][..], &[0, 1, 2][..]] {
                let state = preset(kind, disks);
                let node_of = |pane: Pane| {
                    state
                        .iter_all_tabs()
                        .find(|(_, p)| **p == pane)
                        .map(|((s, n), _)| (s, n))
                };
                assert_eq!(node_of(Pane::Storage), node_of(Pane::Findings));
                assert!(node_of(Pane::Findings).is_some());
                let group: Vec<Pane> = state
                    .iter_all_tabs()
                    .filter(|((s, n), _)| Some((*s, *n)) == node_of(Pane::Storage))
                    .map(|(_, p)| *p)
                    .collect();
                assert_eq!(group, vec![Pane::Storage, Pane::Findings], "{kind:?}");
            }
        }
    }

    #[test]
    fn bridge_pane_is_titled_in_the_plus_menu_and_never_a_preset() {
        assert_eq!(global_pane_text(Pane::Bridge), Some(Text::PaneBridge));
        assert!(ADD_MENU.contains(&(Text::PaneBridge, Pane::Bridge)));
        assert_eq!(
            ADD_MENU.iter().filter(|(_, p)| *p == Pane::Bridge).count(),
            1
        );
        assert_eq!(global_pane_text(Pane::Disk(0)), None);
        assert!(is_single_instance(Pane::Bridge));
        assert!(!is_single_instance(Pane::Disk(0)));
        for lang in [Lang::En, Lang::Vi, Lang::Zh, Lang::Ja] {
            assert!(!t(lang, Text::PaneBridge).is_empty());
        }
        for kind in [Preset::Tabs, Preset::SideBySide, Preset::Monitor] {
            for disks in [&[][..], &[7], &[0, 1, 2]] {
                assert!(
                    !panes(kind, disks).contains(&Pane::Bridge),
                    "the bridge is never a preset pane ({kind:?})"
                );
            }
        }
    }

    #[test]
    fn a_splitter_may_shrink_a_panel_to_a_tab_bar_and_a_row() {
        let style = dock_style(&egui::Style::default());
        assert_eq!(style.separator.extra, MIN_PANE_EXTENT);
        // egui_dock's default of 175 is what kept the Storage panel too tall
        const { assert!(MIN_PANE_EXTENT < 100.0) };
    }

    #[test]
    fn bridge_pane_has_its_own_id_and_opens_once() {
        let id = |p: Pane| egui::Id::new(("pane", p));
        for other in [Pane::Storage, Pane::Findings, Pane::Ai, Pane::Disk(0)] {
            assert_ne!(id(Pane::Bridge), id(other));
        }
        let mut dock = DockState::new(vec![Pane::Storage]);
        focus_or_add(&mut dock, Pane::Bridge);
        focus_or_add(&mut dock, Pane::Bridge);
        let n = dock
            .iter_all_tabs()
            .filter(|(_, p)| **p == Pane::Bridge)
            .count();
        assert_eq!(n, 1);
    }

    #[test]
    fn bridge_button_shows_a_dot_only_while_running() {
        assert_eq!(bridge_button_label(false, "AI bridge"), "AI bridge");
        assert_eq!(bridge_button_label(true, "AI bridge"), "\u{25cf} AI bridge");
    }

    #[test]
    fn set_tab_share_grows_the_findings_group_and_gives_the_old_share_back() {
        for kind in [Preset::SideBySide, Preset::Tabs, Preset::Monitor] {
            let mut dock = preset(kind, &[0, 1]);
            let old = set_tab_share(&mut dock, &Pane::Findings, 0.75).expect("split");
            assert!(old < 0.5, "{kind:?}: starts small ({old})");
            let now = set_tab_share(&mut dock, &Pane::Findings, old).expect("split");
            assert!((now - 0.75).abs() < 1e-6, "{kind:?}: {now}");
            let back = set_tab_share(&mut dock, &Pane::Findings, 0.5).expect("split");
            assert!((back - old).abs() < 1e-6, "{kind:?}: restored");
        }
        // a pane that is not there, or a lone group, has no share to change
        let mut lone = DockState::new(vec![Pane::Storage, Pane::Findings]);
        assert_eq!(set_tab_share(&mut lone, &Pane::Findings, 0.75), None);
        assert_eq!(set_tab_share(&mut lone, &Pane::Ai, 0.75), None);
    }

    #[test]
    fn show_on_disk_filters_the_disk_and_focuses_its_panel() {
        let mut dock = preset(Preset::Tabs, &[0, 1]);
        let mut panels: HashMap<u32, PanelState> = HashMap::new();
        panels.entry(0).or_default().filter = "old".into();
        let shown = show_on_disk(&mut dock, &mut panels, &[], 1, "svchost.exe");
        assert_eq!(shown, Some(Pane::Disk(1)));
        assert_eq!(panels[&1].filter, "svchost.exe");
        assert_eq!(panels[&0].filter, "old", "another disk is left alone");
        assert_eq!(
            dock.find_active_focused().map(|(_, p)| *p),
            Some(Pane::Disk(1))
        );
        // asking again never opens a second tab
        show_on_disk(&mut dock, &mut panels, &[], 1, "other.exe");
        assert_eq!(panels[&1].filter, "other.exe");
        let n = dock
            .iter_all_tabs()
            .filter(|(_, p)| **p == Pane::Disk(1))
            .count();
        assert_eq!(n, 1);
    }

    #[test]
    fn show_on_disk_quotes_a_name_that_would_read_as_filter_syntax() {
        let mut dock = preset(Preset::Tabs, &[0]);
        let mut panels: HashMap<u32, PanelState> = HashMap::new();
        for (name, text) in [
            ("svchost.exe", "svchost.exe"),
            ("my app.exe", "\"my app.exe\""),
            ("a=b.exe", "\"a=b.exe\""),
            ("pid=7", "\"pid=7\""),
        ] {
            show_on_disk(&mut dock, &mut panels, &[], 0, name);
            let st = &panels[&0];
            assert_eq!(st.filter, text, "{name}");
            assert_eq!(st.rows.show_filter.as_deref(), Some(text), "{name}");
            // and the text really selects that process, with no parse error
            assert_eq!(crate::model::filter_error(&st.filter), None, "{name}");
            assert!(crate::model::parse_or_all(&st.filter).matches_process(1, name));
            assert!(!crate::model::parse_or_all(&st.filter).matches_process(1, "other.exe"));
        }
    }

    #[test]
    fn show_on_disk_adds_the_panel_when_closed_and_skips_a_detached_disk() {
        let mut dock = DockState::new(vec![Pane::Findings]);
        let mut panels: HashMap<u32, PanelState> = HashMap::new();
        assert_eq!(
            show_on_disk(&mut dock, &mut panels, &[], 2, "a.exe"),
            Some(Pane::Disk(2))
        );
        assert!(dock.find_tab(&Pane::Disk(2)).is_some());
        // only its processes table is open: that one is focused, nothing is added
        let mut dock = DockState::new(vec![Pane::Findings, Pane::Processes(3)]);
        assert_eq!(
            show_on_disk(&mut dock, &mut panels, &[], 3, "a.exe"),
            Some(Pane::Processes(3))
        );
        assert!(dock.find_tab(&Pane::Disk(3)).is_none());
        // a disk in a window of its own: the filter is set, the dock is not touched
        let mut dock = DockState::new(vec![Pane::Findings]);
        assert_eq!(show_on_disk(&mut dock, &mut panels, &[4], 4, "b.exe"), None);
        assert_eq!(panels[&4].filter, "b.exe");
        assert!(dock.find_tab(&Pane::Disk(4)).is_none());
    }

    #[test]
    fn focus_or_add_never_duplicates_a_pane() {
        let mut dock = preset(Preset::Tabs, &[0, 1]);
        focus_or_add(&mut dock, Pane::Ai);
        focus_or_add(&mut dock, Pane::Ai);
        let n = dock
            .iter_all_tabs()
            .filter(|(_, p)| **p == Pane::Ai)
            .count();
        assert_eq!(n, 1);
        // an existing pane is selected, not added again
        focus_or_add(&mut dock, Pane::Findings);
        let n = dock
            .iter_all_tabs()
            .filter(|(_, p)| **p == Pane::Findings)
            .count();
        assert_eq!(n, 1);
    }

    #[test]
    fn percent_and_space_text_are_safe_for_odd_values() {
        assert_eq!(percent(Some(62.4)), "62 %");
        assert_eq!(percent(Some(62.6)), "63 %");
        assert_eq!(percent(Some(-5.0)), "0 %");
        assert_eq!(percent(Some(250.0)), "100 %");
        assert_eq!(percent(Some(f64::NAN)), "0 %");
        assert_eq!(percent(None), "-");
        assert_eq!(percent(Some(62.5)), "62 %"); // tie rounds to even
        assert_eq!(space_text(None), "-");
        assert_eq!(space_text(Some(0)), "0 B");
        assert_eq!(space_text(Some(1536)), "1.5 KB");
    }

    #[test]
    fn latency_text_shows_average_or_dash() {
        let mut c = diskwatch_core::Counters::default();
        assert_eq!(latency_text(&c), "-");
        c.add_latency(1_000);
        c.add_latency(3_000);
        assert_eq!(latency_text(&c), "2.0 ms");
    }

    fn sample_disk() -> DiskInfo {
        DiskInfo {
            gap: None,
            volumes: Vec::new(),
            disk: 0,
            label: "C:".into(),
            read_bps: 5.0e6,
            write_bps: 3.0e6,
            queue: 0.23,
            latency_ms: 2.5,
            active_percent: Some(9.0),
            space: None,
            older: Vec::new(),
            history: Vec::new(),
        }
    }

    /// Run one frame of a `width` x 600 panel and return what `add` measured.
    fn in_panel<R>(width: f32, add: impl FnOnce(&mut Ui) -> R) -> R {
        let ctx = egui::Context::default();
        let mut add = Some(add);
        let mut out = None;
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(width, 600.0),
            )),
            ..Default::default()
        };
        let _ = ctx.run(input, |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                if let Some(f) = add.take() {
                    out = Some(f(ui));
                }
            });
        });
        out.expect("frame ran")
    }

    fn sample_gap() -> diskwatch_core::reconcile::DiskGap {
        use diskwatch_core::reconcile::{DiskGap, Gap, PhysicalSource};
        DiskGap {
            window_secs: 5,
            source: PhysicalSource::Pdh,
            read: Gap::new(5_000_000, 1_000_000),
            write: Gap::new(100, 2_000),
            no_file_bytes: None,
        }
    }

    #[test]
    fn reconcile_line_is_hidden_without_data_is_one_row_when_wide_and_wraps_when_narrow() {
        let measure = |disk: &DiskInfo, lang: Lang, width: f32| {
            in_panel(width, |ui| {
                let (top, before) = (ui.cursor().top(), ui.available_width());
                reconcile_line(ui, lang, disk);
                (ui.cursor().top() - top, ui.min_rect().width() - before)
            })
        };
        let mut d = sample_disk();
        assert_eq!(
            measure(&d, Lang::En, 800.0).0,
            0.0,
            "nothing to say: nothing drawn"
        );
        d.gap = Some(sample_gap());
        let (one, grew) = measure(&d, Lang::En, 800.0);
        assert!(one > 0.0 && one < 24.0, "one small row, not {one}");
        assert!(grew <= 0.5, "the panel grew by {grew}");
        // every language is one row at 800 px; a narrow panel wraps it instead of cutting it
        for lang in Lang::ALL {
            let (h, _) = measure(&d, lang, 800.0);
            assert!(h < one * 1.5, "{lang:?}: {h} high at 800 px");
            let (narrow, grew) = measure(&d, lang, 200.0);
            assert!(
                narrow > h * 1.5,
                "{lang:?}: not wrapped at 200 px ({narrow})"
            );
            assert!(grew <= 0.5, "{lang:?}: the panel grew by {grew}");
        }
    }

    #[test]
    fn reconcile_line_keeps_its_height_whatever_the_numbers_and_breaks_between_values() {
        let height = |disk: &DiskInfo, lang: Lang, width: f32| {
            in_panel(width, |ui| {
                let top = ui.cursor().top();
                reconcile_line(ui, lang, disk);
                ui.cursor().top() - top
            })
        };
        let with = |bytes: u64| {
            let mut d = sample_disk();
            let mut g = sample_gap();
            g.read = diskwatch_core::reconcile::Gap::new(bytes, bytes / 2 + 1);
            g.write = diskwatch_core::reconcile::Gap::new(bytes, bytes);
            d.gap = Some(g);
            d
        };
        let (small, big) = (with(1), with(900 << 20));
        for lang in Lang::ALL {
            for width in [200.0, 260.0, 320.0, 380.0, 440.0, 520.0, 800.0] {
                let (a, b) = (height(&small, lang, width), height(&big, lang, width));
                assert!((a - b).abs() < 0.5, "{lang:?} {width}: {a} vs {b}");
            }
        }
        let parts = ["a 1", "bb 2", "c 3"].map(String::from);
        let chars = |s: &str| s.len() as f32;
        assert_eq!(pack_lines(&parts, " | ", 100.0, chars), "a 1 | bb 2 | c 3");
        assert_eq!(pack_lines(&parts, " | ", 10.0, chars), "a 1 | bb 2\nc 3");
        assert_eq!(pack_lines(&parts, " | ", 1.0, chars), "a 1\nbb 2\nc 3");
    }

    #[test]
    fn panels_of_one_width_have_headers_of_one_height_whatever_their_drive_letters() {
        let height = |label: &str, lang: Lang, width: f32| {
            let mut d = sample_disk();
            d.label = label.to_string();
            in_panel(width, |ui| {
                let top = ui.cursor().top();
                status_line(ui, lang, &d, "D: E:", true);
                ui.cursor().top() - top
            })
        };
        for lang in Lang::ALL {
            for width in (300..900).step_by(5) {
                let (a, b) = (
                    height("C:", lang, width as f32),
                    height("D: E:", lang, width as f32),
                );
                assert!((a - b).abs() < 0.5, "{lang:?} {width}: {a} vs {b}");
            }
        }
    }

    #[test]
    fn a_hint_too_long_for_its_box_ends_in_an_ellipsis() {
        let chars = |s: &str| s.chars().count() as f32;
        assert_eq!(cut_end("process or path", 40.0, chars), "process or path");
        assert_eq!(cut_end("process or path", 9.0, chars), "process\u{2026}");
        assert_eq!(cut_end("process or path", 0.0, chars), "");
    }

    #[test]
    fn status_line_wraps_instead_of_widening_the_panel() {
        // The Vietnamese labels are the longest; at 400 px the line cannot fit on one row.
        let (before, after) = in_panel(400.0, |ui| {
            let before = ui.available_width();
            status_line(ui, Lang::Vi, &sample_disk(), "C:", true);
            (before, ui.available_width())
        });
        assert!(
            after <= before + 0.5,
            "the panel grew from {before} to {after}"
        );
    }

    #[test]
    fn status_grid_has_the_same_height_whatever_the_numbers() {
        let height = |disk: &DiskInfo, lang: Lang, width: f32| {
            in_panel(width, |ui| {
                let top = ui.cursor().top();
                status_line(ui, lang, disk, "C:", true);
                ui.cursor().top() - top
            })
        };
        let mut busy = sample_disk();
        busy.read_bps = 987.6e6;
        busy.write_bps = 123.4e6;
        busy.queue = 31.55;
        busy.latency_ms = 1234.5;
        busy.active_percent = Some(100.0);
        let mut idle = sample_disk();
        idle.active_percent = None;
        for lang in Lang::ALL {
            for width in [240.0, 320.0, 420.0, 700.0] {
                let (a, b) = (height(&busy, lang, width), height(&idle, lang, width));
                assert!((a - b).abs() < 0.5, "{lang:?} {width}: {a} vs {b}");
            }
        }
    }

    #[test]
    fn status_grid_stays_inside_a_narrow_panel_in_every_language() {
        for lang in Lang::ALL {
            let (before, after) = in_panel(240.0, |ui| {
                let before = ui.available_width();
                status_line(ui, lang, &sample_disk(), "C:", true);
                (before, ui.min_rect().width())
            });
            assert!(after <= before + 1.0, "{lang:?}: {after} > {before}");
        }
    }

    #[test]
    fn vietnamese_uses_tien_trinh_and_tep_not_process_and_file() {
        for key in Text::ALL {
            let v = t(Lang::Vi, key).to_lowercase();
            for word in ["process", "file"] {
                assert!(!v.contains(word) || v.contains("diskwatch"), "{key:?}: {v}");
            }
        }
    }

    #[test]
    fn the_findings_tab_and_the_threshold_label_have_their_new_names() {
        assert_eq!(t(Lang::En, Text::PaneFindings), "Alerts & findings");
        assert_eq!(t(Lang::Vi, Text::PaneFindings), "Cảnh báo & phân tích");
        assert_eq!(t(Lang::En, Text::ProfileLabel), "Alert thresholds");
        assert_eq!(t(Lang::Vi, Text::ProfileLabel), "Ngưỡng cảnh báo");
        for lang in Lang::ALL {
            assert_ne!(t(lang, Text::PaneFindings), t(lang, Text::FindingsSection));
        }
    }

    #[test]
    fn numbers_are_right_aligned_in_their_cell() {
        let (left, right) = in_panel(300.0, |ui| {
            let left = ui.max_rect().left();
            let rect = ui
                .allocate_ui(egui::vec2(200.0, 20.0), |ui| {
                    num(ui, "7".to_string());
                    ui.min_rect()
                })
                .inner;
            (left, rect.right())
        });
        // the short number ends at the cell's right edge (200 px wide), not at its left edge
        assert!(right >= left + 190.0, "right edge was {right}");
    }

    #[test]
    fn averaging_window_buttons_have_a_space_before_the_vietnamese_unit() {
        assert_eq!(window_label(Lang::En, 5), "5s");
        assert_eq!(window_label(Lang::Vi, 60), "60 giây");
        assert_eq!(window_label(Lang::Zh, 5), "5秒");
    }

    #[test]
    fn storage_columns_fit_the_monitor_pane_in_every_language() {
        for lang in [Lang::En, Lang::Vi] {
            let w = storage_min_width(lang);
            assert!(w <= STORAGE_FIT_WIDTH, "{lang:?}: {w}");
        }
    }

    #[test]
    fn vietnamese_names_for_process_and_file_are_translated() {
        for k in [
            Text::PaneProcesses,
            Text::PaneFiles,
            Text::ColProcess,
            Text::ColFile,
            Text::DemoStats,
        ] {
            assert_ne!(t(Lang::Vi, k), t(Lang::En, k), "{k:?}");
        }
        for lang in [Lang::Zh, Lang::Ja] {
            assert_ne!(t(lang, Text::DemoStats), t(Lang::En, Text::DemoStats));
        }
    }

    #[test]
    fn monitor_preset_keeps_storage_tall_enough_and_above_the_tables() {
        // Each share of the left column must leave room for its rows.
        const {
            assert!(MONITOR_TOP_FRAC >= 0.2);
            let procs = (1.0 - MONITOR_TOP_FRAC) * MONITOR_PROCS_FRAC;
            let files = (1.0 - MONITOR_TOP_FRAC) * (1.0 - MONITOR_PROCS_FRAC);
            assert!(procs >= 0.25 && files >= 0.3);
        }
        let dock = preset(Preset::Monitor, &[0, 1, 2]);
        let node = |p: Pane| dock.find_tab(&p).expect("pane exists").1;
        let storage = node(Pane::Storage);
        let procs_node = node(Pane::Processes(0));
        let files_node = node(Pane::Files(0));
        assert!(storage != procs_node && procs_node != files_node && storage != files_node);
    }

    #[test]
    fn panels_that_need_room_open_next_to_the_disk_panels_not_in_the_top_group() {
        for kind in [Preset::Tabs, Preset::SideBySide, Preset::Monitor] {
            for pane in [Pane::Ai, Pane::Bridge] {
                let mut dock = preset(kind, &[0, 1, 2]);
                focus_or_add(&mut dock, pane);
                let at = dock.find_tab(&pane).expect("opened");
                let storage = dock.find_tab(&Pane::Storage).expect("storage");
                assert_ne!((at.0, at.1), (storage.0, storage.1), "{kind:?} {pane:?}");
                let peers: Vec<Pane> = dock
                    .iter_all_tabs()
                    .filter(|(loc, _)| *loc == (at.0, at.1))
                    .map(|(_, p)| *p)
                    .collect();
                assert!(
                    peers
                        .iter()
                        .any(|p| matches!(p, Pane::Disk(_) | Pane::Files(_))),
                    "{kind:?} {pane:?}: {peers:?}"
                );
            }
        }
        // other panes keep going to the focused group
        assert!(!needs_room(Pane::Findings) && !needs_room(Pane::Graph(0)));
    }

    #[test]
    fn filter_target_prefers_the_most_recently_used_panel() {
        let mut panels: HashMap<u32, PanelState> = HashMap::new();
        let here = (ViewportId::ROOT, 20);
        assert_eq!(filter_target(&panels, None, here), None);
        let id = |d: u32| egui::Id::new(("filter", d));
        for d in [0u32, 1, 2] {
            let st = panels.entry(d).or_default();
            st.filter_id = Some(id(d));
            st.filter_drawn.insert(ViewportId::ROOT, 19);
        }
        panels.get_mut(&1).unwrap().filter_touched = 9;
        panels.get_mut(&2).unwrap().filter_touched = 4;
        assert_eq!(filter_target(&panels, None, here), Some(id(1)));
        assert_eq!(filter_target(&panels, Some(2), here), Some(id(2)));
        assert_eq!(filter_target(&panels, Some(7), here), None);
        // A box that is no longer drawn (a tab in the background) or is in another window is
        // not a target, however recently it was used.
        let drawn = &mut panels.get_mut(&1).unwrap().filter_drawn;
        drawn.insert(ViewportId::ROOT, 12);
        assert_eq!(filter_target(&panels, None, here), Some(id(2)));
        let other = ViewportId::from_hash_of("window");
        let drawn = &mut panels.get_mut(&1).unwrap().filter_drawn;
        drawn.insert(other, 19);
        assert_eq!(filter_target(&panels, None, here), Some(id(2)));
        // A panel that never drew a filter box is not a target.
        panels.get_mut(&2).unwrap().filter_id = None;
        assert_eq!(filter_target(&panels, None, here), Some(id(0)));
    }

    #[test]
    fn ctrl_c_copies_the_numbers_of_the_volume_the_disk_panel_shows() {
        let row = |bytes: u64| diskwatch_core::aggregate::ProcessRow {
            pid: 7,
            process: Arc::from("chrome.exe"),
            counters: diskwatch_core::Counters {
                read_bytes: bytes,
                read_ops: 1,
                ..Default::default()
            },
        };
        let rows = |bytes: u64| DiskTables {
            procs: vec![row(bytes)],
            ..DiskTables::default()
        };
        let mut whole = rows(1_111_111);
        whole.volumes = vec![("D:".into(), Arc::new(rows(222)))];
        let tables = HashMap::from([(0, whole)]);
        let copied = |sel_in_whole_pane: bool| {
            let mut st = PanelState {
                volume: Some("D:".into()),
                ..PanelState::default()
            };
            st.rows.drawing_whole = sel_in_whole_pane;
            st.rows.select(
                crate::row_select::Selection::Process(crate::row_select::ProcId {
                    pid: 7,
                    image: "chrome.exe".into(),
                }),
                1,
            );
            let mut panels = HashMap::from([(0, st)]);
            let input = egui::RawInput {
                events: vec![egui::Event::Copy],
                ..Default::default()
            };
            let out = egui::Context::default().run(input, |c| {
                row_ui::handle_keys(c, &mut panels, &tables, None, &[]);
            });
            out.platform_output
                .commands
                .iter()
                .find_map(|c| match c {
                    egui::OutputCommand::CopyText(t) => Some(t.clone()),
                    _ => None,
                })
                .expect("copied")
        };
        assert_eq!(copied(false), process_row_tsv(&row(222)));
        // picked in the Processes pane, which shows the whole disk
        assert_eq!(copied(true), process_row_tsv(&row(1_111_111)));
    }

    #[test]
    fn a_panel_of_a_drive_that_is_gone_does_not_read_as_idle() {
        let disks = [DiskInfo {
            disk: 0,
            label: "C:".into(),
            read_bps: 1e6,
            write_bps: 0.0,
            queue: 0.0,
            latency_ms: 0.0,
            active_percent: None,
            space: None,
            history: Vec::new(),
            older: Vec::new(),
            volumes: Vec::new(),
            gap: None,
        }];
        let d = volume_tabs::id(0, "D:").unwrap();
        let text = |id| missing_panel_text(Lang::En, id, &disks).unwrap();
        assert!(text(d).contains("Disk 0"), "{}", text(d));
        assert_eq!(text(2), t(Lang::En, Text::PanelDiskGone));
        let e = volume_tabs::id(2, "E:").unwrap();
        assert_eq!(text(e), t(Lang::En, Text::PanelDiskGone));
        assert_eq!(missing_panel_text(Lang::En, 2, &[]), None, "starting");
    }

    #[test]
    fn a_frozen_display_keeps_the_level_its_rows_were_counted_at() {
        let mut app = App::new(
            true,
            Preset::Tabs,
            Vec::new(),
            Lang::En,
            ProfileChoice::Auto,
        );
        for (from, to) in [(Level::File, Level::Disk), (Level::Disk, Level::File)] {
            app.paused = false;
            app.source.set_level(from);
            app.take_snapshot();
            app.paused = true;
            app.source.set_level(to);
            app.take_snapshot();
            let want = (from == Level::Disk).then_some(Text::LevelDiskLine);
            assert_eq!(app.level_line(app.source.level_status()), want, "{from:?}");
        }
    }

    #[test]
    fn a_snapshot_is_reused_until_it_is_old_or_something_changed() {
        assert!(snapshot_due(None, 1000, false));
        assert!(!snapshot_due(Some(1000), 1000, false));
        assert!(!snapshot_due(Some(1000), 1000 + SNAPSHOT_MS - 1, false));
        assert!(snapshot_due(Some(1000), 1000 + SNAPSHOT_MS, false));
        assert!(snapshot_due(Some(1000), 1000, true), "something changed");
        assert!(snapshot_due(Some(1000), 999, false), "the clock went back");
    }

    #[test]
    fn a_hide_pressed_while_live_is_undone_on_a_display_frozen_since() {
        let mut app = App::new(
            true,
            Preset::Tabs,
            Vec::new(),
            Lang::En,
            ProfileChoice::Auto,
        );
        let mut a = crate::alert_text::tests::repeated(true, None);
        a.key = "live-hidden".into();
        app.snap.alerts = vec![a.clone()];
        let hide = [AlertAction::Dismiss(a.key.clone())];
        app.undo = undo_for(&hide, std::slice::from_ref(&a), 60, now_ms());
        app.note_alert_actions(&hide);
        app.take_snapshot();
        app.paused = true;
        app.note_alert_actions(&[AlertAction::Undismiss(a.key.clone())]);
        assert!(app.snap.alerts.iter().any(|x| x.key == a.key));
    }

    #[test]
    fn a_frozen_alert_list_follows_only_the_users_own_buttons() {
        let alert = |key: &str, process: &str| {
            let mut a = crate::alert_text::tests::repeated(true, None);
            a.key = key.into();
            a.process = process.into();
            a
        };
        let keys = |v: &[Alert]| v.iter().map(|a| a.key.clone()).collect::<Vec<_>>();
        let mut alerts = vec![
            alert("a", "x.exe"),
            alert("b", "y.exe"),
            alert("c", "y.exe"),
        ];
        let mut out = Vec::new();
        apply_to_frozen(&mut alerts, &mut out, &[AlertAction::Dismiss("b".into())]);
        assert_eq!(keys(&alerts), ["a", "c"]);
        apply_to_frozen(
            &mut alerts,
            &mut out,
            &[AlertAction::Ignore("Y.EXE".into())],
        );
        assert_eq!(keys(&alerts), ["a"]);
        // undoing the ignore does not bring back what was hidden before it
        apply_to_frozen(
            &mut alerts,
            &mut out,
            &[AlertAction::Unignore("y.exe".into())],
        );
        assert_eq!(keys(&alerts), ["a", "c"]);
        apply_to_frozen(&mut alerts, &mut out, &[AlertAction::Undismiss("b".into())]);
        assert_eq!(keys(&alerts), ["a", "c", "b"]);
        assert!(out.is_empty());
    }

    #[test]
    fn a_shared_scale_looks_at_the_drive_letter_panels_that_are_shown() {
        let disk = |number: u32, rate: f64| DiskInfo {
            disk: number,
            label: String::new(),
            read_bps: 0.0,
            write_bps: 0.0,
            queue: 0.0,
            latency_ms: 0.0,
            active_percent: None,
            space: None,
            history: vec![(rate, 0.0)],
            older: Vec::new(),
            volumes: Vec::new(),
            gap: None,
        };
        let (c, d) = (
            volume_tabs::id(0, "C:").unwrap(),
            volume_tabs::id(0, "D:").unwrap(),
        );
        let disks = [disk(0, 30.0)];
        let volumes = [disk(c, 10.0), disk(d, 20.0)];
        let panels = HashMap::new();
        let peak = |open: &[u32]| {
            let unshown = unshown_disks(&volumes, open);
            peer_peak(&disks, &volumes, &unshown, &panels, c, true)
        };
        assert_eq!(peak(&[c, d]), 20.0, "D:, not the undrawn sum");
        assert_eq!(peak(&[c, d, 0]), 30.0, "the whole disk is open too");
        assert_eq!((alert_disk(c), alert_disk(3)), (0, 3));
    }

    fn key(key: egui::Key, modifiers: egui::Modifiers) -> egui::Event {
        egui::Event::Key {
            key,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers,
        }
    }

    /// Runs one frame of two filter boxes (disks 0 and 1) with the given key events.
    fn frame(ctx: &egui::Context, panels: &mut HashMap<u32, PanelState>, events: Vec<egui::Event>) {
        let ctrl = egui::Modifiers {
            ctrl: true,
            command: true,
            ..Default::default()
        };
        let has_ctrl = events
            .iter()
            .any(|e| matches!(e, egui::Event::Key { modifiers, .. } if modifiers.ctrl));
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(800.0, 600.0),
            )),
            modifiers: if has_ctrl { ctrl } else { Default::default() },
            events,
            ..Default::default()
        };
        let _ = ctx.run(input, |c| {
            focus_filter(c, panels, None);
            egui::CentralPanel::default().show(c, |ui| {
                for d in [0u32, 1] {
                    let st = panels.entry(d).or_default();
                    filter_row(
                        ui,
                        Lang::En,
                        st,
                        egui::Id::new(("filter", d, "panel")),
                        None,
                    );
                }
            });
        });
    }

    #[test]
    fn ctrl_f_focuses_the_last_used_filter_and_escape_clears_it() {
        let ctx = egui::Context::default();
        let mut panels: HashMap<u32, PanelState> = HashMap::new();
        let id = |d: u32| egui::Id::new(("filter", d, "panel"));
        let focused = |ctx: &egui::Context, d: u32| ctx.memory(|m| m.has_focus(id(d)));
        frame(&ctx, &mut panels, vec![]);
        frame(&ctx, &mut panels, vec![]);
        assert!(
            !focused(&ctx, 0) && !focused(&ctx, 1),
            "nothing focused yet"
        );

        // Disk 1's box was used last.
        panels.get_mut(&1).unwrap().filter_touched = 7;
        frame(&ctx, &mut panels, vec![]);
        let ctrl_f = key(
            egui::Key::F,
            egui::Modifiers {
                ctrl: true,
                command: true,
                ..Default::default()
            },
        );
        frame(&ctx, &mut panels, vec![ctrl_f]);
        frame(&ctx, &mut panels, vec![]);
        assert!(focused(&ctx, 1), "Ctrl+F focuses the box last used");
        assert!(!focused(&ctx, 0));

        // Escape clears the text of the focused box only, and keeps focus there.
        panels.get_mut(&0).unwrap().filter = "keep".into();
        panels.get_mut(&1).unwrap().filter = "gone".into();
        frame(
            &ctx,
            &mut panels,
            vec![key(egui::Key::Escape, Default::default())],
        );
        assert_eq!(panels[&1].filter, "");
        assert_eq!(panels[&0].filter, "keep");
        assert!(focused(&ctx, 1));

        // Escape with no focused filter box leaves every filter alone.
        ctx.memory_mut(|m| m.stop_text_input());
        ctx.memory_mut(|m| m.surrender_focus(id(1)));
        panels.get_mut(&1).unwrap().filter = "stay".into();
        frame(&ctx, &mut panels, vec![]);
        frame(
            &ctx,
            &mut panels,
            vec![key(egui::Key::Escape, Default::default())],
        );
        assert_eq!(panels[&1].filter, "stay");
    }

    #[test]
    fn the_relaunch_carries_disk_io_and_the_language_of_this_run() {
        // a stand-in for the UAC prompt whose outcome shows what it was asked for
        fn fake(disk_io: bool, lang: Lang) -> Relaunch {
            assert_eq!(lang, Lang::Vi);
            if disk_io {
                Relaunch::Cancelled
            } else {
                Relaunch::Failed
            }
        }
        for (disk_io, note) in [
            (true, Text::RelaunchCancelled),
            (false, Text::RelaunchFailed),
        ] {
            let mut app = App::new_with_options(
                true,
                Preset::Tabs,
                Vec::new(),
                Lang::Vi,
                ProfileChoice::Auto,
                crate::source::SourceOptions {
                    disk_io,
                    ..Default::default()
                },
            );
            app.elevate = fake;
            let ctx = egui::Context::default();
            app.relaunch(&ctx);
            assert_eq!(relaunch_note(&ctx, now_ms()), Some(note), "{disk_io}");
        }
    }

    #[test]
    fn a_refused_relaunch_leaves_a_note_that_expires_and_a_started_one_leaves_none() {
        let ctx = egui::Context::default();
        assert_eq!(relaunch_note(&ctx, 0), None);
        note_relaunch(&ctx, Relaunch::Started, 1_000);
        assert_eq!(relaunch_note(&ctx, 1_000), None, "success needs no note");
        note_relaunch(&ctx, Relaunch::Cancelled, 1_000);
        assert_eq!(relaunch_note(&ctx, 1_001), Some(Text::RelaunchCancelled));
        assert_eq!(
            relaunch_note(&ctx, 1_000 + RELAUNCH_NOTE_MS),
            None,
            "the note goes away by itself"
        );
        note_relaunch(&ctx, Relaunch::Failed, 5_000);
        assert_eq!(relaunch_note(&ctx, 5_001), Some(Text::RelaunchFailed));
    }

    #[test]
    fn restore_layout_names_the_preset_it_re_applies_in_every_language() {
        for lang in Lang::ALL {
            for kind in [Preset::Tabs, Preset::SideBySide, Preset::Monitor] {
                let tip = states::fill(
                    t(lang, Text::RestoreLayoutHint),
                    &[t(lang, preset_text(kind))],
                );
                assert!(tip.contains(t(lang, preset_text(kind))), "{lang:?}: {tip}");
                assert!(!tip.contains("{}"));
            }
        }
    }

    #[test]
    fn table_cells_are_rates_over_the_window_or_amounts() {
        assert_eq!(measure(ViewChoice::default(), 5.0), Some(5.0));
        assert_eq!(amount(4096, Some(2.0)), "2.0 KB/s");
        assert_eq!(amount(4096, None), "4.0 KB");
        assert_eq!(operations(10, Some(4.0)), "2.5");
        assert_eq!(operations(12_345, None), "12.3k");
        assert_eq!(operations_header(Lang::En, Some(1.0)), "IOPS");
        assert_eq!(operations_header(Lang::En, None), "Ops");
    }

    #[test]
    fn a_unit_in_the_header_leaves_numbers_in_the_cells_and_all_of_them_in_the_tooltip() {
        let mut c = diskwatch_core::Counters::default();
        c.add(diskwatch_core::IoKind::Read, 3 * 1024 * 1024);
        let [read, ..] = byte_columns(ByteUnits::Mb, None, std::iter::once(&c));
        assert_eq!(
            read.header("Read"),
            "Read
MB"
        );
        assert_eq!(read.cell(c.read_bytes), "3.0");
        assert_eq!(
            response_header(Lang::En, ByteUnits::Mb),
            "Response
ms"
        );
        assert!(!response_cell(&c, ByteUnits::Mb).contains("ms"));
        assert_eq!(response_cell(&c, ByteUnits::Cell), latency_text(&c));
        let tip = row_hover(
            Lang::En,
            "p",
            None,
            7,
            &c,
            None,
            Density::Full,
            ByteUnits::Mb,
        );
        assert!(
            tip.contains("Read 3.0 MB") && tip.contains("Write 0 B"),
            "{tip}"
        );
    }

    #[test]
    fn the_tooltip_of_an_unknown_process_shows_a_dash_for_its_pid() {
        let c = diskwatch_core::Counters::default();
        let none = diskwatch_core::NO_PID;
        let (d, u) = (Density::Full, ByteUnits::Cell);
        let tip = row_hover(Lang::En, "<unknown>", None, none, &c, None, d, u);
        assert!(tip.ends_with("PID -"), "{tip}");
    }

    #[test]
    fn a_narrow_tables_tooltip_carries_the_hidden_numbers() {
        let mut c = diskwatch_core::Counters::default();
        c.add(diskwatch_core::IoKind::Read, 4096);
        let hover = |w, density| {
            let units = ByteUnits::Cell;
            row_hover(Lang::En, "a.bin", Some("p.exe"), 7, &c, w, density, units)
        };
        let full = hover(None, Density::Full);
        assert!(
            full.starts_with("a.bin\n") && full.ends_with("PID 7"),
            "{full}"
        );
        let narrow = hover(None, Density::Minimal);
        assert!(
            narrow.contains("4.0 KB") && narrow.contains("Ops 1"),
            "{narrow}"
        );
        let rates = hover(Some(2.0), Density::Minimal);
        assert!(
            rates.contains("2.0 KB/s") && rates.contains("IOPS 0.5"),
            "{rates}"
        );
    }

    #[test]
    fn a_single_table_pane_says_why_it_is_empty() {
        let st = PanelState::default();
        let state = DataState::Active;
        let plain = table_empty_text(Lang::En, &state, "", 5);
        assert_eq!(panel_empty(Lang::En, &state, &st, 5, None), plain);
        let mut on = PanelState::default();
        on.view.cumulative = true;
        let tables = DiskTables::default();
        assert_eq!(
            panel_empty(Lang::En, &state, &on, 5, Some(&tables)),
            "Nothing counted yet."
        );
    }

    #[test]
    fn a_graph_pane_fills_what_is_left_within_bounds() {
        assert_eq!(graph_pane_height(206.0), 200.0);
        assert_eq!(graph_pane_height(10.0), 60.0);
        assert_eq!(graph_pane_height(5_000.0), 600.0);
    }
}
