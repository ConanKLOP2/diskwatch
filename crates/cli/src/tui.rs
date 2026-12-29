//! Terminal UI: one tab per disk. State, snapshot and drawing are pure (unit-tested with
//! ratatui's `TestBackend`); the event loop at the bottom is Windows-only glue.

use crate::cumulative::{Cumulative, Scope};
use crate::render::{human_bytes, shorten_path};
use diskwatch_core::activity::{
    active_files, active_processes, disk_is_active, ActiveKeys, ACTIVE_SECS,
};
use diskwatch_core::aggregate::{FileRow, ProcessRow};
use diskwatch_core::{pid_text, Aggregator, Counters, Filter, SortBy};
use ratatui::crossterm::event::{KeyCode, KeyModifiers};
use ratatui::layout::{Constraint, Layout};
use ratatui::style::{Modifier, Style};
use ratatui::text::Line;
use ratatui::widgets::{Block, Borders, Cell, Paragraph, Row, Sparkline, Table, Tabs};
use ratatui::Frame;
use std::collections::HashMap;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum View {
    Files,
    Processes,
}

/// Interactive state. Keys are handled here so the logic is testable without a terminal.
pub struct App {
    /// Selected disk number (kept by number so tabs stay stable when disks appear).
    pub selected: Option<u32>,
    pub view: View,
    pub sort: SortBy,
    pub window: u64,
    pub filter: String,
    pub editing: bool,
    pub quit: bool,
    /// Snapshot refresh is frozen (Space); keys still work and redraw the frozen data.
    pub paused: bool,
    /// Hide rows, and the tabs of other disks, with no I/O in the last `ACTIVE_SECS` seconds
    /// (`a`, D72; `core::activity`, as in the GUI).
    pub active_only: bool,
    /// Totals since the start are being collected (`--cumulative`), so `t` can show them.
    pub has_totals: bool,
    /// Show those totals instead of rates over the window.
    pub totals: bool,
}

impl Default for App {
    fn default() -> Self {
        Self {
            selected: None,
            view: View::Files,
            sort: SortBy::Bytes,
            window: 5,
            filter: String::new(),
            editing: false,
            quit: false,
            paused: false,
            active_only: false,
            has_totals: false,
            totals: false,
        }
    }
}

impl App {
    pub fn on_key(&mut self, key: KeyCode, disks: &[u32]) {
        if self.editing {
            match key {
                KeyCode::Enter | KeyCode::Esc => self.editing = false,
                KeyCode::Backspace => {
                    self.filter.pop();
                }
                KeyCode::Char(c) if self.filter.chars().count() < 64 => self.filter.push(c),
                _ => {}
            }
            return;
        }
        match key {
            KeyCode::Char('q') | KeyCode::Esc => self.quit = true,
            KeyCode::Right | KeyCode::Tab => self.step(disks, 1),
            KeyCode::Left | KeyCode::BackTab => self.step(disks, -1),
            KeyCode::Char('f') => self.view = View::Files,
            KeyCode::Char('p') => self.view = View::Processes,
            KeyCode::Char('s') => {
                self.sort = match self.sort {
                    SortBy::Bytes => SortBy::Iops,
                    SortBy::Iops => SortBy::Bytes,
                }
            }
            KeyCode::Char(' ') => self.paused = !self.paused,
            KeyCode::Char('a') => self.active_only = !self.active_only,
            KeyCode::Char('t') if self.has_totals => self.totals = !self.totals,
            KeyCode::Char('/') => self.editing = true,
            KeyCode::Char('c') => self.filter.clear(),
            KeyCode::Char('+') => self.window = (self.window.saturating_add(5)).min(300),
            KeyCode::Char('-') => self.window = self.window.saturating_sub(5).max(1),
            _ => {}
        }
    }

    fn step(&mut self, disks: &[u32], delta: i32) {
        if disks.is_empty() {
            return;
        }
        let cur = self
            .selected
            .and_then(|d| disks.iter().position(|&x| x == d))
            .unwrap_or(0);
        let n = disks.len() as i32;
        let next = (cur as i32 + delta).rem_euclid(n) as usize;
        self.selected = Some(disks[next]);
    }

    /// The disk to show: the selected one if it still exists, else the first.
    pub fn current(&self, disks: &[u32]) -> Option<u32> {
        self.selected
            .filter(|d| disks.contains(d))
            .or_else(|| disks.first().copied())
    }
}

pub struct DiskView {
    pub disk: u32,
    pub label: String,
    pub read_bps: f64,
    pub write_bps: f64,
    pub iops: f64,
    /// Like the rows, filled only for the disk on screen.
    pub history: Vec<u64>,
    pub procs: Vec<ProcessRow>,
    pub files: Vec<FileRow>,
    /// Totals since the start and the seconds they cover, when the view shows totals; the
    /// rows then hold totals too.
    pub totals: Option<(Counters, u64)>,
    /// Small names of those totals were folded into `<other>`.
    pub folded: bool,
}

pub struct Snapshot {
    pub disks: Vec<DiskView>,
    pub status: String,
    /// Why the filter text was not applied (D69); the tables are then unfiltered.
    pub filter_error: Option<String>,
}

/// Build what the screen needs from the aggregator (no I/O). `cumulative` holds the totals
/// since the start, shown when `app.totals`.
pub fn build_snapshot_with(
    agg: &Aggregator,
    cumulative: Option<&Cumulative>,
    now_ms: u64,
    app: &App,
    labels: &HashMap<u32, String>,
    rows: usize,
    status: String,
) -> Snapshot {
    let w = app.window.max(1);
    // Same language as `--filter` (D69). A malformed text filters nothing and says why.
    let (filter, filter_error) = match Filter::parse(&app.filter) {
        Ok(f) => (f, None),
        Err(e) => (Filter::default(), Some(e.to_string())),
    };
    let totals = cumulative.filter(|_| app.totals);
    let numbers = match totals {
        Some(c) => c.disks(),
        None => agg.disks(),
    };
    let numbers: Vec<u32> = numbers
        .into_iter()
        // The selected tab stays while idle, so the screen does not jump away from it.
        .filter(|d| !app.active_only || app.selected == Some(*d) || disk_is_active(agg, *d, now_ms))
        .collect();
    // Only the disk `draw` shows gets rows and history: this runs under the aggregator's lock.
    let shown = app.current(&numbers);
    let disks = numbers
        .into_iter()
        .map(|d| {
            let t = agg.disk_totals(d, now_ms, w);
            let (mut history, mut procs, mut files) = (Vec::new(), Vec::new(), Vec::new());
            if shown == Some(d) {
                history = agg
                    .history(d, now_ms, 60)
                    .iter()
                    .map(|(_, c)| c.bytes())
                    .collect();
                (procs, files) = disk_rows(agg, totals, d, now_ms, app, &filter, rows);
            }
            DiskView {
                disk: d,
                label: labels.get(&d).cloned().unwrap_or_default(),
                read_bps: t.counters.read_bytes as f64 / w as f64,
                write_bps: t.counters.write_bytes as f64 / w as f64,
                iops: t.iops(),
                history,
                procs,
                files,
                totals: totals.map(|c| (c.totals(Scope::Disk(d)), c.elapsed_secs(now_ms))),
                folded: totals.is_some_and(|c| c.merged(Scope::Disk(d))),
            }
        })
        .collect();
    Snapshot {
        disks,
        status,
        filter_error,
    }
}

/// The process and file rows of one disk: rates over the window, or the totals since the start.
/// With `active_only` only the rows of `core::activity` stay (D72), hidden before the cut.
fn disk_rows(
    agg: &Aggregator,
    totals: Option<&Cumulative>,
    disk: u32,
    now_ms: u64,
    app: &App,
    filter: &Filter,
    rows: usize,
) -> (Vec<ProcessRow>, Vec<FileRow>) {
    let w = app.window.max(1);
    let n = if app.active_only { usize::MAX } else { rows };
    let (mut procs, mut files) = match totals {
        Some(c) => (
            c.processes(Scope::Disk(disk), app.sort, n, filter),
            c.files(Scope::Disk(disk), app.sort, n, filter),
        ),
        None => (
            agg.top_processes(disk, now_ms, w, app.sort, n, filter),
            agg.top_files(disk, now_ms, w, app.sort, n, filter),
        ),
    };
    if app.active_only {
        let live = ActiveKeys::of_disk(agg, disk, now_ms, filter);
        procs = active_processes(procs, &live.procs, rows);
        files = active_files(files, &live.files, rows);
    }
    (procs, files)
}

/// The totals a refresh shows: the running ones, or the copy taken when the pause began (so
/// totals stay put while paused, like the windowed numbers).
pub fn effective_totals<'a>(
    paused: bool,
    frozen: &'a mut Option<Cumulative>,
    live: &'a Cumulative,
) -> &'a Cumulative {
    if paused {
        frozen.get_or_insert_with(|| live.clone())
    } else {
        *frozen = None;
        live
    }
}

/// The time the snapshot is built for: the live clock, or the instant the pause began (so the
/// numbers stay put while paused, yet disk/view/sort/filter keys still apply to them).
pub fn effective_now(paused: bool, frozen: &mut Option<u64>, now_ms: u64) -> u64 {
    if paused {
        *frozen.get_or_insert(now_ms)
    } else {
        *frozen = None;
        now_ms
    }
}

fn rate(v: u64, w: u64) -> String {
    format!("{}/s", human_bytes(v as f64 / w.max(1) as f64))
}

/// The footer's second line: the status, plus the reason a malformed filter was not applied.
pub fn status_line(snap: &Snapshot) -> String {
    match &snap.filter_error {
        Some(e) => format!("filter not applied: {e}  {}", snap.status),
        None => snap.status.clone(),
    }
}

pub fn draw(f: &mut Frame, app: &App, snap: &Snapshot) {
    let ids: Vec<u32> = snap.disks.iter().map(|d| d.disk).collect();
    let area = f.area();
    let [tabs_a, sum_a, spark_a, table_a, foot_a] = Layout::vertical([
        Constraint::Length(3),
        Constraint::Length(1),
        Constraint::Length(3),
        Constraint::Min(3),
        Constraint::Length(2),
    ])
    .areas(area);

    let titles: Vec<Line> = snap
        .disks
        .iter()
        .map(|d| Line::from(format!("Disk {} {}", d.disk, d.label)))
        .collect();
    let cur = app.current(&ids);
    let idx = cur
        .and_then(|c| ids.iter().position(|&x| x == c))
        .unwrap_or(0);
    f.render_widget(
        Tabs::new(titles)
            .select(idx)
            .block(Block::default().borders(Borders::ALL).title("diskwatch"))
            .highlight_style(Style::default().add_modifier(Modifier::REVERSED)),
        tabs_a,
    );

    let Some(dv) = snap.disks.get(idx) else {
        let text = if app.active_only {
            format!("No disk had I/O in the last {ACTIVE_SECS}s (active only: press a to show all)")
        } else {
            "Waiting for disk activity...".to_string()
        };
        f.render_widget(Paragraph::new(text), table_a);
        f.render_widget(Paragraph::new(snap.status.as_str()), foot_a);
        return;
    };

    let sort = if app.sort == SortBy::Bytes {
        "bytes"
    } else {
        "iops"
    };
    let active = if app.active_only { ", active only" } else { "" };
    let folded = if dv.folded {
        ", small names in <other>"
    } else {
        ""
    };
    let summary = match &dv.totals {
        Some((c, secs)) => format!(
            "total read {}   write {}   {} ops   (since start {secs}s, sort {sort}{active}{folded})",
            human_bytes(c.read_bytes as f64),
            human_bytes(c.write_bytes as f64),
            c.ops(),
        ),
        None => format!(
            "read {}/s   write {}/s   {:.0} IOPS   (window {}s, sort {sort}{active})",
            human_bytes(dv.read_bps),
            human_bytes(dv.write_bps),
            dv.iops,
            app.window,
        ),
    };
    f.render_widget(Paragraph::new(summary), sum_a);
    f.render_widget(
        Sparkline::default()
            .block(Block::default().borders(Borders::ALL).title("last 60 s"))
            .data(&dv.history),
        spark_a,
    );

    let w = app.window;
    let totals = dv.totals.is_some();
    // Read, write and operation cells: rates over the window, or totals since the start.
    let cells = |c: &Counters| {
        if totals {
            [
                human_bytes(c.read_bytes as f64),
                human_bytes(c.write_bytes as f64),
                c.ops().to_string(),
            ]
        } else {
            [
                rate(c.read_bytes, w),
                rate(c.write_bytes, w),
                format!("{:.1}", c.ops() as f64 / w.max(1) as f64),
            ]
        }
    };
    let ops_header = if totals { "OPS" } else { "IOPS" };
    let header_style = Style::default().add_modifier(Modifier::BOLD);
    // What the other columns, the spacing and the borders of the files table leave for the
    // path (57 columns), so it is shortened at its start and the file name stays visible.
    let path_width = usize::from(table_a.width.saturating_sub(57).max(30));
    let table = match app.view {
        View::Files => Table::new(
            dv.files.iter().map(|r| {
                let [rd, wr, ops] = cells(&r.counters);
                Row::new(vec![
                    Cell::from(shorten_path(&r.path, path_width)),
                    Cell::from(shorten_path(&r.process, 20)),
                    Cell::from(rd),
                    Cell::from(wr),
                    Cell::from(ops),
                ])
            }),
            [
                Constraint::Min(30),
                Constraint::Length(20),
                Constraint::Length(12),
                Constraint::Length(12),
                Constraint::Length(7),
            ],
        )
        .header(Row::new(["PATH", "PROCESS", "READ", "WRITE", ops_header]).style(header_style)),
        View::Processes => Table::new(
            dv.procs.iter().map(|r| {
                let [rd, wr, ops] = cells(&r.counters);
                Row::new(vec![
                    Cell::from(pid_text(r.pid)),
                    Cell::from(shorten_path(&r.process, 30)),
                    Cell::from(rd),
                    Cell::from(wr),
                    Cell::from(ops),
                ])
            }),
            [
                Constraint::Length(8),
                Constraint::Min(20),
                Constraint::Length(12),
                Constraint::Length(12),
                Constraint::Length(7),
            ],
        )
        .header(Row::new(["PID", "PROCESS", "READ", "WRITE", ops_header]).style(header_style)),
    };
    let title = match app.view {
        View::Files => "files",
        View::Processes => "processes",
    };
    f.render_widget(
        table.block(Block::default().borders(Borders::ALL).title(title)),
        table_a,
    );

    let help = if app.editing {
        format!("filter: {}_   (Enter/Esc to finish)", app.filter)
    } else {
        format!(
            // what matters most comes first: an 80 column terminal cuts the end
            "{}q quit  space pause  ←→ disk  f/p view  s sort  / filter{}  a active{}  +- window",
            if app.paused { "[PAUSED]  " } else { "" },
            if app.filter.is_empty() {
                String::new()
            } else {
                format!(" [{}]", app.filter)
            },
            if app.has_totals { "  t totals" } else { "" },
        )
    };
    f.render_widget(
        Paragraph::new(vec![Line::from(help), Line::from(status_line(snap))]),
        foot_a,
    );
}

/// The status text of the footer: what the collector could not use and, with the elevated helper
/// (D75), where that connection stands.
#[cfg(windows)]
pub fn status_text(
    stats: Option<&diskwatch_etw::session::CollectorStats>,
    helper: Option<crate::live::HelperState>,
) -> String {
    use crate::live::Link;
    let counters = stats
        .map(|s| {
            let mut text = format!(
                "lost by ETW: {}  dropped: {}  unnamed: {}  unmapped: {}",
                s.etw_lost.map_or("?".to_string(), |v| v.to_string()),
                s.backpressure_drops,
                s.decode.unnamed,
                s.decode.unmapped
            );
            if let Some(n) = s.decode.not_attributable.note() {
                text.push_str("  ");
                text.push_str(&n);
            }
            text
        })
        .unwrap_or_default();
    let Some(h) = helper else {
        return counters;
    };
    match h.link {
        Link::Connecting => {
            "connecting to the administrator helper (answer the Windows prompt)...".to_string()
        }
        Link::Lost(fault) => format!(
            "NO NEW DATA: {} (q quits; start again to retry)",
            fault.text()
        ),
        Link::Connected => {
            let mut text = format!("helper connected  {counters}");
            let losses = [
                ("folded into <other>", h.folded),
                ("dropped by the helper", h.dropped),
                ("outside the history", h.skipped),
            ];
            for (what, n) in losses {
                if n > 0 {
                    text.push_str(&format!("  {what}: {n}"));
                }
            }
            text
        }
    }
}

/// Ctrl+C, which raw mode delivers as a key.
fn is_interrupt(key: KeyCode, modifiers: KeyModifiers) -> bool {
    matches!(key, KeyCode::Char('c' | 'C')) && modifiers.contains(KeyModifiers::CONTROL)
}

/// Event loop. Restores the terminal on exit and on panic (`ratatui::init` installs the hook).
#[cfg(windows)]
pub fn run(
    live: &crate::live::Live,
    labels: &dyn Fn() -> HashMap<u32, String>,
    mut app: App,
    cumulative: Option<std::sync::Arc<std::sync::Mutex<Cumulative>>>,
) -> std::io::Result<()> {
    use ratatui::crossterm::event::{self, Event, KeyEventKind};
    use std::time::Duration;

    let mut terminal = ratatui::init();
    app.has_totals = cumulative.is_some();
    let mut frozen: Option<u64> = None;
    let mut frozen_totals: Option<Cumulative> = None;
    let result = (|| {
        while !app.quit {
            let status = status_text(live.stats().as_ref(), live.helper());
            // Cut to what was collected for this refresh only; +- keep changing the asked one.
            let asked = app.window;
            // read again each time: a disk may have been swapped
            let letters = labels();
            let snap = live
                .with(|agg, now| {
                    let at = effective_now(app.paused, &mut frozen, now);
                    app.window = live.shown_window_secs(asked, at);
                    // Lock order: the aggregator (held here) before the totals.
                    let running = cumulative.as_ref().and_then(|c| c.lock().ok());
                    let totals = running
                        .as_deref()
                        .map(|c| effective_totals(app.paused, &mut frozen_totals, c));
                    build_snapshot_with(agg, totals, at, &app, &letters, 50, status)
                })
                .unwrap_or(Snapshot {
                    disks: Vec::new(),
                    status: String::new(),
                    filter_error: None,
                });
            terminal.draw(|f| draw(f, &app, &snap))?;
            app.window = asked;
            if event::poll(Duration::from_millis(500))? {
                if let Event::Key(k) = event::read()? {
                    if k.kind == KeyEventKind::Press {
                        let ids: Vec<u32> = snap.disks.iter().map(|d| d.disk).collect();
                        if is_interrupt(k.code, k.modifiers) {
                            app.quit = true;
                        } else {
                            app.on_key(k.code, &ids);
                        }
                    }
                }
            }
        }
        Ok(())
    })();
    ratatui::restore();
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use diskwatch_core::{Config, IoEvent, IoKind};
    use ratatui::backend::TestBackend;
    use ratatui::Terminal;
    use std::sync::Arc;

    fn agg() -> Aggregator {
        let mut a = Aggregator::new(Config::default());
        for (disk, file, proc_) in [
            (0, "C:\\sys\\boot.bin", "svc.exe"),
            (2, "E:\\video\\movie.mkv", "player.exe"),
        ] {
            a.record(&IoEvent {
                volume: None,
                latency_us: None,
                ts_ms: 10_000,
                disk,
                pid: 5,
                process: Arc::from(proc_),
                file: Some(Arc::from(file)),
                kind: IoKind::Read,
                bytes: 1_048_576,
            });
        }
        a
    }

    /// The text `draw` puts on a terminal of `width` columns and 24 lines.
    fn screen(app: &App, snap: &Snapshot, width: u16) -> String {
        let mut t = Terminal::new(TestBackend::new(width, 24)).unwrap();
        t.draw(|f| draw(f, app, snap)).unwrap();
        let buf = t.backend().buffer();
        buf.content().iter().map(|c| c.symbol()).collect()
    }

    fn render(app: &App, a: &Aggregator) -> String {
        let labels = HashMap::from([(0, "C:".to_string()), (2, "E:".to_string())]);
        let snap = build_snapshot_with(a, None, 10_000, app, &labels, 20, "status-line".into());
        screen(app, &snap, 110)
    }

    #[test]
    fn a_long_path_keeps_its_file_name_on_narrow_and_wide_terminals() {
        let path = format!("C:\\{}\\the_file_name.bin", "folder".repeat(30));
        let mut a = Aggregator::new(Config::default());
        a.record(&IoEvent {
            volume: None,
            latency_us: None,
            ts_ms: 10_000,
            disk: 0,
            pid: 5,
            process: Arc::from("svc.exe"),
            file: Some(Arc::from(path.as_str())),
            kind: IoKind::Read,
            bytes: 1,
        });
        let app = App::default();
        let labels = HashMap::new();
        let snap = build_snapshot_with(&a, None, 10_000, &app, &labels, 20, String::new());
        for width in [80, 100, 160] {
            let text = screen(&app, &snap, width);
            assert!(text.contains("the_file_name.bin"), "{width}: {text}");
        }
    }

    #[test]
    fn only_ctrl_c_interrupts() {
        let ctrl = KeyModifiers::CONTROL;
        assert!(is_interrupt(KeyCode::Char('c'), ctrl));
        assert!(is_interrupt(KeyCode::Char('C'), ctrl | KeyModifiers::SHIFT));
        assert!(!is_interrupt(KeyCode::Char('c'), KeyModifiers::NONE));
        assert!(!is_interrupt(KeyCode::Char('q'), ctrl));
    }

    #[test]
    fn an_80_column_terminal_still_shows_how_to_quit_and_pause() {
        let a = agg();
        let labels = HashMap::new();
        let narrow = |app: &App| {
            let snap = build_snapshot_with(&a, None, 10_000, app, &labels, 20, String::new());
            screen(app, &snap, 80)
        };
        let s = narrow(&App::default());
        for key in ["q quit", "space pause", "a active", "+- window"] {
            assert!(s.contains(key), "{key}: {s}");
        }
        let busy = App {
            has_totals: true,
            paused: true,
            filter: "a-rather-long-filter-text".into(),
            ..App::default()
        };
        let s = narrow(&busy);
        assert!(s.contains("[PAUSED]") && s.contains("q quit"), "{s}");
        assert!(s.contains("space pause"), "{s}");
        // with totals and no filter the key for them fits too
        let totals = App {
            has_totals: true,
            ..App::default()
        };
        let s = narrow(&totals);
        assert!(s.contains("t totals"), "{s}");
    }

    #[test]
    fn each_disk_has_its_own_tab_and_table() {
        let a = agg();
        let mut app = App::default();
        let s0 = render(&app, &a);
        assert!(s0.contains("Disk 0 C:") && s0.contains("Disk 2 E:"));
        assert!(s0.contains("boot.bin") && !s0.contains("movie.mkv"));
        app.on_key(KeyCode::Right, &[0, 2]);
        let s2 = render(&app, &a);
        assert!(s2.contains("movie.mkv") && !s2.contains("boot.bin"));
        assert!(s2.contains("status-line"));
    }

    #[test]
    fn process_view_and_filter() {
        let a = agg();
        let mut app = App::default();
        app.on_key(KeyCode::Char('p'), &[0, 2]);
        assert!(render(&app, &a).contains("svc.exe"));
        app.on_key(KeyCode::Char('/'), &[0, 2]);
        for c in "nomatch".chars() {
            app.on_key(KeyCode::Char(c), &[0, 2]);
        }
        app.on_key(KeyCode::Enter, &[0, 2]);
        assert!(!app.editing);
        assert!(!render(&app, &a).contains("svc.exe"));
        app.on_key(KeyCode::Char('c'), &[0, 2]);
        assert!(render(&app, &a).contains("svc.exe"));
    }

    fn typed(app: &mut App, text: &str) {
        app.on_key(KeyCode::Char('/'), &[0, 2]);
        for c in text.chars() {
            app.on_key(KeyCode::Char(c), &[0, 2]);
        }
        app.on_key(KeyCode::Enter, &[0, 2]);
    }

    #[test]
    fn the_filter_box_speaks_the_unified_language() {
        let a = agg();
        // files view of disk 0
        for (text, shows) in [
            ("pid=5", true),
            ("pid=6", false),
            ("pname=SVC.EXE", true),
            ("pname=svc", false),
            ("pname~svc", true),
            ("path~sys", true),
            ("path~video", false),
            ("boot", true),
            ("svc", true), // a bare word also reads the process name
            ("pid=5 pid=6 path~sys", true),
            ("pid=5 path~video", false),
        ] {
            let mut app = App::default();
            typed(&mut app, text);
            let out = render(&app, &a);
            assert_eq!(out.contains("boot.bin"), shows, "files: {text}");
            assert!(!out.contains("filter not applied"), "{text}");
        }
        // process view: path terms are ignored, as in the CLI
        let mut app = App::default();
        app.on_key(KeyCode::Char('p'), &[0, 2]);
        typed(&mut app, "path~nothing");
        assert!(render(&app, &a).contains("svc.exe"));
        let mut app = App::default();
        app.on_key(KeyCode::Char('p'), &[0, 2]);
        typed(&mut app, "pid=6");
        assert!(!render(&app, &a).contains("svc.exe"));
    }

    #[test]
    fn a_malformed_filter_filters_nothing_and_says_why() {
        let a = agg();
        let mut app = App::default();
        typed(&mut app, "size~5");
        let out = render(&app, &a);
        assert!(out.contains("boot.bin"), "unfiltered");
        assert!(out.contains("filter not applied"), "{out}");
        assert!(out.contains("unknown key"), "{out}");
        // fixing the text removes the message
        app.on_key(KeyCode::Char('c'), &[0, 2]);
        assert!(!render(&app, &a).contains("filter not applied"));
    }

    #[test]
    fn status_line_joins_the_error_and_the_status() {
        let mut snap = Snapshot {
            disks: Vec::new(),
            status: "s".into(),
            filter_error: None,
        };
        assert_eq!(status_line(&snap), "s");
        snap.filter_error = Some("bad".into());
        assert_eq!(status_line(&snap), "filter not applied: bad  s");
    }

    #[test]
    fn keys_navigate_wrap_and_quit() {
        let mut app = App::default();
        let ids = [0, 2, 3];
        app.on_key(KeyCode::Left, &ids);
        assert_eq!(app.selected, Some(3)); // wraps backwards from the first tab
        app.on_key(KeyCode::Right, &ids);
        assert_eq!(app.selected, Some(0));
        app.on_key(KeyCode::Char('s'), &ids);
        assert_eq!(app.sort, SortBy::Iops);
        for _ in 0..100 {
            app.on_key(KeyCode::Char('+'), &ids);
        }
        assert_eq!(app.window, 300);
        for _ in 0..100 {
            app.on_key(KeyCode::Char('-'), &ids);
        }
        assert_eq!(app.window, 1);
        app.on_key(KeyCode::Char('q'), &ids);
        assert!(app.quit);
        app.on_key(KeyCode::Right, &[]); // no disks: must not panic
    }

    #[test]
    fn typing_q_while_editing_does_not_quit() {
        let mut app = App::default();
        app.on_key(KeyCode::Char('/'), &[]);
        app.on_key(KeyCode::Char('q'), &[]);
        assert!(!app.quit);
        assert_eq!(app.filter, "q");
    }

    #[test]
    fn empty_aggregator_renders_waiting_message() {
        let a = Aggregator::new(Config::default());
        let s = render(&App::default(), &a);
        assert!(s.contains("Waiting for disk activity"));
    }

    #[test]
    fn space_toggles_pause_and_the_help_line_says_so() {
        let a = agg();
        let mut app = App::default();
        assert!(!render(&app, &a).contains("[PAUSED]"));
        app.on_key(KeyCode::Char(' '), &[0, 2]);
        assert!(app.paused);
        assert!(render(&app, &a).contains("[PAUSED]"));
        app.on_key(KeyCode::Char(' '), &[0, 2]);
        assert!(!app.paused);
        assert!(!render(&app, &a).contains("[PAUSED]"));
    }

    #[test]
    fn space_while_editing_the_filter_is_text_not_a_pause() {
        let mut app = App::default();
        app.on_key(KeyCode::Char('/'), &[]);
        app.on_key(KeyCode::Char('a'), &[]);
        app.on_key(KeyCode::Char(' '), &[]);
        app.on_key(KeyCode::Char('b'), &[]);
        assert!(!app.paused);
        assert_eq!(app.filter, "a b");
        app.on_key(KeyCode::Enter, &[]);
        app.on_key(KeyCode::Char(' '), &[]);
        assert!(app.paused, "after editing, Space pauses again");
    }

    #[test]
    fn paused_clock_is_frozen_until_resumed() {
        let mut frozen = None;
        assert_eq!(effective_now(false, &mut frozen, 100), 100);
        assert_eq!(effective_now(true, &mut frozen, 200), 200);
        assert_eq!(
            effective_now(true, &mut frozen, 900),
            200,
            "stays at the pause instant"
        );
        assert_eq!(effective_now(false, &mut frozen, 1000), 1000);
        assert_eq!(
            effective_now(true, &mut frozen, 1100),
            1100,
            "a new pause starts afresh"
        );
    }

    #[test]
    fn view_keys_set_the_view() {
        let mut app = App::default();
        app.on_key(KeyCode::Char('p'), &[]);
        assert_eq!(app.view, View::Processes);
        app.on_key(KeyCode::Char('f'), &[]);
        assert_eq!(app.view, View::Files);
    }

    #[test]
    fn filter_editing_backspace_and_length_cap() {
        let mut app = App::default();
        app.on_key(KeyCode::Char('/'), &[]);
        for c in "abc".chars() {
            app.on_key(KeyCode::Char(c), &[]);
        }
        app.on_key(KeyCode::Backspace, &[]);
        assert_eq!(app.filter, "ab");
        for _ in 0..100 {
            app.on_key(KeyCode::Char('x'), &[]);
        }
        assert_eq!(app.filter.chars().count(), 64);
    }

    #[test]
    fn file_filter_applies_in_files_view() {
        let a = agg();
        let with = |f: &str| App {
            filter: f.into(),
            ..App::default()
        };
        assert!(render(&with("boot"), &a).contains("boot.bin"));
        assert!(!render(&with("zzz"), &a).contains("boot.bin"));
    }

    #[test]
    fn snapshot_rates_are_bytes_over_window() {
        let a = agg();
        let app = App::default(); // window 5 s
        let snap = build_snapshot_with(&a, None, 10_000, &app, &HashMap::new(), 5, String::new());
        let d0 = &snap.disks[0];
        assert!((d0.read_bps - 1_048_576.0 / 5.0).abs() < 1e-6);
        assert_eq!(d0.write_bps, 0.0);
        assert!(render(&app, &a).contains("204.8 KB/s"));
    }

    #[test]
    fn write_rates_come_from_the_rows_not_the_summary() {
        let mut a = Aggregator::new(Config::default());
        for (file, bytes) in [("D:/a.bin", 2_097_152u64), ("D:/b.bin", 1_048_576)] {
            a.record(&IoEvent {
                volume: None,
                latency_us: None,
                ts_ms: 10_000,
                disk: 4,
                pid: 1,
                process: Arc::from("w.exe"),
                file: Some(Arc::from(file)),
                kind: IoKind::Write,
                bytes,
            });
        }
        let app = App::default();
        let snap = build_snapshot_with(&a, None, 10_000, &app, &HashMap::new(), 5, String::new());
        assert!((snap.disks[0].write_bps - 3_145_728.0 / 5.0).abs() < 1e-6);
        let s = render(&app, &a);
        assert!(s.contains("409.6 KB/s"), "row a missing");
        assert!(s.contains("204.8 KB/s"), "row b missing");
    }

    fn event(disk: u32, ts_ms: u64, pid: u32, file: &str, bytes: u64) -> IoEvent {
        IoEvent {
            volume: None,
            latency_us: None,
            ts_ms,
            disk,
            pid,
            process: Arc::from(format!("p{pid}.exe")),
            file: Some(Arc::from(file)),
            kind: IoKind::Write,
            bytes,
        }
    }

    /// Disk 0: an old heavy write and a fresh small one. Disk 2: only old traffic.
    fn old_and_new() -> (Aggregator, Cumulative) {
        let mut a = Aggregator::new(Config::default());
        let mut c = Cumulative::new(0);
        for e in [
            event(0, 1_000, 1, "C:\\old.bin", 3 * 1_048_576),
            event(2, 1_000, 3, "E:\\gone.bin", 1_048_576),
            event(0, 100_000, 2, "C:\\new.bin", 1_048_576),
        ] {
            a.record(&e);
            c.record(&e);
        }
        (a, c)
    }

    fn render_at(app: &App, a: &Aggregator, c: &Cumulative) -> String {
        let labels = HashMap::new();
        let snap = build_snapshot_with(a, Some(c), 100_000, app, &labels, 20, String::new());
        screen(app, &snap, 120)
    }

    #[test]
    fn the_totals_view_shows_totals_since_the_start_without_rates() {
        let (a, c) = old_and_new();
        let mut app = App {
            has_totals: true,
            ..App::default()
        };
        let windowed = render_at(&app, &a, &c);
        assert!(windowed.contains("new.bin") && !windowed.contains("old.bin"));
        assert!(
            windowed.contains("IOPS") && windowed.contains("t totals"),
            "{windowed}"
        );
        app.on_key(KeyCode::Char('t'), &[0, 2]);
        let s = render_at(&app, &a, &c);
        assert!(s.contains("old.bin") && s.contains("new.bin"), "{s}");
        assert!(s.contains("total read 0 B   write 4.0 MB   2 ops"), "{s}");
        assert!(s.contains("since start 100s"), "{s}");
        assert!(s.contains("3.0 MB") && !s.contains("MB/s"), "{s}");
        assert!(s.contains("OPS") && !s.contains("IOPS"), "{s}");
    }

    #[test]
    fn t_does_nothing_without_collected_totals() {
        let mut app = App::default();
        app.on_key(KeyCode::Char('t'), &[0]);
        assert!(!app.totals);
        assert!(!render(&app, &agg()).contains("t totals"));
    }

    #[test]
    fn active_only_hides_idle_rows_and_idle_tabs_but_keeps_the_selected_one() {
        let (a, c) = old_and_new();
        let mut app = App {
            has_totals: true,
            totals: true,
            ..App::default()
        };
        assert!(render_at(&app, &a, &c).contains("Disk 2"));
        app.on_key(KeyCode::Char('a'), &[0, 2]);
        assert!(app.active_only);
        let s = render_at(&app, &a, &c);
        assert!(s.contains("new.bin") && !s.contains("old.bin"), "{s}");
        assert!(!s.contains("Disk 2"), "{s}");
        assert!(s.contains("active only"), "{s}");
        // the totals of the disk still include what is hidden
        assert!(s.contains("write 4.0 MB"), "{s}");
        app.selected = Some(2);
        let s = render_at(&app, &a, &c);
        assert!(s.contains("Disk 2") && !s.contains("gone.bin"), "{s}");
        // window view: an aggregator with nothing recent says why nothing is listed
        app.selected = None;
        app.totals = false;
        let snap = build_snapshot_with(&a, None, 200_000, &app, &HashMap::new(), 5, String::new());
        assert!(snap.disks.is_empty());
        let text = screen(&app, &snap, 110);
        assert!(text.contains("No disk had I/O in the last 3s"), "{text}");
    }

    #[test]
    fn active_in_the_tui_means_the_last_seconds_not_the_window() {
        let mut a = Aggregator::new(Config::default());
        let mut c = Cumulative::with_cap(0, 1);
        for e in [
            event(0, 90_000, 1, "C:\\stopped.bin", 5 * 1_048_576),
            event(2, 90_000, 3, "E:\\gone.bin", 1024),
            event(0, 100_000, 2, "C:\\running.bin", 1024),
        ] {
            a.record(&e);
            c.record(&e);
        }
        let mut app = App {
            window: 60,
            has_totals: true,
            ..App::default()
        };
        let s = render_at(&app, &a, &c);
        assert!(s.contains("stopped.bin") && s.contains("Disk 2"), "{s}");
        app.active_only = true;
        let s = render_at(&app, &a, &c);
        assert!(
            s.contains("running.bin") && !s.contains("stopped.bin"),
            "{s}"
        );
        assert!(!s.contains("Disk 2") && !s.contains("<other>"), "{s}");
        // the running file was folded in the totals: the <other> row stands for it
        app.totals = true;
        let s = render_at(&app, &a, &c);
        assert!(s.contains("<other>") && !s.contains("stopped.bin"), "{s}");
        assert!(s.contains("small names in <other>"), "{s}");
        let (a, c) = old_and_new();
        assert!(!render_at(&app, &a, &c).contains("small names"));
    }

    #[test]
    fn paused_totals_are_a_frozen_copy_until_resumed() {
        let mut live = Cumulative::new(0);
        live.record(&event(0, 1_000, 1, "C:\\a", 1));
        let mut frozen = None;
        let at_pause = effective_totals(true, &mut frozen, &live)
            .totals(Scope::Disk(0))
            .write_bytes;
        live.record(&event(0, 2_000, 1, "C:\\a", 10));
        let held = effective_totals(true, &mut frozen, &live)
            .totals(Scope::Disk(0))
            .write_bytes;
        assert_eq!((at_pause, held), (1, 1));
        let resumed = effective_totals(false, &mut frozen, &live)
            .totals(Scope::Disk(0))
            .write_bytes;
        assert_eq!(resumed, 11);
        assert!(frozen.is_none());
    }

    #[test]
    fn the_summary_line_names_the_sort_order() {
        let (a, c) = old_and_new();
        let mut app = App::default();
        assert!(render_at(&app, &a, &c).contains("sort bytes"));
        app.sort = SortBy::Iops;
        assert!(render_at(&app, &a, &c).contains("sort iops"));
    }

    #[cfg(windows)]
    #[test]
    fn the_status_says_where_the_helper_connection_stands() {
        use crate::live::{HelperState, Link};
        use diskwatch_etw::session::CollectorStats;
        use diskwatch_ipc::collector::proto::Fault;
        let stats = CollectorStats {
            backpressure_drops: 7,
            ..CollectorStats::default()
        };
        let plain = "lost by ETW: ?  dropped: 7  unnamed: 0  unmapped: 0";
        assert_eq!(status_text(Some(&stats), None), plain);
        assert_eq!(status_text(None, None), "");
        let state = |link| HelperState {
            link,
            folded: 0,
            dropped: 0,
            skipped: 0,
            late: 0,
        };
        let s = status_text(None, Some(state(Link::Connecting)));
        assert!(
            s.starts_with("connecting to the administrator helper"),
            "{s}"
        );
        let s = status_text(Some(&stats), Some(state(Link::Connected)));
        assert_eq!(s, format!("helper connected  {plain}"));
        let s = status_text(
            Some(&stats),
            Some(HelperState {
                folded: 1,
                dropped: 2,
                skipped: 3,
                ..state(Link::Connected)
            }),
        );
        assert!(
            s.ends_with(
                "  folded into <other>: 1  dropped by the helper: 2  outside the history: 3"
            ),
            "{s}"
        );
        let s = status_text(Some(&stats), Some(state(Link::Lost(Fault::TraceLost))));
        assert_eq!(
            s,
            "NO NEW DATA: ETW tracing in the helper stopped (q quits; start again to retry)"
        );
    }

    #[test]
    fn an_unknown_process_has_a_dash_for_its_pid() {
        let mut a = Aggregator::new(Config::default());
        a.record(&IoEvent {
            volume: None,
            latency_us: None,
            ts_ms: 10_000,
            disk: 0,
            pid: diskwatch_core::NO_PID,
            process: Arc::from("<unknown>"),
            file: None,
            kind: IoKind::Read,
            bytes: 4096,
        });
        let screen = render(&App::default(), &a);
        assert!(screen.contains("<unknown>"), "{screen}");
        assert!(!screen.contains("4294967"), "{screen}");
    }
}
