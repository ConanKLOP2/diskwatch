//! Terminal UI: one tab per disk. State, snapshot and drawing are pure (unit-tested with
//! ratatui's `TestBackend`); the event loop at the bottom is Windows-only glue.

use crate::render::{human_bytes, shorten_path};
use diskwatch_core::aggregate::{FileRow, ProcessRow};
use diskwatch_core::{Aggregator, Filter, SortBy};
use ratatui::crossterm::event::KeyCode;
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
    pub history: Vec<u64>,
    pub procs: Vec<ProcessRow>,
    pub files: Vec<FileRow>,
}

pub struct Snapshot {
    pub disks: Vec<DiskView>,
    pub status: String,
    /// Why the filter text was not applied (D69); the tables are then unfiltered.
    pub filter_error: Option<String>,
}

/// Build what the screen needs from the aggregator (no I/O).
pub fn build_snapshot(
    agg: &Aggregator,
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
    let disks = agg
        .disks()
        .into_iter()
        .map(|d| {
            let t = agg.disk_totals(d, now_ms, w);
            DiskView {
                disk: d,
                label: labels.get(&d).cloned().unwrap_or_default(),
                read_bps: t.counters.read_bytes as f64 / w as f64,
                write_bps: t.counters.write_bytes as f64 / w as f64,
                iops: t.iops(),
                history: agg
                    .history(d, now_ms, 60)
                    .iter()
                    .map(|(_, c)| c.bytes())
                    .collect(),
                procs: agg.top_processes(d, now_ms, w, app.sort, rows, &filter),
                files: agg.top_files(d, now_ms, w, app.sort, rows, &filter),
            }
        })
        .collect();
    Snapshot {
        disks,
        status,
        filter_error,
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
        f.render_widget(Paragraph::new("Waiting for disk activity..."), table_a);
        f.render_widget(Paragraph::new(snap.status.as_str()), foot_a);
        return;
    };

    f.render_widget(
        Paragraph::new(format!(
            "read {}/s   write {}/s   {:.0} IOPS   (window {}s, sort {})",
            human_bytes(dv.read_bps),
            human_bytes(dv.write_bps),
            dv.iops,
            app.window,
            if app.sort == SortBy::Bytes {
                "bytes"
            } else {
                "iops"
            }
        )),
        sum_a,
    );
    f.render_widget(
        Sparkline::default()
            .block(Block::default().borders(Borders::ALL).title("last 60 s"))
            .data(&dv.history),
        spark_a,
    );

    let w = app.window;
    let header_style = Style::default().add_modifier(Modifier::BOLD);
    let table = match app.view {
        View::Files => Table::new(
            dv.files.iter().map(|r| {
                Row::new(vec![
                    Cell::from(shorten_path(&r.path, 60)),
                    Cell::from(shorten_path(&r.process, 20)),
                    Cell::from(rate(r.counters.read_bytes, w)),
                    Cell::from(rate(r.counters.write_bytes, w)),
                    Cell::from(format!("{:.1}", r.counters.ops() as f64 / w.max(1) as f64)),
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
        .header(Row::new(["PATH", "PROCESS", "READ", "WRITE", "IOPS"]).style(header_style)),
        View::Processes => Table::new(
            dv.procs.iter().map(|r| {
                Row::new(vec![
                    Cell::from(r.pid.to_string()),
                    Cell::from(shorten_path(&r.process, 30)),
                    Cell::from(rate(r.counters.read_bytes, w)),
                    Cell::from(rate(r.counters.write_bytes, w)),
                    Cell::from(format!("{:.1}", r.counters.ops() as f64 / w.max(1) as f64)),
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
        .header(Row::new(["PID", "PROCESS", "READ", "WRITE", "IOPS"]).style(header_style)),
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
            "←/→ disk  f files  p processes  s sort  / filter{}  +/- window  space pause  q quit{}",
            if app.filter.is_empty() {
                String::new()
            } else {
                format!(" [{}]", app.filter)
            },
            if app.paused { "  [PAUSED]" } else { "" }
        )
    };
    f.render_widget(
        Paragraph::new(vec![Line::from(help), Line::from(status_line(snap))]),
        foot_a,
    );
}

/// Event loop. Restores the terminal on exit and on panic (`ratatui::init` installs the hook).
#[cfg(windows)]
pub fn run(live: &crate::live::Live, labels: &HashMap<u32, String>) -> std::io::Result<()> {
    use ratatui::crossterm::event::{self, Event, KeyEventKind};
    use std::time::Duration;

    let mut terminal = ratatui::init();
    let mut app = App::default();
    let mut frozen: Option<u64> = None;
    let result = (|| {
        while !app.quit {
            let status = live
                .stats()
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
            let snap = live
                .with(|agg, now| {
                    let at = effective_now(app.paused, &mut frozen, now);
                    build_snapshot(agg, at, &app, labels, 50, status)
                })
                .unwrap_or(Snapshot {
                    disks: Vec::new(),
                    status: String::new(),
                    filter_error: None,
                });
            terminal.draw(|f| draw(f, &app, &snap))?;
            if event::poll(Duration::from_millis(500))? {
                if let Event::Key(k) = event::read()? {
                    if k.kind == KeyEventKind::Press {
                        let ids: Vec<u32> = snap.disks.iter().map(|d| d.disk).collect();
                        app.on_key(k.code, &ids);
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

    fn render(app: &App, a: &Aggregator) -> String {
        let labels = HashMap::from([(0, "C:".to_string()), (2, "E:".to_string())]);
        let snap = build_snapshot(a, 10_000, app, &labels, 20, "status-line".into());
        let mut t = Terminal::new(TestBackend::new(110, 24)).unwrap();
        t.draw(|f| draw(f, app, &snap)).unwrap();
        let buf = t.backend().buffer().clone();
        buf.content().iter().map(|c| c.symbol()).collect::<String>()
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
        let snap = build_snapshot(&a, 10_000, &app, &HashMap::new(), 5, String::new());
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
        let snap = build_snapshot(&a, 10_000, &app, &HashMap::new(), 5, String::new());
        assert!((snap.disks[0].write_bps - 3_145_728.0 / 5.0).abs() < 1e-6);
        let s = render(&app, &a);
        assert!(s.contains("409.6 KB/s"), "row a missing");
        assert!(s.contains("204.8 KB/s"), "row b missing");
    }
}
