//! What a disk panel shows (D73): the graph's time range, the two table switches, "Active
//! only" and "Cumulative since start", and the direction (D135): all rows, only the rows that
//! read, or only the rows that write. The choices are per disk panel; the switches are off, and
//! the direction is "All", unless the user changes them.

use crate::cumulative::TotalRows;
use crate::graph_zoom::Span;
use crate::i18n::{t, Lang, Text};
use crate::source::{DiskTables, ACTIVE_SECS};
use crate::states::{fill, table_empty_text, DataState};
use crate::theme::secondary;
use diskwatch_core::Counters;
use eframe::egui::{self, Ui};
use std::borrow::Cow;

/// Which rows of the tables stay (D135): all of them, those that read, or those that write.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Direction {
    #[default]
    All,
    Reads,
    Writes,
}

impl Direction {
    pub const ALL: [Direction; 3] = [Direction::All, Direction::Reads, Direction::Writes];

    /// The word kept in the settings file.
    pub fn code(self) -> &'static str {
        match self {
            Direction::All => "all",
            Direction::Reads => "reads",
            Direction::Writes => "writes",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|d| d.code() == s)
    }

    /// Whether a row with these counters stays: it did at least one operation or moved a byte in
    /// that direction.
    pub fn keeps(self, c: &Counters) -> bool {
        match self {
            Direction::All => true,
            Direction::Reads => c.read_bytes > 0 || c.read_ops > 0,
            Direction::Writes => c.write_bytes > 0 || c.write_ops > 0,
        }
    }

    fn text(self) -> Text {
        match self {
            Direction::All => Text::DirAll,
            Direction::Reads => Text::DirReads,
            Direction::Writes => Text::DirWrites,
        }
    }
}

/// The view choices of a disk panel: interface choices only, so "Remember settings" may keep
/// them. The default is the plain view: two minutes, every row, no running totals.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ViewChoice {
    pub span: Span,
    pub active_only: bool,
    pub cumulative: bool,
    pub dir: Direction,
}

/// The rows the tables of a panel work on: the window rows or the totals, and with "Active
/// only" just those that did I/O in the last `ACTIVE_SECS` seconds. The default choice borrows
/// the tables as they are.
pub fn view_tables(all: &DiskTables, view: ViewChoice) -> Cow<'_, DiskTables> {
    if !view.active_only && !view.cumulative && view.dir == Direction::All {
        return Cow::Borrowed(all);
    }
    let (mut procs, mut files) = match (view.cumulative, &all.totals) {
        // the window rows: with "Active only" those that did I/O lately. Both these and the
        // totals picked their active rows before the cut for display
        (false, _) if view.active_only => (all.active_procs.clone(), all.active_files.clone()),
        (false, _) => (all.procs.clone(), all.files.clone()),
        (true, Some(t)) if view.active_only => (t.active_procs.clone(), t.active_files.clone()),
        (true, Some(t)) => (t.procs.clone(), t.files.clone()),
        // switched on just now: nothing is counted yet
        (true, None) => (Vec::new(), Vec::new()),
    };
    procs.retain(|r| view.dir.keeps(&r.counters));
    files.retain(|r| view.dir.keeps(&r.counters));
    Cow::Owned(DiskTables {
        procs,
        files,
        totals: all.totals.clone(),
        ..DiskTables::default()
    })
}

/// The message under an empty table. `all` is what the disk has before the two switches.
pub fn empty_message(
    lang: Lang,
    state: &DataState,
    filter: &str,
    window: u64,
    view: ViewChoice,
    all: &DiskTables,
) -> String {
    let collecting = matches!(state, DataState::Idle | DataState::Active);
    if collecting && filter.is_empty() {
        let had_rows = if view.cumulative {
            all.totals
                .as_ref()
                .is_some_and(|t| !t.procs.is_empty() || !t.files.is_empty())
        } else {
            !all.procs.is_empty() || !all.files.is_empty()
        };
        if view.dir != Direction::All && had_rows {
            return t(lang, Text::DirEmpty).to_string();
        }
        if view.active_only && had_rows {
            return fill(t(lang, Text::ActiveEmpty), &[&ACTIVE_SECS.to_string()]);
        }
        if view.cumulative {
            return t(lang, Text::TotalsEmpty).to_string();
        }
    }
    table_empty_text(lang, state, filter, window)
}

/// A number with its unit: `30 s`, or `30秒` where no space is written.
pub(crate) fn amount(lang: Lang, n: impl std::fmt::Display, unit: Text) -> String {
    let sep = if matches!(lang, Lang::Zh | Lang::Ja) {
        ""
    } else {
        " "
    };
    format!("{n}{sep}{}", t(lang, unit))
}

/// `45 s`, `3 min 20 s`, `2 h 5 min`.
pub fn duration_text(lang: Lang, secs: u64) -> String {
    let part = |n: u64, unit: Text| amount(lang, n, unit);
    if secs < 60 {
        part(secs, Text::Seconds)
    } else if secs < 3600 {
        format!(
            "{} {}",
            part(secs / 60, Text::Minutes),
            part(secs % 60, Text::Seconds)
        )
    } else {
        format!(
            "{} {}",
            part(secs / 3600, Text::Hours),
            part(secs % 3600 / 60, Text::Minutes)
        )
    }
}

/// A count short enough for a narrow column: `9999`, `12.3k`, `4.5M`, `7.0G`.
pub fn compact_count(n: u64) -> String {
    // precision loss above 2^53 is irrelevant for one decimal of a display count
    let f = n as f64;
    match n {
        0..=9_999 => n.to_string(),
        10_000..=999_999 => format!("{:.1}k", f / 1e3),
        1_000_000..=999_999_999 => format!("{:.1}M", f / 1e6),
        _ => format!("{:.1}G", f / 1e9),
    }
}

/// The lines under the switches in cumulative mode.
pub fn totals_lines(lang: Lang, totals: Option<&TotalRows>) -> Vec<String> {
    let secs = totals.map_or(0, |t| t.secs);
    let mut lines = vec![fill(
        t(lang, Text::TotalsFor),
        &[&duration_text(lang, secs)],
    )];
    if let Some(tr) = totals {
        if tr.missed_secs > 0 {
            lines.push(fill(
                t(lang, Text::TotalsMissed),
                &[&duration_text(lang, tr.missed_secs)],
            ));
        }
        if tr.late_ops > 0 {
            lines.push(fill(t(lang, Text::HelperLate), &[&tr.late_ops.to_string()]));
        }
        if tr.merged {
            lines.push(t(lang, Text::TotalsMerged).to_string());
        }
    }
    lines
}

/// The two switches of a panel, drawn into the row of the filter box so that a wide panel
/// loses no height to them.
pub fn switches(ui: &mut Ui, lang: Lang, view: &mut ViewChoice) {
    active_switch(ui, lang, view);
    cumulative_switch(ui, lang, view);
    direction_switch(ui, lang, view);
}

/// The width of `direction_switch`: its three buttons and the gaps between them.
pub fn direction_width(ui: &Ui, lang: Lang) -> f32 {
    let font = egui::TextStyle::Button.resolve(ui.style());
    let text: f32 = Direction::ALL
        .iter()
        .map(|d| {
            ui.fonts(|f| {
                f.layout_no_wrap(
                    t(lang, d.text()).to_string(),
                    font.clone(),
                    egui::Color32::WHITE,
                )
                .size()
                .x
            }) + ui.spacing().button_padding.x * 2.0
        })
        .sum();
    text + ui.spacing().item_spacing.x * 2.0
}

/// "All | Reads | Writes": which rows the tables keep (D135).
pub fn direction_switch(ui: &mut Ui, lang: Lang, view: &mut ViewChoice) {
    ui.horizontal(|ui| {
        for d in Direction::ALL {
            ui.selectable_value(&mut view.dir, d, t(lang, d.text()))
                .on_hover_text(t(lang, Text::DirTip));
        }
    });
}

/// The "Active only" switch.
pub fn active_switch(ui: &mut Ui, lang: Lang, view: &mut ViewChoice) {
    ui.checkbox(&mut view.active_only, t(lang, Text::ActiveOnly))
        .on_hover_text(fill(
            t(lang, Text::ActiveOnlyTip),
            &[&ACTIVE_SECS.to_string()],
        ));
}

/// The "Cumulative since start" switch.
pub fn cumulative_switch(ui: &mut Ui, lang: Lang, view: &mut ViewChoice) {
    ui.checkbox(&mut view.cumulative, t(lang, Text::Cumulative))
        .on_hover_text(t(lang, Text::CumulativeTip));
}

/// Under that row, in cumulative mode: what the totals cover and "Reset totals". Returns true
/// when the button was pressed.
pub fn totals_note(ui: &mut Ui, lang: Lang, view: ViewChoice, tables: Option<&DiskTables>) -> bool {
    if !view.cumulative {
        return false;
    }
    let mut reset = false;
    ui.horizontal_wrapped(|ui| {
        for line in totals_lines(lang, tables.and_then(|t| t.totals.as_deref())) {
            ui.add(egui::Label::new(secondary(ui, line)).wrap());
        }
        reset = ui
            .add(egui::Button::new(t(lang, Text::ResetTotals)).small())
            .clicked();
    });
    reset
}

#[cfg(test)]
mod tests {
    use super::*;
    use diskwatch_core::aggregate::{FileRow, ProcessRow};
    use diskwatch_core::Counters;
    use std::sync::Arc;

    fn proc_(pid: u32) -> ProcessRow {
        ProcessRow {
            pid,
            process: Arc::from("p"),
            counters: Counters::default(),
        }
    }

    fn file(path: &str) -> FileRow {
        FileRow {
            path: Arc::from(path),
            pid: 1,
            process: Arc::from("p"),
            counters: Counters::default(),
        }
    }

    fn tables() -> DiskTables {
        DiskTables {
            procs: vec![proc_(1), proc_(2)],
            files: vec![file("a"), file("b")],
            active_procs: vec![proc_(2)],
            active_files: vec![file("b")],
            totals: Some(Arc::new(TotalRows {
                procs: vec![proc_(1), proc_(3), proc_(4)],
                files: vec![file("old")],
                active_procs: vec![proc_(3)],
                secs: 90,
                ..TotalRows::default()
            })),
            volumes: Vec::new(),
        }
    }

    fn pids(t: &DiskTables) -> Vec<u32> {
        t.procs.iter().map(|r| r.pid).collect()
    }

    fn view(active_only: bool, cumulative: bool) -> ViewChoice {
        ViewChoice {
            active_only,
            cumulative,
            ..ViewChoice::default()
        }
    }

    #[test]
    fn both_switches_are_off_by_default_and_the_tables_are_untouched() {
        assert_eq!(ViewChoice::default(), view(false, false));
        let all = tables();
        let shown = view_tables(&all, ViewChoice::default());
        assert!(matches!(shown, Cow::Borrowed(_)));
        assert_eq!(pids(&shown), vec![1, 2]);
    }

    #[test]
    fn the_switches_choose_the_rows() {
        let all = tables();
        let active = view_tables(&all, view(true, false));
        assert_eq!(pids(&active), vec![2]);
        assert_eq!(active.files.len(), 1);
        assert_eq!(&*active.files[0].path, "b");
        let total = view_tables(&all, view(false, true));
        assert_eq!(pids(&total), vec![1, 3, 4]);
        assert_eq!(&*total.files[0].path, "old");
        // the line under the switches reads how long the totals span from the shown tables
        assert_eq!(total.totals.as_ref().map(|t| t.secs), Some(90));
        let both = view_tables(&all, view(true, true));
        assert_eq!(pids(&both), vec![3]);
        assert!(both.files.is_empty());
        let mut waiting = tables();
        waiting.totals = None;
        let shown = view_tables(&waiting, view(false, true));
        assert!(shown.procs.is_empty() && shown.files.is_empty());
    }

    #[test]
    fn the_empty_message_says_why() {
        let all = tables();
        let msg = |v, filter: &str, state: DataState, all: &DiskTables| {
            empty_message(Lang::En, &state, filter, 5, v, all)
        };
        let plain = table_empty_text(Lang::En, &DataState::Active, "", 5);
        assert_eq!(msg(view(false, false), "", DataState::Active, &all), plain);
        assert_eq!(
            msg(view(true, false), "", DataState::Active, &all),
            "No process or file had I/O in the last 3 s."
        );
        let nothing = DiskTables::default();
        assert_eq!(
            msg(view(true, false), "", DataState::Active, &nothing),
            plain
        );
        assert_eq!(
            msg(view(false, true), "", DataState::Idle, &nothing),
            "Nothing counted yet."
        );
        // a filter or a state without data keeps its own message
        for (filter, state) in [("x", DataState::Active), ("", DataState::NoAdmin)] {
            assert_eq!(
                msg(view(true, true), filter, state.clone(), &all),
                table_empty_text(Lang::En, &state, filter, 5)
            );
        }
    }

    #[test]
    fn durations_and_counts_stay_short() {
        assert_eq!(duration_text(Lang::En, 0), "0 s");
        assert_eq!(duration_text(Lang::En, 59), "59 s");
        assert_eq!(duration_text(Lang::En, 200), "3 min 20 s");
        assert_eq!(duration_text(Lang::En, 7500), "2 h 5 min");
        assert_eq!(duration_text(Lang::Vi, 61), "1 phút 1 giây");
        assert_eq!(duration_text(Lang::Zh, 3600), "1小时 0分");
        assert!(duration_text(Lang::En, u64::MAX).ends_with("min"));
        assert_eq!(compact_count(9_999), "9999");
        assert_eq!(compact_count(12_345), "12.3k");
        assert_eq!(compact_count(4_500_000), "4.5M");
        assert_eq!(compact_count(7_000_000_000), "7.0G");
        assert!(compact_count(u64::MAX).ends_with('G'));
    }

    #[test]
    fn the_totals_lines_name_what_is_incomplete() {
        let mut tr = TotalRows {
            secs: 125,
            ..TotalRows::default()
        };
        assert_eq!(
            totals_lines(Lang::En, Some(&tr)),
            vec!["Totals over 2 min 5 s (amounts, not rates)."]
        );
        tr.missed_secs = 7;
        tr.merged = true;
        tr.late_ops = 41;
        let lines = totals_lines(Lang::En, Some(&tr));
        assert_eq!(lines.len(), 4);
        assert!(lines[2].contains("41 operations"), "{lines:?}");
        assert!(lines[1].contains("7 s"), "{lines:?}");
        assert!(lines[3].contains("<other>"), "{lines:?}");
        assert_eq!(totals_lines(Lang::En, None).len(), 1);
    }

    #[test]
    fn the_empty_message_looks_at_both_tables_of_the_view() {
        let only_files = DiskTables {
            files: vec![file("a")],
            ..DiskTables::default()
        };
        let only_procs = DiskTables {
            procs: vec![proc_(1)],
            ..DiskTables::default()
        };
        let totals = |procs: Vec<ProcessRow>, files: Vec<FileRow>| DiskTables {
            totals: Some(Arc::new(TotalRows {
                procs,
                files,
                ..TotalRows::default()
            })),
            ..DiskTables::default()
        };
        let said = |v, all: &DiskTables| empty_message(Lang::En, &DataState::Active, "", 5, v, all);
        let quiet = "No process or file had I/O in the last 3 s.";
        for all in [&only_files, &only_procs] {
            assert_eq!(said(view(true, false), all), quiet);
        }
        for all in [
            totals(vec![proc_(1)], Vec::new()),
            totals(Vec::new(), vec![file("a")]),
        ] {
            assert_eq!(said(view(true, true), &all), quiet);
        }
        assert_eq!(
            said(view(true, true), &totals(Vec::new(), Vec::new())),
            "Nothing counted yet."
        );
        assert_eq!(duration_text(Lang::En, 60), "1 min 0 s");
    }

    fn mover(pid: u32, read: u64, write: u64) -> ProcessRow {
        ProcessRow {
            pid,
            process: Arc::from("p"),
            counters: Counters {
                read_bytes: read,
                write_bytes: write,
                ..Counters::default()
            },
        }
    }

    #[test]
    fn the_direction_keeps_only_rows_that_read_or_write() {
        let all = DiskTables {
            procs: vec![mover(1, 5, 0), mover(2, 0, 7), mover(3, 1, 1)],
            ..DiskTables::default()
        };
        let with = |dir| ViewChoice {
            dir,
            ..ViewChoice::default()
        };
        // "All" borrows the tables as they are
        assert!(matches!(
            view_tables(&all, with(Direction::All)),
            Cow::Borrowed(_)
        ));
        assert_eq!(pids(&view_tables(&all, with(Direction::Reads))), [1, 3]);
        assert_eq!(pids(&view_tables(&all, with(Direction::Writes))), [2, 3]);
        // it works on the window rows without "Active only", and on top of both switches
        let both = ViewChoice {
            dir: Direction::Writes,
            cumulative: true,
            ..ViewChoice::default()
        };
        assert!(pids(&view_tables(&tables(), both)).is_empty());
    }

    #[test]
    fn an_empty_table_says_when_the_direction_hid_the_rows() {
        let all = DiskTables {
            procs: vec![mover(1, 5, 0)],
            ..DiskTables::default()
        };
        let view = ViewChoice {
            dir: Direction::Writes,
            ..ViewChoice::default()
        };
        let said = |all: &DiskTables| empty_message(Lang::En, &DataState::Active, "", 5, view, all);
        assert!(said(&all).contains("Reads / Writes"));
        // nothing to hide: the usual message
        assert!(!said(&DiskTables::default()).contains("Reads / Writes"));
    }

    #[test]
    fn the_direction_has_a_code_that_reads_back() {
        for d in Direction::ALL {
            assert_eq!(Direction::parse(d.code()), Some(d));
        }
        assert_eq!(Direction::parse("both"), None);
        assert_eq!(Direction::default(), Direction::All);
    }
}
