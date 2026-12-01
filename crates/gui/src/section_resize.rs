//! Resizable sections of a disk panel (D55): the graph, the process table and the file table each
//! have a splitter handle below them. This module holds the pure rules (default, clamp, drag) and
//! the handle widget. The heights live in memory only, per disk, in `PanelState`; they are saved only when the
//! user turns on "Remember settings" (D59).

use crate::i18n::{t, Lang, Text};
use eframe::egui::{self, Sense, Ui};

/// Graph height before the user drags (px).
pub const GRAPH_DEFAULT: f32 = 90.0;
pub const GRAPH_MIN: f32 = 60.0;
pub const GRAPH_MAX: f32 = 600.0;
/// Body height of the process table before the user drags (px).
pub const PROC_DEFAULT: f32 = 170.0;
/// A table body never gets smaller than this (about two rows plus spacing).
pub const TABLE_MIN: f32 = 44.0;
/// The file table fills the spare room, between these two (px), until the user drags.
pub const FILE_DEFAULT_MIN: f32 = 140.0;
pub const FILE_DEFAULT_MAX: f32 = 420.0;
/// Room kept under the auto-sized file table.
pub const FILE_BOTTOM_GAP: f32 = 10.0;
/// Height of the handle strip.
pub const HANDLE_H: f32 = 10.0;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Section {
    Graph,
    Procs,
    Files,
}

/// What the user did with a handle in this frame.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Split {
    None,
    /// Dragged by this many pixels (positive = taller).
    Drag(f32),
    /// Double-clicked: back to the default.
    Reset,
}

/// The heights the user chose, per section. `None` = the default behaviour of before D55.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct SectionHeights {
    pub graph: Option<f32>,
    pub procs: Option<f32>,
    pub files: Option<f32>,
}

impl SectionHeights {
    fn slot(&mut self, s: Section) -> &mut Option<f32> {
        match s {
            Section::Graph => &mut self.graph,
            Section::Procs => &mut self.procs,
            Section::Files => &mut self.files,
        }
    }

    /// Apply what a handle reported. `base` is the height shown now, `min`/`max` the limits.
    pub fn apply(&mut self, s: Section, split: Split, base: f32, min: f32, max: f32) {
        match split {
            Split::None => {}
            Split::Reset => *self.slot(s) = None,
            Split::Drag(dy) => *self.slot(s) = Some(dragged(base, dy, min, max)),
        }
    }
}

/// A usable viewport height: finite and not negative (zero when the size is unknown).
pub fn sane_viewport(v: f32) -> f32 {
    if v.is_finite() {
        v.max(0.0)
    } else {
        0.0
    }
}

/// `v` limited to `min..=max`; a NaN or infinite `v` falls back to `min`, and `max < min` is
/// treated as `max == min`.
pub fn clamp_to(v: f32, min: f32, max: f32) -> f32 {
    let max = if max.is_finite() { max.max(min) } else { min };
    if v.is_finite() {
        v.clamp(min, max)
    } else {
        min
    }
}

/// Limits of the graph: 60..=600 px, and never taller than the visible window (but 60 at least).
pub fn graph_limits(viewport: f32) -> (f32, f32) {
    (
        GRAPH_MIN,
        sane_viewport(viewport).clamp(GRAPH_MIN, GRAPH_MAX),
    )
}

/// Limits of a table body: about two rows up to the visible window (two rows at least).
pub fn table_limits(viewport: f32) -> (f32, f32) {
    (TABLE_MIN, sane_viewport(viewport).max(TABLE_MIN))
}

pub fn graph_height(over: Option<f32>, viewport: f32) -> f32 {
    match over {
        None => GRAPH_DEFAULT,
        Some(h) => {
            let (lo, hi) = graph_limits(viewport);
            clamp_to(h, lo, hi)
        }
    }
}

/// The nominal body height of the process table.
pub fn proc_height(over: Option<f32>, viewport: f32) -> f32 {
    match over {
        None => PROC_DEFAULT,
        Some(h) => {
            let (lo, hi) = table_limits(viewport);
            clamp_to(h, lo, hi)
        }
    }
}

/// The file table before any drag: the spare room (`avail`) less a gap, 140..=420 px.
pub fn file_default(avail: f32) -> f32 {
    clamp_to(
        if avail.is_finite() {
            avail - FILE_BOTTOM_GAP
        } else {
            0.0
        },
        FILE_DEFAULT_MIN,
        FILE_DEFAULT_MAX,
    )
}

pub fn file_height(over: Option<f32>, avail: f32, viewport: f32) -> f32 {
    match over {
        None => file_default(avail),
        Some(h) => {
            let (lo, hi) = table_limits(viewport);
            clamp_to(h, lo, hi)
        }
    }
}

/// Height a table body really has when it is not fixed: it shrinks to its rows.
pub fn shown_height(nominal: f32, content: f32, min: f32) -> f32 {
    let content = if content.is_finite() { content } else { 0.0 };
    nominal.min(content).max(min.min(nominal))
}

/// The new height after dragging a handle by `dy`.
pub fn dragged(base: f32, dy: f32, min: f32, max: f32) -> f32 {
    let dy = if dy.is_finite() { dy } else { 0.0 };
    let base = if base.is_finite() { base } else { min };
    clamp_to(base + dy, min, max)
}

/// The handle strip: a thin line with grip dots. Drag to resize, double-click to reset.
pub fn handle(ui: &mut Ui, lang: Lang, salt: &str) -> Split {
    let width = if ui.available_width().is_finite() {
        ui.available_width().max(8.0)
    } else {
        8.0
    };
    let (rect, _) = ui.allocate_exact_size(egui::vec2(width, HANDLE_H), Sense::hover());
    let hint = t(lang, Text::ResizeHint);
    let resp = ui.interact(
        rect,
        ui.id().with(("splitter", salt)),
        Sense::click_and_drag(),
    );
    resp.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Other, true, hint));
    let resp = resp
        .on_hover_cursor(egui::CursorIcon::ResizeVertical)
        .on_hover_text(hint);
    let active = resp.hovered() || resp.dragged();
    let visuals = ui.visuals();
    let color = if active {
        visuals.widgets.hovered.fg_stroke.color
    } else {
        visuals.weak_text_color()
    };
    let p = ui.painter();
    let y = rect.center().y;
    p.line_segment(
        [egui::pos2(rect.left(), y), egui::pos2(rect.right(), y)],
        egui::Stroke::new(if active { 2.0_f32 } else { 1.0_f32 }, color),
    );
    for i in -1..=1 {
        p.circle_filled(egui::pos2(rect.center().x + i as f32 * 8.0, y), 2.0, color);
    }
    if resp.double_clicked() {
        Split::Reset
    } else if resp.dragged() && resp.drag_delta().y != 0.0 {
        Split::Drag(resp.drag_delta().y)
    } else {
        Split::None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_the_old_fixed_values() {
        assert_eq!(graph_height(None, 800.0), 90.0);
        assert_eq!(proc_height(None, 800.0), 170.0);
        assert_eq!(file_height(None, 500.0, 800.0), 420.0);
        assert_eq!(file_height(None, 300.0, 800.0), 290.0);
        assert_eq!(file_height(None, 100.0, 800.0), 140.0);
        assert_eq!(file_height(None, 5000.0, 800.0), 420.0);
    }

    #[test]
    fn graph_is_clamped() {
        assert_eq!(graph_height(Some(10.0), 800.0), 60.0);
        assert_eq!(graph_height(Some(9000.0), 800.0), 600.0);
        // a short window caps it, never below 60
        assert_eq!(graph_height(Some(500.0), 300.0), 300.0);
        assert_eq!(graph_height(Some(500.0), 20.0), 60.0);
    }

    #[test]
    fn tables_keep_two_rows_and_stay_in_the_window() {
        assert_eq!(proc_height(Some(1.0), 800.0), TABLE_MIN);
        assert_eq!(proc_height(Some(5000.0), 800.0), 800.0);
        assert_eq!(file_height(Some(5000.0), 100.0, 400.0), 400.0);
        // a tiny window still gives two rows
        assert_eq!(proc_height(Some(500.0), 10.0), TABLE_MIN);
    }

    #[test]
    fn bad_numbers_never_panic() {
        for bad in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY, -5.0, 0.0] {
            let g = graph_height(Some(bad), bad);
            assert!((GRAPH_MIN..=GRAPH_MAX).contains(&g), "{bad}: {g}");
            let p = proc_height(Some(bad), bad);
            assert!(p.is_finite() && p >= TABLE_MIN, "{bad}: {p}");
            let f = file_height(Some(bad), bad, bad);
            assert!(f.is_finite() && f >= TABLE_MIN, "{bad}: {f}");
            let d = file_default(bad);
            assert!((FILE_DEFAULT_MIN..=FILE_DEFAULT_MAX).contains(&d), "{bad}");
            assert!(dragged(bad, bad, 40.0, 100.0).is_finite());
        }
        assert_eq!(sane_viewport(f32::NAN), 0.0);
        assert_eq!(sane_viewport(-3.0), 0.0);
    }

    #[test]
    fn drag_adds_and_clamps() {
        assert_eq!(dragged(100.0, 30.0, 60.0, 600.0), 130.0);
        assert_eq!(dragged(100.0, -90.0, 60.0, 600.0), 60.0);
        assert_eq!(dragged(100.0, 9000.0, 60.0, 600.0), 600.0);
    }

    #[test]
    fn apply_sets_and_resets_one_section_only() {
        let mut s = SectionHeights::default();
        s.apply(Section::Procs, Split::Drag(50.0), 170.0, 44.0, 800.0);
        assert_eq!(s.procs, Some(220.0));
        assert_eq!((s.graph, s.files), (None, None));
        s.apply(Section::Graph, Split::Drag(-10.0), 90.0, 60.0, 600.0);
        assert_eq!(s.graph, Some(80.0));
        s.apply(Section::Procs, Split::Reset, 220.0, 44.0, 800.0);
        assert_eq!(s.procs, None);
        assert_eq!(s.graph, Some(80.0));
        s.apply(Section::Files, Split::None, 1.0, 1.0, 2.0);
        assert_eq!(s.files, None);
    }

    #[test]
    fn unfixed_table_shows_its_rows_up_to_the_nominal_height() {
        assert_eq!(shown_height(170.0, 80.0, 44.0), 80.0);
        assert_eq!(shown_height(170.0, 900.0, 44.0), 170.0);
        assert_eq!(shown_height(170.0, 0.0, 44.0), 44.0);
    }
}
