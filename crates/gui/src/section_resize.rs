//! Resizable sections of a disk panel (D55, D62): the graph, the process table and the file table
//! each have a splitter handle below them; a drag trades height with the next open section, so
//! the total stays. This module holds the pure rules (default, clamp, pair drag) and the handle
//! widget. The heights live in memory only, per disk, in `PanelState`; they are saved only when the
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
/// Height of the handle strip: the whole strip is the hit area (about 12 px, reduced from 22 at the
/// user's request, D101), the visible line in
/// its middle is thin (D62).
pub const HANDLE_H: f32 = 12.0;
/// Arrow-key step of a focused handle, and with Shift (px).
pub const KEY_STEP: f32 = 12.0;
pub const KEY_STEP_BIG: f32 = 48.0;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Section {
    Graph,
    Procs,
    Files,
}

impl Section {
    pub const ALL: [Section; 3] = [Section::Graph, Section::Procs, Section::Files];

    pub fn index(self) -> usize {
        match self {
            Section::Graph => 0,
            Section::Procs => 1,
            Section::Files => 2,
        }
    }

    /// The accessible name of the handle below this section, and the name in the drag label.
    pub fn name(self) -> Text {
        match self {
            Section::Graph => Text::GraphHeight,
            Section::Procs => Text::ProcsHeight,
            Section::Files => Text::FilesHeight,
        }
    }

    /// The smallest height of the section: the graph keeps its own minimum, a table body keeps
    /// two rows (its heading and column header are outside the body).
    pub fn limits(self, viewport: f32) -> (f32, f32) {
        match self {
            Section::Graph => graph_limits(viewport),
            _ => table_limits(viewport),
        }
    }
}

/// What the user did with a handle in this frame.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Split {
    None,
    /// Dragged (or stepped with the arrow keys) by this many pixels (positive = taller). The
    /// next open section gives or takes the same height.
    Drag(f32),
    /// "Fit to content": this section follows its rows again.
    Fit,
    /// Double-click, Home or Enter, "Reset heights": every section back to its default.
    Reset,
}

/// The heights the user chose, per section. `None` = the default: the section fits its
/// content.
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

    /// Apply what the handle below `from` reported. `shown` are the heights on screen now
    /// (graph, processes, files); `next` is the next open section below `from`, which gives or
    /// takes the height, so a drag moves the line between two sections and the total stays.
    pub fn apply(
        &mut self,
        from: Section,
        split: Split,
        next: Option<Section>,
        shown: [f32; 3],
        viewport: f32,
    ) {
        match split {
            Split::None => {}
            Split::Fit => *self.slot(from) = None,
            Split::Reset => *self = Self::default(),
            Split::Drag(dy) => {
                let (lo, hi) = from.limits(viewport);
                let up = shown[from.index()];
                match next {
                    Some(n) => {
                        let (nlo, nhi) = n.limits(viewport);
                        let (a, b) = pair_drag(up, shown[n.index()], dy, (lo, hi), (nlo, nhi));
                        *self.slot(from) = Some(a);
                        *self.slot(n) = Some(b);
                    }
                    None => *self.slot(from) = Some(dragged(up, dy, lo, hi)),
                }
            }
        }
    }
}

/// Move the line between two neighbours by `dy`: the upper one gets `dy` taller, the lower one
/// `dy` shorter, each within its limits, and the two always add up to what they did before.
/// When the limits cannot be met together nothing moves.
pub fn pair_drag(
    upper: f32,
    lower: f32,
    dy: f32,
    (umin, umax): (f32, f32),
    (lmin, lmax): (f32, f32),
) -> (f32, f32) {
    let fin = |v: f32, d: f32| if v.is_finite() { v } else { d };
    let (upper, lower) = (fin(upper, umin), fin(lower, lmin));
    let dy = fin(dy, 0.0);
    let total = upper + lower;
    let lo = umin.max(total - lmax);
    let hi = umax.min(total - lmin);
    if lo > hi {
        return (upper, lower);
    }
    let a = (upper + dy).clamp(lo, hi);
    (a, total - a)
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

/// `Graph height: 120 px`: what the drag label (and the screen reader) says.
pub fn height_label(lang: Lang, s: Section, h: f32) -> String {
    let h = if h.is_finite() { h.max(0.0) } else { 0.0 };
    format!("{}: {:.0} px", t(lang, s.name()), h)
}

fn focus_key() -> egui::Id {
    egui::Id::new("splitter-ids")
}

/// True while a splitter handle has the keyboard focus: the arrow keys then resize and must not
/// also move the selected table row.
pub fn has_focus(ctx: &egui::Context) -> bool {
    let Some(f) = ctx.memory(|m| m.focused()) else {
        return false;
    };
    ctx.data(|d| d.get_temp::<Vec<egui::Id>>(focus_key()))
        .is_some_and(|v| v.contains(&f))
}

/// The handle strip below section `s` (currently `shown` px tall): a thin line with grip dots in
/// a 22 px tall hit area, a background on hover and focus. Drag, or Up / Down when focused
/// (Shift for bigger steps), to resize; double-click, Home or Enter reset every section; the
/// context menu offers "Fit to content" (`fit`) and "Reset heights". While dragging, a label
/// with the section name and height replaces the tooltip.
pub fn handle(ui: &mut Ui, lang: Lang, s: Section, shown: f32, fit: bool) -> Split {
    let width = if ui.available_width().is_finite() {
        ui.available_width().max(8.0)
    } else {
        8.0
    };
    let (rect, _) = ui.allocate_exact_size(egui::vec2(width, HANDLE_H), Sense::hover());
    let id = ui.id().with(("splitter", s.index()));
    let name = height_label(lang, s, shown);
    let resp = ui.interact(rect, id, Sense::click_and_drag());
    resp.widget_info(|| {
        egui::WidgetInfo::labeled(egui::WidgetType::Other, true, t(lang, s.name()))
    });
    ui.ctx().data_mut(|d| {
        let ids = d.get_temp_mut_or_default::<Vec<egui::Id>>(focus_key());
        if !ids.contains(&id) {
            ids.push(id);
        }
    });
    let dragging = resp.dragged();
    let mut resp = resp.on_hover_cursor(egui::CursorIcon::ResizeVertical);
    if !dragging {
        resp = resp.on_hover_text(format!(
            "{name}
{}",
            t(lang, Text::ResizeHint)
        ));
    }
    let mut split = Split::None;
    resp.context_menu(|ui| {
        if fit && ui.button(t(lang, Text::FitToContent)).clicked() {
            split = Split::Fit;
            ui.close();
        }
        if ui.button(t(lang, Text::ResetHeights)).clicked() {
            split = Split::Reset;
            ui.close();
        }
    });
    let focused = resp.has_focus();
    if focused {
        // keep Up / Down for the handle: egui would move the focus to the next widget with them
        ui.ctx().memory_mut(|m| {
            m.set_focus_lock_filter(
                id,
                egui::EventFilter {
                    vertical_arrows: true,
                    ..Default::default()
                },
            )
        });
    }
    let active = resp.hovered() || dragging || focused;
    let p = crate::theme::pal(ui);
    let visuals = ui.visuals();
    if active {
        let fill = visuals.widgets.hovered.weak_bg_fill;
        let stroke = if focused {
            visuals.selection.stroke
        } else {
            egui::Stroke::NONE
        };
        ui.painter().rect(
            rect.shrink2(egui::vec2(0.0, 2.0)),
            4.0,
            fill,
            stroke,
            egui::StrokeKind::Inside,
        );
    }
    let color = if active {
        visuals.strong_text_color()
    } else {
        p.muted
    };
    let painter = ui.painter();
    let y = rect.center().y;
    painter.line_segment(
        [egui::pos2(rect.left(), y), egui::pos2(rect.right(), y)],
        egui::Stroke::new(1.0_f32, color),
    );
    for i in -1..=1 {
        painter.circle_filled(egui::pos2(rect.center().x + i as f32 * 8.0, y), 2.0, color);
    }
    if dragging {
        drag_label(
            ui,
            &name,
            resp.interact_pointer_pos().unwrap_or(rect.center()),
        );
    }
    if focused {
        let step = |shift: bool| if shift { KEY_STEP_BIG } else { KEY_STEP };
        let (up, down, reset) = ui.input_mut(|i| {
            let mut dir = |key: egui::Key| {
                if i.consume_key(egui::Modifiers::SHIFT, key) {
                    Some(step(true))
                } else if i.consume_key(egui::Modifiers::NONE, key) {
                    Some(step(false))
                } else {
                    None
                }
            };
            let up = dir(egui::Key::ArrowUp);
            let down = dir(egui::Key::ArrowDown);
            let reset = i.consume_key(egui::Modifiers::NONE, egui::Key::Home)
                | i.consume_key(egui::Modifiers::NONE, egui::Key::Enter);
            (up, down, reset)
        });
        if reset {
            split = Split::Reset;
        } else if let Some(d) = up {
            split = Split::Drag(-d);
        } else if let Some(d) = down {
            split = Split::Drag(d);
        }
    }
    if split != Split::None {
        return split;
    }
    if resp.double_clicked() {
        Split::Reset
    } else if dragging && resp.drag_delta().y != 0.0 {
        Split::Drag(resp.drag_delta().y)
    } else {
        Split::None
    }
}

/// The small label near the pointer while a handle is dragged.
fn drag_label(ui: &Ui, text: &str, at: egui::Pos2) {
    let ctx = ui.ctx();
    let layer = egui::LayerId::new(egui::Order::Tooltip, egui::Id::new("splitter-drag-label"));
    let painter = ctx.layer_painter(layer);
    let font = egui::TextStyle::Body.resolve(ui.style());
    let color = ui.visuals().strong_text_color();
    let galley = painter.layout_no_wrap(text.to_string(), font, color);
    let size = galley.size() + egui::vec2(16.0, 8.0);
    let screen = ctx.screen_rect();
    let mut min = at + egui::vec2(16.0, -size.y - 8.0);
    min.x = min.x.min(screen.right() - size.x).max(screen.left());
    min.y = min.y.max(screen.top());
    let r = egui::Rect::from_min_size(min, size);
    painter.rect(
        r,
        4.0,
        ui.visuals().window_fill,
        ui.visuals().window_stroke,
        egui::StrokeKind::Inside,
    );
    painter.galley(r.min + egui::vec2(8.0, 4.0), galley, color);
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

    const SHOWN: [f32; 3] = [90.0, 170.0, 290.0];

    #[test]
    fn a_drag_moves_the_line_between_two_sections_and_keeps_the_total() {
        let mut s = SectionHeights::default();
        s.apply(
            Section::Procs,
            Split::Drag(50.0),
            Some(Section::Files),
            SHOWN,
            800.0,
        );
        assert_eq!((s.procs, s.files), (Some(220.0), Some(240.0)));
        assert_eq!(s.graph, None);
        // graph and processes
        let mut s = SectionHeights::default();
        s.apply(
            Section::Graph,
            Split::Drag(-20.0),
            Some(Section::Procs),
            SHOWN,
            800.0,
        );
        assert_eq!((s.graph, s.procs), (Some(70.0), Some(190.0)));
        assert_eq!(s.files, None);
    }

    #[test]
    fn a_drag_stops_at_the_minimum_of_either_side() {
        let mut s = SectionHeights::default();
        // processes cannot grow past what leaves the files two rows
        s.apply(
            Section::Procs,
            Split::Drag(5000.0),
            Some(Section::Files),
            SHOWN,
            2000.0,
        );
        assert_eq!(s.files, Some(TABLE_MIN));
        assert_eq!(s.procs, Some(170.0 + 290.0 - TABLE_MIN));
        // nor shrink below two rows
        let mut s = SectionHeights::default();
        s.apply(
            Section::Procs,
            Split::Drag(-5000.0),
            Some(Section::Files),
            SHOWN,
            2000.0,
        );
        assert_eq!(s.procs, Some(TABLE_MIN));
        assert_eq!(s.files, Some(170.0 + 290.0 - TABLE_MIN));
        // the graph keeps its own minimum
        let mut s = SectionHeights::default();
        s.apply(
            Section::Graph,
            Split::Drag(-5000.0),
            Some(Section::Procs),
            SHOWN,
            2000.0,
        );
        assert_eq!(s.graph, Some(GRAPH_MIN));
        assert_eq!(s.procs, Some(170.0 + 90.0 - GRAPH_MIN));
    }

    #[test]
    fn the_last_section_has_nobody_to_trade_with() {
        let mut s = SectionHeights::default();
        s.apply(Section::Files, Split::Drag(30.0), None, SHOWN, 800.0);
        assert_eq!((s.graph, s.procs, s.files), (None, None, Some(320.0)));
        s.apply(Section::Files, Split::Drag(-9000.0), None, SHOWN, 800.0);
        assert_eq!(s.files, Some(TABLE_MIN));
    }

    #[test]
    fn fit_frees_one_section_and_reset_frees_all() {
        let mut s = SectionHeights {
            graph: Some(100.0),
            procs: Some(200.0),
            files: Some(300.0),
        };
        s.apply(Section::Procs, Split::Fit, None, SHOWN, 800.0);
        assert_eq!(
            (s.graph, s.procs, s.files),
            (Some(100.0), None, Some(300.0))
        );
        s.apply(Section::Graph, Split::Reset, None, SHOWN, 800.0);
        assert_eq!(s, SectionHeights::default());
        s.apply(Section::Files, Split::None, None, SHOWN, 800.0);
        assert_eq!(s, SectionHeights::default());
    }

    #[test]
    fn pair_drag_never_panics_on_bad_numbers() {
        for bad in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY, -5.0, 0.0] {
            let (a, b) = pair_drag(bad, bad, bad, (60.0, 600.0), (44.0, 800.0));
            assert!(a.is_finite() && b.is_finite(), "{bad}: {a} {b}");
        }
        // limits that cannot be met together: nothing moves
        assert_eq!(
            pair_drag(50.0, 50.0, 10.0, (60.0, 600.0), (44.0, 800.0)),
            (50.0, 50.0)
        );
    }

    #[test]
    fn the_drag_label_names_the_section_and_its_height() {
        assert_eq!(
            height_label(Lang::En, Section::Graph, 120.4),
            "Graph height: 120 px"
        );
        assert_eq!(
            height_label(Lang::En, Section::Files, f32::NAN),
            "Files height: 0 px"
        );
        let names: Vec<&str> = Section::ALL.iter().map(|s| t(Lang::En, s.name())).collect();
        assert_eq!(names, ["Graph height", "Processes height", "Files height"]);
    }

    #[test]
    fn unfixed_table_shows_its_rows_up_to_the_nominal_height() {
        assert_eq!(shown_height(170.0, 80.0, 44.0), 80.0);
        assert_eq!(shown_height(170.0, 900.0, 44.0), 170.0);
        assert_eq!(shown_height(170.0, 0.0, 44.0), 44.0);
    }
}
