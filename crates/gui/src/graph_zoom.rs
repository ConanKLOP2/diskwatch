//! The time axis of the history graph (D73): the offered ranges, the mouse wheel steps and the
//! downsampling that keeps peaks (pure, unit-tested), and the graph widget itself.

use crate::i18n::{t, Lang, Text};
use crate::layout::graph_scale;
use crate::source::{DiskInfo, HISTORY_SECS};
use crate::theme::pal;
use crate::view_opts::amount;
use diskwatch::render::human_bytes;
use eframe::egui::{self, Color32, Sense, Shape, Stroke, Ui};

/// How many seconds the time axis shows; two minutes by default.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Span {
    S30,
    S60,
    #[default]
    S120,
    S300,
}

impl Span {
    /// Shortest first.
    pub const ALL: [Span; 4] = [Span::S30, Span::S60, Span::S120, Span::S300];

    pub fn secs(self) -> usize {
        match self {
            Span::S30 => 30,
            Span::S60 => 60,
            Span::S120 => HISTORY_SECS,
            Span::S300 => crate::source::GRAPH_SECS,
        }
    }

    pub fn from_secs(secs: u64) -> Option<Span> {
        Self::ALL
            .into_iter()
            .find(|s| u64::try_from(s.secs()).is_ok_and(|v| v == secs))
    }

    /// `steps > 0` zooms in (a shorter range), `< 0` zooms out; stops at both ends.
    pub fn zoomed(self, steps: i32) -> Span {
        let at = Self::ALL.iter().position(|s| *s == self).unwrap_or(0);
        // zooming in moves towards the front of `ALL`
        let by = isize::try_from(steps).unwrap_or(0).saturating_neg();
        let to = at.saturating_add_signed(by).min(Self::ALL.len() - 1);
        Self::ALL[to]
    }

    /// The next longer range, back to the shortest after the longest (the one-button form).
    pub fn cycled(self) -> Span {
        if self == Span::S300 {
            Span::S30
        } else {
            self.zoomed(-1)
        }
    }
}

/// `30 s`, `2 min` (`30秒`, `2分` where no space is written).
pub fn span_label(lang: Lang, span: Span) -> String {
    let secs = span.secs();
    if secs < HISTORY_SECS {
        amount(lang, secs, Text::Seconds)
    } else {
        amount(lang, secs / 60, Text::Minutes)
    }
}

/// Points of one wheel "line" (egui reports trackpads in points).
const POINTS_PER_LINE: f32 = 40.0;
/// Most lines one event may count for.
const MAX_LINES: f32 = 8.0;

/// Adds up wheel movement until it makes a whole step, so a trackpad's many small events zoom
/// as one wheel notch does.
#[derive(Clone, Copy, Debug, Default)]
pub struct Wheel(f32);

impl Wheel {
    /// Whole steps reached by `lines` more movement (positive: wheel up). A change of direction
    /// starts over; a non-finite value is ignored.
    pub fn steps(&mut self, lines: f32) -> i32 {
        if !lines.is_finite() || lines == 0.0 {
            return 0;
        }
        let lines = lines.clamp(-MAX_LINES, MAX_LINES);
        if lines.signum() != self.0.signum() {
            self.0 = 0.0;
        }
        self.0 += lines;
        // a hair of slack: three thirds of a line are one line
        let whole = (self.0 + 0.001_f32.copysign(self.0)).trunc();
        self.0 -= whole;
        // `whole` is bounded by the clamps above
        whole as i32
    }
}

/// The lines a wheel event stands for.
fn wheel_lines(unit: egui::MouseWheelUnit, dy: f32) -> f32 {
    match unit {
        egui::MouseWheelUnit::Point => dy / POINTS_PER_LINE,
        egui::MouseWheelUnit::Line | egui::MouseWheelUnit::Page => dy,
    }
}

/// The newest `span` samples of `older` followed by `recent` (both oldest first).
pub fn visible_samples(
    older: &[(f64, f64)],
    recent: &[(f64, f64)],
    span: usize,
) -> Vec<(f64, f64)> {
    visible(older, recent, span).collect()
}

/// `visible_samples` without the copy.
fn visible<'a>(
    older: &'a [(f64, f64)],
    recent: &'a [(f64, f64)],
    span: usize,
) -> impl Iterator<Item = (f64, f64)> + 'a {
    let from_recent = recent.len().min(span);
    let from_older = older.len().min(span - from_recent);
    older[older.len() - from_older..]
        .iter()
        .chain(&recent[recent.len() - from_recent..])
        .copied()
}

/// The highest read or write rate of the newest `span` seconds of a disk.
pub fn visible_peak(disk: &DiskInfo, span: Span) -> f64 {
    visible(&disk.older, &disk.history, span.secs())
        .flat_map(|h| [h.0, h.1])
        .filter(|v| v.is_finite())
        .fold(0.0, f64::max)
}

/// Map the samples (oldest first) to `(x, y)` fractions in `0..=1` of a graph `span` seconds
/// wide, newest at the right edge, with at most about `columns` points. When there are more
/// seconds than columns, each column is drawn as its HIGHEST sample at that sample's own time,
/// so a one-second peak keeps its height and place; the first and the newest sample are always
/// kept, so the line starts and ends where the data does.
pub fn series_points(values: &[f64], span: usize, columns: usize, max: f64) -> Vec<(f32, f32)> {
    if span < 2 || !max.is_finite() || max <= 0.0 {
        return Vec::new();
    }
    let n = values.len().min(span);
    let tail = &values[values.len() - n..];
    let first_slot = span - n;
    let clean = |v: f64| if v.is_finite() { v } else { 0.0 };
    let columns = columns.max(1);
    let keep: Vec<usize> = if columns >= span {
        (0..n).collect()
    } else {
        // (column, index of its highest sample)
        let mut best: Vec<(usize, usize)> = Vec::new();
        for (i, v) in tail.iter().enumerate() {
            let column = (first_slot + i).saturating_mul(columns) / span;
            match best.last_mut() {
                Some((c, at)) if *c == column => {
                    if clean(*v) > clean(tail[*at]) {
                        *at = i;
                    }
                }
                _ => best.push((column, i)),
            }
        }
        let mut keep: Vec<usize> = best.into_iter().map(|(_, i)| i).collect();
        if keep.first().is_some_and(|i| *i != 0) {
            keep.insert(0, 0);
        }
        if keep.last().is_some_and(|i| *i + 1 != n) {
            keep.push(n - 1);
        }
        keep
    };
    let denom = (span - 1) as f32;
    keep.into_iter()
        .map(|i| {
            let x = (first_slot + i) as f32 / denom;
            let y = (clean(tail[i]) / max).clamp(0.0, 1.0) as f32;
            (x, y)
        })
        .collect()
}

/// Height of the strip above the plot that holds the scale text and the range buttons, so they
/// never cover a peak.
const HEADER: f32 = 18.0;
/// Horizontal room of a range button beside its text.
const BUTTON_PAD: f32 = 10.0;
/// Width of a column of the downsampled line, in points.
const COLUMN_W: f32 = 2.0;

fn text_width(ui: &Ui, text: &str, size: f32) -> f32 {
    ui.fonts(|f| {
        f.layout_no_wrap(
            text.to_string(),
            egui::FontId::proportional(size),
            Color32::WHITE,
        )
        .size()
        .x
    })
}

/// The accessible name of a range button.
pub fn range_button_name(lang: Lang, span: Span) -> String {
    format!("{} {}", t(lang, Text::TimeRange), span_label(lang, span))
}

/// The accessible name of the graph itself (it takes the keyboard focus).
pub fn graph_name(lang: Lang, disk: u32) -> String {
    if let Some((_, letter)) = crate::volume_tabs::parts(disk) {
        return format!("{} {letter}:", t(lang, Text::HistoryGraph));
    }
    format!("{} {disk}", t(lang, Text::HistoryGraph))
}

/// Wheel over the graph and `+` / `-` / `0` while it has the focus.
fn zoom_input(ui: &Ui, rect: egui::Rect, resp: &egui::Response, span: &mut Span) {
    if resp.clicked() {
        resp.request_focus();
    }
    if resp.double_clicked() {
        *span = Span::default();
    }
    if resp.has_focus() {
        let none = egui::Modifiers::NONE;
        ui.input_mut(|i| {
            // `+` is Shift+= on many layouts: both keys count
            while i.consume_key(none, egui::Key::Plus) || i.consume_key(none, egui::Key::Equals) {
                *span = span.zoomed(1);
            }
            while i.consume_key(none, egui::Key::Minus) {
                *span = span.zoomed(-1);
            }
            if i.consume_key(none, egui::Key::Num0) {
                *span = Span::default();
            }
        });
    }
    if ui.rect_contains_pointer(rect) {
        let lines = ui.input(|i| zoom_lines(&i.events));
        // the movement left over from earlier events of this graph
        let steps = ui.data_mut(|d| d.get_temp_mut_or_default::<Wheel>(resp.id).steps(lines));
        *span = span.zoomed(steps);
        // the wheel belongs to the graph here: the panel behind it must not scroll as well
        ui.input_mut(|i| i.smooth_scroll_delta.y = 0.0);
    }
}

/// The wheel lines among `events` that zoom a graph (Ctrl+wheel stays egui's own zoom).
fn zoom_lines(events: &[egui::Event]) -> f32 {
    events
        .iter()
        .filter_map(|e| match e {
            egui::Event::MouseWheel {
                unit,
                delta,
                modifiers,
            } if !modifiers.ctrl && !modifiers.command => Some(wheel_lines(*unit, delta.y)),
            _ => None,
        })
        .sum()
}

/// Whether a range button gets a filled background and an outline.
fn button_marks(selected: bool, hovered: bool, focused: bool) -> (bool, bool) {
    (selected || hovered, selected || focused)
}

/// Room kept beside the scale text.
const SCALE_PAD: f32 = 12.0;

/// Where the strip above the plot puts things.
#[derive(Debug, PartialEq)]
struct Header {
    /// Every range has its own button; otherwise one button cycles through them.
    full: bool,
    /// No room for the words of the scale text: the ceiling alone.
    short_text: bool,
    /// Left to right: the range, its place, and whether it is the chosen one.
    buttons: Vec<(Span, egui::Rect, bool)>,
    /// The scale text may reach up to here.
    text_right: f32,
}

/// Lay out the header of a graph in `rect`, from the widths of the scale text and of the four
/// range labels (in the order of `Span::ALL`).
fn header_layout(rect: egui::Rect, scale_text_w: f32, label_w: [f32; 4], span: Span) -> Header {
    let scale_w = scale_text_w + SCALE_PAD;
    let all: Vec<(Span, f32)> = Span::ALL
        .into_iter()
        .zip(label_w)
        .map(|(s, w)| (s, w + BUTTON_PAD))
        .collect();
    let room = |b: &[(Span, f32)]| b.iter().map(|(_, w)| w + 2.0).sum::<f32>();
    let full = scale_w + room(&all) <= rect.width();
    let shown: Vec<(Span, f32)> = all
        .into_iter()
        .filter(|(s, _)| full || *s == span)
        .collect();
    // too narrow for the words beside even one button
    let short_text = scale_w + room(&shown) > rect.width();
    let mut right = rect.right() - 2.0;
    let mut buttons = Vec::new();
    for (s, w) in shown.into_iter().rev() {
        let r = egui::Rect::from_min_max(
            egui::pos2(right - w, rect.top() + 1.0),
            egui::pos2(right, rect.top() + HEADER - 1.0),
        );
        right -= w + 2.0;
        buttons.push((s, r, s == span));
    }
    // drawn left to right, so Tab walks them in reading order
    buttons.reverse();
    Header {
        full,
        short_text,
        buttons,
        text_right: right,
    }
}

/// The part of a graph under its header.
fn plot_rect(rect: egui::Rect) -> egui::Rect {
    egui::Rect::from_min_max(egui::pos2(rect.left(), rect.top() + HEADER), rect.max)
}

/// The heights of the horizontal grid lines: the top and the three quarters.
fn grid_lines(plot: egui::Rect) -> [f32; 4] {
    [0.0, 1.0, 2.0, 3.0].map(|i| plot.top() + plot.height() * i / 4.0)
}

/// Columns the line of a plot of this width is reduced to.
fn column_count(width: f32) -> usize {
    // a float to usize cast saturates; the width is a screen size
    (width / COLUMN_W).max(1.0) as usize
}

/// The screen points of one line of the graph; `None` when there is no line to draw.
fn series_line(plot: egui::Rect, values: &[f64], span: usize, max: f64) -> Option<Vec<egui::Pos2>> {
    let points: Vec<egui::Pos2> = series_points(values, span, column_count(plot.width()), max)
        .into_iter()
        .map(|(x, y)| {
            egui::pos2(
                plot.left() + x * plot.width(),
                plot.bottom() - y * plot.height(),
            )
        })
        .collect();
    (points.len() >= 2).then_some(points)
}

/// Where the scale text starts.
fn text_origin(rect: egui::Rect) -> egui::Pos2 {
    rect.left_top() + egui::vec2(4.0, 2.0)
}

/// One range button painted on the graph's own colours.
fn range_button(
    ui: &mut Ui,
    rect: egui::Rect,
    id: egui::Id,
    text: &str,
    name: String,
    selected: bool,
) -> egui::Response {
    let resp = ui.interact(rect, id, Sense::click());
    resp.widget_info(|| {
        egui::WidgetInfo::selected(egui::WidgetType::Button, true, selected, name.clone())
    });
    let pl = pal(ui);
    let p = ui.painter();
    let (fill, outline) = button_marks(selected, resp.hovered(), resp.has_focus());
    if fill {
        p.rect_filled(rect, 3.0, pl.graph_grid);
    }
    if outline {
        p.rect_stroke(
            rect,
            3.0,
            Stroke::new(1.0_f32, pl.graph_label),
            egui::StrokeKind::Inside,
        );
    }
    p.text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        text,
        egui::FontId::proportional(11.0),
        if selected {
            pl.graph_label
        } else {
            pl.graph_label_dim
        },
    );
    resp.on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// Resource Monitor style graph: read and write lines, newest on the right. `span` is the time
/// range the user chose for this disk. The ceiling follows what is visible; `peers` is the
/// highest visible value of the other disks, used when one scale is shared by every disk.
pub fn graph(
    ui: &mut Ui,
    lang: Lang,
    disk: &DiskInfo,
    height: f32,
    peers: f64,
    same_scale: bool,
    span: &mut Span,
) {
    let (rect, resp) =
        ui.allocate_exact_size(egui::vec2(ui.available_width(), height), Sense::click());
    let before = *span;
    zoom_input(ui, rect, &resp, span);
    // first, so that the range buttons are painted on top of it
    ui.painter_at(rect).rect_filled(rect, 2.0, pal(ui).graph_bg);
    let name = graph_name(lang, disk.disk);
    resp.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Other, true, name.clone()));

    // the range buttons: all four when they fit beside the scale text, else one that cycles
    let own = visible_peak(disk, *span);
    let max = graph_scale(own, &[own, peers], same_scale);
    let key = if same_scale {
        Text::GraphScaleShared
    } else {
        Text::GraphScaleAuto
    };
    let ceiling = format!("{}/s", human_bytes(max));
    let scale_text = t(lang, key).replacen("{}", &ceiling, 1);
    let scale_w = text_width(ui, &scale_text, 12.0);
    let label_w = Span::ALL.map(|s| text_width(ui, &span_label(lang, s), 11.0));
    let header = header_layout(rect, scale_w, label_w, *span);
    let scale_text = if header.short_text {
        ceiling
    } else {
        scale_text
    };
    let mut picked = None;
    for (s, r, selected) in header.buttons {
        let id = resp.id.with(("range", header.full.then_some(s.secs())));
        let text = span_label(lang, s);
        let b = range_button(ui, r, id, &text, range_button_name(lang, s), selected);
        if b.clicked() {
            picked = Some(if header.full { s } else { s.cycled() });
        }
    }
    if let Some(s) = picked {
        *span = s;
    }
    if *span != before {
        // the other graphs of a shared scale follow on the next frame
        ui.ctx().request_repaint();
    }

    let pl = pal(ui);
    let p = ui.painter_at(rect);
    let plot = plot_rect(rect);
    for y in grid_lines(plot) {
        p.line_segment(
            [egui::pos2(plot.left(), y), egui::pos2(plot.right(), y)],
            Stroke::new(1.0_f32, pl.graph_grid),
        );
    }
    let samples = visible_samples(&disk.older, &disk.history, span.secs());
    let reads: Vec<f64> = samples.iter().map(|h| h.0).collect();
    let writes: Vec<f64> = samples.iter().map(|h| h.1).collect();
    for (vals, color) in [(&reads, pl.read), (&writes, pl.write)] {
        if let Some(pts) = series_line(plot, vals, span.secs(), max) {
            p.add(Shape::line(pts, Stroke::new(1.5_f32, color)));
        }
    }
    let label_clip =
        egui::Rect::from_min_max(rect.min, egui::pos2(header.text_right, rect.bottom()));
    ui.painter_at(label_clip).text(
        text_origin(rect),
        egui::Align2::LEFT_TOP,
        scale_text,
        egui::FontId::proportional(12.0),
        pl.graph_label,
    );
    if resp.has_focus() {
        p.rect_stroke(
            rect,
            2.0,
            Stroke::new(1.5_f32, pl.accent),
            egui::StrokeKind::Inside,
        );
    }
    resp.on_hover_text(t(lang, Text::GraphZoomHint).replacen(
        "{}",
        &span_label(lang, Span::default()),
        1,
    ));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges_are_30_60_120_300_and_the_default_is_what_the_graph_showed() {
        assert_eq!(Span::ALL.map(Span::secs), [30, 60, 120, 300]);
        assert_eq!(Span::default().secs(), HISTORY_SECS);
        for s in Span::ALL {
            assert_eq!(Span::from_secs(s.secs() as u64), Some(s));
        }
        for bad in [0, 1, 31, 600, u64::MAX] {
            assert_eq!(Span::from_secs(bad), None, "{bad}");
        }
    }

    #[test]
    fn zooming_stops_at_both_ends_and_cycling_wraps() {
        assert_eq!(Span::S120.zoomed(1), Span::S60);
        assert_eq!(Span::S120.zoomed(-1), Span::S300);
        assert_eq!(Span::S30.zoomed(1), Span::S30);
        assert_eq!(Span::S300.zoomed(-1), Span::S300);
        assert_eq!(Span::S300.zoomed(i32::MAX), Span::S30);
        assert_eq!(Span::S30.zoomed(i32::MIN), Span::S300);
        assert_eq!(Span::S60.zoomed(0), Span::S60);
        assert_eq!(Span::S30.cycled(), Span::S60);
        assert_eq!(Span::S300.cycled(), Span::S30);
    }

    #[test]
    fn range_labels_follow_the_language() {
        assert_eq!(span_label(Lang::En, Span::S30), "30 s");
        assert_eq!(span_label(Lang::En, Span::S300), "5 min");
        assert_eq!(span_label(Lang::Vi, Span::S120), "2 phút");
        assert_eq!(span_label(Lang::Ja, Span::S60), "60秒");
    }

    #[test]
    fn the_wheel_adds_up_small_movements_and_drops_them_on_a_turn() {
        let mut w = Wheel::default();
        assert_eq!(w.steps(1.0), 1);
        assert_eq!(w.steps(-1.0), -1);
        assert_eq!(w.steps(0.4), 0);
        assert_eq!(w.steps(0.4), 0);
        assert_eq!(w.steps(0.4), 1);
        // 0.2 is left over; turning back starts from nothing
        assert_eq!(w.steps(-0.9), 0);
        assert_eq!(w.steps(-0.1), -1);
        let mut thirds = Wheel::default();
        let got: i32 = (0..3).map(|_| thirds.steps(1.0 / 3.0)).sum();
        assert_eq!(got, 1);
        for bad in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY, 0.0] {
            assert_eq!(Wheel::default().steps(bad), 0, "{bad}");
        }
        assert_eq!(Wheel::default().steps(1e30), 8);
        assert_eq!(wheel_lines(egui::MouseWheelUnit::Point, 40.0), 1.0);
        assert_eq!(wheel_lines(egui::MouseWheelUnit::Line, -1.0), -1.0);
    }

    #[test]
    fn visible_samples_take_the_newest_across_both_parts() {
        let older = [(1.0, 0.0), (2.0, 0.0), (3.0, 0.0)];
        let recent = [(4.0, 0.0), (5.0, 0.0)];
        let reads = |span| {
            visible_samples(&older, &recent, span)
                .iter()
                .map(|s| s.0)
                .collect::<Vec<_>>()
        };
        assert_eq!(reads(0), Vec::<f64>::new());
        assert_eq!(reads(1), vec![5.0]);
        assert_eq!(reads(2), vec![4.0, 5.0]);
        assert_eq!(reads(4), vec![2.0, 3.0, 4.0, 5.0]);
        assert_eq!(reads(100), vec![1.0, 2.0, 3.0, 4.0, 5.0]);
    }

    #[test]
    fn without_downsampling_the_points_are_the_samples_right_aligned() {
        let pts = series_points(&[0.0, 5.0, 20.0], 5, 100, 10.0);
        assert_eq!(pts, vec![(0.5, 0.0), (0.75, 0.5), (1.0, 1.0)]);
        // more samples than the range: only the newest
        let pts = series_points(&[9.0, 1.0, 2.0], 2, 10, 10.0);
        assert_eq!(pts, vec![(0.0, 0.1), (1.0, 0.2)]);
        assert!(series_points(&[1.0], 1, 10, 1.0).is_empty());
        assert!(series_points(&[1.0], 5, 10, 0.0).is_empty());
        assert!(series_points(&[1.0], 5, 10, f64::NAN).is_empty());
        assert!(series_points(&[], 5, 1, 1.0).is_empty());
    }

    #[test]
    fn downsampling_keeps_every_peak_at_its_own_time_and_height() {
        let span = 300;
        let mut v = vec![1.0; span];
        // lone one-second peaks, one of them between two column edges
        for (at, h) in [(7, 50.0), (150, 100.0), (151, 40.0), (298, 70.0)] {
            v[at] = h;
        }
        for columns in [1, 7, 30, 101, 299] {
            let pts = series_points(&v, span, columns, 100.0);
            assert!(pts.len() <= columns + 2, "{columns}: {}", pts.len());
            let has = |at: usize, y: f32| pts.iter().any(|p| p.0 == at as f32 / 299.0 && p.1 == y);
            assert!(has(150, 1.0), "{columns}: the highest peak");
            assert!(has(0, 0.01) && has(299, 0.01), "{columns}: both ends");
            assert!(
                pts.windows(2).all(|w| w[0].0 < w[1].0),
                "{columns}: time only goes forward"
            );
        }
        // with columns narrow enough to separate them, every peak is there
        let pts = series_points(&v, span, 100, 100.0);
        for (at, y) in [(7, 0.5_f32), (150, 1.0), (298, 0.7)] {
            assert!(
                pts.iter().any(|p| p.0 == at as f32 / 299.0 && p.1 == y),
                "{at}"
            );
        }
        // every column shows the highest of its seconds, never an average
        let ramp: Vec<f64> = (0..100).map(f64::from).collect();
        let pts = series_points(&ramp, 100, 10, 100.0);
        let ys: Vec<f32> = pts.iter().map(|p| (p.1 * 100.0).round()).collect();
        assert_eq!(
            ys,
            vec![0.0, 9.0, 19.0, 29.0, 39.0, 49.0, 59.0, 69.0, 79.0, 89.0, 99.0]
        );
    }

    #[test]
    fn short_history_stays_at_the_right_and_bad_numbers_count_as_zero() {
        let pts = series_points(&[f64::NAN, 4.0, f64::INFINITY, 2.0], 100, 10, 4.0);
        assert!(pts.iter().all(|p| p.0 >= 96.0 / 99.0 && p.1.is_finite()));
        assert!(pts.iter().any(|p| p.1 == 1.0));
        assert_eq!(pts.last().map(|p| p.0), Some(1.0));
        // no column at all still gives a line
        assert!(!series_points(&[1.0; 50], 100, 0, 1.0).is_empty());
    }

    #[test]
    fn equal_peaks_of_one_column_keep_the_first() {
        let pts = series_points(&[1.0; 100], 100, 10, 1.0);
        let at: Vec<f32> = pts.iter().map(|p| (p.0 * 99.0).round()).collect();
        let mut want: Vec<f32> = (0..10u8).map(|c| f32::from(c) * 10.0).collect();
        want.push(99.0);
        assert_eq!(at, want);
    }

    #[test]
    fn ctrl_or_command_wheel_is_not_the_graphs() {
        let wheel = |ctrl, command| egui::Event::MouseWheel {
            unit: egui::MouseWheelUnit::Line,
            delta: egui::vec2(0.0, 1.0),
            modifiers: egui::Modifiers {
                ctrl,
                command,
                ..egui::Modifiers::NONE
            },
        };
        assert_eq!(zoom_lines(&[wheel(false, false), wheel(false, false)]), 2.0);
        for (ctrl, command) in [(true, false), (false, true), (true, true)] {
            assert_eq!(zoom_lines(&[wheel(ctrl, command)]), 0.0);
        }
    }

    #[test]
    fn a_button_is_marked_when_chosen_hovered_or_focused() {
        assert_eq!(button_marks(false, false, false), (false, false));
        assert_eq!(button_marks(true, false, false), (true, true));
        assert_eq!(button_marks(false, true, false), (true, false));
        assert_eq!(button_marks(false, false, true), (false, true));
    }

    #[test]
    fn the_graph_has_a_name_per_disk() {
        let name = graph_name(Lang::En, 3);
        assert!(name.ends_with(" 3") && name.len() > 2, "{name}");
    }

    fn area(width: f32) -> egui::Rect {
        egui::Rect::from_min_size(egui::pos2(100.0, 50.0), egui::vec2(width, 90.0))
    }

    #[test]
    fn four_buttons_when_they_fit_beside_the_text_else_one() {
        // labels 10, 20, 30, 40 wide: buttons 20, 30, 40, 50 and 2 between: 148; text 40 + 12
        let labels = [10.0, 20.0, 30.0, 40.0];
        let wide = header_layout(area(200.0), 40.0, labels, Span::S60);
        assert!(wide.full && !wide.short_text);
        let order: Vec<Span> = wide.buttons.iter().map(|b| b.0).collect();
        assert_eq!(order, Span::ALL);
        let chosen: Vec<bool> = wide.buttons.iter().map(|b| b.2).collect();
        assert_eq!(chosen, [false, true, false, false]);
        let xs: Vec<(f32, f32)> = wide
            .buttons
            .iter()
            .map(|b| (b.1.left(), b.1.right()))
            .collect();
        assert_eq!(
            xs,
            [
                (152.0, 172.0),
                (174.0, 204.0),
                (206.0, 246.0),
                (248.0, 298.0)
            ]
        );
        assert_eq!(
            (wide.buttons[0].1.top(), wide.buttons[0].1.bottom()),
            (51.0, 67.0)
        );
        assert_eq!(wide.text_right, 150.0);
        // one point less than needed
        assert!(!header_layout(area(199.0), 40.0, labels, Span::S60).full);
        // one button (30 + 2) beside the text (52)
        let narrow = header_layout(area(84.0), 40.0, labels, Span::S60);
        assert!(!narrow.full && !narrow.short_text);
        assert_eq!(narrow.buttons.len(), 1);
        assert_eq!(
            (narrow.buttons[0].0, narrow.buttons[0].2),
            (Span::S60, true)
        );
        assert_eq!(narrow.text_right, 150.0);
        assert!(header_layout(area(83.0), 40.0, labels, Span::S60).short_text);
    }

    #[test]
    fn the_plot_sits_under_the_header_with_quarter_lines() {
        let rect = area(200.0);
        let plot = plot_rect(rect);
        assert_eq!(plot.min, egui::pos2(100.0, 68.0));
        assert_eq!(plot.max, rect.max);
        assert_eq!(grid_lines(plot), [68.0, 86.0, 104.0, 122.0]);
        assert_eq!(text_origin(rect), egui::pos2(104.0, 52.0));
        assert_eq!(column_count(200.0), 100);
        assert_eq!(column_count(0.0), 1);
        let line = series_line(plot, &[0.0, 5.0, 10.0], 3, 10.0).expect("a line");
        assert_eq!(
            line,
            [
                egui::pos2(100.0, 140.0),
                egui::pos2(200.0, 104.0),
                egui::pos2(300.0, 68.0)
            ]
        );
        assert_eq!(
            series_line(plot, &[1.0, 2.0], 3, 10.0).map(|l| l.len()),
            Some(2)
        );
        assert!(series_line(plot, &[1.0], 3, 10.0).is_none());
    }
}
