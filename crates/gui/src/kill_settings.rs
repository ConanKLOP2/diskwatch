//! Tests that kill surviving mutants: settings area (D99).
//!
//! The widgets of the Settings sheet paint themselves, so most of what they decide is geometry.
//! These tests run one widget (or the whole sheet) in a plain headless `egui::Context`, read the
//! shapes it painted (rectangles, circles, lines and text with their positions) and compare them
//! with numbers worked out by hand from the layout constants. Nothing is shown on a screen and
//! no real input is used: pointer and key events are synthetic.
use super::*;
use crate::alert_history::{AlertHistory, EndReason};
use crate::buildline::BuildLine;
use crate::export_ui::ExportState;
use crate::findings_keep::KeepLog;
use crate::profile_ui::ProfileState;
use crate::settings::{Loaded, Saved, Store, MAX_BYTES};
use crate::settings_ui::{self as sui, SheetModel, SheetOut};
use crate::theme::Palette;
use diskwatch_core::profile::{Profile, ProfileChoice};
use diskwatch_core::report::{Finding, Severity};
use eframe::egui::{
    self, pos2, vec2, Color32, Context, Event, Id, Key, Modifiers, PointerButton, Pos2, Rect,
    Sense, Shape, Stroke, Ui,
};

// ---------------------------------------------------------------------------------------------
// a headless lab: one egui context, frames with synthetic input, and the shapes that came out
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct RectS {
    rect: Rect,
    fill: Color32,
    stroke: Stroke,
    radius: f32,
}

#[derive(Clone, Debug)]
struct CircleS {
    center: Pos2,
    radius: f32,
    fill: Color32,
    stroke: Stroke,
}

#[derive(Clone, Debug)]
struct LineS {
    a: Pos2,
    b: Pos2,
    stroke: Stroke,
}

#[derive(Clone, Debug)]
struct TextS {
    pos: Pos2,
    text: String,
    size: egui::Vec2,
    color: Color32,
    font: f32,
}

impl TextS {
    fn center(&self) -> Pos2 {
        self.pos + self.size / 2.0
    }
}

#[derive(Default, Debug)]
struct Seen {
    rects: Vec<RectS>,
    circles: Vec<CircleS>,
    lines: Vec<LineS>,
    texts: Vec<TextS>,
}

impl Seen {
    fn add(&mut self, shape: &Shape) {
        match shape {
            Shape::Vec(v) => v.iter().for_each(|s| self.add(s)),
            Shape::Rect(r) => self.rects.push(RectS {
                rect: r.rect,
                fill: r.fill,
                stroke: r.stroke,
                radius: f32::from(r.corner_radius.nw),
            }),
            Shape::Circle(c) => self.circles.push(CircleS {
                center: c.center,
                radius: c.radius,
                fill: c.fill,
                stroke: c.stroke,
            }),
            Shape::LineSegment { points, stroke } => self.lines.push(LineS {
                a: points[0],
                b: points[1],
                stroke: *stroke,
            }),
            Shape::Text(t) => {
                let first = t.galley.job.sections.first();
                self.texts.push(TextS {
                    pos: t.pos,
                    text: t.galley.text().to_string(),
                    size: t.galley.size(),
                    color: first.map_or(Color32::TRANSPARENT, |s| s.format.color),
                    font: first.map_or(0.0, |s| s.format.font_id.size),
                });
            }
            _ => {}
        }
    }

    fn text(&self, wanted: &str) -> &TextS {
        self.texts
            .iter()
            .find(|t| t.text == wanted)
            .unwrap_or_else(|| panic!("no text {wanted:?} in {:?}", self.texts))
    }

    fn rects_filled(&self, fill: Color32) -> Vec<&RectS> {
        self.rects.iter().filter(|r| r.fill == fill).collect()
    }

    fn lines_of(&self, color: Color32, width: f32) -> Vec<&LineS> {
        self.lines
            .iter()
            .filter(|l| l.stroke.color == color && near(l.stroke.width, width))
            .collect()
    }
}

fn near(a: f32, b: f32) -> bool {
    (a - b).abs() < 0.01
}

fn near_pos(a: Pos2, b: Pos2) -> bool {
    near(a.x, b.x) && near(a.y, b.y)
}

fn near_rect(a: Rect, b: Rect) -> bool {
    near_pos(a.min, b.min) && near_pos(a.max, b.max)
}

#[track_caller]
fn assert_pos(got: Pos2, want: Pos2) {
    assert!(near_pos(got, want), "got {got:?}, want {want:?}");
}

#[track_caller]
fn assert_rect(got: Rect, want: Rect) {
    assert!(near_rect(got, want), "got {got:?}, want {want:?}");
}

#[track_caller]
fn assert_f(got: f32, want: f32) {
    assert!(near(got, want), "got {got}, want {want}");
}

/// The line with these end points, in either direction.
fn has_line(lines: &[&LineS], a: Pos2, b: Pos2) -> bool {
    lines
        .iter()
        .any(|l| (near_pos(l.a, a) && near_pos(l.b, b)) || (near_pos(l.a, b) && near_pos(l.b, a)))
}

struct Lab {
    ctx: Context,
    size: egui::Vec2,
    now: f64,
    /// Seconds between two frames.
    dt: f64,
}

fn press(pos: Pos2, pressed: bool) -> Event {
    Event::PointerButton {
        pos,
        button: PointerButton::Primary,
        pressed,
        modifiers: Modifiers::NONE,
    }
}

fn tab_key(shift: bool) -> Event {
    Event::Key {
        key: Key::Tab,
        physical_key: Some(Key::Tab),
        pressed: true,
        repeat: false,
        modifiers: if shift {
            Modifiers::SHIFT
        } else {
            Modifiers::NONE
        },
    }
}

impl Lab {
    fn new(w: f32, h: f32, dark: bool) -> Self {
        let ctx = Context::default();
        ctx.set_visuals(if dark {
            egui::Visuals::dark()
        } else {
            egui::Visuals::light()
        });
        Lab {
            ctx,
            size: vec2(w, h),
            now: 1.0,
            dt: 0.05,
        }
    }

    /// Frames 10 ms apart, so a 0.2 s animation takes about twenty of them.
    fn slow(mut self) -> Self {
        self.dt = 0.01;
        self
    }

    fn palette(&self) -> Palette {
        Palette::of(self.ctx.style().visuals.dark_mode)
    }

    fn input(&mut self, events: Vec<Event>) -> egui::RawInput {
        self.now += self.dt;
        egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, self.size)),
            time: Some(self.now),
            events,
            ..Default::default()
        }
    }

    fn collect(out: &egui::FullOutput) -> Seen {
        let mut seen = Seen::default();
        for cs in &out.shapes {
            seen.add(&cs.shape);
        }
        seen
    }

    /// One frame with `f` drawn into the central panel (no margin: the ui starts at 0,0).
    fn frame<R>(&mut self, events: Vec<Event>, mut f: impl FnMut(&mut Ui) -> R) -> (R, Seen) {
        let input = self.input(events);
        let mut result = None;
        let out = self.ctx.run(input, |ctx| {
            egui::CentralPanel::default()
                .frame(egui::Frame::NONE)
                .show(ctx, |ui| {
                    // a scope, so `ui.min_rect()` is what the widget took, not the whole panel
                    ui.scope(|ui| result = Some(f(ui)));
                });
        });
        (result.expect("the frame ran"), Self::collect(&out))
    }

    /// One frame of any code that takes the context (the sheet itself).
    fn raw_frame<R>(&mut self, events: Vec<Event>, mut f: impl FnMut(&Context) -> R) -> (R, Seen) {
        let input = self.input(events);
        let mut result = None;
        let out = self.ctx.run(input, |ctx| result = Some(f(ctx)));
        (result.expect("the frame ran"), Self::collect(&out))
    }

    /// Frames with the pointer at `at` until egui knows what is under it; the last frame's
    /// shapes and result.
    fn hover<R>(&mut self, at: Pos2, mut f: impl FnMut(&mut Ui) -> R) -> (R, Seen) {
        self.frame(vec![], &mut f);
        self.frame(vec![Event::PointerMoved(at)], &mut f);
        self.frame(vec![], &mut f)
    }

    /// A full click at `at`; the results of the frames of press and release.
    fn click<R>(&mut self, at: Pos2, mut f: impl FnMut(&mut Ui) -> R) -> Vec<(R, Seen)> {
        self.frame(vec![], &mut f);
        self.frame(vec![Event::PointerMoved(at)], &mut f);
        let down = self.frame(vec![press(at, true)], &mut f);
        let up = self.frame(vec![press(at, false)], &mut f);
        vec![down, up]
    }
}

const PAD: f32 = 16.0;
const LONG: &str = "Flash the taskbar button when a new alert appears and keep it flashing until you have looked at it, thanks";

/// The size of `text` laid out by the same painter the widgets use, wrapped at `wrap`.
fn ref_galley(ui: &Ui, text: &str, wrap: f32) -> egui::Vec2 {
    ui.painter()
        .layout(
            text.to_string(),
            sui::body_font(),
            Color32::WHITE,
            wrap.max(20.0),
        )
        .size()
}

fn no_wrap(ui: &Ui, text: &str) -> egui::Vec2 {
    ui.painter()
        .layout_no_wrap(text.to_string(), sui::body_font(), Color32::WHITE)
        .size()
}

// ---------------------------------------------------------------------------------------------
// small pure helpers of the sheet
// ---------------------------------------------------------------------------------------------

#[test]
fn kill_the_two_fonts_and_the_colour_helpers_have_their_values() {
    assert_eq!(sui::body_font(), egui::FontId::proportional(14.5));
    assert_eq!(sui::small_font(), egui::FontId::proportional(12.5));
    // lerp: the start is not zero, so a sum in place of the difference shows
    let a = Color32::from_rgb(100, 40, 200);
    let b = Color32::from_rgb(200, 140, 100);
    assert_eq!(sui::lerp_color(a, b, 0.0), a);
    assert_eq!(sui::lerp_color(a, b, 1.0), b);
    assert_eq!(sui::lerp_color(a, b, 0.5), Color32::from_rgb(150, 90, 150));
    // dim: untouched when enabled, 45 % of the strength when not
    let c = Color32::from_rgb(200, 100, 50);
    assert_eq!(sui::dim(c, true), c);
    assert_eq!(sui::dim(c, false), c.gamma_multiply(0.45));
    assert_ne!(sui::dim(c, false), Color32::TRANSPARENT);
}

#[test]
fn kill_the_column_of_cards_is_centred_and_clamped() {
    assert_f(sui::column_inset(600.0), 0.0);
    assert_f(sui::column_inset(440.0), 0.0);
    assert_f(sui::column_inset(800.0), 100.0);
    assert_f(sui::column_inset(700.0), 50.0);
    assert_f(sui::column_inset(1000.0), 100.0);
    assert_f(sui::column_inset(640.0), 20.0);
}

// ---------------------------------------------------------------------------------------------
// separator, row_rect, focus ring
// ---------------------------------------------------------------------------------------------

#[test]
fn kill_the_separator_is_inset_by_the_padding_and_one_point_high() {
    let mut lab = Lab::new(400.0, 300.0, true);
    let p = lab.palette();
    let (rect, seen) = lab.frame(vec![], |ui| {
        sui::separator(ui, &p);
        ui.min_rect()
    });
    assert_f(rect.height(), 1.0);
    let lines = seen.lines_of(p.separator, 1.0);
    assert_eq!(lines.len(), 1, "{seen:?}");
    assert_pos(lines[0].a, pos2(PAD, 0.5));
    assert_pos(lines[0].b, pos2(400.0, 0.5));
}

#[test]
fn kill_a_row_is_highlighted_when_enabled_and_hovered_or_focused_only() {
    let p = Palette::of(true);
    let highlight = Rect::from_min_max(pos2(4.0, 2.0), pos2(396.0, 42.0));
    let draw = |ui: &mut Ui, enabled: bool| {
        let (rect, resp) = sui::row_rect(ui, &p, 44.0, enabled);
        (rect, resp.id)
    };
    // nothing: no highlight
    let mut lab = Lab::new(400.0, 300.0, true);
    let ((rect, _), seen) = lab.frame(vec![], |ui| draw(ui, true));
    assert_rect(rect, Rect::from_min_max(pos2(0.0, 0.0), pos2(400.0, 44.0)));
    assert!(seen.rects_filled(p.card_hover).is_empty(), "{seen:?}");
    // hovered and enabled: highlight, inset by 4 and 2, rounded by 8
    let mut lab = Lab::new(400.0, 300.0, true);
    let (_, seen) = lab.hover(pos2(100.0, 20.0), |ui| draw(ui, true));
    let hl = seen.rects_filled(p.card_hover);
    assert_eq!(hl.len(), 1, "{seen:?}");
    assert_rect(hl[0].rect, highlight);
    assert_f(hl[0].radius, 8.0);
    // hovered but disabled: none (a disabled row only senses hover)
    let mut lab = Lab::new(400.0, 300.0, true);
    let (_, seen) = lab.hover(pos2(100.0, 20.0), |ui| draw(ui, false));
    assert!(seen.rects_filled(p.card_hover).is_empty(), "{seen:?}");
    // focused (not hovered) and enabled: highlight
    let mut lab = Lab::new(400.0, 300.0, true);
    let ((_, id), _) = lab.frame(vec![], |ui| draw(ui, true));
    lab.ctx.memory_mut(|m| m.request_focus(id));
    let (_, seen) = lab.frame(vec![], |ui| draw(ui, true));
    assert_eq!(seen.rects_filled(p.card_hover).len(), 1, "{seen:?}");
}

#[test]
fn kill_the_focus_ring_is_drawn_only_while_the_control_has_focus() {
    let p = Palette::of(true);
    let draw = |ui: &mut Ui| {
        let rect = Rect::from_min_size(pos2(10.0, 10.0), vec2(80.0, 30.0));
        let resp = ui.interact(rect, Id::new("ring"), Sense::click());
        sui::focus_ring(ui, &p, &resp, rect, 6.0);
        resp.id
    };
    let mut lab = Lab::new(200.0, 100.0, true);
    let (id, seen) = lab.frame(vec![], draw);
    assert!(seen.rects.iter().all(|r| r.stroke.color != p.accent));
    lab.ctx.memory_mut(|m| m.request_focus(id));
    let (_, seen) = lab.frame(vec![], draw);
    let ring: Vec<_> = seen
        .rects
        .iter()
        .filter(|r| r.stroke.color == p.accent)
        .collect();
    assert_eq!(ring.len(), 1, "{seen:?}");
    assert_rect(
        ring[0].rect,
        Rect::from_min_size(pos2(11.0, 11.0), vec2(78.0, 28.0)),
    );
    assert_f(ring[0].stroke.width, 2.0);
    assert_f(ring[0].radius, 6.0);
}

// ---------------------------------------------------------------------------------------------
// toggle_row, paint_switch
// ---------------------------------------------------------------------------------------------

#[test]
fn kill_a_toggle_row_puts_label_and_switch_where_the_layout_says() {
    for on in [true, false] {
        for enabled in [true, false] {
            let mut lab = Lab::new(400.0, 300.0, true);
            let p = lab.palette();
            let mut flag = on;
            let (rect, seen) = lab.frame(vec![], |ui| {
                sui::toggle_row(ui, &p, "Flash", &mut flag, enabled);
                ui.min_rect()
            });
            assert_rect(rect, Rect::from_min_max(pos2(0.0, 0.0), pos2(400.0, 44.0)));
            let label = seen.text("Flash");
            assert_f(label.pos.x, PAD);
            assert_f(label.center().y, 22.0);
            assert_eq!(label.color, sui::dim(p.label, enabled));
            // the switch: 46 x 28, PAD from the right edge, centred in the row
            let sw = Rect::from_min_max(pos2(338.0, 8.0), pos2(384.0, 36.0));
            let track_fill = sui::dim(if on { p.accent_on } else { p.switch_off }, enabled);
            let tracks = seen.rects_filled(track_fill);
            assert_eq!(tracks.len(), 1, "on={on} enabled={enabled}: {seen:?}");
            assert_rect(tracks[0].rect, sw);
            assert_f(tracks[0].radius, 14.0);
            let outline: Vec<_> = seen
                .rects
                .iter()
                .filter(|r| r.stroke.color == sui::dim(p.control_border, enabled))
                .collect();
            assert_eq!(outline.len(), 1, "{seen:?}");
            assert_rect(outline[0].rect, sw);
            assert_f(outline[0].radius, 14.0);
            // the knob sits at the right end when on, at the left end when off
            let knob_x = if on { 370.0 } else { 352.0 };
            let knob = seen
                .circles
                .iter()
                .find(|c| c.fill == sui::dim(p.knob, enabled))
                .unwrap_or_else(|| panic!("{seen:?}"));
            assert_pos(knob.center, pos2(knob_x, 22.0));
            assert_f(knob.radius, 12.0);
            let shadow = seen
                .circles
                .iter()
                .find(|c| c.fill == Color32::from_black_alpha(40))
                .unwrap_or_else(|| panic!("{seen:?}"));
            assert_pos(shadow.center, pos2(knob_x, 23.0));
            assert_f(shadow.radius, 12.0);
        }
    }
}

#[test]
fn kill_the_switch_knob_slides_between_the_ends_while_it_animates() {
    let mut lab = Lab::new(400.0, 300.0, true);
    let p = lab.palette();
    let mut flag = false;
    lab.frame(vec![], |ui| {
        sui::toggle_row(ui, &p, "Flash", &mut flag, true);
    });
    // switched on: a few frames later the knob is between the two ends, then at the right one
    flag = true;
    let (_, first) = lab.frame(vec![], |ui| {
        sui::toggle_row(ui, &p, "Flash", &mut flag, true);
    });
    let x0 = first
        .circles
        .iter()
        .find(|c| c.fill == p.knob)
        .expect("knob")
        .center
        .x;
    assert!((352.0..=370.0).contains(&x0), "{x0}");
    for _ in 0..12 {
        lab.frame(vec![], |ui| {
            sui::toggle_row(ui, &p, "Flash", &mut flag, true);
        });
    }
    let (_, last) = lab.frame(vec![], |ui| {
        sui::toggle_row(ui, &p, "Flash", &mut flag, true);
    });
    let x1 = last
        .circles
        .iter()
        .find(|c| c.fill == p.knob)
        .expect("knob")
        .center
        .x;
    assert_f(x1, 370.0);
    assert!(x1 >= x0);
}

#[test]
fn kill_paint_switch_draws_a_pill_a_shadow_and_a_knob_of_its_own_size() {
    let mut lab = Lab::new(200.0, 100.0, true);
    let p = lab.palette();
    let sw = Rect::from_min_size(pos2(20.0, 30.0), vec2(60.0, 20.0));
    let (_, seen) = lab.frame(vec![], |ui| {
        sui::paint_switch(ui, &p, sw, true, Id::new("sw"), true);
    });
    // radius 10 (half the height); knob radius 8, centre 10 inside the right end
    assert_f(seen.rects_filled(p.accent_on)[0].radius, 10.0);
    let knob = seen
        .circles
        .iter()
        .find(|c| c.fill == p.knob)
        .expect("knob");
    assert_pos(knob.center, pos2(70.0, 40.0));
    assert_f(knob.radius, 8.0);
    let shadow = seen
        .circles
        .iter()
        .find(|c| c.fill == Color32::from_black_alpha(40))
        .expect("shadow");
    assert_pos(shadow.center, pos2(70.0, 41.0));
    assert_f(shadow.radius, 8.0);
}

// ---------------------------------------------------------------------------------------------
// check_row
// ---------------------------------------------------------------------------------------------

#[test]
fn kill_a_check_row_draws_its_tick_only_when_selected_and_at_the_right_place() {
    let mut lab = Lab::new(400.0, 300.0, true);
    let p = lab.palette();
    let (rect, seen) = lab.frame(vec![], |ui| {
        sui::check_row(ui, &p, "Standard", true);
        ui.min_rect()
    });
    assert_rect(rect, Rect::from_min_max(pos2(0.0, 0.0), pos2(400.0, 44.0)));
    let label = seen.text("Standard");
    assert_f(label.pos.x, PAD);
    assert_f(label.center().y, 22.0);
    // the tick: centre PAD + 7 from the right edge
    let c = pos2(377.0, 22.0);
    let ticks = seen.lines_of(p.accent, 2.4);
    assert_eq!(ticks.len(), 2, "{seen:?}");
    let (a, b, d) = (
        c + vec2(-6.0, 0.5),
        c + vec2(-2.0, 5.0),
        c + vec2(7.0, -5.0),
    );
    assert!(has_line(&ticks, a, b), "{ticks:?}");
    assert!(has_line(&ticks, b, d), "{ticks:?}");
    // not selected: no tick
    let mut lab = Lab::new(400.0, 300.0, true);
    let (_, seen) = lab.frame(vec![], |ui| {
        sui::check_row(ui, &p, "Standard", false);
    });
    assert!(seen.lines_of(p.accent, 2.4).is_empty(), "{seen:?}");
}

#[test]
fn kill_a_check_row_reports_a_press() {
    let mut lab = Lab::new(400.0, 300.0, true);
    let p = lab.palette();
    let r = lab.click(pos2(100.0, 20.0), |ui| {
        sui::check_row(ui, &p, "Nvme", false)
    });
    assert!(!r[0].0 && r[1].0, "pressed on release only");
}

// ---------------------------------------------------------------------------------------------
// button_row
// ---------------------------------------------------------------------------------------------

#[test]
fn kill_a_button_row_centres_a_pill_button_at_the_right_edge() {
    let mut lab = Lab::new(400.0, 300.0, true);
    let p = lab.palette();
    let ((rect, bw), seen) = lab.frame(vec![], |ui| {
        let bw = no_wrap(ui, "Open folder").x + 28.0;
        sui::button_row(ui, &p, "Data folder", "Open folder", true, "t");
        (ui.min_rect(), bw)
    });
    assert_rect(rect, Rect::from_min_max(pos2(0.0, 0.0), pos2(400.0, 44.0)));
    let label = seen.text("Data folder");
    assert_f(label.pos.x, PAD);
    assert_f(label.center().y, 22.0);
    let cx = 400.0 - PAD - bw / 2.0;
    let br = Rect::from_center_size(pos2(cx, 22.0), vec2(bw, 32.0));
    let fills = seen.rects_filled(p.seg_track);
    assert_eq!(fills.len(), 1, "{seen:?}");
    assert_rect(fills[0].rect, br);
    assert_f(fills[0].radius, 8.0);
    let outline: Vec<_> = seen
        .rects
        .iter()
        .filter(|r| r.stroke.color == p.control_border)
        .collect();
    assert_eq!(outline.len(), 1);
    assert_rect(outline[0].rect, br);
    // the button text is centred in the pill
    let text = seen.text("Open folder");
    assert_pos(text.center(), pos2(cx, 22.0));
    assert_eq!(text.color, p.accent);
}

#[test]
fn kill_a_two_line_label_makes_the_button_row_taller_and_stays_centred() {
    let mut lab = Lab::new(260.0, 300.0, true);
    let p = lab.palette();
    let (rect, seen) = lab.frame(vec![], |ui| {
        sui::button_row(ui, &p, LONG, "Go", true, "t");
        ui.min_rect()
    });
    let label = seen.texts.iter().find(|t| t.text == LONG).expect("label");
    assert!(label.size.y > 28.0, "wraps to several lines");
    assert_f(rect.height(), label.size.y + 16.0);
    assert_f(label.center().y, rect.height() / 2.0);
    let fills = seen.rects_filled(p.seg_track);
    assert_f(fills[0].rect.center().y, rect.height() / 2.0);
}

#[test]
fn kill_a_button_is_hit_in_a_44_high_area_and_a_disabled_one_never_lights_up() {
    let p = Palette::of(true);
    let btn_w = Lab::new(400.0, 300.0, true)
        .frame(vec![], |ui| no_wrap(ui, "Go").x + 28.0)
        .0;
    let cx = 400.0 - PAD - btn_w / 2.0;
    // hovered inside the 44 high hit area but outside the 32 high drawn pill
    let at = pos2(cx, 22.0 + 19.0);
    let mut lab = Lab::new(400.0, 300.0, true);
    let (_, seen) = lab.hover(at, |ui| sui::button_row(ui, &p, "Label", "Go", true, "t"));
    assert_eq!(seen.rects_filled(p.card_hover).len(), 1, "{seen:?}");
    assert!(seen.rects_filled(p.seg_track).is_empty());
    // clearly outside the hit area (egui also counts a pointer within a few points): not hovered
    let mut lab = Lab::new(400.0, 300.0, true);
    let (_, seen) = lab.hover(pos2(cx, 22.0 + 32.0), |ui| {
        sui::button_row(ui, &p, "Label", "Go", true, "t")
    });
    assert!(seen.rects_filled(p.card_hover).is_empty(), "{seen:?}");
    // disabled and hovered: still the plain fill, and the button text is dimmed
    let mut lab = Lab::new(400.0, 300.0, true);
    let (_, seen) = lab.hover(pos2(cx, 22.0), |ui| {
        sui::button_row(ui, &p, "Label", "Go", false, "t")
    });
    assert!(seen.rects_filled(p.card_hover).is_empty(), "{seen:?}");
    assert_eq!(seen.rects_filled(p.seg_track).len(), 1);
    assert_eq!(seen.text("Go").color, sui::dim(p.accent, false));
    // a click inside the hit area presses it; a disabled one never reports a press
    let mut lab = Lab::new(400.0, 300.0, true);
    let r = lab.click(at, |ui| sui::button_row(ui, &p, "Label", "Go", true, "t"));
    assert!(!r[0].0 && r[1].0);
    let mut lab = Lab::new(400.0, 300.0, true);
    let r = lab.click(pos2(cx, 22.0), |ui| {
        sui::button_row(ui, &p, "Label", "Go", false, "t")
    });
    assert!(!r[0].0 && !r[1].0);
}

// ---------------------------------------------------------------------------------------------
// details_row, value_row
// ---------------------------------------------------------------------------------------------

#[test]
fn kill_a_details_row_has_a_chevron_that_turns_down_when_opened() {
    let p = Palette::of(true);
    let mut lab = Lab::new(400.0, 600.0, true);
    let draw = |ui: &mut Ui| {
        sui::details_row(ui, &p, "Details", "The body text");
        ui.min_rect()
    };
    let (rect, closed) = lab.frame(vec![], draw);
    assert_rect(rect, Rect::from_min_max(pos2(0.0, 0.0), pos2(400.0, 44.0)));
    let label = closed.text("Details");
    assert_f(label.pos.x, PAD);
    assert_f(label.center().y, 22.0);
    let c = pos2(377.0, 22.0);
    let chev = closed.lines_of(p.caption, 2.0);
    assert_eq!(chev.len(), 2, "{closed:?}");
    let (a, b, d) = (
        c + vec2(-2.5, -5.0),
        c + vec2(2.5, 0.0),
        c + vec2(-2.5, 5.0),
    );
    assert!(has_line(&chev, a, b), "{chev:?}");
    assert!(has_line(&chev, b, d), "{chev:?}");
    assert!(closed.texts.iter().all(|t| t.text != "The body text"));
    // pressed: opens, the chevron points down and the body shows (small text, under the row)
    let frames = lab.click(pos2(100.0, 20.0), draw);
    let opened = &frames[1].1;
    let chev = opened.lines_of(p.caption, 2.0);
    assert_eq!(chev.len(), 2, "{opened:?}");
    let (a, b, d) = (
        c + vec2(-5.0, -2.5),
        c + vec2(0.0, 2.5),
        c + vec2(5.0, -2.5),
    );
    assert!(has_line(&chev, a, b), "{chev:?}");
    assert!(has_line(&chev, b, d), "{chev:?}");
    let body = opened.text("The body text");
    assert_f(body.font, 12.5);
    assert!(body.pos.y >= 44.0 - 0.01, "{body:?}");
    assert_f(body.pos.x, PAD);
    // and a second press closes it again
    let frames = lab.click(pos2(100.0, 20.0), draw);
    let again = frames[1].1.lines_of(p.caption, 2.0);
    assert_eq!(again.len(), 2);
    assert!(has_line(&again, c + vec2(-2.5, -5.0), c + vec2(2.5, 0.0)));
}

#[test]
fn kill_a_value_row_puts_the_value_flush_right_and_both_texts_on_the_middle_line() {
    let mut lab = Lab::new(400.0, 300.0, true);
    let p = lab.palette();
    let (rect, seen) = lab.frame(vec![], |ui| {
        sui::value_row(ui, &p, "Version", "1.2.3");
        ui.min_rect()
    });
    assert_rect(rect, Rect::from_min_max(pos2(0.0, 0.0), pos2(400.0, 44.0)));
    let label = seen.text("Version");
    assert_f(label.pos.x, PAD);
    assert_f(label.center().y, 22.0);
    let value = seen.text("1.2.3");
    assert_f(value.pos.x + value.size.x, 400.0 - PAD);
    assert_f(value.center().y, 22.0);
    assert_eq!(value.color, p.caption);
    // a value-less line (the build line without a colon) leaves the right side empty
    let mut lab = Lab::new(400.0, 300.0, true);
    let (_, seen) = lab.frame(vec![], |ui| sui::value_row(ui, &p, "Unknown build", ""));
    assert_f(seen.text("Unknown build").pos.x, PAD);
}

// ---------------------------------------------------------------------------------------------
// the label of a row wraps beside its control (all five kinds of row)
// ---------------------------------------------------------------------------------------------

#[test]
fn kill_every_row_wraps_its_label_at_the_room_beside_its_control() {
    let p = Palette::of(true);
    let mut w = 140.0_f32;
    while w <= 640.0 {
        let mut lab = Lab::new(w, 900.0, true);
        // (name, width taken by the control and the gaps; 0 = worked out inside)
        let probes: [(&str, f32); 5] = [
            ("toggle", PAD * 2.0 + 46.0 + 8.0),
            ("check", PAD * 2.0 + 28.0),
            ("details", PAD * 2.0 + 28.0),
            ("button", 0.0),
            ("value", 0.0),
        ];
        for (name, taken) in probes {
            let (res, seen) = lab.frame(vec![], |ui| {
                let want = match name {
                    "button" => {
                        let bw = no_wrap(ui, "Open folder").x + 28.0;
                        ui.available_width() - PAD * 2.0 - bw - 8.0
                    }
                    "value" => {
                        let vw = no_wrap(ui, "value text").x;
                        ui.available_width() - PAD * 2.0 - vw - 12.0
                    }
                    _ => ui.available_width() - taken,
                };
                let want_size = ref_galley(ui, LONG, want);
                match name {
                    "toggle" => {
                        let mut on = true;
                        sui::toggle_row(ui, &p, LONG, &mut on, true);
                    }
                    "check" => {
                        sui::check_row(ui, &p, LONG, true);
                    }
                    "details" => sui::details_row(ui, &p, LONG, ""),
                    "button" => {
                        sui::button_row(ui, &p, LONG, "Open folder", true, "t");
                    }
                    _ => sui::value_row(ui, &p, LONG, "value text"),
                }
                (want_size, ui.min_rect().height())
            });
            let (want_size, height) = res;
            let label = seen
                .texts
                .iter()
                .find(|t| t.text == LONG)
                .unwrap_or_else(|| panic!("{name} w={w}: {seen:?}"));
            assert_f(label.size.x, want_size.x);
            assert_f(label.size.y, want_size.y);
            assert_f(height, 44.0_f32.max(want_size.y + 16.0));
            assert_f(label.center().y, height / 2.0);
        }
        w += 3.0;
    }
}

// ---------------------------------------------------------------------------------------------
// segmented control
// ---------------------------------------------------------------------------------------------

fn three() -> Vec<String> {
    vec!["One".to_string(), "Two".to_string(), "Three".to_string()]
}

#[test]
fn kill_a_segmented_control_splits_its_width_and_slides_the_pill() {
    let labels = three();
    for height in [32.0_f32, 40.0] {
        let mut lab = Lab::new(400.0, 300.0, true);
        let p = lab.palette();
        let (_, seen) = lab.frame(vec![], |ui| {
            sui::segmented(ui, &p, "s", &labels, 1, 300.0, height);
        });
        let radius = (height / 4.0).max(6.0);
        let track = seen.rects_filled(p.seg_track);
        assert_eq!(track.len(), 1, "{seen:?}");
        assert_rect(
            track[0].rect,
            Rect::from_min_size(Pos2::ZERO, vec2(300.0, height)),
        );
        assert_f(track[0].radius, radius);
        // the pill is the second third, 2 points inside it, one less round
        let pill = seen.rects_filled(p.seg_selected);
        assert_eq!(pill.len(), 1);
        assert_rect(
            pill[0].rect,
            Rect::from_min_size(pos2(102.0, 2.0), vec2(96.0, height - 4.0)),
        );
        assert_f(pill[0].radius, radius - 1.0);
        // both outlines: the track's, and the pill's one point less round
        let outlines: Vec<_> = seen
            .rects
            .iter()
            .filter(|r| r.stroke.color == p.control_border)
            .collect();
        assert_eq!(outlines.len(), 2, "{seen:?}");
        let pill_outline = outlines
            .iter()
            .find(|r| near_rect(r.rect, pill[0].rect))
            .expect("the pill has an outline");
        assert_f(pill_outline.radius, radius - 1.0);
        let track_outline = outlines
            .iter()
            .find(|r| near_rect(r.rect, track[0].rect))
            .expect("the track has an outline");
        assert_f(track_outline.radius, radius);
        for (i, name) in labels.iter().enumerate() {
            let t = seen.text(name);
            assert_pos(t.center(), pos2(50.0 + 100.0 * i as f32, height / 2.0));
            assert_f(t.font, 14.5);
        }
        assert_eq!(
            seen.text("Two").color,
            lab.ctx.style().visuals.strong_text_color()
        );
        assert_eq!(seen.text("One").color, p.label);
        assert_eq!(seen.text("Three").color, p.label);
    }
    // a selection past the end is pinned to the last segment
    let mut lab = Lab::new(400.0, 300.0, true);
    let p = lab.palette();
    let (_, seen) = lab.frame(vec![], |ui| {
        sui::segmented(ui, &p, "s", &labels, 99, 300.0, 32.0);
    });
    assert_rect(
        seen.rects_filled(p.seg_selected)[0].rect,
        Rect::from_min_size(pos2(202.0, 2.0), vec2(96.0, 28.0)),
    );
    // and the pill moves, over a few frames, to a newly chosen segment
    let mut lab = Lab::new(400.0, 300.0, true);
    lab.frame(vec![], |ui| {
        sui::segmented(ui, &p, "s", &labels, 0, 300.0, 32.0);
    });
    let (_, mid) = lab.frame(vec![], |ui| {
        sui::segmented(ui, &p, "s", &labels, 2, 300.0, 32.0);
    });
    let x = mid.rects_filled(p.seg_selected)[0].rect.min.x;
    assert!((2.0..=202.0).contains(&x), "{x}");
    for _ in 0..12 {
        lab.frame(vec![], |ui| {
            sui::segmented(ui, &p, "s", &labels, 2, 300.0, 32.0);
        });
    }
    let (_, end) = lab.frame(vec![], |ui| {
        sui::segmented(ui, &p, "s", &labels, 2, 300.0, 32.0);
    });
    assert_f(end.rects_filled(p.seg_selected)[0].rect.min.x, 202.0);
}

#[test]
fn kill_the_segment_font_is_13_below_30_points_and_the_body_font_from_30_up() {
    let labels = three();
    for (height, want) in [
        (24.0_f32, 13.0_f32),
        (29.9, 13.0),
        (30.0, 14.5),
        (32.0, 14.5),
    ] {
        let mut lab = Lab::new(400.0, 300.0, true);
        let p = lab.palette();
        let (_, seen) = lab.frame(vec![], |ui| {
            sui::segmented(ui, &p, "s", &labels, 0, 300.0, height);
        });
        assert_f(seen.text("One").font, want);
    }
    // a short control still has the 6 point minimum radius
    let mut lab = Lab::new(400.0, 300.0, true);
    let p = lab.palette();
    let (_, seen) = lab.frame(vec![], |ui| {
        sui::segmented(ui, &p, "s", &labels, 0, 300.0, 20.0);
    });
    assert_f(seen.rects_filled(p.seg_track)[0].radius, 6.0);
}

#[test]
fn kill_only_an_unselected_segment_lights_up_under_the_pointer() {
    let labels = three();
    let p = Palette::of(true);
    let draw = |ui: &mut Ui| {
        sui::segmented(ui, &p, "s", &labels, 1, 300.0, 32.0);
    };
    let lit = p.card_hover.gamma_multiply(0.6);
    // over the unselected first segment: its shrunk rect lights up
    let mut lab = Lab::new(400.0, 300.0, true);
    let (_, seen) = lab.hover(pos2(50.0, 16.0), draw);
    let rects = seen.rects_filled(lit);
    assert_eq!(rects.len(), 1, "{seen:?}");
    assert_rect(
        rects[0].rect,
        Rect::from_min_size(pos2(2.0, 2.0), vec2(96.0, 28.0)),
    );
    assert_f(rects[0].radius, 7.0);
    // over the selected one: nothing lights up
    let mut lab = Lab::new(400.0, 300.0, true);
    let (_, seen) = lab.hover(pos2(150.0, 16.0), draw);
    assert!(seen.rects_filled(lit).is_empty(), "{seen:?}");
    // pointer away: nothing
    let mut lab = Lab::new(400.0, 300.0, true);
    let (_, seen) = lab.hover(pos2(350.0, 100.0), draw);
    assert!(seen.rects_filled(lit).is_empty(), "{seen:?}");
}

#[test]
fn kill_a_press_on_a_segment_reports_its_index() {
    let labels = three();
    let p = Palette::of(true);
    let mut lab = Lab::new(400.0, 300.0, true);
    let r = lab.click(pos2(250.0, 16.0), |ui| {
        sui::segmented(ui, &p, "s", &labels, 0, 300.0, 32.0)
    });
    assert_eq!(r[1].0, Some(2));
    assert_eq!(r[0].0, None);
}

// ---------------------------------------------------------------------------------------------
// segmented_row: inline when it fits, stacked when not
// ---------------------------------------------------------------------------------------------

fn units() -> Vec<String> {
    vec!["Cell".into(), "MB".into(), "Column".into()]
}

/// (label width, segmented width, text height) of a row for these texts.
fn row_sizes(label: &str, labels: &[String]) -> (f32, f32, f32) {
    let mut lab = Lab::new(900.0, 300.0, true);
    lab.frame(vec![], |ui| {
        let label_w = no_wrap(ui, label).x;
        let widest = labels
            .iter()
            .map(|l| no_wrap(ui, l).x)
            .fold(0.0_f32, f32::max);
        (
            label_w,
            (widest + 28.0) * labels.len() as f32,
            ref_galley(ui, label, 1000.0).y,
        )
    })
    .0
}

#[test]
fn kill_a_segmented_row_goes_inline_exactly_when_label_and_control_fit() {
    let labels = units();
    let (label_w, seg_w, gh) = row_sizes("Units", &labels);
    let fit = label_w + seg_w + PAD * 3.0;
    // a little more than needed: inline, one row high, control flush right
    let w = fit + 0.5;
    let mut lab = Lab::new(w, 300.0, true);
    let p = lab.palette();
    let (rect, seen) = lab.frame(vec![], |ui| {
        sui::segmented_row(ui, &p, "u", "Units", &labels, 1);
        ui.min_rect()
    });
    assert_f(rect.height(), 44.0);
    let label = seen.text("Units");
    assert_f(label.pos.x, PAD);
    assert_f(label.center().y, 22.0);
    let track = seen.rects_filled(p.seg_track);
    assert_eq!(track.len(), 1, "{seen:?}");
    assert_rect(
        track[0].rect,
        Rect::from_center_size(pos2(w - PAD - seg_w / 2.0, 22.0), vec2(seg_w, 32.0)),
    );
    // a little less: stacked, label above (8 down), control below, 4 spare at the bottom
    let w = fit - 1.0;
    let mut lab = Lab::new(w, 300.0, true);
    let (rect, seen) = lab.frame(vec![], |ui| {
        sui::segmented_row(ui, &p, "u", "Units", &labels, 1);
        ui.min_rect()
    });
    assert_f(rect.height(), gh + 8.0 + 8.0 + 44.0 + 4.0);
    let label = seen.text("Units");
    assert_f(label.pos.x, PAD);
    assert_f(label.pos.y, 8.0);
    let track = seen.rects_filled(p.seg_track);
    assert_rect(
        track[0].rect,
        Rect::from_min_size(pos2(PAD, 8.0 + gh + 8.0 + 6.0), vec2(w - 2.0 * PAD, 32.0)),
    );
}

#[test]
fn kill_a_stacked_segmented_row_wraps_its_label_at_the_row_width() {
    let labels = units();
    let mut w = 200.0_f32;
    while w <= 420.0 {
        let mut lab = Lab::new(w, 600.0, true);
        let p = lab.palette();
        let ((want, height), seen) = lab.frame(vec![], |ui| {
            let want = ref_galley(ui, LONG, w - PAD * 2.0);
            sui::segmented_row(ui, &p, "u", LONG, &labels, 0);
            (want, ui.min_rect().height())
        });
        let label = seen.text(LONG);
        assert_f(label.size.x, want.x);
        assert_f(label.size.y, want.y);
        assert_f(height, want.y + 8.0 + 8.0 + 44.0 + 4.0);
        assert_f(label.pos.y, 8.0);
        let track = seen.rects_filled(p.seg_track);
        assert_rect(
            track[0].rect,
            Rect::from_min_size(
                pos2(PAD, 8.0 + want.y + 8.0 + 6.0),
                vec2(w - PAD * 2.0, 32.0),
            ),
        );
        w += 4.0;
    }
}

// ---------------------------------------------------------------------------------------------
// gear_button
// ---------------------------------------------------------------------------------------------

#[test]
fn kill_the_gear_has_eight_spokes_two_rings_and_an_optional_dot() {
    let mut lab = Lab::new(100.0, 100.0, true);
    let p = lab.palette();
    let col = lab.ctx.style().visuals.strong_text_color();
    let panel = lab.ctx.style().visuals.panel_fill;
    let (clicked, seen) = lab.frame(vec![], |ui| {
        sui::gear_button(ui, &p, "Settings", "tip", true, false, false)
    });
    assert!(!clicked);
    let c = pos2(15.0, 12.0);
    let spokes = seen.lines_of(col, 3.0);
    assert_eq!(spokes.len(), 8, "{seen:?}");
    for k in 0..8 {
        let a = std::f32::consts::FRAC_PI_4 * k as f32;
        let d = vec2(a.cos(), a.sin());
        assert!(has_line(&spokes, c + d * 6.0, c + d * 8.6), "spoke {k}");
    }
    let rings: Vec<_> = seen
        .circles
        .iter()
        .filter(|r| r.stroke.color == col)
        .collect();
    assert_eq!(rings.len(), 2, "{seen:?}");
    assert!(rings
        .iter()
        .any(|r| near(r.radius, 5.6) && near(r.stroke.width, 2.4)));
    assert!(rings
        .iter()
        .any(|r| near(r.radius, 1.8) && near(r.stroke.width, 1.6)));
    for r in &rings {
        assert_pos(r.center, c);
    }
    // the dot sits at the top right corner: a ring of the panel colour and an amber core
    let dc = pos2(30.0 - 3.5, 4.5);
    let back = seen.circles.iter().find(|r| r.fill == panel).expect("back");
    assert_pos(back.center, dc);
    assert_f(back.radius, 4.5);
    let core = seen
        .circles
        .iter()
        .find(|r| r.fill == p.warn)
        .expect("core");
    assert_pos(core.center, dc);
    assert_f(core.radius, 3.4);
    // without the dot none of that is drawn
    let mut lab = Lab::new(100.0, 100.0, true);
    let (_, seen) = lab.frame(vec![], |ui| {
        sui::gear_button(ui, &p, "Settings", "tip", false, false, false)
    });
    assert!(seen
        .circles
        .iter()
        .all(|r| r.fill != p.warn && r.fill != panel));
}

#[test]
fn kill_the_gear_is_lit_when_hovered_focused_or_open_and_otherwise_not() {
    let p = Palette::of(true);
    let draw = |ui: &mut Ui, open: bool, take_focus: bool| {
        sui::gear_button(ui, &p, "Settings", "tip", false, open, take_focus)
    };
    let lit = |seen: &Seen| {
        let v = seen.rects_filled(p.card_hover);
        v.iter().for_each(|r| {
            assert_rect(r.rect, Rect::from_min_size(Pos2::ZERO, vec2(30.0, 24.0)));
            assert_f(r.radius, 6.0);
        });
        v.len()
    };
    // none of the three
    let mut lab = Lab::new(100.0, 100.0, true);
    let (_, seen) = lab.frame(vec![], |ui| draw(ui, false, false));
    assert_eq!(lit(&seen), 0, "{seen:?}");
    // open only
    let mut lab = Lab::new(100.0, 100.0, true);
    let (_, seen) = lab.frame(vec![], |ui| draw(ui, true, false));
    assert_eq!(lit(&seen), 1, "{seen:?}");
    // hovered only
    let mut lab = Lab::new(100.0, 100.0, true);
    let (_, seen) = lab.hover(pos2(15.0, 12.0), |ui| draw(ui, false, false));
    assert_eq!(lit(&seen), 1, "{seen:?}");
    // focused only (the sheet just closed and gives the keyboard back)
    let mut lab = Lab::new(100.0, 100.0, true);
    lab.frame(vec![], |ui| draw(ui, false, true));
    let (_, seen) = lab.frame(vec![], |ui| draw(ui, false, false));
    assert_eq!(lit(&seen), 1, "{seen:?}");
}

// ---------------------------------------------------------------------------------------------
// keep_focus_inside
// ---------------------------------------------------------------------------------------------

/// Four tracked toggle rows and one control outside the list, then `keep_focus_inside`.
fn focus_frame(lab: &mut Lab, events: Vec<Event>) -> (Vec<Id>, Id) {
    let p = lab.palette();
    lab.raw_frame(events, |ctx| {
        ctx.data_mut(|d| d.insert_temp(sui::focus_list_id(), Vec::<Id>::new()));
        let mut outside = Id::NULL;
        egui::CentralPanel::default()
            .frame(egui::Frame::NONE)
            .show(ctx, |ui| {
                for name in ["a", "b", "c", "d"] {
                    let mut on = false;
                    sui::toggle_row(ui, &p, name, &mut on, true);
                }
                let resp = ui.interact(
                    Rect::from_min_size(pos2(0.0, 250.0), vec2(50.0, 20.0)),
                    Id::new("outside"),
                    Sense::click(),
                );
                outside = resp.id;
            });
        sui::keep_focus_inside(ctx);
        let list: Vec<Id> = ctx
            .data(|d| d.get_temp(sui::focus_list_id()))
            .unwrap_or_default();
        (list, outside)
    })
    .0
}

fn focused(lab: &Lab) -> Option<Id> {
    lab.ctx.memory(|m| m.focused())
}

fn last_focus(lab: &Lab) -> Option<Id> {
    lab.ctx
        .data(|d| d.get_temp::<Id>(Id::new("settings-last-focus")))
}

#[test]
fn kill_the_focus_wraps_around_the_list_in_both_directions() {
    for shift in [false, true] {
        for i in 0..4_usize {
            let mut lab = Lab::new(300.0, 300.0, true);
            let (ids, outside) = focus_frame(&mut lab, vec![]);
            assert_eq!(ids.len(), 4);
            // the last Tab pressed had (or had not) Shift; the last control was ids[i]; the
            // focus has strayed to a control outside the list
            lab.ctx
                .data_mut(|d| d.insert_temp(Id::new("settings-last-shift"), shift));
            lab.ctx
                .data_mut(|d| d.insert_temp(Id::new("settings-last-focus"), ids[i]));
            lab.ctx.memory_mut(|m| m.request_focus(outside));
            focus_frame(&mut lab, vec![]);
            let want = if shift {
                ids[(i + 3) % 4]
            } else {
                ids[(i + 1) % 4]
            };
            assert_eq!(focused(&lab), Some(want), "shift={shift} from {i}");
            assert_eq!(last_focus(&lab), Some(want));
        }
    }
}

#[test]
fn kill_with_no_control_remembered_the_focus_goes_to_the_first_or_the_last() {
    for shift in [false, true] {
        let mut lab = Lab::new(300.0, 300.0, true);
        let (ids, outside) = focus_frame(&mut lab, vec![]);
        lab.ctx
            .data_mut(|d| d.insert_temp(Id::new("settings-last-shift"), shift));
        lab.ctx.memory_mut(|m| m.request_focus(outside));
        focus_frame(&mut lab, vec![]);
        let want = if shift { ids[3] } else { ids[0] };
        assert_eq!(focused(&lab), Some(want), "shift={shift}");
    }
}

#[test]
fn kill_a_focus_inside_the_list_is_left_alone_and_remembered() {
    let mut lab = Lab::new(300.0, 300.0, true);
    let (ids, _) = focus_frame(&mut lab, vec![]);
    lab.ctx.memory_mut(|m| m.request_focus(ids[2]));
    focus_frame(&mut lab, vec![]);
    assert_eq!(focused(&lab), Some(ids[2]));
    assert_eq!(last_focus(&lab), Some(ids[2]));
}

#[test]
fn kill_nothing_is_focused_without_a_tab_key_and_no_focus_is_forced() {
    let mut lab = Lab::new(300.0, 300.0, true);
    focus_frame(&mut lab, vec![]);
    focus_frame(&mut lab, vec![]);
    assert_eq!(focused(&lab), None, "no Tab, no focus: nothing is grabbed");
    assert_eq!(last_focus(&lab), None);
}

#[test]
fn kill_tab_with_nothing_focused_lands_inside_the_list() {
    // a Tab that leaves the focus on nothing is caught and put on a control of the list
    let mut lab = Lab::new(300.0, 300.0, true);
    let (ids, _) = focus_frame(&mut lab, vec![]);
    focus_frame(&mut lab, vec![tab_key(false)]);
    let now = focused(&lab).expect("a control has the focus");
    assert!(ids.contains(&now), "{now:?} not in {ids:?}");
}

// ---------------------------------------------------------------------------------------------
// profile_rows
// ---------------------------------------------------------------------------------------------

#[test]
fn kill_the_profile_list_has_two_separators_and_one_tick_at_the_chosen_row() {
    for (n, choice) in [
        ProfileChoice::Auto,
        ProfileChoice::Fixed(Profile::Standard),
        ProfileChoice::Fixed(Profile::Nvme),
    ]
    .into_iter()
    .enumerate()
    {
        let mut lab = Lab::new(400.0, 600.0, true);
        let p = lab.palette();
        let mut state = ProfileState::new(choice, true);
        let (_, seen) = lab.frame(vec![], |ui| {
            ui.spacing_mut().item_spacing.y = 0.0;
            sui::profile_rows(ui, &p, Lang::En, &mut state);
        });
        let seps = seen.lines_of(p.separator, 1.0);
        assert_eq!(seps.len(), 2, "{seen:?}");
        let ticks = seen.lines_of(p.accent, 2.4);
        assert_eq!(ticks.len(), 2, "{seen:?}");
        // rows are 44 high with 1 point separators between them: row n starts at 45 * n
        let row_mid = 45.0 * n as f32 + 22.0;
        for t in &ticks {
            assert!(
                (t.a.y - row_mid).abs() < 8.0 && (t.b.y - row_mid).abs() < 8.0,
                "{t:?}"
            );
        }
        // the separators lie between the rows
        let mut ys: Vec<f32> = seps.iter().map(|l| l.a.y).collect();
        ys.sort_by(f32::total_cmp);
        assert_f(ys[0], 44.5);
        assert_f(ys[1], 89.5);
    }
}

#[test]
fn kill_the_automatic_row_names_what_was_detected() {
    let mut lab = Lab::new(400.0, 600.0, true);
    let p = lab.palette();
    let mut state = ProfileState::new(ProfileChoice::Auto, false);
    state.refresh(&[0], &|d| d.iter().map(|_| Some(true)).collect());
    let (_, seen) = lab.frame(vec![], |ui| {
        sui::profile_rows(ui, &p, Lang::En, &mut state);
    });
    assert!(
        seen.texts.iter().any(|t| t.text == "Auto (NVMe)"),
        "{seen:?}"
    );
    assert!(seen.texts.iter().any(|t| t.text == "Standard"));
    assert!(seen.texts.iter().any(|t| t.text == "NVMe"));
}

#[test]
fn kill_the_profile_summary_is_the_translated_footnote_in_every_language() {
    for lang in Lang::ALL {
        let s = crate::profile_ui::summary(lang);
        assert_eq!(s, t(lang, Text::ProfEffectShort));
        assert!(s.len() > 20, "{lang:?}: {s:?}");
        assert_ne!(s, "xyzzy");
    }
}

#[test]
fn kill_auto_resolves_from_the_detection_whatever_the_choice_is() {
    let mut s = ProfileState::new(ProfileChoice::Fixed(Profile::Standard), false);
    s.refresh(&[0, 1], &|d| d.iter().map(|_| Some(true)).collect());
    assert_eq!(s.auto_resolved(), Profile::Nvme);
    assert_eq!(s.resolved(), Profile::Standard);
}

#[test]
fn kill_the_question_mark_button_is_drawn() {
    let mut lab = Lab::new(300.0, 200.0, true);
    let (_, seen) = lab.frame(vec![], |ui| {
        crate::profile_ui::info_button(ui, Lang::En, "explanation");
    });
    let q = seen.text("?");
    assert!(q.pos.x >= 0.0 && q.pos.y >= 0.0);
}

// ---------------------------------------------------------------------------------------------
// the sheet's content: which segment is chosen, and the separators of the About card
// ---------------------------------------------------------------------------------------------

fn build(lines: &[&str]) -> BuildLine {
    BuildLine {
        short: String::new(),
        compact: String::new(),
        full: lines.join("\n"),
    }
}

fn draw_content(
    lab: &mut Lab,
    lang: &mut Lang,
    appearance: &mut Appearance,
    units: &mut ByteUnits,
    about: &BuildLine,
) -> Seen {
    let p = lab.palette();
    let mut profile = ProfileState::new(ProfileChoice::Auto, true);
    let mut export = ExportState::default();
    let mut update = crate::updater::Ui::default();
    let (mut same, mut tips, mut alerts, mut flash, mut log) = (true, true, true, true, true);
    let (mut busy, mut details) = (false, true);
    lab.frame(vec![], |ui| {
        let mut level = crate::level::Level::default();
        let mut m = SheetModel {
            lang,
            appearance,
            units,
            level: &mut level,
            level_status: crate::level::LevelStatus {
                available: true,
                ..Default::default()
            },
            update: &mut update,
            update_found: Default::default(),
            same_scale: &mut same,
            busy_colour: &mut busy,
            details_bar: &mut details,
            show_tips: &mut tips,
            alerts_on: &mut alerts,
            flash: &mut flash,
            log_on: &mut log,
            log_path: Some("log-folder".into()),
            profile: &mut profile,
            remember_on: false,
            remember_available: true,
            remember_failed: false,
            remember_path: Some("settings-folder".into()),
            about,
            copied: false,
            export: &mut export,
            export_has_data: true,
        };
        let mut out = SheetOut::default();
        sui::content(ui, &p, &mut m, &mut out);
    })
    .1
}

/// Which labels of `names` are drawn in the selected colour.
fn chosen(seen: &Seen, names: &[&str], strong: Color32) -> Vec<usize> {
    names
        .iter()
        .enumerate()
        .filter(|(_, n)| {
            seen.texts
                .iter()
                .any(|t| t.text == **n && t.color == strong)
        })
        .map(|(i, _)| i)
        .collect()
}

fn name_of_appearance(lang: Lang, a: Appearance) -> &'static str {
    t(
        lang,
        match a {
            Appearance::System => Text::AppearanceSystem,
            Appearance::Light => Text::AppearanceLight,
            Appearance::Dark => Text::AppearanceDark,
        },
    )
}

#[test]
fn kill_the_sheet_marks_the_current_language_appearance_and_unit() {
    let strong = egui::Visuals::dark().strong_text_color();
    // no font is installed here, so no CJK font is loaded either (D108)
    let lang_names: Vec<&str> = Lang::ALL.iter().map(|l| l.picker_name(false)).collect();
    for (li, lang) in Lang::ALL.into_iter().enumerate() {
        for (ai, look) in Appearance::ALL.into_iter().enumerate() {
            let ui_idx = (li + ai) % 3;
            let unit = ByteUnits::ALL[ui_idx];
            let mut lab = Lab::new(440.0, 4000.0, true);
            let (mut lg, mut ap, mut un) = (lang, look, unit);
            let seen = draw_content(&mut lab, &mut lg, &mut ap, &mut un, &build(&["Version: 1"]));
            assert_eq!(
                chosen(&seen, &lang_names, strong),
                vec![li],
                "language {lang:?}"
            );
            let looks: Vec<&str> = Appearance::ALL
                .iter()
                .map(|a| name_of_appearance(lang, *a))
                .collect();
            assert_eq!(chosen(&seen, &looks, strong), vec![ai], "{lang:?} {look:?}");
            let unit_names: Vec<&str> = [Text::UnitsCell, Text::UnitsMb, Text::UnitsColumn]
                .into_iter()
                .map(|k| t(lang, k))
                .collect();
            assert_eq!(
                chosen(&seen, &unit_names, strong),
                vec![ui_idx],
                "{lang:?} {unit:?}"
            );
        }
    }
}

#[test]
fn kill_the_about_card_has_a_separator_between_its_lines_and_none_before_the_first() {
    for lines in [
        vec!["Version: 1.2.3", "Commit: abc", "Built: today"],
        vec!["Only line"],
        vec!["A: 1", "B: 2", "C: 3", "D: 4", "E: 5"],
    ] {
        let mut lab = Lab::new(440.0, 4000.0, true);
        let p = lab.palette();
        let (mut lg, mut ap, mut un) = (Lang::En, Appearance::System, ByteUnits::Cell);
        let seen = draw_content(&mut lab, &mut lg, &mut ap, &mut un, &build(&lines));
        let heading = seen.text("ABOUT").center().y;
        let key = |l: &str| l.split_once(": ").map_or(l, |(k, _)| k).to_string();
        let first = seen.text(&key(lines[0])).center().y;
        let last = seen.text(&key(lines[lines.len() - 1])).center().y;
        let between = seen
            .lines_of(p.separator, 1.0)
            .into_iter()
            .filter(|l| l.a.y > heading && l.a.y < last)
            .count();
        assert_eq!(between, lines.len() - 1, "{lines:?}");
        // none between the heading and the first line (the card starts with a row)
        let before = seen
            .lines_of(p.separator, 1.0)
            .into_iter()
            .filter(|l| l.a.y > heading && l.a.y < first)
            .count();
        assert_eq!(before, 0, "{lines:?}");
    }
}

// ---------------------------------------------------------------------------------------------
// the sheet itself: slide-in, header, the scroll area
// ---------------------------------------------------------------------------------------------

struct Fields {
    lang: Lang,
    appearance: Appearance,
    units: ByteUnits,
    level: crate::level::Level,
    update: crate::updater::Ui,
    flags: [bool; 5],
    profile: ProfileState,
    export: ExportState,
    about: BuildLine,
}

impl Fields {
    fn new(lang: Lang) -> Self {
        Fields {
            lang,
            appearance: Appearance::System,
            units: ByteUnits::Cell,
            level: crate::level::Level::default(),
            update: crate::updater::Ui::default(),
            flags: [true; 5],
            profile: ProfileState::new(ProfileChoice::Auto, true),
            export: ExportState::default(),
            about: build(&["Version: 1.2.3", "Commit: abc"]),
        }
    }

    fn draw(&mut self, ctx: &Context, open: bool) -> SheetOut {
        let [same, tips, alerts, flash, log] = &mut self.flags;
        let (mut busy, mut details) = (false, true);
        let mut m = SheetModel {
            lang: &mut self.lang,
            appearance: &mut self.appearance,
            units: &mut self.units,
            level: &mut self.level,
            level_status: crate::level::LevelStatus {
                available: true,
                ..Default::default()
            },
            update: &mut self.update,
            update_found: Default::default(),
            same_scale: same,
            busy_colour: &mut busy,
            details_bar: &mut details,
            show_tips: tips,
            alerts_on: alerts,
            flash,
            log_on: log,
            log_path: None,
            profile: &mut self.profile,
            remember_on: false,
            remember_available: false,
            remember_failed: false,
            remember_path: None,
            about: &self.about,
            copied: false,
            export: &mut self.export,
            export_has_data: false,
        };
        sui::sheet(ctx, open, &mut m)
    }
}

fn sheet_left(seen: &Seen, p: &Palette) -> f32 {
    seen.rects_filled(p.sheet_bg)
        .iter()
        .map(|r| r.rect.min.x)
        .fold(f32::INFINITY, f32::min)
}

#[test]
fn kill_the_sheet_takes_the_focus_on_opening_and_keeps_drawing_while_it_slides_out() {
    let mut lab = Lab::new(1000.0, 700.0, true).slow();
    let p = lab.palette();
    let mut f = Fields::new(Lang::En);
    // closed for good: nothing at all, and nothing focused
    let (_, seen) = lab.raw_frame(vec![], |ctx| f.draw(ctx, false));
    assert!(seen.rects.is_empty() && seen.texts.is_empty(), "{seen:?}");
    // opening: the very first frame already hands the keyboard to Done (a sheet that skipped
    // that frame would never ask again)
    lab.raw_frame(vec![], |ctx| f.draw(ctx, true));
    lab.raw_frame(vec![], |ctx| f.draw(ctx, true));
    assert_eq!(focused(&lab), Some(Id::new("settings-done")));
    for _ in 0..40 {
        lab.raw_frame(vec![], |ctx| f.draw(ctx, true));
    }
    let (_, full) = lab.raw_frame(vec![], |ctx| f.draw(ctx, true));
    assert_f(sheet_left(&full, &p), 560.0);
    // asked to close: it keeps drawing while it slides, and the first closing frame draws it
    let (_, closing) = lab.raw_frame(vec![], |ctx| f.draw(ctx, false));
    assert!(
        closing.texts.iter().any(|t| t.text == "Done"),
        "{closing:?}"
    );
    let mut seen_between = false;
    for _ in 0..30 {
        let (_, seen) = lab.raw_frame(vec![], |ctx| f.draw(ctx, false));
        if !seen.texts.is_empty() {
            let x = sheet_left(&seen, &p);
            seen_between |= x > 560.0 + 1.0 && x < 1000.0 - 1.0;
        }
    }
    assert!(seen_between, "the sheet was seen part-way out");
    let (_, gone) = lab.raw_frame(vec![], |ctx| f.draw(ctx, false));
    assert!(gone.texts.is_empty(), "{gone:?}");
}

#[test]
fn kill_the_slide_position_follows_the_easing_between_the_screen_edge_and_full_width() {
    let mut lab = Lab::new(1000.0, 700.0, true).slow();
    let p = lab.palette();
    let mut f = Fields::new(Lang::En);
    lab.raw_frame(vec![], |ctx| f.draw(ctx, false));
    let mut xs = vec![];
    for _ in 0..40 {
        let (_, seen) = lab.raw_frame(vec![], |ctx| f.draw(ctx, true));
        if !seen.rects_filled(p.sheet_bg).is_empty() {
            xs.push(sheet_left(&seen, &p));
        }
    }
    // monotonic, never past either end, it starts near the screen edge, goes through the
    // middle and ends at the full width
    assert!(xs.len() > 10, "{xs:?}");
    for pair in xs.windows(2) {
        assert!(pair[1] <= pair[0] + 0.01, "{xs:?}");
    }
    assert!(
        xs.iter()
            .all(|x| (560.0 - 0.01..=1000.0 + 0.01).contains(x)),
        "{xs:?}"
    );
    assert!(xs[0] > 600.0, "{xs:?}");
    assert!(xs.iter().any(|x| *x > 565.0 && *x < 600.0), "{xs:?}");
    assert_f(*xs.last().unwrap(), 560.0);
}

#[test]
fn kill_the_done_button_text_is_centred_in_its_pill_at_the_column_edge() {
    for w in [1000.0_f32, 500.0] {
        let mut lab = Lab::new(w, 700.0, true);
        let p = lab.palette();
        let mut f = Fields::new(Lang::En);
        for _ in 0..14 {
            lab.raw_frame(vec![], |ctx| f.draw(ctx, true));
        }
        let (_, seen) = lab.raw_frame(vec![], |ctx| f.draw(ctx, true));
        let sheet_w = sui::sheet_width(w);
        let done = seen.text("Done");
        let pill = seen.rects_filled(p.primary_fill);
        assert_eq!(pill.len(), 1, "{seen:?}");
        assert_pos(done.center(), pill[0].rect.center());
        assert_f(pill[0].rect.height(), 36.0);
        // the pill is the text plus 16 on each side, at least 72 wide
        assert_f(pill[0].rect.width(), (done.size.x + 32.0).max(72.0));
        assert_f(pill[0].radius, 10.0);
        // the pill ends PAD short of the column's right edge, in the 56 high header
        let right = w - sui::column_inset(sheet_w) - PAD;
        assert_f(pill[0].rect.max.x, right);
        assert_f(pill[0].rect.center().y, 28.0);
    }
}

#[test]
fn kill_the_title_sits_on_the_column_and_the_hairline_closes_the_header() {
    let mut lab = Lab::new(1000.0, 700.0, true);
    let p = lab.palette();
    let mut f = Fields::new(Lang::En);
    for _ in 0..14 {
        lab.raw_frame(vec![], |ctx| f.draw(ctx, true));
    }
    let (_, seen) = lab.raw_frame(vec![], |ctx| f.draw(ctx, true));
    let title = seen.text("Settings");
    assert_f(title.pos.x, 560.0 + sui::column_inset(440.0) + PAD);
    assert_f(title.center().y, 28.0);
    let hair = seen
        .lines_of(p.separator, 1.0)
        .into_iter()
        .find(|l| near(l.a.y, 56.0) && near(l.b.y, 56.0))
        .expect("hairline");
    assert_f(hair.a.x, 560.0);
    assert_f(hair.b.x, 1000.0);
}

#[test]
fn kill_dragging_an_empty_part_of_the_sheet_does_not_scroll_it() {
    let mut lab = Lab::new(440.0, 500.0, true);
    let mut f = Fields::new(Lang::En);
    for _ in 0..14 {
        lab.raw_frame(vec![], |ctx| f.draw(ctx, true));
    }
    let top = |seen: &Seen| seen.text("DISPLAY").pos.y;
    let (_, before) = lab.raw_frame(vec![], |ctx| f.draw(ctx, true));
    let y0 = top(&before);
    // press in the empty margin left of the cards, drag up, release
    let from = pos2(6.0, 300.0);
    lab.raw_frame(vec![Event::PointerMoved(from)], |ctx| f.draw(ctx, true));
    lab.raw_frame(vec![press(from, true)], |ctx| f.draw(ctx, true));
    for k in 1..=6 {
        let to = pos2(6.0, 300.0 - 30.0 * k as f32);
        lab.raw_frame(vec![Event::PointerMoved(to)], |ctx| f.draw(ctx, true));
    }
    lab.raw_frame(vec![press(pos2(6.0, 120.0), false)], |ctx| {
        f.draw(ctx, true)
    });
    let (_, after) = lab.raw_frame(vec![], |ctx| f.draw(ctx, true));
    assert_f(top(&after), y0);
}

// ---------------------------------------------------------------------------------------------
// the settings file
// ---------------------------------------------------------------------------------------------

fn temp(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("diskwatch-kill-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp dir");
    dir
}

/// A valid settings text (language Vietnamese) padded with spaces to exactly `len` bytes.
fn padded(len: usize) -> Vec<u8> {
    let mut text = br#"{"version":1,"lang":"vi"}"#.to_vec();
    assert!(text.len() <= len);
    text.resize(len, b' ');
    text
}

#[test]
fn kill_the_size_cap_is_64_kib_exactly() {
    let dir = temp("cap");
    let store = Store::in_dir(dir.clone());
    // a small file is read: a cap of 64 + 1024 bytes would refuse anything over 1 KiB
    for len in [
        2_000_usize,
        40_000,
        MAX_BYTES as usize - 1,
        MAX_BYTES as usize,
    ] {
        std::fs::write(store.path(), padded(len)).expect("write");
        match store.load() {
            Loaded::Present(s) => assert_eq!(s.lang, Some(Lang::Vi), "{len} bytes are read"),
            other => panic!("{other:?}"),
        }
    }
    // one byte over the cap: not read at all (all defaults)
    for len in [MAX_BYTES as usize + 1, MAX_BYTES as usize + 2] {
        std::fs::write(store.path(), padded(len)).expect("write");
        match store.load() {
            Loaded::Present(s) => assert_eq!(s, Saved::default(), "{len} bytes"),
            other => panic!("{other:?}"),
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn kill_a_section_height_must_be_above_zero() {
    let parse = |h: &str| {
        Saved::parse(format!(r#"{{"version":1,"graph_height":{h}}}"#).as_bytes())
            .sizes
            .graph
    };
    assert_eq!(parse("0"), None);
    assert_eq!(parse("0.0"), None);
    assert_eq!(parse("-1"), None);
    assert_eq!(parse("0.5"), Some(0.5));
    assert_eq!(parse("120"), Some(120.0));
    assert_eq!(parse("4000"), Some(4000.0));
    assert_eq!(parse("4001"), None);
}

#[test]
fn kill_the_default_store_is_the_alert_log_folder() {
    let want = diskwatch_core::alert_log::log_dir();
    let got = Store::default_dir().map(|s| s.dir().to_path_buf());
    assert_eq!(got, want);
}

#[test]
fn kill_removing_forgives_a_missing_file_but_not_a_real_error() {
    let dir = temp("remove");
    let store = Store::in_dir(dir.clone());
    // nothing there: fine
    assert!(store.remove().is_ok());
    // a file there: removed
    std::fs::write(store.path(), b"{}").expect("write");
    assert!(store.remove().is_ok());
    assert!(!store.path().exists());
    // a real failure (the name is taken by a folder with something in it) is reported
    std::fs::create_dir_all(store.path().join("inner")).expect("dir");
    assert!(store.remove().is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------------------------
// the alert history: undoing one thing never touches another
// ---------------------------------------------------------------------------------------------

fn alert(key: &str, process: &str) -> diskwatch_core::watch::Alert {
    diskwatch_core::watch::Alert {
        key: key.to_string(),
        severity: Severity::Warning,
        code: "sustained_io",
        disk: 0,
        process: process.to_string(),
        pid: 4,
        label: None,
        file: None,
        title: format!("title {key}"),
        detail: "detail".to_string(),
        suggestion: None,
        first_seen_ms: 0,
        last_seen_ms: 0,
        cache_served: None,
        params: None,
        top_files: Vec::new(),
        top_files_secs: 0,
    }
}

fn reason_of(h: &AlertHistory, key: &str) -> Option<EndReason> {
    h.ended()
        .iter()
        .find(|e| e.alert.key == key)
        .and_then(|e| e.reason)
}

#[test]
fn kill_undoing_a_dismissal_keeps_the_marks_of_other_alerts() {
    let mut h = AlertHistory::default();
    h.update(&[alert("a", "x.exe"), alert("b", "y.exe")], 1);
    h.note_dismissed("a");
    h.note_dismissed("b");
    h.undo_dismissed("a");
    h.update(&[], 2);
    assert_eq!(reason_of(&h, "a"), Some(EndReason::Cleared));
    assert_eq!(reason_of(&h, "b"), Some(EndReason::Dismissed));
}

#[test]
fn kill_undoing_an_ignore_keeps_the_marks_of_other_processes() {
    let mut h = AlertHistory::default();
    h.update(&[alert("a", "x.exe"), alert("b", "y.exe")], 1);
    h.note_ignored("x.exe");
    h.note_ignored("y.exe");
    h.undo_ignored("x.exe", 0);
    h.update(&[], 2);
    assert_eq!(reason_of(&h, "a"), Some(EndReason::Cleared));
    assert_eq!(reason_of(&h, "b"), Some(EndReason::Ignored));
}

// ---------------------------------------------------------------------------------------------
// the findings keep log
// ---------------------------------------------------------------------------------------------

fn finding(title: &str) -> Finding {
    Finding {
        severity: Severity::Warning,
        disk: Some(0),
        code: "x",
        title: title.into(),
        detail: String::new(),
        params: None,
    }
}

#[test]
fn kill_the_keep_log_knows_whether_it_is_on_and_switching_on_twice_ends_nothing() {
    let mut k = KeepLog::new(None);
    assert!(!k.is_on());
    k.set(true);
    assert!(k.is_on());
    k.sample(&[finding("a")], &[finding("a")], 10_000);
    assert_eq!(k.entries().len(), 1);
    assert_eq!(k.entries()[0].ended_ms, None);
    // "on" again while on is not an "off": the episode stays open
    k.set(true);
    assert!(k.is_on());
    assert_eq!(k.entries()[0].ended_ms, None);
    // off ends it
    k.set(false);
    assert!(!k.is_on());
    assert!(k.entries()[0].ended_ms.is_some());
}

#[test]
fn kill_switching_off_while_off_writes_nothing() {
    let dir = temp("keep-off");
    let path = dir.join("sub").join("findings.jsonl");
    let mut k = KeepLog::new(Some(path.clone()));
    k.set(false);
    k.set(false);
    assert!(!path.exists());
    assert!(!dir.join("sub").exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn kill_the_keep_log_pane_draws_while_on_or_holding_entries_and_nothing_otherwise() {
    let draw = |k: &mut KeepLog| {
        let mut lab = Lab::new(500.0, 400.0, true);
        lab.frame(vec![], |ui| {
            k.ui(ui, Lang::En, &[]);
            ui.min_rect()
        })
        .0
    };
    // off and empty: nothing, not even the gap
    let mut k = KeepLog::new(None);
    assert_f(draw(&mut k).height(), 0.0);
    // on and still empty: the heading and the "nothing yet" line
    k.set(true);
    let on_empty = draw(&mut k);
    assert!(on_empty.height() > 30.0, "{on_empty:?}");
    // on with an entry: more than the empty one
    k.sample(&[finding("a")], &[finding("a")], 5_000);
    let with_entry = draw(&mut k);
    assert!(with_entry.height() > on_empty.height(), "{with_entry:?}");
    // off again but the list stays: still drawn
    k.set(false);
    assert!(draw(&mut k).height() > 30.0);
    // cleared and off: gone
    k.clear_ended();
    assert_f(draw(&mut k).height(), 0.0);
}
