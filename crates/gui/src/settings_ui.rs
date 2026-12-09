//! The Settings sheet (D59): an iOS-style grouped list that slides in from the right, and the
//! small custom widgets it is made of (switch, segmented control, checkmark rows). Presentation
//! only: every control edits state that the app owns.
//!
//! The widgets paint themselves, so each one tells egui what it is (`widget_info`) for the
//! accessibility tree: the headless UI checks find them by their label, and a screen reader or
//! the keyboard (Tab, Space, Enter) reaches them like any button.

use crate::buildline::BuildLine;
use crate::export_ui::{self, ExportState, Gate};
use crate::i18n::{t, Lang, Text};
use crate::level::{Level, LevelStatus};
use crate::profile_ui::{self, ProfileState};
use crate::settings::Appearance;
use crate::states::fill;
use crate::theme::Palette;
use crate::units::ByteUnits;
use diskwatch::export::ExportFormat;
use diskwatch_core::profile::{Profile, ProfileChoice};
use eframe::egui::{
    self, emath::easing, pos2, vec2, Align2, Color32, FontId, Id, Key, Modifiers, Order, Rect,
    Sense, Stroke, StrokeKind, Ui, WidgetInfo, WidgetType,
};

/// Height of a row, and the side padding inside a card.
pub const ROW_H: f32 = 44.0;
/// Every control can be hit within this height, whatever is drawn inside it (D64).
pub const HIT_H: f32 = 44.0;
/// The drawn height of a segmented control and of a small button, inside their hit area.
const SEG_H: f32 = 32.0;
const BTN_H: f32 = 32.0;
/// The drawn height of the Done button.
const DONE_H: f32 = 36.0;
const PAD: f32 = 16.0;
const CARD_RADIUS: f32 = 12.0;
/// The sheet is this wide on a wide window; on a narrow one it fills the window.
pub const SHEET_W: f32 = 440.0;
/// Below this window width the sheet takes the whole width.
pub const FULL_WIDTH_BELOW: f32 = 800.0;
/// The column of cards never gets wider than this, however wide the sheet is.
const COLUMN_MAX: f32 = 600.0;
const SLIDE_SECS: f32 = 0.2;
const SWITCH_W: f32 = 46.0;
const SWITCH_H: f32 = 28.0;

pub(crate) fn body_font() -> FontId {
    FontId::proportional(14.5)
}

pub(crate) fn small_font() -> FontId {
    FontId::proportional(12.5)
}

/// Width of the sheet for a window `screen_w` wide.
pub fn sheet_width(screen_w: f32) -> f32 {
    if screen_w < FULL_WIDTH_BELOW {
        screen_w
    } else {
        SHEET_W
    }
}

/// Space between the header's hairline and the first card.
const BODY_GAP: f32 = 6.0;

pub(crate) fn lerp_color(a: Color32, b: Color32, t: f32) -> Color32 {
    let l = |x: u8, y: u8| (f32::from(x) + (f32::from(y) - f32::from(x)) * t).round() as u8;
    Color32::from_rgb(l(a.r(), b.r()), l(a.g(), b.g()), l(a.b(), b.b()))
}

pub(crate) fn dim(c: Color32, enabled: bool) -> Color32 {
    if enabled {
        c
    } else {
        c.gamma_multiply(0.45)
    }
}

/// A click target that the Tab key does not stop at (the dimmed window and the sheet's own
/// background: they only swallow clicks).
fn click_only() -> Sense {
    Sense::CLICK
}

/// A control of the sheet the Tab key can stop at: it is remembered, in drawing order, for
/// `keep_focus_inside`, and brought into view of the scrolling sheet when the keyboard moves
/// to it.
fn track(r: &egui::Response) {
    if !r.sense.is_focusable() {
        return;
    }
    r.ctx.data_mut(|d| {
        d.get_temp_mut_or_default::<Vec<Id>>(focus_list_id())
            .push(r.id);
    });
    if r.gained_focus() {
        r.scroll_to_me(None);
    }
}

pub(crate) fn focus_list_id() -> Id {
    Id::new("settings-focus-list")
}

/// Tab and Shift+Tab never leave the sheet (D64). egui's own order also stops at things that
/// are not controls (the scroll bar) and, past the last control, at nothing: here the focus
/// wraps from the last control to Done and back, over the controls drawn this frame only.
pub(crate) fn keep_focus_inside(ctx: &egui::Context) {
    let list: Vec<Id> = ctx
        .data(|d| d.get_temp(focus_list_id()))
        .unwrap_or_default();
    let n = list.len();
    if n == 0 {
        return;
    }
    let prev_id = Id::new("settings-last-focus");
    let shift_id = Id::new("settings-last-shift");
    let prev: Option<Id> = ctx.data(|d| d.get_temp(prev_id));
    let (tab, shift_now) = ctx.input(|i| (i.key_pressed(Key::Tab), i.modifiers.shift));
    if tab {
        ctx.data_mut(|d| d.insert_temp(shift_id, shift_now));
    }
    let shift: bool = ctx.data(|d| d.get_temp(shift_id)).unwrap_or(false);
    let cur = ctx.memory(|m| m.focused());
    let outside = cur.is_some_and(|c| !list.contains(&c));
    let tabbed_out = tab && cur.is_none();
    if outside || tabbed_out {
        let at = prev.and_then(|p| list.iter().position(|x| *x == p));
        let target = match (at, shift) {
            (Some(i), false) => list[(i + 1) % n],
            (Some(i), true) => list[(i + n - 1) % n],
            (None, false) => list[0],
            (None, true) => list[n - 1],
        };
        ctx.memory_mut(|m| m.request_focus(target));
        ctx.data_mut(|d| d.insert_temp(prev_id, target));
        ctx.request_repaint();
    } else if let Some(c) = cur {
        ctx.data_mut(|d| d.insert_temp(prev_id, c));
    }
}

pub(crate) fn focus_ring(ui: &Ui, p: &Palette, r: &egui::Response, rect: Rect, radius: f32) {
    if r.has_focus() {
        ui.painter().rect_stroke(
            rect.shrink(1.0),
            radius,
            Stroke::new(2.0_f32, p.accent),
            StrokeKind::Inside,
        );
    }
}

fn label_galley(ui: &Ui, text: &str, color: Color32, wrap: f32) -> std::sync::Arc<egui::Galley> {
    ui.painter()
        .layout(text.to_string(), body_font(), color, wrap.max(20.0))
}

/// A full-width row of at least `ROW_H`, clickable when enabled. Paints the hover highlight.
pub(crate) fn row_rect(ui: &mut Ui, p: &Palette, h: f32, enabled: bool) -> (Rect, egui::Response) {
    let sense = if enabled {
        Sense::click()
    } else {
        Sense::hover()
    };
    let (rect, resp) = ui.allocate_exact_size(vec2(ui.available_width(), h), sense);
    if enabled && (resp.hovered() || resp.has_focus()) {
        ui.painter()
            .rect_filled(rect.shrink2(vec2(4.0, 2.0)), 8.0, p.card_hover);
    }
    (rect, resp)
}

/// A thin separator inset like iOS (it starts under the text, not at the card edge).
pub(crate) fn separator(ui: &mut Ui, p: &Palette) {
    let (r, _) = ui.allocate_exact_size(vec2(ui.available_width(), 1.0), Sense::hover());
    ui.painter().line_segment(
        [
            pos2(r.left() + PAD, r.center().y),
            pos2(r.right(), r.center().y),
        ],
        Stroke::new(1.0_f32, p.separator),
    );
}

/// A rounded group of rows.
fn card(ui: &mut Ui, p: &Palette, add: impl FnOnce(&mut Ui)) {
    egui::Frame::new()
        .fill(p.card)
        .corner_radius(CARD_RADIUS)
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.spacing_mut().item_spacing.y = 0.0;
            add(ui);
        });
}

/// Small grey title above a card.
fn caption(ui: &mut Ui, p: &Palette, text: &str) {
    ui.add_space(14.0);
    ui.horizontal(|ui| {
        ui.add_space(PAD);
        ui.label(
            egui::RichText::new(text.to_uppercase())
                .font(small_font())
                .color(p.caption),
        );
    });
    ui.add_space(4.0);
}

/// Small grey explanation under a card.
fn footnote(ui: &mut Ui, p: &Palette, text: &str) {
    ui.add_space(5.0);
    ui.horizontal_top(|ui| {
        ui.add_space(PAD);
        ui.add(
            egui::Label::new(
                egui::RichText::new(text)
                    .font(small_font())
                    .color(p.footnote),
            )
            .wrap(),
        );
    });
}

/// One iOS switch: the track colours from grey to green and the knob slides.
pub(crate) fn paint_switch(ui: &Ui, p: &Palette, rect: Rect, on: bool, id: Id, enabled: bool) {
    let k = ui
        .ctx()
        .animate_bool_with_time_and_easing(id, on, 0.16, easing::cubic_out);
    let track = dim(lerp_color(p.switch_off, p.accent_on, k), enabled);
    let r = rect.height() / 2.0;
    ui.painter().rect_filled(rect, r, track);
    ui.painter().rect_stroke(
        rect,
        r,
        Stroke::new(1.0_f32, dim(p.control_border, enabled)),
        StrokeKind::Inside,
    );
    let x = egui::lerp((rect.left() + r)..=(rect.right() - r), k);
    let c = pos2(x, rect.center().y);
    ui.painter()
        .circle_filled(c + vec2(0.0, 1.0), r - 2.0, Color32::from_black_alpha(40));
    ui.painter().circle_filled(c, r - 2.0, dim(p.knob, enabled));
}

/// A row with a label and a switch. Returns true when it was toggled.
pub fn toggle_row(ui: &mut Ui, p: &Palette, label: &str, on: &mut bool, enabled: bool) -> bool {
    let text_color = dim(p.label, enabled);
    let wrap = ui.available_width() - PAD * 2.0 - SWITCH_W - 8.0;
    let galley = label_galley(ui, label, text_color, wrap);
    let h = ROW_H.max(galley.size().y + 16.0);
    let (rect, resp) = row_rect(ui, p, h, enabled);
    let mut changed = false;
    if enabled && resp.clicked() {
        *on = !*on;
        changed = true;
    }
    track(&resp);
    resp.widget_info(|| WidgetInfo::selected(WidgetType::Checkbox, enabled, *on, label));
    let text_pos = pos2(rect.left() + PAD, rect.center().y - galley.size().y / 2.0);
    ui.painter().galley(text_pos, galley, text_color);
    let sw = Rect::from_center_size(
        pos2(rect.right() - PAD - SWITCH_W / 2.0, rect.center().y),
        vec2(SWITCH_W, SWITCH_H),
    );
    paint_switch(ui, p, sw, *on, resp.id.with("knob"), enabled);
    focus_ring(ui, p, &resp, rect, 8.0);
    changed
}

/// A row with a label and a checkmark at the right when `selected` (iOS "select one" list).
/// Returns true when the row was pressed.
pub fn check_row(ui: &mut Ui, p: &Palette, label: &str, selected: bool) -> bool {
    let text_color = p.label;
    let wrap = ui.available_width() - PAD * 2.0 - 28.0;
    let galley = label_galley(ui, label, text_color, wrap);
    let h = ROW_H.max(galley.size().y + 16.0);
    let (rect, resp) = row_rect(ui, p, h, true);
    track(&resp);
    resp.widget_info(|| WidgetInfo::selected(WidgetType::RadioButton, true, selected, label));
    let text_pos = pos2(rect.left() + PAD, rect.center().y - galley.size().y / 2.0);
    ui.painter().galley(text_pos, galley, text_color);
    if selected {
        let c = pos2(rect.right() - PAD - 7.0, rect.center().y);
        let stroke = Stroke::new(2.4_f32, p.accent);
        let a = c + vec2(-6.0, 0.5);
        let b = c + vec2(-2.0, 5.0);
        let d = c + vec2(7.0, -5.0);
        ui.painter().line_segment([a, b], stroke);
        ui.painter().line_segment([b, d], stroke);
    }
    focus_ring(ui, p, &resp, rect, 8.0);
    resp.clicked()
}

/// A row with a label and a small pill button at the right. Returns true when pressed.
pub fn button_row(
    ui: &mut Ui,
    p: &Palette,
    label: &str,
    button: &str,
    enabled: bool,
    id_salt: &str,
) -> bool {
    let text_color = dim(p.label, enabled);
    let btn_galley =
        ui.painter()
            .layout_no_wrap(button.to_string(), body_font(), dim(p.accent, enabled));
    let btn_w = btn_galley.size().x + 28.0;
    let wrap = ui.available_width() - PAD * 2.0 - btn_w - 8.0;
    let galley = label_galley(ui, label, text_color, wrap);
    let h = ROW_H.max(galley.size().y + 16.0);
    let (rect, _row) = ui.allocate_exact_size(vec2(ui.available_width(), h), Sense::hover());
    ui.painter().galley(
        pos2(rect.left() + PAD, rect.center().y - galley.size().y / 2.0),
        galley,
        text_color,
    );
    let center = pos2(rect.right() - PAD - btn_w / 2.0, rect.center().y);
    // drawn BTN_H high, hit HIT_H high
    let br = Rect::from_center_size(center, vec2(btn_w, BTN_H));
    let hit = Rect::from_center_size(center, vec2(btn_w, HIT_H));
    let sense = if enabled {
        Sense::click()
    } else {
        Sense::hover()
    };
    let resp = ui.interact(hit, ui.id().with(("button-row", id_salt)), sense);
    track(&resp);
    resp.widget_info(|| WidgetInfo::labeled(WidgetType::Button, enabled, button));
    let fill_color = if enabled && resp.hovered() {
        p.card_hover
    } else {
        p.seg_track
    };
    ui.painter().rect_filled(br, 8.0, fill_color);
    ui.painter().rect_stroke(
        br,
        8.0,
        Stroke::new(1.0_f32, dim(p.control_border, enabled)),
        StrokeKind::Inside,
    );
    ui.painter().galley(
        br.center() - btn_galley.size() / 2.0,
        btn_galley,
        dim(p.accent, enabled),
    );
    focus_ring(ui, p, &resp, br, 8.0);
    enabled && resp.clicked()
}

/// A row that opens and closes `body` (small text under it, inside the card): the profile's
/// detected disks and threshold numbers live behind one (D64). The state is kept in memory for
/// the session only.
pub(crate) fn details_row(ui: &mut Ui, p: &Palette, label: &str, body: &str) {
    let text_color = p.label;
    let wrap = ui.available_width() - PAD * 2.0 - 28.0;
    let galley = label_galley(ui, label, text_color, wrap);
    let h = ROW_H.max(galley.size().y + 16.0);
    let (rect, resp) = row_rect(ui, p, h, true);
    let open_id = resp.id.with("open");
    let mut open: bool = ui.data(|d| d.get_temp(open_id)).unwrap_or(false);
    if resp.clicked() {
        open = !open;
        ui.data_mut(|d| d.insert_temp(open_id, open));
    }
    track(&resp);
    resp.widget_info(|| WidgetInfo::selected(WidgetType::CollapsingHeader, true, open, label));
    ui.painter().galley(
        pos2(rect.left() + PAD, rect.center().y - galley.size().y / 2.0),
        galley,
        text_color,
    );
    // the chevron: points right when closed, down when open
    let c = pos2(rect.right() - PAD - 7.0, rect.center().y);
    let stroke = Stroke::new(2.0_f32, p.caption);
    if open {
        let (a, b, d) = (
            c + vec2(-5.0, -2.5),
            c + vec2(0.0, 2.5),
            c + vec2(5.0, -2.5),
        );
        ui.painter().line_segment([a, b], stroke);
        ui.painter().line_segment([b, d], stroke);
    } else {
        let (a, b, d) = (
            c + vec2(-2.5, -5.0),
            c + vec2(2.5, 0.0),
            c + vec2(-2.5, 5.0),
        );
        ui.painter().line_segment([a, b], stroke);
        ui.painter().line_segment([b, d], stroke);
    }
    focus_ring(ui, p, &resp, rect, 8.0);
    if open {
        // a frame with side margins: the wrapped text takes what is left of the card, so a long
        // text never widens the card (and with it the whole column)
        egui::Frame::new()
            .inner_margin(egui::Margin::symmetric(PAD as i8, 0))
            .show(ui, |ui| {
                ui.add(
                    egui::Label::new(
                        egui::RichText::new(body)
                            .font(small_font())
                            .color(p.footnote),
                    )
                    .wrap(),
                );
            });
        ui.add_space(10.0);
    }
}

/// A row that only shows `label` and a grey `value` at the right.
pub(crate) fn value_row(ui: &mut Ui, p: &Palette, label: &str, value: &str) {
    let text_color = p.label;
    let value_galley = ui
        .painter()
        .layout_no_wrap(value.to_string(), body_font(), p.caption);
    let wrap = ui.available_width() - PAD * 2.0 - value_galley.size().x - 12.0;
    let galley = label_galley(ui, label, text_color, wrap);
    let h = ROW_H.max(galley.size().y + 16.0);
    let (rect, resp) = ui.allocate_exact_size(vec2(ui.available_width(), h), Sense::hover());
    resp.widget_info(|| WidgetInfo::labeled(WidgetType::Label, true, format!("{label}: {value}")));
    ui.painter().galley(
        pos2(rect.left() + PAD, rect.center().y - galley.size().y / 2.0),
        galley,
        text_color,
    );
    ui.painter().galley(
        pos2(
            rect.right() - PAD - value_galley.size().x,
            rect.center().y - value_galley.size().y / 2.0,
        ),
        value_galley,
        p.caption,
    );
}

/// An iOS segmented control of `width` x `height`. Returns the segment pressed, if any. Each
/// segment is a radio button for the accessibility tree.
pub fn segmented(
    ui: &mut Ui,
    p: &Palette,
    id_salt: &str,
    labels: &[String],
    selected: usize,
    width: f32,
    height: f32,
) -> Option<usize> {
    let (rect, _) = ui.allocate_exact_size(vec2(width, height), Sense::hover());
    paint_segmented(ui, p, id_salt, labels, selected, rect, height)
}

/// `rect` is what is drawn; each segment is hit within `hit_h` (at least `rect`'s height),
/// centred on it.
fn paint_segmented(
    ui: &mut Ui,
    p: &Palette,
    id_salt: &str,
    labels: &[String],
    selected: usize,
    rect: Rect,
    hit_h: f32,
) -> Option<usize> {
    let n = labels.len().max(1);
    let radius = (rect.height() / 4.0).max(6.0);
    ui.painter().rect_filled(rect, radius, p.seg_track);
    ui.painter().rect_stroke(
        rect,
        radius,
        Stroke::new(1.0_f32, p.control_border),
        StrokeKind::Inside,
    );
    let seg_w = rect.width() / n as f32;
    let seg = |i: usize| {
        Rect::from_min_size(
            pos2(rect.left() + seg_w * i as f32, rect.top()),
            vec2(seg_w, rect.height()),
        )
    };
    // the white (or grey) pill slides to the chosen segment
    let target = seg(selected.min(n - 1)).left();
    let x = ui
        .ctx()
        .animate_value_with_time(ui.id().with(("seg-pill", id_salt)), target, 0.15);
    let pill = Rect::from_min_size(pos2(x, rect.top()), vec2(seg_w, rect.height())).shrink(2.0);
    ui.painter().rect_filled(pill, radius - 1.0, p.seg_selected);
    ui.painter().rect_stroke(
        pill,
        radius - 1.0,
        Stroke::new(1.0_f32, p.control_border),
        StrokeKind::Inside,
    );
    let mut pressed = None;
    for (i, label) in labels.iter().enumerate() {
        let sr = seg(i);
        let hit = Rect::from_center_size(sr.center(), vec2(sr.width(), hit_h.max(sr.height())));
        let resp = ui.interact(hit, ui.id().with(("seg", id_salt, i)), Sense::click());
        track(&resp);
        resp.widget_info(|| {
            WidgetInfo::selected(WidgetType::RadioButton, true, i == selected, label)
        });
        let strong = i == selected;
        let color = if strong {
            ui.visuals().strong_text_color()
        } else {
            p.label
        };
        if resp.hovered() && !strong {
            ui.painter().rect_filled(
                sr.shrink(2.0),
                radius - 1.0,
                p.card_hover.gamma_multiply(0.6),
            );
        }
        let font = if rect.height() < 30.0 {
            FontId::proportional(13.0)
        } else {
            body_font()
        };
        ui.painter()
            .text(sr.center(), Align2::CENTER_CENTER, label, font, color);
        focus_ring(ui, p, &resp, sr, radius);
        if resp.clicked() {
            pressed = Some(i);
        }
    }
    pressed
}

/// A row with a label and a segmented control: side by side when they fit, stacked when not.
pub fn segmented_row(
    ui: &mut Ui,
    p: &Palette,
    id_salt: &str,
    label: &str,
    labels: &[String],
    selected: usize,
) -> Option<usize> {
    let avail = ui.available_width();
    let text_color = p.label;
    let label_w = ui
        .painter()
        .layout_no_wrap(label.to_string(), body_font(), text_color)
        .size()
        .x;
    let widest = labels
        .iter()
        .map(|l| {
            ui.painter()
                .layout_no_wrap(l.clone(), body_font(), text_color)
                .size()
                .x
        })
        .fold(0.0_f32, f32::max);
    let seg_w = (widest + 28.0) * labels.len() as f32;
    let inline = label_w + seg_w + PAD * 3.0 <= avail;
    if inline {
        let (rect, _) = ui.allocate_exact_size(vec2(avail, ROW_H), Sense::hover());
        ui.painter().text(
            pos2(rect.left() + PAD, rect.center().y),
            Align2::LEFT_CENTER,
            label,
            body_font(),
            text_color,
        );
        let sr = Rect::from_center_size(
            pos2(rect.right() - PAD - seg_w / 2.0, rect.center().y),
            vec2(seg_w, SEG_H),
        );
        paint_segmented(ui, p, id_salt, labels, selected, sr, HIT_H)
    } else {
        let wrap = avail - PAD * 2.0;
        let galley = label_galley(ui, label, text_color, wrap);
        let h = galley.size().y + 8.0 + 8.0 + HIT_H + 4.0;
        let (rect, _) = ui.allocate_exact_size(vec2(avail, h), Sense::hover());
        let gy = rect.top() + 8.0;
        let gh = galley.size().y;
        ui.painter()
            .galley(pos2(rect.left() + PAD, gy), galley, text_color);
        let top = gy + gh + 8.0;
        let sr = Rect::from_min_size(
            pos2(rect.left() + PAD, top + (HIT_H - SEG_H) / 2.0),
            vec2(avail - PAD * 2.0, SEG_H),
        );
        paint_segmented(ui, p, id_salt, labels, selected, sr, HIT_H)
    }
}

/// The gear button of the toolbar. `dot` = something notable is off (a small amber dot).
pub fn gear_button(
    ui: &mut Ui,
    p: &Palette,
    label: &str,
    tip: &str,
    dot: bool,
    open: bool,
    take_focus: bool,
) -> bool {
    let size = vec2(30.0, 24.0);
    let (rect, resp) = ui.allocate_exact_size(size, Sense::click());
    if take_focus {
        // the sheet just closed: the keyboard goes back to where it came from (D64)
        ui.memory_mut(|m| m.request_focus(resp.id));
    }
    resp.widget_info(|| WidgetInfo::selected(WidgetType::Button, true, open, label));
    if resp.hovered() || resp.has_focus() || open {
        ui.painter().rect_filled(rect, 6.0, p.card_hover);
    }
    let col = ui.visuals().strong_text_color();
    let c = rect.center();
    let stroke = Stroke::new(2.4_f32, col);
    for k in 0..8 {
        let a = std::f32::consts::FRAC_PI_4 * k as f32;
        let d = vec2(a.cos(), a.sin());
        ui.painter()
            .line_segment([c + d * 6.0, c + d * 8.6], Stroke::new(3.0_f32, col));
    }
    ui.painter().circle_stroke(c, 5.6, stroke);
    ui.painter()
        .circle_stroke(c, 1.8, Stroke::new(1.6_f32, col));
    if dot {
        let dc = rect.right_top() + vec2(-3.5, 4.5);
        ui.painter().circle_filled(dc, 4.5, ui.visuals().panel_fill);
        ui.painter().circle_filled(dc, 3.4, p.warn);
    }
    focus_ring(ui, p, &resp, rect, 6.0);
    resp.on_hover_text(tip).clicked()
}

/// Everything the sheet edits or shows.
pub struct SheetModel<'a> {
    pub lang: &'a mut Lang,
    pub appearance: &'a mut Appearance,
    pub units: &'a mut ByteUnits,
    pub level: &'a mut Level,
    pub level_status: LevelStatus,
    /// The update card (D114): what was typed, and what the last look found.
    pub update: &'a mut crate::updater::Ui,
    pub update_found: crate::updater::Found,
    pub same_scale: &'a mut bool,
    pub show_tips: &'a mut bool,
    pub alerts_on: &'a mut bool,
    pub flash: &'a mut bool,
    pub log_on: &'a mut bool,
    /// Where alerts are logged, `None` when logging is not available (demo, no folder).
    pub log_path: Option<String>,
    pub profile: &'a mut ProfileState,
    pub remember_on: bool,
    pub remember_available: bool,
    pub remember_failed: bool,
    /// The settings file (shown in the footnote), `None` without a folder.
    pub remember_path: Option<String>,
    pub about: &'a BuildLine,
    pub copied: bool,
    /// The "Export history..." action (D68): what the user typed and chose.
    pub export: &'a mut ExportState,
    /// Whether the in-memory history holds anything to export.
    pub export_has_data: bool,
}

/// What the user asked for this frame.
#[derive(Default, Debug)]
pub struct SheetOut {
    pub close: bool,
    /// The Remember switch was set to this value.
    pub remember: Option<bool>,
    pub open_folder: bool,
    pub copy_about: bool,
    /// The user confirmed installing the newer build that was found.
    pub install_update: bool,
    /// The user pressed "Export history..." and the gate was open: write this file.
    pub export_path: Option<std::path::PathBuf>,
}

/// A label above a one-line text box that fills the card. True when the text changed.
fn text_row(ui: &mut Ui, p: &Palette, label: &str, value: &mut String, hint: &str) -> bool {
    ui.add_space(8.0);
    let label_id = ui
        .horizontal(|ui| {
            ui.add_space(PAD);
            ui.label(
                egui::RichText::new(label)
                    .font(small_font())
                    .color(p.footnote),
            )
            .id
        })
        .inner;
    ui.add_space(2.0);
    let mut changed = false;
    ui.horizontal(|ui| {
        ui.add_space(PAD);
        let w = (ui.available_width() - PAD).max(40.0);
        let r = ui.add(
            egui::TextEdit::singleline(value)
                .hint_text(hint)
                .font(body_font())
                .desired_width(w),
        );
        // the caption above is the field's accessible name
        let r = r.labelled_by(label_id);
        track(&r);
        changed = r.changed();
    });
    ui.add_space(8.0);
    changed
}

/// The Export card (D68): format, whether file paths are included, where to write, and the
/// button. Returns the file to write when the button was pressed while the gate was open.
fn export_rows(
    ui: &mut Ui,
    p: &Palette,
    lang: Lang,
    st: &mut ExportState,
    has_data: bool,
) -> Option<std::path::PathBuf> {
    let mut edited = false;
    let mut pressed = None;
    card(ui, p, |ui| {
        let formats = ["CSV".to_string(), "JSON".to_string()];
        let sel = usize::from(st.format == ExportFormat::Json);
        if let Some(i) = segmented_row(
            ui,
            p,
            "export-format",
            t(lang, Text::ExportFormatLabel),
            &formats,
            sel,
        ) {
            st.set_format(if i == 0 {
                ExportFormat::Csv
            } else {
                ExportFormat::Json
            });
        }
        separator(ui, p);
        edited |= toggle_row(
            ui,
            p,
            t(lang, Text::ExportPathsLabel),
            &mut st.include_paths,
            true,
        );
        separator(ui, p);
        let mut path = st.path.clone();
        if text_row(
            ui,
            p,
            t(lang, Text::ExportPathField),
            &mut path,
            t(lang, Text::ExportPathHint),
        ) {
            st.path = path;
            edited = true;
        }
        let gate = st.current_gate(has_data);
        if gate == Gate::NeedsReplace || st.replace_on() {
            separator(ui, p);
            let mut on = st.replace_on();
            if toggle_row(ui, p, t(lang, Text::ExportReplaceLabel), &mut on, true) {
                st.set_replace(on);
            }
        }
        separator(ui, p);
        let ready = match st.current_gate(has_data) {
            Gate::Ready(path) => Some(path),
            _ => None,
        };
        if button_row(
            ui,
            p,
            t(lang, Text::ExportButtonLabel),
            t(lang, Text::ExportButton),
            ready.is_some(),
            "export",
        ) {
            pressed = ready;
        }
    });
    if edited {
        // a message about the previous attempt no longer describes what is on screen
        st.last = None;
    }
    footnote(ui, p, t(lang, Text::ExportNote));
    let gate = st.current_gate(has_data);
    if let Some(s) = export_ui::status(lang, &gate, st.last.as_ref(), st.format) {
        ui.add_space(3.0);
        ui.horizontal(|ui| {
            ui.add_space(PAD);
            ui.label(
                egui::RichText::new(s.text)
                    .font(small_font())
                    .color(if s.warn { p.warn } else { p.footnote }),
            );
        });
    }
    pressed
}

pub(crate) fn profile_rows(ui: &mut Ui, p: &Palette, lang: Lang, profile: &mut ProfileState) {
    let auto = profile.auto_resolved();
    let choices = [
        ProfileChoice::Auto,
        ProfileChoice::Fixed(Profile::Standard),
        ProfileChoice::Fixed(Profile::Nvme),
    ];
    for (i, c) in choices.into_iter().enumerate() {
        if i > 0 {
            separator(ui, p);
        }
        let text = match c {
            // Auto shows what it detected: `Auto (NVMe)`
            ProfileChoice::Auto => profile_ui::selected_text(lang, c, auto),
            ProfileChoice::Fixed(_) => profile_ui::choice_name(lang, c).to_string(),
        };
        if check_row(ui, p, &text, profile.choice == c) {
            profile.choice = c;
        }
    }
}

/// The measurement level: one choice for all disks (D100).
fn level_card(ui: &mut Ui, p: &Palette, lang: Lang, m: &mut SheetModel) {
    card(ui, p, |ui| {
        let names: Vec<String> = [Text::LevelDisk, Text::LevelFile]
            .into_iter()
            .map(|k| t(lang, k).to_string())
            .collect();
        let sel = Level::ALL.iter().position(|l| l == m.level).unwrap_or(0);
        ui.add_enabled_ui(m.level_status.available, |ui| {
            if let Some(i) = segmented_row(ui, p, "level", t(lang, Text::LevelLabel), &names, sel) {
                *m.level = Level::ALL[i];
            }
        });
    });
    let note = if !m.level_status.available {
        Text::LevelUnavailable
    } else if m.level_status.restarting {
        Text::LevelRestarting
    } else if m.level_status.failed {
        Text::LevelFailed
    } else {
        Text::NoteLevel
    };
    footnote(ui, p, t(lang, note));
}

/// The update card (D114): the folder, what the last look found and the install behind a
/// confirmation. Nothing here is downloaded.
fn update_card(ui: &mut Ui, p: &Palette, lang: Lang, m: &mut SheetModel, out: &mut SheetOut) {
    use crate::updater::Found;
    card(ui, p, |ui| {
        let changed = text_row(
            ui,
            p,
            t(lang, Text::UpdateLabel),
            &mut m.update.folder,
            t(lang, Text::UpdateFolderHint),
        );
        if changed {
            m.update.confirming = false;
            m.update.failed = None;
        }
        ui.add_space(8.0);
    });
    match &m.update_found {
        Found::Off => {}
        Found::Checking => footnote(ui, p, t(lang, Text::UpdateChecking)),
        Found::Nothing => footnote(ui, p, t(lang, Text::UpdateNothing)),
        Found::Error(e) => footnote(ui, p, &fill(t(lang, Text::UpdateError), &[e])),
        Found::Newer(c) => {
            let names: Vec<&str> = c.parts.iter().map(|part| part.name).collect();
            footnote(
                ui,
                p,
                &fill(t(lang, Text::UpdateFound), &[&names.join(", ")]),
            );
            let asked = m.update.asked_by_agent;
            if m.update.confirming || asked {
                let text = if asked {
                    Text::UpdateConfirmAgent
                } else {
                    Text::UpdateConfirm
                };
                footnote(ui, p, t(lang, text));
                ui.horizontal(|ui| {
                    ui.add_space(PAD);
                    if ui.button(t(lang, Text::UpdateYes)).clicked() {
                        out.install_update = true;
                    }
                    if ui.button(t(lang, Text::UpdateCancel)).clicked() {
                        m.update.confirming = false;
                        m.update.asked_by_agent = false;
                    }
                });
            } else {
                ui.horizontal(|ui| {
                    ui.add_space(PAD);
                    if ui.button(t(lang, Text::UpdateInstall)).clicked() {
                        m.update.confirming = true;
                    }
                });
            }
        }
    }
    if let Some(e) = &m.update.failed {
        footnote(ui, p, &fill(t(lang, Text::UpdateFailed), &[e]));
    }
    footnote(ui, p, t(lang, Text::UpdateNote));
}

pub(crate) fn content(ui: &mut Ui, p: &Palette, m: &mut SheetModel, out: &mut SheetOut) {
    let lang = *m.lang;
    caption(ui, p, t(lang, Text::SecDisplay));
    card(ui, p, |ui| {
        let cjk = crate::fonts::cjk_loaded(ui.ctx());
        let langs: Vec<String> = Lang::ALL
            .iter()
            .map(|l| l.picker_name(cjk).to_string())
            .collect();
        let sel = Lang::ALL.iter().position(|l| *l == lang).unwrap_or(0);
        if let Some(i) = segmented_row(ui, p, "lang", t(lang, Text::Language), &langs, sel) {
            *m.lang = Lang::ALL[i];
        }
        separator(ui, p);
        let apps: Vec<String> = Appearance::ALL
            .iter()
            .map(|a| appearance_name(lang, *a).to_string())
            .collect();
        let sel = Appearance::ALL
            .iter()
            .position(|a| a == m.appearance)
            .unwrap_or(0);
        if let Some(i) = segmented_row(
            ui,
            p,
            "appearance",
            t(lang, Text::AppearanceLabel),
            &apps,
            sel,
        ) {
            *m.appearance = Appearance::ALL[i];
        }
        separator(ui, p);
        let names: Vec<String> = [Text::UnitsCell, Text::UnitsMb, Text::UnitsColumn]
            .into_iter()
            .map(|k| t(lang, k).to_string())
            .collect();
        let sel = ByteUnits::ALL
            .iter()
            .position(|u| u == m.units)
            .unwrap_or(0);
        if let Some(i) = segmented_row(ui, p, "units", t(lang, Text::UnitsLabel), &names, sel) {
            *m.units = ByteUnits::ALL[i];
        }
        separator(ui, p);
        toggle_row(ui, p, t(lang, Text::SameScale), m.same_scale, true);
        separator(ui, p);
        toggle_row(ui, p, t(lang, Text::ShowTips), m.show_tips, true);
    });
    footnote(ui, p, t(lang, Text::NoteDisplay));
    level_card(ui, p, lang, m);
    update_card(ui, p, lang, m, out);

    caption(ui, p, t(lang, Text::SecAlerts));
    card(ui, p, |ui| {
        toggle_row(ui, p, t(lang, Text::AlertsSwitch), m.alerts_on, true);
        separator(ui, p);
        let on = *m.alerts_on;
        toggle_row(ui, p, t(lang, Text::FlashTaskbar), m.flash, on);
        separator(ui, p);
        let has_log = m.log_path.is_some();
        toggle_row(ui, p, t(lang, Text::LogAlerts), m.log_on, has_log);
    });
    let log_note = match &m.log_path {
        Some(path) => fill(t(lang, Text::NoteLogPath), &[path]),
        None => t(lang, Text::LogAlertsOff).to_string(),
    };
    footnote(
        ui,
        p,
        &format!("{} {log_note}", t(lang, Text::AlertsSwitchHint)),
    );

    caption(ui, p, t(lang, Text::ProfileLabel));
    card(ui, p, |ui| {
        profile_rows(ui, p, lang, m.profile);
        separator(ui, p);
        let full = profile_ui::explanation(lang, m.profile.choice, &m.profile.detection());
        details_row(ui, p, t(lang, Text::ProfDetailsRow), &full);
    });
    footnote(ui, p, profile_ui::summary(lang));

    caption(ui, p, t(lang, Text::SecPrivacy));
    card(ui, p, |ui| {
        let mut on = m.remember_on;
        if toggle_row(
            ui,
            p,
            t(lang, Text::RememberLabel),
            &mut on,
            m.remember_available,
        ) {
            out.remember = Some(on);
        }
        separator(ui, p);
        if button_row(
            ui,
            p,
            t(lang, Text::DataFolder),
            t(lang, Text::OpenFolder),
            m.remember_available,
            "folder",
        ) {
            out.open_folder = true;
        }
    });
    let note = match &m.remember_path {
        Some(path) => fill(t(lang, Text::NoteRemember), &[path]),
        None => t(lang, Text::NoteRememberNoFolder).to_string(),
    };
    footnote(ui, p, &note);
    if m.remember_failed {
        ui.add_space(3.0);
        ui.horizontal(|ui| {
            ui.add_space(PAD);
            ui.label(
                egui::RichText::new(t(lang, Text::RememberFailed))
                    .font(small_font())
                    .color(p.warn),
            );
        });
    }

    // Export (D68)
    caption(ui, p, t(lang, Text::SecExport));
    out.export_path = export_rows(ui, p, lang, m.export, m.export_has_data);

    caption(ui, p, t(lang, Text::SecAbout));
    card(ui, p, |ui| {
        for (i, line) in m.about.full.lines().enumerate() {
            if i > 0 {
                separator(ui, p);
            }
            match line.split_once(": ") {
                Some((k, v)) => value_row(ui, p, k, v),
                None => value_row(ui, p, line, ""),
            }
        }
        separator(ui, p);
        let button = if m.copied {
            t(lang, Text::Copied)
        } else {
            t(lang, Text::AboutCopy)
        };
        if button_row(ui, p, t(lang, Text::BuildCopyHint), button, true, "copy") {
            out.copy_about = true;
        }
    });
    ui.add_space(24.0);
}

fn appearance_name(lang: Lang, a: Appearance) -> &'static str {
    t(
        lang,
        match a {
            Appearance::System => Text::AppearanceSystem,
            Appearance::Light => Text::AppearanceLight,
            Appearance::Dark => Text::AppearanceDark,
        },
    )
}

/// Where the column of cards starts inside a sheet `w` wide (the header lines up with it).
pub fn column_inset(w: f32) -> f32 {
    ((w - COLUMN_MAX) / 2.0).clamp(0.0, 100.0)
}

/// Draw the sheet for this frame. `open` is the wish; the slide-in/out animation follows it
/// and nothing is drawn once it has finished sliding out.
///
/// The dimmed window and the sheet are ONE layer, and while the sheet is open that layer is
/// the modal one (D64): the windows and rows behind it get no clicks, no hover and no keyboard
/// focus, so Tab and Shift+Tab cycle among the sheet's own controls and Done only.
pub fn sheet(ctx: &egui::Context, open: bool, m: &mut SheetModel) -> SheetOut {
    let mut out = SheetOut::default();
    let k = ctx.animate_bool_with_time_and_easing(
        Id::new("settings-sheet-slide"),
        open,
        SLIDE_SECS,
        easing::cubic_out,
    );
    let opened_id = Id::new("settings-sheet-was-open");
    let was_open: bool = ctx.data(|d| d.get_temp(opened_id)).unwrap_or(false);
    ctx.data_mut(|d| d.insert_temp(opened_id, open));
    if !open && k <= 0.001 {
        return out;
    }
    let lang = *m.lang;
    let p = Palette::of(ctx.style().visuals.dark_mode);
    let screen = ctx.screen_rect();
    let w = sheet_width(screen.width());

    if open && ctx.input_mut(|i| i.consume_key(Modifiers::NONE, Key::Escape)) {
        out.close = true;
    }

    ctx.data_mut(|d| d.insert_temp(focus_list_id(), Vec::<Id>::new()));
    let x = screen.right() - w * k;
    let area = egui::Area::new(Id::new("settings-sheet"))
        .order(Order::Foreground)
        .fixed_pos(screen.min)
        .movable(false)
        .interactable(true)
        .show(ctx, |ui| {
            // the dimmed window behind: a click on it closes the sheet
            let scrim = ui.allocate_response(screen.size(), click_only());
            scrim.widget_info(|| {
                WidgetInfo::labeled(WidgetType::Button, open, t(lang, Text::SettingsClose))
            });
            ui.painter()
                .rect_filled(scrim.rect, 0.0, p.scrim.gamma_multiply(k));
            if open && scrim.clicked() {
                out.close = true;
            }
            let full = Rect::from_min_size(pos2(x, screen.top()), vec2(w, screen.height()));
            // claim the whole sheet, so a click on its empty part is not a click on the dimmed
            // window behind
            ui.allocate_rect(full, click_only());
            ui.painter().rect_filled(full, 0.0, p.sheet_bg);
            ui.painter().line_segment(
                [full.left_top(), full.left_bottom()],
                Stroke::new(1.0_f32, p.separator),
            );
            ui.set_clip_rect(full.intersect(screen));
            let mut inner = ui.new_child(
                egui::UiBuilder::new()
                    .max_rect(full)
                    .layout(egui::Layout::top_down(egui::Align::Min)),
            );
            let ui = &mut inner;
            // header: the title and Done, on the column of cards at every width
            let head_h = 56.0;
            let side = column_inset(w);
            let (head, _) = ui.allocate_exact_size(vec2(w, head_h), Sense::hover());
            ui.painter().text(
                pos2(head.left() + side + PAD, head.center().y),
                Align2::LEFT_CENTER,
                t(lang, Text::SettingsTitle),
                FontId::proportional(21.0),
                ui.visuals().strong_text_color(),
            );
            let done = t(lang, Text::SettingsDone);
            let done_galley = ui.painter().layout_no_wrap(
                done.to_string(),
                FontId::proportional(15.5),
                Color32::WHITE,
            );
            let done_w = (done_galley.size().x + 32.0).max(72.0);
            let done_center = pos2(head.right() - side - PAD - done_w / 2.0, head.center().y);
            let done_rect = Rect::from_center_size(done_center, vec2(done_w, DONE_H));
            // drawn DONE_H high, hit HIT_H high
            let done_hit = Rect::from_center_size(done_center, vec2(done_w, HIT_H));
            let done_resp = ui.interact(done_hit, Id::new("settings-done"), Sense::click());
            track(&done_resp);
            done_resp.widget_info(|| WidgetInfo::labeled(WidgetType::Button, true, done));
            let fill = if done_resp.hovered() {
                lerp_color(p.primary_fill, Color32::WHITE, 0.12)
            } else {
                p.primary_fill
            };
            ui.painter().rect_filled(done_rect, 10.0, fill);
            ui.painter().galley(
                done_rect.center() - done_galley.size() / 2.0,
                done_galley,
                Color32::WHITE,
            );
            // the focus ring stands off the fill, so it shows against it
            if done_resp.has_focus() {
                ui.painter().rect_stroke(
                    done_rect.expand(3.0),
                    12.0,
                    Stroke::new(2.0_f32, p.accent),
                    StrokeKind::Outside,
                );
            }
            if done_resp.clicked() {
                out.close = true;
            }
            if open && !was_open {
                ui.memory_mut(|mem| mem.request_focus(done_resp.id));
            }
            // a hairline under the header, so the scrolling cards never run into the title
            ui.painter().line_segment(
                [head.left_bottom(), head.right_bottom()],
                Stroke::new(1.0_f32, p.separator),
            );
            // the cards
            let body = Rect::from_min_max(pos2(x, head.bottom()), full.right_bottom());
            let side = side as i8;
            let mut body_ui = ui.new_child(
                egui::UiBuilder::new()
                    .max_rect(body)
                    .layout(egui::Layout::top_down(egui::Align::Min)),
            );
            // the scrolling cards are cut at the hairline under the header, so a row that
            // scrolls up never runs under the title or Done
            body_ui.set_clip_rect(body.intersect(full).intersect(screen));
            // the one scroll bar that floats (D95): it lies in the empty margin right of the
            // cards, which stay centred under the header
            body_ui.spacing_mut().scroll = egui::style::ScrollStyle::floating();
            egui::ScrollArea::vertical()
                .id_salt("settings-scroll")
                // no invisible drag area: it would be a stop for Tab (D64)
                .scroll_source(egui::scroll_area::ScrollSource {
                    drag: false,
                    ..Default::default()
                })
                .auto_shrink([false, false])
                .show(&mut body_ui, |ui| {
                    egui::Frame::new()
                        .inner_margin(egui::Margin {
                            left: side.saturating_add(PAD as i8),
                            right: side.saturating_add(PAD as i8),
                            top: 0,
                            bottom: 0,
                        })
                        .show(ui, |ui| {
                            ui.spacing_mut().scroll = crate::theme::scroll_style();
                            ui.set_min_width(ui.available_width());
                            // a gap under the hairline, so the first row does not touch it
                            ui.add_space(BODY_GAP);
                            content(ui, &p, m, &mut out);
                        });
                });
        });
    if open {
        ctx.memory_mut(|mem| mem.set_modal_layer(area.response.layer_id));
        keep_focus_inside(ctx);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_sheet_fills_a_narrow_window_and_is_fixed_on_a_wide_one() {
        assert_eq!(sheet_width(760.0), 760.0);
        assert_eq!(sheet_width(640.0), 640.0);
        assert_eq!(sheet_width(1296.0), SHEET_W);
        assert_eq!(sheet_width(FULL_WIDTH_BELOW), SHEET_W);
    }

    #[test]
    fn colours_blend_between_the_two_ends() {
        let a = Color32::from_rgb(0, 0, 0);
        let b = Color32::from_rgb(200, 100, 50);
        assert_eq!(lerp_color(a, b, 0.0), a);
        assert_eq!(lerp_color(a, b, 1.0), b);
        assert_eq!(lerp_color(a, b, 0.5), Color32::from_rgb(100, 50, 25));
    }
}
