//! The Settings sheet (D59): an iOS-style grouped list that slides in from the right, and the
//! small custom widgets it is made of (switch, segmented control, checkmark rows). Presentation
//! only: every control edits the same state the toolbar checkboxes used to edit.
//!
//! The widgets paint themselves, so each one tells egui what it is (`widget_info`) for the
//! accessibility tree: the headless UI checks find them by their label, and a screen reader or
//! the keyboard (Tab, Space, Enter) reaches them like any button.

use crate::buildline::BuildLine;
use crate::i18n::{t, Lang, Text};
use crate::profile_ui::{self, ProfileState};
use crate::settings::Appearance;
use crate::states::fill;
use crate::theme::Palette;
use diskwatch_core::profile::{Profile, ProfileChoice};
use eframe::egui::{
    self, emath::easing, pos2, vec2, Align2, Color32, FontId, Id, Key, Modifiers, Order, Rect,
    Sense, Stroke, StrokeKind, Ui, WidgetInfo, WidgetType,
};

/// Height of a row, and the side padding inside a card.
pub const ROW_H: f32 = 40.0;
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

fn body_font() -> FontId {
    FontId::proportional(14.5)
}

fn small_font() -> FontId {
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

fn lerp_color(a: Color32, b: Color32, t: f32) -> Color32 {
    let l = |x: u8, y: u8| (f32::from(x) + (f32::from(y) - f32::from(x)) * t).round() as u8;
    Color32::from_rgb(l(a.r(), b.r()), l(a.g(), b.g()), l(a.b(), b.b()))
}

fn dim(c: Color32, enabled: bool) -> Color32 {
    if enabled {
        c
    } else {
        c.gamma_multiply(0.45)
    }
}

fn focus_ring(ui: &Ui, p: &Palette, r: &egui::Response, rect: Rect, radius: f32) {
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
fn row_rect(ui: &mut Ui, p: &Palette, h: f32, enabled: bool) -> (Rect, egui::Response) {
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
fn separator(ui: &mut Ui, p: &Palette) {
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
fn paint_switch(ui: &Ui, p: &Palette, rect: Rect, on: bool, id: Id, enabled: bool) {
    let k = ui
        .ctx()
        .animate_bool_with_time_and_easing(id, on, 0.16, easing::cubic_out);
    let track = dim(lerp_color(p.switch_off, p.accent_on, k), enabled);
    let r = rect.height() / 2.0;
    ui.painter().rect_filled(rect, r, track);
    let x = egui::lerp((rect.left() + r)..=(rect.right() - r), k);
    let c = pos2(x, rect.center().y);
    ui.painter()
        .circle_filled(c + vec2(0.0, 1.0), r - 2.0, Color32::from_black_alpha(40));
    ui.painter().circle_filled(c, r - 2.0, dim(p.knob, enabled));
}

/// A row with a label and a switch. Returns true when it was toggled.
pub fn toggle_row(ui: &mut Ui, p: &Palette, label: &str, on: &mut bool, enabled: bool) -> bool {
    let text_color = dim(ui.visuals().text_color(), enabled);
    let wrap = ui.available_width() - PAD * 2.0 - SWITCH_W - 8.0;
    let galley = label_galley(ui, label, text_color, wrap);
    let h = ROW_H.max(galley.size().y + 16.0);
    let (rect, resp) = row_rect(ui, p, h, enabled);
    let mut changed = false;
    if enabled && resp.clicked() {
        *on = !*on;
        changed = true;
    }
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
    let text_color = ui.visuals().text_color();
    let wrap = ui.available_width() - PAD * 2.0 - 28.0;
    let galley = label_galley(ui, label, text_color, wrap);
    let h = ROW_H.max(galley.size().y + 16.0);
    let (rect, resp) = row_rect(ui, p, h, true);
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
    let text_color = dim(ui.visuals().text_color(), enabled);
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
    let br = Rect::from_center_size(
        pos2(rect.right() - PAD - btn_w / 2.0, rect.center().y),
        vec2(btn_w, 30.0),
    );
    let sense = if enabled {
        Sense::click()
    } else {
        Sense::hover()
    };
    let resp = ui.interact(br, ui.id().with(("button-row", id_salt)), sense);
    resp.widget_info(|| WidgetInfo::labeled(WidgetType::Button, enabled, button));
    let fill_color = if enabled && resp.hovered() {
        p.card_hover
    } else {
        p.seg_track
    };
    ui.painter().rect_filled(br, 8.0, fill_color);
    ui.painter().galley(
        br.center() - btn_galley.size() / 2.0,
        btn_galley,
        dim(p.accent, enabled),
    );
    focus_ring(ui, p, &resp, br, 8.0);
    enabled && resp.clicked()
}

/// A row that only shows `label` and a grey `value` at the right.
fn value_row(ui: &mut Ui, p: &Palette, label: &str, value: &str) {
    let text_color = ui.visuals().text_color();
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
    paint_segmented(ui, p, id_salt, labels, selected, rect)
}

fn paint_segmented(
    ui: &mut Ui,
    p: &Palette,
    id_salt: &str,
    labels: &[String],
    selected: usize,
    rect: Rect,
) -> Option<usize> {
    let n = labels.len().max(1);
    let radius = (rect.height() / 4.0).max(6.0);
    ui.painter().rect_filled(rect, radius, p.seg_track);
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
        Stroke::new(1.0_f32, Color32::from_black_alpha(26)),
        StrokeKind::Inside,
    );
    let mut pressed = None;
    for (i, label) in labels.iter().enumerate() {
        let sr = seg(i);
        let resp = ui.interact(sr, ui.id().with(("seg", id_salt, i)), Sense::click());
        resp.widget_info(|| {
            WidgetInfo::selected(WidgetType::RadioButton, true, i == selected, label)
        });
        let strong = i == selected;
        let color = if strong {
            ui.visuals().strong_text_color()
        } else {
            ui.visuals().text_color()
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
    let text_color = ui.visuals().text_color();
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
        let (rect, _) = ui.allocate_exact_size(vec2(avail, ROW_H + 4.0), Sense::hover());
        ui.painter().text(
            pos2(rect.left() + PAD, rect.center().y),
            Align2::LEFT_CENTER,
            label,
            body_font(),
            text_color,
        );
        let sr = Rect::from_center_size(
            pos2(rect.right() - PAD - seg_w / 2.0, rect.center().y),
            vec2(seg_w, 32.0),
        );
        paint_segmented(ui, p, id_salt, labels, selected, sr)
    } else {
        let wrap = avail - PAD * 2.0;
        let galley = label_galley(ui, label, text_color, wrap);
        let h = galley.size().y + 8.0 + 8.0 + 32.0 + 10.0;
        let (rect, _) = ui.allocate_exact_size(vec2(avail, h), Sense::hover());
        let gy = rect.top() + 8.0;
        let gh = galley.size().y;
        ui.painter()
            .galley(pos2(rect.left() + PAD, gy), galley, text_color);
        let sr = Rect::from_min_size(
            pos2(rect.left() + PAD, gy + gh + 8.0),
            vec2(avail - PAD * 2.0, 32.0),
        );
        paint_segmented(ui, p, id_salt, labels, selected, sr)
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
) -> bool {
    let size = vec2(30.0, 24.0);
    let (rect, resp) = ui.allocate_exact_size(size, Sense::click());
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
}

/// What the user asked for this frame.
#[derive(Default, Debug)]
pub struct SheetOut {
    pub close: bool,
    /// The Remember switch was set to this value.
    pub remember: Option<bool>,
    pub open_folder: bool,
    pub copy_about: bool,
}

fn profile_rows(ui: &mut Ui, p: &Palette, lang: Lang, profile: &mut ProfileState) {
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

fn content(ui: &mut Ui, p: &Palette, m: &mut SheetModel, out: &mut SheetOut) {
    let lang = *m.lang;
    // Display
    caption(ui, p, t(lang, Text::SecDisplay));
    card(ui, p, |ui| {
        let langs: Vec<String> = Lang::ALL.iter().map(|l| l.name().to_string()).collect();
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
        toggle_row(ui, p, t(lang, Text::SameScale), m.same_scale, true);
        separator(ui, p);
        toggle_row(ui, p, t(lang, Text::ShowTips), m.show_tips, true);
    });
    footnote(ui, p, t(lang, Text::NoteDisplay));

    // Alerts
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
        &format!("{}\n\n{log_note}", t(lang, Text::AlertsSwitchHint)),
    );

    caption(ui, p, t(lang, Text::ProfileLabel));
    card(ui, p, |ui| profile_rows(ui, p, lang, m.profile));
    let explanation = profile_ui::explanation(lang, m.profile.choice, &m.profile.detection());
    footnote(ui, p, &explanation);

    // Privacy & storage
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

    // About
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

/// Draw the sheet for this frame. `open` is the wish; the slide-in/out animation follows it
/// and nothing is drawn once it has finished sliding out.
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

    // the dimmed window behind: a click on it closes the sheet
    egui::Area::new(Id::new("settings-scrim"))
        .order(Order::Middle)
        .fixed_pos(screen.min)
        .interactable(true)
        .show(ctx, |ui| {
            let resp = ui.allocate_response(screen.size(), Sense::click());
            resp.widget_info(|| {
                WidgetInfo::labeled(WidgetType::Button, open, t(lang, Text::SettingsClose))
            });
            ui.painter()
                .rect_filled(resp.rect, 0.0, p.scrim.gamma_multiply(k));
            if open && resp.clicked() {
                out.close = true;
            }
        });

    let x = screen.right() - w * k;
    egui::Area::new(Id::new("settings-sheet"))
        .order(Order::Foreground)
        .fixed_pos(pos2(x, screen.top()))
        .movable(false)
        .interactable(true)
        .show(ctx, |ui| {
            let full = Rect::from_min_size(pos2(x, screen.top()), vec2(w, screen.height()));
            // claim the whole sheet, so the Area is as big as it looks and a click on its empty
            // part is not a click on the dimmed window behind
            ui.allocate_rect(full, Sense::click());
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
            // header: the title and Done
            let head_h = 52.0;
            // the header lines up with the column of cards on a wide sheet
            let side = ((w - COLUMN_MAX) / 2.0).clamp(0.0, 100.0);
            let (head, _) = ui.allocate_exact_size(vec2(w, head_h), Sense::hover());
            ui.painter().text(
                pos2(head.left() + side + PAD + 2.0, head.center().y),
                Align2::LEFT_CENTER,
                t(lang, Text::SettingsTitle),
                FontId::proportional(21.0),
                ui.visuals().strong_text_color(),
            );
            let done = t(lang, Text::SettingsDone);
            let done_galley =
                ui.painter()
                    .layout_no_wrap(done.to_string(), FontId::proportional(15.5), p.accent);
            let done_rect = Rect::from_center_size(
                pos2(
                    head.right() - side - PAD - (done_galley.size().x + 24.0) / 2.0,
                    head.center().y,
                ),
                vec2(done_galley.size().x + 24.0, 34.0),
            );
            let done_resp = ui.interact(done_rect, Id::new("settings-done"), Sense::click());
            done_resp.widget_info(|| WidgetInfo::labeled(WidgetType::Button, true, done));
            if done_resp.hovered() {
                ui.painter().rect_filled(done_rect, 8.0, p.card_hover);
            }
            ui.painter().galley(
                done_rect.center() - done_galley.size() / 2.0,
                done_galley,
                p.accent,
            );
            focus_ring(ui, &p, &done_resp, done_rect, 8.0);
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
            egui::ScrollArea::vertical()
                .id_salt("settings-scroll")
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
                            ui.set_min_width(ui.available_width());
                            content(ui, &p, m, &mut out);
                        });
                });
        });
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
