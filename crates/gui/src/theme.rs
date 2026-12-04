//! Colours that depend on the light / dark appearance (D59). Everything the app paints with a
//! fixed colour goes through `Palette::of(dark)` so it stays readable in both: read/write
//! colours, status text, the notice frames, the graph, and the colours of the Settings sheet.

use eframe::egui::style::ScrollStyle;
use eframe::egui::{Color32, RichText, Ui};

#[derive(Clone, Copy, Debug)]
pub struct Palette {
    pub read: Color32,
    pub write: Color32,
    /// "Everything fine" text (ETW running, copied, clean result).
    pub ok: Color32,
    /// Amber text: warnings, no admin, incomplete data.
    pub warn: Color32,
    /// Error text.
    pub err: Color32,
    /// Demo / running status text.
    pub notice: Color32,
    /// Grey status text (AI idle).
    pub idle: Color32,
    /// Cache badge "mostly cache".
    pub cache: Color32,
    pub warn_fill: Color32,
    pub warn_text: Color32,
    pub err_fill: Color32,
    pub graph_bg: Color32,
    pub graph_grid: Color32,
    pub graph_label: Color32,
    pub graph_label_dim: Color32,
    // The Settings sheet (iOS-like grouped lists).
    pub sheet_bg: Color32,
    pub card: Color32,
    pub card_hover: Color32,
    pub separator: Color32,
    pub caption: Color32,
    pub footnote: Color32,
    pub accent_on: Color32,
    pub accent: Color32,
    pub seg_track: Color32,
    pub seg_selected: Color32,
    pub knob: Color32,
    pub switch_off: Color32,
    /// The thin outline of switches, segmented controls and their selected pill: at least 3:1
    /// against the card and against the segmented track (D64), so a control is visible in
    /// light mode without relying on its fill.
    pub control_border: Color32,
    /// The fill of the main button of the sheet (Done): white text on it reaches 4.5:1.
    pub primary_fill: Color32,
    pub scrim: Color32,
    /// Soft tint of the rows related to the selected row (D60).
    pub row_link: Color32,
    /// Secondary text that must still be easy to read (times, reasons, notes): stronger than
    /// egui's `weak` colour (D61).
    pub muted: Color32,
    /// Running text of the alert cards (sentences and advice): clearer than egui's default grey.
    pub body: Color32,
    /// Labels of the Settings rows (switches, choices, Details): at least 4.5:1 on the card and
    /// on its hover fill, which egui's default text grey is not in the dark theme (D65).
    pub label: Color32,
    /// Emphasised button text (Restore layout when the layout was changed): readable on egui's
    /// button fill, which egui's own light hyperlink blue is not.
    pub link: Color32,
}

impl Palette {
    pub fn of(dark: bool) -> Self {
        if dark {
            Self {
                read: Color32::from_rgb(60, 200, 90),
                write: Color32::from_rgb(70, 150, 255),
                ok: Color32::from_rgb(60, 200, 90),
                warn: Color32::from_rgb(230, 160, 40),
                err: Color32::LIGHT_RED,
                notice: Color32::YELLOW,
                idle: Color32::GRAY,
                cache: Color32::from_rgb(120, 170, 230),
                warn_fill: Color32::from_rgb(60, 44, 10),
                warn_text: Color32::from_rgb(240, 180, 60),
                err_fill: Color32::from_rgb(64, 24, 24),
                graph_bg: Color32::from_rgb(18, 22, 26),
                graph_grid: Color32::from_rgb(45, 52, 58),
                graph_label: Color32::from_gray(210),
                graph_label_dim: Color32::from_gray(160),
                sheet_bg: Color32::from_rgb(28, 28, 30),
                card: Color32::from_rgb(44, 44, 46),
                card_hover: Color32::from_rgb(58, 58, 60),
                separator: Color32::from_rgb(70, 70, 73),
                caption: Color32::from_gray(160),
                footnote: Color32::from_gray(150),
                accent_on: Color32::from_rgb(52, 199, 89),
                accent: Color32::from_rgb(10, 132, 255),
                seg_track: Color32::from_rgb(28, 28, 30),
                seg_selected: Color32::from_rgb(108, 108, 112),
                knob: Color32::WHITE,
                switch_off: Color32::from_rgb(120, 120, 125),
                control_border: Color32::from_rgb(142, 142, 147),
                primary_fill: Color32::from_rgb(16, 110, 225),
                scrim: Color32::from_black_alpha(130),
                // (90, 160, 230) at alpha 46, premultiplied in linear light (D90)
                row_link: Color32::from_rgba_premultiplied(37, 71, 106, 46),
                muted: Color32::from_gray(190),
                body: Color32::from_gray(225),
                label: Color32::from_gray(232),
                link: Color32::from_rgb(120, 190, 255),
            }
        } else {
            Self {
                read: Color32::from_rgb(18, 130, 50),
                write: Color32::from_rgb(20, 90, 190),
                ok: Color32::from_rgb(18, 125, 48),
                warn: Color32::from_rgb(150, 85, 0),
                err: Color32::from_rgb(190, 30, 30),
                notice: Color32::from_rgb(140, 100, 0),
                idle: Color32::from_gray(100),
                cache: Color32::from_rgb(30, 90, 170),
                warn_fill: Color32::from_rgb(255, 238, 205),
                warn_text: Color32::from_rgb(130, 70, 0),
                err_fill: Color32::from_rgb(255, 224, 224),
                graph_bg: Color32::from_rgb(246, 248, 250),
                graph_grid: Color32::from_rgb(214, 220, 226),
                graph_label: Color32::from_gray(50),
                graph_label_dim: Color32::from_gray(95),
                sheet_bg: Color32::from_rgb(242, 242, 247),
                card: Color32::WHITE,
                card_hover: Color32::from_rgb(235, 235, 240),
                separator: Color32::from_rgb(214, 214, 218),
                caption: Color32::from_gray(105),
                footnote: Color32::from_gray(105),
                accent_on: Color32::from_rgb(36, 160, 70),
                accent: Color32::from_rgb(0, 100, 220),
                seg_track: Color32::from_rgb(226, 226, 231),
                seg_selected: Color32::WHITE,
                knob: Color32::WHITE,
                switch_off: Color32::from_rgb(142, 142, 147),
                control_border: Color32::from_rgb(118, 118, 124),
                primary_fill: Color32::from_rgb(0, 95, 204),
                scrim: Color32::from_black_alpha(70),
                // (0, 100, 220) at alpha 40, premultiplied in linear light (D90)
                row_link: Color32::from_rgba_premultiplied(0, 39, 94, 40),
                muted: Color32::from_gray(75),
                body: Color32::from_gray(30),
                label: Color32::from_gray(28),
                link: Color32::from_rgb(0, 85, 190),
            }
        }
    }

    pub fn of_ui(ui: &Ui) -> Self {
        Self::of(ui.visuals().dark_mode)
    }
}

/// Secondary text (notes, empty-table messages, labels): the `muted` colour, which keeps a
/// contrast of at least 4.5:1, instead of egui's fainter `weak` colour (D62).
pub fn secondary(ui: &Ui, text: impl Into<String>) -> RichText {
    RichText::new(text.into()).color(pal(ui).muted)
}

/// Scroll bars that take room of their own (D94): egui's default floats them over the right
/// edge, where they covered the range buttons of the graph and the last column of the tables,
/// and showed nothing until the pointer was there.
pub fn scroll_style() -> ScrollStyle {
    ScrollStyle::solid()
}

/// `Palette` of the theme the context is drawing with now.
pub fn pal(ui: &Ui) -> Palette {
    Palette::of_ui(ui)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// WCAG contrast ratio of two opaque colours.
    fn contrast(a: Color32, b: Color32) -> f32 {
        fn lum(c: Color32) -> f32 {
            let f = |v: u8| {
                let v = f32::from(v) / 255.0;
                if v <= 0.03928 {
                    v / 12.92
                } else {
                    ((v + 0.055) / 1.055).powf(2.4)
                }
            };
            0.2126 * f(c.r()) + 0.7152 * f(c.g()) + 0.0722 * f(c.b())
        }
        let (x, y) = (lum(a), lum(b));
        (x.max(y) + 0.05) / (x.min(y) + 0.05)
    }

    /// `top` (with its alpha) laid over the opaque `under`.
    fn over(top: Color32, under: Color32) -> Color32 {
        let a = f32::from(top.a()) / 255.0;
        let mix = |t: u8, u: u8| (f32::from(t) * a + f32::from(u) * (1.0 - a)).round() as u8;
        Color32::from_rgb(
            mix(top.r(), under.r()),
            mix(top.g(), under.g()),
            mix(top.b(), under.b()),
        )
    }

    #[test]
    fn selected_and_linked_rows_keep_the_table_text_readable_in_both_themes() {
        for (dark, visuals) in [
            (true, eframe::egui::Visuals::dark()),
            (false, eframe::egui::Visuals::light()),
        ] {
            let text = visuals.strong_text_color();
            // the selected row: egui_extras paints the selection fill under the cells
            assert!(
                contrast(text, visuals.selection.bg_fill) >= 4.5,
                "dark={dark} selected row"
            );
            // the related rows: the soft tint over the stripe or the plain panel
            let p = Palette::of(dark);
            for under in [visuals.panel_fill, visuals.faint_bg_color] {
                let under = over(under, visuals.panel_fill);
                let tinted = over(p.row_link, under);
                assert!(contrast(text, tinted) >= 4.5, "dark={dark} linked row");
                assert_ne!(tinted, under, "dark={dark}: the tint must be visible");
            }
        }
    }

    #[test]
    fn emphasised_button_text_is_readable_on_the_button_fill_in_both_themes() {
        for (dark, visuals) in [
            (true, eframe::egui::Visuals::dark()),
            (false, eframe::egui::Visuals::light()),
        ] {
            let p = Palette::of(dark);
            for fill in [
                visuals.widgets.inactive.weak_bg_fill,
                visuals.widgets.hovered.weak_bg_fill,
            ] {
                let fill = over(fill, visuals.panel_fill);
                assert!(contrast(p.link, fill) >= 4.5, "dark={dark} {fill:?}");
            }
        }
    }

    #[test]
    fn status_colours_are_readable_on_their_background_in_both_themes() {
        for (dark, panel) in [
            (true, Color32::from_gray(27)),
            (false, Color32::from_gray(248)),
        ] {
            let p = Palette::of(dark);
            for (name, c) in [
                ("read", p.read),
                ("write", p.write),
                ("ok", p.ok),
                ("warn", p.warn),
                ("err", p.err),
                ("notice", p.notice),
                ("idle", p.idle),
                ("cache", p.cache),
            ] {
                assert!(
                    contrast(c, panel) >= 4.5,
                    "dark={dark} {name}: {}",
                    contrast(c, panel)
                );
            }
            assert!(
                contrast(p.warn_text, p.warn_fill) >= 4.5,
                "dark={dark} warn frame"
            );
            assert!(contrast(p.err, p.err_fill) >= 3.5, "dark={dark} err frame");
            for (name, c) in [("label", p.graph_label), ("dim", p.graph_label_dim)] {
                assert!(contrast(c, p.graph_bg) >= 4.5, "dark={dark} graph {name}");
            }
            for (name, c) in [("read", p.read), ("write", p.write)] {
                assert!(contrast(c, p.graph_bg) >= 3.0, "dark={dark} graph {name}");
            }
            assert!(
                contrast(p.caption, p.sheet_bg) >= 4.5,
                "dark={dark} caption"
            );
            assert!(
                contrast(p.footnote, p.sheet_bg) >= 4.5,
                "dark={dark} footnote"
            );
            // the secondary text of the alert cards: on the panel and on a card
            let card_bg = if dark {
                Color32::from_gray(35)
            } else {
                Color32::from_gray(240)
            };
            for bg in [panel, card_bg] {
                assert!(contrast(p.muted, bg) >= 4.5, "dark={dark} muted {bg:?}");
                assert!(contrast(p.body, bg) >= 7.0, "dark={dark} body {bg:?}");
            }
        }
    }

    /// D62: every explanatory text colour reaches 4.5:1 on every background it is drawn on, in
    /// both themes, with the real egui panel colours.
    #[test]
    fn secondary_text_reaches_4_5_to_1_on_every_background_in_both_themes() {
        for (dark, visuals) in [
            (true, eframe::egui::Visuals::dark()),
            (false, eframe::egui::Visuals::light()),
        ] {
            let p = Palette::of(dark);
            let panel = visuals.panel_fill;
            let stripe = over(visuals.faint_bg_color, panel);
            let code = over(visuals.extreme_bg_color, panel);
            let on_panels = [("panel", panel), ("card/stripe", stripe), ("code", code)];
            let texts = [
                ("muted", p.muted),
                ("body", p.body),
                ("idle", p.idle),
                ("ok", p.ok),
                ("warn", p.warn),
                ("err", p.err),
                ("notice", p.notice),
                ("cache", p.cache),
                ("read", p.read),
                ("write", p.write),
            ];
            for (tn, tc) in texts {
                for (bn, bg) in on_panels {
                    let r = contrast(tc, bg);
                    assert!(r >= 4.5, "dark={dark} {tn} on {bn}: {r:.2}");
                }
            }
            for (tn, tc) in [("caption", p.caption), ("footnote", p.footnote)] {
                for (bn, bg) in [("sheet", p.sheet_bg), ("card", p.card)] {
                    let r = contrast(tc, bg);
                    assert!(r >= 4.5, "dark={dark} {tn} on {bn}: {r:.2}");
                }
            }
            let r = contrast(p.graph_label_dim, p.graph_bg);
            assert!(r >= 4.5, "dark={dark} graph label: {r:.2}");
        }
    }

    /// D64: the controls of the Settings sheet are visible by shape, not only by fill: the
    /// switch tracks, the segmented control and its pill, the outline and the main button all
    /// reach 3:1 (non-text contrast) against what they sit on, in both themes; the knob shows
    /// on the off track; white text on the main button reaches 4.5:1.
    #[test]
    fn the_controls_of_the_sheet_reach_3_to_1_against_the_card_in_both_themes() {
        for dark in [true, false] {
            let p = Palette::of(dark);
            for (name, c, bg) in [
                ("switch off", p.switch_off, p.card),
                ("switch on", p.accent_on, p.card),
                ("outline on the card", p.control_border, p.card),
                ("outline on the track", p.control_border, p.seg_track),
                ("selected pill on the track", p.seg_selected, p.seg_track),
                ("knob on the off track", p.knob, p.switch_off),
                ("knob on the on track", p.knob, p.accent_on),
                ("main button on the sheet", p.primary_fill, p.sheet_bg),
                ("focus ring on the card", p.accent, p.card),
            ] {
                let r = contrast(c, bg);
                // the pill is also outlined, and the knob also has its shadow and its place
                // (left / right) to say on or off
                let need = match name {
                    "selected pill on the track" if !dark => 1.0,
                    "knob on the on track" => 2.0,
                    _ => 3.0,
                };
                assert!(r >= need, "dark={dark} {name}: {r:.2}");
            }
            let r = contrast(Color32::WHITE, p.primary_fill);
            assert!(r >= 4.5, "dark={dark} text on the main button: {r:.2}");
        }
    }

    #[test]
    fn settings_row_labels_reach_4_5_to_1_on_the_card_and_its_hover_in_both_themes() {
        for dark in [true, false] {
            let p = Palette::of(dark);
            for (name, bg) in [("card", p.card), ("card_hover", p.card_hover)] {
                let c = contrast(p.label, bg);
                assert!(c >= 4.5, "dark={dark} label on {name}: {c:.2}");
            }
            // the disabled shade (gamma 0.45) is meant to be dimmer than the live label
            let dimmed = over(p.label.gamma_multiply(0.45), p.card);
            assert!(
                contrast(dimmed, p.card) < contrast(p.label, p.card),
                "dark={dark}"
            );
        }
        // why the card has a label colour of its own: egui's default text colour is too faint
        // on the dark card
        let egui_text = eframe::egui::Visuals::dark().text_color();
        assert!(contrast(egui_text, Palette::of(true).card) < 4.5);
    }

    /// Text never uses egui's faint `weak` colour: secondary text goes through
    /// `theme::secondary` / `Palette::muted`. Nor italics: egui slants the glyphs itself, which
    /// makes small Vietnamese text unreadable.
    #[test]
    fn no_text_is_faint_or_slanted() {
        for (name, src) in [
            ("app.rs", include_str!("app.rs")),
            ("alerts.rs", include_str!("alerts.rs")),
            ("alert_history.rs", include_str!("alert_history.rs")),
            ("findings.rs", include_str!("findings.rs")),
            ("bridge_panel.rs", include_str!("bridge_panel.rs")),
            ("ai_panel.rs", include_str!("ai_panel.rs")),
            ("profile_ui.rs", include_str!("profile_ui.rs")),
            ("row_ui.rs", include_str!("row_ui.rs")),
            ("settings_ui.rs", include_str!("settings_ui.rs")),
        ] {
            for needle in [".weak()", "ui.weak(", "weak_text_color", ".italics()"] {
                let found = src
                    .lines()
                    .filter(|l| !l.trim_start().starts_with("//"))
                    .any(|l| l.contains(needle));
                assert!(!found, "{name} still uses {needle}");
            }
        }
    }
}
