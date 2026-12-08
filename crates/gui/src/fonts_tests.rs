//! D108: headless egui passes against a fresh `Library`, so each test counts its own reads.

use super::*;
use crate::i18n::{t, Lang, Text};
use eframe::egui::{FontFamily, FontId, LayerId, Order, ViewportId, ViewportInfo};
use std::sync::atomic::Ordering;

fn library(segoe: &str, cjk: [&str; 3]) -> &'static Library {
    Box::leak(Box::new(Library::new(segoe.into(), cjk.map(PathBuf::from))))
}

/// The files of this machine, nothing read yet.
fn real() -> &'static Library {
    library(SEGOE.1, CJK.map(|(_, path)| path))
}

/// Segoe UI standing in for a CJK file, with no Latin font in front: what egui's own fonts lack
/// and Segoe UI has (the Vietnamese letters) "needs" it. Works on a machine without CJK files.
fn stand_in() -> &'static Library {
    library("no-such-segoe", [SEGOE.1, "no-such-file", "no-such-file"])
}

fn exists(i: usize) -> bool {
    let there = std::path::Path::new(CJK[i].1).is_file();
    if !there {
        eprintln!("skipped: {} is not on this machine", CJK[i].1);
    }
    there
}

fn context(library: &'static Library) -> egui::Context {
    let ctx = egui::Context::default();
    install_from(&ctx, library);
    ctx
}

fn input() -> egui::RawInput {
    egui::RawInput {
        screen_rect: Some(egui::Rect::from_min_size(
            egui::Pos2::ZERO,
            egui::vec2(900.0, 600.0),
        )),
        ..Default::default()
    }
}

fn pass(ctx: &egui::Context, mut ui: impl FnMut(&egui::Context)) -> egui::FullOutput {
    ctx.run(input(), |ctx| ui(ctx))
}

fn paint(ctx: &egui::Context, layer: LayerId, text: &str) {
    ctx.layer_painter(layer).text(
        egui::pos2(10.0, 10.0),
        egui::Align2::LEFT_TOP,
        text,
        FontId::proportional(14.0),
        egui::Color32::WHITE,
    );
}

fn show(ctx: &egui::Context, text: &str) {
    pass(ctx, |ctx| paint(ctx, LayerId::background(), text));
}

fn has(ctx: &egui::Context, family: FontFamily, c: char) -> bool {
    ctx.fonts(|f| f.has_glyph(&FontId::new(14.0, family), c))
}

fn reads(library: &Library) -> [usize; 3] {
    [0, 1, 2].map(|i| library.cjk[i].reads.load(Ordering::SeqCst))
}

fn applied(ctx: &egui::Context) -> u8 {
    lock(&state(ctx).expect("installed")).applied
}

/// Symbols the app draws itself, and every Vietnamese letter with a mark.
const CHROME: &str = "·×–—‐“”•…→←▲▼●°µ✔◻\
    àáảãạăằắẳẵặâầấẩẫậđèéẻẽẹêềếểễệìíỉĩịòóỏõọôồốổỗộơờớởỡợùúủũụưừứửữựỳýỷỹỵ\
    ÀÁẢÃẠĂẰẮẲẴẶÂẦẤẨẪẬĐÈÉẺẼẸÊỀẾỂỄỆÌÍỈĨỊÒÓỎÕỌÔỒỐỔỖỘƠỜỚỞỠỢÙÚỦŨỤƯỪỨỬỮỰỲÝỶỸỴ";

#[test]
fn an_english_or_vietnamese_screen_reads_no_cjk_file_and_has_no_boxes() {
    let library = real();
    let ctx = context(library);
    let mut texts = vec![
        CHROME.to_owned(),
        Lang::Vi.name().to_owned(),
        Lang::Zh.picker_name(false).to_owned(),
        Lang::Ja.picker_name(false).to_owned(),
    ];
    for lang in [Lang::En, Lang::Vi] {
        texts.extend(Text::ALL.iter().map(|&k| t(lang, k).to_owned()));
    }
    for _ in 0..3 {
        pass(&ctx, |ctx| {
            for text in &texts {
                paint(ctx, LayerId::background(), text);
            }
        });
    }
    assert_eq!(reads(library), [0, 0, 0]);
    assert_eq!(applied(&ctx), 0);
    assert!(!cjk_loaded(&ctx));
    let missing: std::collections::BTreeSet<char> = texts
        .iter()
        .flat_map(|t| t.chars())
        // '◻' is egui's own replacement mark, which `has_glyph` reports as missing
        .filter(|&c| !c.is_control() && c != '◻' && !has(&ctx, FontFamily::Proportional, c))
        .collect();
    assert!(missing.is_empty(), "boxes without a CJK font: {missing:?}");
}

#[test]
fn a_character_that_needs_a_file_loads_it_for_the_next_frame() {
    let library = stand_in();
    let ctx = context(library);
    show(&ctx, "plain");
    assert_eq!(reads(library), [0, 0, 0]);
    let out = pass(&ctx, |ctx| paint(ctx, LayerId::background(), "tệp"));
    assert!(
        out.viewport_output[&ViewportId::ROOT]
            .repaint_delay
            .is_zero(),
        "a repaint is asked for"
    );
    assert!(!has(&ctx, FontFamily::Proportional, 'ệ'), "this frame");
    show(&ctx, "tệp");
    assert!(has(&ctx, FontFamily::Proportional, 'ệ'), "the next one");
    assert!(has(&ctx, FontFamily::Monospace, 'ệ'));
    assert!(cjk_loaded(&ctx));
    // loaded once, kept, and the other files were never opened
    show(&ctx, "plain");
    show(&ctx, "tệp ữ");
    assert_eq!(applied(&ctx), 1);
    assert_eq!(reads(library), [1, 0, 0]);
    // another window of the same process shares the bytes
    let other = context(library);
    show(&other, "tệp");
    assert_eq!(reads(library), [1, 0, 0]);
}

#[test]
fn installing_again_keeps_what_was_loaded() {
    let ctx = context(stand_in());
    // the second pass has the font
    show(&ctx, "ệ");
    show(&ctx, "ệ");
    install_from(&ctx, state(&ctx).map(|s| lock(&s).library).expect("state"));
    show(&ctx, "plain");
    assert!(has(&ctx, FontFamily::Proportional, 'ệ'));
}

#[test]
fn every_layer_is_looked_at_also_one_that_no_area_owns() {
    // popups, menus and tooltips are areas; the splitter's drag label is a layer of its own
    for order in [
        Order::Background,
        Order::Middle,
        Order::Foreground,
        Order::Tooltip,
        Order::Debug,
    ] {
        let ctx = context(stand_in());
        pass(&ctx, |ctx| {
            paint(ctx, LayerId::new(order, egui::Id::new("own layer")), "ệ")
        });
        assert!(cjk_loaded(&ctx), "{order:?}");
    }
}

#[test]
fn window_titles_text_inputs_and_tooltips_are_looked_at() {
    let title = context(stand_in());
    for _ in 0..3 {
        pass(&title, |ctx| {
            egui::Window::new("ệ").show(ctx, |ui| ui.label("body"));
        });
    }
    assert!(cjk_loaded(&title), "window title");

    let input = context(stand_in());
    let mut typed = String::from("ệ");
    for _ in 0..3 {
        pass(&input, |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| ui.text_edit_singleline(&mut typed));
        });
    }
    assert!(cjk_loaded(&input), "text input");

    let tip = context(stand_in());
    for _ in 0..3 {
        pass(&tip, |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                ui.label("row").show_tooltip_text("ệ");
            });
        });
    }
    assert!(cjk_loaded(&tip), "tooltip");
}

/// A disk window of its own is drawn in the middle of the main window's pass. Its names count,
/// but egui must not get new fonts before the main window's pass is over.
#[test]
fn a_second_window_asks_and_the_main_window_applies_at_its_end() {
    let ctx = context(stand_in());
    ctx.set_embed_viewports(false);
    egui::Context::set_immediate_viewport_renderer(|ctx, mut viewport| {
        let mut raw = input();
        raw.viewport_id = viewport.ids.this;
        raw.viewports.insert(
            viewport.ids.this,
            ViewportInfo {
                parent: Some(viewport.ids.parent),
                ..Default::default()
            },
        );
        let _ = ctx.run(raw, |ctx| (viewport.viewport_ui_cb)(ctx));
    });
    let window = |ctx: &egui::Context, name: &str, text: &str| {
        let mut seen = false;
        ctx.show_viewport_immediate(
            ViewportId::from_hash_of(name),
            egui::ViewportBuilder::default(),
            |ctx, class| {
                assert!(class == egui::ViewportClass::Immediate);
                seen = has(ctx, FontFamily::Proportional, 'ệ');
                paint(ctx, LayerId::background(), text);
            },
        );
        seen
    };
    pass(&ctx, |ctx| {
        window(ctx, "first", "ệ");
        assert!(
            !window(ctx, "second", "plain"),
            "the fonts changed while the main window was being drawn"
        );
    });
    assert_eq!(applied(&ctx), 1, "applied at the end of the main pass");
    pass(&ctx, |ctx| {
        assert!(window(ctx, "first", "ệ"));
    });
}

#[test]
fn a_character_no_file_has_is_looked_for_once() {
    let library = real();
    let ctx = context(library);
    // Linear B: no font of the list has it
    for _ in 0..3 {
        show(&ctx, "\u{10000}");
    }
    show(&ctx, "\u{10001}");
    assert!(
        reads(library).iter().all(|&n| n == 1),
        "{:?}",
        reads(library)
    );
    assert_eq!(applied(&ctx), 0);
    assert!(
        library.cjk.iter().all(|f| f.data.get().is_none()),
        "bytes that nothing needs are not kept"
    );
    assert!(library.cjk.iter().all(|f| lock(&f.parked).is_none()));
}

#[test]
fn invisible_characters_in_a_name_read_nothing() {
    // without Segoe UI, which has glyphs for most of them
    let library = library("no-segoe", CJK.map(|(_, path)| path));
    let ctx = context(library);
    show(
        &ctx,
        "a\u{202E}b\u{200B}c\u{FEFF}d\u{2009}e\u{2066}f\u{2063}\u{206A}\tg\nh",
    );
    assert_eq!(reads(library), [0, 0, 0]);
}

#[test]
fn a_machine_without_the_files_keeps_working() {
    for library in [
        library(SEGOE.1, ["no-a", "no-b", "no-c"]),
        library("no-segoe", ["no-a", "no-b", "no-c"]),
    ] {
        let ctx = context(library);
        for _ in 0..3 {
            show(&ctx, "报告 テスト ệ plain");
        }
        assert_eq!(applied(&ctx), 0);
        assert_eq!(reads(library), [1, 1, 1], "looked for once");
        assert!(has(&ctx, FontFamily::Proportional, 'p'));
    }
}

#[test]
fn a_file_that_is_not_a_font_is_left_out() {
    let not_a_font = concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml");
    let library = library(SEGOE.1, [not_a_font, "no-b", "no-c"]);
    let ctx = context(library);
    show(&ctx, "报");
    show(&ctx, "报");
    assert_eq!(applied(&ctx), 0);
}

/// Which file serves what is asked of the real files: Chinese, kana, full-width forms and CJK
/// punctuation all come from the first file, so the second one is not read for them.
#[test]
fn chinese_and_japanese_text_needs_only_the_first_file() {
    if !exists(0) {
        return;
    }
    let library = real();
    let ctx = context(library);
    let text = "报告 繁體 日本語 かな カタカナ ﾊﾝｶｸ ＡＢＣ１２３ 。、「」【】　";
    show(&ctx, text);
    show(&ctx, text);
    assert_eq!(reads(library), [1, 0, 0]);
    assert_eq!(applied(&ctx), 1);
    for c in text.chars().filter(|c| *c != ' ') {
        assert!(has(&ctx, FontFamily::Proportional, c), "{c:?}");
    }
    for lang in [Lang::Zh, Lang::Ja] {
        let ctx = context(library);
        preload(&ctx, Text::ALL.iter().map(|&k| t(lang, k)));
        pass(&ctx, |_| {});
        assert!(cjk_loaded(&ctx), "{lang:?}: loaded before the first frame");
        let missing: std::collections::BTreeSet<char> = Text::ALL
            .iter()
            .flat_map(|&k| t(lang, k).chars())
            .filter(|&c| !c.is_control() && !has(&ctx, FontFamily::Proportional, c))
            .collect();
        assert!(missing.is_empty(), "{lang:?}: {missing:?}");
    }
}

#[test]
fn the_font_files_are_lent_to_egui_in_order_not_copied() {
    let library = real();
    let fonts = library.definitions(0b111);
    let mut files = vec![(SEGOE.0, library.segoe())];
    files.extend(library.cjk.iter().map(|f| (f.name, f.bytes())));
    let present: Vec<_> = files
        .into_iter()
        .filter_map(|(name, bytes)| Some((name, bytes?)))
        .collect();
    let list = &fonts.families[&FontFamily::Proportional];
    for (order, (name, bytes)) in present.iter().enumerate() {
        assert_eq!(list[order], *name);
        match &fonts.font_data[*name].font {
            std::borrow::Cow::Borrowed(lent) => {
                assert!(std::ptr::eq(lent.as_ptr(), bytes.as_ptr()), "{name}");
            }
            std::borrow::Cow::Owned(_) => panic!("{name} was copied"),
        }
    }
    // Latin monospace text keeps its own font
    assert_eq!(fonts.families[&FontFamily::Monospace][0], "Hack");
}

/// egui finds a glyph with `glyph_id`: the table must say the same for every character, also for
/// the ones that share their glyph with another (`codepoint_ids` lists only one of those).
#[test]
fn the_coverage_of_a_file_is_what_egui_finds_in_it() {
    use ab_glyph::Font as _;
    for path in std::iter::once(SEGOE.1).chain(CJK.map(|(_, path)| path)) {
        let Ok(bytes) = std::fs::read(path) else {
            eprintln!("skipped: {path} is not on this machine");
            continue;
        };
        let font = ab_glyph::FontRef::try_from_slice_and_index(&bytes, 0).expect("a font");
        let mut coverage = Coverage::empty();
        assert!(coverage.add(&bytes));
        let wrong: Vec<char> = (0..Coverage::LIMIT)
            .filter_map(char::from_u32)
            .filter(|&c| coverage.has(c) != (font.glyph_id(c).0 != 0))
            .collect();
        assert!(
            wrong.is_empty(),
            "{path}: {} wrong, first {:?}",
            wrong.len(),
            &wrong[..wrong.len().min(8)]
        );
    }
}

/// Each name alone on a screen of its own must be readable in the second frame.
fn each_name_gets_its_glyphs(library: &'static Library, names: &[&str]) {
    let boxes: Vec<&str> = names
        .iter()
        .copied()
        .filter(|name| {
            let ctx = context(library);
            show(&ctx, name);
            show(&ctx, name);
            !name.chars().all(|c| has(&ctx, FontFamily::Proportional, c))
        })
        .collect();
    assert!(boxes.is_empty(), "stayed boxes: {boxes:?}");
}

/// U+F993 and U+FA5E are compatibility forms that share the glyph of the ordinary character.
#[test]
fn a_character_that_shares_its_glyph_loads_the_file() {
    if !exists(0) {
        return;
    }
    each_name_gets_its_glyphs(real(), &["\u{F993}", "\u{FA5E}"]);
}

/// Without `msyh.ttc` the Japanese file serves these. Many of them share their glyph there.
#[test]
fn without_the_first_file_the_next_one_serves_common_names() {
    if !exists(1) {
        return;
    }
    let library = library(SEGOE.1, ["no-msyh", CJK[1].1, CJK[2].1]);
    each_name_gets_its_glyphs(
        library,
        &["日.txt", "大人", "一", "－～", "〈文〉", "\u{3000}"],
    );
}

/// egui does not draw these from its own fonts (`FontImpl::ignore_character`), so having them
/// there must not keep a file that can show them from being loaded.
#[test]
fn a_character_egui_ignores_in_its_own_fonts_still_asks_a_file() {
    use ab_glyph::Font as _;
    let library = real();
    let segoe = library
        .segoe()
        .and_then(|b| ab_glyph::FontRef::try_from_slice(b).ok());
    for c in [
        '\u{534D}', '\u{5350}', '\u{E0FF}', '\u{EFFD}', '\u{F0FF}', '\u{F200}',
    ] {
        if segoe.as_ref().is_some_and(|f| f.glyph_id(c).0 != 0) {
            continue;
        }
        let file = library.cjk.iter().position(|f| f.has(c));
        assert_eq!(library.needed_for(c), file, "{c:?}");
    }
}

/// What counts as "no file needed" is exactly what egui draws with the start-up fonts.
#[test]
fn the_base_fonts_are_judged_as_egui_draws_them() {
    let library = real();
    let ctx = context(library);
    show(&ctx, "plain");
    let font = FontId::proportional(6.0);
    // egui's `has_glyph` calls its own replacement mark, and what looks like it, missing
    let replacement = ['\u{25FB}', '?'];
    let wrong: Vec<char> = ctx.fonts(|fonts| {
        (0..Coverage::LIMIT)
            .filter_map(char::from_u32)
            .filter(|&c| !c.is_control() && !invisible(c) && !replacement.contains(&c))
            .filter(|&c| library.base().has(c) != fonts.has_glyph(&font, c))
            .collect()
    });
    assert!(
        wrong.is_empty(),
        "{} wrong, first {:?}",
        wrong.len(),
        &wrong[..wrong.len().min(8)]
    );
}
