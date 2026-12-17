//! Tests that kill surviving mutants: app area (D99).
use super::*;
use crate::layout::{ellipsize_middle, fit_middle, needs_short_label};
use crate::row_select::{explorer_select_arg, move_index};
use crate::section_resize::pair_drag;

/// Run `f` on its own thread and give it `secs` seconds: a mutant that turns a loop into an
/// endless one fails the test instead of hanging the run (the stuck thread dies with the
/// test process).
fn within<T: Send + 'static>(secs: u64, f: impl FnOnce() -> T + Send + 'static) -> T {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(f());
    });
    rx.recv_timeout(std::time::Duration::from_secs(secs))
        .expect("the call did not return")
}

// ---------------------------------------------------------------------------------------------
// layout.rs
// ---------------------------------------------------------------------------------------------

#[test]
fn kill_ellipsize_keeps_the_start_and_the_file_name_exactly() {
    // a name that fits after the start: the separator and the name are kept whole, for both
    // kinds of separator
    let slash = "aaaa/bbbb/cccc/dddd/file.txt";
    assert_eq!(ellipsize_middle(slash, 20), "aaaa/bbbb/…/file.txt");
    let back = r"aaaa\bbbb\cccc\dddd\file.txt";
    assert_eq!(ellipsize_middle(back, 20), r"aaaa\bbbb\…\file.txt");
    // the name does not leave 3 characters of the start: 60% of what can be kept is the tail
    let long_name = format!("a/{}.txt", "b".repeat(40));
    assert_eq!(ellipsize_middle(&long_name, 15), "a/bbb…bbbbb.txt");
    // the name just fits with exactly 3 characters left for the start
    assert_eq!(
        ellipsize_middle("abcde/fghijklmnopqrs", 19),
        "abc…/fghijklmnopqrs"
    );
}

#[test]
fn kill_fit_middle_finds_the_longest_form_in_few_measurements() {
    use std::cell::Cell;
    let s: String = (0..200)
        .map(|i| char::from(b'a' + (i % 26) as u8))
        .collect();
    for avail in [100.0f32, 37.0, 5.0, 199.0] {
        let calls = Cell::new(0u32);
        let measure = |x: &str| {
            calls.set(calls.get() + 1);
            assert!(calls.get() < 60, "the search does not end");
            x.chars().count() as f32
        };
        let got = fit_middle(&s, avail, &measure);
        assert_eq!(got.chars().count() as f32, avail, "avail {avail}");
        assert_eq!(got, ellipsize_middle(&s, avail as usize), "avail {avail}");
        // a binary search over 200 lengths: about eight measurements
        assert!(
            calls.get() <= 12,
            "avail {avail}: {} measurements",
            calls.get()
        );
    }
    // the same, with every call guarded so that a search that never ends fails the test
    let guarded = || {
        let calls = Cell::new(0u32);
        move |x: &str| {
            calls.set(calls.get() + 1);
            assert!(calls.get() < 60, "the search does not end");
            x.chars().count() as f32
        }
    };
    // nothing fits but the ellipsis
    assert_eq!(fit_middle(&s, 0.5, &guarded()), "…");
    // two characters wide: the ellipsis and one more
    let got = fit_middle("abcdef", 2.0, &guarded());
    assert_eq!(got, ellipsize_middle("abcdef", 2));
}

#[test]
fn kill_a_label_that_just_fits_stays_long() {
    assert!(!needs_short_label(100.0, 90.0, 10.0));
    assert!(needs_short_label(100.0, 90.0, 10.5));
    assert!(needs_short_label(f32::NAN, 1.0, 1.0));
}

// ---------------------------------------------------------------------------------------------
// row_select.rs, row_ui.rs (pure parts)
// ---------------------------------------------------------------------------------------------

#[test]
fn kill_move_index_with_no_step_starts_at_the_last_row() {
    assert_eq!(move_index(5, None, 0), Some(4));
    assert_eq!(move_index(5, None, 1), Some(0));
    assert_eq!(move_index(5, None, -1), Some(4));
    assert_eq!(move_index(5, Some(2), 1), Some(3));
    assert_eq!(move_index(5, Some(2), -1), Some(1));
    assert_eq!(move_index(0, None, 1), None);
}

#[test]
fn kill_explorer_select_arg_refuses_empty_components() {
    assert_eq!(
        explorer_select_arg(r"C:\a\b.txt").as_deref(),
        Some(r#"/select,"C:\a\b.txt""#)
    );
    assert_eq!(explorer_select_arg(r"C:\a\\b"), None);
    assert_eq!(explorer_select_arg(r"C:\a\"), None);
    assert_eq!(explorer_select_arg(r"C:\a\..\b"), None);
    assert_eq!(explorer_select_arg(r"C:\a\.\b"), None);
}

#[test]
fn kill_the_menu_cursor_wraps_and_never_loops_without_a_choice() {
    use crate::row_ui::step_cursor;
    let e = [true, false, true, true];
    // a stale cursor (past the end, and exactly at the end) starts over
    assert_eq!(step_cursor(&e, Some(99), -1), Some(3));
    assert_eq!(step_cursor(&e, Some(4), 1), Some(0));
    assert_eq!(step_cursor(&e, Some(4), -1), Some(3));
    // no direction: the same as Up
    assert_eq!(step_cursor(&e, None, 0), Some(3));
    assert_eq!(step_cursor(&e, Some(2), 0), Some(0));
    // nothing enabled: no cursor, and no endless search for one
    let none = within(5, || {
        (
            step_cursor(&[false, false], None, 1),
            step_cursor(&[false, false, false], Some(1), -1),
        )
    });
    assert_eq!(none, (None, None));
}

// ---------------------------------------------------------------------------------------------
// column_resize.rs
// ---------------------------------------------------------------------------------------------

#[test]
fn kill_saved_widths_accept_the_limit_itself() {
    use crate::column_resize::extra_from;
    let mut v = [0.0f64; 7];
    v[2] = 2000.0;
    assert!(extra_from(&v).is_some());
    v[2] = -2000.0;
    assert!(extra_from(&v).is_some());
    v[2] = 2000.5;
    assert!(extra_from(&v).is_none());
}

// ---------------------------------------------------------------------------------------------
// section_resize.rs (pure parts)
// ---------------------------------------------------------------------------------------------

#[test]
fn kill_pair_drag_respects_the_limits_of_both_neighbours() {
    // the lower one may not grow past 150: the upper one keeps at least 50
    assert_eq!(
        pair_drag(100.0, 100.0, -1000.0, (20.0, 500.0), (20.0, 150.0)),
        (50.0, 150.0)
    );
    // and the other way round: the upper one may not pass 180 (200 - 20)
    assert_eq!(
        pair_drag(100.0, 100.0, 1000.0, (20.0, 500.0), (20.0, 150.0)),
        (180.0, 20.0)
    );
    // exactly one possible height: it is taken, not refused
    assert_eq!(
        pair_drag(100.0, 100.0, 30.0, (50.0, 50.0), (0.0, 1000.0)),
        (50.0, 150.0)
    );
    // limits that cannot be met together: nothing moves
    assert_eq!(
        pair_drag(100.0, 100.0, 30.0, (150.0, 500.0), (150.0, 500.0)),
        (100.0, 100.0)
    );
}

// ---------------------------------------------------------------------------------------------
// alerts.rs (history), app.rs (dock helpers)
// ---------------------------------------------------------------------------------------------

fn entry(started: u64, ended: Option<u64>) -> crate::alert_history::HistoryEntry {
    let h = alerted(Lang::En, BIG, Preset::Tabs);
    crate::alert_history::HistoryEntry {
        alert: h.state().snap.alerts[0].clone(),
        peak: h.state().snap.alerts[0].severity,
        started_ms: started,
        ended_ms: ended,
        reason: None,
        pending: None,
    }
}

#[test]
fn kill_the_history_span_runs_from_the_first_start_to_the_last_end() {
    let a = entry(5_000, Some(9_000));
    let b = entry(3_000, None);
    let c = entry(4_000, Some(20_000));
    let members = [&a, &b, &c];
    assert_eq!(crate::alerts::history_start(&members), 3_000);
    assert_eq!(crate::alerts::history_end(&members), 20_000);
    // an entry that has not ended counts with its start
    let late = entry(30_000, None);
    assert_eq!(crate::alerts::history_end(&[&a, &late]), 30_000);
    assert_eq!(crate::alerts::history_start(&[&late]), 30_000);
}

#[test]
fn kill_the_layout_signature_has_the_fractions_only_when_asked() {
    let dock = preset(Preset::SideBySide, &[0, 1, 2]);
    let plain = layout_signature(&dock, false);
    let exact = layout_signature(&dock, true);
    assert_eq!(plain.len(), exact.len());
    assert!(plain.iter().any(|s| s == "v"), "{plain:?}");
    assert!(plain.iter().any(|s| s == "h"), "{plain:?}");
    assert!(
        plain
            .iter()
            .all(|s| !s.starts_with("v0") && !s.starts_with("h0")),
        "{plain:?}"
    );
    assert!(exact.iter().any(|s| s.starts_with("v0.")), "{exact:?}");
    assert!(exact.iter().any(|s| s.starts_with("h0.")), "{exact:?}");
}

fn fractions(dock: &DockState<Pane>, vertical: bool) -> Vec<f32> {
    let mut v: Vec<f32> = dock
        .iter_all_nodes()
        .filter_map(|(_, n)| match n {
            Node::Vertical(s) if vertical => Some(s.fraction),
            Node::Horizontal(s) if !vertical => Some(s.fraction),
            _ => None,
        })
        .collect();
    v.sort_by(f32::total_cmp);
    v
}

#[test]
fn kill_the_monitor_gives_every_graph_the_same_height() {
    // four disks: three splits below, each leaves 1/4, 1/3, then 1/2
    let dock = preset(Preset::Monitor, &[0, 1, 2, 3]);
    let v = fractions(&dock, true);
    for w in [1.0 / 4.0, 1.0 / 3.0, 1.0 / 2.0] {
        assert!(v.iter().any(|f| (f - w).abs() < 1e-4), "{w}: {v:?}");
    }
    assert_eq!(
        v.len(),
        5,
        "three graph splits, storage and processes: {v:?}"
    );
}

#[test]
fn kill_a_tab_share_is_given_back_for_either_side_of_the_split() {
    for first_is_left in [true, false] {
        let mut dock = DockState::new(vec![Pane::Storage]);
        dock.main_surface_mut()
            .split_right(NodeIndex::root(), 0.3, vec![Pane::Findings]);
        // the old tab (Storage) is the left group at 0.3
        let tab = if first_is_left {
            Pane::Storage
        } else {
            Pane::Findings
        };
        let old = set_tab_share(&mut dock, &tab, 0.8).expect("a split");
        let want_old = if first_is_left { 0.3 } else { 0.7 };
        assert!((old - want_old).abs() < 1e-4, "{first_is_left}: {old}");
        let now = fractions(&dock, false)[0];
        let want_now = if first_is_left { 0.8 } else { 0.2 };
        assert!((now - want_now).abs() < 1e-4, "{first_is_left}: {now}");
    }
}

// ---------------------------------------------------------------------------------------------
// shared helpers of the picture tests
// ---------------------------------------------------------------------------------------------

/// Every shape the last frame painted, flattened.
fn flat(h: &H) -> Vec<egui::Shape> {
    fn walk(s: &egui::Shape, v: &mut Vec<egui::Shape>) {
        match s {
            egui::Shape::Vec(inner) => inner.iter().for_each(|x| walk(x, v)),
            other => v.push(other.clone()),
        }
    }
    let mut v = Vec::new();
    h.output()
        .shapes
        .iter()
        .for_each(|c| walk(&c.shape, &mut v));
    v
}

fn circles(h: &H) -> Vec<(egui::Pos2, f32, egui::Color32)> {
    flat(h)
        .into_iter()
        .filter_map(|s| match s {
            egui::Shape::Circle(c) => Some((c.center, c.radius, c.fill)),
            _ => None,
        })
        .collect()
}

fn texts(h: &H) -> Vec<(String, egui::Pos2, egui::Color32, egui::Vec2)> {
    flat(h)
        .into_iter()
        .filter_map(|s| match s {
            egui::Shape::Text(t) => Some((
                t.galley.text().to_string(),
                t.pos,
                t.galley
                    .job
                    .sections
                    .first()
                    .map_or(egui::Color32::PLACEHOLDER, |s| s.format.color),
                t.galley.size(),
            )),
            _ => None,
        })
        .collect()
}

fn hover(h: &mut H, at: egui::Pos2) {
    h.input_mut().events.push(egui::Event::PointerMoved(at));
    h.run_steps(4);
}

// ---------------------------------------------------------------------------------------------
// section_resize.rs: the handle
// ---------------------------------------------------------------------------------------------

#[test]
fn kill_a_focused_handle_owns_the_arrow_keys_and_a_hover_shows_hint_and_fill() {
    let mut h = demo(Lang::En, BIG, Preset::Tabs);
    show_disk(&mut h, 0);
    click_proc(&mut h, "chrome.exe");
    let selected = sel(&h, 0);
    assert!(selected.is_some());
    // the arrows only reach a panel the user has touched; without the handle they move the row
    panel0(&mut h).rows.touched = 5;
    assert!(!resize::has_focus(&h.ctx), "no handle has the focus yet");
    press_key_with(&mut h, egui::Key::ArrowDown, egui::Modifiers::NONE);
    assert_ne!(
        sel(&h, 0),
        selected,
        "the arrow moves the row when no handle is focused"
    );
    click_proc(&mut h, "chrome.exe");
    panel0(&mut h).rows.touched = 5;
    assert_eq!(sel(&h, 0), selected);
    focus_handle(&mut h, Lang::En, resize::Section::Procs);
    assert!(resize::has_focus(&h.ctx), "the handle has the focus");
    // the focused handle is drawn with the hover fill and the selection stroke, pointer away
    let r = handle_rects(&h, Lang::En)[1];
    let hovered_fill = h.ctx.style().visuals.widgets.hovered.weak_bg_fill;
    let sel_stroke = h.ctx.style().visuals.selection.stroke;
    let want = r.shrink2(egui::vec2(0.0, 2.0));
    let focus_ring = flat(&h).into_iter().any(|s| {
        matches!(s, egui::Shape::Rect(x) if x.fill == hovered_fill
            && x.stroke == sel_stroke
            && (x.rect.min - want.min).abs().max_elem() < 0.6
            && (x.rect.max - want.max).abs().max_elem() < 0.6)
    });
    assert!(focus_ring, "the focused handle has its fill and stroke");
    press_key_with(&mut h, egui::Key::ArrowDown, egui::Modifiers::NONE);
    assert!(sizes(&h, 0).procs.is_some(), "the handle took the key");
    assert_eq!(sel(&h, 0), selected, "and the row did not move");
    assert!(
        resize::has_focus(&h.ctx),
        "the arrow did not move the focus away"
    );
    press_key_with(&mut h, egui::Key::ArrowUp, egui::Modifiers::NONE);
    assert_eq!(sel(&h, 0), selected);
    assert!(resize::has_focus(&h.ctx), "nor did the second one");
    // Home and Enter in one frame still reset (the two keys are or-ed, not xor-ed)
    for key in [egui::Key::Home, egui::Key::Enter] {
        for pressed in [true, false] {
            h.input_mut().events.push(egui::Event::Key {
                key,
                physical_key: Some(key),
                pressed,
                repeat: false,
                modifiers: egui::Modifiers::NONE,
            });
        }
    }
    h.run_steps(3);
    assert_eq!(sizes(&h, 0), SectionHeights::default());
}

#[test]
fn kill_a_drag_that_stays_on_one_line_leaves_the_heights_alone() {
    let mut h = demo(Lang::En, BIG, Preset::Tabs);
    show_disk(&mut h, 0);
    let r = handle_rects(&h, Lang::En)[1];
    let from = r.center();
    h.input_mut().events.push(egui::Event::PointerMoved(from));
    h.step();
    h.input_mut().events.push(button_event(from, true));
    h.step();
    for i in 1..=8 {
        let to = from + egui::vec2(10.0 * i as f32, 0.0);
        h.input_mut().events.push(egui::Event::PointerMoved(to));
        h.step();
        assert_eq!(
            sizes(&h, 0),
            SectionHeights::default(),
            "step {i}: a sideways move"
        );
    }
    h.input_mut()
        .events
        .push(button_event(from + egui::vec2(80.0, 0.0), false));
    h.run_steps(3);
    assert_eq!(sizes(&h, 0), SectionHeights::default());
    // the same drag with a vertical part does resize
    let r = handle_rects(&h, Lang::En)[1];
    let from = r.center();
    h.input_mut().events.push(egui::Event::PointerMoved(from));
    h.step();
    h.input_mut().events.push(button_event(from, true));
    h.step();
    for i in 1..=8 {
        let to = from + egui::vec2(0.0, 6.0 * i as f32);
        h.input_mut().events.push(egui::Event::PointerMoved(to));
        h.step();
    }
    h.input_mut()
        .events
        .push(button_event(from + egui::vec2(0.0, 48.0), false));
    h.run_steps(3);
    assert_ne!(
        sizes(&h, 0),
        SectionHeights::default(),
        "a vertical drag resizes"
    );
}

#[test]
fn kill_the_handle_paints_three_grip_dots_and_a_fill_only_while_hovered() {
    let mut h = demo(Lang::En, BIG, Preset::Tabs);
    show_disk(&mut h, 0);
    let r = handle_rects(&h, Lang::En)[1];
    let hovered_fill = h.ctx.style().visuals.widgets.hovered.weak_bg_fill;
    let fills = |h: &H| {
        flat(h)
            .into_iter()
            .filter(|s| {
                matches!(s, egui::Shape::Rect(x) if x.fill == hovered_fill
                && (x.rect.min - r.shrink2(egui::vec2(0.0, 2.0)).min).abs().max_elem() < 0.6
                && (x.rect.max - r.shrink2(egui::vec2(0.0, 2.0)).max).abs().max_elem() < 0.6)
            })
            .count()
    };
    assert_eq!(fills(&h), 0, "not hovered");
    let mut dots: Vec<f32> = circles(&h)
        .into_iter()
        .filter(|(c, rad, _)| *rad == 2.0 && (c.y - r.center().y).abs() < 0.6)
        .map(|(c, _, _)| c.x)
        .collect();
    dots.sort_by(f32::total_cmp);
    assert_eq!(dots.len(), 3, "{dots:?}");
    for (d, want) in dots.iter().zip([-8.0, 0.0, 8.0]) {
        assert!((d - (r.center().x + want)).abs() < 0.6, "{dots:?} {r:?}");
    }
    hover(&mut h, r.center());
    assert!(fills(&h) >= 1, "hovered");
    let hint = t(Lang::En, Text::ResizeHint);
    assert!(
        painted_texts(&h).iter().any(|x| x.contains(hint)),
        "the hover tooltip names the keys"
    );
}

#[test]
fn kill_the_drag_label_follows_the_pointer_and_stays_on_the_screen() {
    for near_right in [false, true] {
        let mut h = demo(Lang::En, BIG, Preset::Tabs);
        show_disk(&mut h, 0);
        let r = handle_rects(&h, Lang::En)[1];
        let from = if near_right {
            egui::pos2(r.right() - 3.0, r.center().y)
        } else {
            r.center()
        };
        h.input_mut().events.push(egui::Event::PointerMoved(from));
        h.step();
        h.input_mut().events.push(button_event(from, true));
        h.step();
        let mut at = from;
        for _ in 0..6 {
            at += egui::vec2(0.0, 2.0);
            h.input_mut().events.push(egui::Event::PointerMoved(at));
            h.step();
        }
        let name = t(Lang::En, resize::Section::Procs.name());
        let label = texts(&h)
            .into_iter()
            .find(|(s, ..)| s.starts_with(name) && s.ends_with(" px"))
            .expect("the drag label is painted");
        let (_, pos, _, gal) = label;
        let size = gal + egui::vec2(16.0, 8.0);
        let screen = h.ctx.screen_rect();
        let mut min = at + egui::vec2(16.0, -size.y - 8.0);
        min.x = min.x.min(screen.right() - size.x).max(screen.left());
        assert!(
            (pos - (min + egui::vec2(8.0, 4.0))).abs().max_elem() < 0.6,
            "near_right={near_right}: text at {pos:?}, wanted {:?}",
            min + egui::vec2(8.0, 4.0)
        );
        let boxed = flat(&h).into_iter().any(|s| matches!(s, egui::Shape::Rect(x)
            if (x.rect.min - min).abs().max_elem() < 0.6 && (x.rect.size() - size).abs().max_elem() < 0.6));
        assert!(boxed, "near_right={near_right}: the label box");
        assert!(screen.contains_rect(egui::Rect::from_min_size(min, size)));
        h.input_mut().events.push(button_event(at, false));
        h.run_steps(2);
    }
}

// ---------------------------------------------------------------------------------------------
// column_resize.rs: the strip around a border
// ---------------------------------------------------------------------------------------------

#[test]
fn kill_a_column_border_takes_the_pointer_within_four_points_and_shows_the_cursor() {
    let mut h = demo(Lang::En, BIG, Preset::Tabs);
    h.state_mut().dock = DockState::new(vec![Pane::Processes(0)]);
    h.run_steps(3);
    let pid = rect_named(&h, "PID");
    let border = egui::pos2(pid.right() + 4.0, pid.center().y);
    // hovering the border shows the resize cursor, hovering a column does not
    hover(&mut h, border);
    assert_eq!(
        h.output().platform_output.cursor_icon,
        egui::CursorIcon::ResizeColumn
    );
    hover(&mut h, border - egui::vec2(60.0, 0.0));
    assert_ne!(
        h.output().platform_output.cursor_icon,
        egui::CursorIcon::ResizeColumn
    );
    let drag = |h: &mut H, from: egui::Pos2| {
        h.input_mut().events.push(egui::Event::PointerMoved(from));
        h.step();
        h.input_mut().events.push(button_event(from, true));
        h.step();
        for i in 1..=8 {
            let to = from + egui::vec2(-5.0 * i as f32, 0.0);
            h.input_mut().events.push(egui::Event::PointerMoved(to));
            h.step();
        }
        let end = from + egui::vec2(-40.0, 0.0);
        h.input_mut().events.push(button_event(end, false));
        h.run_steps(3);
    };
    let moved = |h: &H| (pid.right() - rect_named(h, "PID").right()).abs() > 10.0;
    // inside the strip, on both sides: the border follows
    for dx in [-3.5f32, 3.5] {
        let mut h2 = demo(Lang::En, BIG, Preset::Tabs);
        h2.state_mut().dock = DockState::new(vec![Pane::Processes(0)]);
        h2.run_steps(3);
        drag(&mut h2, border + egui::vec2(dx, 0.0));
        assert!(moved(&h2), "{dx}: inside the strip");
    }
    // outside it: nothing
    for dx in [-6.0f32, 6.0] {
        let mut h2 = demo(Lang::En, BIG, Preset::Tabs);
        h2.state_mut().dock = DockState::new(vec![Pane::Processes(0)]);
        h2.run_steps(3);
        drag(&mut h2, border + egui::vec2(dx, 0.0));
        assert!(!moved(&h2), "{dx}: outside the strip");
    }
}

// ---------------------------------------------------------------------------------------------
// the banner: where its parts go for each width
// ---------------------------------------------------------------------------------------------

/// 0: one row, 1: the description beside the title and the buttons below, 2: three rows.
fn banner_mode(h: &H, lang: Lang) -> u8 {
    let top = banner_model(&h.state().snap.alerts).expect("a banner");
    let title = label_rects(h, &crate::alert_text::title(lang, &top.alert))[0];
    let detail = label_rects(h, &crate::alert_text::detail(lang, &top.alert))[0];
    let b = banner_buttons(h, lang);
    if (b[0].center().y - title.center().y).abs() < 4.0 {
        0
    } else if (detail.center().y - title.center().y).abs() < 4.0 {
        1
    } else {
        2
    }
}

/// The widths (even numbers from 420) at which the banner changes its shape, with the shape
/// from there on.
fn banner_shapes(h: &mut H, lang: Lang) -> Vec<(u32, u8)> {
    let mut v: Vec<(u32, u8)> = Vec::new();
    for w in (260..=1400u32).step_by(2) {
        h.set_size(egui::vec2(w as f32, 700.0));
        h.run_steps(3);
        let m = banner_mode(h, lang);
        if v.last().is_none_or(|(_, last)| *last != m) {
            v.push((w, m));
        }
    }
    v
}

/// A watchdog whose only alerts are re-reads with cache evidence: the banner shows the badge.
struct CachedBanner(WithCache);

impl CachedBanner {
    fn keep(mut v: Vec<Alert>) -> Vec<Alert> {
        v.retain(|a| a.code == "repeated_read");
        v
    }
}

impl AlertEngine for CachedBanner {
    fn observe(
        &mut self,
        now_ms: u64,
        agg: &diskwatch_core::Aggregator,
        labeler: &dyn ProcessLabeler,
        file_size: &dyn Fn(&str) -> Option<u64>,
    ) {
        AlertEngine::observe(&mut self.0, now_ms, agg, labeler, file_size);
    }
    fn alerts(&self) -> Vec<Alert> {
        Self::keep(AlertEngine::alerts(&self.0))
    }
    fn take_new(&mut self) -> Vec<Alert> {
        Self::keep(AlertEngine::take_new(&mut self.0))
    }
    fn dismiss(&mut self, key: &str, now_ms: u64) {
        AlertEngine::dismiss(&mut self.0, key, now_ms);
    }
    fn ignore_process(&mut self, image: &str) {
        AlertEngine::ignore_process(&mut self.0, image);
    }
}

fn cached_banner(lang: Lang, size: (f32, f32)) -> H {
    fresh_clock();
    let source = Arc::new(Source::demo(|c| {
        Box::new(CachedBanner(WithCache(Watchdog::new(c))))
    }));
    let app = App::with_source(
        source,
        true,
        Preset::Tabs,
        Vec::new(),
        lang,
        ProfileChoice::Auto,
    );
    let mut h = harness_for(app, size);
    h.run_steps(3);
    wait_for(&mut h, |a| a.code == "repeated_read");
    h
}

#[test]
fn kill_the_banner_changes_shape_at_fixed_widths_with_and_without_the_cache_badge() {
    let mut h = svchost_alerted(Lang::En, BIG, Preset::Tabs);
    assert_eq!(
        banner_shapes(&mut h, Lang::En),
        vec![(260, 2), (416, 1), (648, 0)],
        "plain banner"
    );
    let mut h = cached_banner(Lang::En, BIG);
    let top = banner_model(&h.state().snap.alerts).unwrap();
    assert!(top.cache.is_some(), "the badge is there");
    assert_eq!(
        banner_shapes(&mut h, Lang::En),
        vec![(260, 2), (538, 1), (942, 0)],
        "banner with the cache badge"
    );
}

// ---------------------------------------------------------------------------------------------
// app.rs: toolbar, panes, filter box
// ---------------------------------------------------------------------------------------------

#[test]
fn kill_freeze_toggles_and_the_window_control_shows_the_chosen_window_in_full() {
    let mut h = demo(Lang::En, BIG, Preset::Tabs);
    click_exact(&mut h, t(Lang::En, Text::Pause));
    assert!(h.state().paused);
    click_exact(&mut h, t(Lang::En, Text::Resume));
    assert!(!h.state().paused, "the second press resumes");
    assert!(h.state().freeze.is_none());
    // the window control: every label gets the width of the widest one plus 18
    let font = egui::FontId::proportional(13.0);
    let labels: Vec<String> = WINDOWS.iter().map(|w| window_label(Lang::En, *w)).collect();
    let widest = labels
        .iter()
        .map(|l| {
            h.ctx.fonts(|f| {
                f.layout_no_wrap(l.clone(), font.clone(), egui::Color32::WHITE)
                    .size()
                    .x
            })
        })
        .fold(0.0f32, f32::max);
    for (i, secs) in WINDOWS.iter().enumerate() {
        h.state_mut().window = *secs;
        h.run_steps(30);
        let t = texts(&h);
        let centers: Vec<f32> = labels
            .iter()
            .map(|l| {
                let (_, pos, _, size) = t
                    .iter()
                    .find(|(s, ..)| s == l)
                    .unwrap_or_else(|| panic!("no segment {l:?}"));
                pos.x + size.x / 2.0
            })
            .collect();
        for pair in centers.windows(2) {
            assert!(
                ((pair[1] - pair[0]) - (widest + 18.0)).abs() < 0.6,
                "segments {centers:?} widest {widest}"
            );
        }
        // the selected segment carries the pill: a filled rounded rectangle of one segment's
        // width around its label
        let pill = flat(&h).into_iter().filter_map(|s| match s {
            egui::Shape::Rect(r) if (r.rect.width() - (widest + 18.0 - 4.0)).abs() < 0.6 => {
                Some(r.rect)
            }
            _ => None,
        });
        let centers_pill: Vec<f32> = pill.map(|r| r.center().x).collect();
        assert!(
            centers_pill.iter().any(|c| (c - centers[i]).abs() < 0.6),
            "window {secs}: pill at {centers_pill:?}, label at {}",
            centers[i]
        );
    }
}

#[test]
fn kill_the_gear_has_a_dot_and_a_reason_only_while_alerts_are_hidden() {
    let mut h = demo(Lang::En, BIG, Preset::Tabs);
    let gear = rect_named(&h, t(Lang::En, Text::SettingsTitle));
    let warn = crate::theme::Palette::of(h.ctx.style().visuals.dark_mode).warn;
    let dot_at = |h: &H| {
        circles(h)
            .into_iter()
            .any(|(c, r, fill)| fill == warn && r == 3.4 && gear.expand(2.0).contains(c))
    };
    let tip = t(Lang::En, Text::SettingsDotAlerts);
    assert!(!dot_at(&h));
    hover(&mut h, gear.center());
    assert!(!painted_texts(&h).iter().any(|x| x.contains(tip)));
    h.state_mut().alerts_on = false;
    hover(&mut h, gear.center() + egui::vec2(1.0, 0.0));
    assert!(dot_at(&h), "the dot on the gear");
    assert!(
        painted_texts(&h).iter().any(|x| x.contains(tip)),
        "the reason"
    );
    // and the Findings pane says why it shows nothing
    show_pane(&mut h, Pane::Findings);
    h.run_steps(3);
    let note = stem(Lang::En, Text::AlertsHiddenNote);
    assert!(count_contains(&h, &note) >= 1);
    h.state_mut().alerts_on = true;
    h.run_steps(3);
    assert_eq!(count_contains(&h, &note), 0);
}

#[test]
fn kill_the_tabs_carry_their_titles() {
    let mut h = demo(Lang::En, BIG, Preset::Tabs);
    h.run_steps(3);
    let all = texts(&h);
    let storage = t(Lang::En, Text::PaneStorage);
    assert!(all.iter().any(|(s, ..)| s == storage), "Storage tab");
    let findings = t(Lang::En, Text::PaneFindings);
    assert!(
        all.iter().any(|(s, ..)| s.starts_with(findings)),
        "Findings tab"
    );
    // a disk whose tab is not in front shows its title nowhere else
    let second = h.state().volume_disks[0].clone();
    assert_eq!(second.label, "D:");
    let title = disk_title(Lang::En, second.disk, &second.label);
    assert!(all.iter().any(|(s, ..)| *s == title), "{title:?}");
}

#[test]
fn kill_the_findings_heading_shows_with_alerts_or_history_and_not_without() {
    let mut h = demo(Lang::En, BIG, Preset::Tabs);
    show_pane(&mut h, Pane::Findings);
    h.run_steps(3);
    let heading = t(Lang::En, Text::FindingsSection);
    let shown = |h: &H| texts(h).iter().any(|(s, ..)| s == heading);
    assert!(h.state().snap.alerts.is_empty() && h.state().history.len() == 0);
    assert!(!shown(&h), "nothing to say yet");
    wait_for_alerts(&mut h);
    show_findings_expanded(&mut h, Lang::En);
    scroll_findings(&mut h, BIG, 100_000.0);
    assert!(h.state().history.ended().is_empty());
    assert!(shown(&h), "active alerts, no history");
}

#[test]
fn kill_control_f_marks_the_box_that_has_the_keyboard() {
    let mut h = disk0(Lang::En);
    assert_eq!(panel0(&mut h).filter_touched, 0);
    press_with(&mut h, egui::Key::F, ctrl());
    h.run_steps(3);
    assert!(panel0(&mut h).filter_touched > 0, "the box got the focus");
}

#[test]
fn kill_the_filter_hint_is_in_the_tooltip_exactly_when_the_box_cuts_it() {
    let full = t(Lang::En, Text::FilterHint);
    let (mut cut_seen, mut whole_seen) = (false, false);
    let mut seen = Vec::new();
    for size in [
        BIG,
        SMALL,
        NARROW,
        (400.0, 700.0),
        (240.0, 700.0),
        (200.0, 700.0),
        (160.0, 700.0),
        (120.0, 700.0),
    ] {
        let mut h = demo(Lang::En, size, Preset::Tabs);
        h.state_mut().dock = DockState::new(vec![Pane::Processes(0)]);
        h.run_steps(4);
        let boxr = rects_of_filter(&h);
        let whole = texts(&h).iter().any(|(s, ..)| s == full);
        hover(&mut h, boxr.center());
        let tip_has_hint = texts(&h)
            .iter()
            .any(|(s, ..)| s.starts_with(&format!("{full}\n")));
        seen.push((size.0, boxr.width(), whole, tip_has_hint));
        assert_eq!(tip_has_hint, !whole, "{size:?} {seen:?}");
        cut_seen |= !whole;
        whole_seen |= whole;
    }
    assert!(cut_seen && whole_seen, "both cases were looked at {seen:?}");
}

#[test]
fn kill_the_clear_button_sits_inside_the_right_end_of_the_box() {
    let mut h = demo(Lang::En, BIG, Preset::Tabs);
    h.state_mut().dock = DockState::new(vec![Pane::Processes(0)]);
    h.run_steps(3);
    panel0(&mut h).filter = "chrome".into();
    h.run_steps(3);
    let boxr = rects_of_filter(&h);
    let x = rect_named(&h, "\u{d7}");
    assert!(
        (x.left() - (boxr.right() - 18.0)).abs() < 0.6,
        "{x:?} in {boxr:?}"
    );
    assert!(
        (x.center().y - boxr.center().y).abs() < 0.3,
        "{x:?} in {boxr:?}"
    );
    assert!(x.right() < boxr.right());
}

// ---------------------------------------------------------------------------------------------
// app.rs: tables and panels
// ---------------------------------------------------------------------------------------------

/// The demo's disk 0 with `n` more rows after the real ones, the last of them the target of a
/// scroll. Both target rows share the PID of the FIRST row of their table.
fn long_tables(h: &mut H) -> (ProcId, FileId) {
    h.state_mut().paused = true;
    let (proc_id, file_id) = {
        let t = h.state_mut().snap.tables.get_mut(&0).expect("disk 0");
        let first_pid = t.procs[0].pid;
        let template = t.procs[0].clone();
        for i in 0..60u32 {
            let mut p = template.clone();
            p.pid = 20_000 + i;
            p.process = Arc::from(format!("filler{i:02}.exe"));
            p.counters = Default::default();
            t.procs.push(p);
        }
        let mut last = template.clone();
        last.pid = first_pid;
        last.process = Arc::from("zzz-last.exe");
        last.counters = Default::default();
        t.procs.push(last);
        let ftemplate = t.files[0].clone();
        let first_file_pid = t.files[0].pid;
        for i in 0..80u32 {
            let mut f = ftemplate.clone();
            f.pid = 30_000 + i;
            f.path = Arc::from(format!(r"C:\fill\file{i:02}.bin"));
            f.counters = Default::default();
            t.files.push(f);
        }
        let mut target = ftemplate.clone();
        target.pid = first_file_pid;
        target.path = Arc::from(r"C:\zzz\target.bin");
        target.process = Arc::from("zzz-last.exe");
        target.counters = Default::default();
        t.files.push(target);
        (
            ProcId {
                pid: first_pid,
                image: "zzz-last.exe".into(),
            },
            FileId {
                pid: first_file_pid,
                path: r"C:\zzz\target.bin".into(),
            },
        )
    };
    panel0(h).proc_sort = Sort {
        col: ProcCol::Image,
        desc: false,
    };
    panel0(h).file_sort = Sort {
        col: FileCol::File,
        desc: false,
    };
    h.run_steps(3);
    (proc_id, file_id)
}

#[test]
fn kill_a_scroll_to_a_row_finds_exactly_that_row_in_both_tables() {
    let mut h = disk0(Lang::En);
    let (proc_id, file_id) = long_tables(&mut h);
    assert_eq!(count_contains(&h, "target.bin"), 0, "out of view");
    assert_eq!(label_rects(&h, "zzz-last.exe").len(), 0, "out of view");
    panel0(&mut h).rows.scroll_to = Some(Selection::File(file_id));
    h.run_steps(4);
    assert!(
        count_contains(&h, "target.bin") >= 1,
        "the file table scrolled"
    );
    panel0(&mut h).rows.scroll_to = Some(Selection::Process(proc_id));
    h.run_steps(4);
    assert!(
        !label_rects(&h, "zzz-last.exe").is_empty(),
        "the process table scrolled"
    );
}

#[test]
fn kill_a_single_table_says_why_it_is_empty_only_when_it_is() {
    for pane in [Pane::Processes(0), Pane::Files(0)] {
        let mut h = demo(Lang::En, BIG, Preset::Tabs);
        h.state_mut().dock = DockState::new(vec![pane]);
        h.run_steps(4);
        let none = t(Lang::En, Text::NoRows);
        for text in [Text::StateBusyNoRows, Text::StateIdle, Text::StateStale] {
            assert_eq!(
                count_contains(&h, &stem(Lang::En, text)),
                0,
                "{pane:?} {text:?}"
            );
        }
        assert_eq!(count_contains(&h, none), 0, "{pane:?}: rows shown");
        panel0(&mut h).filter = "zzzzqqqq".into();
        h.run_steps(4);
        assert_eq!(
            count_contains(&h, none),
            1,
            "{pane:?}: no rows, one message"
        );
    }
}

#[test]
fn kill_the_keys_work_in_a_disk_window_when_no_popup_is_open() {
    let mut h = crowded(Lang::En, BIG, Crowded::Window);
    click_proc(&mut h, "build-worker-01.exe");
    let first = sel(&h, 0);
    assert!(first.is_some());
    press_key(&mut h, egui::Key::ArrowDown);
    h.run_steps(2);
    assert_ne!(sel(&h, 0), first, "Down moved the selection in the window");
}

#[test]
fn kill_the_restart_button_is_in_the_failure_notice_only_for_a_missing_right() {
    let admin = without_collector(Lang::En, BIG, EtwState::Failed("access is denied".into()));
    let other = without_collector(Lang::En, BIG, EtwState::Failed("boom".into()));
    let label = t(Lang::En, Text::RestartAdmin);
    assert!(count_label(&admin, label) > count_label(&other, label));
}

#[test]
fn kill_the_starting_layout_waits_for_the_disks() {
    let source = Arc::new(Source::fixed_state(EtwState::NeedsAdmin, Vec::new()));
    let app = App::with_source(
        source,
        true,
        Preset::SideBySide,
        Vec::new(),
        Lang::En,
        ProfileChoice::Auto,
    );
    let mut h = harness_for(app, BIG);
    h.run_steps(4);
    assert!(h.state().preset.is_some(), "no disks yet: the layout waits");
}

#[test]
fn kill_the_storage_table_opens_a_disk_in_its_own_window() {
    let mut h = demo(Lang::En, BIG, Preset::Tabs);
    h.state_mut().dock = DockState::new(vec![Pane::Storage]);
    h.run_steps(4);
    assert!(h.state().detached.is_empty());
    click_exact(&mut h, t(Lang::En, Text::OpenWindow));
    assert_eq!(h.state().detached.len(), 1);
}

// ---------------------------------------------------------------------------------------------
// row_ui.rs
// ---------------------------------------------------------------------------------------------

#[test]
fn kill_reveal_refuses_a_path_that_is_not_on_a_local_drive() {
    // nothing is started for these: the path is refused before explorer.exe is looked for
    assert!(row_ui::reveal_in_explorer("relative\\path.txt").is_err());
    assert!(row_ui::reveal_in_explorer(r"\\server\share\f.txt").is_err());
}

#[test]
fn kill_the_help_button_is_a_circle_of_eight_with_a_ring_of_ten_when_focused() {
    let mut h = disk0(Lang::En);
    let name = row_ui::help_text(Lang::En);
    let r = rect_named(&h, &name);
    let round = |h: &H| {
        circles(h)
            .into_iter()
            .filter(|(c, rad, _)| {
                (*c - r.center()).abs().max_elem() < 0.6 && (*rad - 8.0).abs() < 0.01
            })
            .count()
    };
    assert_eq!(round(&h), 1, "{r:?}");
    h.get_by_label(&name).focus();
    h.run_steps(3);
    let accent = crate::theme::Palette::of(h.ctx.style().visuals.dark_mode).accent;
    let ring = flat(&h).into_iter().any(|s| {
        matches!(s, egui::Shape::Rect(x)
        if x.stroke.color == accent
            && x.stroke.width == 2.0
            && (x.rect.min - r.shrink(1.0).min).abs().max_elem() < 0.6
            && x.corner_radius.nw == 10)
    });
    assert!(ring, "the focus ring has the radius of the circle");
}

#[test]
fn kill_the_menu_marks_the_entry_under_the_cursor_and_closes_only_on_a_press_outside() {
    let mut h = disk0(Lang::En);
    click_proc(&mut h, "chrome.exe");
    press_with(&mut h, egui::Key::F10, shift());
    h.run_steps(3);
    assert!(rows_of(&h, 0).menu.is_some(), "Shift+F10 opens the menu");
    for _ in 0..4 {
        press_key(&mut h, egui::Key::ArrowDown);
    }
    h.run_steps(2);
    // the entry with a shortcut that has the cursor is the selected one, nobody else is
    let copy_row = t(Lang::En, Text::CopyRow);
    let selected = |h: &H, label: &str| {
        h.query_all_by_label(label)
            .filter(|n| n.accesskit_node().role() != egui::accesskit::Role::Label)
            .any(|n| n.accesskit_node().toggled() == Some(egui::accesskit::Toggled::True))
    };
    let all: Vec<(String, Option<egui::accesskit::Toggled>)> = h
        .query_all_by_label_contains("Copy")
        .map(|n| {
            (
                format!("{:?}", n.accesskit_node().label()),
                n.accesskit_node().toggled(),
            )
        })
        .collect();
    assert!(
        selected(&h, copy_row),
        "Copy row has the cursor {:?} {all:?}",
        rows_of(&h, 0).menu.as_ref().map(|m| m.cursor)
    );
    // and it is the only one framed with the selection stroke
    let stroke = h.ctx.style().visuals.selection.stroke;
    let entry = rect_named(&h, copy_row);
    let framed: Vec<egui::Rect> = flat(&h)
        .into_iter()
        .filter_map(|s| match s {
            egui::Shape::Rect(x)
                if x.stroke.color == stroke.color && x.stroke.width == stroke.width =>
            {
                Some(x.rect)
            }
            _ => None,
        })
        .collect();
    assert_eq!(framed.len(), 1, "{framed:?}");
    assert!(framed[0].intersects(entry), "{framed:?} {entry:?}");
    // only that entry is framed: a filled box of an entry's height sits behind it and no other
    let boxes_at = |h: &H, e: egui::Rect| {
        flat(h)
            .into_iter()
            .filter(|s| {
                matches!(s, egui::Shape::Rect(x) if x.fill != egui::Color32::TRANSPARENT
                && x.rect.height() < 40.0
                && x.rect.contains(e.center()))
            })
            .count()
    };
    let other = rect_named(&h, &row_ui::hide_label(Lang::En, "chrome.exe"));
    assert!(
        boxes_at(&h, entry) >= 1,
        "the entry under the cursor is framed"
    );
    assert_eq!(boxes_at(&h, other), 0, "another entry is not");
    // the pointer resting outside the menu does not close it ...
    hover(&mut h, egui::pos2(5.0, 400.0));
    assert!(rows_of(&h, 0).menu.is_some(), "only a press closes it");
    // ... and a press on an entry chooses it instead of closing the menu first
    let hide = row_ui::hide_label(Lang::En, "chrome.exe");
    let at = rect_named(&h, &hide).center();
    left_click(&mut h, at);
    h.run_steps(2);
    assert_eq!(rows_of(&h, 0).hidden, ["chrome.exe"]);
}

#[test]
fn kill_ctrl_c_copies_the_selected_row_of_that_pid_and_name_and_takes_the_event() {
    let mut h = disk0(Lang::En);
    h.state_mut().paused = true;
    let (second, second_file) = {
        let t = h.state_mut().snap.tables.get_mut(&0).expect("disk 0");
        let mut a = t.procs[0].clone();
        a.pid = 7_001;
        a.process = Arc::from("same.exe");
        let mut b = a.clone();
        b.pid = 7_002;
        b.counters.read_bytes += 1_234_567;
        let mut c = a.clone();
        c.pid = 7_003;
        c.process = Arc::from("third.exe");
        // the same PID under another image, listed first: a file row names its own process
        let mut d = a.clone();
        d.pid = 7_002;
        d.process = Arc::from("zzz.exe");
        t.procs.insert(0, d);
        t.procs.insert(1, c);
        t.procs.insert(2, a);
        t.procs.insert(3, b.clone());
        // two files of one PID, and the same path read by two PIDs
        let ft = t.files[0].clone();
        let mut fa = ft.clone();
        fa.pid = 7_001;
        fa.path = Arc::from(r"C:\same\p.bin");
        fa.process = Arc::from("one.exe");
        let mut fc = ft.clone();
        fc.pid = 7_002;
        fc.path = Arc::from(r"C:\same\q.bin");
        fc.process = Arc::from("other.exe");
        let mut fb = ft.clone();
        fb.pid = 7_002;
        fb.path = Arc::from(r"C:\same\p.bin");
        fb.process = Arc::from("same.exe");
        fb.counters.read_bytes += 7_654_321;
        t.files.insert(0, fa);
        t.files.insert(1, fc);
        t.files.insert(2, fb.clone());
        (b, fb)
    };
    h.run_steps(3);
    panel0(&mut h).rows.sel = Some(Selection::Process(ProcId {
        pid: 7_002,
        image: "same.exe".into(),
    }));
    panel0(&mut h).rows.touched = 5;
    h.run_steps(2);
    for pressed in [true, false] {
        h.input_mut().events.push(egui::Event::Key {
            key: egui::Key::C,
            physical_key: Some(egui::Key::C),
            pressed,
            repeat: false,
            modifiers: ctrl(),
        });
    }
    h.input_mut().events.push(egui::Event::Copy);
    // one frame only: the events the handler took are gone from the input of that very frame
    h.step();
    let copied: Vec<String> = h
        .output()
        .platform_output
        .commands
        .iter()
        .filter_map(|c| match c {
            egui::OutputCommand::CopyText(s) => Some(s.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(copied, [crate::model::process_row_tsv(&second)]);
    assert!(
        !h.ctx.input(|i| i.events.iter().any(|e| matches!(
            e,
            egui::Event::Copy
                | egui::Event::Key {
                    key: egui::Key::C,
                    ..
                }
        ))),
        "the copy events are taken"
    );
    // a file row: the right one of the three
    panel0(&mut h).rows.sel = Some(Selection::File(FileId {
        pid: 7_002,
        path: r"C:\same\p.bin".into(),
    }));
    h.run_steps(2);
    for pressed in [true, false] {
        h.input_mut().events.push(egui::Event::Key {
            key: egui::Key::C,
            physical_key: Some(egui::Key::C),
            pressed,
            repeat: false,
            modifiers: ctrl(),
        });
    }
    let copied = copied_during(&mut h, 2);
    assert_eq!(copied, [crate::model::file_row_tsv(&second_file)]);
    // Ctrl+G on that file row goes to the process of THAT row
    press_with(&mut h, egui::Key::G, ctrl());
    h.run_steps(2);
    assert_eq!(
        sel(&h, 0),
        Some(Selection::Process(ProcId {
            pid: 7_002,
            image: "same.exe".into()
        }))
    );
    // the row is gone from the table: the process comes from any row of that PID
    panel0(&mut h).rows.sel = Some(Selection::File(FileId {
        pid: 7_002,
        path: r"C:\gone\x.bin".into(),
    }));
    h.run_steps(2);
    press_with(&mut h, egui::Key::G, ctrl());
    h.run_steps(2);
    assert_eq!(
        sel(&h, 0),
        Some(Selection::Process(ProcId {
            pid: 7_002,
            image: "zzz.exe".into()
        }))
    );
}

#[test]
fn kill_the_arrows_need_a_touched_panel_and_a_menu_request_lapses_after_six_passes() {
    let mut h = disk0(Lang::En);
    press_key(&mut h, egui::Key::ArrowDown);
    h.run_steps(2);
    assert!(sel(&h, 0).is_none(), "nothing was touched yet");
    // a request for the menu of a row that is never drawn lapses, not sooner, not later
    click_proc(&mut h, "chrome.exe");
    panel0(&mut h).filter = "zzzzqqqq".into();
    h.run_steps(3);
    press_with(&mut h, egui::Key::F10, shift());
    let asked = rows_of(&h, 0).open_menu;
    let p = asked.expect("the request is kept for a few passes");
    for _ in 0..14 {
        let before = h.ctx.cumulative_pass_nr();
        h.step();
        let now = h.ctx.cumulative_pass_nr();
        let alive = rows_of(&h, 0).open_menu.is_some();
        if now - 1 <= p + 6 {
            assert!(alive, "pass {now}, asked in {p}: lapsed too early");
        }
        if before > p + 6 {
            assert!(!alive, "pass {now}, asked in {p}: still there");
        }
    }
}

#[test]
fn kill_shift_f10_scrolls_only_for_a_row_that_is_not_among_the_shown_rows() {
    // "in view" here means "one of the rows the table is given": a selected row that is in the
    // table but scrolled away is not scrolled back to by Shift+F10 (it only is when the row is
    // not in the table at all, where there is nothing to scroll to)
    let mut h = disk0(Lang::En);
    let (proc_id, _) = long_tables(&mut h);
    panel0(&mut h).rows.scroll_to = Some(Selection::Process(proc_id.clone()));
    panel0(&mut h).rows.sel = Some(Selection::Process(proc_id));
    panel0(&mut h).rows.touched = 5;
    h.run_steps(4);
    assert!(
        !label_rects(&h, "zzz-last.exe").is_empty(),
        "scrolled to the row"
    );
    let any_row = label_rects(&h, "zzz-last.exe")[0];
    h.input_mut()
        .events
        .push(egui::Event::PointerMoved(any_row.center()));
    h.input_mut().events.push(egui::Event::MouseWheel {
        unit: egui::MouseWheelUnit::Point,
        delta: egui::vec2(0.0, 5_000.0),
        modifiers: egui::Modifiers::NONE,
    });
    h.run_steps(6);
    assert!(label_rects(&h, "zzz-last.exe").is_empty(), "scrolled away");
    press_with(&mut h, egui::Key::F10, shift());
    h.run_steps(6);
    assert!(
        label_rects(&h, "zzz-last.exe").is_empty(),
        "the table was not scrolled back"
    );
}

#[test]
fn kill_open_folder_says_why_it_is_disabled_for_a_path_explorer_must_not_get() {
    let mut h = disk0(Lang::En);
    h.state_mut().paused = true;
    {
        let t = h.state_mut().snap.tables.get_mut(&0).expect("disk 0");
        let mut f = t.files[0].clone();
        f.path = Arc::from(r"\\server\share\remote.bin");
        t.files.insert(0, f);
    }
    h.run_steps(3);
    let tip = t(Lang::En, Text::RowOpenNeedsDrive);
    let open = t(Lang::En, Text::RowOpenFolder);
    let at = file_label(&h, "remote.bin").left_center() + egui::vec2(8.0, 0.0);
    right_click(&mut h, at);
    let entry = rect_named(&h, open);
    hover(&mut h, entry.center());
    assert!(
        painted_texts(&h).iter().any(|x| x.contains(tip)),
        "the reason on a disabled entry"
    );
    // a local path gives no reason
    let mut h = disk0(Lang::En);
    let at = file_label(&h, "data_3").left_center() + egui::vec2(8.0, 0.0);
    right_click(&mut h, at);
    let entry = rect_named(&h, open);
    hover(&mut h, entry.center());
    assert!(!painted_texts(&h).iter().any(|x| x.contains(tip)));
}

// ---------------------------------------------------------------------------------------------
// alerts.rs
// ---------------------------------------------------------------------------------------------

#[test]
fn kill_the_window_is_narrow_below_the_sheets_limit_and_not_at_it() {
    let limit = crate::settings_ui::FULL_WIDTH_BELOW;
    let mut h = demo(Lang::En, BIG, Preset::Tabs);
    for (w, narrow) in [(limit - 1.0, true), (limit, false), (limit + 1.0, false)] {
        h.set_size(egui::vec2(w, 700.0));
        h.run_steps(2);
        assert_eq!(crate::alerts::is_narrow(&h.ctx), narrow, "{w}");
    }
}

#[test]
fn kill_the_overflow_button_has_three_dots_and_its_menu_fits_a_narrow_window() {
    let mut h = svchost_alerted(Lang::En, BIG, Preset::Tabs);
    let more = rect_named(&h, t(Lang::En, Text::MoreActions));
    let mut dots: Vec<f32> = circles(&h)
        .into_iter()
        .filter(|(c, r, _)| *r == 1.7 && (c.y - more.center().y).abs() < 0.6)
        .map(|(c, _, _)| c.x)
        .collect();
    dots.sort_by(f32::total_cmp);
    assert_eq!(dots.len(), 3, "{dots:?}");
    for (d, want) in dots.iter().zip([-5.0, 0.0, 5.0]) {
        assert!(
            (d - (more.center().x + want)).abs() < 0.6,
            "{dots:?} {more:?}"
        );
    }
    // the menu entry is never wider than the window less 32
    let ignore = crate::alerts::ignore_label(Lang::En, "svchost.exe");
    open_banner_menu(&mut h, Lang::En);
    let natural = rect_named(&h, &ignore).width();
    let w = (natural * 0.7 + 32.0).max(260.0);
    let mut h = svchost_alerted(Lang::En, (w, 700.0), Preset::Tabs);
    open_banner_menu(&mut h, Lang::En);
    let narrow = rect_named(&h, &ignore).width();
    assert!(
        narrow <= w - 32.0 + 1.0,
        "natural {natural}, window {w}: {narrow}"
    );
}

#[test]
fn kill_history_cards_say_how_many_files_only_when_they_group_several() {
    fresh_clock();
    let source = Arc::new(Source::demo(|c| Box::new(Grouped(Watchdog::new(c)))));
    let app = App::with_source(
        source,
        true,
        Preset::Tabs,
        Vec::new(),
        Lang::En,
        ProfileChoice::Auto,
    );
    let mut h = harness_for(app, BIG);
    h.run_steps(3);
    wait_for(&mut h, |a| a.code == "repeated_read");
    show_findings_expanded(&mut h, Lang::En);
    let dismiss = crate::alerts::dismiss_label(Lang::En, h.state().source.snooze_secs());
    for _ in 0..20 {
        let any = h
            .query_all_by_label_contains(&dismiss)
            .any(|n| n.accesskit_node().role() == egui::accesskit::Role::Button);
        if !any {
            break;
        }
        press_on_a_card(&mut h, Lang::En, &dismiss);
    }
    pass_time(&mut h, 10);
    h.run_steps(3);
    scroll_findings(&mut h, BIG, 100_000.0);
    let ended = h.state().history.ended().len();
    assert!(ended >= 2, "{ended} ended alerts");
    assert!(count_label(&h, "3 files") >= 1, "the grouped card says so");
    assert_eq!(count_label(&h, "1 files"), 0, "a single alert does not");
}

#[test]
fn kill_the_cache_line_of_an_alert_is_in_its_card() {
    let h = cache_badge(Lang::En, BIG);
    let line = h
        .state()
        .snap
        .alerts
        .iter()
        .filter_map(|a| crate::alerts::cache_text(Lang::En, a))
        .next()
        .expect("an alert with cache evidence");
    // the whole evidence sentence, which no badge or heading repeats
    let has = |h: &H| texts(h).iter().any(|(s, ..)| s.contains(line.as_str()));
    let mut found = has(&h);
    let mut h = h;
    for _ in 0..6 {
        if found {
            break;
        }
        scroll_findings(&mut h, BIG, 250.0);
        found = has(&h);
    }
    assert!(found, "{line:?}");
}

// ---------------------------------------------------------------------------------------------
// app.rs: pure helpers
// ---------------------------------------------------------------------------------------------

#[test]
fn kill_the_size_helpers_of_the_panels_give_their_numbers() {
    // the filter box: the room less 8, between 48 and 220
    assert_eq!(filter_width(100.0), 92.0);
    assert_eq!(filter_width(60.0), 52.0);
    assert_eq!(filter_width(30.0), 48.0);
    assert_eq!(filter_width(300.0), 220.0);
    // the storage table's starting widths
    assert_eq!(
        storage_widths(Lang::En),
        [72.0, 45.0, 72.0, 72.0, 52.0, 60.0, 76.0, 66.0, 62.0]
    );
    assert_eq!(
        storage_widths(Lang::Vi),
        [72.0, 45.0, 72.0, 72.0, 52.0, 60.0, 125.0, 66.0, 62.0]
    );
    for lang in [Lang::Zh, Lang::Ja] {
        assert_eq!(
            storage_widths(lang),
            [72.0, 45.0, 72.0, 72.0, 52.0, 60.0, 88.0, 66.0, 62.0]
        );
    }
    // a header with a unit line is taller
    assert_eq!(header_height(ByteUnits::Cell), HEADER_H);
    for u in [ByteUnits::Mb, ByteUnits::Column] {
        assert_eq!(header_height(u), HEADER_H * 1.7);
        for lang in Lang::ALL {
            assert_eq!(
                response_header(lang, u),
                format!("{}\nms", t(lang, Text::ColResponse))
            );
        }
    }
    for lang in Lang::ALL {
        assert_eq!(
            response_header(lang, ByteUnits::Cell),
            t(lang, Text::ColResponse)
        );
    }
    // where the header rows of a panel go
    assert!(HeaderPlace::of(199.9) == HeaderPlace::Sliver);
    assert!(HeaderPlace::of(200.0) == HeaderPlace::SecondRowInBody);
    assert!(HeaderPlace::of(299.9) == HeaderPlace::SecondRowInBody);
    assert!(HeaderPlace::of(300.0) == HeaderPlace::Above);
}

#[test]
fn kill_the_widest_label_is_the_longest_of_the_disks() {
    let h = demo(Lang::En, BIG, Preset::Tabs);
    let mut disks = h.state().snap.disks.clone();
    for (d, l) in disks.iter_mut().zip(["C:", "C: D: E:", "F: G:"]) {
        d.label = l.to_string();
    }
    disks.truncate(3);
    assert_eq!(widest_label(&disks), "C: D: E:");
    assert_eq!(widest_label(&[]), "");
}

// ---------------------------------------------------------------------------------------------
// app.rs: colours and cues
// ---------------------------------------------------------------------------------------------

#[test]
fn kill_read_and_write_values_have_their_own_colours_and_a_narrow_table_says_it_hides_columns() {
    let mut h = demo(Lang::En, BIG, Preset::Tabs);
    let dark = h.ctx.style().visuals.dark_mode;
    let pal = crate::theme::Palette::of(dark);
    // the summary line of the disk panel and the storage table
    show_disk(&mut h, 0);
    let d = h.state().snap.disks[0].clone();
    let (read, write) = (rate(d.read_bps), rate(d.write_bps));
    let all = texts(&h);
    assert!(
        all.iter().any(|(s, _, c, _)| *s == read && *c == pal.read),
        "{read:?}"
    );
    assert!(
        all.iter()
            .any(|(s, _, c, _)| *s == write && *c == pal.write),
        "{write:?}"
    );
    let strong = h.ctx.style().visuals.strong_text_color();
    let active = percent(d.active_percent);
    assert!(
        all.iter().any(|(s, _, c, _)| *s == active && *c == strong),
        "{active:?}"
    );
    h.state_mut().dock = DockState::new(vec![Pane::Storage]);
    h.run_steps(3);
    let all = texts(&h);
    for (value, color) in [(rate(d.read_bps), pal.read), (rate(d.write_bps), pal.write)] {
        assert!(
            all.iter().any(|(s, _, c, _)| *s == value && *c == color),
            "storage table: {value:?}"
        );
    }
    // the cue above a table that hides columns
    let cue = stem(Lang::En, Text::ColumnsHidden);
    let mut wide = demo(Lang::En, BIG, Preset::Tabs);
    wide.state_mut().dock = DockState::new(vec![Pane::Processes(0)]);
    wide.run_steps(3);
    assert!(
        !texts(&wide).iter().any(|(s, ..)| s.contains(&cue)),
        "full table: no cue"
    );
    let mut narrow = demo(Lang::En, NARROW, Preset::Tabs);
    narrow.state_mut().dock = DockState::new(vec![Pane::Processes(0)]);
    narrow.run_steps(3);
    let found = texts(&narrow)
        .into_iter()
        .find(|(s, ..)| s.contains(&cue))
        .expect("a cue in a narrow table");
    assert_eq!(found.2, pal.muted, "in the guidance colour");
}

#[test]
fn kill_the_open_window_icon_is_drawn_at_its_offsets() {
    let h = disk0(Lang::En);
    let r = rect_named(&h, t(Lang::En, Text::OpenWindow));
    let c = r.center();
    let near =
        |p: egui::Pos2, dx: f32, dy: f32| (p - (c + egui::vec2(dx, dy))).abs().max_elem() < 0.6;
    let shapes = flat(&h);
    let window = shapes.iter().any(|s| matches!(s, egui::Shape::Path(p) if p.points.len() == 5
        && near(p.points[0], -1.0, -4.0) && near(p.points[1], -6.0, -4.0) && near(p.points[2], -6.0, 6.0)
        && near(p.points[3], 4.0, 6.0) && near(p.points[4], 4.0, 1.0)));
    assert!(window, "the window outline");
    let head = shapes.iter().any(|s| matches!(s, egui::Shape::Path(p) if p.points.len() == 3
        && near(p.points[0], 1.5, -6.0) && near(p.points[1], 6.0, -6.0) && near(p.points[2], 6.0, -1.5)));
    assert!(head, "the arrow head");
    let shaft = shapes.iter().any(|s| {
        matches!(s, egui::Shape::LineSegment { points, .. }
        if near(points[0], -1.0, 1.0) && near(points[1], 6.0, -6.0))
    });
    assert!(shaft, "the arrow shaft");
}

#[test]
fn kill_a_section_heading_puts_its_arrow_and_title_where_the_row_says() {
    let h = disk0(Lang::En);
    let title = t(Lang::En, Text::ProcessesHeader);
    let r = first_rect_contains(&h, title).expect("the heading");
    let indent = h.ctx.style().spacing.indent;
    let (_, pos, _, size) = texts(&h)
        .into_iter()
        .find(|(s, ..)| s.starts_with(title))
        .expect("the title is painted");
    assert!((pos.x - (r.left() + indent)).abs() < 0.6, "{pos:?} {r:?}");
    assert!(
        (pos.y + size.y / 2.0 - r.center().y).abs() < 0.6,
        "{pos:?} {r:?}"
    );
    // the arrow: a triangle at the start of the row
    let arrow = flat(&h).into_iter().find_map(|s| match s {
        egui::Shape::Path(p)
            if p.points.len() == 3 && r.contains_rect(egui::Rect::from_points(&p.points)) =>
        {
            Some(egui::Rect::from_points(&p.points))
        }
        _ => None,
    });
    let arrow = arrow.expect("an arrow in the heading");
    assert!(
        (arrow.center().x - (r.left() + indent / 2.0)).abs() < 3.0,
        "{arrow:?} {r:?}"
    );
    assert!(
        (arrow.center().y - r.center().y).abs() < 3.0,
        "{arrow:?} {r:?}"
    );
}

// ---------------------------------------------------------------------------------------------
// app.rs: demo mode, saved choices, narrow window
// ---------------------------------------------------------------------------------------------

#[test]
fn kill_demo_mode_keeps_no_log_and_a_saved_log_switch_does_not_turn_one_on() {
    let h = demo(Lang::En, BIG, Preset::Tabs);
    assert!(!h.state().log_on, "no alert log in the demo");
    assert!(
        !h.state().keep.has_path(),
        "no findings log path in the demo"
    );
    // a settings file that asks for the log: there is none to switch on
    let dir = temp_dir("demo-log");
    let store = Store::in_dir(dir.clone());
    store
        .save(&Saved {
            log_on: Some(true),
            ..Saved::default()
        })
        .unwrap();
    fresh_clock();
    let app = App::new(
        true,
        Preset::Tabs,
        Vec::new(),
        Lang::En,
        ProfileChoice::Auto,
    )
    .with_settings(Some(store), crate::app::Given::default());
    let mut h = harness_for(app, BIG);
    h.run_steps(3);
    assert!(!h.state().log_on);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn kill_the_tips_switch_is_saved_as_shown_or_hidden() {
    let mut h = demo(Lang::En, BIG, Preset::Tabs);
    assert_eq!(h.state().saved().show_tips, Some(true));
    h.state_mut().hint_dismissed = true;
    assert_eq!(h.state().saved().show_tips, Some(false));
}

#[test]
fn kill_a_narrow_window_prioritises_a_group_once_and_leaves_a_dragged_splitter_alone() {
    let mut h = demo(Lang::En, NARROW, Preset::Tabs);
    h.run_steps(6);
    let pane = Pane::Findings;
    let before = share_of(&h.state().dock, pane);
    let wanted = if before > 0.5 { 0.3 } else { 0.7 };
    set_tab_share(&mut h.state_mut().dock, &pane, wanted);
    h.run_steps(8);
    assert!(
        (share_of(&h.state().dock, pane) - wanted).abs() < 0.01,
        "the program does not undo the user's drag every frame"
    );
}

#[test]
fn kill_a_pane_for_a_missing_disk_does_not_say_it_is_waiting_for_disks() {
    let mut h = demo(Lang::En, BIG, Preset::Tabs);
    h.state_mut().dock = DockState::new(vec![Pane::Processes(99)]);
    h.run_steps(4);
    assert!(!h.state().snap.disks.is_empty());
    assert_eq!(count_contains(&h, t(Lang::En, Text::Waiting)), 0);
}

// ---------------------------------------------------------------------------------------------
// probes (golden numbers)
// ---------------------------------------------------------------------------------------------

fn first_rect_contains(h: &H, part: &str) -> Option<egui::Rect> {
    h.query_all_by_label_contains(part)
        .filter(|n| n.accesskit_node().role() != egui::accesskit::Role::Label)
        .filter_map(|n| rect_of(&n))
        .next()
}

fn heading_signature(h: &H, lang: Lang) -> Vec<i32> {
    let ys: Vec<f32> = [
        first_rect_contains(h, t(lang, Text::ProcessesHeader)).map(|r| r.center().y),
        label_rects(h, t(lang, Text::Filter))
            .first()
            .map(|r| r.center().y),
        first_rect_contains(h, t(lang, Text::ActiveOnly)).map(|r| r.center().y),
        first_rect_contains(h, t(lang, Text::Cumulative)).map(|r| r.center().y),
    ]
    .into_iter()
    .map(|y| y.unwrap_or(-1.0))
    .collect();
    let mut sorted = ys.clone();
    sorted.sort_by(f32::total_cmp);
    sorted.dedup_by(|a, b| (*a - *b).abs() < 4.0);
    ys.iter()
        .map(|y| {
            sorted
                .iter()
                .position(|s| (s - y).abs() < 4.0)
                .unwrap_or(99) as i32
        })
        .collect()
}

#[test]
fn kill_the_disk_heading_moves_its_parts_into_rows_as_the_width_shrinks() {
    let mut h = demo(Lang::En, BIG, Preset::Tabs);
    show_disk(&mut h, 0);
    let mut last: Vec<i32> = Vec::new();
    let mut out = Vec::new();
    for w in (200..=800u32).step_by(2) {
        h.set_size(egui::vec2(w as f32, 700.0));
        h.run_steps(3);
        let s = heading_signature(&h, Lang::En);
        if s != last {
            out.push((w, s.clone()));
            last = s;
        }
    }
    assert_eq!(
        out,
        vec![
            (200, vec![0, 1, 2, 3]),
            (258, vec![0, 1, 2, 2]),
            (304, vec![0, 1, 1, 2]),
            (460, vec![0, 0, 1, 1]),
            (544, vec![0, 0, 0, 1]),
            (698, vec![0, 0, 0, 0]),
        ]
    );
    let golden: [(f32, [f32; 6]); 5] = [
        (800.0, [6.0, 254.84375, 549.125, 642.3125, 293.125, 535.125]),
        (640.0, [6.0, 254.84375, 546.8125, 6.0, 293.125, 532.8125]),
        (520.0, [6.0, 254.84375, 6.0, 99.1875, 293.125, 506.0]),
        (420.0, [6.0, 6.0, 300.28125, 6.0, 44.28125, 286.28125]),
        (330.0, [6.0, 6.0, 226.8125, 6.0, 44.28125, 212.8125]),
    ];
    for (w, want) in golden {
        h.set_size(egui::vec2(w, 700.0));
        h.run_steps(3);
        let xs: Vec<Option<f32>> = [
            first_rect_contains(&h, t(Lang::En, Text::ProcessesHeader)).map(|r| r.left()),
            label_rects(&h, t(Lang::En, Text::Filter))
                .first()
                .map(|r| r.left()),
            first_rect_contains(&h, t(Lang::En, Text::ActiveOnly)).map(|r| r.left()),
            first_rect_contains(&h, t(Lang::En, Text::Cumulative)).map(|r| r.left()),
            Some(rects_of_filter(&h).left()),
            Some(rects_of_filter(&h).right()),
        ]
        .into();
        for (got, want) in xs.iter().zip(want) {
            let got = got.unwrap_or(f32::NAN);
            assert!((got - want).abs() < 0.1, "at {w}: {xs:?} want {want}");
        }
    }
}

#[test]
fn kill_the_filter_row_wraps_the_help_below_the_box_at_the_narrow_width() {
    let mut h = demo(Lang::En, BIG, Preset::Tabs);
    h.state_mut().dock = DockState::new(vec![Pane::Processes(0)]);
    h.run_steps(3);
    let name = row_ui::help_text(Lang::En);
    let mut last = None;
    let mut out = Vec::new();
    for w in (240..=900u32).step_by(2) {
        h.set_size(egui::vec2(w as f32, 700.0));
        h.run_steps(3);
        let help = rect_named(&h, &name);
        let b = rects_of_filter(&h);
        let same = (help.center().y - b.center().y).abs() < 4.0;
        if last != Some(same) {
            out.push((w, same, b.width()));
            last = Some(same);
        }
    }
    assert_eq!(out.len(), 2, "{out:?}");
    assert_eq!((out[0].0, out[0].1), (240, false), "{out:?}");
    assert_eq!((out[1].0, out[1].1), (488, true), "{out:?}");
    assert!(
        (out[0].2 - 189.71875).abs() < 0.1 && (out[1].2 - 164.84375).abs() < 0.1,
        "{out:?}"
    );
}

#[test]
fn kill_the_row_bar_the_section_heights_the_header_cells_and_the_open_button() {
    // the bar of a selected row
    let mut h = disk0(Lang::En);
    click_proc(&mut h, "chrome.exe");
    let label = proc_label(&h, "chrome.exe");
    let img = rendered!(h).expect("render");
    let accent = crate::theme::Palette::of(h.ctx.style().visuals.dark_mode).accent;
    let y = label.center().y as u32;
    let xs: Vec<u32> = (0..=label.left() as u32)
        .filter(|x| near(img.get_pixel(*x, y).0, accent))
        .collect();
    assert_eq!(label.left(), 24.0);
    assert_eq!(
        (xs.first().copied(), xs.last().copied()),
        (Some(19), Some(22)),
        "bar pixels"
    );
    // heights of the sections
    assert_eq!(panel_shown(&h, 0), [90.0, 92.0, 92.0]);
    for size in [(1296.0f32, 500.0f32), (1296.0, 600.0), (1296.0, 700.0)] {
        h.set_size(egui::vec2(size.0, size.1));
        h.run_steps(4);
        assert_eq!(panel_shown(&h, 0), [90.0, 92.0, 92.0], "{size:?}");
    }
    let mut c = crowded(Lang::En, BIG, Crowded::Window);
    for size in [(1296.0f32, 500.0f32), (1296.0, 600.0), (1296.0, 839.0)] {
        c.set_size(egui::vec2(size.0, size.1));
        c.run_steps(4);
        let want = if size.1 > 800.0 {
            [90.0, 170.0, 371.0]
        } else {
            [90.0, 170.0, 140.0]
        };
        assert_eq!(panel_shown(&c, 0), want, "{size:?}");
    }
    // the header cells
    let h = disk0(Lang::En);
    let cells = [
        ("Read", 95.90625),
        ("Write", 211.875),
        ("Queue", 451.0625),
        ("Response", 543.625),
    ];
    for (l, x) in cells {
        let r = label_rects(&h, l)
            .first()
            .copied()
            .unwrap_or_else(|| panic!("no {l}"));
        assert!(
            (r.left() - x).abs() < 0.1 && (r.top() - 66.4375).abs() < 0.1,
            "{l}: {r:?}"
        );
    }
    assert!(
        label_rects(&h, "Active").is_empty(),
        "the Active cell is not a label"
    );
    // the open-window button of the storage table
    let mut s = demo(Lang::En, BIG, Preset::Tabs);
    s.state_mut().dock = DockState::new(vec![Pane::Storage]);
    let mut last = None;
    let mut out = Vec::new();
    for w in (400..=1300u32).step_by(2) {
        s.set_size(egui::vec2(w as f32, 700.0));
        s.run_steps(3);
        let full = count_label(&s, t(Lang::En, Text::OpenWindow)) > 0;
        if last != Some(full) {
            out.push((w, full));
            last = Some(full);
        }
    }
    // the table is as wide as its content, so the full label fits from about 800
    assert_eq!(out, vec![(400, false), (798, true)]);
}

#[test]
fn kill_the_menu_opens_beside_the_selected_row_and_the_table_shows_the_rows_that_fit() {
    // where the menu of a selected row opens
    let mut h = disk0(Lang::En);
    click_proc(&mut h, "chrome.exe");
    let label = proc_label(&h, "chrome.exe");
    press_with(&mut h, egui::Key::F10, shift());
    h.run_steps(3);
    let pos = rows_of(&h, 0).menu.as_ref().map(|m| m.pos);
    let pos = pos.expect("the menu is open");
    assert!(
        (pos.x - 48.0).abs() < 0.2 && (pos.y - 330.9).abs() < 0.2,
        "{pos:?} label {label:?}"
    );
    // visible rows of a crowded single table for each height
    let mut c = crowded(Lang::En, BIG, Crowded::Tabs);
    c.state_mut().dock = DockState::new(vec![Pane::Processes(0)]);
    let mut last = usize::MAX;
    let mut out = Vec::new();
    for hh in 300..=700u32 {
        c.set_size(egui::vec2(1296.0, hh as f32));
        c.run_steps(3);
        let n = c.query_all_by_label_contains("build-worker-").count();
        if n != last {
            out.push((hh, n));
            last = n;
        }
    }
    // every height at which one more row fits
    let want: Vec<(u32, usize)> = vec![
        (300, 9),
        (322, 10),
        (348, 11),
        (371, 12),
        (394, 13),
        (417, 14),
        (440, 15),
        (463, 16),
        (486, 17),
        (509, 18),
        (532, 19),
        (555, 20),
        (578, 21),
        (601, 22),
        (624, 23),
        (647, 24),
        (670, 25),
        (693, 26),
    ];
    assert_eq!(out, want);
}

// ---------------------------------------------------------------------------------------------
// app.rs: remembered choices, revealing the process table
// ---------------------------------------------------------------------------------------------

#[test]
fn kill_a_pinned_choice_keeps_the_file_value_until_the_user_changes_it() {
    let dir = temp_dir("kill-pins");
    let store = Store::in_dir(dir.clone());
    let fixed = ProfileChoice::Fixed(diskwatch_core::profile::Profile::Nvme);
    store
        .save(&Saved {
            lang: Some(Lang::Vi),
            preset: Some(Preset::Monitor),
            profile: Some(fixed),
            ..Saved::default()
        })
        .unwrap();
    fresh_clock();
    let given = crate::app::Given {
        lang: true,
        profile: true,
        preset: true,
    };
    let app = App::new(
        true,
        Preset::Tabs,
        Vec::new(),
        Lang::Ja,
        ProfileChoice::Auto,
    )
    .with_settings(Some(store), given);
    let mut h = harness_for(app, BIG);
    h.run_steps(4);
    let s = h.state().saved();
    assert_eq!(
        s.lang,
        Some(Lang::Vi),
        "the flag does not overwrite the file"
    );
    assert_eq!(s.preset, Some(Preset::Monitor));
    assert_eq!(s.profile, Some(fixed));
    assert_eq!(s.show_tips, Some(true));
    // once a choice differs from what the flag gave, that choice is what is kept
    h.state_mut().lang = Lang::Zh;
    h.state_mut().current_preset = Preset::SideBySide;
    let other = ProfileChoice::Fixed(diskwatch_core::profile::Profile::Standard);
    h.state_mut().profile.choice = other;
    h.state_mut().hint_dismissed = true;
    let s = h.state().saved();
    assert_eq!(s.lang, Some(Lang::Zh));
    assert_eq!(s.preset, Some(Preset::SideBySide));
    assert_eq!(s.profile, Some(other));
    assert_eq!(
        s.show_tips,
        Some(false),
        "a dismissed hint is not shown again"
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn kill_a_request_to_reveal_the_processes_opens_their_tab_unless_the_disk_shows_them() {
    let mut h = demo(Lang::En, BIG, Preset::Tabs);
    h.state_mut().dock = DockState::new(vec![Pane::Storage]);
    h.run_steps(3);
    assert!(h.state().dock.find_tab(&Pane::Processes(0)).is_none());
    panel0(&mut h).rows.reveal_procs = true;
    h.run_steps(3);
    assert!(
        h.state().dock.find_tab(&Pane::Processes(0)).is_some(),
        "the tab is added"
    );
    assert!(!panel0(&mut h).rows.reveal_procs, "the request is taken");
    // the disk's own panel already shows them: nothing is added
    h.state_mut().dock = DockState::new(vec![Pane::Storage, Pane::Disk(0)]);
    h.run_steps(3);
    panel0(&mut h).rows.reveal_procs = true;
    h.run_steps(3);
    assert!(h.state().dock.find_tab(&Pane::Processes(0)).is_none());
    assert!(!panel0(&mut h).rows.reveal_procs);
    // a disk in a window of its own shows its tables there
    h.state_mut().dock = DockState::new(vec![Pane::Storage]);
    h.state_mut().detached.push(0);
    h.run_steps(3);
    panel0(&mut h).rows.reveal_procs = true;
    h.run_steps(3);
    assert!(h.state().dock.find_tab(&Pane::Processes(0)).is_none());
}

/// The centre of the "+" of the tab bar: a vertical and a horizontal stroke of 12 points.
fn plus_center(h: &H) -> egui::Pos2 {
    let segs: Vec<[egui::Pos2; 2]> = flat(h)
        .into_iter()
        .filter_map(|s| match s {
            egui::Shape::LineSegment { points, .. } => Some(points),
            _ => None,
        })
        .collect();
    let vertical = |p: &[egui::Pos2; 2]| {
        (p[0].x - p[1].x).abs() < 0.1 && ((p[0].y - p[1].y).abs() - 12.0).abs() < 0.1
    };
    let horizontal = |p: &[egui::Pos2; 2]| {
        (p[0].y - p[1].y).abs() < 0.1 && ((p[0].x - p[1].x).abs() - 12.0).abs() < 0.1
    };
    let mid = |p: &[egui::Pos2; 2]| egui::pos2((p[0].x + p[1].x) / 2.0, (p[0].y + p[1].y) / 2.0);
    for v in segs.iter().filter(|p| vertical(p)) {
        if segs
            .iter()
            .any(|q| horizontal(q) && (mid(q) - mid(v)).length() < 0.2)
        {
            return mid(v);
        }
    }
    panic!("no plus in the tab bar");
}

#[test]
fn kill_the_plus_of_the_tab_bar_opens_the_add_menu_whose_entries_add_the_panes() {
    let mut h = demo(Lang::En, BIG, Preset::Tabs);
    h.run_steps(5);
    let count = |h: &H, p: Pane| {
        h.state()
            .dock
            .iter_all_tabs()
            .filter(|(_, x)| **x == p)
            .count()
    };
    let at = plus_center(&h);
    assert_eq!(count(&h, Pane::Storage), 1);
    left_click(&mut h, at);
    h.run_steps(3);
    let title = t(Lang::En, Text::AddPanel);
    assert!(
        texts(&h).iter().any(|(s, ..)| s == title),
        "the menu has its title"
    );
    let button = |h: &H, label: &str| {
        h.query_all_by_label(label)
            .find(|n| n.accesskit_node().role() == egui::accesskit::Role::Button)
            .and_then(|n| rect_of(&n))
            .unwrap_or_else(|| panic!("no button {label:?}"))
    };
    // Storage may be opened a second time, a panel that keeps its state under one id may not
    let storage = button(&h, t(Lang::En, Text::PaneStorage));
    left_click(&mut h, storage.center());
    h.run_steps(3);
    assert_eq!(count(&h, Pane::Storage), 2, "a second Storage tab");
    left_click(&mut h, at);
    h.run_steps(3);
    let findings = button(&h, t(Lang::En, Text::PaneFindings));
    left_click(&mut h, findings.center());
    h.run_steps(3);
    assert_eq!(count(&h, Pane::Findings), 1, "Findings is only there once");
}

#[test]
fn kill_the_toolbar_has_separators_between_its_groups_and_follows_the_language() {
    let mut h = demo(Lang::En, BIG, Preset::Tabs);
    let color = h.ctx.style().visuals.widgets.noninteractive.bg_stroke.color;
    let seps = |h: &H| {
        flat(h)
            .iter()
            .filter(|s| {
                matches!(s, egui::Shape::LineSegment { points, stroke }
                if stroke.color == color && stroke.width == 1.0
                    && (points[0].x - points[1].x).abs() < 0.1
                    && points[0].y < 120.0
                    && (points[1].y - points[0].y).abs() > 15.0)
            })
            .count()
    };
    let mut got = Vec::new();
    for w in [1296.0f32, 900.0, 500.0] {
        h.set_size(egui::vec2(w, 700.0));
        h.run_steps(6);
        got.push(seps(&h));
    }
    assert_eq!(got, [5, 4, 3], "one fewer than the groups for each row");
    // the widths measured for the plan of rows follow a change of the language
    h.set_size(egui::vec2(BIG.0, BIG.1));
    h.run_steps(6);
    let key = egui::Id::new("toolbar-group-widths");
    let stored = |h: &H| {
        h.ctx
            .data(|d| d.get_temp::<Vec<f32>>(key))
            .unwrap_or_default()
    };
    let en = stored(&h);
    assert_eq!(en.len(), 6);
    h.state_mut().lang = Lang::Vi;
    h.run_steps(6);
    let vi = stored(&h);
    assert!(
        vi.iter().zip(&en).any(|(a, b)| (a - b).abs() > 0.5),
        "{en:?} / {vi:?}"
    );
    h.state_mut().lang = Lang::En;
    h.run_steps(6);
    for (a, b) in stored(&h).iter().zip(&en) {
        assert!((a - b).abs() < 0.01);
    }
    // and when every kept width is off at once, the measured ones replace them
    h.ctx.data_mut(|d| d.insert_temp(key, vec![500.0f32; 6]));
    h.run_steps(3);
    assert!(
        stored(&h).iter().all(|w| (w - 500.0).abs() > 1.0),
        "{:?}",
        stored(&h)
    );
}

static ELEVATIONS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Stands in for the real launcher: counts the requests and never raises a UAC prompt.
fn counting_elevate(_disk_io: bool, _lang: Lang) -> crate::elevate::Relaunch {
    ELEVATIONS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    crate::elevate::Relaunch::Cancelled
}

fn failed_collector(error: &str) -> H {
    let disks = vec![disk_sample(0, &["C:"], 6.0e6, 2.0e6)];
    fresh_clock();
    let source = Arc::new(Source::fixed_state(EtwState::Failed(error.into()), disks));
    let mut app = App::with_source(
        source,
        true,
        Preset::Tabs,
        Vec::new(),
        Lang::En,
        ProfileChoice::Auto,
    );
    app.elevate = counting_elevate;
    let mut h = harness_for(app, BIG);
    h.run_steps(4);
    h
}

#[test]
fn kill_a_failed_collector_offers_the_restart_only_for_a_rights_problem_and_never_on_its_own() {
    use std::sync::atomic::Ordering;
    ELEVATIONS.store(0, Ordering::SeqCst);
    let label = t(Lang::En, Text::RestartAdmin);
    let h = failed_collector("The session failed with code 0x8000FFFF");
    assert_eq!(
        count_label(&h, label),
        0,
        "not a rights problem: no restart button"
    );
    drop(h);
    let mut h = failed_collector("Access is denied. (os error 5)");
    assert!(
        count_label(&h, label) >= 1,
        "a rights problem offers the restart"
    );
    h.run_steps(4);
    assert_eq!(
        ELEVATIONS.load(Ordering::SeqCst),
        0,
        "nothing restarts without a press"
    );
    click_exact(&mut h, label);
    h.run_steps(3);
    assert_eq!(
        ELEVATIONS.load(Ordering::SeqCst),
        1,
        "the press asks for it once"
    );
}

#[test]
fn kill_the_gear_opens_and_closes_the_settings() {
    let mut h = demo(Lang::En, BIG, Preset::Tabs);
    let gear = t(Lang::En, Text::SettingsTitle);
    assert!(!h.state().settings_open);
    click_exact(&mut h, gear);
    h.run_steps(3);
    assert!(h.state().settings_open, "the first press opens the sheet");
    click_exact(&mut h, gear);
    h.run_steps(3);
    assert!(!h.state().settings_open, "the second press closes it");
}

#[test]
fn kill_the_storage_headers_explain_queue_response_and_active_and_the_rows_keep_their_height() {
    for lang in Lang::ALL {
        let mut h = demo(lang, BIG, Preset::Tabs);
        h.state_mut().dock = DockState::new(vec![Pane::Storage]);
        h.run_steps(4);
        for (col, tip) in [
            (Text::ColQueue, Text::TipQueue),
            (Text::ColResponse, Text::TipResponse),
            (Text::ColActive, Text::TipActive),
        ] {
            let at = h
                .query_all_by_label(t(lang, col))
                .find_map(|n| rect_of(&n))
                .unwrap_or_else(|| panic!("{lang:?}: no header {col:?}"))
                .center();
            hover(&mut h, at);
            h.run_steps(30);
            let shown = painted_texts(&h).iter().any(|x| x.contains(t(lang, tip)));
            assert!(shown, "{lang:?} {col:?}");
            hover(&mut h, egui::pos2(900.0, 700.0));
        }
    }
    let h = {
        let mut h = demo(Lang::En, BIG, Preset::Tabs);
        h.state_mut().dock = DockState::new(vec![Pane::Storage]);
        h.run_steps(4);
        h
    };
    let ys: Vec<f32> = h
        .state()
        .snap
        .disks
        .iter()
        .map(|d| {
            let title = disk_title(Lang::En, d.disk, "");
            texts(&h)
                .into_iter()
                .find(|(s, ..)| s.starts_with(&title))
                .unwrap_or_else(|| panic!("no row {title}"))
                .1
                .y
        })
        .collect();
    // a row is ROW_H + 2 tall and the table puts 3 between rows
    assert!((ys[1] - ys[0] - 25.0).abs() < 0.1, "{ys:?}");
}

#[test]
fn kill_the_x_of_the_filter_box_clears_it_and_marks_the_box_as_touched_at_once() {
    let mut h = demo(Lang::En, BIG, Preset::Tabs);
    h.state_mut().dock = DockState::new(vec![Pane::Processes(0)]);
    h.run_steps(3);
    panel0(&mut h).filter = "chrome".into();
    h.run_steps(3);
    assert_eq!(panel0(&mut h).filter_touched, 0);
    let x = rect_named(&h, "\u{d7}");
    h.input_mut()
        .events
        .push(egui::Event::PointerMoved(x.center()));
    h.step();
    h.input_mut().events.push(button_event(x.center(), true));
    h.step();
    h.input_mut().events.push(button_event(x.center(), false));
    h.step();
    assert!(panel0(&mut h).filter.is_empty(), "the press clears the box");
    assert!(
        panel0(&mut h).filter_touched > 0,
        "in the very frame of the press"
    );
}

#[test]
fn kill_reset_totals_starts_the_cumulative_count_again_in_both_places_it_is_offered() {
    for single in [true, false] {
        let mut h = demo(Lang::En, BIG, Preset::Tabs);
        if single {
            h.state_mut().dock = DockState::new(vec![Pane::Processes(0)]);
        } else {
            h.state_mut().dock = DockState::new(vec![Pane::Disk(0)]);
        }
        panel0(&mut h).view.cumulative = true;
        h.run_steps(4);
        pass_time(&mut h, 30);
        let secs = |h: &H| h.state().snap.tables[&0].totals.as_ref().map(|t| t.secs);
        let before = secs(&h).expect("totals are kept");
        assert!(before >= 20, "{single}: {before}");
        click_exact(&mut h, t(Lang::En, Text::ResetTotals));
        h.run_steps(4);
        let after = secs(&h).expect("totals are kept");
        assert!(
            after < 10,
            "{single}: the count started again ({before} -> {after})"
        );
    }
}

#[test]
fn kill_a_filter_typed_in_a_frame_changes_the_tables_of_that_same_frame() {
    let mut h = disk0(Lang::En);
    h.state_mut().paused = true;
    h.run_steps(3);
    assert!(painted_texts(&h).iter().any(|s| s.contains("chrome.exe")));
    press_with(&mut h, egui::Key::F, ctrl());
    h.run_steps(3);
    h.input_mut()
        .events
        .push(egui::Event::Text("zzzzqq".into()));
    h.step();
    assert_eq!(panel0(&mut h).filter, "zzzzqq");
    assert!(
        !painted_texts(&h).iter().any(|s| s.contains("chrome.exe")),
        "the rows of that frame already follow the new filter"
    );
}

#[test]
fn kill_one_message_says_both_tables_are_empty_and_a_lone_empty_table_says_it_itself() {
    let mut h = disk0(Lang::En);
    h.state_mut().paused = true;
    h.run_steps(3);
    let before = painted_texts(&h);
    let chrome_y = proc_label(&h, "chrome.exe").top();
    let long_new = |h: &H, before: &[String]| -> Vec<(String, egui::Pos2)> {
        texts(h)
            .into_iter()
            .filter(|(s, ..)| s.chars().count() > 20 && !before.contains(s))
            .map(|(s, p, ..)| (s, p))
            .collect()
    };
    // only the file table is empty: it says so itself, under the process table
    h.state_mut().snap.tables.get_mut(&0).unwrap().files.clear();
    h.run_steps(3);
    let msgs = long_new(&h, &before);
    assert!(!msgs.is_empty(), "the empty file table says so");
    assert!(
        msgs.iter().all(|(_, p)| p.y > chrome_y),
        "{msgs:?} / {chrome_y}"
    );
    // both are empty: one message for the panel, once
    h.state_mut().snap.tables.get_mut(&0).unwrap().procs.clear();
    h.run_steps(3);
    let both = long_new(&h, &before);
    assert!(!both.is_empty());
    let (first, _) = &both[0];
    assert_eq!(
        both.iter().filter(|(s, _)| s == first).count(),
        1,
        "{both:?}"
    );
}

fn narrow_heading_widths(lang: Lang) -> Vec<(u32, i32)> {
    let mut h = demo(lang, BIG, Preset::Tabs);
    show_disk(&mut h, 0);
    let mut out = Vec::new();
    for w in (60..=330u32).step_by(10) {
        h.set_size(egui::vec2(w as f32, 700.0));
        h.run_steps(3);
        let width = first_rect_contains(&h, t(lang, Text::ProcessesHeader))
            .map_or(-1, |r| r.width().round() as i32);
        out.push((w, width));
    }
    out
}

#[test]
fn kill_a_sliver_keeps_the_heading_at_its_wrap_width_and_a_wider_panel_gives_it_the_text() {
    let want: Vec<(u32, i32)> = (60..=220u32)
        .step_by(10)
        .map(|w| (w, 128))
        .chain([(230, 171)])
        .chain((240..=330u32).step_by(10).map(|w| (w, 186)))
        .collect();
    assert_eq!(narrow_heading_widths(Lang::En), want);
}

#[test]
fn kill_scrolling_to_a_row_finds_the_row_by_pid_and_name_not_by_one_of_them() {
    let mut h = disk0(Lang::En);
    h.state_mut().paused = true;
    {
        let t = h.state_mut().snap.tables.get_mut(&0).expect("disk 0");
        let p0 = t.procs[0].clone();
        t.procs = (0..80u32)
            .map(|i| {
                let mut r = p0.clone();
                r.pid = 9_000 + i;
                r.process = Arc::from("same.exe");
                r.counters.read_bytes = 10_000_000 - u64::from(i) * 1_000;
                r
            })
            .collect();
        let f0 = t.files[0].clone();
        t.files = (0..80u32)
            .map(|i| {
                let mut r = f0.clone();
                r.pid = 9_000;
                r.process = Arc::from("same.exe");
                r.path = Arc::from(format!(r"C:\same\f{i:02}.bin"));
                r.counters.read_bytes = 10_000_000 - u64::from(i) * 1_000;
                r
            })
            .collect();
    }
    h.run_steps(4);
    assert!(
        painted_texts(&h).iter().any(|s| s == "9000"),
        "the first row is in view"
    );
    panel0(&mut h).rows.scroll_to = Some(Selection::Process(ProcId {
        pid: 9_055,
        image: "same.exe".into(),
    }));
    h.run_steps(4);
    assert!(
        painted_texts(&h).iter().any(|s| s == "9055"),
        "the table scrolled to that PID"
    );
    panel0(&mut h).rows.scroll_to = Some(Selection::File(FileId {
        pid: 9_000,
        path: r"C:\same\f55.bin".into(),
    }));
    h.run_steps(4);
    assert!(
        painted_texts(&h).iter().any(|s| s.contains("f55.bin")),
        "and to that file"
    );
}

#[test]
fn kill_ignore_chosen_in_a_disk_window_reaches_the_watchdog() {
    let mut h = crowded(Lang::En, BIG, Crowded::Window);
    let image = "build-worker-01.exe";
    assert!(h.state().source.ignored_processes().is_empty());
    assert!(h.state().undo.is_none());
    click_proc(&mut h, image);
    press_with(&mut h, egui::Key::F10, shift());
    h.run_steps(2);
    let at = rect_named(&h, &crate::alerts::ignore_label(Lang::En, image)).center();
    left_click(&mut h, at);
    h.run_steps(2);
    assert_eq!(h.state().source.ignored_processes(), [image]);
    assert!(
        h.state().undo.is_some(),
        "the window action offers Undo too"
    );
}
