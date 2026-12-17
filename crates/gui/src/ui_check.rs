//! Headless UI checks (D53). The real `App` runs inside `egui_kittest`: frames are produced by an
//! `egui::Context` fed with SYNTHETIC input events (AccessKit actions), and pictures are rendered
//! by a software wgpu adapter to an image in memory. No window is ever shown and the real mouse,
//! keyboard, foreground window and screen are never used.
//!
//! * `cargo test -p diskwatch-gui ui_check` runs the E2E checks (fast, no pictures).
//! * `DW_SHOTS_DIR=<dir> cargo test -p diskwatch-gui ui_check::shots -- --ignored` also writes
//!   the screenshots (PNG) of every scene, in every language and size, into `<dir>`
//!   (`DW_SHOTS_FILTER=<text>` keeps only the files whose name contains the text).
//!
//! The demo source runs on an injected clock (`crate::clock::advance`), so "the alert is two
//! minutes old" costs milliseconds. Nothing here starts ETW, PDH or any thread.

use super::*;
use crate::alert_ux::UndoKind;
use crate::graph_zoom::Span;
use crate::row_ui;
use crate::source::AlertEngine;
use crate::volume_tabs::panel_ids;
use diskwatch_core::cache::{CacheClass, CacheEvidence};
use diskwatch_core::watch::{AlertParams, FileFacts, ProcessLabeler, Watchdog};
use egui_kittest::kittest::{NodeT, Queryable};
use egui_kittest::Harness;

type H = Harness<'static, App>;

const BIG: (f32, f32) = (1296.0, 839.0);
const MID: (f32, f32) = (950.0, 670.0);
const SMALL: (f32, f32) = (760.0, 700.0);
/// The narrow width of the "-narrow-520" scenes.
const NARROW: (f32, f32) = (520.0, 670.0);

// ---------------------------------------------------------------------------------------------
// building blocks
// ---------------------------------------------------------------------------------------------

/// The wgpu instance, adapter, device and queue of this test thread, borrowed from a small pool.
/// Every harness gets its own fresh `RenderState` (renderer and textures) on top of them.
///
/// Why not one device for the whole process: on the software Direct3D 12 adapter of Windows 10,
/// building a harness on a device blanks the pictures of every other harness already built on it
/// (they stay fully transparent for good), so tests running in parallel failed at random. Why
/// not one device per harness: a device of the software adapter costs memory, and about 150 of
/// them (or 24 test threads with an unbounded pool) ran it out. So a thread keeps one device
/// until it ends, at most `MAX_DEVICES` exist, and a thread that finds none free waits.
///
/// The instance has Direct3D 12 only (WARP is always there). Every harness enumerates the
/// adapters of the instance, and the OpenGL backend takes a per-instance lock there that panics
/// after 1 s ("Could not lock adapter context") when many test threads wait for it.
fn shared_wgpu() -> eframe::egui_wgpu::WgpuSetup {
    use eframe::egui_wgpu::WgpuSetupExisting;
    use std::sync::{Condvar, Mutex, PoisonError};

    const MAX_DEVICES: usize = 8;
    struct Pool {
        idle: Vec<WgpuSetupExisting>,
        made: usize,
    }
    static POOL: Mutex<Pool> = Mutex::new(Pool {
        idle: Vec::new(),
        made: 0,
    });
    static FREED: Condvar = Condvar::new();

    struct Lease(WgpuSetupExisting);
    impl Drop for Lease {
        fn drop(&mut self) {
            // the pool keeps a handle, so nothing of wgpu is torn down while the thread exits
            let mut pool = POOL.lock().unwrap_or_else(PoisonError::into_inner);
            pool.idle.push(self.0.clone());
            FREED.notify_one();
        }
    }
    thread_local! {
        static LEASE: std::cell::OnceCell<Lease> = const { std::cell::OnceCell::new() };
    }
    LEASE.with(|lease| {
        lease
            .get_or_init(|| {
                let mut pool = POOL.lock().unwrap_or_else(PoisonError::into_inner);
                loop {
                    if let Some(setup) = pool.idle.pop() {
                        return Lease(setup);
                    }
                    if pool.made < MAX_DEVICES {
                        // the lock is held while creating: one adapter search at a time. The
                        // count follows the device, so a failed creation leaves no slot lost.
                        let setup = new_wgpu();
                        pool.made += 1;
                        return Lease(setup);
                    }
                    pool = FREED.wait(pool).unwrap_or_else(PoisonError::into_inner);
                }
            })
            .0
            .clone()
            .into()
    })
}

/// A new device on the Direct3D 12 adapter `egui_kittest` prefers (the software one when there
/// is one).
fn new_wgpu() -> eframe::egui_wgpu::WgpuSetupExisting {
    use eframe::egui_wgpu::{wgpu, WgpuSetup, WgpuSetupExisting};
    let mut setup = egui_kittest::wgpu::default_wgpu_setup();
    let WgpuSetup::CreateNew(new) = &mut setup else {
        unreachable!("the default test setup creates its own instance")
    };
    new.instance_descriptor.backends = wgpu::Backends::DX12;
    let instance = wgpu::Instance::new(&new.instance_descriptor);
    let first = egui_kittest::wgpu::create_render_state(setup);
    WgpuSetupExisting {
        instance,
        adapter: first.adapter.clone(),
        device: first.device.clone(),
        queue: first.queue.clone(),
    }
}

/// `h.render()`, but a picture with nothing painted at all is an error: checks that look for
/// the absence of a colour would otherwise pass on a blank picture.
macro_rules! rendered {
    ($h:expr) => {{
        let img = $h.render();
        if let Ok(i) = &img {
            assert!(
                i.pixels().any(|p| p.0[3] != 0),
                "the picture is fully transparent: a device shared with another harness?"
            );
        }
        img
    }};
}

/// A small harness that paints everything red, one frame in.
fn red_harness() -> Harness<'static> {
    let mut h = Harness::builder()
        .with_size(egui::vec2(64.0, 64.0))
        .wgpu_setup(shared_wgpu())
        .build_ui(|ui| {
            ui.painter()
                .rect_filled(ui.ctx().screen_rect(), 0.0, egui::Color32::RED);
        });
    h.step();
    h
}

/// What tests running in parallel do to each other: another one builds a harness between this
/// one's frame and its picture.
#[test]
fn a_harness_built_on_another_thread_does_not_blank_this_ones_picture() {
    let mut mine = red_harness();
    std::thread::spawn(|| drop(red_harness()))
        .join()
        .expect("the other thread");
    let img = rendered!(mine).expect("render");
    assert_eq!(img.get_pixel(32, 32).0, [255, 0, 0, 255]);
}

/// Many threads at once need more harnesses than there are devices: they wait for a free one
/// instead of creating more, and none of them gets a blank picture.
#[test]
fn more_threads_than_devices_wait_their_turn() {
    let threads: Vec<_> = (0..20)
        .map(|_| {
            std::thread::spawn(|| {
                let mut h = red_harness();
                let img = rendered!(h).expect("render");
                assert_eq!(img.get_pixel(32, 32).0, [255, 0, 0, 255]);
            })
        })
        .collect();
    for t in threads {
        t.join().expect("a thread");
    }
}

#[test]
fn the_test_renderer_never_loads_opengl() {
    use eframe::egui_wgpu::{wgpu, WgpuSetup};
    let WgpuSetup::Existing(s) = shared_wgpu() else {
        panic!("the shared setup")
    };
    assert_eq!(s.instance.enumerate_adapters(wgpu::Backends::GL).len(), 0);
    assert_eq!(s.adapter.get_info().backend, wgpu::Backend::Dx12);
}

fn harness_for(app: App, (w, h): (f32, f32)) -> H {
    Harness::builder()
        .with_size(egui::vec2(w, h))
        .wgpu_setup(shared_wgpu())
        .build_eframe(move |cc| {
            // as `main` does
            install_fonts(&cc.egui_ctx);
            app.preload_fonts(&cc.egui_ctx);
            app
        })
}

/// How the language selector names `lang` right now (D108).
fn picker_name(h: &H, lang: Lang) -> &'static str {
    lang.picker_name(crate::fonts::cjk_loaded(&h.ctx))
}

/// The test clock back at its fixed epoch: every scene starts at the same instant, whatever
/// ran before it on this thread.
fn fresh_clock() {
    crate::clock::reset();
}

fn demo_app(lang: Lang, preset: Preset) -> App {
    fresh_clock();
    App::new(true, preset, Vec::new(), lang, ProfileChoice::Auto)
}

/// The demo app, a few frames in.
fn demo(lang: Lang, size: (f32, f32), preset: Preset) -> H {
    let mut h = harness_for(demo_app(lang, preset), size);
    h.run_steps(3);
    h
}

#[test]
fn the_tables_show_a_dash_for_the_pid_of_an_unknown_process() {
    let mut h = demo(Lang::En, (1296.0, 839.0), Preset::Tabs);
    h.state_mut().paused = true;
    {
        let t = h.state_mut().snap.tables.get_mut(&0).expect("disk 0");
        for r in &mut t.procs {
            r.pid = diskwatch_core::NO_PID;
        }
        for r in &mut t.files {
            r.pid = diskwatch_core::NO_PID;
        }
    }
    h.run_steps(3);
    assert_eq!(h.query_all_by_label_contains("4294967295").count(), 0);
    assert!(h.query_all_by_label("-").count() >= 2);
}

/// Move the injected clock forward by `secs`, one frame per 5 s so the watchdog sees every step.
fn pass_time(h: &mut H, secs: u64) {
    for _ in 0..secs.div_ceil(5).max(1) {
        crate::clock::advance(5_000);
        h.step();
    }
}

/// Let the demo run on until the watchdog raised an alert for which `wanted` is true (bounded:
/// fails instead of hanging).
fn wait_for(h: &mut H, wanted: impl Fn(&Alert) -> bool) {
    for _ in 0..60 {
        if h.state().snap.alerts.iter().any(&wanted) {
            h.run_steps(2);
            return;
        }
        pass_time(h, 10);
    }
    panic!("the demo watchdog raised no such alert within 10 simulated minutes");
}

/// Let the demo run on until the watchdog raised its alerts.
fn wait_for_alerts(h: &mut H) {
    wait_for(h, |_| true);
}

/// Scroll the Findings pane down by `points` with a synthetic wheel event over it.
fn scroll_findings(h: &mut H, (w, hgt): (f32, f32), points: f32) {
    let input = h.input_mut();
    input
        .events
        .push(egui::Event::PointerMoved(egui::pos2(w * 0.5, hgt * 0.35)));
    input.events.push(egui::Event::MouseWheel {
        unit: egui::MouseWheelUnit::Point,
        delta: egui::vec2(0.0, -points),
        modifiers: egui::Modifiers::NONE,
    });
    h.run_steps(8);
}

/// The demo with the alerts of the real watchdog present.
fn alerted(lang: Lang, size: (f32, f32), preset: Preset) -> H {
    let mut h = demo(lang, size, preset);
    wait_for_alerts(&mut h);
    h
}

/// Show the pane (the same call the app makes for "Details").
fn show_pane(h: &mut H, pane: Pane) {
    focus_or_add(&mut h.state_mut().dock, pane);
    h.run_steps(2);
}

/// The Findings pane open and expanded (its buttons are what the user presses to read it).
fn show_findings_expanded(h: &mut H, lang: Lang) {
    show_pane(h, Pane::Findings);
    click_exact(h, t(lang, Text::ExpandPane));
}

/// Open every alert card (D61: a long list starts compact). A short list is open already, so
/// the button then offers "Compact" and nothing is clicked.
fn expand_cards(h: &mut H, lang: Lang) {
    let label = t(lang, Text::AlExpandAll);
    if count_label(h, label) > 0 {
        click_exact(h, label);
    }
}

/// Open the Findings pane, open its cards and press the first button whose label contains
/// `label` (the banner of a narrow window has no Hide / Ignore: the cards do).
fn press_on_a_card(h: &mut H, lang: Lang, label: &str) {
    show_pane(h, Pane::Findings);
    expand_cards(h, lang);
    // a button, not any text that happens to contain the word
    let Some(node) = h
        .query_all_by_label_contains(label)
        .find(|n| n.accesskit_node().role() == egui::accesskit::Role::Button)
    else {
        panic!("no button with a label containing {label:?}");
    };
    node.click_accesskit();
    h.run_steps(3);
}

/// Open the card of the most recently ended alert (its header is the last one with that
/// process name on the page).
fn open_last_card_of(h: &mut H) {
    let who = {
        let ended = h.state().history.ended();
        crate::alerts::who(&ended.first().expect("an ended alert").alert)
    };
    let at = *label_rects(h, &who).last().expect("the header");
    left_click(h, at.center());
    h.run_steps(3);
}

/// True when `pane` is the selected tab of its group.
fn is_active(dock: &DockState<Pane>, pane: Pane) -> bool {
    let Some((surface, node, tab)) = dock.find_tab(&pane) else {
        return false;
    };
    matches!(&dock[surface][node], Node::Leaf(leaf) if leaf.active == tab)
}

/// The text a button shows, without its `{}` placeholder: enough to find it in any language.
fn stem(lang: Lang, text: Text) -> String {
    t(lang, text)
        .split("{}")
        .map(str::trim)
        .max_by_key(|s| s.chars().count())
        .unwrap_or_default()
        .to_string()
}

fn count_label(h: &H, label: &str) -> usize {
    h.query_all_by_label(label).count()
}

fn count_contains(h: &H, label: &str) -> usize {
    h.query_all_by_label_contains(label).count()
}

/// Click the first widget whose label contains `label` (an AccessKit click, not a mouse click),
/// then run a few frames. Panics when there is none.
#[track_caller]
fn click_contains(h: &mut H, label: &str) {
    let Some(node) = h.query_all_by_label_contains(label).next() else {
        panic!("no widget with a label containing {label:?}");
    };
    node.click_accesskit();
    h.run_steps(3);
}

#[track_caller]
fn click_exact(h: &mut H, label: &str) {
    let Some(node) = h.query_all_by_label(label).next() else {
        panic!("no widget labelled {label:?}");
    };
    node.click_accesskit();
    h.run_steps(3);
}

/// Open the overflow menu of the alert banner (D96): the "ignore" action is in it.
#[track_caller]
fn open_banner_menu(h: &mut H, lang: Lang) {
    click_exact(h, t(lang, Text::MoreActions));
}

/// Click, then collect every text the app put on the clipboard while the frames ran.
#[track_caller]
fn click_and_copy(h: &mut H, label: &str) -> Vec<String> {
    let Some(node) = h.query_all_by_label(label).next() else {
        panic!("no widget labelled {label:?}");
    };
    node.click_accesskit();
    let mut copied = Vec::new();
    for _ in 0..3 {
        h.step();
        for c in &h.output().platform_output.commands {
            if let egui::OutputCommand::CopyText(s) = c {
                copied.push(s.clone());
            }
        }
    }
    copied
}

// ---------------------------------------------------------------------------------------------
// scenes (the screenshots; the E2E tests below use the same building blocks)
// ---------------------------------------------------------------------------------------------

/// A watchdog that also reports two more files re-read by the process of a `repeated_read`
/// alert, so the grouped card can be pictured (the demo only reads one file).
struct Grouped(Watchdog);

impl Grouped {
    fn extend(&self, v: Vec<Alert>) -> Vec<Alert> {
        with_two_more_files(v)
    }
}

/// `v` plus two copies of each `repeated_read` alert about other files of the same folder.
fn with_two_more_files(mut v: Vec<Alert>) -> Vec<Alert> {
    let extra: Vec<Alert> = v
        .iter()
        .filter(|a| a.code == "repeated_read")
        .flat_map(|a| {
            ["games.pak", "textures.pak"].into_iter().map(move |f| {
                let mut b = a.clone();
                b.key = format!("{}#{f}", a.key);
                b.file = Some(format!(r"C:\Program Files\Cloudflare\Cloudflare WARP\{f}"));
                b
            })
        })
        .collect();
    v.extend(extra);
    v
}

impl AlertEngine for Grouped {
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
        self.extend(self.0.alerts())
    }
    fn take_new(&mut self) -> Vec<Alert> {
        let v = self.0.take_new();
        self.extend(v)
    }
    fn dismiss(&mut self, key: &str, now_ms: u64) {
        AlertEngine::dismiss(&mut self.0, key, now_ms);
    }
    fn ignore_process(&mut self, image: &str) {
        AlertEngine::ignore_process(&mut self.0, image);
    }
}

/// A watchdog whose `repeated_read` alerts carry cache evidence (the demo measures none), so the
/// badge can be pictured and checked.
struct WithCache(Watchdog);

impl WithCache {
    fn mark(mut v: Vec<Alert>) -> Vec<Alert> {
        for a in v.iter_mut().filter(|a| a.code == "repeated_read") {
            a.cache_served = Some(CacheEvidence {
                class: CacheClass::MostlyCache,
                file_read_bytes: 1 << 30,
                disk_read_bytes: 100 << 20,
            });
        }
        v
    }
}

impl AlertEngine for WithCache {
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
        Self::mark(self.0.alerts())
    }
    fn take_new(&mut self) -> Vec<Alert> {
        Self::mark(self.0.take_new())
    }
    fn dismiss(&mut self, key: &str, now_ms: u64) {
        AlertEngine::dismiss(&mut self.0, key, now_ms);
    }
    fn ignore_process(&mut self, image: &str) {
        AlertEngine::ignore_process(&mut self.0, image);
    }
}

/// A watchdog that reports every alert as coming from the service host, so the banner with the
/// long "ignore ALL services" action can be pictured and checked.
struct AsSvchost(Watchdog);

impl AsSvchost {
    fn mark(mut v: Vec<Alert>) -> Vec<Alert> {
        for a in &mut v {
            a.process = "svchost.exe".into();
        }
        v
    }
}

impl AlertEngine for AsSvchost {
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
        Self::mark(self.0.alerts())
    }
    fn take_new(&mut self) -> Vec<Alert> {
        Self::mark(self.0.take_new())
    }
    fn dismiss(&mut self, key: &str, now_ms: u64) {
        AlertEngine::dismiss(&mut self.0, key, now_ms);
    }
    fn ignore_process(&mut self, image: &str) {
        AlertEngine::ignore_process(&mut self.0, image);
    }
    fn unignore_process(&mut self, image: &str) {
        AlertEngine::unignore_process(&mut self.0, image);
    }
    fn ignored_processes(&self) -> Vec<String> {
        AlertEngine::ignored_processes(&self.0)
    }
}

/// A watchdog told that every file changed just now, whose re-read alerts also claim the most
/// processes it remembers and a service name: both notes of D97, in their longest form (the
/// demo has no file metadata and one process per file). Only those alerts are kept, so the
/// banner shows one; `grouped` makes it a card of three files.
struct Reread {
    wd: Watchdog,
    grouped: bool,
}

impl Reread {
    fn mark(&self, mut v: Vec<Alert>) -> Vec<Alert> {
        v.retain(|a| a.code == "repeated_read");
        for a in &mut v {
            a.label = Some("InventorySvc".into());
            if let Some(AlertParams::RepeatedRead { process_count, .. }) = a.params.as_mut() {
                *process_count = Some(1024);
            }
        }
        if self.grouped {
            v = with_two_more_files(v);
        }
        v
    }
}

impl AlertEngine for Reread {
    fn observe(
        &mut self,
        now_ms: u64,
        agg: &diskwatch_core::Aggregator,
        labeler: &dyn ProcessLabeler,
        file_size: &dyn Fn(&str) -> Option<u64>,
    ) {
        AlertEngine::observe(&mut self.wd, now_ms, agg, labeler, file_size);
    }
    fn observe_files(
        &mut self,
        now_ms: u64,
        agg: &diskwatch_core::Aggregator,
        labeler: &dyn ProcessLabeler,
        file_facts: &dyn Fn(&str) -> FileFacts,
        disk_reads: &dyn Fn(u32, u64) -> Option<u64>,
    ) {
        let changed = |p: &str| FileFacts {
            changed_ms: Some(now_ms),
            ..file_facts(p)
        };
        AlertEngine::observe_files(&mut self.wd, now_ms, agg, labeler, &changed, disk_reads);
    }
    fn alerts(&self) -> Vec<Alert> {
        self.mark(self.wd.alerts())
    }
    fn take_new(&mut self) -> Vec<Alert> {
        let v = self.wd.take_new();
        self.mark(v)
    }
    fn dismiss(&mut self, key: &str, now_ms: u64) {
        AlertEngine::dismiss(&mut self.wd, key, now_ms);
    }
    fn ignore_process(&mut self, image: &str) {
        AlertEngine::ignore_process(&mut self.wd, image);
    }
}

/// The demo whose only alerts are re-reads that carry both notes of D97.
fn reread_demo(lang: Lang, size: (f32, f32), preset: Preset, grouped: bool) -> H {
    fresh_clock();
    let source = Arc::new(Source::demo(move |c| {
        Box::new(Reread {
            wd: Watchdog::new(c),
            grouped,
        })
    }));
    let app = App::with_source(source, true, preset, Vec::new(), lang, ProfileChoice::Auto);
    let mut h = harness_for(app, size);
    h.run_steps(3);
    wait_for(&mut h, |a| a.code == "repeated_read");
    h
}

/// The expanded Findings pane scrolled to the re-read card.
fn reread_notes(lang: Lang, size: (f32, f32), preset: Preset, grouped: bool) -> H {
    let mut h = reread_demo(lang, size, preset, grouped);
    show_findings_expanded(&mut h, lang);
    expand_cards(&mut h, lang);
    // bring the first of the sentences near the top of the pane
    let top = contains_rects(&h, t(lang, Text::AlDetModified))
        .first()
        .expect("the sentence")
        .top();
    if top > 260.0 {
        scroll_findings(&mut h, size, top - 260.0);
    }
    h
}

#[test]
fn the_notes_of_a_repeated_read_are_wholly_visible_in_every_language() {
    for preset in [Preset::Tabs, Preset::SideBySide, Preset::Monitor] {
        for grouped in [false, true] {
            for size in [BIG, MID, SMALL] {
                for lang in Lang::ALL {
                    let h = reread_notes(lang, size, preset, grouped);
                    let place = format!("{preset:?} grouped {grouped} {lang:?} {size:?}");
                    let details = contains_rects(&h, t(lang, Text::AlDetModified));
                    assert!(
                        details.len() >= if grouped { 3 } else { 1 },
                        "{place}: {} cards or lines",
                        details.len()
                    );
                    assert!(count_contains(&h, "1024") >= 1, "{place}: the count");
                    for r in &details {
                        assert!(
                            r.left() >= 0.0 && r.right() <= size.0 - BAR,
                            "{place}: detail spans {r:?}"
                        );
                    }
                    let first = details[0];
                    assert!(
                        first.top() >= 0.0 && first.bottom() <= size.1,
                        "{place}: detail spans {first:?}"
                    );
                    let advice =
                        crate::alert_text::fill_n(t(lang, Text::AlSugProgram), &["warp-svc.exe"]);
                    for r in contains_rects(&h, &advice) {
                        assert!(
                            r.left() >= 0.0 && r.right() <= size.0 - BAR,
                            "{place}: advice spans {r:?}"
                        );
                    }
                    if !grouped {
                        assert!(!contains_rects(&h, &advice).is_empty(), "{place}: advice");
                    }
                }
            }
        }
    }
}

#[test]
fn the_banner_of_a_repeated_read_with_both_notes_keeps_its_buttons_inside() {
    for preset in [Preset::Tabs, Preset::SideBySide, Preset::Monitor] {
        for size in [BIG, MID, SMALL, NARROW] {
            for lang in Lang::ALL {
                let h = reread_demo(lang, size, preset, false);
                for r in banner_buttons(&h, lang) {
                    assert!(
                        r.left() >= 0.0 && r.right() <= size.0 && r.bottom() <= size.1,
                        "{preset:?} {lang:?} {size:?}: a button at {r:?}"
                    );
                }
            }
        }
    }
}

/// The demo with alerts that all come from `svchost.exe`.
fn svchost_alerted(lang: Lang, size: (f32, f32), preset: Preset) -> H {
    fresh_clock();
    let source = Arc::new(Source::demo(|c| Box::new(AsSvchost(Watchdog::new(c)))));
    let app = App::with_source(source, true, preset, Vec::new(), lang, ProfileChoice::Auto);
    let mut h = harness_for(app, size);
    h.run_steps(3);
    wait_for_alerts(&mut h);
    h
}

/// The expanded Findings pane of the demo with cache evidence on its re-read alerts.
fn cache_badge(lang: Lang, size: (f32, f32)) -> H {
    fresh_clock();
    let source = Arc::new(Source::demo(|c| Box::new(WithCache(Watchdog::new(c)))));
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
    show_findings_expanded(&mut h, lang);
    expand_cards(&mut h, lang);
    h
}

#[test]
fn an_alert_with_cache_evidence_shows_the_badge_in_every_language() {
    for lang in Lang::ALL {
        let h = cache_badge(lang, BIG);
        let badge = t(lang, Text::CacheBadgeMostly);
        assert!(count_contains(&h, badge) >= 1, "{badge}");
        assert_eq!(count_contains(&h, t(lang, Text::CacheBadgeDisk)), 0);
    }
}

fn disk_sample(disk: u32, volumes: &[&str], read: f64, write: f64) -> diskwatch_pdh::DiskSample {
    diskwatch_pdh::DiskSample {
        disk,
        volumes: volumes.iter().map(|v| (*v).to_string()).collect(),
        read_bytes_per_sec: read,
        write_bytes_per_sec: write,
        queue_length: 0.4,
        sec_per_transfer: 0.003,
        active_percent: Some(35.0),
    }
}

/// An app on a source that has PDH disks but no collector: the no-admin / ETW-error states.
fn without_collector(lang: Lang, size: (f32, f32), state: EtwState) -> H {
    let disks = vec![
        disk_sample(0, &["C:"], 6.0e6, 2.0e6),
        disk_sample(1, &["D:", "E:"], 51.0e6, 44.0e6),
    ];
    fresh_clock();
    let source = Arc::new(Source::fixed_state(state, disks));
    let app = App::with_source(
        source,
        true,
        Preset::Tabs,
        Vec::new(),
        lang,
        ProfileChoice::Auto,
    );
    let mut h = harness_for(app, size);
    h.run_steps(4);
    h
}

/// Save the picture of the idle disk panel (no `App`: the panel is drawn on its own).
fn save_idle_disk(lang: Lang, (w, hgt): (f32, f32), path: &std::path::Path) {
    let disk = DiskInfo {
        gap: None,
        volumes: Vec::new(),
        disk: 3,
        label: "G:".into(),
        read_bps: 0.0,
        write_bps: 0.0,
        queue: 0.0,
        latency_ms: 0.0,
        active_percent: Some(0.0),
        space: Some((300_000_000_000, 1_000_000_000_000)),
        older: Vec::new(),
        history: vec![(0.0, 0.0); 120],
    };
    let mut st = PanelState::default();
    let mut h = Harness::builder()
        .with_size(egui::vec2(w, hgt))
        .wgpu_setup(shared_wgpu())
        .build_ui(move |ui| {
            let mut restart = false;
            let mut actions = Vec::new();
            disk_panel(
                ui,
                lang,
                &disk,
                &disk.label,
                None,
                &mut st,
                5,
                &states::DataState::Idle,
                false,
                &mut restart,
                1_000_000.0,
                false,
                &mut RowEnv {
                    alert_actions: &mut actions,
                    reveal: row_ui::reveal_in_explorer,
                    units: crate::units::ByteUnits::Cell,
                },
            );
        });
    // the same fonts as the app (a Japanese or Vietnamese text is tofu without them); the new
    // font set applies from the next frame
    install_fonts(&h.ctx);
    h.run_steps(3);
    rendered!(h)
        .expect("render")
        .save(path)
        .expect("save the PNG");
}

/// Every scene, by name.
const SCENES: [&str; 63] = [
    "cjk-names",
    "volume-panels",
    "storage-banner",
    "findings-cards",
    "findings-grouped",
    "undo-strip",
    "history",
    "ignored-list",
    "no-admin",
    "etw-error",
    "idle-disk",
    "narrow-tables",
    "filter-narrow",
    "layout-undo",
    "resize-default",
    "resize-dragged",
    "settings-dark-top",
    "settings-dark-bottom",
    "settings-light-top",
    "settings-light-bottom",
    "light-banner",
    "light-findings",
    "rows-selected",
    "rows-menu-process",
    "rows-menu-file",
    "rows-chip-notice",
    "alerts-expanded",
    "history-open",
    "show-on-disk",
    "etw-error-admin",
    "etw-error-unknown",
    "resize-focus",
    "resize-menu",
    "findings-local",
    "rows-menu-key",
    "settings-details",
    "graph-5min",
    "graph-30s-focus",
    "graph-narrow",
    "view-active-only",
    "view-cumulative",
    "view-cumulative-panes",
    "helper-connecting",
    "helper-lost",
    "cache-badge",
    "window-crowded",
    "window-narrow",
    "crowded-tabs",
    "crowded-side-by-side",
    "crowded-monitor",
    "crowded-alerts",
    "banner-svchost",
    "etw-running",
    "crowded-narrow-520",
    "banner-narrow-520",
    "banner-menu",
    "help-open",
    "alerts-reread",
    "alerts-reread-grouped",
    "disk-silent",
    "disk-no-logger",
    "disk-stopped",
    "disk-sampled",
];

/// Render a scene to a PNG file. `size` is the window size.
fn save_scene(name: &str, lang: Lang, size: (f32, f32), path: &std::path::Path) {
    if name == "idle-disk" {
        return save_idle_disk(lang, size, path);
    }
    let mut h = scene(name, lang, size);
    h.step();
    rendered!(h)
        .unwrap_or_else(|e| panic!("render {name}: {e}"))
        .save(path)
        .expect("save the PNG");
}

/// The app of a scene (every scene but "idle-disk").
fn scene(name: &str, lang: Lang, size: (f32, f32)) -> H {
    match name {
        "storage-banner" => alerted(lang, size, Preset::Tabs),
        "cjk-names" => {
            let mut h = demo(lang, size, Preset::Tabs);
            by_disk(&mut h, Preset::Tabs);
            cjk_rows(&mut h);
            h.run_steps(8);
            h
        }
        "volume-panels" => demo(lang, size, Preset::SideBySide),
        "disk-silent" => {
            let mut h = demo(lang, size, Preset::Tabs);
            h.state()
                .source
                .set_disk_quiet_since(crate::clock::now_ms());
            disk_traffic(&mut h, 20);
            h
        }
        "disk-no-logger" => {
            let mut h = demo(lang, size, Preset::Tabs);
            h.state()
                .source
                .set_disk_unavailable(diskwatch_etw::session::DiskUnavailable::NoFreeLogger);
            h.run_steps(3);
            h
        }
        "disk-stopped" => {
            let mut h = demo(lang, size, Preset::Tabs);
            h.state().source.set_disk_status(disk_gone());
            h.run_steps(3);
            h
        }
        "disk-sampled" => {
            let mut h = demo(lang, size, Preset::Tabs);
            h.state().source.set_disk_io_without_events();
            h.state_mut().level = crate::level::Level::File;
            h.run_steps(3);
            h
        }
        "cache-badge" => {
            let mut h = cache_badge(lang, size);
            scroll_findings(&mut h, size, 360.0);
            h
        }
        "window-crowded" => crowded(lang, size, Crowded::Window),
        "window-narrow" => crowded(lang, (230.0, 600.0), Crowded::Window),
        "crowded-tabs" => crowded(lang, size, Crowded::Tabs),
        "crowded-side-by-side" => crowded(lang, size, Crowded::SideBySide),
        "crowded-monitor" => crowded(lang, size, Crowded::Monitor),
        "crowded-alerts" => {
            let mut h = alerted(lang, size, Preset::Tabs);
            crowd(&mut h, Crowded::Tabs);
            h
        }
        "banner-svchost" => svchost_alerted(lang, size, Preset::Tabs),
        "etw-running" => without_collector(lang, size, EtwState::Running),
        "banner-menu" => {
            let mut h = svchost_alerted(lang, size, Preset::Tabs);
            open_banner_menu(&mut h, lang);
            h
        }
        "help-open" => {
            let mut h = demo(lang, size, Preset::Tabs);
            show_disk(&mut h, 0);
            click_exact(&mut h, &row_ui::help_text(lang));
            h
        }
        "crowded-narrow-520" => crowded(lang, NARROW, Crowded::Tabs),
        "banner-narrow-520" => svchost_alerted(lang, NARROW, Preset::Tabs),
        "findings-cards" => {
            let mut h = alerted(lang, size, Preset::Tabs);
            show_findings_expanded(&mut h, lang);
            h
        }
        "alerts-reread" => reread_notes(lang, size, Preset::Tabs, false),
        "alerts-reread-grouped" => reread_notes(lang, size, Preset::Tabs, true),
        "findings-grouped" => {
            fresh_clock();
            let source = Arc::new(Source::demo(|c| Box::new(Grouped(Watchdog::new(c)))));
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
            show_findings_expanded(&mut h, lang);
            scroll_findings(&mut h, size, 300.0);
            h
        }
        "undo-strip" => {
            let mut h = alerted(lang, size, Preset::Tabs);
            press_on_a_card(&mut h, lang, &crate::alerts::dismiss_label(lang, 3600));
            h
        }
        "history" => {
            let mut h = alerted(lang, size, Preset::Tabs);
            press_on_a_card(&mut h, lang, &crate::alerts::dismiss_label(lang, 3600));
            // the undo strip goes away, the hidden alert stays listed under the ended ones
            pass_time(&mut h, 10);
            show_findings_expanded(&mut h, lang);
            scroll_findings(&mut h, size, 100_000.0);
            h
        }
        "ignored-list" => {
            let mut h = alerted(lang, size, Preset::Tabs);
            press_on_a_card(&mut h, lang, &stem(lang, Text::AlertIgnore));
            pass_time(&mut h, 10);
            show_findings_expanded(&mut h, lang);
            scroll_findings(&mut h, size, 100_000.0);
            h
        }
        "no-admin" => without_collector(lang, size, EtwState::NeedsAdmin),
        "helper-connecting" => without_collector(
            lang,
            size,
            EtwState::Helper(diskwatch::live::Link::Connecting),
        ),
        "helper-lost" => without_collector(
            lang,
            size,
            EtwState::Helper(diskwatch::live::Link::Lost(
                diskwatch_ipc::collector::proto::Fault::DifferentAccount,
            )),
        ),
        "etw-error" => without_collector(
            lang,
            size,
            EtwState::Failed("The system cannot find the file specified. (os error 2)".into()),
        ),
        "narrow-tables" => {
            let mut h = demo(lang, size, Preset::Tabs);
            h.state_mut().dock = DockState::new(vec![Pane::Processes(0)]);
            h.run_steps(2);
            h
        }
        "filter-narrow" => {
            let mut h = demo(lang, size, Preset::Tabs);
            h.state_mut().panels.entry(0).or_default().filter = "svchost.exe".into();
            focus_or_add(&mut h.state_mut().dock, Pane::Disk(0));
            h.run_steps(3);
            h
        }
        "layout-undo" => {
            let mut h = alerted(lang, size, Preset::Tabs);
            close_findings_and_replace_layout(&mut h, lang);
            h
        }
        "resize-default" => {
            let mut h = demo(lang, size, Preset::Tabs);
            show_disk(&mut h, 0);
            h
        }
        "resize-dragged" => {
            let mut h = demo(lang, size, Preset::Tabs);
            show_disk(&mut h, 0);
            drag_handle(&mut h, lang, 2, -30.0);
            drag_handle(&mut h, lang, 1, 40.0);
            drag_handle(&mut h, lang, 0, 60.0);
            h
        }
        "resize-focus" => {
            let mut h = demo(lang, size, Preset::Tabs);
            show_disk(&mut h, 0);
            drag_handle(&mut h, lang, 0, 30.0);
            focus_handle(&mut h, lang, resize::Section::Procs);
            h
        }
        "graph-5min" => {
            let mut h = demo(lang, size, Preset::Tabs);
            show_disk(&mut h, 0);
            pass_time(&mut h, 320);
            h.state_mut().panels.get_mut(&0).unwrap().view.span = Span::S300;
            h.run_steps(3);
            h
        }
        "graph-30s-focus" => {
            let mut h = demo(lang, size, Preset::Tabs);
            show_disk(&mut h, 0);
            let at = graph_rect(&h, lang, 0).center();
            left_click(&mut h, at);
            for _ in 0..2 {
                press_with(&mut h, egui::Key::Plus, egui::Modifiers::NONE);
            }
            h
        }
        "graph-narrow" => {
            let mut h = demo(lang, size, Preset::Monitor);
            h.run_steps(3);
            h
        }
        "view-active-only" => {
            let mut h = demo(lang, size, Preset::Tabs);
            show_disk(&mut h, 0);
            click_exact(&mut h, t(lang, Text::ActiveOnly));
            h
        }
        "view-cumulative" => {
            let mut h = demo(lang, size, Preset::Tabs);
            show_disk(&mut h, 0);
            click_exact(&mut h, t(lang, Text::Cumulative));
            pass_time(&mut h, 200);
            h.run_steps(2);
            h
        }
        "view-cumulative-panes" => {
            let mut h = demo(lang, size, Preset::Monitor);
            h.state_mut().panels.entry(0).or_default().view.cumulative = true;
            pass_time(&mut h, 200);
            h.run_steps(2);
            h
        }
        "resize-menu" => {
            let mut h = demo(lang, size, Preset::Tabs);
            show_disk(&mut h, 0);
            drag_handle(&mut h, lang, 1, 30.0);
            let at = handle_rects(&h, lang)[1].center();
            right_click(&mut h, at);
            // keep the menu open for the picture: the pointer stays where it opened it
            h.input_mut().events.push(egui::Event::PointerMoved(at));
            h.run_steps(2);
            h
        }
        "settings-dark-top" => settings_scene(lang, size, Appearance::Dark, 0.0),
        "settings-dark-bottom" => settings_scene(lang, size, Appearance::Dark, 100_000.0),
        "settings-light-top" => settings_scene(lang, size, Appearance::Light, 0.0),
        "settings-light-bottom" => settings_scene(lang, size, Appearance::Light, 100_000.0),
        "light-banner" => {
            let mut h = alerted(lang, size, Preset::Tabs);
            h.state_mut().appearance = Appearance::Light;
            h.run_steps(3);
            h
        }
        "light-findings" => {
            let mut h = alerted(lang, size, Preset::Tabs);
            h.state_mut().appearance = Appearance::Light;
            h.run_steps(3);
            show_findings_expanded(&mut h, lang);
            h
        }
        "rows-selected" => {
            let mut h = demo(lang, size, Preset::Tabs);
            show_disk(&mut h, 0);
            click_proc(&mut h, "chrome.exe");
            h
        }
        "rows-menu-process" => {
            let mut h = demo(lang, size, Preset::Tabs);
            show_disk(&mut h, 0);
            click_proc(&mut h, "chrome.exe");
            let at = proc_label(&h, "chrome.exe").left_center() + egui::vec2(8.0, 0.0);
            right_click(&mut h, at);
            h
        }
        "rows-menu-file" => {
            let mut h = demo(lang, size, Preset::Tabs);
            show_disk(&mut h, 0);
            let at = file_label(&h, "data_3").left_center() + egui::vec2(8.0, 0.0);
            right_click(&mut h, at);
            h
        }
        "rows-chip-notice" => {
            let mut h = demo(lang, size, Preset::Tabs);
            show_disk(&mut h, 0);
            panel0(&mut h).rows.hide("chrome.exe");
            panel0(&mut h).filter = "warp".into();
            h.run_steps(3);
            let at = file_label(&h, "warp-svc").left_center() + egui::vec2(8.0, 0.0);
            right_click(&mut h, at);
            click_exact(&mut h, t(lang, Text::RowGoTo));
            h
        }
        "alerts-expanded" => {
            let mut h = alerted(lang, size, Preset::Tabs);
            show_findings_expanded(&mut h, lang);
            expand_cards(&mut h, lang);
            h
        }
        "history-open" => {
            let mut h = alerted(lang, size, Preset::Tabs);
            press_on_a_card(&mut h, lang, &crate::alerts::dismiss_label(lang, 3600));
            pass_time(&mut h, 10);
            show_findings_expanded(&mut h, lang);
            scroll_findings(&mut h, size, 100_000.0);
            open_last_card_of(&mut h);
            scroll_findings(&mut h, size, 100_000.0);
            h
        }
        "show-on-disk" => {
            let mut h = alerted(lang, size, Preset::Tabs);
            press_on_a_card(&mut h, lang, &stem(lang, Text::ShowOnDisk));
            h
        }
        "etw-error-admin" => without_collector(
            lang,
            size,
            EtwState::Failed("Access is denied. (os error 5)".into()),
        ),
        "etw-error-unknown" => without_collector(
            lang,
            size,
            EtwState::Failed("The session failed with code 0x8000FFFF".into()),
        ),
        "findings-local" => {
            let mut h = with_findings(lang, size);
            show_findings_expanded(&mut h, lang);
            scroll_findings(&mut h, size, 100_000.0);
            h
        }
        "rows-menu-key" => {
            let mut h = demo(lang, size, Preset::Tabs);
            show_disk(&mut h, 0);
            click_proc(&mut h, "chrome.exe");
            press_with(&mut h, egui::Key::F10, shift());
            press_key(&mut h, egui::Key::ArrowDown);
            h.run_steps(2);
            h
        }
        "settings-details" => {
            let mut h = settings_scene(lang, size, Appearance::Light, 0.0);
            // the Details row of the profile card, opened and scrolled into view
            click_exact(&mut h, t(lang, Text::ProfDetailsRow));
            scroll_sheet(&mut h, size, 420.0);
            h
        }
        other => panic!("unknown scene {other}"),
    }
}

/// Render every scene to `DW_SHOTS_DIR` (ignored unless asked: `-- --ignored`).
#[test]
#[ignore = "writes PNG files: set DW_SHOTS_DIR and pass --ignored"]
fn shots() {
    let dir = std::env::var_os("DW_SHOTS_DIR").expect("set DW_SHOTS_DIR to the output folder");
    let dir = std::path::PathBuf::from(dir);
    std::fs::create_dir_all(&dir).expect("create the output folder");
    // Optional: only the files whose name contains this text (e.g. `en-760x700` or `history`).
    let only = std::env::var("DW_SHOTS_FILTER").unwrap_or_default();
    let mut written = 0;
    for lang in Lang::ALL {
        for (w, hgt) in [BIG, MID, SMALL] {
            for name in SCENES {
                // a scene with a size of its own is made once
                if name.ends_with("-520") && (w, hgt) != MID {
                    continue;
                }
                let file = format!("{}-{}x{}-{name}.png", lang.code(), w as u32, hgt as u32);
                if !file.contains(&only) {
                    continue;
                }
                save_scene(name, lang, (w, hgt), &dir.join(&file));
                written += 1;
            }
        }
    }
    println!("{written} screenshots written to {}", dir.display());
}

// ---------------------------------------------------------------------------------------------
// E2E checks (synthetic input only)
// ---------------------------------------------------------------------------------------------

#[test]
fn the_demo_watchdog_raises_alerts_and_the_banner_shows_them() {
    let h = alerted(Lang::En, BIG, Preset::Tabs);
    assert!(!h.state().snap.alerts.is_empty());
    assert!(count_contains(&h, "Hide for") >= 1, "banner has Hide");
    assert_eq!(count_label(&h, "Details"), 1, "banner has Details");
    let mut h = h;
    assert_eq!(
        count_contains(&h, "Ignore "),
        0,
        "the long action is in the menu"
    );
    open_banner_menu(&mut h, Lang::En);
    assert_eq!(count_contains(&h, "Ignore "), 1, "banner menu has Ignore");
}

#[test]
fn dismiss_shows_the_undo_strip_and_undo_restores_the_alert() {
    let mut h = alerted(Lang::En, BIG, Preset::Tabs);
    // Compare by alert key, not by count: the demo watchdog keeps running on the real clock, so on
    // a slow machine another alert can appear between two steps and a count would be flaky.
    let keys = |h: &H| -> std::collections::HashSet<String> {
        h.state()
            .snap
            .alerts
            .iter()
            .map(|a| a.key.clone())
            .collect()
    };
    let before = keys(&h);
    assert!(h.state().undo.is_none());
    assert_eq!(count_label(&h, "Undo"), 0);

    click_contains(&mut h, "Hide for");
    assert!(h.state().undo.is_some(), "the strip appears");
    assert_eq!(count_label(&h, "Undo"), 1);
    assert!(
        before.iter().any(|k| !keys(&h).contains(k)),
        "an alert is hidden for now"
    );

    click_exact(&mut h, "Undo");
    assert!(h.state().undo.is_none(), "the strip is gone");
    assert_eq!(count_label(&h, "Undo"), 0);
    assert!(
        before.is_subset(&keys(&h)),
        "the hidden alert is back (new alerts may have appeared)"
    );
}

#[test]
fn the_undo_strip_goes_away_by_itself() {
    let mut h = alerted(Lang::En, BIG, Preset::Tabs);
    click_contains(&mut h, "Hide for");
    assert!(h.state().undo.is_some());
    pass_time(&mut h, 15);
    assert!(h.state().undo.is_none());
    assert_eq!(count_label(&h, "Undo"), 0);
}

#[test]
fn ignore_lists_the_process_and_watch_again_removes_it() {
    let mut h = alerted(Lang::En, BIG, Preset::Tabs);
    assert!(h.state().source.ignored_processes().is_empty());
    let seen: Vec<String> = h
        .state()
        .snap
        .alerts
        .iter()
        .map(|a| a.process.clone())
        .collect();
    // The clock is deterministic (D58), so the banner shows the top alert of this very set.
    let banner_process = banner_model(&h.state().snap.alerts)
        .expect("alerts are present")
        .process;

    open_banner_menu(&mut h, Lang::En);
    click_contains(&mut h, "Ignore ");
    // The banner button ignores the process of the alert it shows. Which alert that is depends on
    // the alert set of the frame that handled the click, so read the answer instead of assuming
    // `alerts[0]`.
    let ignored = h.state().source.ignored_processes();
    assert_eq!(ignored.len(), 1, "exactly one process ignored: {ignored:?}");
    let process = ignored[0].clone();
    assert!(
        seen.iter().any(|p| p.eq_ignore_ascii_case(&process)),
        "{process} was one of the alerting processes {seen:?}"
    );
    assert!(
        process.eq_ignore_ascii_case(&banner_process),
        "Ignore must ignore the process the banner shows ({banner_process}), not {process}"
    );
    assert!(h.state().undo.is_some(), "Ignore has its undo strip too");

    show_pane(&mut h, Pane::Findings);
    assert_eq!(count_label(&h, "Ignored processes"), 1);
    assert!(count_label(&h, &process) >= 1, "{process} is listed");

    click_exact(&mut h, "Watch again");
    assert!(h.state().source.ignored_processes().is_empty());
    assert_eq!(count_label(&h, "Ignored processes"), 0);
}

#[test]
fn ignore_can_be_undone_from_the_strip() {
    let mut h = alerted(Lang::En, BIG, Preset::Tabs);
    open_banner_menu(&mut h, Lang::En);
    click_contains(&mut h, "Ignore ");
    assert!(!h.state().source.ignored_processes().is_empty());
    click_exact(&mut h, "Undo");
    assert!(h.state().source.ignored_processes().is_empty());
}

#[test]
fn details_opens_alerts_and_findings() {
    let mut h = alerted(Lang::En, BIG, Preset::Tabs);
    assert!(!is_active(&h.state().dock, Pane::Findings));
    assert_eq!(count_label(&h, "Copy all"), 0, "the pane is not shown yet");
    click_exact(&mut h, "Details");
    assert!(is_active(&h.state().dock, Pane::Findings));
    assert_eq!(count_label(&h, "Copy all"), 1, "the pane is shown");
}

#[test]
fn show_on_disk_sets_the_filter_and_focuses_the_disk_tab() {
    let mut h = alerted(Lang::En, BIG, Preset::Tabs);
    show_pane(&mut h, Pane::Findings);
    // look at another disk first, so the click has something to change
    focus_or_add(&mut h.state_mut().dock, Pane::Disk(2));
    h.run_steps(2);
    assert!(is_active(&h.state().dock, Pane::Disk(2)));
    assert!(h.state().panels.values().all(|p| p.filter.is_empty()));

    expand_cards(&mut h, Lang::En);
    click_contains(&mut h, "Show this process on Disk");
    let (disk, filter) = h
        .state()
        .panels
        .iter()
        .find(|(_, p)| !p.filter.is_empty())
        .map(|(d, p)| (*d, p.filter.clone()))
        .expect("one disk got a filter");
    assert!(
        h.state()
            .snap
            .alerts
            .iter()
            .any(|a| a.disk == physical(disk) && a.process == filter),
        "the filter is the process of an alert of that disk"
    );
    // a disk shown by drive letter gets the filter on each, and one of them comes forward
    assert!(h
        .state()
        .panels
        .iter()
        .filter(|(_, p)| !p.filter.is_empty())
        .any(|(d, _)| is_active(&h.state().dock, Pane::Disk(*d))));
}

#[test]
fn copy_all_copies_the_full_text_and_the_redacted_copy_has_no_paths() {
    let mut h = alerted(Lang::En, BIG, Preset::Tabs);
    // The file-path alert (repeated_read) is raised a few ticks after the first alert; wait for it
    // instead of assuming it is there.
    wait_for(&mut h, |a| a.code == "repeated_read");
    show_pane(&mut h, Pane::Findings);

    let full = click_and_copy(&mut h, "Copy all");
    assert_eq!(full.len(), 1, "one text copied: {full:?}");
    let full = &full[0];
    assert!(full.contains("svchost.exe"), "{full}");
    assert!(full.contains("== Alerts"), "{full}");
    assert!(
        full.contains(r"C:\Program Files\Cloudflare\Cloudflare WARP\warp-svc.exe"),
        "the full copy keeps the file path: {full}"
    );
    assert_eq!(count_label(&h, "Copied"), 1, "the confirmation shows");

    let safe = click_and_copy(&mut h, "Copy without file paths");
    assert_eq!(safe.len(), 1, "one text copied: {safe:?}");
    let safe = &safe[0];
    assert!(safe.contains("svchost.exe"), "names stay: {safe}");
    assert!(safe.contains("== Alerts"), "{safe}");
    assert!(!safe.contains("warp-svc.exe"), "no file name: {safe}");
    assert!(!safe.contains(r"C:\"), "no path: {safe}");
    assert!(!safe.contains("Cloudflare"), "no folder: {safe}");
    assert!(safe.contains("File paths removed"), "says so: {safe}");
}

#[test]
fn restore_layout_brings_back_the_closed_panels() {
    let mut h = demo(Lang::En, BIG, Preset::Tabs);
    // the user closed everything but the Storage table
    h.state_mut().dock = DockState::new(vec![Pane::Storage]);
    h.run_steps(2);
    assert!(h.state().dock.find_tab(&Pane::Findings).is_none());
    assert!(h.state().dock.find_tab(&Pane::Disk(1)).is_none());

    click_exact(&mut h, "Restore layout");
    for pane in [
        Pane::Storage,
        Pane::Findings,
        Pane::Disk(0),
        Pane::Disk(1),
        Pane::Disk(2),
    ] {
        let pane = if pane == Pane::Disk(1) {
            Pane::Disk(d_panel())
        } else {
            pane
        };
        assert!(h.state().dock.find_tab(&pane).is_some(), "{pane:?} is back");
    }
    assert_eq!(h.state().current_preset, Preset::Tabs);
}

#[test]
fn a_layout_button_changes_the_arrangement_and_restore_keeps_that_one() {
    let mut h = demo(Lang::En, BIG, Preset::Tabs);
    click_exact(&mut h, "Disks side by side");
    assert_eq!(h.state().current_preset, Preset::SideBySide);
    h.state_mut().dock = DockState::new(vec![Pane::Storage]);
    h.run_steps(2);
    click_exact(&mut h, "Restore layout");
    assert_eq!(h.state().current_preset, Preset::SideBySide);
    assert!(h.state().dock.find_tab(&Pane::Disk(2)).is_some());
}

/// The user closed the Findings panel, then pressed a layout button.
fn close_findings_and_replace_layout(h: &mut H, lang: Lang) {
    let tab = h.state().dock.find_tab(&Pane::Findings).expect("Findings");
    h.state_mut().dock.remove_tab(tab);
    h.run_steps(2);
    click_exact(h, t(lang, Text::ModeSide));
}

#[test]
fn closing_a_panel_makes_restore_layout_stand_out_and_it_brings_the_panel_back() {
    let mut h = demo(Lang::En, BIG, Preset::Tabs);
    let disks = panel_ids(&h.state().snap.disks);
    assert!(!is_customised(&h.state().dock, Preset::Tabs, &disks, false));
    let tab = h.state().dock.find_tab(&Pane::Findings).expect("Findings");
    h.state_mut().dock.remove_tab(tab);
    h.run_steps(2);
    assert!(is_customised(&h.state().dock, Preset::Tabs, &disks, false));
    click_exact(&mut h, "Restore layout");
    assert!(h.state().dock.find_tab(&Pane::Findings).is_some());
    assert!(!is_customised(&h.state().dock, Preset::Tabs, &disks, false));
    // restoring a customised layout is itself undoable
    assert!(h.state().layout_undo.is_some());
    click_exact(&mut h, "Undo");
    assert!(h.state().dock.find_tab(&Pane::Findings).is_none());
}

#[test]
fn a_preset_change_over_a_customised_layout_offers_undo_for_a_few_seconds() {
    let mut h = demo(Lang::En, BIG, Preset::Tabs);
    let tab = h.state().dock.find_tab(&Pane::Findings).expect("Findings");
    h.state_mut().dock.remove_tab(tab);
    h.run_steps(2);
    let before = layout_signature(&h.state().dock, true);
    click_exact(&mut h, "Disks side by side");
    assert_eq!(h.state().current_preset, Preset::SideBySide);
    assert_eq!(count_contains(&h, "your own arrangement was replaced"), 1);
    // Undo brings the closed-Findings arrangement and its preset back
    click_exact(&mut h, "Undo");
    assert_eq!(layout_signature(&h.state().dock, true), before);
    assert_eq!(h.state().current_preset, Preset::Tabs);
    assert_eq!(count_contains(&h, "your own arrangement was replaced"), 0);
    // not pressed: the strip goes away by itself
    click_exact(&mut h, "Disks side by side");
    assert!(h.state().layout_undo.is_some());
    pass_time(&mut h, 10);
    assert!(h.state().layout_undo.is_none());
    assert_eq!(count_contains(&h, "your own arrangement was replaced"), 0);
}

#[test]
fn a_preset_change_over_an_untouched_layout_asks_for_nothing() {
    let mut h = demo(Lang::En, BIG, Preset::Tabs);
    click_exact(&mut h, "Disks side by side");
    assert!(h.state().layout_undo.is_none());
    assert_eq!(count_contains(&h, "your own arrangement was replaced"), 0);
}

#[test]
fn the_filter_x_clears_the_box_and_shows_only_with_text() {
    let mut h = demo(Lang::En, SMALL, Preset::Tabs);
    focus_or_add(&mut h.state_mut().dock, Pane::Disk(0));
    h.run_steps(3);
    assert_eq!(count_label(&h, "\u{d7}"), 0, "no x while the box is empty");
    h.state_mut().panels.entry(0).or_default().filter = "svchost".into();
    h.run_steps(3);
    assert!(count_label(&h, "\u{d7}") >= 1, "x while there is text");
    click_exact(&mut h, "\u{d7}");
    assert!(h.state().panels[&0].filter.is_empty());
    assert_eq!(count_label(&h, "\u{d7}"), 0);
    assert_eq!(count_label(&h, "Clear"), 0, "the old Clear button is gone");
}

#[test]
fn the_filter_box_shrinks_with_the_room_and_is_never_clipped() {
    for avail in [30.0_f32, 100.0, 200.0, 400.0, 2000.0] {
        let w = filter_width(avail);
        assert!((48.0..=220.0).contains(&w));
        if avail >= 56.0 {
            assert!(w <= avail, "{w} fits in {avail}");
        }
    }
    // a 760 px window: the box still sits inside the window
    let mut h = demo(Lang::En, SMALL, Preset::Tabs);
    h.state_mut().panels.entry(0).or_default().filter = "x".into();
    focus_or_add(&mut h.state_mut().dock, Pane::Disk(0));
    h.run_steps(3);
    let right = h
        .query_all_by(|n| n.role() == egui::accesskit::Role::TextInput)
        .filter_map(|n| n.accesskit_node().raw_bounds())
        .map(|b| b.x1 as f32)
        .fold(0.0_f32, f32::max);
    assert!(right > 0.0 && right <= SMALL.0, "text box ends at {right}");
}

#[test]
fn the_build_line_is_clickable_and_a_click_copies_the_full_text() {
    for size in [BIG, SMALL] {
        let mut h = demo(Lang::En, size, Preset::Tabs);
        let label = format!("v{}", env!("CARGO_PKG_VERSION"));
        let node = h
            .query_all_by_label_contains(&label)
            .next()
            .expect("the build line");
        node.click_accesskit();
        let mut copied = Vec::new();
        for _ in 0..3 {
            h.step();
            for c in &h.output().platform_output.commands {
                if let egui::OutputCommand::CopyText(s) = c {
                    copied.push(s.clone());
                }
            }
        }
        assert_eq!(copied.len(), 1, "{size:?}: {copied:?}");
        assert!(copied[0].contains("Version:") && copied[0].contains("Commit:"));
    }
}

#[test]
fn a_narrow_status_bar_shortens_the_build_line_to_version_and_commit() {
    let short = "v0.2.0 \u{b7} 7f63581 \u{b7} built 2026-12-01 07:49 \u{b7} running since 00:31";
    let compact = "v0.2.0 \u{b7} 7f63581";
    assert_eq!(pick_build_text(300.0, 1000.0, short, compact), short);
    assert_eq!(pick_build_text(300.0, 400.0, short, compact), compact);
    // in the real window the narrow text is what the label shows
    let h = demo(Lang::En, (400.0, 600.0), Preset::Tabs);
    let label = format!("v{}", env!("CARGO_PKG_VERSION"));
    let node = h
        .query_all_by_label_contains(&label)
        .next()
        .expect("the build line");
    let text = node.accesskit_node().label().unwrap_or_default();
    assert!(!text.contains("built"), "short at 400 px: {text}");
}

#[test]
fn disks_with_an_active_alert_are_marked_in_the_storage_table() {
    let h = alerted(Lang::En, BIG, Preset::Tabs);
    let alerts = h.state().snap.alerts.clone();
    assert!(!alerts.is_empty());
    for a in &alerts {
        let (sev, n) = disk_alert_summary(&alerts, a.disk).expect("marked");
        assert!(n >= 1 && sev >= a.severity);
    }
    let quiet = (0..8)
        .find(|d| !alerts.iter().any(|a| a.disk == *d))
        .unwrap();
    assert_eq!(disk_alert_summary(&alerts, quiet), None);
    assert_eq!(disk_alert_summary(&[], 0), None);
}

#[test]
fn the_storage_table_lists_the_drive_letters_of_a_multi_volume_disk_only() {
    let mut h = demo(Lang::En, BIG, Preset::Tabs);
    pass_time(&mut h, 10);
    let disks = h.state().snap.disks.clone();
    let letters = |d: u32| -> Vec<String> {
        disks
            .iter()
            .find(|x| x.disk == d)
            .map(|x| x.volumes.iter().map(|v| v.letter.clone()).collect())
            .unwrap_or_default()
    };
    // the demo's disk 1 has two drive letters, the others one each
    assert_eq!(letters(1), ["D:", "E:"]);
    assert_eq!(letters(0), ["C:"]);
    assert_eq!(letters(2), ["F:"]);
    // the volume rows show up under the disk with two letters, and only there
    assert_eq!(count_label(&h, "  D:"), 1);
    assert_eq!(count_label(&h, "  E:"), 1);
    assert_eq!(count_label(&h, "  C:"), 0);
    assert_eq!(count_label(&h, "  F:"), 0);
    // their rates come from the volumes' own events: E: reads, D: writes in the demo
    let d1 = disks.iter().find(|x| x.disk == 1).unwrap();
    let (d, e) = (&d1.volumes[0], &d1.volumes[1]);
    assert!(d.write_bps > 0.0 && e.read_bps > 0.0, "{d:?} {e:?}");
    assert!(d.write_bps + e.write_bps <= d1.write_bps + 1.0);
}

/// The narrow-table check: in a panel of this width the process table must still show the name,
/// Read and Write headers, and the file table its file, Read and Write headers.
fn narrow_headers(width: f32) {
    for (pane, first) in [
        (Pane::Processes(0), Text::ColName),
        (Pane::Files(0), Text::ColFile),
    ] {
        let mut h = demo(Lang::En, (width, 600.0), Preset::Tabs);
        h.state_mut().dock = DockState::new(vec![pane]);
        h.run_steps(3);
        for text in [first, Text::ColRead, Text::ColWrite] {
            let label = t(Lang::En, text);
            // a sorted column carries an arrow after its name
            assert!(
                count_contains(&h, label) >= 1,
                "{pane:?} at {width}px lost its {label:?} column"
            );
        }
    }
}

#[test]
fn tables_keep_name_read_and_write_at_every_width() {
    for width in [1296.0, 760.0, 520.0, 400.0, 330.0] {
        narrow_headers(width);
    }
}

#[test]
fn the_narrow_tables_drop_the_extra_columns_but_keep_the_rows() {
    let mut h = demo(Lang::En, (400.0, 600.0), Preset::Tabs);
    h.state_mut().dock = DockState::new(vec![Pane::Processes(0)]);
    h.run_steps(3);
    assert_eq!(count_label(&h, "IOPS"), 0, "IOPS is dropped when narrow");
    assert!(count_contains(&h, "chrome.exe") >= 1, "the rows stay");
}

#[test]
fn without_administrator_rights_the_ui_says_so_and_offers_the_restart() {
    let h = without_collector(Lang::En, BIG, EtwState::NeedsAdmin);
    assert!(count_label(&h, t(Lang::En, Text::RestartAdmin)) >= 1);
    assert!(h.state().snap.alerts.is_empty());
}

#[test]
fn an_etw_failure_shows_the_error_text() {
    let h = without_collector(Lang::En, BIG, EtwState::Failed("boom-123".into()));
    assert!(count_contains(&h, "boom-123") >= 1);
}

#[test]
fn the_reconcile_line_shows_when_there_is_data_in_every_language_and_hides_without() {
    for lang in Lang::ALL {
        let needle = t(lang, Text::ReconSystem);
        let h = demo(lang, BIG, Preset::Tabs);
        assert!(
            count_contains(&h, needle) >= 1,
            "{lang:?}: the demo disk panel has no reconcile line"
        );
        // the tooltip text is not painted until hovered
        assert!(!painted_texts(&h)
            .iter()
            .any(|x| x == t(lang, Text::ReconTip)));
    }
    // no collector, no file-level bytes: nothing to reconcile, so no line at all
    let h = without_collector(Lang::En, BIG, EtwState::NeedsAdmin);
    assert_eq!(count_contains(&h, t(Lang::En, Text::ReconSystem)), 0);
}

#[test]
fn every_scene_builds_and_draws_something() {
    // no pictures here (fast): only that no scene panics or lays out nothing; the other
    // languages and sizes are covered by `shots`
    let mut runs: Vec<(&str, Lang, (f32, f32))> = SCENES
        .into_iter()
        .filter(|n| *n != "idle-disk")
        .map(|n| (n, Lang::En, BIG))
        .collect();
    runs.extend(Lang::ALL.map(|l| ("findings-cards", l, SMALL)));
    for (name, lang, size) in runs {
        let h = scene(name, lang, size);
        assert!(
            h.query_all_by(|_| true).count() > 5,
            "scene {name} in {lang:?} drew almost nothing"
        );
    }
}

#[test]
fn the_wall_clock_is_fixed_and_only_moves_when_told() {
    crate::clock::reset();
    assert_eq!(now_ms(), crate::clock::TEST_EPOCH_MS);
    // no real time leaks in: two reads with work in between are identical
    let burn: u64 = (0..200_000u64).fold(0, u64::wrapping_add);
    assert!(burn > 0);
    assert_eq!(now_ms(), crate::clock::TEST_EPOCH_MS);
    crate::clock::advance(60_000);
    assert_eq!(now_ms(), crate::clock::TEST_EPOCH_MS + 60_000);
    assert_eq!(
        crate::clock::started_ms(),
        Some(crate::clock::TEST_EPOCH_MS)
    );
    crate::clock::reset();
    assert_eq!(now_ms(), crate::clock::TEST_EPOCH_MS);
}

/// What a scripted session produced: everything a user could see or copy that depends on time.
#[derive(Debug, PartialEq, Eq)]
struct Outcome {
    /// Alert keys in the order the app lists them, at each checkpoint.
    keys: Vec<Vec<String>>,
    banner_texts: Vec<String>,
    hidden_after_dismiss: Vec<String>,
    ignored: Vec<String>,
    copied_full: String,
    copied_safe: String,
    history_len: usize,
    now: u64,
}

/// One scripted session on the demo: wait for alerts, hide one, let the strip expire, ignore a
/// process, undo, read the Findings pane and copy both texts.
fn scripted_session() -> Outcome {
    let mut h = alerted(Lang::En, BIG, Preset::Tabs);
    wait_for(&mut h, |a| a.code == "repeated_read");
    let keys_of = |h: &H| -> Vec<String> {
        h.state()
            .snap
            .alerts
            .iter()
            .map(|a| a.key.clone())
            .collect()
    };
    let mut keys = vec![keys_of(&h)];
    let mut banner_texts = vec![banner_model(&h.state().snap.alerts)
        .map(|b| b.summary)
        .unwrap_or_default()];

    click_contains(&mut h, "Hide for");
    let hidden_after_dismiss: Vec<String> = keys[0]
        .iter()
        .filter(|k| !keys_of(&h).contains(k))
        .cloned()
        .collect();
    keys.push(keys_of(&h));
    pass_time(&mut h, 15);
    keys.push(keys_of(&h));

    open_banner_menu(&mut h, Lang::En);
    click_contains(&mut h, "Ignore ");
    banner_texts.push(
        banner_model(&h.state().snap.alerts)
            .map(|b| b.summary)
            .unwrap_or_default(),
    );
    let ignored = h.state().source.ignored_processes();
    click_exact(&mut h, "Undo");
    keys.push(keys_of(&h));

    show_pane(&mut h, Pane::Findings);
    let full = click_and_copy(&mut h, "Copy all");
    let safe = click_and_copy(&mut h, "Copy without file paths");
    Outcome {
        keys,
        banner_texts,
        hidden_after_dismiss,
        ignored,
        copied_full: full.concat(),
        copied_safe: safe.concat(),
        history_len: h.state().history.len(),
        now: now_ms(),
    }
}

#[test]
fn the_same_scripted_session_gives_identical_results_twice() {
    let first = scripted_session();
    let second = scripted_session();
    assert!(!first.keys[0].is_empty(), "the script saw alerts");
    assert!(!first.copied_full.is_empty() && !first.copied_safe.is_empty());
    assert_eq!(
        first, second,
        "the session depends on something but the script"
    );
}

// ---------------------------------------------------------------------------------------------
// resizable sections of a disk panel (D55)
// ---------------------------------------------------------------------------------------------

/// The disk panel of `disk` in front (the demo's disks are 0 and 1).
fn show_disk(h: &mut H, disk: u32) {
    // alone in the window, so the panel has the whole height
    h.state_mut().dock = DockState::new(vec![Pane::Disk(disk)]);
    h.run_steps(3);
}

/// The splitter handles on screen, top to bottom (graph, processes, files), as rectangles.
fn handle_rects(h: &H, lang: Lang) -> Vec<egui::Rect> {
    let mut v: Vec<egui::Rect> = resize::Section::ALL
        .iter()
        .flat_map(|s| {
            h.query_all_by_label(t(lang, s.name()))
                // the hover tooltip shows the name as a label: only the handles themselves count
                .filter(|n| n.accesskit_node().role() != egui::accesskit::Role::Label)
                .filter_map(|n| n.accesskit_node().bounding_box())
                .map(|b| {
                    egui::Rect::from_min_max(
                        egui::pos2(b.x0 as f32, b.y0 as f32),
                        egui::pos2(b.x1 as f32, b.y1 as f32),
                    )
                })
                .collect::<Vec<_>>()
        })
        .collect();
    v.sort_by(|a, b| a.top().total_cmp(&b.top()));
    v
}

/// Give the keyboard focus to the handle of `s` (the way Tab would).
#[track_caller]
fn focus_handle(h: &mut H, lang: Lang, s: resize::Section) {
    let node = h
        .query_all_by_label(t(lang, s.name()))
        .find(|n| n.accesskit_node().role() != egui::accesskit::Role::Label)
        .unwrap_or_else(|| panic!("no handle {s:?}"));
    node.focus();
    h.run_steps(3);
}

fn press_key_with(h: &mut H, key: egui::Key, modifiers: egui::Modifiers) {
    for pressed in [true, false] {
        h.input_mut().events.push(egui::Event::Key {
            key,
            physical_key: Some(key),
            pressed,
            repeat: false,
            modifiers,
        });
    }
    h.run_steps(3);
}

/// A key pressed and released with synthetic events (never the real keyboard).
fn press_key(h: &mut H, key: egui::Key) {
    for pressed in [true, false] {
        h.input_mut().events.push(egui::Event::Key {
            key,
            physical_key: Some(key),
            pressed,
            repeat: false,
            modifiers: egui::Modifiers::NONE,
        });
    }
    h.step();
}

fn button_event(pos: egui::Pos2, pressed: bool) -> egui::Event {
    egui::Event::PointerButton {
        pos,
        button: egui::PointerButton::Primary,
        pressed,
        modifiers: egui::Modifiers::NONE,
    }
}

/// Drag with a synthetic pointer: press at `from`, move by `dy` in steps, release.
fn drag_by(h: &mut H, from: egui::Pos2, dy: f32) {
    h.input_mut().events.push(egui::Event::PointerMoved(from));
    h.step();
    h.input_mut().events.push(button_event(from, true));
    h.step();
    let steps = 8;
    for i in 1..=steps {
        let to = from + egui::vec2(0.0, dy * i as f32 / steps as f32);
        h.input_mut().events.push(egui::Event::PointerMoved(to));
        h.step();
    }
    let end = from + egui::vec2(0.0, dy);
    h.input_mut().events.push(button_event(end, false));
    h.run_steps(3);
}

/// `secs` seconds of counter traffic on the demo's disks, a MiB each second.
fn disk_traffic(h: &mut H, secs: u32) {
    for _ in 0..secs {
        crate::clock::advance(1000);
        h.state().source.add_disk_traffic(1048576.0);
    }
    h.run_steps(3);
}

/// The notice is drawn whole, inside the window and above the tables.
fn assert_notice_above_the_tables(h: &H, lang: Lang, size: (f32, f32), key: Text) {
    let text = t(lang, key);
    let found: Vec<egui::Rect> = h
        .query_all_by_label_contains(text)
        .filter_map(|n| rect_of(&n))
        .collect();
    assert_eq!(found.len(), 1, "{lang:?} {size:?}: the notice once");
    let notice = found[0];
    let window = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(size.0, size.1));
    assert!(
        window.contains_rect(notice),
        "{lang:?} {size:?}: {notice:?} outside the window"
    );
    // the filter box stands on the heading row of the process table
    let heading = h
        .query_all_by_label_contains(t(lang, Text::ActiveOnly))
        .filter_map(|n| rect_of(&n))
        .map(|r| r.top())
        .fold(f32::INFINITY, f32::min);
    assert!(
        heading.is_finite() && notice.bottom() <= heading,
        "{lang:?} {size:?}: notice {notice:?}, tables at {heading}"
    );
}

/// D112: a disk level that delivers nothing while the disks are busy says so above the tables,
/// and not right after the start, on an idle disk, after an event or at the file level.
#[test]
fn a_silent_disk_level_is_said_above_the_tables_and_only_then() {
    use crate::level::Level;
    for lang in Lang::ALL {
        for size in [BIG, MID] {
            let mut h = demo(lang, size, Preset::Tabs);
            let notice = t(lang, Text::DiskSilentNotice);
            h.state()
                .source
                .set_disk_quiet_since(crate::clock::now_ms());
            disk_traffic(&mut h, 10);
            assert_eq!(count_contains(&h, notice), 0, "right after the start");
            disk_traffic(&mut h, 10);
            assert_notice_above_the_tables(&h, lang, size, Text::DiskSilentNotice);
            // an event arrives
            h.state()
                .source
                .set_disk_quiet_since(crate::clock::now_ms());
            h.run_steps(3);
            assert_eq!(count_contains(&h, notice), 0, "events arrive again");
            // idle: a long quiet without traffic
            crate::clock::advance(600_000);
            h.run_steps(3);
            assert_eq!(count_contains(&h, notice), 0, "an idle disk");
            disk_traffic(&mut h, 20);
            assert_eq!(count_contains(&h, notice), 1);
            h.state_mut().level = Level::File;
            h.run_steps(3);
            assert_eq!(count_contains(&h, notice), 0, "the file level");
        }
    }
}

fn disk_gone() -> diskwatch_etw::session::DiskStatus {
    use diskwatch_etw::session::{DiskStatus, DiskUnavailable};
    DiskStatus::Unavailable(DiskUnavailable::Stopped)
}

/// D112: a disk trace that ended, and `--disk-io` without its events, are said above the tables.
#[test]
fn an_ended_disk_trace_and_sampled_disk_bytes_are_said_above_the_tables() {
    for lang in Lang::ALL {
        for size in [BIG, MID] {
            for (name, key) in [
                ("disk-stopped", Text::DiskStoppedNotice),
                ("disk-sampled", Text::DiskSampledNotice),
            ] {
                let h = scene(name, lang, size);
                assert_notice_above_the_tables(&h, lang, size, key);
            }
        }
    }
}

/// D112: a disk level that could not be started says why above the tables.
#[test]
fn a_disk_level_that_could_not_start_says_why_above_the_tables() {
    use diskwatch_etw::session::DiskUnavailable;
    for lang in Lang::ALL {
        for size in [BIG, MID] {
            for (why, key) in [
                (DiskUnavailable::NoFreeLogger, Text::DiskNoLoggerNotice),
                (DiskUnavailable::Failed, Text::DiskFailedNotice),
            ] {
                let mut h = demo(lang, size, Preset::Tabs);
                h.state().source.set_disk_unavailable(why);
                h.run_steps(3);
                assert_notice_above_the_tables(&h, lang, size, key);
            }
        }
    }
}

/// D112: a disk in a window of its own says it too.
#[test]
fn a_disk_window_shows_the_silent_disk_notice() {
    let mut h = crowded(Lang::En, (760.0, 640.0), Crowded::Window);
    let notice = t(Lang::En, Text::DiskSilentNotice);
    assert_eq!(count_contains(&h, notice), 0);
    h.state()
        .source
        .set_disk_quiet_since(crate::clock::now_ms());
    disk_traffic(&mut h, 20);
    assert_eq!(count_contains(&h, notice), 1);
}

/// D100: one measurement level for every disk, in Settings; the physical disk is the default.
#[test]
fn the_measurement_level_is_one_choice_in_settings_and_the_disk_is_the_default() {
    use crate::level::Level;
    let mut h = demo(Lang::En, BIG, Preset::Tabs);
    h.state_mut().dock = DockState::new(vec![Pane::Disk(0)]);
    h.run_steps(3);
    assert_eq!(h.state().level, Level::Disk);
    let line = t(Lang::En, Text::LevelDiskLine);
    assert!(
        count_contains(&h, line) >= 1,
        "the disk level says so above the tables"
    );
    open_settings(&mut h, Lang::En);
    click_exact(&mut h, "Files");
    h.run_steps(3);
    assert_eq!(h.state().level, Level::File);
    assert_eq!(h.state().source.level_status().wanted, Level::File);
    assert_eq!(
        count_contains(&h, line),
        0,
        "nothing is said at the file level"
    );
    assert_eq!(h.state().saved().level, Some(Level::File));
    click_exact(&mut h, "Physical disk");
    h.run_steps(3);
    assert_eq!(h.state().level, Level::Disk);
    assert!(count_contains(&h, line) >= 1);
}

/// D100: the saved level comes back at the next start, and a missing or bad one is the default.
#[test]
fn the_saved_level_comes_back() {
    use crate::level::Level;
    let dir = temp_dir("level");
    let store = Store::in_dir(dir.clone());
    store
        .save(&Saved {
            level: Some(Level::File),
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
    assert_eq!(h.state().level, Level::File);
    assert_eq!(h.state().source.level_status().wanted, Level::File);
    let bad = Saved::parse(br#"{"version": 1, "level": "cache"}"#);
    assert_eq!(bad.level, None);
}

/// D100: a disk that holds two volumes lets the tables be narrowed to one of them.
#[test]
fn the_volume_choice_narrows_the_tables_of_a_disk_with_two_volumes() {
    use diskwatch_core::aggregate::ProcessRow;
    let mut h = demo(Lang::En, BIG, Preset::Tabs);
    h.state_mut().dock = DockState::new(vec![Pane::Disk(0)]);
    h.run_steps(3);
    let row = |name: &str| ProcessRow {
        pid: 7,
        process: name.into(),
        counters: diskwatch_core::Counters::default(),
    };
    let nested = |name: &str| {
        std::sync::Arc::new(crate::source::DiskTables {
            procs: vec![row(name)],
            ..Default::default()
        })
    };
    {
        let t = h.state_mut().snap.tables.get_mut(&0).expect("disk 0");
        t.procs = vec![row("whole-disk.exe")];
        t.volumes = vec![
            ("C:".into(), nested("on-c.exe")),
            ("D:".into(), nested("on-d.exe")),
        ];
    }
    h.state_mut().paused = true;
    h.run_steps(3);
    assert!(count_contains(&h, "whole-disk.exe") >= 1);
    assert_eq!(count_contains(&h, "on-d.exe"), 0);
    click_exact(&mut h, "D:");
    h.run_steps(3);
    assert!(count_contains(&h, "on-d.exe") >= 1);
    assert_eq!(count_contains(&h, "on-c.exe"), 0);
    assert_eq!(count_contains(&h, "whole-disk.exe"), 0);
    click_exact(&mut h, t(Lang::En, Text::VolumeAll));
    h.run_steps(3);
    assert!(count_contains(&h, "whole-disk.exe") >= 1);
}

/// D86: the border left of a column follows the pointer, the columns before it move with it, and
/// a double click restores the width.
#[test]
fn dragging_a_column_border_resizes_that_column_in_both_tables() {
    for pane in [Pane::Processes(0), Pane::Files(0)] {
        let mut h = demo(Lang::En, BIG, Preset::Tabs);
        h.state_mut().dock = DockState::new(vec![pane]);
        h.run_steps(3);
        let pid = rect_named(&h, "PID");
        // the gap after the PID column is the left border of the Read column
        let border = egui::pos2(pid.right() + 4.0, pid.center().y);
        let by = |h: &mut H, from: egui::Pos2, dx: f32| {
            h.input_mut().events.push(egui::Event::PointerMoved(from));
            h.step();
            h.input_mut().events.push(button_event(from, true));
            h.step();
            for i in 1..=8 {
                let to = from + egui::vec2(dx * i as f32 / 8.0, 0.0);
                h.input_mut().events.push(egui::Event::PointerMoved(to));
                h.step();
            }
            h.input_mut()
                .events
                .push(button_event(from + egui::vec2(dx, 0.0), false));
            h.run_steps(3);
        };
        by(&mut h, border, -40.0);
        let wider = rect_named(&h, "PID");
        assert!(
            (pid.right() - wider.right() - 40.0).abs() <= 2.0,
            "{pane:?}: {pid:?} -> {wider:?}"
        );
        double_click_at(&mut h, border - egui::vec2(40.0, 0.0));
        let back = rect_named(&h, "PID");
        assert!(
            (back.right() - pid.right()).abs() <= 0.5,
            "{pane:?}: {back:?}"
        );
    }
}

/// D86: dragged widths are among the saved choices and come back at the next start.
#[test]
fn column_widths_are_saved_and_come_back() {
    let mut plain = demo(Lang::En, BIG, Preset::Tabs);
    plain.state_mut().dock = DockState::new(vec![Pane::Processes(0)]);
    plain.run_steps(3);
    assert_eq!(plain.state().saved().proc_columns, None, "nothing dragged");
    let default = rect_named(&plain, "PID");

    let dir = temp_dir("columns");
    let store = Store::in_dir(dir.clone());
    let mut widths = crate::column_resize::Extra::default();
    widths[crate::column_resize::Col::Read as usize] = 40.0;
    store
        .save(&Saved {
            proc_columns: Some(widths),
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
    h.state_mut().dock = DockState::new(vec![Pane::Processes(0)]);
    h.run_steps(4);
    let pid = rect_named(&h, "PID");
    assert!(
        (default.right() - pid.right() - 40.0).abs() <= 0.5,
        "{default:?} -> {pid:?}"
    );
    assert_eq!(h.state().saved().proc_columns, Some(widths));
    assert_eq!(h.state().saved().file_columns, None);
}

/// Double-click at `at` (both clicks in one frame, so they count as a double click).
fn double_click_at(h: &mut H, at: egui::Pos2) {
    h.input_mut().events.push(egui::Event::PointerMoved(at));
    h.step();
    for pressed in [true, false, true, false] {
        h.input_mut().events.push(button_event(at, pressed));
    }
    h.run_steps(3);
}

/// Drag handle number `n` (0 graph, 1 processes, 2 files) by `dy`.
#[track_caller]
fn drag_handle(h: &mut H, lang: Lang, n: usize, dy: f32) {
    let rects = handle_rects(h, lang);
    let r = *rects.get(n).unwrap_or_else(|| panic!("no handle {n}"));
    drag_by(h, r.center(), dy);
}

fn sizes(h: &H, disk: u32) -> SectionHeights {
    h.state()
        .panels
        .get(&disk)
        .map(|p| p.sizes)
        .unwrap_or_default()
}

#[test]
fn a_disk_panel_has_three_named_handles_with_a_tall_hit_area_and_no_size_before_a_drag() {
    for lang in Lang::ALL {
        let mut h = demo(lang, BIG, Preset::Tabs);
        show_disk(&mut h, 0);
        let rects = handle_rects(&h, lang);
        assert_eq!(rects.len(), 3, "{lang:?}");
        assert_eq!(sizes(&h, 0), SectionHeights::default());
        for r in &rects {
            assert!(
                (10.0..=14.0).contains(&r.height()),
                "{lang:?}: hit area {} px tall (D101: about 12)",
                r.height()
            );
        }
        // each handle has its own accessible name
        let names: Vec<&str> = resize::Section::ALL
            .iter()
            .map(|s| t(lang, s.name()))
            .collect();
        for (i, a) in names.iter().enumerate() {
            for b in &names[i + 1..] {
                assert_ne!(a, b, "{lang:?}: two handles share a name");
            }
        }
    }
}

fn panel_shown(h: &H, disk: u32) -> [f32; 3] {
    h.state().panels[&disk].shown
}

#[test]
fn dragging_the_graph_handle_moves_the_line_to_the_processes_and_keeps_the_total() {
    let mut h = demo(Lang::En, BIG, Preset::Tabs);
    show_disk(&mut h, 0);
    let before = handle_rects(&h, Lang::En);
    let (g0, p0) = (panel_shown(&h, 0)[0], panel_shown(&h, 0)[1]);
    drag_handle(&mut h, Lang::En, 0, 40.0);
    let g = sizes(&h, 0).graph.expect("the graph height was set");
    let p = sizes(&h, 0)
        .procs
        .expect("the next section gave the height");
    assert!((g - (g0 + 40.0)).abs() < 12.0, "graph {g}");
    assert!(
        (g + p - (g0 + p0)).abs() < 0.5,
        "the total changed: {g} + {p}"
    );
    assert_eq!(
        sizes(&h, 0).files,
        None,
        "the section after the pair is untouched"
    );
    let after = handle_rects(&h, Lang::En);
    assert!(
        after[0].top() > before[0].top() + 20.0,
        "the graph handle moved down: {before:?} -> {after:?}"
    );
    for i in [1, 2] {
        assert!(
            (after[i].top() - before[i].top()).abs() < 6.0,
            "the handles below stay: {before:?} -> {after:?}"
        );
    }
    drag_handle(&mut h, Lang::En, 0, -1000.0);
    assert_eq!(sizes(&h, 0).graph, Some(resize::GRAPH_MIN));
    let total = g0 + p0;
    drag_handle(&mut h, Lang::En, 0, 3000.0);
    let (g, p) = (sizes(&h, 0).graph.unwrap(), sizes(&h, 0).procs.unwrap());
    assert!(
        (p - resize::TABLE_MIN).abs() < 0.5,
        "processes keep two rows: {p}"
    );
    assert!((g + p - total).abs() < 0.5, "{g} + {p} vs {total}");
}

#[test]
fn dragging_the_table_handles_trades_height_between_the_tables_and_clamps() {
    let mut h = demo(Lang::En, BIG, Preset::Tabs);
    show_disk(&mut h, 0);
    // the last handle has nobody to trade with: only the files change
    drag_handle(&mut h, Lang::En, 2, 60.0);
    assert!(sizes(&h, 0).files.is_some());
    assert_eq!(sizes(&h, 0).procs, None);
    drag_handle(&mut h, Lang::En, 2, -3000.0);
    assert_eq!(sizes(&h, 0).files, Some(resize::TABLE_MIN));
    // processes <-> files: the total of the two stays
    let total = panel_shown(&h, 0)[1] + panel_shown(&h, 0)[2];
    drag_handle(&mut h, Lang::En, 1, -3000.0);
    let (p, f) = (sizes(&h, 0).procs.unwrap(), sizes(&h, 0).files.unwrap());
    assert_eq!(p, resize::TABLE_MIN);
    assert!((p + f - total).abs() < 0.5, "{p} + {f} vs {total}");
    let mid = handle_rects(&h, Lang::En);
    drag_handle(&mut h, Lang::En, 1, 100.0);
    let (p, f) = (sizes(&h, 0).procs.unwrap(), sizes(&h, 0).files.unwrap());
    let want = (resize::TABLE_MIN + 100.0).min(total - resize::TABLE_MIN);
    assert!((p - want).abs() < 12.0, "procs {p}, wanted {want}");
    assert!((p + f - total).abs() < 0.5, "{p} + {f} vs {total}");
    let after = handle_rects(&h, Lang::En);
    assert!(
        (after[2].top() - mid[2].top()).abs() < 6.0,
        "the files handle stays where it was: the height moved between the tables"
    );
    // neither table goes below two rows, nor beyond the sum
    drag_handle(&mut h, Lang::En, 1, 5000.0);
    let (p, f) = (sizes(&h, 0).procs.unwrap(), sizes(&h, 0).files.unwrap());
    assert!(
        (f - resize::TABLE_MIN).abs() < 0.5,
        "files keep two rows: {f}"
    );
    assert!((p + f - total).abs() < 0.5);
}

#[test]
fn double_click_home_and_enter_reset_the_heights() {
    let mut h = demo(Lang::En, BIG, Preset::Tabs);
    show_disk(&mut h, 0);
    drag_handle(&mut h, Lang::En, 0, 50.0);
    drag_handle(&mut h, Lang::En, 1, 30.0);
    assert!(sizes(&h, 0).graph.is_some() && sizes(&h, 0).procs.is_some());
    let r = handle_rects(&h, Lang::En)[0];
    double_click_at(&mut h, r.center());
    assert_eq!(sizes(&h, 0), SectionHeights::default(), "double-click");
    for key in [egui::Key::Home, egui::Key::Enter] {
        drag_handle(&mut h, Lang::En, 1, 30.0);
        assert!(sizes(&h, 0).procs.is_some());
        focus_handle(&mut h, Lang::En, resize::Section::Procs);
        press_key_with(&mut h, key, egui::Modifiers::NONE);
        assert_eq!(sizes(&h, 0), SectionHeights::default(), "{key:?}");
    }
}

#[test]
fn a_focused_handle_resizes_with_the_arrow_keys_and_shift_takes_bigger_steps() {
    let mut h = demo(Lang::En, BIG, Preset::Tabs);
    show_disk(&mut h, 0);
    focus_handle(&mut h, Lang::En, resize::Section::Procs);
    let [_, p0, f0] = panel_shown(&h, 0);
    press_key_with(&mut h, egui::Key::ArrowDown, egui::Modifiers::NONE);
    let (p, f) = (sizes(&h, 0).procs.unwrap(), sizes(&h, 0).files.unwrap());
    assert!(
        (p - (p0 + resize::KEY_STEP)).abs() < 0.5,
        "down: {p0} -> {p}"
    );
    assert!(
        (f - (f0 - resize::KEY_STEP)).abs() < 0.5,
        "the files give it: {f0} -> {f}"
    );
    press_key_with(&mut h, egui::Key::ArrowUp, egui::Modifiers::SHIFT);
    let p2 = sizes(&h, 0).procs.unwrap();
    assert!(
        (p2 - (p - resize::KEY_STEP_BIG)).abs() < 0.5,
        "Shift+Up: {p} -> {p2}"
    );
    // the arrows did not also move a selected table row
    assert!(sel(&h, 0).is_none());
}

#[test]
fn the_context_menu_fits_one_section_or_resets_them_all() {
    let mut h = demo(Lang::En, BIG, Preset::Tabs);
    show_disk(&mut h, 0);
    drag_handle(&mut h, Lang::En, 1, 40.0);
    assert!(sizes(&h, 0).procs.is_some() && sizes(&h, 0).files.is_some());
    let at = handle_rects(&h, Lang::En)[1].center();
    right_click(&mut h, at);
    click_exact(&mut h, t(Lang::En, Text::FitToContent));
    assert_eq!(
        sizes(&h, 0).procs,
        None,
        "processes fit their content again"
    );
    assert!(sizes(&h, 0).files.is_some(), "the files stay as set");
    let at = handle_rects(&h, Lang::En)[2].center();
    right_click(&mut h, at);
    click_exact(&mut h, t(Lang::En, Text::ResetHeights));
    assert_eq!(sizes(&h, 0), SectionHeights::default());
    // the graph has no content to fit: its menu offers only Reset
    let at = handle_rects(&h, Lang::En)[0].center();
    right_click(&mut h, at);
    assert_eq!(count_label(&h, t(Lang::En, Text::FitToContent)), 0);
    assert_eq!(count_label(&h, t(Lang::En, Text::ResetHeights)), 1);
}

#[test]
fn the_sizes_belong_to_one_disk_and_survive_moving_the_panel() {
    let mut h = demo(Lang::En, BIG, Preset::Tabs);
    show_disk(&mut h, 0);
    drag_handle(&mut h, Lang::En, 0, 50.0);
    let chosen = sizes(&h, 0);
    assert!(chosen.graph.is_some());
    show_disk(&mut h, 1);
    assert_eq!(sizes(&h, 1), SectionHeights::default(), "disk 1 untouched");
    // closing and re-creating the panel (or showing it in a window) keeps the heights
    h.state_mut().dock = DockState::new(vec![Pane::Storage]);
    h.run_steps(2);
    show_disk(&mut h, 0);
    assert_eq!(sizes(&h, 0), chosen);
}

#[test]
fn a_collapsed_section_has_no_handle() {
    let mut h = demo(Lang::En, BIG, Preset::Tabs);
    show_disk(&mut h, 0);
    assert_eq!(handle_rects(&h, Lang::En).len(), 3);
    click_contains(&mut h, &stem(Lang::En, Text::ProcessesHeader));
    assert_eq!(handle_rects(&h, Lang::En).len(), 2, "processes collapsed");
    click_contains(&mut h, &stem(Lang::En, Text::FilesHeader));
    assert_eq!(handle_rects(&h, Lang::En).len(), 1, "both collapsed");
    click_contains(&mut h, &stem(Lang::En, Text::ProcessesHeader));
    assert_eq!(handle_rects(&h, Lang::En).len(), 2, "processes open again");
}

#[test]
fn a_short_window_scrolls_instead_of_overlapping() {
    let mut h = demo(Lang::En, (760.0, 330.0), Preset::Tabs);
    show_disk(&mut h, 0);
    let r = handle_rects(&h, Lang::En);
    assert_eq!(r.len(), 3);
    for w in r.windows(2) {
        assert!(w[1].top() >= w[0].bottom(), "handles overlap: {r:?}");
    }
    // dragging everything to the maximum in a short window stays bounded and does not panic
    let mut h = demo(Lang::En, (760.0, 520.0), Preset::Tabs);
    show_disk(&mut h, 0);
    drag_handle(&mut h, Lang::En, 0, 3000.0);
    let g = sizes(&h, 0).graph.expect("graph size");
    assert!(g <= 520.0, "graph {g}");
    let r = handle_rects(&h, Lang::En);
    assert_eq!(r.len(), 3, "still three handles: {r:?}");
}

#[test]
fn the_resize_hint_is_translated() {
    let en = t(Lang::En, Text::ResizeHint);
    for lang in [Lang::Vi, Lang::Zh, Lang::Ja] {
        assert_ne!(t(lang, Text::ResizeHint), en);
    }
}

// ---------------------------------------------------------------------------------------------
// Settings sheet and "Remember settings" (D59)
// ---------------------------------------------------------------------------------------------

use crate::settings::{Appearance, Loaded, Remember, Saved, Store};

/// A fresh empty folder under the system temp dir (never the real diskwatch folder).
fn temp_dir(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("dw-ui-check-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("temp dir");
    d
}

fn entries(dir: &std::path::Path) -> usize {
    std::fs::read_dir(dir).map_or(0, Iterator::count)
}

/// Give the app a settings folder (an empty temp one, or the one passed).
fn with_store(h: &mut H, dir: &std::path::Path) {
    h.state_mut().remember = Remember::new(Some(Store::in_dir(dir.to_path_buf())));
}

/// Run frames until the sheet has finished sliding (bounded).
fn settle(h: &mut H) {
    h.run_steps(12);
}

fn open_settings(h: &mut H, lang: Lang) {
    click_exact(h, t(lang, Text::SettingsTitle));
    settle(h);
    assert!(h.state().settings_open, "the gear opens the sheet");
}

/// Scroll the open Settings sheet down by `points` with a synthetic wheel event over it.
fn scroll_sheet(h: &mut H, (w, hgt): (f32, f32), points: f32) {
    let input = h.input_mut();
    input
        .events
        .push(egui::Event::PointerMoved(egui::pos2(w - 120.0, hgt * 0.5)));
    input.events.push(egui::Event::MouseWheel {
        unit: egui::MouseWheelUnit::Point,
        delta: egui::vec2(0.0, -points),
        modifiers: egui::Modifiers::NONE,
    });
    h.run_steps(6);
}

/// The demo with the sheet open, scrolled down by `points` (0 = top).
fn settings_scene(lang: Lang, size: (f32, f32), look: Appearance, points: f32) -> H {
    let mut h = demo(lang, size, Preset::Tabs);
    // a made-up folder: nothing is ever written to it (the scene never turns Remember on)
    h.state_mut().remember = Remember::new(Some(Store::in_dir(std::path::PathBuf::from(
        r"C:\Users\you\AppData\Local\diskwatch",
    ))));
    h.state_mut().appearance = look;
    h.run_steps(3);
    open_settings(&mut h, lang);
    if points > 0.0 {
        let (w, hgt) = size;
        let input = h.input_mut();
        input
            .events
            .push(egui::Event::PointerMoved(egui::pos2(w - 120.0, hgt * 0.5)));
        input.events.push(egui::Event::MouseWheel {
            unit: egui::MouseWheelUnit::Point,
            delta: egui::vec2(0.0, -points),
            modifiers: egui::Modifiers::NONE,
        });
        h.run_steps(6);
    }
    h
}

#[test]
fn the_toolbar_is_short_and_the_gear_opens_and_closes_the_sheet() {
    let mut h = demo(Lang::En, BIG, Preset::Tabs);
    // the switches of the sheet are not in the toolbar
    for gone in [
        "Show alerts",
        "Same scale for all disks",
        "Flash the taskbar",
    ] {
        assert_eq!(count_label(&h, gone), 0, "{gone} is only in the sheet");
    }
    // what stays
    for kept in ["Restore layout", "5s", "10s", "30s", "60s", "Settings"] {
        assert_eq!(count_label(&h, kept), 1, "{kept} stays in the toolbar");
    }
    assert!(!h.state().settings_open);
    assert_eq!(count_label(&h, "Remember settings"), 0);

    // button
    open_settings(&mut h, Lang::En);
    assert_eq!(count_label(&h, "Remember settings"), 1);
    click_exact(&mut h, "Done");
    settle(&mut h);
    assert!(!h.state().settings_open, "Done closes");
    assert_eq!(count_label(&h, "Remember settings"), 0, "and it slid away");

    // Esc
    open_settings(&mut h, Lang::En);
    press_key(&mut h, egui::Key::Escape);
    settle(&mut h);
    assert!(!h.state().settings_open, "Esc closes");

    // the dimmed window behind (its accessible name)
    open_settings(&mut h, Lang::En);
    click_exact(&mut h, "Close settings");
    settle(&mut h);
    assert!(!h.state().settings_open, "the scrim closes");

    // a real pointer click outside the sheet (left of it) closes it ...
    open_settings(&mut h, Lang::En);
    let outside = egui::pos2(100.0, 400.0);
    h.input_mut()
        .events
        .push(egui::Event::PointerMoved(outside));
    h.step();
    h.input_mut().events.push(button_event(outside, true));
    h.step();
    h.input_mut().events.push(button_event(outside, false));
    settle(&mut h);
    assert!(!h.state().settings_open, "a click outside closes");

    // ... and a click on the empty header of the sheet does not
    open_settings(&mut h, Lang::En);
    let inside = egui::pos2(BIG.0 - SHEET_W_FOR_TEST + 120.0, 26.0);
    h.input_mut().events.push(egui::Event::PointerMoved(inside));
    h.step();
    h.input_mut().events.push(button_event(inside, true));
    h.step();
    h.input_mut().events.push(button_event(inside, false));
    settle(&mut h);
    assert!(
        h.state().settings_open,
        "a click inside the sheet keeps it open"
    );
}

const SHEET_W_FOR_TEST: f32 = crate::settings_ui::SHEET_W;

#[test]
fn the_toolbar_segmented_window_changes_the_averaging_window() {
    let mut h = demo(Lang::En, BIG, Preset::Tabs);
    assert_eq!(h.state().window, 5);
    click_exact(&mut h, "30s");
    assert_eq!(h.state().window, 30);
    click_exact(&mut h, "5s");
    assert_eq!(h.state().window, 5);
}

#[test]
fn the_switches_change_the_state_they_stand_for() {
    let mut h = demo(Lang::En, BIG, Preset::Tabs);
    open_settings(&mut h, Lang::En);
    let s = h.state();
    assert!(s.alerts_on && s.flash && !s.same_scale && !s.hint_dismissed);

    click_exact(&mut h, "Show alerts");
    assert!(!h.state().alerts_on);
    click_exact(&mut h, "Show alerts");
    assert!(h.state().alerts_on);

    click_exact(&mut h, "Flash the taskbar");
    assert!(!h.state().flash);
    click_exact(&mut h, "Flash the taskbar");
    assert!(h.state().flash);

    click_exact(&mut h, "Same scale for all disks");
    assert!(h.state().same_scale);
    click_exact(&mut h, "Same scale for all disks");
    assert!(!h.state().same_scale);

    click_exact(&mut h, "Show tips");
    assert!(
        h.state().hint_dismissed,
        "tips off = the bottom tip is hidden"
    );
    click_exact(&mut h, "Show tips");
    assert!(!h.state().hint_dismissed);

    // the demo has no alert log: the switch is disabled and stays put
    let before = h.state().log_on;
    click_exact(&mut h, "Log alerts to a file");
    assert_eq!(
        h.state().log_on,
        before,
        "a disabled switch does not change"
    );

    // Flash is disabled while alerts are hidden
    click_exact(&mut h, "Show alerts");
    click_exact(&mut h, "Flash the taskbar");
    assert!(h.state().flash, "flash stays while alerts are hidden");
}

#[test]
fn a_hidden_alerts_switch_puts_a_dot_on_the_gear() {
    // the dot is painted; the tooltip carries the reason: check the model that feeds both
    let mut h = demo(Lang::En, BIG, Preset::Tabs);
    assert!(h.state().alerts_on, "no dot by default");
    open_settings(&mut h, Lang::En);
    click_exact(&mut h, "Show alerts");
    assert!(
        !h.state().alerts_on,
        "this is what puts the dot on the gear"
    );
}

#[test]
fn the_language_segmented_control_switches_every_text() {
    let mut h = demo(Lang::En, BIG, Preset::Tabs);
    open_settings(&mut h, Lang::En);
    assert_eq!(count_label(&h, "Restore layout"), 1);
    click_exact(&mut h, Lang::Vi.name());
    assert_eq!(h.state().lang, Lang::Vi);
    assert_eq!(count_label(&h, "Restore layout"), 0);
    assert_eq!(count_label(&h, t(Lang::Vi, Text::RestoreLayout)), 1);
    assert_eq!(
        count_label(&h, t(Lang::Vi, Text::RememberLabel)),
        1,
        "the sheet follows"
    );
    for lang in [Lang::Zh, Lang::Ja, Lang::En] {
        let name = picker_name(&h, lang);
        click_exact(&mut h, name);
        assert_eq!(h.state().lang, lang);
        assert_eq!(count_label(&h, t(lang, Text::RestoreLayout)), 1);
    }
}

#[test]
fn the_profile_list_selects_one_and_the_findings_line_follows() {
    use diskwatch_core::profile::Profile;
    let mut h = demo(Lang::En, BIG, Preset::Tabs);
    assert_eq!(h.state().profile.choice, ProfileChoice::Auto);
    let auto = h.state().ai.thresholds.clone();
    open_settings(&mut h, Lang::En);
    // Auto says what it detected (nothing in demo mode, so Standard)
    assert_eq!(count_label(&h, "Auto (Standard)"), 1);

    click_exact(&mut h, "NVMe");
    assert_eq!(
        h.state().profile.choice,
        ProfileChoice::Fixed(Profile::Nvme)
    );
    assert_ne!(
        h.state().ai.thresholds,
        auto,
        "the levels follow the profile"
    );
    click_exact(&mut h, "Standard");
    assert_eq!(
        h.state().profile.choice,
        ProfileChoice::Fixed(Profile::Standard)
    );
    click_exact(&mut h, "Auto (Standard)");
    assert_eq!(h.state().profile.choice, ProfileChoice::Auto);
    assert_eq!(h.state().ai.thresholds, auto);

    click_exact(&mut h, "NVMe");
    click_exact(&mut h, "Done");
    settle(&mut h);
    show_pane(&mut h, Pane::Findings);
    assert!(
        count_contains(&h, "Threshold profile: NVMe") >= 1,
        "the Findings header names the profile"
    );
}

#[test]
fn the_appearance_control_switches_the_theme() {
    let mut h = demo(Lang::En, BIG, Preset::Tabs);
    open_settings(&mut h, Lang::En);
    click_exact(&mut h, "Light");
    assert_eq!(h.state().appearance, Appearance::Light);
    h.run_steps(2);
    assert!(!h.ctx.style().visuals.dark_mode, "light theme is in force");
    click_exact(&mut h, "Dark");
    h.run_steps(2);
    assert!(h.ctx.style().visuals.dark_mode);
    click_exact(&mut h, "System");
    assert_eq!(h.state().appearance, Appearance::System);
}

#[test]
fn the_table_units_control_moves_the_unit_to_the_header() {
    use crate::units::ByteUnits;
    let mut h = demo(Lang::En, BIG, Preset::Tabs);
    h.state_mut().dock = DockState::new(vec![Pane::Processes(0)]);
    h.run_steps(3);
    assert_eq!(h.state().units, ByteUnits::Cell);
    assert_eq!(
        count_contains(
            &h,
            "Read
MB/s"
        ),
        0
    );
    open_settings(&mut h, Lang::En);
    click_exact(&mut h, "MB");
    assert_eq!(h.state().units, ByteUnits::Mb);
    h.run_steps(3);
    assert!(
        count_contains(
            &h,
            "Read
MB/s"
        ) >= 1,
        "fixed MB header"
    );
    click_exact(&mut h, "Per column");
    assert_eq!(h.state().units, ByteUnits::Column);
    click_exact(&mut h, "In cells");
    h.run_steps(3);
    assert_eq!(
        count_contains(
            &h,
            "Read
MB/s"
        ),
        0
    );
}

#[test]
fn light_mode_draws_every_main_scene_without_panicking() {
    for name in ["light-banner", "light-findings"] {
        let h = scene(name, Lang::En, BIG);
        assert!(!h.ctx.style().visuals.dark_mode, "{name}");
        assert!(h.query_all_by(|_| true).count() > 5, "{name}");
    }
}

#[test]
fn remember_off_writes_nothing_and_on_writes_and_off_deletes() {
    let dir = temp_dir("remember");
    let mut h = demo(Lang::En, BIG, Preset::Tabs);
    with_store(&mut h, &dir);
    open_settings(&mut h, Lang::En);
    assert!(!h.state().remember.is_on());
    // change things while it is off: the folder stays empty however long it runs
    click_exact(&mut h, Lang::Vi.name());
    click_exact(&mut h, &window_label(Lang::Vi, 30));
    pass_time(&mut h, 20);
    assert_eq!(entries(&dir), 0, "nothing is written while Remember is off");

    let remember = t(Lang::Vi, Text::RememberLabel);
    click_exact(&mut h, remember);
    assert!(h.state().remember.is_on());
    let file = dir.join("settings.json");
    assert!(file.is_file(), "turning it on writes at once");
    let Loaded::Present(saved) = Store::in_dir(dir.clone()).load() else {
        panic!("file missing")
    };
    assert_eq!(saved.lang, Some(Lang::Vi));
    assert_eq!(saved.window, Some(30));

    // a later change is written after the debounce, not before
    let name = picker_name(&h, Lang::Ja);
    click_exact(&mut h, name);
    let Loaded::Present(early) = Store::in_dir(dir.clone()).load() else {
        panic!("file missing")
    };
    assert_eq!(early.lang, Some(Lang::Vi), "debounced: not written yet");
    pass_time(&mut h, 5);
    let Loaded::Present(later) = Store::in_dir(dir.clone()).load() else {
        panic!("file missing")
    };
    assert_eq!(later.lang, Some(Lang::Ja));

    click_exact(&mut h, t(Lang::Ja, Text::RememberLabel));
    assert!(!h.state().remember.is_on());
    assert_eq!(entries(&dir), 1, "only the note that it is off is left");
    assert!(dir.join(crate::settings::OFF_NAME).is_file());
    click_exact(&mut h, Lang::En.name());
    pass_time(&mut h, 20);
    assert_eq!(entries(&dir), 1, "and nothing is written afterwards");
    let _ = std::fs::remove_dir_all(dir);
}

/// D64: the footnote of Remember settings says exactly what the file holds and that the alert
/// log and the error log are other files with their own controls.
#[test]
fn the_remember_note_says_what_the_file_holds_and_names_the_separate_logs() {
    for lang in Lang::ALL {
        let note = t(lang, Text::NoteRemember);
        assert!(note.contains("{}"), "{lang:?} shows the file path");
        assert!(
            note.contains("--no-error-log"),
            "{lang:?} says how to turn the error log off"
        );
        assert!(
            note.contains(t(lang, Text::LogAlerts)),
            "{lang:?} names the alert log switch by its label"
        );
    }
    let en = t(Lang::En, Text::NoteRemember);
    for want in [
        "layout preset",
        "graph scale",
        "section heights",
        "threshold profile",
        "never process names, file paths, alerts or filters",
        "the alert log and the error log are separate files",
    ] {
        assert!(en.contains(want), "{want:?} in {en:?}");
    }
    assert!(!en.contains("It never saves"), "the old overclaim is gone");
    // and the sheet really shows it
    let mut h = demo(Lang::En, BIG, Preset::Tabs);
    with_store(&mut h, &temp_dir("remember-note"));
    open_settings(&mut h, Lang::En);
    assert_eq!(count_contains(&h, "layout preset"), 1);
    assert_eq!(count_contains(&h, "separate files"), 1);
}

#[test]
fn without_a_settings_folder_the_remember_switch_is_disabled() {
    let mut h = demo(Lang::En, BIG, Preset::Tabs);
    assert!(!h.state().remember.available());
    open_settings(&mut h, Lang::En);
    click_exact(&mut h, "Remember settings");
    assert!(!h.state().remember.is_on(), "nothing to write to");
}

#[test]
fn saved_settings_come_back_at_the_next_start() {
    use diskwatch_core::profile::Profile;
    let dir = temp_dir("restart");
    let store = Store::in_dir(dir.clone());
    store
        .save(&Saved {
            lang: Some(Lang::Vi),
            appearance: Some(Appearance::Light),
            profile: Some(ProfileChoice::Fixed(Profile::Nvme)),
            window: Some(30),
            alerts_on: Some(false),
            flash: Some(false),
            same_scale: Some(true),
            show_tips: Some(false),
            sizes: SectionHeights {
                graph: Some(150.0),
                procs: None,
                files: None,
            },
            preset: Some(Preset::Monitor),
            ..Saved::default()
        })
        .unwrap();
    fresh_clock();
    let app = App::new(
        true,
        Preset::SideBySide,
        Vec::new(),
        Lang::En,
        ProfileChoice::Auto,
    )
    .with_settings(Some(store), crate::app::Given::default());
    let mut h = harness_for(app, BIG);
    h.run_steps(4);
    let s = h.state();
    assert_eq!(s.lang, Lang::Vi);
    assert_eq!(s.appearance, Appearance::Light);
    assert_eq!(s.profile.choice, ProfileChoice::Fixed(Profile::Nvme));
    assert_eq!(s.window, 30);
    assert!(!s.alerts_on && !s.flash && s.same_scale && s.hint_dismissed);
    assert_eq!(s.current_preset, Preset::Monitor);
    assert!(s.remember.is_on(), "the file existing is the switch");
    assert!(!h.ctx.style().visuals.dark_mode, "light was applied");
    assert_eq!(
        s.panels.get(&0).map(|p| p.sizes.graph),
        Some(Some(150.0)),
        "a new panel starts with the remembered heights"
    );
    assert!(
        h.state().dock.find_tab(&Pane::Files(0)).is_some(),
        "Monitor layout built"
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn command_line_flags_win_over_the_file_and_the_file_keeps_its_own_value() {
    let dir = temp_dir("flags");
    let store = Store::in_dir(dir.clone());
    store
        .save(&Saved {
            lang: Some(Lang::Vi),
            window: Some(30),
            preset: Some(Preset::Monitor),
            ..Saved::default()
        })
        .unwrap();
    fresh_clock();
    let given = crate::app::Given {
        lang: true,
        profile: false,
        preset: true,
    };
    let app = App::new(
        true,
        Preset::Tabs,
        Vec::new(),
        Lang::Ja,
        ProfileChoice::Auto,
    )
    .with_settings(Some(store.clone()), given);
    let mut h = harness_for(app, BIG);
    h.run_steps(4);
    assert_eq!(h.state().lang, Lang::Ja, "--lang wins");
    assert_eq!(h.state().current_preset, Preset::Tabs, "--tabs wins");
    assert_eq!(
        h.state().window,
        30,
        "no flag for this one: the file decides"
    );
    // the session runs on; the flag's value is not written over the file's
    pass_time(&mut h, 20);
    let Loaded::Present(now) = store.load() else {
        panic!("file missing")
    };
    assert_eq!(now.lang, Some(Lang::Vi), "the file keeps its language");
    assert_eq!(now.preset, Some(Preset::Monitor));
    // once the user picks a language in the sheet, that is what is remembered
    open_settings(&mut h, Lang::Ja);
    let name = picker_name(&h, Lang::Zh);
    click_exact(&mut h, name);
    pass_time(&mut h, 5);
    let Loaded::Present(now) = store.load() else {
        panic!("file missing")
    };
    assert_eq!(now.lang, Some(Lang::Zh));
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn a_corrupt_settings_file_starts_with_defaults_and_does_not_crash() {
    let dir = temp_dir("corrupt");
    std::fs::write(dir.join("settings.json"), "{ not json at all").unwrap();
    fresh_clock();
    let app = App::new(
        true,
        Preset::Tabs,
        Vec::new(),
        Lang::En,
        ProfileChoice::Auto,
    )
    .with_settings(
        Some(Store::in_dir(dir.clone())),
        crate::app::Given::default(),
    );
    let mut h = harness_for(app, BIG);
    h.run_steps(4);
    assert_eq!(h.state().lang, Lang::En);
    assert_eq!(h.state().window, 5);
    assert!(h.state().alerts_on);
    // the file is rewritten as a valid one after the debounce
    pass_time(&mut h, 5);
    assert!(matches!(
        Store::in_dir(dir.clone()).load(),
        Loaded::Present(s) if s.lang == Some(Lang::En)
    ));
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn what_is_saved_never_contains_names_paths_alerts_or_filters() {
    let dir = temp_dir("privacy");
    let mut h = alerted(Lang::En, BIG, Preset::Tabs);
    with_store(&mut h, &dir);
    // fill the state with sentinel strings everywhere text can live
    {
        let a = h.state_mut();
        a.panels.entry(0).or_default().filter = "SENTINEL-FILTER.exe".into();
        a.ai.api_key = "SENTINEL-API-KEY".into();
        a.ai.answer = "SENTINEL-ANSWER".into();
        a.source.ignore_process("SENTINEL-IGNORED.exe");
    }
    h.run_steps(2);
    let sentinels = [
        "SENTINEL",
        r"C:\",
        "svchost",
        "warp-svc",
        "Cloudflare",
        "repeated_read",
        "sustained_io",
    ];
    let processes: Vec<String> = h
        .state()
        .snap
        .alerts
        .iter()
        .flat_map(|a| {
            [
                a.process.clone(),
                a.file.clone().unwrap_or_default(),
                a.key.clone(),
            ]
        })
        .filter(|s| !s.is_empty())
        .collect();
    assert!(
        !processes.is_empty(),
        "the demo has alerts with names and files"
    );

    open_settings(&mut h, Lang::En);
    click_exact(&mut h, "Remember settings");
    pass_time(&mut h, 10);
    let text = std::fs::read_to_string(dir.join("settings.json")).expect("the file");
    for bad in sentinels.iter().map(|s| s.to_string()).chain(processes) {
        assert!(
            !text.contains(&bad),
            "{bad:?} leaked into the file:\n{text}"
        );
    }
    let direct = h.state().saved().to_json();
    assert!(!direct.contains("SENTINEL"));
    assert!(text.contains("\"version\": 1"), "{text}");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn dragged_section_heights_are_remembered_and_start_new_panels() {
    let dir = temp_dir("heights");
    let mut h = demo(Lang::En, BIG, Preset::Tabs);
    with_store(&mut h, &dir);
    h.state_mut().remember.enable(&Saved::default());
    show_disk(&mut h, 0);
    drag_handle(&mut h, Lang::En, 0, 60.0);
    let graph = sizes(&h, 0).graph.expect("dragged");
    pass_time(&mut h, 5);
    let Loaded::Present(saved) = Store::in_dir(dir.clone()).load() else {
        panic!("file missing")
    };
    assert_eq!(saved.sizes.graph, Some(graph));
    let _ = std::fs::remove_dir_all(dir);
}

thread_local! {
    static OPENED: std::cell::RefCell<Vec<std::path::PathBuf>> = const { std::cell::RefCell::new(Vec::new()) };
}

fn record_open(dir: &std::path::Path) {
    OPENED.with(|o| o.borrow_mut().push(dir.to_path_buf()));
}

#[test]
fn open_folder_and_copy_in_the_sheet_do_what_they_say() {
    let dir = temp_dir("folder");
    let mut h = demo(Lang::En, BIG, Preset::Tabs);
    with_store(&mut h, &dir);
    h.state_mut().open_folder = record_open;
    OPENED.with(|o| o.borrow_mut().clear());
    open_settings(&mut h, Lang::En);
    click_exact(&mut h, "Open folder");
    assert_eq!(OPENED.with(|o| o.borrow().clone()), vec![dir.clone()]);

    let copied = click_and_copy(&mut h, "Copy");
    assert_eq!(copied.len(), 1, "{copied:?}");
    assert!(copied[0].starts_with("Version: "), "{}", copied[0]);
    assert!(copied[0].contains("Commit: "), "{}", copied[0]);
    assert_eq!(count_label(&h, "Copied"), 1, "the button confirms");
    assert_eq!(entries(&dir), 0, "neither writes a file");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn the_sheet_fits_a_narrow_window_in_every_language() {
    for lang in Lang::ALL {
        let mut h = demo(lang, SMALL, Preset::Tabs);
        open_settings(&mut h, lang);
        let done = h
            .query_all_by_label(t(lang, Text::SettingsDone))
            .next()
            .and_then(|n| n.accesskit_node().bounding_box())
            .expect("Done is on screen");
        assert!(done.x1 <= f64::from(SMALL.0), "{lang:?} Done at {done:?}");
        assert!(done.x0 >= 0.0);
        // the header lines up with the column of cards: Done ends where the cards end
        let card = h
            .query_all_by_label(t(lang, Text::AlertsSwitch))
            .next()
            .and_then(|n| n.accesskit_node().bounding_box())
            .expect("a row is on screen");
        assert!(
            done.x1 < f64::from(SMALL.0) - 40.0,
            "{lang:?} Done is inset like the column: {done:?}"
        );
        assert!(card.x0 > 40.0, "{lang:?} the column is inset: {card:?}");
        for text in [Text::AlertsSwitch, Text::SameScale, Text::RememberLabel] {
            let b = h
                .query_all_by_label(t(lang, text))
                .next()
                .and_then(|n| n.accesskit_node().bounding_box())
                .unwrap_or_else(|| panic!("{lang:?} {text:?} missing"));
            assert!(
                b.x0 >= 0.0 && b.x1 <= f64::from(SMALL.0),
                "{lang:?} {text:?} sticks out: {b:?}"
            );
        }
    }
}

/// The label of the widget that has the keyboard focus, if any.
fn focused_label(h: &H) -> Option<String> {
    // the accessibility tree has no "which one is focused" query: ask every role that can be
    for role in [
        egui::accesskit::Role::Button,
        egui::accesskit::Role::CheckBox,
        egui::accesskit::Role::RadioButton,
        egui::accesskit::Role::DisclosureTriangle,
        egui::accesskit::Role::TextInput,
        egui::accesskit::Role::Label,
    ] {
        if let Some(n) = h.query_all_by_role(role).find(|n| n.is_focused()) {
            return n.accesskit_node().label();
        }
    }
    None
}

/// Every label a control of the Settings sheet can have (the focus never leaves this set).
fn sheet_control_labels(lang: Lang) -> Vec<String> {
    let mut v: Vec<String> = Lang::ALL
        .iter()
        .flat_map(|l| [l.name(), l.picker_name(false)].map(String::from))
        .collect();
    for k in [
        Text::AppearanceSystem,
        Text::AppearanceLight,
        Text::AppearanceDark,
        Text::UnitsCell,
        Text::UnitsMb,
        Text::UnitsColumn,
        Text::LevelDisk,
        Text::LevelFile,
        // the update card (D114): the folder box, named by its label, and its buttons
        Text::UpdateLabel,
        Text::UpdateInstall,
        Text::UpdateYes,
        Text::UpdateCancel,
        Text::SameScale,
        Text::ShowTips,
        Text::AlertsSwitch,
        Text::FlashTaskbar,
        Text::LogAlerts,
        Text::ProfDetailsRow,
        Text::RememberLabel,
        Text::OpenFolder,
        Text::AboutCopy,
        Text::Copied,
        Text::SettingsDone,
        Text::SettingsClose,
        Text::ExportPathsLabel,
        Text::ExportPathField,
        Text::ExportReplaceLabel,
        Text::ExportButton,
    ] {
        v.push(t(lang, k).to_string());
    }
    for c in ["Auto (Standard)", "Standard", "NVMe", "CSV", "JSON"] {
        v.push(c.to_string());
    }
    v
}

/// D64: Tab and Shift+Tab cycle among the sheet's own controls and Done, and never reach the
/// toolbar, the tabs or the rows behind the dimmed window.
#[test]
fn tab_and_shift_tab_stay_inside_the_sheet_and_wrap_around() {
    let mut h = demo(Lang::En, BIG, Preset::Tabs);
    // a settings folder, so that the Remember switch and Open folder are controls too
    with_store(&mut h, &temp_dir("tab-trap"));
    open_settings(&mut h, Lang::En);
    let allowed = sheet_control_labels(Lang::En);
    assert_eq!(
        focused_label(&h).as_deref(),
        Some("Done"),
        "the sheet starts on Done"
    );
    let mut seen = Vec::new();
    for i in 0..60 {
        press_key(&mut h, egui::Key::Tab);
        h.run_steps(2);
        let f = focused_label(&h).unwrap_or_else(|| panic!("Tab {i}: nothing has the focus"));
        assert!(
            allowed.contains(&f),
            "Tab {i} left the sheet: the focus is on {f:?}"
        );
        seen.push(f);
    }
    for must in ["Done", "Show alerts", "Remember settings", "English"] {
        assert!(
            seen.iter().any(|s| s == must),
            "Tab never reached {must:?}: {seen:?}"
        );
    }
    let first = seen[0].clone();
    assert!(
        seen.iter().filter(|s| **s == first).count() >= 2,
        "Tab wraps around to the start: {seen:?}"
    );
    // Shift+Tab walks back one step
    let before = focused_label(&h).expect("focus");
    press_key(&mut h, egui::Key::Tab);
    h.run_steps(2);
    let forward = focused_label(&h).expect("focus");
    press_with(&mut h, egui::Key::Tab, shift());
    h.run_steps(2);
    assert_eq!(focused_label(&h).as_deref(), Some(before.as_str()));
    assert!(allowed.contains(&forward));
    // and backwards past the first control wraps to the last one, still inside the sheet
    for _ in 0..40 {
        press_with(&mut h, egui::Key::Tab, shift());
        h.run_steps(2);
        let f = focused_label(&h).expect("focus");
        assert!(allowed.contains(&f), "Shift+Tab left the sheet: {f:?}");
    }
}

/// D64: closing the sheet gives the keyboard back to the gear button that opened it.
#[test]
fn closing_the_sheet_returns_the_focus_to_the_gear_button() {
    for how in ["Esc", "Done", "scrim"] {
        let mut h = demo(Lang::En, BIG, Preset::Tabs);
        open_settings(&mut h, Lang::En);
        match how {
            "Esc" => press_key(&mut h, egui::Key::Escape),
            "Done" => click_exact(&mut h, "Done"),
            _ => left_click(&mut h, egui::pos2(60.0, 300.0)),
        }
        settle(&mut h);
        assert!(!h.state().settings_open, "{how} closed the sheet");
        assert_eq!(
            focused_label(&h).as_deref(),
            Some("Settings"),
            "{how}: the focus is back on the gear"
        );
    }
}

/// D64: while the sheet is open the windows behind it get no clicks and no keys.
#[test]
fn the_background_gets_no_clicks_and_no_keys_while_the_sheet_is_open() {
    let mut h = disk0(Lang::En);
    click_proc(&mut h, "chrome.exe");
    let row = proc_label(&h, "svchost.exe").left_center() + egui::vec2(8.0, 0.0);
    // a sortable table header that is not under the sheet (it covers the right 440 px)
    let header = *label_rects(&h, "Read").first().expect("the Read header");
    assert!(header.right() < BIG.0 - SHEET_W_FOR_TEST, "{header:?}");
    let sort = h.state().panels[&0].proc_sort;
    open_settings(&mut h, Lang::En);
    // keys that act on the rows or the panels
    press_with(&mut h, egui::Key::F10, shift());
    press_with(&mut h, egui::Key::ArrowDown, egui::Modifiers::NONE);
    press_with(&mut h, egui::Key::G, ctrl());
    let copied = {
        h.input_mut().events.push(egui::Event::Copy);
        copied_during(&mut h, 3)
    };
    assert!(copied.is_empty(), "Ctrl+C did not copy a row: {copied:?}");
    assert!(rows_of(&h, 0).menu.is_none(), "no menu from Shift+F10");
    assert_eq!(sel(&h, 0), Some(Selection::Process(chrome())));
    assert!(h.state().settings_open);
    // a right click on a row behind the sheet opens no menu and selects nothing
    right_click(&mut h, row);
    assert!(
        rows_of(&h, 0).menu.is_none(),
        "no row menu behind the sheet"
    );
    assert_eq!(sel(&h, 0), Some(Selection::Process(chrome())));
    assert!(
        h.state().settings_open,
        "a right click on the scrim keeps it open"
    );
    // a click on a table header behind the dimmed window only closes the sheet
    left_click(&mut h, header.center());
    settle(&mut h);
    assert!(
        !h.state().settings_open,
        "the dimmed window closes the sheet"
    );
    assert_eq!(
        h.state().panels[&0].proc_sort,
        sort,
        "the click did not sort the table under it"
    );
    // and a click on a row only closes the sheet too
    open_settings(&mut h, Lang::En);
    left_click(&mut h, row);
    settle(&mut h);
    assert!(!h.state().settings_open);
    assert_eq!(
        sel(&h, 0),
        Some(Selection::Process(chrome())),
        "the click did not select the row under it"
    );
    // with the sheet closed the same click works again
    left_click(&mut h, row);
    assert!(matches!(sel(&h, 0), Some(Selection::Process(p)) if p.image == "svchost.exe"));
}

/// D64: every control of the sheet can be hit within 44 px, whatever is drawn inside it.
#[test]
fn every_control_of_the_sheet_has_a_hit_area_of_44_px() {
    for lang in Lang::ALL {
        let mut h = demo(lang, BIG, Preset::Tabs);
        open_settings(&mut h, lang);
        let labels = [
            t(lang, Text::SettingsDone).to_string(),
            t(lang, Text::AlertsSwitch).to_string(),
            t(lang, Text::SameScale).to_string(),
            t(lang, Text::RememberLabel).to_string(),
            t(lang, Text::OpenFolder).to_string(),
            t(lang, Text::AboutCopy).to_string(),
            t(lang, Text::ProfDetailsRow).to_string(),
            crate::profile_ui::choice_name(
                lang,
                ProfileChoice::Fixed(diskwatch_core::profile::Profile::Standard),
            )
            .to_string(),
        ]
        .into_iter()
        .chain(Lang::ALL.iter().map(|l| picker_name(&h, *l).to_string()))
        .chain(
            [
                Text::AppearanceSystem,
                Text::AppearanceLight,
                Text::AppearanceDark,
            ]
            .map(|k| t(lang, k).to_string()),
        );
        for label in labels {
            let rects = label_rects(&h, &label);
            assert!(!rects.is_empty(), "{lang:?}: {label:?} is not on the sheet");
            for r in rects {
                assert!(
                    r.height() >= 43.5,
                    "{lang:?}: {label:?} is only {} px high",
                    r.height()
                );
            }
        }
    }
}

/// D64: the title and Done line up with the column of cards, at both sizes and in every
/// language (the Chinese and Japanese ones at 760 px included).
#[test]
fn the_sheet_header_lines_up_with_the_column_of_cards() {
    for lang in Lang::ALL {
        for size in [BIG, SMALL] {
            let mut h = demo(lang, size, Preset::Tabs);
            open_settings(&mut h, lang);
            let card = label_rects(&h, t(lang, Text::AlertsSwitch))[0];
            let done = label_rects(&h, t(lang, Text::SettingsDone))[0];
            assert!(
                (done.right() - card.right()).abs() <= 1.0,
                "{lang:?} {size:?}: Done ends at {} but the cards at {}",
                done.right(),
                card.right()
            );
            // the title is painted text: find it by its string and read where it starts
            let title = painted_title_x(&h, t(lang, Text::SettingsTitle));
            assert!(
                (title - card.left()).abs() <= 1.0,
                "{lang:?} {size:?}: the title starts at {title} but the cards at {}",
                card.left()
            );
        }
    }
}

/// Where the sheet's big title starts (the left edge of the painted text).
fn painted_title_x(h: &H, title: &str) -> f32 {
    fn walk(s: &egui::Shape, title: &str, best: &mut Option<f32>) {
        match s {
            egui::Shape::Text(t)
                if t.galley.text() == title
                    && t.galley.job.sections[0].format.font_id.size > 20.0 =>
            {
                *best = Some(t.pos.x);
            }
            egui::Shape::Vec(inner) => inner.iter().for_each(|x| walk(x, title, best)),
            _ => {}
        }
    }
    let mut best = None;
    h.output()
        .shapes
        .iter()
        .for_each(|c| walk(&c.shape, title, &mut best));
    best.unwrap_or_else(|| panic!("the title {title:?} is not painted"))
}

/// D64: the profile numbers sit behind a Details row, closed until it is pressed.
#[test]
fn the_profile_numbers_are_behind_a_details_row() {
    for lang in Lang::ALL {
        let mut h = demo(lang, BIG, Preset::Tabs);
        open_settings(&mut h, lang);
        let numbers = crate::profile_ui::numbers_text(lang, diskwatch_core::profile::Profile::Nvme);
        assert_eq!(
            count_contains(&h, &numbers),
            0,
            "{lang:?}: the numbers are not in the footnote"
        );
        click_exact(&mut h, t(lang, Text::ProfDetailsRow));
        assert_eq!(
            count_contains(&h, &numbers),
            1,
            "{lang:?}: Details opens them"
        );
        // the long text wraps inside the card: it must not widen the column past the sheet
        let card = label_rects(&h, t(lang, Text::AlertsSwitch))[0];
        assert!(
            card.right() <= BIG.0 - 15.0,
            "{lang:?}: the cards stick out of the sheet: {card:?}"
        );
        click_exact(&mut h, t(lang, Text::ProfDetailsRow));
        assert_eq!(count_contains(&h, &numbers), 0, "{lang:?}: and closes them");
    }
}

/// D64: every footnote of the sheet is one or two sentences.
#[test]
fn the_footnotes_of_the_sheet_are_one_or_two_sentences() {
    fn sentences(text: &str) -> usize {
        text.split(['.', '。'])
            .filter(|s| s.trim().chars().any(char::is_alphanumeric))
            .count()
    }
    for lang in Lang::ALL {
        for (name, text) in [
            ("display", t(lang, Text::NoteDisplay).to_string()),
            (
                "alerts",
                format!(
                    "{} {}",
                    t(lang, Text::AlertsSwitchHint),
                    t(lang, Text::NoteLogPath)
                ),
            ),
            ("profile", t(lang, Text::ProfEffectShort).to_string()),
            ("remember", t(lang, Text::NoteRemember).to_string()),
        ] {
            let n = sentences(&text);
            assert!(
                (1..=2).contains(&n),
                "{lang:?} {name}: {n} sentences: {text}"
            );
        }
    }
}

#[test]
fn the_sheet_can_be_driven_by_the_keyboard() {
    let mut h = demo(Lang::En, BIG, Preset::Tabs);
    open_settings(&mut h, Lang::En);
    // Tab walks over the controls; Space presses the one that has the focus
    let mut seen_alerts = false;
    for _ in 0..40 {
        press_key(&mut h, egui::Key::Tab);
        h.run_steps(2);
        if let Some(n) = h.query_all_by_label("Show alerts").next() {
            if n.is_focused() {
                seen_alerts = true;
                break;
            }
        }
    }
    assert!(seen_alerts, "Tab reaches the Show alerts switch");
    press_key(&mut h, egui::Key::Space);
    h.run_steps(3);
    assert!(!h.state().alerts_on, "Space toggles the focused switch");
}

// ---------------------------------------------------------------------------------------------
// row selection, linked highlight, row menu, go to process (D60)
// ---------------------------------------------------------------------------------------------

thread_local! {
    static REVEALED: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
}

fn record_reveal(path: &str) -> Result<(), String> {
    REVEALED.with(|r| r.borrow_mut().push(path.to_string()));
    Ok(())
}

fn failing_reveal(_: &str) -> Result<(), String> {
    Err("no explorer".into())
}

const CHROME_FILE: &str = r"C:\Users\me\AppData\Local\Google\Chrome\Cache\data_3";
const WARP_FILE: &str = r"C:\Program Files\Cloudflare\Cloudflare WARP\warp-svc.exe";

fn chrome() -> ProcId {
    ProcId {
        pid: 4100,
        image: "chrome.exe".into(),
    }
}

fn chrome_file() -> FileId {
    FileId {
        path: CHROME_FILE.into(),
        pid: 4100,
    }
}

fn warp_proc() -> ProcId {
    ProcId {
        pid: 4360,
        image: "svchost.exe".into(),
    }
}

/// Disk 0 alone in the window, no alert involved.
fn disk0(lang: Lang) -> H {
    let mut h = demo(lang, BIG, Preset::Tabs);
    show_disk(&mut h, 0);
    h
}

fn panel0(h: &mut H) -> &mut PanelState {
    h.state_mut().panels.get_mut(&0).expect("disk 0 panel")
}

fn rect_of(n: &egui_kittest::Node<'_>) -> Option<egui::Rect> {
    n.accesskit_node().bounding_box().map(|b| {
        egui::Rect::from_min_max(
            egui::pos2(b.x0 as f32, b.y0 as f32),
            egui::pos2(b.x1 as f32, b.y1 as f32),
        )
    })
}

/// The rectangle of the widget (not a text label) called `name`.
#[track_caller]
fn rect_named(h: &H, name: &str) -> egui::Rect {
    h.query_all_by_label(name)
        .filter(|n| n.accesskit_node().role() != egui::accesskit::Role::Label)
        .find_map(|n| rect_of(&n))
        .unwrap_or_else(|| panic!("no widget {name:?}"))
}

/// Where the widgets labelled exactly `label` are, top to bottom.
fn label_rects(h: &H, label: &str) -> Vec<egui::Rect> {
    let mut v: Vec<egui::Rect> = h
        .query_all_by_label(label)
        .filter_map(|n| rect_of(&n))
        .collect();
    v.sort_by(|a, b| a.top().total_cmp(&b.top()));
    v
}

fn contains_rects(h: &H, part: &str) -> Vec<egui::Rect> {
    let mut v: Vec<egui::Rect> = h
        .query_all_by_label_contains(part)
        .filter_map(|n| rect_of(&n))
        .collect();
    v.sort_by(|a, b| a.top().total_cmp(&b.top()));
    v
}

/// The label of a process row in the process table (the first one down the page).
#[track_caller]
fn proc_label(h: &H, image: &str) -> egui::Rect {
    *label_rects(h, image)
        .first()
        .unwrap_or_else(|| panic!("no process row {image:?}"))
}

#[track_caller]
fn file_label(h: &H, part: &str) -> egui::Rect {
    *contains_rects(h, part)
        .first()
        .unwrap_or_else(|| panic!("no file row {part:?}"))
}

/// A mouse button pressed and released at `at` with synthetic events (the pointer arrives in the
/// same frame: after a hover frame the tooltip of the label can sit under the pointer and take
/// the click), then the pointer leaves (so no tooltip piles up labels in the tree).
fn mouse_click(h: &mut H, at: egui::Pos2, button: egui::PointerButton) {
    h.input_mut().events.push(egui::Event::PointerMoved(at));
    for pressed in [true, false] {
        h.input_mut().events.push(egui::Event::PointerButton {
            pos: at,
            button,
            pressed,
            modifiers: egui::Modifiers::NONE,
        });
    }
    h.run_steps(2);
    h.input_mut().events.push(egui::Event::PointerGone);
    h.run_steps(2);
}

fn left_click(h: &mut H, at: egui::Pos2) {
    mouse_click(h, at, egui::PointerButton::Primary);
}

fn right_click(h: &mut H, at: egui::Pos2) {
    mouse_click(h, at, egui::PointerButton::Secondary);
}

fn click_proc(h: &mut H, image: &str) {
    let at = proc_label(h, image).left_center() + egui::vec2(8.0, 0.0);
    left_click(h, at);
}

fn click_file(h: &mut H, part: &str) {
    let at = file_label(h, part).left_center() + egui::vec2(8.0, 0.0);
    left_click(h, at);
}

fn sel(h: &H, disk: u32) -> Option<Selection> {
    h.state().panels.get(&disk).and_then(|p| p.rows.sel.clone())
}

fn rows_of(h: &H, disk: u32) -> &RowState {
    &h.state().panels[&disk].rows
}

fn ctrl() -> egui::Modifiers {
    egui::Modifiers {
        ctrl: true,
        command: true,
        ..Default::default()
    }
}

/// A key with modifiers pressed and released, then two frames.
fn press_with(h: &mut H, key: egui::Key, modifiers: egui::Modifiers) {
    for pressed in [true, false] {
        h.input_mut().events.push(egui::Event::Key {
            key,
            physical_key: Some(key),
            pressed,
            repeat: false,
            modifiers,
        });
    }
    h.run_steps(2);
}

/// Run a few frames and collect every text the app put on the clipboard meanwhile.
fn copied_during(h: &mut H, frames: usize) -> Vec<String> {
    let mut copied = Vec::new();
    for _ in 0..frames {
        h.step();
        for c in &h.output().platform_output.commands {
            if let egui::OutputCommand::CopyText(s) = c {
                copied.push(s.clone());
            }
        }
    }
    copied
}

/// Where `row_color` samples a row.
fn row_sample(label: egui::Rect) -> (u32, u32) {
    // just after the text: the bar that marks the selected row stands before it (D64)
    ((label.right() + 3.0) as u32, label.center().y as u32)
}

/// What the panel paints just after the name of a row (where only the row background shows).
fn row_color(h: &mut H, label: egui::Rect) -> [u8; 4] {
    let img = rendered!(h).expect("render");
    let (x, y) = row_sample(label);
    img.get_pixel(x, y).0
}

/// The adapter that renders the tests.
fn adapter_note() -> String {
    let eframe::egui_wgpu::WgpuSetup::Existing(s) = shared_wgpu() else {
        return "unknown adapter".into();
    };
    let i = s.adapter.get_info();
    format!(
        "adapter {:?} ({:?}), driver {:?} {:?}",
        i.name, i.backend, i.driver, i.driver_info
    )
}

/// What a failed row colour check says, so it can be diagnosed on the machine where it fails:
/// the colour read and where, the colour it was compared with and the renderer.
fn pixel_note(label: egui::Rect, read: [u8; 4], compared: [u8; 4]) -> String {
    format!(
        "read {read:?} at {:?}, compared with {compared:?}, {}",
        row_sample(label),
        adapter_note()
    )
}

fn near(a: [u8; 4], c: egui::Color32) -> bool {
    let d = |x: u8, y: u8| x.abs_diff(y) <= 3;
    d(a[0], c.r()) && d(a[1], c.g()) && d(a[2], c.b())
}

fn selection_fill(h: &H) -> egui::Color32 {
    h.ctx.style().visuals.selection.bg_fill
}

/// Click a menu entry with an accessibility action and collect what was copied meanwhile.
#[track_caller]
fn copy_from_menu(h: &mut H, from: egui::Pos2, entry: &str) -> Vec<String> {
    right_click(h, from);
    let Some(n) = h.query_all_by_label(entry).next() else {
        panic!("no menu entry {entry:?}");
    };
    n.click_accesskit();
    copied_during(h, 3)
}

#[test]
fn a_click_selects_a_row_and_another_click_or_esc_clears_it() {
    let mut h = disk0(Lang::En);
    assert_eq!(sel(&h, 0), None);
    click_proc(&mut h, "chrome.exe");
    assert_eq!(sel(&h, 0), Some(Selection::Process(chrome())));
    click_proc(&mut h, "chrome.exe");
    assert_eq!(sel(&h, 0), None, "a second click deselects");

    click_file(&mut h, "data_3");
    assert_eq!(sel(&h, 0), Some(Selection::File(chrome_file())));
    press_key(&mut h, egui::Key::Escape);
    h.run_steps(2);
    assert_eq!(sel(&h, 0), None, "Esc deselects");
}

#[test]
fn the_selected_row_is_painted_stronger_than_the_zebra_stripes() {
    let mut h = disk0(Lang::En);
    let label = proc_label(&h, "chrome.exe");
    let before = row_color(&mut h, label);
    let fill = selection_fill(&h);
    assert!(
        !near(before, fill),
        "no selection yet: {}",
        pixel_note(label, before, fill.to_array())
    );
    click_proc(&mut h, "chrome.exe");
    let label = proc_label(&h, "chrome.exe");
    let after = row_color(&mut h, label);
    let fill = selection_fill(&h);
    assert!(
        near(after, fill),
        "the selected row has the selection colour: {}",
        pixel_note(label, after, fill.to_array())
    );
}

#[test]
fn the_highlight_follows_the_row_when_the_table_is_resorted_or_refreshed() {
    let mut h = disk0(Lang::En);
    click_proc(&mut h, "chrome.exe");
    let (y0, id0) = (proc_label(&h, "chrome.exe").top(), sel(&h, 0));
    panel0(&mut h).proc_sort = Sort {
        col: ProcCol::Image,
        desc: false,
    };
    h.run_steps(3);
    let label = proc_label(&h, "chrome.exe");
    assert_ne!(y0, label.top(), "the sort moved the row");
    assert_eq!(sel(&h, 0), id0, "the identity is kept");
    let c = row_color(&mut h, label);
    let fill = selection_fill(&h);
    assert!(
        near(c, fill),
        "the moved row is the lit one: {}",
        pixel_note(label, c, fill.to_array())
    );
    // another sort order and a minute of refreshes
    panel0(&mut h).proc_sort = Sort {
        col: ProcCol::Pid,
        desc: true,
    };
    pass_time(&mut h, 60);
    let label = proc_label(&h, "chrome.exe");
    let c = row_color(&mut h, label);
    assert_eq!(sel(&h, 0), id0);
    let fill = selection_fill(&h);
    assert!(
        near(c, fill),
        "lit after the refreshes: {}",
        pixel_note(label, c, fill.to_array())
    );
}

#[test]
fn a_selected_row_that_is_not_in_view_is_kept_with_a_hint_and_comes_back() {
    let mut h = disk0(Lang::En);
    click_proc(&mut h, "chrome.exe");
    assert_eq!(count_label(&h, "Selected row not in view"), 0);
    panel0(&mut h).filter = "Code.exe".into();
    h.run_steps(3);
    assert_eq!(sel(&h, 0), Some(Selection::Process(chrome())));
    assert_eq!(count_label(&h, "Selected row not in view"), 1);
    panel0(&mut h).filter.clear();
    h.run_steps(3);
    assert_eq!(count_label(&h, "Selected row not in view"), 0);
    let label = proc_label(&h, "chrome.exe");
    let c = row_color(&mut h, label);
    let fill = selection_fill(&h);
    assert!(
        near(c, fill),
        "lit again: {}",
        pixel_note(label, c, fill.to_array())
    );
}

#[test]
fn the_selection_belongs_to_the_disk_and_survives_moving_the_panel() {
    let mut h = disk0(Lang::En);
    click_proc(&mut h, "chrome.exe");
    // the panel is closed and opened again somewhere else
    h.state_mut().dock = DockState::new(vec![Pane::Storage]);
    h.run_steps(2);
    show_disk(&mut h, 0);
    assert_eq!(sel(&h, 0), Some(Selection::Process(chrome())));
    let label = proc_label(&h, "chrome.exe");
    let c = row_color(&mut h, label);
    let fill = selection_fill(&h);
    assert!(
        near(c, fill),
        "lit after the move: {}",
        pixel_note(label, c, fill.to_array())
    );
    assert_eq!(sel(&h, 1), None, "another disk has its own selection");
}

#[test]
fn selecting_a_process_softly_lights_its_files_and_the_reverse() {
    let mut h = disk0(Lang::En);
    let chrome_row = proc_label(&h, "chrome.exe");
    let (data3, wer) = (file_label(&h, "data_3"), file_label(&h, "wer.db"));
    let code = proc_label(&h, "Code.exe");
    let base = [
        row_color(&mut h, chrome_row),
        row_color(&mut h, data3),
        row_color(&mut h, wer),
        row_color(&mut h, code),
    ];
    // a process: its file is tinted, the other file is not, the process itself is the strongest
    click_proc(&mut h, "chrome.exe");
    let (a, b) = (proc_label(&h, "chrome.exe"), file_label(&h, "data_3"));
    let (c, d) = (file_label(&h, "wer.db"), proc_label(&h, "Code.exe"));
    let now = [
        row_color(&mut h, a),
        row_color(&mut h, b),
        row_color(&mut h, c),
        row_color(&mut h, d),
    ];
    let fill = selection_fill(&h);
    let f = fill.to_array();
    assert!(near(now[0], fill), "{}", pixel_note(a, now[0], f));
    assert_ne!(
        now[1],
        base[1],
        "the file of the process is tinted: {}",
        pixel_note(b, now[1], base[1])
    );
    assert!(
        !near(now[1], fill),
        "softer than the selected row: {}",
        pixel_note(b, now[1], f)
    );
    assert_eq!(
        now[2],
        base[2],
        "another process's file is untouched: {}",
        pixel_note(c, now[2], base[2])
    );
    assert_eq!(now[3], base[3], "{}", pixel_note(d, now[3], base[3]));
    // a file: the process row is tinted, the file itself is the strongest
    click_file(&mut h, "data_3");
    let (a, b) = (proc_label(&h, "chrome.exe"), file_label(&h, "data_3"));
    let c = proc_label(&h, "Code.exe");
    let now = [
        row_color(&mut h, a),
        row_color(&mut h, b),
        row_color(&mut h, c),
    ];
    assert_ne!(
        now[0],
        base[0],
        "the process of the file is tinted: {}",
        pixel_note(a, now[0], base[0])
    );
    assert!(!near(now[0], fill), "{}", pixel_note(a, now[0], f));
    assert!(near(now[1], fill), "{}", pixel_note(b, now[1], f));
    assert_eq!(now[2], base[3], "{}", pixel_note(c, now[2], base[3]));
}

/// Every node id of the accessibility tree.
fn node_ids(h: &H) -> Vec<u64> {
    h.query_all_by_label_contains("")
        .map(|n| n.accesskit_node().id().0)
        .collect()
}

#[test]
fn every_process_and_file_row_has_its_own_id() {
    let mut h = disk0(Lang::En);
    // a clash would make two widgets one node: every node id in the tree is unique
    let ids = node_ids(&h);
    let mut sorted = ids.clone();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(sorted.len(), ids.len(), "duplicate widget ids");
    // after a re-sort the rows are still unique and still one per process
    panel0(&mut h).proc_sort = Sort {
        col: ProcCol::Image,
        desc: false,
    };
    h.run_steps(3);
    let ids = node_ids(&h);
    let mut sorted = ids.clone();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(sorted.len(), ids.len(), "duplicate widget ids after a sort");
    assert_eq!(
        label_rects(&h, "svchost.exe").len(),
        4,
        "2 process rows + 2 file rows"
    );
}

/// The entries on screen, in menu order. `image` is the process the menu is about: its Hide and
/// Ignore entries name it.
fn menu_entries(h: &H, lang: Lang, image: &str) -> Vec<String> {
    [
        t(lang, Text::RowFilterProcess).to_string(),
        t(lang, Text::RowFilterFile).to_string(),
        crate::row_ui::hide_label(lang, image),
        t(lang, Text::RowCopyName).to_string(),
        t(lang, Text::RowCopyPid).to_string(),
        t(lang, Text::RowCopyPath).to_string(),
        t(lang, Text::CopyRow).to_string(),
        t(lang, Text::CopyTable).to_string(),
        crate::alerts::ignore_label(lang, image),
        t(lang, Text::RowOpenFolder).to_string(),
        t(lang, Text::RowGoTo).to_string(),
    ]
    .into_iter()
    .filter(|label| count_label(h, label) > 0)
    .collect()
}

#[test]
fn the_menu_entry_chosen_with_the_keyboard_is_filled() {
    let mut h = disk0(Lang::En);
    click_proc(&mut h, "chrome.exe");
    press_with(&mut h, egui::Key::F10, shift());
    press_key(&mut h, egui::Key::ArrowDown);
    h.run_steps(2);
    let entry = |h: &H, label: &str| rect_named(h, label);
    let chosen = entry(&h, &crate::row_ui::hide_label(Lang::En, "chrome.exe"));
    let other = entry(&h, t(Lang::En, Text::RowCopyName));
    let fill = selection_fill(&h);
    let img = rendered!(h).expect("render");
    // near the right end of an entry, where there is no text
    let at = |r: egui::Rect| {
        img.get_pixel((r.right() - 6.0) as u32, r.center().y as u32)
            .0
    };
    assert!(near(at(chosen), fill), "chosen: {:?}", at(chosen));
    assert!(!near(at(other), fill), "other: {:?}", at(other));
}

#[test]
fn the_process_menu_has_the_process_entries_only() {
    for lang in Lang::ALL {
        let mut h = disk0(lang);
        let at = proc_label(&h, "chrome.exe").left_center() + egui::vec2(8.0, 0.0);
        right_click(&mut h, at);
        assert_eq!(
            sel(&h, 0),
            Some(Selection::Process(chrome())),
            "{lang:?}: a right click selects the row"
        );
        let want: Vec<String> = vec![
            t(lang, Text::RowFilterProcess).to_string(),
            crate::row_ui::hide_label(lang, "chrome.exe"),
            t(lang, Text::RowCopyName).to_string(),
            t(lang, Text::RowCopyPid).to_string(),
            t(lang, Text::CopyRow).to_string(),
            t(lang, Text::CopyTable).to_string(),
            crate::alerts::ignore_label(lang, "chrome.exe"),
        ];
        assert_eq!(menu_entries(&h, lang, "chrome.exe"), want, "{lang:?}");
    }
}

#[test]
fn the_file_menu_adds_path_folder_and_go_to_process() {
    for lang in Lang::ALL {
        let mut h = disk0(lang);
        let at = file_label(&h, "data_3").left_center() + egui::vec2(8.0, 0.0);
        right_click(&mut h, at);
        assert_eq!(sel(&h, 0), Some(Selection::File(chrome_file())));
        let want: Vec<String> = vec![
            t(lang, Text::RowFilterProcess).to_string(),
            t(lang, Text::RowFilterFile).to_string(),
            crate::row_ui::hide_label(lang, "chrome.exe"),
            t(lang, Text::RowCopyName).to_string(),
            t(lang, Text::RowCopyPid).to_string(),
            t(lang, Text::RowCopyPath).to_string(),
            t(lang, Text::CopyRow).to_string(),
            t(lang, Text::CopyTable).to_string(),
            crate::alerts::ignore_label(lang, "chrome.exe"),
            t(lang, Text::RowOpenFolder).to_string(),
            t(lang, Text::RowGoTo).to_string(),
        ];
        assert_eq!(menu_entries(&h, lang, "chrome.exe"), want, "{lang:?}");
    }
}

#[test]
fn the_menu_closes_with_esc_or_a_click_elsewhere_and_a_resort_does_not_retarget_it() {
    let mut h = disk0(Lang::En);
    let at = proc_label(&h, "chrome.exe").left_center() + egui::vec2(8.0, 0.0);
    right_click(&mut h, at);
    assert!(rows_of(&h, 0).menu.is_some());
    press_key(&mut h, egui::Key::Escape);
    h.run_steps(2);
    assert!(rows_of(&h, 0).menu.is_none(), "Esc closes the menu first");
    assert_eq!(
        sel(&h, 0),
        Some(Selection::Process(chrome())),
        "and keeps the selection"
    );
    right_click(&mut h, at);
    // the table is sorted differently while the menu is open: it still acts on chrome.exe
    panel0(&mut h).proc_sort = Sort {
        col: ProcCol::Image,
        desc: false,
    };
    h.run_steps(3);
    click_exact(&mut h, "Filter by this process");
    assert_eq!(h.state().panels[&0].filter, "chrome.exe");
    // a press on empty space closes a menu
    let at = proc_label(&h, "chrome.exe").left_center() + egui::vec2(8.0, 0.0);
    right_click(&mut h, at);
    assert!(rows_of(&h, 0).menu.is_some());
    left_click(&mut h, egui::pos2(BIG.0 - 20.0, 12.0));
    assert!(rows_of(&h, 0).menu.is_none());
}

#[test]
fn filter_by_process_and_by_file_set_the_filter_and_select_the_row() {
    let mut h = disk0(Lang::En);
    let at = proc_label(&h, "chrome.exe").left_center() + egui::vec2(8.0, 0.0);
    right_click(&mut h, at);
    click_exact(&mut h, "Filter by this process");
    assert_eq!(h.state().panels[&0].filter, "chrome.exe");
    assert_eq!(sel(&h, 0), Some(Selection::Process(chrome())));
    // the filter box has its x as before
    assert!(count_label(&h, "\u{d7}") >= 1);
    click_exact(&mut h, "\u{d7}");
    assert!(h.state().panels[&0].filter.is_empty());

    let at = file_label(&h, "data_3").left_center() + egui::vec2(8.0, 0.0);
    right_click(&mut h, at);
    click_exact(&mut h, "Filter by this file");
    assert_eq!(h.state().panels[&0].filter, CHROME_FILE);
    assert_eq!(sel(&h, 0), Some(Selection::File(chrome_file())));
}

#[test]
fn hide_removes_the_process_from_the_tables_only_and_the_chip_brings_it_back() {
    let mut h = disk0(Lang::En);
    let alerts_before = h.state().snap.alerts.len();
    let at = proc_label(&h, "chrome.exe").left_center() + egui::vec2(8.0, 0.0);
    right_click(&mut h, at);
    click_exact(&mut h, "Hide all chrome.exe from both tables of this disk");
    assert_eq!(rows_of(&h, 0).hidden, vec!["chrome.exe".to_string()]);
    assert!(label_rects(&h, "chrome.exe").is_empty(), "no process row");
    assert!(
        contains_rects(&h, "data_3").is_empty(),
        "no file row either"
    );
    assert_eq!(count_label(&h, "Hidden: chrome.exe \u{d7}"), 1, "the chip");
    assert_eq!(
        h.state().snap.alerts.len(),
        alerts_before,
        "alerts untouched"
    );
    click_exact(&mut h, "Hidden: chrome.exe \u{d7}");
    assert!(rows_of(&h, 0).hidden.is_empty());
    assert_eq!(count_label(&h, "Hidden: chrome.exe \u{d7}"), 0);
    assert_eq!(
        label_rects(&h, "chrome.exe").len(),
        2,
        "back, with its file row"
    );
}

#[test]
fn hiding_a_process_does_not_hide_its_alert() {
    let mut h = alerted(Lang::En, BIG, Preset::Tabs);
    let n = h.state().snap.alerts.len();
    assert!(n > 0);
    let alert = h.state().snap.alerts[0].clone();
    h.state_mut()
        .panels
        .entry(alert.disk)
        .or_default()
        .rows
        .hide(&alert.process);
    h.run_steps(3);
    assert_eq!(h.state().snap.alerts.len(), n);
    assert!(
        h.query_all_by_label_contains(&alert.process).count() > 0,
        "the banner still names the process"
    );
}

#[test]
fn copy_entries_copy_the_right_text() {
    let mut h = disk0(Lang::En);
    let at = proc_label(&h, "chrome.exe").left_center() + egui::vec2(8.0, 0.0);
    assert_eq!(copy_from_menu(&mut h, at, "Copy name"), vec!["chrome.exe"]);
    assert_eq!(copy_from_menu(&mut h, at, "Copy PID"), vec!["4100"]);
    let row = copy_from_menu(&mut h, at, "Copy row");
    assert_eq!(row.len(), 1);
    assert!(row[0].starts_with("chrome.exe\t4100\t"), "{row:?}");
    let table = copy_from_menu(&mut h, at, "Copy table");
    assert_eq!(table.len(), 1);
    assert!(
        table[0].lines().count() >= 5,
        "header + 4 processes: {table:?}"
    );
    assert!(table[0].contains("chrome.exe\t4100\t"));

    let at = file_label(&h, "data_3").left_center() + egui::vec2(8.0, 0.0);
    assert_eq!(copy_from_menu(&mut h, at, "Copy name"), vec!["data_3"]);
    assert_eq!(copy_from_menu(&mut h, at, "Copy PID"), vec!["4100"]);
    assert_eq!(copy_from_menu(&mut h, at, "Copy path"), vec![CHROME_FILE]);
    let row = copy_from_menu(&mut h, at, "Copy row");
    assert!(row[0].contains(CHROME_FILE), "{row:?}");
}

#[test]
fn ignore_alerts_reuses_the_ignore_action_and_its_undo_strip() {
    let mut h = disk0(Lang::En);
    let at = proc_label(&h, "chrome.exe").left_center() + egui::vec2(8.0, 0.0);
    right_click(&mut h, at);
    click_exact(&mut h, "Ignore alerts for all chrome.exe (every disk)");
    let undo = h.state().undo.clone().expect("the undo strip");
    assert!(matches!(&undo.kind, UndoKind::Ignored { process, .. } if process == "chrome.exe"));
    assert!(h
        .state()
        .source
        .ignored_processes()
        .iter()
        .any(|p| p == "chrome.exe"));
    // the strip's own Undo takes it back
    click_exact(&mut h, "Undo");
    assert!(h.state().undo.is_none());
    assert!(!h
        .state()
        .source
        .ignored_processes()
        .iter()
        .any(|p| p == "chrome.exe"));
}

#[test]
fn open_containing_folder_hands_the_path_to_the_hook_and_says_when_it_fails() {
    let mut h = disk0(Lang::En);
    h.state_mut().reveal = record_reveal;
    REVEALED.with(|r| r.borrow_mut().clear());
    let at = file_label(&h, "data_3").left_center() + egui::vec2(8.0, 0.0);
    right_click(&mut h, at);
    click_exact(&mut h, "Open containing folder");
    assert_eq!(
        REVEALED.with(|r| r.borrow().clone()),
        vec![CHROME_FILE.to_string()]
    );
    assert!(rows_of(&h, 0).notice.is_none());

    h.state_mut().reveal = failing_reveal;
    right_click(&mut h, at);
    click_exact(&mut h, "Open containing folder");
    assert_eq!(count_label(&h, "Could not open the folder."), 1);
    // it goes away by itself
    pass_time(&mut h, 10);
    assert_eq!(count_label(&h, "Could not open the folder."), 0);
}

#[test]
fn open_containing_folder_is_not_offered_for_a_path_explorer_must_not_get() {
    let mut h = disk0(Lang::En);
    h.state_mut().reveal = record_reveal;
    REVEALED.with(|r| r.borrow_mut().clear());
    // a device path (an unmapped volume): the row is kept, the entry is greyed out
    h.state_mut().paused = true;
    for f in &mut h.state_mut().snap.tables.get_mut(&0).expect("disk 0").files {
        if f.path.ends_with("data_3") {
            f.path = Arc::from(r"\Device\HarddiskVolume9\Cache\data_3");
        }
    }
    h.run_steps(2);
    let at = file_label(&h, "data_3").left_center() + egui::vec2(8.0, 0.0);
    right_click(&mut h, at);
    let n = h
        .query_all_by_label("Open containing folder")
        .next()
        .expect("the entry is there");
    n.click_accesskit();
    h.run_steps(3);
    assert!(
        REVEALED.with(|r| r.borrow().is_empty()),
        "a disabled entry does nothing"
    );
}

#[test]
fn go_to_process_selects_and_scrolls_to_the_process_row() {
    let mut h = disk0(Lang::En);
    let at = file_label(&h, "warp-svc").left_center() + egui::vec2(8.0, 0.0);
    right_click(&mut h, at);
    click_exact(&mut h, "Go to process");
    assert_eq!(sel(&h, 0), Some(Selection::Process(warp_proc())));
    assert!(rows_of(&h, 0).notice.is_none());
}

#[test]
fn go_to_process_scrolls_a_long_table_to_the_row() {
    let mut h = disk0(Lang::En);
    h.state_mut().paused = true;
    // 60 more processes, so the target is far below the table's first screen
    {
        let t = h.state_mut().snap.tables.get_mut(&0).expect("disk 0");
        let template = t.procs[0].clone();
        for i in 0..60u32 {
            let mut p = template.clone();
            p.pid = 20_000 + i;
            p.process = Arc::from(format!("filler{i:02}.exe"));
            p.counters = Default::default();
            t.procs.push(p);
        }
        let mut last = template.clone();
        last.pid = 31_000;
        last.process = Arc::from("zzz-last.exe");
        last.counters = Default::default();
        t.procs.push(last);
        let mut f = t.files[0].clone();
        f.pid = 31_000;
        f.process = Arc::from("zzz-last.exe");
        f.path = Arc::from(r"C:\zzz\last.bin");
        t.files.push(f);
    }
    panel0(&mut h).proc_sort = Sort {
        col: ProcCol::Image,
        desc: false,
    };
    h.run_steps(3);
    let process_rows_in_view = |h: &H| {
        // the process column of the file row says the same name: only the table above the
        // files counts
        let files_top = contains_rects(h, "last.bin")
            .first()
            .map_or(f32::MAX, |r| r.top());
        label_rects(h, "zzz-last.exe")
            .into_iter()
            .filter(|r| r.top() < files_top - 1.0)
            .count()
    };
    assert_eq!(process_rows_in_view(&h), 0, "the row is out of view");
    let at = file_label(&h, "last.bin").left_center() + egui::vec2(8.0, 0.0);
    right_click(&mut h, at);
    click_exact(&mut h, "Go to process");
    h.run_steps(4);
    assert_eq!(
        sel(&h, 0),
        Some(Selection::Process(ProcId {
            pid: 31_000,
            image: "zzz-last.exe".into()
        }))
    );
    assert_eq!(process_rows_in_view(&h), 1, "the table scrolled to the row");
}

#[test]
fn go_to_process_says_so_when_the_process_is_not_active() {
    let mut h = disk0(Lang::En);
    h.state_mut().paused = true;
    h.state_mut()
        .snap
        .tables
        .get_mut(&0)
        .expect("disk 0")
        .procs
        .retain(|p| p.pid != 4360);
    h.run_steps(2);
    let at = file_label(&h, "warp-svc").left_center() + egui::vec2(8.0, 0.0);
    right_click(&mut h, at);
    click_exact(&mut h, "Go to process");
    assert_eq!(count_label(&h, "Process not active in this window"), 1);
    assert_eq!(
        sel(&h, 0),
        Some(Selection::File(FileId {
            path: WARP_FILE.into(),
            pid: 4360
        }))
    );
    pass_time(&mut h, 10);
    assert_eq!(count_label(&h, "Process not active in this window"), 0);
}

#[test]
fn go_to_process_names_a_filter_that_hides_it_and_clears_it_only_when_asked() {
    let mut h = disk0(Lang::En);
    // "warp" matches the file's path but not the name of its process
    panel0(&mut h).filter = "warp".into();
    h.run_steps(3);
    let at = file_label(&h, "warp-svc").left_center() + egui::vec2(8.0, 0.0);
    right_click(&mut h, at);
    click_exact(&mut h, "Go to process");
    assert_eq!(count_label(&h, "The filter hides that process."), 1);
    assert_eq!(h.state().panels[&0].filter, "warp", "not cleared by itself");
    assert_eq!(count_label(&h, "Selected row not in view"), 1);
    click_exact(&mut h, "Clear filter");
    assert!(h.state().panels[&0].filter.is_empty());
    assert_eq!(count_label(&h, "The filter hides that process."), 0);
    assert_eq!(sel(&h, 0), Some(Selection::Process(warp_proc())));
}

#[test]
fn go_to_process_names_a_hidden_process_and_shows_it_when_asked() {
    let mut h = disk0(Lang::En);
    let tables = {
        let t = &h.state().snap.tables[&0];
        DiskTables {
            procs: t.procs.clone(),
            files: t.files.clone(),
            ..Default::default()
        }
    };
    panel0(&mut h).rows.hide("svchost.exe");
    h.run_steps(2);
    assert!(
        contains_rects(&h, "warp-svc").is_empty(),
        "its files are hidden too"
    );
    // what the keyboard shortcut leaves when the selected file's process is hidden
    row_ui::go_to(panel0(&mut h), Some(&tables), 4360, Some("svchost.exe"), 10);
    h.run_steps(3);
    assert_eq!(count_label(&h, "You hid that process from the table."), 1);
    click_exact(&mut h, "Show it");
    assert!(rows_of(&h, 0).hidden.is_empty());
    assert_eq!(count_label(&h, "You hid that process from the table."), 0);
}

#[test]
fn up_and_down_move_the_selection_among_the_visible_rows() {
    let mut h = disk0(Lang::En);
    click_proc(&mut h, "chrome.exe");
    let order: Vec<ProcId> = rows_of(&h, 0).vis_procs.clone();
    let i = order
        .iter()
        .position(|p| *p == chrome())
        .expect("chrome in view");
    assert!(
        i > 0 && i + 1 < order.len(),
        "chrome is in the middle: {order:?}"
    );
    press_key(&mut h, egui::Key::ArrowDown);
    h.run_steps(2);
    assert_eq!(sel(&h, 0), Some(Selection::Process(order[i + 1].clone())));
    press_key(&mut h, egui::Key::ArrowUp);
    press_key(&mut h, egui::Key::ArrowUp);
    h.run_steps(2);
    assert_eq!(sel(&h, 0), Some(Selection::Process(order[i - 1].clone())));
    for _ in 0..10 {
        press_key(&mut h, egui::Key::ArrowUp);
    }
    assert_eq!(
        sel(&h, 0),
        Some(Selection::Process(order[0].clone())),
        "no wrap"
    );
    // in the file table the same keys walk the files
    click_file(&mut h, "data_3");
    let files = rows_of(&h, 0).vis_files.clone();
    let j = files
        .iter()
        .position(|f| *f == chrome_file())
        .expect("in view");
    press_key(&mut h, egui::Key::ArrowDown);
    h.run_steps(2);
    let expect = files[(j + 1).min(files.len() - 1)].clone();
    assert_eq!(sel(&h, 0), Some(Selection::File(expect)));
}

#[test]
fn ctrl_c_copies_the_selected_row_and_ctrl_g_goes_to_the_process_of_a_file() {
    let mut h = disk0(Lang::En);
    click_proc(&mut h, "chrome.exe");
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
    assert_eq!(copied.len(), 1, "{copied:?}");
    assert!(copied[0].starts_with("chrome.exe\t4100\t"), "{copied:?}");
    // the platform's own Copy event does the same
    h.input_mut().events.push(egui::Event::Copy);
    let copied = copied_during(&mut h, 2);
    assert_eq!(copied.len(), 1, "{copied:?}");
    // nothing selected: nothing copied
    press_key(&mut h, egui::Key::Escape);
    h.run_steps(2);
    h.input_mut().events.push(egui::Event::Copy);
    assert!(copied_during(&mut h, 2).is_empty());

    click_file(&mut h, "warp-svc");
    press_with(&mut h, egui::Key::G, ctrl());
    assert_eq!(sel(&h, 0), Some(Selection::Process(warp_proc())), "Ctrl+G");
}

#[test]
fn the_filter_box_keeps_its_keys_and_its_esc() {
    let mut h = disk0(Lang::En);
    click_proc(&mut h, "chrome.exe");
    // Ctrl+F puts the cursor in the filter box
    press_with(&mut h, egui::Key::F, ctrl());
    h.input_mut().events.push(egui::Event::Text("c".into()));
    h.run_steps(2);
    assert_eq!(h.state().panels[&0].filter, "c");
    // Up / Down belong to the text field now
    press_key(&mut h, egui::Key::ArrowDown);
    h.run_steps(2);
    assert_eq!(sel(&h, 0), Some(Selection::Process(chrome())));
    // Esc clears the filter and leaves the selection alone
    press_key(&mut h, egui::Key::Escape);
    h.run_steps(2);
    assert!(
        h.state().panels[&0].filter.is_empty(),
        "Esc cleared the filter"
    );
    assert_eq!(
        sel(&h, 0),
        Some(Selection::Process(chrome())),
        "selection kept"
    );
}

#[test]
fn keys_do_nothing_to_the_rows_while_the_settings_sheet_is_open() {
    let mut h = disk0(Lang::En);
    click_proc(&mut h, "chrome.exe");
    open_settings(&mut h, Lang::En);
    press_key(&mut h, egui::Key::ArrowDown);
    h.run_steps(2);
    assert_eq!(sel(&h, 0), Some(Selection::Process(chrome())));
    press_key(&mut h, egui::Key::Escape);
    h.run_steps(30);
    assert!(!h.state().settings_open, "Esc closed the sheet");
    assert_eq!(
        sel(&h, 0),
        Some(Selection::Process(chrome())),
        "and only the sheet"
    );
}

#[test]
fn the_row_menu_fits_the_narrow_window_in_every_language() {
    for lang in Lang::ALL {
        let mut h = demo(lang, SMALL, Preset::Tabs);
        show_disk(&mut h, 0);
        let at = file_label(&h, "data_3").left_center() + egui::vec2(8.0, 0.0);
        right_click(&mut h, at);
        for k in [Text::RowFilterProcess, Text::RowGoTo, Text::RowOpenFolder] {
            let rect = h
                .query_all_by_label(t(lang, k))
                .next()
                .map(|n| rect_of(&n).expect("rect"))
                .unwrap_or_else(|| panic!("{lang:?}: no menu entry {k:?}"));
            assert!(
                rect.left() >= 0.0 && rect.right() <= SMALL.0 && rect.bottom() <= SMALL.1,
                "{lang:?} {k:?}: the menu stays on screen: {rect:?}"
            );
        }
    }
}

// ---------------------------------------------------------------------------------------------
// D64: the row menu names its scope, shows its keys and works from the keyboard; the selected
// row has a bar of its own
// ---------------------------------------------------------------------------------------------

/// Every text the last frame painted (a tooltip, a shortcut, a footer: things the accessibility
/// tree does not carry).
fn painted_texts(h: &H) -> Vec<String> {
    fn walk(s: &egui::Shape, v: &mut Vec<String>) {
        match s {
            egui::Shape::Text(t) => v.push(t.galley.text().to_string()),
            egui::Shape::Vec(inner) => inner.iter().for_each(|x| walk(x, v)),
            _ => {}
        }
    }
    let mut v = Vec::new();
    h.output()
        .shapes
        .iter()
        .for_each(|c| walk(&c.shape, &mut v));
    v
}

fn shift() -> egui::Modifiers {
    egui::Modifiers::SHIFT
}

#[test]
fn the_menu_names_the_real_scope_of_hide_and_ignore_in_every_language() {
    for lang in Lang::ALL {
        let mut h = disk0(lang);
        let at = proc_label(&h, "chrome.exe").left_center() + egui::vec2(8.0, 0.0);
        right_click(&mut h, at);
        let hide = crate::row_ui::hide_label(lang, "chrome.exe");
        let ignore = crate::alerts::ignore_label(lang, "chrome.exe");
        assert!(hide.contains("chrome.exe"), "{lang:?}: {hide}");
        assert_eq!(count_label(&h, &hide), 1, "{lang:?}");
        assert_eq!(count_label(&h, &ignore), 1, "{lang:?}");
        // the old, vaguer words are gone
        assert!(!hide.contains("{}") && !ignore.contains("{}"));
    }
    // the service host says that it silences every service in it, like the alert cards
    for lang in Lang::ALL {
        let mut h = disk0(lang);
        let at = proc_label(&h, "svchost.exe").left_center() + egui::vec2(8.0, 0.0);
        right_click(&mut h, at);
        let host = crate::alerts::ignore_label(lang, "svchost.exe");
        assert_eq!(count_label(&h, &host), 1, "{lang:?}: {host}");
        assert_ne!(
            host,
            crate::states::fill(t(lang, Text::AlertIgnore), &["svchost.exe"])
        );
    }
    // the English words, in full
    let mut h = disk0(Lang::En);
    let at = proc_label(&h, "chrome.exe").left_center() + egui::vec2(8.0, 0.0);
    right_click(&mut h, at);
    assert_eq!(
        count_label(&h, "Hide all chrome.exe from both tables of this disk"),
        1
    );
    assert_eq!(
        count_label(&h, "Ignore alerts for all chrome.exe (every disk)"),
        1
    );
}

#[test]
fn the_menu_shows_its_shortcuts_and_the_keys_that_drive_it() {
    for lang in Lang::ALL {
        let mut h = disk0(lang);
        let at = file_label(&h, "data_3").left_center() + egui::vec2(8.0, 0.0);
        right_click(&mut h, at);
        let drawn = painted_texts(&h);
        for want in ["Ctrl+C", "Ctrl+G", t(lang, Text::RowMenuKeys)] {
            assert!(
                drawn.iter().any(|x| x == want),
                "{lang:?}: {want:?} is not on the menu: {drawn:?}"
            );
        }
        assert!(
            t(lang, Text::RowMenuKeys).contains("Esc"),
            "{lang:?} names Esc"
        );
    }
}

#[test]
fn the_help_beside_the_heading_says_what_the_bar_and_the_tint_mean_and_how_to_open_the_menu() {
    for lang in Lang::ALL {
        let h = disk0(lang);
        let name = row_ui::help_text(lang);
        assert!(name.contains(t(lang, Text::RowHint)) && name.contains(t(lang, Text::RowHintTip)));
        assert_eq!(
            count_label(&h, &name),
            1,
            "{lang:?}: one (?) per disk panel"
        );
        assert!(
            !painted_texts(&h)
                .iter()
                .any(|x| x.contains(t(lang, Text::RowHint))),
            "{lang:?}: no hint line takes room"
        );
        assert!(t(lang, Text::RowHint).contains("Shift+F10"), "{lang:?}");
        assert!(t(lang, Text::RowHintTip).contains("Ctrl+C"), "{lang:?}");
        assert!(t(lang, Text::RowHintTip).contains("Esc"), "{lang:?}");
    }
}

#[test]
fn shift_f10_opens_the_menu_of_the_selected_row_and_the_arrows_enter_and_esc_drive_it() {
    let mut h = disk0(Lang::En);
    // nothing selected: nothing to open
    press_with(&mut h, egui::Key::F10, shift());
    assert!(rows_of(&h, 0).menu.is_none(), "no selection, no menu");
    click_proc(&mut h, "chrome.exe");
    press_with(&mut h, egui::Key::F10, shift());
    h.run_steps(2);
    let m = rows_of(&h, 0)
        .menu
        .clone()
        .expect("Shift+F10 opens the menu");
    assert_eq!(m.target, MenuTarget::Process(chrome()));
    assert_eq!(m.cursor, Some(0), "the keyboard starts on the first entry");
    // the menu sits under the selected row
    let row = proc_label(&h, "chrome.exe");
    assert!(
        (m.pos.y - row.bottom()).abs() < 20.0,
        "{:?} is not under the row {row:?}",
        m.pos
    );
    // Down / Up move the cursor and wrap
    press_key(&mut h, egui::Key::ArrowDown);
    assert_eq!(rows_of(&h, 0).menu.as_ref().and_then(|m| m.cursor), Some(1));
    press_key(&mut h, egui::Key::ArrowUp);
    press_key(&mut h, egui::Key::ArrowUp);
    assert_eq!(
        rows_of(&h, 0).menu.as_ref().and_then(|m| m.cursor),
        Some(6),
        "Up from the first entry wraps to the last (Ignore)"
    );
    // the selection did not move under the menu
    assert_eq!(sel(&h, 0), Some(Selection::Process(chrome())));
    // Esc closes the menu first and keeps the selection
    press_key(&mut h, egui::Key::Escape);
    assert!(rows_of(&h, 0).menu.is_none());
    assert_eq!(sel(&h, 0), Some(Selection::Process(chrome())));
    // Enter chooses the entry under the cursor: one Down moves to entry 1, Hide.
    press_with(&mut h, egui::Key::F10, shift());
    h.run_steps(2);
    press_key(&mut h, egui::Key::ArrowDown);
    press_key(&mut h, egui::Key::Enter);
    h.run_steps(2);
    assert!(rows_of(&h, 0).menu.is_none(), "Enter closed the menu");
    assert_eq!(
        rows_of(&h, 0).hidden,
        vec!["chrome.exe".to_string()],
        "and did what the entry says"
    );
}

/// An open row menu does not outlive the opening of the Settings sheet: its Enter and arrow
/// keys must not act on a row while the sheet owns the keyboard.
#[test]
fn an_open_row_menu_closes_when_the_sheet_opens_and_enter_then_acts_on_the_sheet_only() {
    let mut h = disk0(Lang::En);
    click_proc(&mut h, "chrome.exe");
    press_with(&mut h, egui::Key::F10, shift());
    h.run_steps(2);
    assert!(rows_of(&h, 0).menu.is_some(), "the menu is open");
    // the sheet opens by the keyboard (the gear), which leaves the menu open
    h.state_mut().settings_open = true;
    h.run_steps(3);
    assert!(
        rows_of(&h, 0).menu.is_none(),
        "the menu closed with the sheet"
    );
    press_key(&mut h, egui::Key::Enter);
    h.run_steps(2);
    assert!(
        rows_of(&h, 0).hidden.is_empty(),
        "Enter on the sheet did not run a menu entry"
    );
}

#[test]
fn shift_f10_on_a_file_row_offers_the_file_entries_and_enter_on_copy_path_copies_it() {
    let mut h = disk0(Lang::En);
    click_file(&mut h, "data_3");
    press_with(&mut h, egui::Key::F10, shift());
    h.run_steps(2);
    let m = rows_of(&h, 0).menu.clone().expect("the menu of a file row");
    assert_eq!(
        m.target,
        MenuTarget::File {
            file: chrome_file(),
            process: "chrome.exe".into()
        }
    );
    // entries: filter file, filter process, hide, copy name, copy PID, copy path ...
    for _ in 0..5 {
        press_key(&mut h, egui::Key::ArrowDown);
    }
    assert_eq!(rows_of(&h, 0).menu.as_ref().and_then(|m| m.cursor), Some(5));
    h.input_mut().events.push(egui::Event::Key {
        key: egui::Key::Enter,
        physical_key: Some(egui::Key::Enter),
        pressed: true,
        repeat: false,
        modifiers: egui::Modifiers::NONE,
    });
    let copied = copied_during(&mut h, 3);
    assert_eq!(copied, vec![CHROME_FILE.to_string()]);
}

#[test]
fn shift_f10_while_typing_in_the_filter_box_is_left_to_the_box() {
    let mut h = disk0(Lang::En);
    click_proc(&mut h, "chrome.exe");
    let filter = rects_of_filter(&h);
    left_click(&mut h, filter.center());
    h.run_steps(2);
    press_with(&mut h, egui::Key::F10, shift());
    assert!(
        rows_of(&h, 0).menu.is_none(),
        "a focused text field keeps every key"
    );
}

/// The filter box of the disk panel (the one text field on the page).
fn rects_of_filter(h: &H) -> egui::Rect {
    h.query_all_by_role(egui::accesskit::Role::TextInput)
        .filter_map(|n| rect_of(&n))
        .next()
        .expect("the filter box")
}

/// True when the render has a pixel of `color` in the strip up to 40 px left of `label`, with
/// what was read for the message of a failed check.
fn bar_before(h: &mut H, label: egui::Rect, color: egui::Color32) -> (bool, String) {
    let img = rendered!(h).expect("render");
    let y = label.center().y as u32;
    let (from, to) = (
        (label.left() as u32).saturating_sub(40),
        label.left() as u32,
    );
    let read: Vec<[u8; 4]> = (from..=to).map(|x| img.get_pixel(x, y).0).collect();
    let found = read.iter().any(|p| near(*p, color));
    let note = format!(
        "bar colour {:?}, read at x {from}..={to}, y {y}: {read:?}, {}",
        color.to_array(),
        adapter_note()
    );
    (found, note)
}

#[test]
fn the_selected_row_has_a_solid_bar_and_the_related_rows_only_the_soft_tint() {
    for dark in [true, false] {
        let mut h = disk0(Lang::En);
        h.state_mut().appearance = if dark {
            Appearance::Dark
        } else {
            Appearance::Light
        };
        h.run_steps(4);
        let accent = crate::theme::Palette::of(dark).accent;
        let chrome_row = proc_label(&h, "chrome.exe");
        let file_row = file_label(&h, "data_3");
        let (found, note) = bar_before(&mut h, chrome_row, accent);
        assert!(!found, "dark={dark}: no bar before a click: {note}");
        click_proc(&mut h, "chrome.exe");
        let chrome_row = proc_label(&h, "chrome.exe");
        let file_row2 = file_label(&h, "data_3");
        assert_eq!(file_row, file_row2, "rows did not move");
        let (found, note) = bar_before(&mut h, chrome_row, accent);
        assert!(
            found,
            "dark={dark}: the selected process row has the accent bar: {note}"
        );
        let (found, note) = bar_before(&mut h, file_row2, accent);
        assert!(
            !found,
            "dark={dark}: its file row (related) has the tint but no bar: {note}"
        );
        // the other way round
        click_file(&mut h, "data_3");
        let file_row3 = file_label(&h, "data_3");
        let (found, note) = bar_before(&mut h, file_row3, accent);
        assert!(found, "dark={dark}: the file row has the bar: {note}");
        let chrome_row = proc_label(&h, "chrome.exe");
        let (found, note) = bar_before(&mut h, chrome_row, accent);
        assert!(
            !found,
            "dark={dark}: the process of a selected file is only tinted: {note}"
        );
    }
}

// ---------------------------------------------------------------------------------------------
// D61: alert wording and scope, compact cards, readable recovery, ETW advice, narrow window
// ---------------------------------------------------------------------------------------------

/// The share of its parent split that the group holding `pane` has.
fn share_of(dock: &DockState<Pane>, pane: Pane) -> f32 {
    let (surface, node, _) = dock.find_tab(&pane).expect("the tab");
    let parent = node.parent().expect("a split");
    match &dock[surface][parent] {
        Node::Vertical(split) | Node::Horizontal(split) => {
            let fraction = &split.fraction;
            if node.is_left() {
                *fraction
            } else {
                1.0 - *fraction
            }
        }
        other => panic!("not a split: {other:?}"),
    }
}

/// The height of the button with this exact label (the first one on the page).
#[track_caller]
fn button_height(h: &H, label: &str) -> f32 {
    label_rects(h, label)
        .first()
        .unwrap_or_else(|| panic!("no button {label:?}"))
        .height()
}

#[test]
fn the_ignore_button_names_its_real_scope_and_undo_and_watch_again_stay_easy_to_hit() {
    let mut h = demo(Lang::En, BIG, Preset::Tabs);
    wait_for(&mut h, |a| a.process.eq_ignore_ascii_case("svchost.exe"));
    show_findings_expanded(&mut h, Lang::En);
    // open the svchost card (the list is compact), its header is its process name
    let header = label_rects(&h, "svchost.exe (camsvc)")[0];
    left_click(&mut h, header.center());
    h.run_steps(3);
    // every Ignore says every disk (the card's, and the one in the banner's menu); the service
    // host says it silences all its services
    assert_eq!(count_contains(&h, "(every disk)"), 1, "the card");
    open_banner_menu(&mut h, Lang::En);
    assert_eq!(
        count_contains(&h, "(every disk)"),
        2,
        "and the banner's menu"
    );
    press_key(&mut h, egui::Key::Escape);
    h.run_steps(3);
    assert_eq!(count_contains(&h, "(every disk)"), 1, "Esc closes the menu");
    let host = "Ignore alerts for ALL services in svchost.exe (every disk)";
    assert_eq!(
        count_label(&h, host),
        1,
        "the svchost card says its real scope"
    );
    assert!(
        count_label(&h, "Ignore svchost.exe") == 0,
        "the old, narrower wording is gone"
    );
    click_exact(&mut h, host);
    assert_eq!(h.state().source.ignored_processes().len(), 1);
    // Undo is a target of at least 24 points
    assert!(
        button_height(&h, "Undo") >= 24.0,
        "Undo is too small to hit"
    );
    click_exact(&mut h, "Undo");
    assert!(h.state().source.ignored_processes().is_empty());
    // ... and so is Watch again, once the strip is gone (the alert returns when the problem
    // builds up again)
    wait_for(&mut h, |a| a.process.eq_ignore_ascii_case("svchost.exe"));
    // it came back as a card of its own (closed): open it again
    if count_label(&h, host) == 0 {
        let header = label_rects(&h, "svchost.exe (camsvc)")[0];
        left_click(&mut h, header.center());
        h.run_steps(3);
    }
    click_exact(&mut h, host);
    pass_time(&mut h, 10);
    show_pane(&mut h, Pane::Findings);
    assert!(button_height(&h, "Watch again") >= 24.0);
    click_exact(&mut h, "Watch again");
    assert!(h.state().source.ignored_processes().is_empty());
}

#[test]
fn every_alert_text_follows_the_ui_language_in_cards_banner_and_copies() {
    use crate::alert_text;
    for lang in [Lang::Vi, Lang::Zh, Lang::Ja] {
        let mut h = demo(lang, BIG, Preset::Tabs);
        wait_for(&mut h, |a| a.code == "repeated_read");
        wait_for(&mut h, |a| a.code == "sustained_io");
        let alerts = h.state().snap.alerts.clone();
        assert!(alerts.iter().all(|a| a.params().is_some()));
        // the banner
        let top = banner_model(&alerts).expect("a banner").alert;
        assert!(
            count_contains(&h, &alert_text::title(lang, &top)) >= 1,
            "{lang:?} banner"
        );
        assert_eq!(
            count_contains(&h, &top.title),
            0,
            "{lang:?}: no English title left"
        );
        // the open cards: the kind line of the top card
        show_findings_expanded(&mut h, lang);
        expand_cards(&mut h, lang);
        let kind = alert_text::kind_line(lang, &top).expect("a kind");
        assert!(count_label(&h, kind) >= 1, "{lang:?} kind line {kind}");
        // Copy all
        let copied = click_and_copy(&mut h, t(lang, Text::CopyAll));
        let text = copied.first().expect("copied text");
        for a in &alerts {
            for want in [alert_text::title(lang, a), alert_text::detail(lang, a)] {
                assert!(
                    text.contains(&want),
                    "{lang:?}: {want} missing from the copy"
                );
            }
            if let Some(adv) = alert_text::advice(lang, a) {
                assert!(text.contains(&adv.flat()), "{lang:?}: advice missing");
            }
            assert!(
                !text.contains(&a.title),
                "{lang:?}: English title in the copy"
            );
            assert!(
                text.contains(&alert_text::key_number(a).expect("numbers")),
                "{lang:?}: the key number is in the copy"
            );
        }
        // the copy without paths: localised too, and no path or file name
        let copied = click_and_copy(&mut h, t(lang, Text::CopyNoPaths));
        let safe = copied.first().expect("copied text");
        for a in &crate::alert_ux::redacted_alerts(&alerts) {
            assert!(
                safe.contains(&alert_text::title(lang, a)),
                "{lang:?} redacted title"
            );
            assert!(
                safe.contains(&alert_text::detail(lang, a)),
                "{lang:?} redacted detail"
            );
        }
        for a in alerts.iter().filter_map(|a| a.file.as_deref()) {
            let name = a.rsplit('\\').next().unwrap_or(a);
            assert!(
                !safe.contains(a) && !safe.contains(name),
                "{lang:?}: {a} leaked"
            );
        }
    }
}

#[test]
fn a_long_list_is_compact_and_cards_open_one_by_one_or_all_at_once() {
    let mut h = demo(Lang::En, BIG, Preset::Tabs);
    wait_for(&mut h, |a| a.code == "repeated_read");
    assert!(
        crate::alerts::group_alerts(&h.state().snap.alerts).len() > 2,
        "the demo has a long list"
    );
    show_findings_expanded(&mut h, Lang::En);
    let copy = t(Lang::En, Text::AlertCopy);
    // compact: a line per alert with its key number, no card body and no buttons
    assert_eq!(count_label(&h, copy), 0);
    assert_eq!(
        count_label(&h, "Hide for 1 h"),
        1,
        "only the banner has Hide"
    );
    for a in h.state().snap.alerts.clone() {
        let key = crate::alert_text::key_number(&a).expect("numbers");
        assert!(
            count_contains(&h, &key) >= 1,
            "{key} is on the compact card"
        );
    }
    // one card opens by a click on its process name
    let first = h.state().snap.alerts.iter().min_by_key(|a| {
        (
            std::cmp::Reverse(a.severity),
            a.first_seen_ms,
            a.key.clone(),
        )
    });
    let who = crate::alerts::who(first.expect("an alert"));
    let at = label_rects(&h, &who)[0];
    left_click(&mut h, at.center());
    h.run_steps(3);
    assert_eq!(count_label(&h, copy), 1, "exactly that card opened");
    // all at once, then compact again (the opened card closes too)
    click_exact(&mut h, t(Lang::En, Text::AlExpandAll));
    assert!(count_label(&h, copy) >= 1);
    assert_eq!(count_label(&h, t(Lang::En, Text::AlExpandAll)), 0);
    click_exact(&mut h, t(Lang::En, Text::AlCompact));
    assert_eq!(count_label(&h, copy), 0);
    assert_eq!(count_label(&h, t(Lang::En, Text::AlExpandAll)), 1);
}

/// D64: the whole header line of a card opens and closes it, not only the process name.
#[test]
fn a_click_anywhere_on_a_card_header_opens_and_closes_it() {
    let mut h = demo(Lang::En, BIG, Preset::Tabs);
    wait_for(&mut h, |a| a.code == "repeated_read");
    show_findings_expanded(&mut h, Lang::En);
    let copy = t(Lang::En, Text::AlertCopy);
    assert_eq!(count_label(&h, copy), 0, "the list starts compact");
    let first = h
        .state()
        .snap
        .alerts
        .iter()
        .min_by_key(|a| {
            (
                std::cmp::Reverse(a.severity),
                a.first_seen_ms,
                a.key.clone(),
            )
        })
        .cloned()
        .expect("an alert");
    let name = label_rects(&h, &crate::alerts::who(&first))[0];
    // the "for N min" label of the same header line, far from the name
    let span = crate::alerts::duration_text(Lang::En, &first);
    let other = label_rects(&h, &span)
        .into_iter()
        .find(|r| (r.center().y - name.center().y).abs() < 4.0)
        .expect("the duration label on the same line");
    assert!(other.left() > name.right(), "it is not the name");
    left_click(&mut h, other.center());
    assert_eq!(count_label(&h, copy), 1, "a click beside the name opens it");
    let name = label_rects(&h, &crate::alerts::who(&first))[0];
    let other = label_rects(&h, &span)
        .into_iter()
        .find(|r| (r.center().y - name.center().y).abs() < 4.0)
        .expect("the duration label on the same line");
    left_click(&mut h, other.center());
    assert_eq!(
        count_label(&h, copy),
        0,
        "and the same click closes it again"
    );
}

/// The demo app with thresholds so low that the local rules find something on every disk.
fn with_findings(lang: Lang, size: (f32, f32)) -> H {
    let mut h = demo(lang, size, Preset::Tabs);
    {
        let th = &mut h.state_mut().ai.thresholds;
        th.active_warn_percent = 1.0;
        th.active_crit_percent = 2.0;
        th.queue_warn = 0.01;
        th.queue_crit = 0.02;
        th.latency_warn_ms = 0.1;
        th.latency_crit_ms = 0.2;
        th.free_warn_percent = 99;
        th.free_crit_percent = 98;
        th.slow_response_ms = 0.001;
    }
    h.run_steps(3);
    h
}

/// The findings the pane is showing now.
fn findings_now(h: &H) -> Vec<Finding> {
    let a = h.state();
    findings_for(&a.snap, a.window, &a.ai.thresholds)
}

/// D64: the Findings pane, its Copy all text and the redacted copy follow the UI language, with
/// the numbers of the English text, and the copy without file paths never carries one.
#[test]
fn the_findings_follow_the_ui_language_in_the_pane_and_in_both_copies() {
    for lang in Lang::ALL {
        let mut h = with_findings(lang, BIG);
        let findings = findings_now(&h);
        assert!(
            findings.len() >= 3,
            "{lang:?}: the demo has findings: {findings:?}"
        );
        assert!(
            findings.iter().all(|f| f.params.is_some()),
            "{lang:?}: every local finding has its params"
        );
        show_pane(&mut h, Pane::Findings);
        let disks = h.state().snap.disks.clone();
        for f in &findings {
            let title = crate::finding_text::title(lang, f, &disks);
            let detail = crate::finding_text::detail(lang, f);
            assert!(
                count_label(&h, &title) >= 1,
                "{lang:?}: {title:?} is not on screen"
            );
            assert!(
                count_label(&h, &detail) >= 1,
                "{lang:?}: {detail:?} is not on screen"
            );
            if lang == Lang::En {
                assert_eq!(detail, f.detail, "English is the core text");
            } else {
                assert_ne!(detail, f.detail, "{lang:?} is translated: {detail}");
                assert_ne!(title, f.title, "{lang:?} is translated: {title}");
            }
        }
        // Copy all: the same sentences
        let full = click_and_copy(&mut h, t(lang, Text::CopyAll));
        assert_eq!(full.len(), 1, "{lang:?}: one text copied");
        for f in &findings {
            let detail = crate::finding_text::detail(lang, f);
            assert!(
                full[0].contains(&detail),
                "{lang:?}: Copy all misses {detail:?}"
            );
        }
        // and the copy without paths: localised too, and path-free
        let safe = click_and_copy(&mut h, t(lang, Text::CopyNoPaths));
        assert_eq!(safe.len(), 1);
        assert!(
            !safe[0].contains(r":\"),
            "{lang:?}: a path in the redacted copy: {}",
            safe[0]
        );
    }
}

#[test]
fn a_card_of_several_files_says_how_many_in_its_one_line() {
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
    assert!(
        count_label(&h, "3 files") >= 1,
        "the file count is in the header"
    );
}

#[test]
fn the_sentences_do_not_repeat_the_process_name() {
    let mut h = demo(Lang::En, BIG, Preset::Tabs);
    wait_for(&mut h, |a| a.code == "repeated_read");
    wait_for(&mut h, |a| a.code == "sustained_io");
    for lang in Lang::ALL {
        for a in &h.state().snap.alerts {
            let d = crate::alert_text::detail(lang, a);
            assert!(!d.contains(&a.process), "{lang:?}: {d}");
            if let Some(adv) = crate::alert_text::advice(lang, a) {
                if a.code == "sustained_io" || adv.command.is_none() {
                    assert!(!adv.text.contains(&a.process), "{lang:?}: {}", adv.text);
                }
            }
        }
    }
}

#[test]
fn the_undo_strip_names_what_was_hidden_and_show_again_brings_it_back() {
    let mut h = alerted(Lang::En, BIG, Preset::Tabs);
    press_on_a_card(&mut h, Lang::En, "Hide for");
    let undo = h.state().undo.clone().expect("the strip");
    let UndoKind::Hidden { keys, items, .. } = &undo.kind else {
        panic!("a hide");
    };
    assert_eq!(keys.len(), 1);
    let subject = items[0].subject.clone();
    assert!(
        !subject.is_empty() && subject != keys[0],
        "named by process, not by key"
    );
    assert!(
        count_contains(&h, &subject) >= 1 && count_contains(&h, "Hidden for 1 h:") == 1,
        "the strip says what it hid: {subject}"
    );
    assert!(button_height(&h, "Undo") >= 24.0);
    let key = keys[0].clone();
    // let the strip go, then bring the hidden alert back from the ended list
    pass_time(&mut h, 10);
    assert!(h.state().undo.is_none());
    assert!(!h.state().snap.alerts.iter().any(|a| a.key == key));
    show_findings_expanded(&mut h, Lang::En);
    scroll_findings(&mut h, BIG, 100_000.0);
    open_last_card_of(&mut h);
    assert!(button_height(&h, "Show again") >= 24.0);
    click_exact(&mut h, "Show again");
    h.run_steps(3);
    assert!(
        h.state().snap.alerts.iter().any(|a| a.key == key),
        "the alert is shown again"
    );
    assert!(
        !h.state()
            .history
            .ended()
            .iter()
            .any(|e| e.alert.key == key
                && e.reason == Some(crate::alert_history::EndReason::Dismissed)),
        "and it is no longer listed as hidden"
    );
}

#[test]
fn a_hide_that_is_over_has_no_show_again() {
    // after the snooze the alert is not hidden any more: nothing to take back
    let mut h = alerted(Lang::En, BIG, Preset::Tabs);
    press_on_a_card(&mut h, Lang::En, "Hide for");
    let snooze = h.state().source.snooze_secs();
    pass_time(&mut h, 10);
    let e = h
        .state()
        .history
        .ended()
        .first()
        .map(|e| (*e).clone())
        .expect("ended");
    let ended = e.ended_ms.expect("ended at");
    assert!(crate::alerts::still_snoozed(&e, snooze, ended + 1));
    assert!(!crate::alerts::still_snoozed(
        &e,
        snooze,
        ended + snooze * 1000
    ));
}

#[test]
fn the_etw_advice_follows_the_kind_of_error_in_every_language() {
    use crate::states::etw_error_kind;
    use crate::states::EtwErrorKind::*;
    let cases = [
        (
            "Access is denied. (os error 5)",
            NeedsAdmin,
            Text::StateEtwAdvAdmin,
        ),
        (
            "The system cannot find the file specified. (os error 2)",
            Missing,
            Text::StateEtwAdvMissing,
        ),
        (
            "Cannot create a file when that file already exists. (os error 183)",
            Busy,
            Text::StateEtwAdvBusy,
        ),
        (
            "the session failed with 0x8000FFFF",
            Unknown,
            Text::StateEtwAdvUnknown,
        ),
    ];
    let all = [
        Text::StateEtwAdvAdmin,
        Text::StateEtwAdvMissing,
        Text::StateEtwAdvBusy,
        Text::StateEtwAdvUnknown,
    ];
    for lang in Lang::ALL {
        for (err, kind, want) in cases {
            assert_eq!(etw_error_kind(err), kind);
            let mut h = without_collector(lang, BIG, EtwState::Failed(err.into()));
            // the raw error is on screen, and so is what keeps working
            assert!(count_contains(&h, err) >= 1, "{lang:?} {err}");
            assert!(count_label(&h, t(lang, Text::StateEtwFailedNext)) >= 1);
            // only the advice of this kind
            for k in all {
                let n = count_label(&h, t(lang, k));
                assert_eq!(n >= 1, k == want, "{lang:?} {err}: {k:?} shown {n} times");
            }
            // the raw text can be copied exactly
            let copied = click_and_copy(&mut h, t(lang, Text::StateCopyError));
            assert_eq!(copied, [err.to_string()], "{lang:?}");
        }
    }
}

#[test]
fn a_narrow_banner_keeps_every_action() {
    let mut h = alerted(Lang::En, SMALL, Preset::Tabs);
    let top = banner_model(&h.state().snap.alerts)
        .expect("a banner")
        .alert;
    assert!(
        count_contains(&h, &crate::alert_text::title(Lang::En, &top)) >= 1,
        "the subject is there"
    );
    assert_eq!(count_label(&h, "Details"), 1);
    assert_eq!(count_contains(&h, "Hide for"), 1, "Hide stays");
    assert!(
        count_contains(&h, &crate::alert_text::detail(Lang::En, &top)) >= 1,
        "the whole description is the name of the cut line"
    );
    open_banner_menu(&mut h, Lang::En);
    assert_eq!(count_contains(&h, "Ignore "), 1, "Ignore is in the menu");
}

#[test]
fn a_narrow_window_gives_the_focused_group_most_of_the_room() {
    let mut h = alerted(Lang::En, SMALL, Preset::Tabs);
    show_pane(&mut h, Pane::Findings);
    assert!(
        share_of(&h.state().dock, Pane::Findings) > 0.7,
        "Findings in focus"
    );
    focus_or_add(&mut h.state_mut().dock, Pane::Disk(0));
    h.run_steps(3);
    assert!(
        share_of(&h.state().dock, Pane::Disk(0)) > 0.7,
        "the disk in focus"
    );
    assert!(share_of(&h.state().dock, Pane::Findings) < 0.3);
    // the program's own resizing is not "customised": Restore layout stays quiet
    let disks = panel_ids(&h.state().snap.disks);
    assert!(!is_customised(&h.state().dock, Preset::Tabs, &disks, true));
    // a wide window is left alone
    let mut w = alerted(Lang::En, BIG, Preset::Tabs);
    show_pane(&mut w, Pane::Findings);
    assert!((share_of(&w.state().dock, Pane::Findings) - TOP_GROUP_FRAC).abs() < 0.01);
}

#[test]
fn the_disk_summary_line_stays_in_view_while_the_body_scrolls() {
    // a short window: the sections add up to more than the height, so the body scrolls
    let mut h = demo(Lang::En, (760.0, 330.0), Preset::Tabs);
    show_disk(&mut h, 0);
    let queue = |h: &H| {
        contains_rects(h, "Queue")
            .iter()
            .map(|r| r.top())
            .collect::<Vec<_>>()
    };
    let procs = |h: &H| contains_rects(h, "Processes with disk activity")[0].top();
    let (before, p_before) = (queue(&h), procs(&h));
    assert!(!before.is_empty());
    // below the graph: over the graph the wheel zooms its time axis instead (D73)
    let graph = rect_named(&h, &crate::graph_zoom::graph_name(Lang::En, 0));
    let below = egui::pos2(380.0, graph.bottom() + 25.0);
    let input = h.input_mut();
    input.events.push(egui::Event::PointerMoved(below));
    input.events.push(egui::Event::MouseWheel {
        unit: egui::MouseWheelUnit::Point,
        delta: egui::vec2(0.0, -300.0),
        modifiers: egui::Modifiers::NONE,
    });
    h.run_steps(6);
    assert!(
        (procs(&h) - p_before).abs() > 20.0,
        "the body really scrolled"
    );
    let after = queue(&h);
    assert_eq!(before.len(), after.len(), "the summary line is still drawn");
    for (b, a) in before.iter().zip(&after) {
        assert!((a - b).abs() < 0.5, "the summary line moved: {b} -> {a}");
    }
}

#[test]
fn show_on_disk_says_which_filter_it_set_and_clear_filter_undoes_it() {
    for lang in [Lang::En, Lang::Vi, Lang::Zh, Lang::Ja] {
        let mut h = alerted(lang, BIG, Preset::Tabs);
        show_pane(&mut h, Pane::Findings);
        expand_cards(&mut h, lang);
        // the button says where it goes and that it is a filter
        click_contains(&mut h, &stem(lang, Text::ShowOnDisk));
        let (disk, filter) = h
            .state()
            .panels
            .iter()
            .find(|(d, p)| !p.filter.is_empty() && is_active(&h.state().dock, Pane::Disk(**d)))
            .map(|(d, p)| (*d, p.filter.clone()))
            .expect("the panel in front got a filter");
        let note = crate::alerts::fill(t(lang, Text::ShowFilterNote), &[&filter]);
        assert!(count_label(&h, &note) >= 1, "{lang:?}: the filter is named");
        assert!(
            crate::alerts::show_on_disk_label(lang, physical(disk))
                .contains(&physical(disk).to_string()),
            "{lang:?}: the button names the disk"
        );
        // Clear filter empties the box and the strip goes
        let clear = t(lang, Text::RowClearFilter);
        assert!(button_height(&h, clear) >= 24.0);
        click_exact(&mut h, clear);
        assert!(h.state().panels[&disk].filter.is_empty());
        assert_eq!(count_label(&h, &note), 0, "{lang:?}: the strip is gone");
        // a filter typed by the user is not announced as the alert's
        h.state_mut()
            .panels
            .get_mut(&disk)
            .expect("panel")
            .rows
            .show_filter = Some(filter.clone());
        h.state_mut().panels.get_mut(&disk).expect("panel").filter = "other".into();
        h.run_steps(3);
        assert_eq!(count_label(&h, &note), 0);
    }
}

// ---------------------------------------------------------------------------------------------
// D62: toolbar rows, finished alerts, severity marks, one idle message, wording
// ---------------------------------------------------------------------------------------------

/// The top of the first widget labelled exactly `label` that is not a tooltip label.
fn top_of(h: &H, label: &str) -> f32 {
    h.query_all_by_label(label)
        .filter_map(|n| n.accesskit_node().bounding_box())
        .map(|b| b.y0 as f32)
        .fold(f32::INFINITY, f32::min)
}

#[test]
fn the_toolbar_takes_at_most_two_rows_at_760_and_the_disk_summary_stays_visible() {
    for lang in Lang::ALL {
        let mut h = demo(lang, SMALL, Preset::Tabs);
        h.run_steps(3);
        let mut ys: Vec<f32> = [
            Text::Layout,
            Text::RestoreLayout,
            Text::Pause,
            Text::AvgWindow,
            Text::PaneAi,
            Text::PaneBridge,
            Text::SettingsTitle,
        ]
        .iter()
        .map(|k| top_of(&h, t(lang, *k)))
        .collect();
        assert!(
            ys.iter().all(|y| y.is_finite()),
            "{lang:?}: a group is missing: {ys:?}"
        );
        ys.sort_by(f32::total_cmp);
        let rows = 1 + ys.windows(2).filter(|w| w[1] - w[0] > 12.0).count();
        assert!(rows <= 2, "{lang:?}: {rows} toolbar rows at 760 px: {ys:?}");
        // the summary line of the disk stays on screen (pinned above the scrolling body)
        show_disk(&mut h, 0);
        let read = top_of(&h, t(lang, Text::ColRead));
        assert!(
            read.is_finite() && read > 0.0 && read < SMALL.1 * 0.5,
            "{lang:?}: the Read cell of the summary is at {read}"
        );
    }
}

#[test]
fn a_finished_alert_says_was_severity_in_a_neutral_frame_and_why_it_ended() {
    for lang in Lang::ALL {
        let mut h = scene("history", lang, BIG);
        h.run_steps(3);
        let (peak, reason) = {
            let ended = h.state().history.ended();
            let e = ended.first().expect("an ended alert");
            (
                e.peak,
                crate::alerts::reason_text(lang, &[*ended.first().unwrap()]),
            )
        };
        let was = crate::alerts::was_text(lang, peak);
        assert!(count_contains(&h, &was) >= 1, "{lang:?}: no badge {was:?}");
        assert!(
            count_contains(&h, &reason) >= 1,
            "{lang:?}: reason {reason:?}"
        );
        // the live tag of that severity is not used for it: the word alone is a live alert
        let en = crate::alerts::was_text(Lang::En, peak);
        assert!(en.starts_with("Was "), "{en}");
    }
}

#[test]
fn the_storage_table_marks_a_disk_with_an_alert_by_text_and_not_by_colour_alone() {
    for lang in Lang::ALL {
        let mut h = alerted(lang, BIG, Preset::Tabs);
        show_pane(&mut h, Pane::Storage);
        h.run_steps(3);
        let marks = ["!!", "!", "i"];
        let found = marks.iter().any(|m| count_label(&h, m) >= 1);
        assert!(found, "{lang:?}: no severity mark in the Storage table");
        // the tooltip text names the severity too
        let worst = h
            .state()
            .snap
            .alerts
            .iter()
            .map(|a| a.severity)
            .max()
            .expect("alerts");
        assert!(severity_glyph(worst).len() <= 2);
    }
}

#[test]
fn one_idle_message_per_panel_when_both_tables_are_empty() {
    for lang in Lang::ALL {
        let disks = vec![disk_sample(0, &["C:"], 0.0, 0.0)];
        fresh_clock();
        let source = Arc::new(Source::fixed_state(EtwState::Running, disks));
        let app = App::with_source(
            source,
            true,
            Preset::Tabs,
            Vec::new(),
            lang,
            ProfileChoice::Auto,
        );
        let mut h = harness_for(app, BIG);
        h.run_steps(4);
        show_disk(&mut h, 0);
        let idle = states::fill(t(lang, Text::StateIdle), &["5"]);
        let waiting = t(lang, Text::Waiting);
        let n = count_label(&h, &idle) + count_label(&h, waiting);
        assert_eq!(n, 1, "{lang:?}: {n} messages for the panel (idle {idle:?})");
    }
}

#[test]
fn the_vietnamese_names_of_the_disk_numbers_are_the_agreed_ones() {
    assert_eq!(t(Lang::Vi, Text::ColActive), "Mức hoạt động (%)");
    assert_eq!(t(Lang::Vi, Text::ColResponse), "Độ trễ");
    assert!(t(Lang::Vi, Text::GraphScaleAuto).starts_with("Thang đo tự động"));
    // the explanations use the same names
    assert!(t(Lang::Vi, Text::TipActive).starts_with("Mức hoạt động"));
    assert!(t(Lang::Vi, Text::TipResponse).starts_with("Độ trễ"));
}

#[test]
fn the_ignore_entry_says_alerts_and_its_hint_shows_in_the_menu_while_the_cursor_is_on_it() {
    for lang in Lang::ALL {
        let mut h = disk0(lang);
        click_proc(&mut h, "chrome.exe");
        press_with(&mut h, egui::Key::F10, shift());
        h.run_steps(2);
        let short = t(lang, Text::AlertIgnoreShort);
        assert_eq!(
            count_label(&h, short),
            0,
            "{lang:?}: the cursor is on the first entry, no Ignore help yet"
        );
        // Up from the first entry wraps to the last one: Ignore
        press_key(&mut h, egui::Key::ArrowUp);
        h.run_steps(2);
        assert_eq!(
            count_label(&h, short),
            1,
            "{lang:?}: the Ignore help is in the menu itself, not only a tooltip"
        );
        let label = crate::alerts::ignore_label(lang, "chrome.exe");
        assert_eq!(count_label(&h, &label), 1, "{lang:?}: {label}");
        // moving off Ignore takes the help away again
        press_key(&mut h, egui::Key::ArrowDown);
        h.run_steps(2);
        assert_eq!(
            count_label(&h, short),
            0,
            "{lang:?}: help follows the cursor"
        );
    }
    assert_eq!(
        crate::alerts::ignore_label(Lang::En, "chrome.exe"),
        "Ignore alerts for all chrome.exe (every disk)"
    );
    assert_eq!(
        t(Lang::En, Text::AlertIgnoreShort),
        "Until restart; undo in Ignored processes"
    );
}

#[test]
fn a_scrolled_settings_sheet_never_paints_over_its_header() {
    use egui::{pos2, Rect};
    for look in [Appearance::Dark, Appearance::Light] {
        let size = BIG;
        let still = {
            let mut h = settings_scene(Lang::En, size, look, 0.0);
            click_exact(&mut h, t(Lang::En, Text::ProfDetailsRow));
            h.run_steps(3);
            rendered!(h).expect("render")
        };
        let moved = {
            let mut h = settings_scene(Lang::En, size, look, 0.0);
            click_exact(&mut h, t(Lang::En, Text::ProfDetailsRow));
            h.run_steps(3);
            scroll_sheet(&mut h, size, 420.0);
            rendered!(h).expect("render")
        };
        // the header strip of the sheet (56 points, plus its hairline), the same in both
        let w = crate::settings_ui::sheet_width(size.0);
        let strip = Rect::from_min_max(pos2(size.0 - w, 0.0), pos2(size.0, 56.0));
        let scale = still.width() as f32 / size.0;
        let (x0, x1) = (
            (strip.left() * scale) as u32,
            (strip.right() * scale) as u32,
        );
        let y1 = (strip.bottom() * scale) as u32;
        let mut differing = 0;
        for y in 0..y1 {
            for x in x0..x1 {
                if still.get_pixel(x, y) != moved.get_pixel(x, y) {
                    differing += 1;
                }
            }
        }
        assert_eq!(differing, 0, "{look:?}: scrolled rows touched the header");
    }
}

// ---------------------------------------------------------------------------------------------
// "Export history..." in the Settings sheet (D68)
// ---------------------------------------------------------------------------------------------

fn export_button(h: &H) -> egui_kittest::Node<'_> {
    h.get_by_label(t(Lang::En, Text::ExportButton))
}

fn export_path_in(dir: &std::path::Path, name: &str) -> String {
    dir.join(name).to_string_lossy().into_owned()
}

/// The demo with the sheet open and `path` typed in the Export card.
fn export_scene(dir: &std::path::Path, name: &str) -> H {
    let mut h = demo(Lang::En, BIG, Preset::Tabs);
    open_settings(&mut h, Lang::En);
    h.state_mut().export.path = export_path_in(dir, name);
    h.run_steps(3);
    h
}

#[test]
fn export_history_is_disabled_without_data_says_why_and_writes_nothing() {
    let dir = temp_dir("export-nodata");
    let mut h = without_collector(Lang::En, BIG, EtwState::NeedsAdmin);
    open_settings(&mut h, Lang::En);
    h.state_mut().export.path = export_path_in(&dir, "none.csv");
    h.run_steps(3);
    assert!(
        export_button(&h).accesskit_node().is_disabled(),
        "no data: the button is off"
    );
    assert_eq!(count_contains(&h, "nothing to export"), 1);
    // even a click on the (disabled) button writes nothing
    export_button(&h).click_accesskit();
    h.run_steps(3);
    assert_eq!(entries(&dir), 0, "no file without data");
    assert!(h.state().export.last.is_none());
}

#[test]
fn export_history_writes_only_when_pressed_and_drops_paths_by_default() {
    let dir = temp_dir("export-write");
    let mut h = export_scene(&dir, "history.csv");
    // typing a valid path and opening the sheet writes nothing
    assert_eq!(entries(&dir), 0, "never auto-writes");
    assert!(!export_button(&h).accesskit_node().is_disabled());
    assert_eq!(count_contains(&h, "nothing to export"), 0);
    assert!(!h.state().export.include_paths, "paths are off by default");
    export_button(&h).click_accesskit();
    h.run_steps(3);
    let text = std::fs::read_to_string(dir.join("history.csv")).expect("the file");
    assert!(text.starts_with("disk,kind,name,pid,process,"), "{text}");
    assert!(text.contains(",history,"), "the history is in the file");
    assert!(text.contains(",process,"), "process names stay");
    assert!(!text.contains(",file,"), "no file rows without the switch");
    assert_eq!(entries(&dir), 1);
    // the result is told, and the file now exists: pressing again needs Replace
    assert_eq!(count_contains(&h, "Saved "), 1);
    assert!(export_button(&h).accesskit_node().is_disabled());
    assert_eq!(count_label(&h, "Replace the existing file"), 1);
}

#[test]
fn export_history_with_paths_switched_on_and_json_format() {
    let dir = temp_dir("export-json");
    let mut h = export_scene(&dir, "history.csv");
    // a message about an earlier attempt goes away as soon as a choice changes
    h.state_mut().export.last = Some(crate::export_ui::Outcome::Failed("old".into()));
    click_exact(&mut h, "Include file paths");
    assert!(h.state().export.include_paths);
    assert!(
        h.state().export.last.is_none(),
        "a changed choice clears it"
    );
    // CSV is the chosen format to start with, and the selection follows the click
    let on = |h: &H, label: &str| {
        h.get_by_label(label).accesskit_node().toggled() == Some(egui::accesskit::Toggled::True)
    };
    assert!(on(&h, "CSV") && !on(&h, "JSON"));
    click_exact(&mut h, "JSON");
    assert!(on(&h, "JSON") && !on(&h, "CSV"));
    // the typed extension follows the format
    assert_eq!(h.state().export.path, export_path_in(&dir, "history.json"));
    export_button(&h).click_accesskit();
    h.run_steps(3);
    let text = std::fs::read_to_string(dir.join("history.json")).expect("the file");
    let v: serde_json::Value = serde_json::from_str(&text).expect("valid JSON");
    assert_eq!(v["paths_included"], true);
    assert!(
        !v["disks"][0]["files"].as_array().unwrap().is_empty(),
        "file rows are there when asked for"
    );
    // and off again: a second export carries none
    click_exact(&mut h, "Include file paths");
    h.state_mut().export.path = export_path_in(&dir, "again.json");
    h.run_steps(3);
    export_button(&h).click_accesskit();
    h.run_steps(3);
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(dir.join("again.json")).unwrap()).unwrap();
    assert_eq!(v["paths_included"], false);
    assert!(v["disks"][0]["files"].as_array().unwrap().is_empty());
}

#[test]
fn export_history_never_replaces_a_file_unless_confirmed() {
    let dir = temp_dir("export-replace");
    let file = dir.join("keep.csv");
    std::fs::write(&file, "precious").unwrap();
    let mut h = export_scene(&dir, "keep.csv");
    assert!(
        export_button(&h).accesskit_node().is_disabled(),
        "an existing file blocks"
    );
    assert_eq!(count_contains(&h, "already exists"), 1);
    export_button(&h).click_accesskit();
    h.run_steps(3);
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "precious");
    // confirm: the button opens
    click_exact(&mut h, "Replace the existing file");
    assert!(!export_button(&h).accesskit_node().is_disabled());
    // changing the path withdraws the confirmation
    let other = dir.join("other.csv");
    std::fs::write(&other, "also precious").unwrap();
    h.state_mut().export.path = export_path_in(&dir, "other.csv");
    h.run_steps(3);
    assert!(export_button(&h).accesskit_node().is_disabled());
    h.state_mut().export.path = export_path_in(&dir, "keep.csv");
    h.run_steps(3);
    // the same text again is the same agreement; press it
    export_button(&h).click_accesskit();
    h.run_steps(3);
    let now = std::fs::read_to_string(&file).unwrap();
    assert!(now.starts_with("disk,kind,"), "replaced: {now}");
    assert_eq!(std::fs::read_to_string(&other).unwrap(), "also precious");
    // the agreement is spent
    assert!(export_button(&h).accesskit_node().is_disabled());
}

#[test]
fn export_history_validates_the_typed_path_and_names_the_problem() {
    let dir = temp_dir("export-invalid");
    let mut h = export_scene(&dir, "x.csv");
    for (typed, shown) in [
        ("history.csv".to_string(), "Type the full path"),
        (export_path_in(&dir, "x.txt"), "must end with .csv"),
        (
            export_path_in(&dir, r"no\such\x.csv"),
            "folder does not exist",
        ),
        (
            export_path_in(&dir, "a|b.csv"),
            "characters Windows does not allow",
        ),
        (dir.to_string_lossy().into_owned() + r"\dir.csv", ""),
    ] {
        if shown.is_empty() {
            std::fs::create_dir(dir.join("dir.csv")).unwrap();
        }
        h.state_mut().export.path = typed.clone();
        h.run_steps(3);
        assert!(export_button(&h).accesskit_node().is_disabled(), "{typed}");
        let want = if shown.is_empty() {
            "is a folder"
        } else {
            shown
        };
        assert_eq!(count_contains(&h, want), 1, "{typed}: {want}");
    }
    assert_eq!(entries(&dir), 1, "only the folder made for the test");
    // an empty box is silent and disabled
    h.state_mut().export.path.clear();
    h.run_steps(3);
    assert!(export_button(&h).accesskit_node().is_disabled());
}

#[test]
fn the_export_card_is_translated_in_every_language() {
    for lang in Lang::ALL {
        let mut h = demo(lang, BIG, Preset::Tabs);
        open_settings(&mut h, lang);
        for key in [Text::SecExport, Text::ExportButton, Text::ExportPathsLabel] {
            let label = t(lang, key);
            let found = match key {
                // the caption is drawn in upper case
                Text::SecExport => count_contains(&h, &label.to_uppercase()),
                _ => count_label(&h, label),
            };
            assert!(found >= 1, "{lang:?}: {label:?} not in the sheet");
        }
    }
}

#[test]
fn the_export_path_box_takes_typed_text_and_stays_inside_the_card() {
    let dir = temp_dir("export-typing");
    let mut h = demo(Lang::En, BIG, Preset::Tabs);
    open_settings(&mut h, Lang::En);
    let label = t(Lang::En, Text::ExportPathField);
    let field_of = |h: &H| {
        h.query_all_by_label(label)
            .find(|n| n.accesskit_node().role() == egui::accesskit::Role::TextInput)
            .and_then(|n| rect_of(&n))
    };
    let rect = field_of(&h).expect("the path box is a text input named by its caption");
    // inside the sheet, with the card's side padding to spare
    assert!(
        rect.right() <= BIG.0 - 16.0,
        "{rect:?} sticks out of the sheet"
    );
    assert!(rect.width() > 100.0, "{rect:?}");
    // it stops short of the card's right edge (a gap, not touching and not crossing it)
    let row = rect_of(&h.get_by_label(t(Lang::En, Text::ExportPathsLabel))).expect("the row");
    let gap = row.right() - rect.right();
    assert!(
        (4.0..12.0).contains(&gap),
        "the box ends {gap} before the card edge: {rect:?} in {row:?}"
    );
    // typing reaches the state, and a message about an earlier attempt goes away
    h.state_mut().export.last = Some(crate::export_ui::Outcome::Failed("old".into()));
    let typed = export_path_in(&dir, "typed.csv");
    let node = h
        .query_all_by_label(label)
        .find(|n| n.accesskit_node().role() == egui::accesskit::Role::TextInput)
        .expect("text input");
    node.focus();
    h.run_steps(2);
    h.input_mut().events.push(egui::Event::Text(typed.clone()));
    h.run_steps(3);
    assert_eq!(h.state().export.path, typed);
    assert!(
        h.state().export.last.is_none(),
        "editing clears the old result"
    );
    assert!(
        !export_button(&h).accesskit_node().is_disabled(),
        "the typed path is usable"
    );
}

// ---------------------------------------------------------------------------------------------
// unified filter syntax in the filter box (D69)
// ---------------------------------------------------------------------------------------------

#[test]
fn the_filter_box_understands_pid_pname_and_path_terms() {
    let mut h = disk0(Lang::En);
    assert!(!label_rects(&h, "chrome.exe").is_empty());
    assert!(!label_rects(&h, "svchost.exe").is_empty());
    // exact pid keeps one process, and its files
    panel0(&mut h).filter = "pid=4100".into();
    h.run_steps(3);
    assert!(!label_rects(&h, "chrome.exe").is_empty());
    assert!(label_rects(&h, "svchost.exe").is_empty());
    assert_eq!(count_contains(&h, "Filter ignored"), 0);
    // repeating a key allows either, a different key must match as well
    panel0(&mut h).filter = "pid=4100 pid=4360".into();
    h.run_steps(3);
    assert!(!label_rects(&h, "chrome.exe").is_empty());
    assert!(!label_rects(&h, "svchost.exe").is_empty());
    panel0(&mut h).filter = "pid=4100 pid=4360 pname=CHROME.EXE".into();
    h.run_steps(3);
    assert!(!label_rects(&h, "chrome.exe").is_empty());
    assert!(label_rects(&h, "svchost.exe").is_empty());
    // exact means exact: a part of the name matches nothing, `~` matches a part
    panel0(&mut h).filter = "pname=chrome".into();
    h.run_steps(3);
    assert!(label_rects(&h, "chrome.exe").is_empty());
    panel0(&mut h).filter = "pname~chrome".into();
    h.run_steps(3);
    assert!(!label_rects(&h, "chrome.exe").is_empty());
    // a path term narrows the files and leaves the process table alone
    panel0(&mut h).filter = "path~nothing-like-this".into();
    h.run_steps(3);
    assert!(!label_rects(&h, "chrome.exe").is_empty());
    assert!(contains_rects(&h, "data_3").is_empty());
    panel0(&mut h).filter = "path~cache".into();
    h.run_steps(3);
    assert!(!contains_rects(&h, "data_3").is_empty());
}

#[test]
fn a_malformed_filter_term_shows_a_hint_and_never_hides_rows_in_every_language() {
    for lang in Lang::ALL {
        let mut h = disk0(lang);
        panel0(&mut h).filter = "size~5".into();
        h.run_steps(3);
        let hint = t(lang, Text::FilterInvalid).replace("{}", "");
        let hint = hint.trim();
        let rects = contains_rects(&h, hint);
        assert_eq!(rects.len(), 1, "{lang:?}: one hint");
        assert!(
            rects[0].right() <= BIG.0 && rects[0].left() >= 0.0,
            "{lang:?}: hint inside the window: {:?}",
            rects[0]
        );
        // everything is still listed
        assert!(!label_rects(&h, "chrome.exe").is_empty(), "{lang:?}");
        assert!(!label_rects(&h, "svchost.exe").is_empty(), "{lang:?}");
        // a valid text removes the hint
        panel0(&mut h).filter = "pid=4100".into();
        h.run_steps(3);
        assert_eq!(count_contains(&h, hint), 0, "{lang:?}");
        // an empty box has no hint either
        panel0(&mut h).filter.clear();
        h.run_steps(3);
        assert_eq!(count_contains(&h, hint), 0, "{lang:?}");
    }
}

#[test]
fn hostile_filter_text_in_the_box_never_crashes_the_window() {
    let mut h = disk0(Lang::En);
    for text in [
        "\"",
        "pid=",
        "=",
        "~",
        "pid~1",
        "pid=99999999999999999999",
        "a\u{0}b",
        "\u{202e}x",
        "path~\"",
        "'; DROP TABLE x; --",
        ".*",
    ] {
        panel0(&mut h).filter = text.into();
        h.run_steps(2);
    }
    let long = "x ".repeat(5000);
    panel0(&mut h).filter = long;
    h.run_steps(2);
    assert_eq!(count_contains(&h, "Filter ignored"), 1);
    panel0(&mut h).filter = "x".repeat(100_000);
    h.run_steps(2);
    assert_eq!(count_contains(&h, "Filter ignored"), 1);
}

#[test]
fn the_x_clears_a_bad_filter_and_its_hint() {
    let mut h = disk0(Lang::En);
    panel0(&mut h).filter = "size~5".into();
    h.run_steps(3);
    assert_eq!(count_contains(&h, "Filter ignored"), 1);
    click_exact(&mut h, "\u{d7}");
    assert!(h.state().panels[&0].filter.is_empty());
    assert_eq!(count_contains(&h, "Filter ignored"), 0);
}

#[test]
fn filter_by_a_name_with_spaces_or_an_equals_sign_is_quoted_so_it_matches_as_text() {
    let mut h = disk0(Lang::En);
    let at = file_label(&h, "data_3").left_center() + egui::vec2(8.0, 0.0);
    right_click(&mut h, at);
    click_exact(&mut h, "Filter by this file");
    // no spaces or quotes in this path: used as it is
    assert_eq!(h.state().panels[&0].filter, CHROME_FILE);
    assert_eq!(count_contains(&h, "Filter ignored"), 0);
    assert!(!contains_rects(&h, "data_3").is_empty());
    // a path with spaces is quoted and still lists its own row, no hint
    let quoted = diskwatch_core::filter::quote_word(WARP_FILE);
    assert_eq!(quoted, format!("\"{WARP_FILE}\""));
    panel0(&mut h).filter = quoted;
    h.run_steps(3);
    assert_eq!(count_contains(&h, "Filter ignored"), 0);
    assert!(!contains_rects(&h, "warp-svc.exe").is_empty());
    assert!(contains_rects(&h, "data_3").is_empty());
}

// ---------------------------------------------------------------------------------------------
// D73: graph time range, "Active only", "Cumulative since start"
// ---------------------------------------------------------------------------------------------

fn view_of(h: &H, disk: u32) -> ViewChoice {
    h.state().panels[&disk].view
}

/// The panel of D:, which the demo keeps on one disk with E:.
fn d_panel() -> u32 {
    crate::volume_tabs::id(1, "D:").expect("D:")
}

/// The layout with one panel per physical disk (a panel the "+" menu still offers), for the
/// checks of that panel's geometry.
fn by_disk(h: &mut H, kind: Preset) {
    let disks = h.state().disk_ids();
    h.state_mut().dock = preset(kind, &disks);
    // a narrow window gives the group in focus its room again for the new layout
    h.state_mut().was_narrow = false;
    h.run_steps(3);
}

/// The physical disk of a panel number.
fn physical(panel: u32) -> u32 {
    crate::volume_tabs::parts(panel).map_or(panel, |(disk, _)| disk)
}

fn graph_rect(h: &H, lang: Lang, disk: u32) -> egui::Rect {
    rect_named(h, &crate::graph_zoom::graph_name(lang, disk))
}

/// A synthetic wheel event with the pointer at `at`.
fn wheel_at(h: &mut H, at: egui::Pos2, unit: egui::MouseWheelUnit, dy: f32, ctrl_held: bool) {
    h.input_mut().events.push(egui::Event::PointerMoved(at));
    h.step();
    h.input_mut().events.push(egui::Event::MouseWheel {
        unit,
        delta: egui::vec2(0.0, dy),
        modifiers: if ctrl_held {
            ctrl()
        } else {
            egui::Modifiers::NONE
        },
    });
    h.run_steps(6);
}

#[test]
fn the_wheel_over_the_graph_changes_the_time_range_and_does_not_scroll_the_panel() {
    // short window: the panel body can scroll, so a wheel that leaked would move the graph
    let mut h = demo(Lang::En, (760.0, 330.0), Preset::Tabs);
    show_disk(&mut h, 0);
    assert_eq!(view_of(&h, 0).span, Span::S120, "the default range");
    let before = graph_rect(&h, Lang::En, 0);
    let at = before.center();
    use egui::MouseWheelUnit::{Line, Point};
    wheel_at(&mut h, at, Line, -1.0, false);
    assert_eq!(view_of(&h, 0).span, Span::S300);
    wheel_at(&mut h, at, Line, -1.0, false);
    assert_eq!(view_of(&h, 0).span, Span::S300, "the longest");
    wheel_at(&mut h, at, Line, 1.0, false);
    assert_eq!(view_of(&h, 0).span, Span::S120);
    // a trackpad: small movements add up to one step
    wheel_at(&mut h, at, Point, 15.0, false);
    wheel_at(&mut h, at, Point, 15.0, false);
    assert_eq!(view_of(&h, 0).span, Span::S120);
    wheel_at(&mut h, at, Point, 15.0, false);
    assert_eq!(view_of(&h, 0).span, Span::S60);
    // Ctrl+wheel is the interface zoom, not ours
    wheel_at(&mut h, at, Line, 1.0, true);
    assert_eq!(view_of(&h, 0).span, Span::S60);
    wheel_at(&mut h, at, Line, -1.0, false);
    wheel_at(&mut h, at, Point, -300.0, false);
    assert!(
        (graph_rect(&h, Lang::En, 0).top() - before.top()).abs() < 0.5,
        "the panel behind the graph did not scroll"
    );
    // away from the graph the wheel leaves the range alone
    let span = view_of(&h, 0).span;
    wheel_at(
        &mut h,
        egui::pos2(380.0, before.bottom() + 25.0),
        Line,
        1.0,
        false,
    );
    assert_eq!(view_of(&h, 0).span, span);
}

#[test]
fn plus_minus_and_zero_work_only_while_the_graph_has_the_focus() {
    let mut h = disk0(Lang::En);
    for key in [egui::Key::Plus, egui::Key::Minus] {
        press_with(&mut h, key, egui::Modifiers::NONE);
    }
    press_with(&mut h, egui::Key::Plus, egui::Modifiers::NONE);
    assert_eq!(view_of(&h, 0).span, Span::S120, "not focused: nothing");
    // a click on the plot gives the focus
    let at = graph_rect(&h, Lang::En, 0).center();
    left_click(&mut h, at);
    press_with(&mut h, egui::Key::Plus, egui::Modifiers::NONE);
    assert_eq!(view_of(&h, 0).span, Span::S60);
    press_with(&mut h, egui::Key::Equals, egui::Modifiers::NONE);
    assert_eq!(view_of(&h, 0).span, Span::S30);
    press_with(&mut h, egui::Key::Minus, egui::Modifiers::NONE);
    assert_eq!(view_of(&h, 0).span, Span::S60);
    press_with(&mut h, egui::Key::Num0, egui::Modifiers::NONE);
    assert_eq!(view_of(&h, 0).span, Span::S120);
    press_with(&mut h, egui::Key::Minus, egui::Modifiers::NONE);
    assert_eq!(view_of(&h, 0).span, Span::S300);
    // Ctrl+0 stays the interface's own
    press_with(&mut h, egui::Key::Num0, ctrl());
    assert_eq!(view_of(&h, 0).span, Span::S300);
    // a double click resets
    double_click_at(&mut h, at);
    assert_eq!(view_of(&h, 0).span, Span::S120);
}

#[test]
fn the_range_buttons_set_the_range_of_their_own_disk_in_every_language() {
    for lang in Lang::ALL {
        let mut h = disk0(lang);
        for span in [Span::S30, Span::S300, Span::S60, Span::S120] {
            click_exact(&mut h, &crate::graph_zoom::range_button_name(lang, span));
            assert_eq!(view_of(&h, 0).span, span, "{lang:?}");
        }
        click_exact(
            &mut h,
            &crate::graph_zoom::range_button_name(lang, Span::S30),
        );
        assert_eq!(
            view_of(&h, 1).span,
            Span::S120,
            "the other disk keeps its own"
        );
        assert!(count_label(&h, t(lang, Text::ActiveOnly)) >= 1, "{lang:?}");
        assert!(count_label(&h, t(lang, Text::Cumulative)) >= 1, "{lang:?}");
    }
}

#[test]
fn a_narrow_graph_has_one_range_button_that_cycles() {
    let mut h = demo(Lang::Vi, (300.0, 500.0), Preset::Tabs);
    h.state_mut().dock = DockState::new(vec![Pane::Graph(0)]);
    h.run_steps(3);
    let named = |h: &H, s| count_label(h, &crate::graph_zoom::range_button_name(Lang::Vi, s));
    assert_eq!(named(&h, Span::S120), 1);
    assert_eq!(named(&h, Span::S30), 0);
    let graph = graph_rect(&h, Lang::Vi, 0);
    for next in [Span::S300, Span::S30, Span::S60] {
        let now = view_of(&h, 0).span;
        let name = crate::graph_zoom::range_button_name(Lang::Vi, now);
        let button = rect_named(&h, &name);
        assert!(graph.contains_rect(button), "{button:?} in {graph:?}");
        click_exact(&mut h, &name);
        assert_eq!(view_of(&h, 0).span, next);
    }
}

#[test]
fn a_shared_scale_looks_at_each_graph_over_its_own_range() {
    let mut h = demo(Lang::En, BIG, Preset::Tabs);
    h.state_mut().paused = true;
    {
        let a = h.state_mut();
        for d in &mut a.snap.disks {
            d.history = vec![(1.0e6, 0.0); 120];
            d.older = vec![(1.0e6, 0.0); 180];
        }
        // a peak of disk 1 that only the 5 minute range reaches
        a.snap.disks[1].older[10] = (80.0e6, 0.0);
    }
    let peak = |h: &H, same| peer_peak(&h.state().snap.disks, &h.state().panels, 0, same);
    assert_eq!(peak(&h, true), 1.0e6);
    h.state_mut().panels.get_mut(&1).unwrap().view.span = Span::S300;
    assert_eq!(peak(&h, true), 80.0e6);
    assert_eq!(peak(&h, false), 0.0);
}

/// Disk 0 alone, frozen, with svchost.exe quiet in the last seconds.
fn with_a_quiet_process() -> H {
    let mut h = disk0(Lang::En);
    h.state_mut().paused = true;
    let tb = h.state_mut().snap.tables.get_mut(&0).expect("tables");
    tb.active_procs.retain(|r| &*r.process != "svchost.exe");
    tb.active_files.retain(|r| &*r.process != "svchost.exe");
    h.run_steps(2);
    h
}

#[test]
fn active_only_leaves_out_the_quiet_processes_and_files() {
    let mut h = with_a_quiet_process();
    assert!(!view_of(&h, 0).active_only, "off by default");
    assert!(count_label(&h, "svchost.exe") >= 1);
    assert!(!contains_rects(&h, "warp-svc").is_empty());
    click_exact(&mut h, "Active only");
    assert!(view_of(&h, 0).active_only);
    assert_eq!(count_label(&h, "svchost.exe"), 0);
    assert!(contains_rects(&h, "warp-svc").is_empty(), "its files too");
    assert!(count_label(&h, "chrome.exe") >= 1);
    // nothing active at all: the panel says why it is empty
    let tb = h.state_mut().snap.tables.get_mut(&0).unwrap();
    tb.active_procs.clear();
    tb.active_files.clear();
    h.run_steps(3);
    assert_eq!(
        count_label(&h, "No process or file had I/O in the last 3 s."),
        1
    );
    click_exact(&mut h, "Active only");
    assert!(count_label(&h, "svchost.exe") >= 1);
}

fn totals(h: &H, disk: u32) -> Option<std::sync::Arc<crate::cumulative::TotalRows>> {
    h.state().snap.tables[&disk].totals.clone()
}

#[test]
fn cumulative_totals_grow_reset_and_are_dropped_when_switched_off() {
    let mut h = disk0(Lang::En);
    assert!(!view_of(&h, 0).cumulative, "off by default");
    assert!(totals(&h, 0).is_none());
    assert_eq!(count_label(&h, "Reset totals"), 0);
    assert_eq!(count_label(&h, "Ops"), 0);
    pass_time(&mut h, 30);
    click_exact(&mut h, "Cumulative since start");
    pass_time(&mut h, 200);
    h.run_steps(2);
    let first = totals(&h, 0).expect("totals");
    assert!(first.secs > 200, "longer than the history: {}", first.secs);
    assert!(totals(&h, 1).is_none(), "only the switched-on disk");
    let window: u64 = h.state().snap.tables[&0]
        .procs
        .iter()
        .map(|r| r.counters.bytes())
        .sum();
    let sum: u64 = first.procs.iter().map(|r| r.counters.bytes()).sum();
    assert!(
        sum > window * 10,
        "totals {sum} against a window of {window}"
    );
    // the table shows amounts and a count of operations, with the line saying what they cover
    assert_eq!(count_label(&h, "Ops"), 2, "both tables");
    assert_eq!(count_label(&h, "IOPS"), 0);
    assert_eq!(count_contains(&h, "(amounts, not rates)"), 1);
    let biggest = &first.procs[0];
    assert!(
        count_label(&h, &human_bytes(biggest.counters.read_bytes as f64)) >= 1,
        "an amount without /s"
    );
    click_exact(&mut h, "Reset totals");
    let after = totals(&h, 0).expect("still on");
    assert!(after.secs <= 2, "{}", after.secs);
    let sum_after: u64 = after.procs.iter().map(|r| r.counters.bytes()).sum();
    assert!(sum_after < sum / 10, "{sum_after} of {sum}");
    click_exact(&mut h, "Cumulative since start");
    assert!(totals(&h, 0).is_none(), "off drops them");
    assert_eq!(count_label(&h, "Ops"), 0);
}

#[test]
fn totals_switched_on_while_frozen_show_once_and_then_stay_put() {
    let mut h = disk0(Lang::En);
    h.state_mut().paused = true;
    h.run_steps(2);
    click_exact(&mut h, "Cumulative since start");
    h.run_steps(3);
    let shown = totals(&h, 0).expect("shown while frozen");
    pass_time(&mut h, 30);
    assert_eq!(totals(&h, 0), Some(shown.clone()), "frozen");
    click_exact(&mut h, "Reset totals");
    h.run_steps(3);
    assert!(totals(&h, 0).expect("after the reset").secs < shown.secs);
}

#[test]
fn copying_a_selected_row_in_cumulative_mode_copies_the_total() {
    let mut h = disk0(Lang::En);
    pass_time(&mut h, 60);
    h.state_mut().paused = true;
    click_exact(&mut h, "Cumulative since start");
    h.run_steps(3);
    click_proc(&mut h, "chrome.exe");
    h.input_mut().events.push(egui::Event::Copy);
    let copied = copied_during(&mut h, 3);
    let total = totals(&h, 0)
        .unwrap()
        .procs
        .iter()
        .find(|r| &*r.process == "chrome.exe")
        .map(crate::model::process_row_tsv)
        .expect("chrome total");
    assert_eq!(copied, vec![total]);
}

#[test]
fn the_view_choices_are_remembered_only_with_remember_settings() {
    let dir = temp_dir("views");
    let mut h = demo(Lang::En, BIG, Preset::Tabs);
    with_store(&mut h, &dir);
    show_disk(&mut h, 0);
    let choose = |h: &mut H| {
        click_exact(h, "Active only");
        click_exact(h, "Cumulative since start");
        click_exact(
            h,
            &crate::graph_zoom::range_button_name(Lang::En, Span::S300),
        );
    };
    choose(&mut h);
    pass_time(&mut h, 10);
    assert_eq!(entries(&dir), 0, "nothing written while Remember is off");
    let now = h.state().saved();
    h.state_mut().remember.enable(&now);
    h.run_steps(2);
    let text = std::fs::read_to_string(dir.join("settings.json")).expect("the file");
    for bad in ["chrome", "svchost", r"C:\", "totals"] {
        assert!(!text.contains(bad), "{bad}: {text}");
    }
    fresh_clock();
    let app = App::new(
        true,
        Preset::Tabs,
        Vec::new(),
        Lang::En,
        ProfileChoice::Auto,
    )
    .with_settings(
        Some(Store::in_dir(dir.clone())),
        crate::app::Given::default(),
    );
    let mut again = harness_for(app, BIG);
    again.run_steps(4);
    let want = ViewChoice {
        span: Span::S300,
        active_only: true,
        cumulative: true,
    };
    for disk in [0, 1, 2] {
        assert_eq!(view_of(&again, disk), want, "disk {disk}");
        assert!(totals(&again, disk).is_some(), "counting from the start");
    }
    let _ = std::fs::remove_dir_all(dir);
}

// ---------------------------------------------------------------------------------------------
// the elevated helper (D75). No helper process and no Windows prompt: the launcher is a fake.
// ---------------------------------------------------------------------------------------------

mod helper {
    use super::*;
    use diskwatch::export::ExportFormat;
    use diskwatch::live::HelperPlan;
    use diskwatch::live::Link::{Connected, Connecting, Lost};
    use diskwatch_core::{Counters, DeltaRow};
    use diskwatch_ipc::collector::machine::{Batch, Feed};
    use diskwatch_ipc::collector::proto::{ExitReason, Fault};
    use diskwatch_ipc::collector::wire::WireStats;
    use diskwatch_ipc::collector::{
        current_user_sid, new_launch_args, serve, ClientPolicy, ClientTiming, Helper, Launcher,
        ServerPolicy, ServerStatus, ServerTiming, StopSignal,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc::{channel, Receiver};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    const LONG: Duration = Duration::from_secs(30);

    fn plan_with(launcher: Launcher) -> HelperPlan {
        let me = std::env::current_exe().unwrap();
        HelperPlan {
            args: new_launch_args().unwrap(),
            launcher,
            policy: ClientPolicy {
                owners: vec![current_user_sid().unwrap()],
                server_image: me,
            },
            timing: ClientTiming {
                poll: Duration::from_millis(50),
                ..ClientTiming::default()
            },
        }
    }

    /// An app without Administrator rights whose helper plans come from `launcher`; the count
    /// says how often a helper was asked for.
    fn app_with(launcher: impl Fn() -> Launcher + 'static) -> (H, Arc<AtomicUsize>) {
        let asked = Arc::new(AtomicUsize::new(0));
        let n = Arc::clone(&asked);
        let mut h = without_collector(Lang::En, BIG, EtwState::NeedsAdmin);
        h.state_mut().helper_plan = Box::new(move || {
            n.fetch_add(1, Ordering::SeqCst);
            Ok(plan_with(launcher()))
        });
        (h, asked)
    }

    /// Take a new snapshot until `done`, then draw it.
    #[track_caller]
    fn refresh_until(h: &mut H, done: impl Fn(&Snapshot) -> bool) {
        let end = Instant::now() + LONG;
        loop {
            let app = h.state_mut();
            app.snap = app.source.snapshot(app.window);
            if done(&app.snap) {
                break;
            }
            assert!(Instant::now() < end, "the state never came");
            std::thread::sleep(Duration::from_millis(10));
        }
        h.run_steps(3);
    }

    fn button() -> &'static str {
        t(Lang::En, Text::HelperButton)
    }

    #[test]
    fn the_button_appears_only_next_to_restart_as_administrator() {
        let h = without_collector(Lang::En, BIG, EtwState::NeedsAdmin);
        assert!(count_label(&h, button()) >= 2, "toolbar and panel");
        assert!(count_label(&h, t(Lang::En, Text::HelperWarning)) >= 1);
        assert!(!h.state().bridge.blocked());
        let denied = EtwState::Failed("Access is denied. (os error 5)".into());
        let h = without_collector(Lang::En, BIG, denied);
        assert!(count_label(&h, button()) >= 1);
        let other = EtwState::Failed("The system cannot find the file specified.".into());
        let h = without_collector(Lang::En, BIG, other);
        assert_eq!(count_label(&h, button()), 0);
        let h = demo(Lang::En, BIG, Preset::Tabs);
        assert_eq!(count_label(&h, button()), 0);
    }

    #[test]
    fn without_a_launcher_nothing_starts_and_the_ui_says_so() {
        // the default of every app that `main` did not make: no test can raise a prompt
        let mut h = without_collector(Lang::En, BIG, EtwState::NeedsAdmin);
        click_exact(&mut h, button());
        // in the status bar and under the buttons of the panel
        assert_eq!(count_label(&h, t(Lang::En, Text::HelperNotStarted)), 2);
        assert_eq!(h.state().source.etw_state(), EtwState::NeedsAdmin);
        assert!(!h.state().bridge.blocked());
    }

    #[test]
    fn while_the_prompt_is_open_the_ui_says_connecting_and_offers_no_second_helper() {
        let (release, prompt) = channel::<()>();
        let prompt = Arc::new(std::sync::Mutex::new(prompt));
        let (mut h, asked) = app_with(move || {
            let prompt = Arc::clone(&prompt);
            Box::new(move |_| {
                let _ = prompt.lock().unwrap().recv();
                Err(Fault::LaunchCancelled)
            })
        });
        click_exact(&mut h, button());
        assert_eq!(asked.load(Ordering::SeqCst), 1);
        assert_eq!(h.state().snap.etw, EtwState::Helper(Connecting));
        assert!(count_label(&h, t(Lang::En, Text::HelperConnecting)) >= 1);
        assert!(count_label(&h, t(Lang::En, Text::HelperStarting)) >= 1);
        assert_eq!(count_label(&h, button()), 0);
        assert!(h.state().bridge.blocked());
        // asking again while it connects starts nothing
        let ctx = h.ctx.clone();
        h.state_mut().start_helper(&ctx);
        assert_eq!(h.state().snap.etw, EtwState::Helper(Connecting));
        // the prompt is denied
        release.send(()).unwrap();
        refresh_until(&mut h, |s| s.etw != EtwState::Helper(Connecting));
        assert_eq!(
            h.state().snap.etw,
            EtwState::Helper(Lost(Fault::LaunchCancelled))
        );
        assert!(count_label(&h, t(Lang::En, Text::HelperCancelled)) >= 1);
        let again = t(Lang::En, Text::HelperAgain);
        assert!(count_label(&h, again) >= 2, "toolbar and panel");
        let before = asked.load(Ordering::SeqCst);
        release.send(()).unwrap();
        click_exact(&mut h, again);
        assert_eq!(asked.load(Ordering::SeqCst), before + 1, "a new prompt");
    }

    #[test]
    fn starting_the_helper_shows_at_once_unless_the_view_is_paused() {
        for paused in [false, true] {
            let (mut h, _) = app_with(|| Box::new(|_| Err(Fault::LaunchCancelled)));
            h.state_mut().paused = paused;
            let ctx = h.ctx.clone();
            h.state_mut().start_helper(&ctx);
            // no frame has run: only start_helper itself can have taken a new snapshot
            let shown = h.state().snap.etw.clone();
            assert_eq!(matches!(shown, EtwState::Helper(_)), !paused, "{shown:?}");
        }
    }

    #[test]
    fn every_lost_state_is_explained_in_every_language() {
        for lang in Lang::ALL {
            for fault in [
                Fault::LaunchCancelled,
                Fault::MissingExe,
                Fault::DifferentAccount,
                Fault::Unverified,
                Fault::Version(Some(9)),
                Fault::EtwFailed,
                Fault::Gone,
            ] {
                let h = without_collector(lang, BIG, EtwState::Helper(Lost(fault)));
                let why = t(lang, states::helper_fault_text(fault));
                assert!(count_label(&h, why) >= 1, "{lang:?} {fault:?}");
                assert!(count_label(&h, t(lang, Text::HelperNoData)) >= 1);
                assert!(count_label(&h, t(lang, Text::HelperAgain)) >= 1);
                assert!(count_label(&h, t(lang, Text::HelperWarning)) >= 1);
                assert_eq!(count_label(&h, t(lang, Text::RestartAdmin)), 0);
            }
        }
        let h = without_collector(Lang::En, BIG, EtwState::Helper(Connected));
        assert!(count_contains(&h, t(Lang::En, Text::HelperRunning)) >= 1);
        assert_eq!(count_label(&h, t(Lang::En, Text::HelperAgain)), 0);
    }

    #[test]
    fn the_bridge_pane_says_why_it_is_off_once_a_helper_was_asked_for() {
        let (mut h, _) = app_with(|| Box::new(|_| Err(Fault::LaunchCancelled)));
        let why = t(Lang::En, Text::BridgeBlockedByHelper);
        show_pane(&mut h, Pane::Bridge);
        assert_eq!(count_label(&h, why), 0);
        click_exact(&mut h, button());
        assert_eq!(count_label(&h, why), 1);
        h.state_mut().bridge.set_enabled(true);
        assert!(!h.state().bridge.enabled());
    }

    /// One row of the present second every time it is asked.
    struct Rows;

    impl Feed for Rows {
        fn start(&mut self) -> bool {
            true
        }

        fn healthy(&mut self) -> bool {
            true
        }

        fn take(&mut self, _: usize, fits: &mut dyn FnMut(&DeltaRow) -> bool) -> Option<Batch> {
            let row = DeltaRow {
                sec: diskwatch_core::clock::now_ms() / 1000,
                disk: 0,
                volume: Some(Arc::from("C:")),
                pid: 4321,
                process: Arc::from("fromhelper.exe"),
                file: Some(Arc::from("C:\\data\\from-helper.bin")),
                counters: Counters {
                    read_bytes: 4096,
                    read_ops: 1,
                    ..Counters::default()
                },
            };
            fits(&row);
            Some(Batch {
                rows: vec![row],
                more: false,
                stats: WireStats {
                    etw_lost: Some(7),
                    channel_drops: 2,
                    ..WireStats::default()
                },
            })
        }
    }

    struct Running;

    impl Helper for Running {
        fn pid(&self) -> u32 {
            std::process::id()
        }

        fn exit_code(&self) -> Option<u32> {
            None
        }
    }

    type Served = (StopSignal, Receiver<ExitReason>);

    /// A "helper" that is the real pipe server on a thread of this process.
    fn in_process(tell: std::sync::mpsc::Sender<Served>) -> Launcher {
        let me = std::env::current_exe().unwrap();
        let policy = ServerPolicy::for_this_user(&current_user_sid().unwrap(), vec![me]).unwrap();
        Box::new(move |args| {
            let stop = StopSignal::new().unwrap();
            let (ended, end) = channel();
            let (waiting, ready) = channel();
            let (a, s) = (args.clone(), stop.clone());
            std::thread::spawn(move || {
                let reason = serve(
                    &a,
                    &policy,
                    ServerTiming::default(),
                    Rows,
                    "test",
                    &s,
                    &|st| {
                        if st == ServerStatus::Waiting {
                            let _ = waiting.send(());
                        }
                    },
                );
                let _ = ended.send(reason);
            });
            ready.recv_timeout(LONG).expect("the pipe");
            tell.send((stop, end)).unwrap();
            Ok(Box::new(Running) as Box<dyn Helper>)
        })
    }

    #[test]
    fn rows_of_the_helper_fill_the_tables_and_its_history_stays_when_it_is_gone() {
        let (tell, served) = channel();
        let (mut h, _) = app_with(move || in_process(tell.clone()));
        click_exact(&mut h, button());
        let (stop, end) = served.recv_timeout(LONG).unwrap();
        refresh_until(&mut h, |s| {
            s.etw == EtwState::Helper(Connected)
                && s.tables.get(&0).is_some_and(|t| !t.procs.is_empty())
        });
        assert!(count_contains(&h, "fromhelper.exe") >= 1);
        assert!(count_contains(&h, t(Lang::En, Text::HelperRunning)) >= 1);
        let source = Arc::clone(&h.state().source);
        assert!(source.has_history());
        // the other readers (the bridge) never get what the helper sent
        let other = source.snapshot_readonly(30);
        assert_eq!(other.etw, EtwState::NeedsAdmin);
        assert!(other.tables.is_empty());
        stop.set();
        assert_eq!(end.recv_timeout(LONG), Ok(ExitReason::Stopped));
        refresh_until(&mut h, |s| matches!(s.etw, EtwState::Helper(Lost(_))));
        assert_eq!(h.state().snap.etw, EtwState::Helper(Lost(Fault::Gone)));
        assert!(count_label(&h, t(Lang::En, Text::HelperGone)) >= 1);
        assert!(source.has_history(), "what was collected stays");
        // the tables look at a window that ends now: the rows leave them as it passes
        let end = std::time::Instant::now() + LONG;
        while source
            .snapshot(1)
            .tables
            .get(&0)
            .is_some_and(|t| !t.procs.is_empty() || !t.files.is_empty())
        {
            assert!(std::time::Instant::now() < end, "the window never passed");
            std::thread::yield_now();
        }
        let kept = source.export_history(ExportFormat::Json, false).unwrap();
        assert!(
            kept.contains("fromhelper.exe"),
            "the history still has them"
        );
        let kept: serde_json::Value = serde_json::from_str(&kept).unwrap();
        assert_eq!(kept["lost_events"], 9, "lost by ETW plus the full channel");
    }
}

// ---------------------------------------------------------------------------------------------
// D95: nothing under a scroll bar, every column reachable
// ---------------------------------------------------------------------------------------------

/// The size of the disk window of the report this check came from.
const REPORTED: (f32, f32) = (950.0, 670.0);
/// What a scroll bar takes at its widest.
const BAR: f32 = 10.0;

#[derive(Clone, Copy, Debug, PartialEq)]
enum Crowded {
    /// Disk 0 in a window of its own.
    Window,
    Tabs,
    SideBySide,
    Monitor,
}

/// The demo with 48 processes and 500 files with long paths on every disk, frozen so that the
/// rows stay.
fn crowded(lang: Lang, size: (f32, f32), place: Crowded) -> H {
    let preset = match place {
        Crowded::SideBySide => Preset::SideBySide,
        Crowded::Monitor => Preset::Monitor,
        _ => Preset::Tabs,
    };
    let mut h = demo(lang, size, preset);
    by_disk(&mut h, preset);
    crowd(&mut h, place);
    h
}

/// Fill the tables of the running demo with the bad case and freeze it.
fn crowd(h: &mut H, place: Crowded) {
    use diskwatch_core::aggregate::{FileRow, ProcessRow};
    let app = h.state_mut();
    app.paused = true;
    let counters = |i: u64| diskwatch_core::Counters {
        read_bytes: (600 - i) * 150_000,
        write_bytes: (600 - i) * 90_000,
        read_ops: 8_000 - i,
        write_ops: 500,
        latency_us_sum: 1_900,
        latency_ops: 1,
    };
    for tb in app.snap.tables.values_mut() {
        tb.procs = (0..48u64)
            .map(|i| ProcessRow {
                pid: 41_000 + i as u32,
                process: format!("build-worker-{i:02}.exe").into(),
                counters: counters(i),
            })
            .collect();
        tb.files = (0..500u64)
            .map(|i| FileRow {
                path: format!(
                    r"C:\Work\sample-project\target\debug\incremental\a-long-folder-name\object-{i:03}.bin"
                )
                .into(),
                pid: 41_000 + (i % 48) as u32,
                process: format!("build-worker-{:02}.exe", i % 48).into(),
                counters: counters(i),
            })
            .collect();
    }
    if place == Crowded::Window {
        app.detached = vec![0];
        app.window_only = true;
    }
    h.run_steps(8);
}

/// The right edges of every widget whose label starts with `label` (a sorted column has an
/// arrow after its name).
fn rights(h: &H, label: &str) -> Vec<f32> {
    h.query_all_by_label_contains(label)
        .filter(|n| n.accesskit_node().role() != egui::accesskit::Role::Label)
        .filter_map(|n| rect_of(&n))
        .map(|r| r.right())
        .collect()
}

#[test]
fn a_crowded_disk_window_draws_nothing_under_its_scroll_bars() {
    for width in [REPORTED.0, 760.0, 520.0] {
        for lang in Lang::ALL {
            let h = crowded(lang, (width, REPORTED.1), Crowded::Window);
            // the window's margin, then the bar of the panel
            let panel = width - 8.0 - BAR;
            let range = crate::graph_zoom::range_button_name(lang, Span::S300);
            let buttons = rights(&h, &range);
            assert!(!buttons.is_empty(), "{lang:?} {width}: no {range}");
            for r in buttons {
                assert!(r <= panel, "{lang:?} {width}: range button ends at {r}");
            }
            // the last column of both tables also stays clear of the table's own bar
            let last = if width >= REPORTED.0 {
                "IOPS"
            } else {
                t(lang, Text::ColWrite)
            };
            let found = rights(&h, last);
            assert!(found.len() >= 2, "{lang:?} {width}: {last} {found:?}");
            for r in found {
                assert!(
                    r <= panel - BAR + 0.5,
                    "{lang:?} {width}: {last} ends at {r}"
                );
            }
        }
    }
}

#[test]
fn a_crowded_disk_panel_in_the_main_window_draws_nothing_under_its_scroll_bars() {
    for place in [Crowded::Tabs, Crowded::SideBySide] {
        let h = crowded(Lang::En, REPORTED, place);
        // the dock's own edge is at least 2 px inside the window
        let panel = REPORTED.0 - 2.0 - BAR;
        let iops = rights(&h, "IOPS");
        let last = if iops.is_empty() {
            rights(&h, t(Lang::En, Text::ColWrite))
        } else {
            iops
        };
        assert!(!last.is_empty());
        for r in last {
            assert!(r <= panel - BAR + 0.5, "a column ends at {r}");
        }
        let mut buttons = 0;
        for span in Span::ALL {
            let name = crate::graph_zoom::range_button_name(Lang::En, span);
            for r in rights(&h, &name) {
                buttons += 1;
                assert!(r <= panel + 0.5, "{name} ends at {r}");
            }
        }
        // a narrow graph shows only the chosen range, but never none
        assert!(buttons > 0, "no range button");
        if place == Crowded::SideBySide {
            each_panel_keeps_its_own_edges(&h, Lang::En, &[0, 1, 2]);
        }
    }
}

/// Panels side by side: each disk's graph, table columns and range buttons against the edges of
/// that panel (the window's edge says nothing about the ones further left). The edges come from
/// the dock's layout, not from anything the panel draws: content that is too wide as a whole
/// must not move them.
#[track_caller]
fn each_panel_keeps_its_own_edges(h: &H, lang: Lang, disks: &[u32]) {
    let bodies: Vec<egui::Rect> = disks.iter().map(|d| panel_body(h, *d)).collect();
    let margin = f32::from(h.ctx.style().spacing.window_margin.right);
    for (i, (disk, body)) in disks.iter().zip(&bodies).enumerate() {
        // A panel owns what starts between its left edge and the next panel's, so that a widget
        // pushed over its own right edge is still counted as its own.
        let next = bodies.get(i + 1).map_or(f32::INFINITY, |b| b.left());
        assert!(next >= body.right() - 0.5, "panels are not left to right");
        let own = |r: &egui::Rect| r.left() >= body.left() - 0.5 && r.left() < next - 0.5;
        // the dock's margin, then the bar of the panel; each table keeps room for its own too
        let content = body.right() - margin - BAR;
        let graph = graph_rect(h, lang, *disk);
        assert!(
            own(&graph) && graph.right() <= content + 0.5,
            "disk {disk}: the graph {graph:?} reaches the scroll bar of {body:?}"
        );
        let headers = |label: &str| -> Vec<egui::Rect> {
            h.query_all_by_label_contains(label)
                .filter(|n| n.accesskit_node().role() != egui::accesskit::Role::Label)
                .filter_map(|n| rect_of(&n))
                .filter(|r| own(r) && r.top() >= graph.bottom())
                .collect()
        };
        let mut columns = headers(t(lang, Text::ColWrite));
        assert!(columns.len() >= 2, "disk {disk}: Write columns {columns:?}");
        // the columns a wide panel has to the right of Write
        for label in [t(lang, Text::ColTotal), t(lang, Text::ColResponse), "IOPS"] {
            columns.extend(headers(label));
        }
        for r in columns {
            assert!(
                r.right() <= content - BAR + 0.5,
                "disk {disk}: a column {r:?} reaches the scroll bar of {body:?}"
            );
        }
        let mut buttons = 0;
        for span in Span::ALL {
            let name = crate::graph_zoom::range_button_name(lang, span);
            for r in label_rects(h, &name).into_iter().filter(|r| own(r)) {
                buttons += 1;
                assert!(
                    r.right() <= content + 0.5,
                    "disk {disk}: {name} {r:?} reaches the scroll bar of {body:?}"
                );
            }
        }
        assert!(buttons > 0, "disk {disk}: no range button");
    }
}

/// Where the dock drew the body of a disk's panel.
#[track_caller]
fn panel_body(h: &H, disk: u32) -> egui::Rect {
    h.state()
        .dock
        .iter_leaves()
        .find(|(_, leaf)| leaf.tabs.contains(&Pane::Disk(disk)))
        .map(|(_, leaf)| leaf.viewport)
        .unwrap_or_else(|| panic!("no panel of disk {disk}"))
}

/// A window narrower than the smallest table scrolls sideways to the last column.
#[test]
fn a_window_narrower_than_its_tables_scrolls_sideways_to_the_last_column() {
    let size = (200.0, 600.0);
    let mut h = crowded(Lang::En, size, Crowded::Window);
    let write = t(Lang::En, Text::ColWrite);
    let before = rights(&h, write);
    let edge = size.0 - 8.0;
    assert!(
        before.iter().any(|r| *r > edge),
        "this width should be too narrow: {before:?}"
    );
    for _ in 0..3 {
        let input = h.input_mut();
        input
            .events
            .push(egui::Event::PointerMoved(egui::pos2(100.0, 400.0)));
        input.events.push(egui::Event::MouseWheel {
            unit: egui::MouseWheelUnit::Point,
            delta: egui::vec2(-600.0, 0.0),
            modifiers: egui::Modifiers::NONE,
        });
        h.run_steps(20);
    }
    let after = rights(&h, write);
    assert!(
        after.len() >= 2 && after.iter().all(|r| *r <= edge - BAR + 0.5),
        "{before:?} -> {after:?}"
    );
}

// ---------------------------------------------------------------------------------------------
// the compact layout (D96): geometry
// ---------------------------------------------------------------------------------------------

/// Everything labelled exactly `label` whose centre lies in `area`.
fn rects_in(h: &H, label: &str, area: egui::Rect) -> Vec<egui::Rect> {
    label_rects(h, label)
        .into_iter()
        .filter(|r| area.contains(r.center()))
        .collect()
}

/// The one widget labelled `label` in `area`.
#[track_caller]
fn rect_in(h: &H, label: &str, area: egui::Rect) -> egui::Rect {
    let found = rects_in(h, label, area);
    assert_eq!(found.len(), 1, "{label:?} in {area:?}: {found:?}");
    found[0]
}

/// The part of the window a disk panel covers sideways: its graph spans it, the header's scroll
/// bar room included when `with_bar`.
fn column_of(h: &H, lang: Lang, disk: u32) -> egui::Rect {
    let g = graph_rect(h, lang, disk);
    egui::Rect::from_x_y_ranges(g.left()..=g.right(), 0.0..=h.ctx.screen_rect().bottom())
}

/// The rectangle of the reconcile line of the panel in `area`.
fn reconcile_rect(h: &H, lang: Lang, area: egui::Rect) -> egui::Rect {
    let part = t(lang, Text::ReconTip);
    let found: Vec<egui::Rect> = contains_rects(h, part)
        .into_iter()
        .filter(|r| area.contains(r.center()))
        .collect();
    assert_eq!(found.len(), 1, "{lang:?}: reconcile line {found:?}");
    found[0]
}

#[test]
fn the_disk_header_is_two_rows_at_the_big_size() {
    let mut h = demo(Lang::En, BIG, Preset::Tabs);
    show_disk(&mut h, 0);
    let column = column_of(&h, Lang::En, 0);
    let graph = graph_rect(&h, Lang::En, 0);
    let header = egui::Rect::from_x_y_ranges(column.x_range(), 40.0..=graph.top());
    let title = rect_in(&h, "Disk 0  C:", header);
    for label in ["Read", "Write", "Active time", "Queue", "Response"] {
        let r = rect_in(&h, label, header);
        assert!(
            (r.center().y - title.center().y).abs() < 4.0,
            "{label} is not on the title's row: {r:?} {title:?}"
        );
    }
    let open = rect_in(
        &h,
        "Open in new window",
        header.expand2(egui::vec2(BAR, 0.0)),
    );
    assert!((open.center().y - title.center().y).abs() < 4.0, "{open:?}");
    assert!(
        open.right() >= graph.right() - 12.0,
        "the icon is at the right: {open:?} {graph:?}"
    );
    assert!(open.width() <= 32.0, "an icon, not a text button: {open:?}");
    let line = reconcile_rect(&h, Lang::En, header);
    assert!(
        line.top() >= title.bottom() - 1.0 && line.height() < 20.0,
        "{line:?}"
    );
    assert!(graph.top() - line.bottom() < 10.0, "{line:?} {graph:?}");
    assert!(
        graph.top() - title.top() <= 48.0,
        "two rows, not {} px",
        graph.top() - title.top()
    );
}

#[test]
fn the_reconcile_line_and_the_icon_carry_the_full_texts() {
    let mut h = demo(Lang::En, BIG, Preset::Tabs);
    show_disk(&mut h, 0);
    let gap = h.state().snap.disks[0].gap.expect("a gap");
    let full = crate::i18n::reconcile_summary(Lang::En, &gap);
    assert_eq!(count_contains(&h, &full), 1, "the name holds the full line");
    assert_eq!(count_contains(&h, t(Lang::En, Text::ReconTip)), 1);
    assert_eq!(count_label(&h, "Open in new window"), 1);
    let painted = painted_texts(&h);
    assert!(!painted.iter().any(|x| x == &full), "the long line is gone");
    assert!(
        !painted.iter().any(|x| x == "Open in new window"),
        "the button is an icon"
    );
    // the tooltip, with the pointer resting on the line
    let area = column_of(&h, Lang::En, 0);
    let at = reconcile_rect(&h, Lang::En, area).left_center() + egui::vec2(20.0, 0.0);
    h.input_mut().events.push(egui::Event::PointerMoved(at));
    h.run_steps(40);
    assert!(
        painted_texts(&h)
            .iter()
            .any(|x| x.contains(&full) && x.contains(t(Lang::En, Text::ReconTip))),
        "the tooltip explains the line"
    );
}

#[test]
fn the_icon_button_opens_the_disk_in_a_window_of_its_own() {
    let mut h = demo(Lang::En, BIG, Preset::Tabs);
    show_disk(&mut h, 0);
    assert!(h.state().detached.is_empty());
    click_exact(&mut h, "Open in new window");
    assert_eq!(h.state().detached, [0]);
}

#[test]
fn a_working_collector_is_a_dot_with_the_text_in_its_name_and_trouble_is_in_words() {
    for lang in Lang::ALL {
        let mut h = without_collector(lang, BIG, EtwState::Running);
        let text = t(lang, Text::EtwRunning);
        assert_eq!(count_label(&h, text), 1, "{lang:?}: the dot has a name");
        assert!(
            !painted_texts(&h).iter().any(|x| x == text),
            "{lang:?}: no words in the toolbar"
        );
        let dot = label_rects(&h, text)[0];
        assert!(dot.width() <= 24.0 && dot.top() < 60.0, "{dot:?}");
        assert!(h.ctx.screen_rect().contains_rect(dot), "{dot:?}");
        h.input_mut()
            .events
            .push(egui::Event::PointerMoved(dot.center()));
        h.run_steps(40);
        assert!(
            painted_texts(&h).iter().any(|x| x == text),
            "{lang:?}: the tooltip says it"
        );
        let mut h = without_collector(lang, BIG, EtwState::Running);
        h.query_all_by_label(text).next().expect("the dot").focus();
        h.run_steps(5);
        assert!(
            painted_texts(&h).iter().any(|x| x == text),
            "{lang:?}: the keyboard focus shows it too"
        );
        let h = without_collector(lang, BIG, EtwState::Failed("boom (os error 2)".into()));
        let error = t(lang, Text::EtwError);
        assert!(
            painted_texts(&h)
                .iter()
                .any(|x| x.contains(error) && x.contains("boom")),
            "{lang:?}: an error is written out"
        );
    }
}

/// The widgets of the banner: Details, Hide and the overflow button.
fn banner_buttons(h: &H, lang: Lang) -> [egui::Rect; 3] {
    [
        t(lang, Text::AlertDetails).to_string(),
        crate::alerts::dismiss_label(lang, h.state().source.snooze_secs()),
        t(lang, Text::MoreActions).to_string(),
    ]
    .map(|label| label_rects(h, &label)[0])
}

#[test]
fn the_banner_is_one_row_when_there_is_room() {
    for size in [BIG, MID] {
        let h = svchost_alerted(Lang::En, size, Preset::Tabs);
        let buttons = banner_buttons(&h, Lang::En);
        let top = banner_model(&h.state().snap.alerts).expect("a banner");
        let title = label_rects(&h, &crate::alert_text::title(Lang::En, &top.alert))[0];
        let detail = label_rects(&h, &crate::alert_text::detail(Lang::En, &top.alert))[0];
        for r in buttons.iter().chain([&detail]) {
            assert!(
                (r.center().y - title.center().y).abs() < 4.0,
                "{size:?}: {r:?} is not on the row of {title:?}"
            );
        }
        assert!(detail.left() >= title.right(), "{detail:?} {title:?}");
        assert!(detail.right() <= buttons[0].left(), "{detail:?}");
        assert!(buttons[2].right() <= size.0, "{:?}", buttons[2]);
        // the whole banner is one row: the dock starts right under it
        let toolbar = rect_named(&h, t(Lang::En, Text::SettingsTitle));
        let tallest = buttons[2].bottom() - toolbar.bottom();
        assert!(tallest < 40.0, "{size:?}: the banner takes {tallest} px");
    }
}

#[test]
fn a_wrapped_banner_keeps_the_description_beside_the_title_and_the_buttons_below() {
    let h = svchost_alerted(Lang::En, SMALL_NARROW_BANNER, Preset::Tabs);
    let top = banner_model(&h.state().snap.alerts).expect("a banner");
    let title = label_rects(&h, &crate::alert_text::title(Lang::En, &top.alert))[0];
    let detail = label_rects(&h, &crate::alert_text::detail(Lang::En, &top.alert))[0];
    assert!(
        (detail.center().y - title.center().y).abs() < 4.0,
        "{detail:?} {title:?}"
    );
    assert!(detail.right() <= SMALL_NARROW_BANNER.0, "{detail:?}");
    for b in banner_buttons(&h, Lang::En) {
        assert!(b.top() >= title.bottom() - 1.0, "{b:?} {title:?}");
        assert!(b.bottom() - title.top() < 60.0, "two rows: {b:?}");
    }
}

/// A width at which the English banner needs a second row for its buttons.
const SMALL_NARROW_BANNER: (f32, f32) = (640.0, 600.0);

#[test]
fn nothing_of_the_banner_or_its_menu_leaves_a_narrow_window() {
    for size in [BIG, MID, SMALL, NARROW] {
        for lang in Lang::ALL {
            let mut h = svchost_alerted(lang, size, Preset::Tabs);
            let screen = h.ctx.screen_rect();
            let buttons = banner_buttons(&h, lang);
            for (i, a) in buttons.iter().enumerate() {
                assert!(screen.contains_rect(*a), "{lang:?} {size:?}: {a:?}");
                for b in &buttons[i + 1..] {
                    assert!(!a.intersects(*b), "{lang:?} {size:?}: {a:?} over {b:?}");
                }
            }
            let ignore = crate::alerts::ignore_label(lang, "svchost.exe");
            assert_eq!(count_label(&h, &ignore), 0);
            open_banner_menu(&mut h, lang);
            let entry = rect_named(&h, &ignore);
            assert!(screen.contains_rect(entry), "{lang:?} {size:?}: {entry:?}");
            click_exact(&mut h, &ignore);
            assert_eq!(
                h.state().source.ignored_processes(),
                ["svchost.exe"],
                "{lang:?} {size:?}"
            );
            assert_eq!(count_label(&h, t(lang, Text::UndoButton)), 1);
        }
    }
}

#[test]
fn the_banner_menu_and_the_help_work_from_the_keyboard() {
    let mut h = svchost_alerted(Lang::En, BIG, Preset::Tabs);
    let ignore = crate::alerts::ignore_label(Lang::En, "svchost.exe");
    h.get_by_label("More actions").focus();
    h.run_steps(2);
    press_key(&mut h, egui::Key::Enter);
    h.run_steps(3);
    assert_eq!(count_label(&h, &ignore), 1, "Enter opens the menu");
    press_key(&mut h, egui::Key::Escape);
    h.run_steps(3);
    assert_eq!(count_label(&h, &ignore), 0, "Esc closes it");
    h.get_by_label("More actions").focus();
    h.run_steps(2);
    press_key(&mut h, egui::Key::Enter);
    h.run_steps(3);
    h.get_by_label(&ignore).focus();
    h.run_steps(2);
    press_key(&mut h, egui::Key::Enter);
    h.run_steps(3);
    assert_eq!(h.state().source.ignored_processes(), ["svchost.exe"]);

    let mut h = disk0(Lang::En);
    let name = row_ui::help_text(Lang::En);
    let hint = t(Lang::En, Text::RowHint);
    assert!(!painted_texts(&h).iter().any(|x| x.contains(hint)));
    h.get_by_label(&name).focus();
    h.run_steps(2);
    press_key(&mut h, egui::Key::Enter);
    h.run_steps(3);
    assert!(
        painted_texts(&h).iter().any(|x| x.contains(hint)),
        "Enter shows the hint"
    );
}

#[test]
fn esc_that_closes_a_popup_keeps_the_selected_row() {
    let mut h = crowded(Lang::En, BIG, Crowded::Tabs);
    click_proc(&mut h, "build-worker-01.exe");
    assert!(sel(&h, 0).is_some(), "a row is selected");
    let name = row_ui::help_text(Lang::En);
    h.get_by_label(&name).focus();
    h.run_steps(2);
    press_key(&mut h, egui::Key::Enter);
    h.run_steps(3);
    assert!(egui::Popup::is_any_open(&h.ctx), "the help is open");
    press_key(&mut h, egui::Key::Escape);
    h.run_steps(3);
    assert!(!egui::Popup::is_any_open(&h.ctx));
    assert!(sel(&h, 0).is_some(), "Esc belonged to the popup");
    // with nothing open, Esc clears the selection as before
    press_key(&mut h, egui::Key::Escape);
    h.run_steps(3);
    assert!(sel(&h, 0).is_none());
}

#[test]
fn ctrl_f_closes_an_open_popup_so_that_esc_belongs_to_the_filter_it_focused() {
    for place in [Crowded::Tabs, Crowded::Window] {
        let mut h = crowded(Lang::En, BIG, place);
        press_with(&mut h, egui::Key::F, ctrl());
        h.input_mut()
            .events
            .push(egui::Event::Text("worker-07".to_string()));
        h.run_steps(3);
        assert_eq!(h.state().panels[&0].filter, "worker-07", "{place:?}");
        h.get_by_label(&row_ui::help_text(Lang::En)).focus();
        h.run_steps(2);
        press_key(&mut h, egui::Key::Enter);
        h.run_steps(3);
        assert!(egui::Popup::is_any_open(&h.ctx), "{place:?}: help is open");
        press_with(&mut h, egui::Key::F, ctrl());
        h.run_steps(2);
        assert!(
            !egui::Popup::is_any_open(&h.ctx),
            "{place:?}: the popup stays open beside the focused filter"
        );
        assert_eq!(h.state().panels[&0].filter, "worker-07", "{place:?}");
        // with the popup gone, Esc is the filter's, as always
        press_key(&mut h, egui::Key::Escape);
        h.run_steps(3);
        assert_eq!(h.state().panels[&0].filter, "", "{place:?}");
    }
}

#[test]
fn a_sliver_shows_its_drive_letters_and_the_window_button_without_scrolling_sideways() {
    for lang in Lang::ALL {
        let h = crowded(lang, SMALL, Crowded::SideBySide);
        let mut slivers = 0;
        for disk in [1u32, 2] {
            let graph = graph_rect(&h, lang, disk);
            if graph.width() >= SLIVER {
                continue;
            }
            slivers += 1;
            let column = column_of(&h, lang, disk);
            let info = h.state().snap.disks.iter().find(|d| d.disk == disk);
            let title = disk_title(lang, disk, &info.expect("disk").label);
            let inside = |name: &str| {
                let r = label_rects(&h, name)
                    .into_iter()
                    .find(|r| column.x_range().contains(r.left()) && r.bottom() <= graph.top())
                    .unwrap_or_else(|| panic!("{lang:?} {disk}: no {name:?}"));
                assert!(
                    r.right() <= graph.right() + BAR + 0.5 && r.bottom() <= SMALL.1,
                    "{lang:?} {disk}: {name:?} {r:?} leaves {graph:?}"
                );
                r
            };
            let top = inside(&title);
            let open = inside(t(lang, Text::OpenWindow));
            assert!(open.top() >= top.bottom() - 1.0, "{open:?} {top:?}");
            assert!(
                graph.bottom() <= SMALL.1,
                "{lang:?} {disk}: graph {graph:?}"
            );
            let line = contains_rects(&h, t(lang, Text::ReconTip))
                .into_iter()
                .find(|r| column.x_range().contains(r.left()))
                .expect("the reconcile line");
            assert!(line.top() >= graph.bottom() - 1.0, "{line:?} {graph:?}");
            assert!(line.right() <= graph.right() + BAR + 0.5, "{line:?}");
        }
        assert!(slivers > 0, "{lang:?}: no sliver at {SMALL:?}");
    }
}

#[test]
fn the_filter_sits_on_the_process_heading_and_filters_both_tables() {
    let mut h = crowded(Lang::En, BIG, Crowded::Tabs);
    let area = column_of(&h, Lang::En, 0);
    let heading = rect_named(&h, "Processes with disk activity (48)");
    for label in ["Filter:", "Active only", "Cumulative since start"] {
        let r = rect_in(&h, label, area);
        assert!(
            (r.center().y - heading.center().y).abs() < 5.0,
            "{label} is not on the heading's row: {r:?} {heading:?}"
        );
    }
    // Ctrl+F, then typing: both tables follow
    press_with(&mut h, egui::Key::F, ctrl());
    h.input_mut()
        .events
        .push(egui::Event::Text("worker-07".into()));
    h.run_steps(4);
    assert_eq!(h.state().panels[&0].filter, "worker-07");
    assert_eq!(count_label(&h, "Processes with disk activity (1)"), 1);
    assert_eq!(count_label(&h, "Disk activity (files) (11)"), 1);
    assert_eq!(count_contains(&h, "worker-08"), 0);
    press_key(&mut h, egui::Key::Escape);
    h.run_steps(3);
    assert!(h.state().panels[&0].filter.is_empty());
    assert_eq!(count_label(&h, "Processes with disk activity (48)"), 1);
    // closing the section keeps the filter within reach
    click_exact(&mut h, "Processes with disk activity (48)");
    h.run_steps(20);
    assert_eq!(count_label(&h, "Filter:"), 1);
    assert_eq!(handle_rects(&h, Lang::En).len(), 2);
}

/// Process rows wholly visible in the table of disk 0: between the handle of the graph and the
/// handle of the process table, inside the panel.
fn visible_process_rows(h: &H, lang: Lang) -> usize {
    let column = column_of(h, lang, 0);
    let handles: Vec<egui::Rect> = handle_rects(h, lang)
        .into_iter()
        .filter(|r| column.x_range().contains(r.center().x))
        .collect();
    let bottom = rect_named(h, t(lang, Text::HintDismiss)).top() - 4.0;
    let area = egui::Rect::from_x_y_ranges(
        column.x_range(),
        handles[0].bottom()..=handles[1].top().min(bottom),
    );
    // a narrow panel cuts the middle of a name; the end stays
    h.query_all_by_label_contains(".exe")
        .filter_map(|n| rect_of(&n))
        .filter(|r| area.contains_rect(*r))
        .count()
}

#[test]
fn the_process_table_shows_five_rows_or_more_by_default_with_crowded_data() {
    for lang in Lang::ALL {
        let h = crowded(lang, BIG, Crowded::Tabs);
        let plain = visible_process_rows(&h, lang);
        assert!(plain >= 5, "{lang:?}: {plain} rows");
        let h = crowded(lang, BIG, Crowded::SideBySide);
        let columns = visible_process_rows(&h, lang);
        assert!(columns >= 5, "{lang:?}: {columns} rows side by side");
        let mut h = alerted(lang, BIG, Preset::Tabs);
        crowd(&mut h, Crowded::Tabs);
        let with_banner = visible_process_rows(&h, lang);
        assert!(
            with_banner >= 5,
            "{lang:?}: {with_banner} rows with the banner"
        );
        // the room the compact header gives back: the same at 950x670, where there were three
        let mut h = alerted(lang, MID, Preset::Tabs);
        crowd(&mut h, Crowded::Tabs);
        let mid = visible_process_rows(&h, lang);
        assert!(mid >= 5, "{lang:?}: {mid} rows at {MID:?}");
        println!(
            "{lang:?} process rows: 1296x839 {plain}, side by side {columns},              with the banner {with_banner}; 950x670 {mid}"
        );
    }
}

#[test]
fn the_filter_row_stays_put_while_the_process_count_changes() {
    for lang in Lang::ALL {
        for width in (640..=1040).step_by(25) {
            let mut h = crowded(lang, (width as f32, MID.1), Crowded::Tabs);
            let at = |h: &H| {
                [t(lang, Text::Filter), t(lang, Text::ActiveOnly)]
                    .map(|label| label_rects(h, label)[0])
            };
            let many = at(&h);
            h.state_mut().panels.get_mut(&0).expect("panel").filter = "worker-07".into();
            h.run_steps(4);
            let one = format!("{} (1)", t(lang, Text::ProcessesHeader));
            assert_eq!(count_label(&h, &one), 1, "{lang:?} {width}");
            for (a, b) in many.iter().zip(at(&h)) {
                assert!(
                    (a.min - b.min).length() < 0.5 && (a.size() - b.size()).length() < 0.5,
                    "{lang:?} {width}: {a:?} moved to {b:?}"
                );
            }
        }
    }
}

/// Columns narrower than this show next to nothing.
const SLIVER: f32 = 100.0;
/// The width under which the window gives the group in focus most of the room.
const SETTINGS_FULL: f32 = crate::settings_ui::FULL_WIDTH_BELOW;

/// Graphs narrower than this belong to a squeezed column.
const SQUEEZED: f32 = 200.0;

/// The widgets a disk panel adds to its header and heading rows, checked to lie inside the
/// panel's column and the window, none over another.
#[track_caller]
fn panel_is_inside(h: &H, lang: Lang, disk: u32, window_only: bool, what: &str) {
    let screen = h.ctx.screen_rect();
    let column = column_of(h, lang, disk);
    let graph = graph_rect(h, lang, disk);
    // the header starts with the title (a Storage table above has the same column names) and is
    // above the scroll area, so it may use the room beside the body's bar
    let info = h.state().snap.disks.iter().find(|d| d.disk == disk);
    let title = disk_title(lang, disk, &info.expect("disk").label);
    let top = label_rects(h, &title)
        .into_iter()
        .find(|r| column.x_range().contains(r.left()) && r.bottom() <= graph.top())
        .unwrap_or_else(|| panic!("{what}: no title {title:?}"))
        .top();
    let header = egui::Rect::from_min_max(
        egui::pos2(graph.left(), top - 4.0),
        egui::pos2(graph.right() + BAR + 0.5, graph.top()),
    );
    let first_handle = handle_rects(h, lang)
        .into_iter()
        .filter(|r| column.x_range().contains(r.center().x))
        .map(|r| r.bottom())
        .fold(f32::INFINITY, f32::min);
    let body = egui::Rect::from_min_max(
        egui::pos2(graph.left() - 0.5, graph.bottom()),
        egui::pos2(graph.right() + 0.5, screen.bottom()),
    );
    let mut found: Vec<(String, egui::Rect, egui::Rect)> = Vec::new();
    let mut add = |label: String, area: egui::Rect, must: bool| {
        let rects: Vec<egui::Rect> = label_rects(h, &label)
            .into_iter()
            .filter(|r| {
                column.x_range().contains(r.left()) && area.y_range().contains(r.center().y)
            })
            .collect();
        assert!(!must || !rects.is_empty(), "{what}: no {label:?}");
        if let Some(r) = rects.first() {
            found.push((label, *r, area));
        }
    };
    let state = h.state();
    add(title.clone(), header, true);
    for key in [
        Text::ColRead,
        Text::ColWrite,
        Text::ColActive,
        Text::ColQueue,
        Text::ColResponse,
    ] {
        add(t(lang, key).to_string(), header, true);
    }
    if !window_only {
        add(t(lang, Text::OpenWindow).to_string(), header, true);
    }
    // a column squeezed to a sliver (side by side in a small window) wraps into more rows than
    // are in view; its body scrolls down to them
    let squeezed = graph.width() < SQUEEZED;
    let bottom = if squeezed {
        screen.bottom() + 200.0
    } else {
        screen.bottom()
    };
    let heading_area = egui::Rect::from_x_y_ranges(
        body.x_range(),
        first_handle..=(first_handle + 200.0).min(bottom),
    );
    let count = state.snap.tables[&disk].procs.len();
    add(
        format!("{} ({count})", t(lang, Text::ProcessesHeader)),
        heading_area,
        true,
    );
    add(row_ui::help_text(lang), heading_area, true);
    add(t(lang, Text::Filter).to_string(), heading_area, true);
    add(t(lang, Text::ActiveOnly).to_string(), heading_area, true);
    add(t(lang, Text::Cumulative).to_string(), heading_area, true);
    for (label, r, area) in &found {
        let scrolled_to = squeezed && *area == heading_area;
        assert!(
            screen.x_range().contains(r.left())
                && screen.x_range().contains(r.right())
                && (scrolled_to || screen.contains_rect(*r)),
            "{what}: {label:?} leaves the window: {r:?}"
        );
        assert!(
            r.left() >= area.left() - 0.5 && r.right() <= area.right() + 0.5,
            "{what}: {label:?} leaves its panel or lies under the bar: {r:?} in {area:?}"
        );
    }
    for (i, (a, ra, _)) in found.iter().enumerate() {
        for (b, rb, _) in &found[i + 1..] {
            assert!(
                !ra.shrink(0.5).intersects(rb.shrink(0.5)),
                "{what}: {a:?} {ra:?} over {b:?} {rb:?}"
            );
        }
    }
    // the second header row is there, above the graph (in a very narrow panel at the top of the
    // scrolled body) and inside the panel
    if info.is_some_and(|d| d.gap.is_some()) {
        let line = contains_rects(h, t(lang, Text::ReconTip))
            .into_iter()
            .find(|r| column.x_range().contains(r.left()))
            .unwrap_or_else(|| panic!("{what}: no reconcile line"));
        assert!(
            line.right() <= header.right() && line.bottom() <= graph.top() + 0.5,
            "{what}: reconcile line {line:?} {graph:?}"
        );
    }
}

#[test]
fn the_compact_panel_stays_inside_in_every_mode_width_and_language() {
    for size in [BIG, MID, SMALL, NARROW] {
        for lang in Lang::ALL {
            for place in [Crowded::Tabs, Crowded::SideBySide, Crowded::Window] {
                // side by side, three disks cannot be read in the narrowest window at all
                if place == Crowded::SideBySide && size.0 < SMALL.0 {
                    continue;
                }
                let h = crowded(lang, size, place);
                let what = format!("{lang:?} {size:?} {place:?}");
                panel_is_inside(&h, lang, 0, place == Crowded::Window, &what);
                // below 800 px the group in focus takes most of the room and the other disks
                // are slivers that scroll sideways: those are not checked
                if place == Crowded::SideBySide && graph_rect(&h, lang, 1).width() >= SLIVER {
                    panel_is_inside(&h, lang, 1, false, &what);
                }
                assert!(
                    size.0 < SETTINGS_FULL || place != Crowded::SideBySide || {
                        graph_rect(&h, lang, 1).width() >= SLIVER
                    },
                    "{what}: a sliver in a wide window"
                );
            }
        }
    }
}

#[test]
fn the_help_of_a_single_table_pane_stays_on_the_filter_row() {
    for size in [BIG, MID, SMALL] {
        for lang in Lang::ALL {
            let h = crowded(lang, size, Crowded::Monitor);
            let help = label_rects(&h, &row_ui::help_text(lang));
            let boxes = label_rects(&h, t(lang, Text::Filter));
            assert!(!help.is_empty());
            for r in help {
                assert!(
                    boxes
                        .iter()
                        .any(|b| (b.center().y - r.center().y).abs() < 6.0),
                    "{lang:?} {size:?}: (?) {r:?} on a row of its own: {boxes:?}"
                );
            }
        }
    }
}

#[test]
fn the_single_table_panes_of_the_monitor_keep_filter_and_help_inside() {
    for size in [BIG, MID, SMALL] {
        for lang in Lang::ALL {
            let h = crowded(lang, size, Crowded::Monitor);
            let screen = h.ctx.screen_rect();
            let help = label_rects(&h, &row_ui::help_text(lang));
            assert!(!help.is_empty(), "{lang:?} {size:?}: no (?)");
            // the graphs of the monitor stand right of the tables
            let graphs = graph_rect(&h, lang, 0).left();
            for label in [
                row_ui::help_text(lang),
                t(lang, Text::Filter).to_string(),
                t(lang, Text::ActiveOnly).to_string(),
                t(lang, Text::Cumulative).to_string(),
            ] {
                for r in label_rects(&h, &label) {
                    assert!(
                        screen.contains_rect(r) && r.right() <= graphs,
                        "{lang:?} {size:?}: {label:?} {r:?} (graphs from {graphs})"
                    );
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// the Storage table as wide as its content, the hidden-columns cue on one line
// ---------------------------------------------------------------------------------------------

/// The body of the dock leaf that holds `pane`.
fn pane_rect(h: &H, pane: Pane) -> egui::Rect {
    let dock = &h.state().dock;
    let (surface, node, _) = dock.find_tab(&pane).expect("the pane is open");
    match &dock[surface][node] {
        Node::Leaf(leaf) => leaf.viewport,
        _ => panic!("{pane:?} is not in a leaf"),
    }
}

/// What the dock leaves around the body of a tab.
const TAB_MARGIN: f32 = 4.0;

#[test]
fn the_window_buttons_of_the_storage_table_are_inside_its_pane() {
    for size in [BIG, MID] {
        for lang in Lang::ALL {
            for place in [Crowded::Tabs, Crowded::SideBySide, Crowded::Monitor] {
                // the Storage pane of the monitor is about two thirds of the window: at 950 the
                // table scrolls sideways there
                if place == Crowded::Monitor && size == MID {
                    continue;
                }
                let h = crowded(lang, size, place);
                let what = format!("{lang:?} {size:?} {place:?}");
                let pane = pane_rect(&h, Pane::Storage);
                // the text buttons: the disk headers below have an icon with the same name
                let buttons: Vec<egui::Rect> = [Text::OpenWindow, Text::OpenWindowShort]
                    .into_iter()
                    .flat_map(|k| label_rects(&h, t(lang, k)))
                    .filter(|r| r.size() != egui::vec2(OPEN_ICON_W, OPEN_ICON_H))
                    .collect();
                assert_eq!(buttons.len(), h.state().snap.disks.len(), "{what}");
                for r in buttons {
                    assert!(
                        r.left() >= pane.left()
                            && r.right() <= pane.right() - TAB_MARGIN - BAR + 0.5,
                        "{what}: the button {r:?} is cut by the pane {pane:?}"
                    );
                }
            }
        }
    }
}

/// A text the last frame painted.
#[derive(Debug)]
struct Painted {
    /// The whole text, also when only a part of it is shown.
    text: String,
    /// Where its glyphs are.
    rect: egui::Rect,
    clip: egui::Rect,
    /// Cut short with an ellipsis for want of room.
    cut: bool,
}

/// Every text the last frame painted. (The accessibility rectangle of a label is its cell, so it
/// cannot show a text that does not fit.)
fn painted(h: &H) -> Vec<Painted> {
    fn walk(s: &egui::Shape, clip: egui::Rect, v: &mut Vec<Painted>) {
        match s {
            egui::Shape::Text(t) if !t.galley.text().is_empty() => v.push(Painted {
                text: t.galley.text().to_string(),
                rect: t.galley.mesh_bounds.translate(t.pos.to_vec2()),
                clip,
                cut: t.galley.elided,
            }),
            egui::Shape::Vec(inner) => inner.iter().for_each(|x| walk(x, clip, v)),
            _ => {}
        }
    }
    let mut v = Vec::new();
    h.output()
        .shapes
        .iter()
        .for_each(|c| walk(&c.shape, c.clip_rect, &mut v));
    v
}

#[test]
fn the_storage_columns_grow_for_very_large_numbers_and_tags_without_overlapping() {
    // wide enough for the grown table: only its own columns could cut or cover a text
    let wide = (2200.0, 700.0);
    for lang in Lang::ALL {
        let mut h = crowded(lang, wide, Crowded::Tabs);
        let app = h.state_mut();
        app.dock = DockState::new(vec![Pane::Storage]);
        for d in &mut app.snap.disks {
            d.read_bps = 9.0e30;
            d.write_bps = 9.0e30;
            d.queue = 1.0e24;
            d.latency_ms = 1.0e24;
            d.active_percent = Some(100.0);
            d.space = Some((u64::MAX, u64::MAX));
            for v in &mut d.volumes {
                v.read_bps = 9.0e30;
                v.write_bps = 9.0e30;
                v.space = Some((u64::MAX, u64::MAX));
                v.note.kind = diskwatch_core::VolumeKind::Removable;
            }
        }
        h.run_steps(8);
        let pane = pane_rect(&h, Pane::Storage);
        let cells: Vec<Painted> = painted(&h)
            .into_iter()
            .filter(|c| pane.contains(c.rect.center()))
            .collect();
        // the queue and response of every disk row, twenty digits and more
        let huge = cells
            .iter()
            .filter(|c| c.text.starts_with("999999999999999"))
            .count();
        assert_eq!(
            huge,
            2 * h.state().snap.disks.len(),
            "{lang:?}: the large numbers are not there: {cells:?}"
        );
        for (i, a) in cells.iter().enumerate() {
            assert!(
                !a.cut && a.clip.expand(0.5).contains_rect(a.rect),
                "{lang:?}: the column cuts {a:?}"
            );
            for b in &cells[i + 1..] {
                assert!(
                    !a.rect.shrink(0.5).intersects(b.rect.shrink(0.5)),
                    "{lang:?}: {a:?} over {b:?}"
                );
            }
        }
    }
}

#[test]
fn the_hidden_columns_cue_is_one_line_with_the_whole_sentence_on_hover() {
    for lang in Lang::ALL {
        let mut h = crowded(lang, MID, Crowded::SideBySide);
        let column = column_of(&h, lang, 0);
        let cue = format!("\u{2026} {}", t(lang, Text::ColumnsHidden));
        let small = egui::TextStyle::Small.resolve(&h.ctx.style());
        let line = h.ctx.fonts(|f| f.row_height(&small));
        let found: Vec<egui::Rect> = label_rects(&h, &cue)
            .into_iter()
            .filter(|r| column.x_range().contains(r.left()))
            .collect();
        assert!(!found.is_empty(), "{lang:?}: no cue");
        for r in &found {
            assert!(r.height() < 1.5 * line, "{lang:?}: {r:?}, a line is {line}");
            assert!(
                r.right() <= column.right() + 0.5,
                "{lang:?}: {r:?} {column:?}"
            );
        }
        let whole = h.ctx.fonts(|f| {
            f.layout_no_wrap(cue.clone(), small.clone(), egui::Color32::WHITE)
                .size()
                .x
        });
        // with the cue on two lines the Vietnamese panel showed two rows
        let rows = visible_process_rows(&h, lang);
        assert!(
            rows >= 3,
            "{lang:?}: {rows} process rows side by side at {MID:?}"
        );
        // cut short on one line, the whole sentence is its tooltip
        if whole > found[0].width() + 0.5 {
            let painted = |h: &H| painted_texts(h).iter().filter(|x| **x == cue).count();
            let before = painted(&h);
            let at = found[0].left_center() + egui::vec2(8.0, 0.0);
            h.input_mut().events.push(egui::Event::PointerMoved(at));
            h.run_steps(8);
            assert_eq!(painted(&h), before + 1, "{lang:?}: no tooltip");
        }
    }
}

// Tests that kill surviving mutants, one file per area (D99).
#[path = "kill_app.rs"]
mod kill_app;
#[path = "kill_misc.rs"]
mod kill_misc;
#[path = "kill_settings.rs"]
mod kill_settings;

#[test]
fn drive_letters_of_one_disk_get_panels_of_their_own_side_by_side() {
    for lang in Lang::ALL {
        let h = demo(lang, BIG, Preset::SideBySide);
        let (d, e) = (d_panel(), crate::volume_tabs::id(1, "E:").expect("E:"));
        for pane in [Pane::Disk(0), Pane::Disk(d), Pane::Disk(e), Pane::Disk(2)] {
            assert!(h.state().dock.find_tab(&pane).is_some(), "{pane:?}");
        }
        assert!(h.state().dock.find_tab(&Pane::Disk(1)).is_none());
        // both are on screen at once, each with its own graph, left to right
        let (left, right) = (graph_rect(&h, lang, d), graph_rect(&h, lang, e));
        assert!(left.right() <= right.left(), "{lang:?}: {left:?} {right:?}");
        for panel in [d, e] {
            let title = disk_title(lang, panel, "");
            assert!(count_label(&h, &title) >= 1, "{lang:?}: {title:?}");
        }
        assert!(disk_title(lang, d, "").starts_with("D:"));
        // the tables of each panel hold only what the whole disk lists for that letter
        let whole = &h.state().snap.tables[&1];
        for (panel, letter) in [(d, "D:"), (e, "E:")] {
            let own = &h.state().snap.tables[&panel].files;
            assert!(!own.is_empty(), "{letter}");
            assert!(
                own.iter().all(|f| f.path.starts_with(letter)),
                "{letter}: another volume's file"
            );
            assert!(own.len() < whole.files.len(), "{letter}");
        }
    }
}

#[test]
fn a_volume_panel_adds_up_totals_of_its_own_drive_letter() {
    let mut h = demo(Lang::En, BIG, Preset::SideBySide);
    let (d, e) = (d_panel(), crate::volume_tabs::id(1, "E:").expect("E:"));
    for panel in [d, e] {
        h.state_mut()
            .panels
            .get_mut(&panel)
            .expect("panel")
            .view
            .cumulative = true;
    }
    pass_time(&mut h, 30);
    for (panel, letter) in [(d, "D:"), (e, "E:")] {
        let totals = h.state().snap.tables[&panel].totals.clone();
        let totals = totals.unwrap_or_else(|| panic!("{letter}: no totals"));
        assert!(totals.secs > 0 && !totals.files.is_empty(), "{letter}");
        assert!(
            totals.files.iter().all(|f| f.path.starts_with(letter)),
            "{letter}: another volume's file"
        );
    }
    // frozen: the totals stay on the panel
    h.state_mut().paused = true;
    h.run_steps(3);
    assert!(h.state().snap.tables[&d].totals.is_some());
    // switching one off drops only that one
    h.state_mut().paused = false;
    h.state_mut()
        .panels
        .get_mut(&d)
        .expect("panel")
        .view
        .cumulative = false;
    h.run_steps(3);
    assert!(h.state().snap.tables[&d].totals.is_none());
    assert!(h.state().snap.tables[&e].totals.is_some());
}

// ---------------------------------------------------------------------------------------------
// D108: the Chinese and Japanese fonts are loaded when something painted needs them
// ---------------------------------------------------------------------------------------------

/// Freeze the demo with Chinese and Japanese process, file and folder names on every disk.
fn cjk_rows(h: &mut H) {
    use diskwatch_core::aggregate::{FileRow, ProcessRow};
    let app = h.state_mut();
    app.paused = true;
    for tb in app.snap.tables.values_mut() {
        let names = ["备份工具.exe", "ドキュメント同期.exe", "chrome.exe"];
        let paths = [
            r"C:\Users\sample\文档\年度报告（最终版）.docx",
            r"C:\Users\sample\ドキュメント\テスト_ﾊﾝｶｸ_ＡＢＣ.xlsx",
            r"C:\Users\sample\写真\旅行【京都】。png",
        ];
        let counters = |i: usize| diskwatch_core::Counters {
            read_bytes: 9_000_000 - i as u64 * 1_000_000,
            write_bytes: 3_000_000,
            read_ops: 80,
            write_ops: 50,
            latency_us_sum: 1_900,
            latency_ops: 1,
        };
        tb.procs = (0..names.len())
            .map(|i| ProcessRow {
                pid: 51_000 + i as u32,
                process: names[i].into(),
                counters: counters(i),
            })
            .collect();
        tb.files = (0..paths.len())
            .map(|i| FileRow {
                path: paths[i].into(),
                pid: 51_000 + i as u32,
                process: names[i].into(),
                counters: counters(i),
            })
            .collect();
    }
}

fn cjk_on_this_machine() -> bool {
    std::path::Path::new(r"C:\Windows\Fonts\msyh.ttc").is_file()
}

fn has_glyph(h: &H, c: char) -> bool {
    h.ctx
        .fonts(|f| f.has_glyph(&egui::FontId::proportional(14.0), c))
}

/// Everything the app writes by itself in English and Vietnamese, symbols included, is shown by
/// Segoe UI and egui's own fonts, and the CJK fonts stay unread.
#[test]
fn no_english_or_vietnamese_scene_needs_a_cjk_font() {
    for name in SCENES {
        if name == "idle-disk" || name == "cjk-names" {
            continue;
        }
        for lang in [Lang::En, Lang::Vi] {
            let h = scene(name, lang, BIG);
            let beyond = crate::fonts::beyond_latin(&h.ctx);
            assert!(beyond.is_empty(), "{name} {lang:?}: {beyond:?}");
            assert!(!crate::fonts::cjk_loaded(&h.ctx), "{name} {lang:?}");
        }
    }
}

#[test]
fn a_cjk_name_in_any_layout_loads_the_fonts_for_the_next_frame() {
    if !cjk_on_this_machine() {
        return;
    }
    for (preset, window) in [
        (Preset::Tabs, false),
        (Preset::SideBySide, false),
        (Preset::Monitor, false),
        (Preset::Tabs, true),
    ] {
        let mut h = demo(Lang::En, BIG, preset);
        by_disk(&mut h, preset);
        if window {
            h.state_mut().detached = vec![0];
            h.state_mut().window_only = true;
            h.run_steps(3);
        }
        assert!(!crate::fonts::cjk_loaded(&h.ctx), "{preset:?} {window}");
        cjk_rows(&mut h);
        h.step();
        assert!(crate::fonts::cjk_loaded(&h.ctx), "{preset:?} {window}");
        h.step();
        for c in "备份ドキュ报告（ﾊＡ【。".chars() {
            assert!(has_glyph(&h, c), "{preset:?} {window}: {c}");
        }
    }
}

#[test]
fn chinese_typed_into_the_filter_loads_the_fonts() {
    if !cjk_on_this_machine() {
        return;
    }
    let mut h = demo(Lang::En, BIG, Preset::Tabs);
    show_disk(&mut h, 0);
    h.input_mut().events.push(egui::Event::Key {
        key: egui::Key::F,
        physical_key: None,
        pressed: true,
        repeat: false,
        modifiers: egui::Modifiers::COMMAND,
    });
    h.run_steps(2);
    assert!(!crate::fonts::cjk_loaded(&h.ctx));
    h.input_mut().events.push(egui::Event::Text("报".into()));
    h.run_steps(2);
    assert!(crate::fonts::cjk_loaded(&h.ctx));
    assert!(has_glyph(&h, '报'));
}

/// Opening Settings must not load the fonts for the sake of two names in the language selector.
#[test]
fn the_language_selector_shows_no_boxes_and_loads_no_font() {
    let mut h = demo(Lang::En, BIG, Preset::Tabs);
    open_settings(&mut h, Lang::En);
    assert_eq!(count_label(&h, "Chinese"), 1);
    assert_eq!(count_label(&h, "Japanese"), 1);
    assert!(!crate::fonts::cjk_loaded(&h.ctx));
    if !cjk_on_this_machine() {
        return;
    }
    click_exact(&mut h, "Chinese");
    h.run_steps(2);
    assert_eq!(h.state().lang, Lang::Zh);
    assert!(crate::fonts::cjk_loaded(&h.ctx));
    assert_eq!(count_label(&h, "中文"), 1, "its own name from now on");
    assert_eq!(count_label(&h, "日本語"), 1);
}

/// `--lang zh` / `ja`, or a remembered one: the very first frame has the fonts.
#[test]
fn a_chinese_or_japanese_start_has_the_fonts_before_the_first_frame() {
    if !cjk_on_this_machine() {
        return;
    }
    for lang in [Lang::Zh, Lang::Ja] {
        let ctx = egui::Context::default();
        install_fonts(&ctx);
        demo_app(lang, Preset::Tabs).preload_fonts(&ctx);
        let _ = ctx.run(Default::default(), |_| {});
        assert!(crate::fonts::cjk_loaded(&ctx), "{lang:?}");
    }
}

#[test]
fn a_newer_build_in_the_update_folder_is_announced_and_installing_asks_first() {
    use crate::updater::Found;
    use std::sync::atomic::{AtomicU32, Ordering};
    static N: AtomicU32 = AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!(
        "diskwatch-ui-update-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    for name in diskwatch::update::FILES {
        std::fs::write(dir.join(name), b"MZ newer build").unwrap();
    }
    let lang = Lang::En;
    let mut h = demo(lang, BIG, Preset::Tabs);
    // off by default: nothing in the bar, nothing found
    assert_eq!(count_label(&h, t(lang, Text::UpdateStatusBar)), 0);
    h.state_mut().update.folder = dir.to_string_lossy().into_owned();
    // the look runs on its own thread: wait for it, bounded
    let start = std::time::Instant::now();
    loop {
        h.run_steps(2);
        if matches!(h.state().update_watch.found(), Found::Newer(_)) {
            break;
        }
        assert!(
            start.elapsed() < std::time::Duration::from_secs(20),
            "no update found"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    h.run_steps(3);
    assert_eq!(
        count_label(&h, t(lang, Text::UpdateStatusBar)),
        1,
        "the bar says so"
    );
    open_settings(&mut h, lang);
    // installing asks first: the button only opens the confirmation
    click_exact(&mut h, t(lang, Text::UpdateInstall));
    assert!(h.state().update.confirming);
    assert_eq!(count_label(&h, t(lang, Text::UpdateYes)), 1);
    click_exact(&mut h, t(lang, Text::UpdateCancel));
    assert!(!h.state().update.confirming);
    assert_eq!(
        count_label(&h, t(lang, Text::UpdateInstall)),
        1,
        "back to the button"
    );
    // clearing the folder switches the feature off again
    h.state_mut().update.folder.clear();
    h.run_steps(3);
    assert_eq!(h.state().update_watch.found(), Found::Off);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn an_agents_request_for_the_update_opens_the_same_confirmation_once() {
    use crate::updater::Found;
    let dir = std::env::temp_dir().join(format!("diskwatch-ui-agent-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    for name in diskwatch::update::FILES {
        std::fs::write(dir.join(name), b"MZ newer build").unwrap();
    }
    let lang = Lang::En;
    let mut h = demo(lang, BIG, Preset::Tabs);
    h.state_mut().update.folder = dir.to_string_lossy().into_owned();
    let start = std::time::Instant::now();
    while !matches!(h.state().update_watch.found(), Found::Newer(_)) {
        h.run_steps(2);
        assert!(
            start.elapsed() < std::time::Duration::from_secs(20),
            "no update found"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(!h.state().settings_open);
    // the agent's call (what the bridge does) only makes the window ask the user
    let answer = h.state().update_watch.handle().ask();
    assert_eq!(answer, diskwatch_core::update_info::UpdateAnswer::Asked);
    h.run_steps(4);
    assert!(
        h.state().settings_open,
        "the question is put in front of the user"
    );
    assert_eq!(count_label(&h, t(lang, Text::UpdateYes)), 1);
    // nothing was installed and the window is still there
    assert!(h.state().update.asked_by_agent);
    click_exact(&mut h, t(lang, Text::UpdateCancel));
    h.run_steps(3);
    assert!(
        !h.state().update_watch.asked(),
        "the request is over once the user decided"
    );
    assert_eq!(count_label(&h, t(lang, Text::UpdateYes)), 0);
    let _ = std::fs::remove_dir_all(&dir);
}
