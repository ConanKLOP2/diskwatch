//! Tests that kill surviving mutants: misc area (D99).
use super::*;
use crate::i18n::{Lang, Text};
use crate::source::{
    resolve_pending, AlertEngine, Demo, DiskInfo, DiskTables, EtwState, FileSizeCache, SizeBook,
    Source, CHANGED_TTL_MS, SIZE_CACHE_MAX, SIZE_CACHE_TTL_MS, SIZE_PENDING_MAX,
};
use diskwatch_core::profile::Profile;
use diskwatch_core::reconcile::{DiskGap, Gap, PhysicalSource};
use diskwatch_core::watch::{Alert, FileStat, FileTimes, ProcessLabeler, WatchConfig, Watchdog};
use diskwatch_core::Aggregator;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, UNIX_EPOCH};

fn args(a: &[&str]) -> Vec<String> {
    a.iter().map(|s| s.to_string()).collect()
}

// ---------------------------------------------------------------------------------------------
// main.rs: the plain flags
// ---------------------------------------------------------------------------------------------

#[test]
fn kill_every_plain_flag_changes_exactly_its_own_choice() {
    use crate::app::Preset;
    let plain = crate::parse_startup(&args(&["gui"]));
    assert_eq!(
        plain,
        crate::Startup {
            demo: false,
            error_log: true,
            name_rundown: true,
            preset: None,
            open: Vec::new(),
            lang: None,
        }
    );
    // an unrelated flag changes nothing
    let other = crate::parse_startup(&args(&["gui", "--profile", "nvme", "--disk-io"]));
    assert_eq!(other, plain);

    let demo = crate::parse_startup(&args(&["gui", "--demo"]));
    assert!(demo.demo);
    assert!(!demo.error_log, "never in demo mode");
    assert!(demo.name_rundown);
    assert_eq!(demo.preset, None);

    let quiet = crate::parse_startup(&args(&["gui", "--no-error-log"]));
    assert!(!quiet.error_log);
    assert!(!quiet.demo && quiet.name_rundown);
    let both = crate::parse_startup(&args(&["gui", "--demo", "--no-error-log"]));
    assert!(!both.error_log && both.demo);

    let no_names = crate::parse_startup(&args(&["gui", "--no-name-rundown"]));
    assert!(!no_names.name_rundown);
    assert!(no_names.error_log && !no_names.demo);

    let monitor = crate::parse_startup(&args(&["gui", "--monitor"]));
    assert_eq!(monitor.preset, Some(Preset::Monitor));
    let tabs = crate::parse_startup(&args(&["gui", "--tabs"]));
    assert_eq!(tabs.preset, Some(Preset::Tabs));
    let both = crate::parse_startup(&args(&["gui", "--tabs", "--monitor"]));
    assert_eq!(both.preset, Some(Preset::Monitor), "--monitor wins");

    let open = crate::parse_startup(&args(&[
        "gui",
        "--open-window",
        "2",
        "--tabs",
        "--open-window",
        "x",
        "--open-window",
        "0",
        "--demo",
    ]));
    assert_eq!(open.open, [2, 0], "repeatable, bad numbers skipped");
    // a value that merely follows another flag is not an `--open-window` value
    let stray = crate::parse_startup(&args(&["gui", "--lang", "3", "--tabs", "4"]));
    assert!(stray.open.is_empty());

    for lang in Lang::ALL {
        let code = match lang {
            Lang::En => "en",
            Lang::Vi => "vi",
            Lang::Zh => "zh",
            Lang::Ja => "ja",
        };
        let got = crate::parse_startup(&args(&["gui", "--lang", code]));
        assert_eq!(got.lang, Some(lang), "{code}");
    }
    assert_eq!(
        crate::parse_startup(&args(&["gui", "--lang", "xx"])).lang,
        None
    );
    let late = crate::parse_startup(&args(&[
        "gui",
        "--demo",
        "--lang",
        "vi",
        "--open-window",
        "1",
    ]));
    assert_eq!(
        (late.lang, late.open.as_slice()),
        (Some(Lang::Vi), &[1][..])
    );
}

// ---------------------------------------------------------------------------------------------
// small pure functions
// ---------------------------------------------------------------------------------------------

#[test]
fn kill_a_time_that_cannot_be_shown_stays_whole() {
    // `local_time` falls back to "<n> ms": longer than 11 characters, yet not a clock text
    assert_eq!(crate::alert_ux::clock(u64::MAX), format!("{} ms", u64::MAX));
    let ok = crate::alert_ux::clock(crate::clock::TEST_EPOCH_MS);
    assert_eq!(ok.len(), 8, "{ok}");
    assert_eq!(ok.matches(':').count(), 2);
}

#[test]
fn kill_the_relaunch_boundary_is_above_32() {
    use crate::elevate::{classify, Relaunch};
    assert_eq!(classify(33, 0), Relaunch::Started);
    assert_eq!(classify(32, 0), Relaunch::Failed, "32 is an error code");
    assert_eq!(classify(32, 1223), Relaunch::Cancelled);
    assert_eq!(classify(5, 0), Relaunch::Cancelled);
}

#[test]
fn kill_severity_text_colours_follow_the_theme() {
    use crate::findings::{severity_color, severity_text_color};
    use diskwatch_core::report::Severity;
    use egui::Color32;
    let light = [
        (Severity::Critical, Color32::from_rgb(190, 30, 30)),
        (Severity::Warning, Color32::from_rgb(150, 85, 0)),
        (Severity::Info, Color32::from_gray(95)),
    ];
    for dark in [true, false] {
        let ctx = egui::Context::default();
        ctx.set_visuals(if dark {
            egui::Visuals::dark()
        } else {
            egui::Visuals::light()
        });
        let mut seen = Vec::new();
        let _ = ctx.run(egui::RawInput::default(), |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                for (s, _) in light {
                    seen.push((s, severity_text_color(ui, s)));
                }
            });
        });
        for ((s, pale), (_, got)) in light.iter().zip(&seen) {
            let want = if dark { severity_color(*s) } else { *pale };
            assert_eq!(*got, want, "{s:?} dark={dark}");
            assert_ne!(*got, Color32::default());
        }
    }
}

#[test]
fn kill_active_with_rows_means_procs_or_files() {
    let src = Source::new(true);
    crate::clock::reset();
    let snap = src.snapshot(60);
    let rows = &snap.tables[&0];
    assert!(!rows.procs.is_empty() && !rows.files.is_empty());
    let mut quiet: DiskInfo = snap.disks[0].clone();
    quiet.read_bps = 0.0;
    quiet.write_bps = 0.0;
    let procs_only = DiskTables {
        procs: rows.procs.clone(),
        ..DiskTables::default()
    };
    let files_only = DiskTables {
        files: rows.files.clone(),
        ..DiskTables::default()
    };
    assert!(crate::states::disk_active(&quiet, Some(&procs_only)));
    assert!(crate::states::disk_active(&quiet, Some(&files_only)));
    assert!(!crate::states::disk_active(
        &quiet,
        Some(&DiskTables::default())
    ));
}

#[test]
fn kill_a_byte_cell_of_exactly_a_tenth_is_written_out() {
    use crate::units::{ByteColumn, ByteUnits};
    // 1 048 576 B over 10 s is 104 857.6 B/s: exactly 0.1 MB/s
    let col = ByteColumn::new(ByteUnits::Mb, Some(10.0), [1_048_576u64].into_iter());
    assert_eq!(col.cell(1_048_576), "0.1");
    assert_eq!(col.cell(1_048_000), "<0.1");
    assert_eq!(col.cell(0), "0");
}

#[test]
fn kill_the_two_switches_are_drawn_side_by_side_and_work() {
    use egui_kittest::kittest::Queryable;
    for lang in Lang::ALL {
        let view = std::rc::Rc::new(std::cell::RefCell::new(
            crate::view_opts::ViewChoice::default(),
        ));
        let shared = view.clone();
        let mut h = Harness::builder()
            .with_size(egui::vec2(700.0, 60.0))
            .build_ui(move |ui| {
                ui.horizontal(|ui| crate::view_opts::switches(ui, lang, &mut shared.borrow_mut()));
            });
        h.run_steps(3);
        let area = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(700.0, 60.0));
        let active = rect_of(&h.get_by_label(t(lang, Text::ActiveOnly))).unwrap();
        let cumulative = rect_of(&h.get_by_label(t(lang, Text::Cumulative))).unwrap();
        for r in [active, cumulative] {
            assert!(area.contains_rect(r), "{lang:?} {r:?}");
            assert!(r.width() > 20.0 && r.height() > 5.0);
        }
        assert!(
            active.max.x <= cumulative.min.x,
            "{active:?} {cumulative:?}"
        );
        h.get_by_label(t(lang, Text::ActiveOnly)).click_accesskit();
        h.run_steps(3);
        assert!(view.borrow().active_only && !view.borrow().cumulative);
        h.get_by_label(t(lang, Text::Cumulative)).click_accesskit();
        h.run_steps(3);
        assert!(view.borrow().active_only && view.borrow().cumulative);
    }
}

// ---------------------------------------------------------------------------------------------
// i18n: the compact reconciliation line
// ---------------------------------------------------------------------------------------------

fn gap(no_file: Option<u64>) -> DiskGap {
    DiskGap {
        window_secs: 60,
        source: PhysicalSource::Pdh,
        read: Gap::new(1_048_576, 3_145_728),
        write: Gap::new(2_097_152, 2_097_152),
        no_file_bytes: no_file,
    }
}

#[test]
fn kill_the_compact_reconcile_line_is_its_parts_joined() {
    use diskwatch_core::fmt::{human_bytes, signed_bytes};
    for lang in Lang::ALL {
        for no_file in [None, Some(4_096)] {
            let g = gap(no_file);
            let total = g.total();
            let percent = total
                .gap_percent
                .map(|p| format!(" ({p:+.0}%)"))
                .unwrap_or_default();
            let live = [
                (Text::ReconFiles, human_bytes(total.file_bytes as f64)),
                (Text::ReconDisk, human_bytes(total.physical_bytes as f64)),
                (
                    Text::ReconGap,
                    format!("{}{percent}", signed_bytes(total.gap_bytes)),
                ),
                (
                    Text::ReconSystemShort,
                    human_bytes(total.unattributed_bytes as f64),
                ),
            ];
            let mut want: Vec<String> = live
                .iter()
                .map(|(l, v)| format!("{} {v}", t(lang, *l)))
                .collect();
            if let Some(n) = no_file {
                want.push(format!(
                    "{} {}",
                    t(lang, Text::ReconNoFileShort),
                    human_bytes(n as f64)
                ));
            }
            want.push("PDH 60 s".to_string());
            assert_eq!(
                crate::i18n::reconcile_parts(lang, &g, false),
                want,
                "{lang:?}"
            );
            let line = crate::i18n::reconcile_compact(lang, &g);
            assert_eq!(line, want.join(crate::i18n::RECON_SEP));
            assert!(
                line.contains("+2.0 MB") && line.contains("(+67%)"),
                "{line}"
            );

            // the sample swaps the numbers (the room stays), never the labels
            let mut sample: Vec<String> = [
                (Text::ReconFiles, "1000.0 MB"),
                (Text::ReconDisk, "1000.0 MB"),
                (Text::ReconGap, "+1000.0 MB (+9999%)"),
                (Text::ReconSystemShort, "1000.0 MB"),
            ]
            .iter()
            .map(|(l, v)| format!("{} {v}", t(lang, *l)))
            .collect();
            if no_file.is_some() {
                sample.push(format!("{} 1000.0 MB", t(lang, Text::ReconNoFileShort)));
            }
            sample.push("PDH 60 s".to_string());
            assert_eq!(
                crate::i18n::reconcile_parts(lang, &g, true),
                sample,
                "{lang:?}"
            );
        }
    }
}

// ---------------------------------------------------------------------------------------------
// source.rs: the engine defaults and the watchdog behind the trait
// ---------------------------------------------------------------------------------------------

/// An engine that only does what the trait requires: every default method stays as it is.
struct Bare;

impl AlertEngine for Bare {
    fn observe(
        &mut self,
        _: u64,
        _: &Aggregator,
        _: &dyn ProcessLabeler,
        _: &dyn Fn(&str) -> Option<u64>,
    ) {
    }
    fn alerts(&self) -> Vec<Alert> {
        Vec::new()
    }
    fn take_new(&mut self) -> Vec<Alert> {
        Vec::new()
    }
    fn dismiss(&mut self, _: &str, _: u64) {}
    fn ignore_process(&mut self, _: &str) {}
}

#[test]
fn kill_an_engine_without_overrides_keeps_the_default_snooze_and_ignores_nothing() {
    let want = WatchConfig::default().snooze_secs;
    assert!(want > 1, "the default is a real duration");
    let src = Source::demo(|_| Box::new(Bare));
    assert_eq!(src.snooze_secs(), want);
    src.ignore_process("a.exe");
    assert!(src.ignored_processes().is_empty());
}

/// Remembers every threshold set it was given.
struct ConfigSpy(Arc<Mutex<Vec<WatchConfig>>>);

impl AlertEngine for ConfigSpy {
    fn observe(
        &mut self,
        _: u64,
        _: &Aggregator,
        _: &dyn ProcessLabeler,
        _: &dyn Fn(&str) -> Option<u64>,
    ) {
    }
    fn alerts(&self) -> Vec<Alert> {
        Vec::new()
    }
    fn take_new(&mut self) -> Vec<Alert> {
        Vec::new()
    }
    fn dismiss(&mut self, _: &str, _: u64) {}
    fn ignore_process(&mut self, _: &str) {}
    fn set_config(&mut self, cfg: WatchConfig) {
        self.0.lock().unwrap().push(cfg);
    }
}

#[test]
fn kill_a_profile_reaches_the_watchdog_of_a_real_source_but_not_of_the_demo() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let spy = Arc::clone(&seen);
    let real = Source::fixed_state_with(EtwState::NeedsAdmin, Vec::new(), move |_| {
        Box::new(ConfigSpy(spy))
    });
    real.set_profile(Profile::Nvme);
    {
        let got = seen.lock().unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(
            got[0].sustained_warn_bps,
            Profile::Nvme.watch_config().sustained_warn_bps
        );
        assert_ne!(
            got[0].sustained_warn_bps,
            Profile::Standard.watch_config().sustained_warn_bps
        );
    }
    let spy = Arc::clone(&seen);
    let demo = Source::demo(move |_| Box::new(ConfigSpy(spy)));
    demo.set_profile(Profile::Nvme);
    assert_eq!(seen.lock().unwrap().len(), 1, "the demo keeps its own");
}

#[test]
fn kill_the_real_watchdog_reads_through_observe_with_disk_reads() {
    let mut engine: Box<dyn AlertEngine> =
        Box::new(Watchdog::new(crate::source::demo_watch_config()));
    let mut agg = Aggregator::new(diskwatch_core::Config {
        history_secs: 600,
        ..diskwatch_core::Config::default()
    });
    for sec in 1000..1200u64 {
        agg.record(&diskwatch_core::IoEvent {
            ts_ms: sec * 1000,
            disk: 0,
            pid: 1,
            process: "a.exe".into(),
            file: None,
            kind: diskwatch_core::IoKind::Write,
            bytes: 64 * 1024 * 1024,
            latency_us: None,
            volume: None,
        });
        engine.observe_with_disk_reads(
            (sec + 1) * 1000,
            &agg,
            &crate::source::DemoLabeler,
            &|_| None,
            &|_, _| None,
        );
    }
    assert!(!engine.alerts().is_empty());
}

#[test]
fn kill_the_pdh_error_is_what_the_thread_stored() {
    let src = Source::fixed_state(EtwState::NeedsAdmin, Vec::new());
    assert_eq!(src.pdh_error(), None);
    src.set_pdh_error("counter path is gone");
    assert_eq!(src.pdh_error().as_deref(), Some("counter path is gone"));
}

#[test]
fn kill_a_lost_helper_can_be_replaced_by_a_new_one() {
    use diskwatch::live::{HelperPlan, Link};
    let src = Source::fixed_state(EtwState::NeedsAdmin, Vec::new());
    let launches = Arc::new(AtomicUsize::new(0));
    let plan = || {
        let n = Arc::clone(&launches);
        HelperPlan {
            args: diskwatch_ipc::collector::new_launch_args().unwrap(),
            launcher: Box::new(move |_| {
                n.fetch_add(1, Ordering::SeqCst);
                Err(diskwatch_ipc::collector::proto::Fault::LaunchCancelled)
            }),
            policy: diskwatch_ipc::collector::ClientPolicy::strict(std::path::Path::new("C:\\x")),
            timing: Default::default(),
        }
    };
    assert!(src.connect_helper(plan()).unwrap());
    let end = std::time::Instant::now() + Duration::from_secs(30);
    while !matches!(src.etw_state(), EtwState::Helper(Link::Lost(_))) {
        assert!(std::time::Instant::now() < end, "the helper never got lost");
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        src.connect_helper(plan()).unwrap(),
        "after a loss a new helper starts"
    );
}

#[test]
fn kill_the_space_loop_returns_at_once_when_stopped_before_it_starts() {
    use std::sync::atomic::AtomicBool;
    use std::sync::mpsc::channel;
    // Started already stopped, the loop may touch no drive and no volume: it must return at once.
    let (tx, rx) = channel();
    let stop = Arc::new(AtomicBool::new(true));
    let shared = Arc::new(Mutex::new(crate::source::PdhShared::default()));
    std::thread::spawn(move || {
        crate::source::space_loop(shared, stop);
        let _ = tx.send(());
    });
    rx.recv_timeout(Duration::from_secs(10))
        .expect("the loop did not return");
}

// ---------------------------------------------------------------------------------------------
// source.rs: the file size cache
// ---------------------------------------------------------------------------------------------

fn path_of(i: usize) -> String {
    format!(r"C:\f{i:04}")
}

#[test]
fn kill_refreshing_a_known_path_of_a_full_cache_evicts_nothing() {
    let mut c = FileSizeCache::default();
    let t0 = 1_000;
    for i in 0..SIZE_CACHE_MAX {
        c.insert(&path_of(i), t0, Some(i as u64));
    }
    c.insert(&path_of(500), t0 + 1, Some(7));
    assert_eq!(c.peek(&path_of(500), t0 + 1), Some(Some(7)));
    for i in [0, 1, 499, 501, SIZE_CACHE_MAX - 1] {
        assert_eq!(
            c.peek(&path_of(i), t0 + 1),
            Some(Some(i as u64)),
            "{i} was dropped by a refresh"
        );
    }
    // a NEW path of a full cache does drop the oldest one (ties by path)
    c.insert(r"C:\new", t0 + 2, None);
    assert_eq!(c.peek(&path_of(0), t0 + 2), None);
    assert_eq!(c.peek(&path_of(1), t0 + 2), Some(Some(1)));
    assert_eq!(c.peek(r"C:\new", t0 + 2), Some(None));
}

/// A look at a file of `len` bytes that changed at 5 ms on the watchdog's clock.
fn looked(len: u64) -> FileStat {
    let now_ms = 100_000_000;
    FileStat {
        len: Some(len),
        times: Some(FileTimes {
            modified: Some(UNIX_EPOCH + Duration::from_millis(5)),
            created: None,
            sys_now: UNIX_EPOCH + Duration::from_millis(now_ms),
            now_ms,
        }),
    }
}

/// `n` paths asked about and answered at `now`, in rounds of the queue's size.
fn fill(book: &Mutex<SizeBook>, n: usize, now: u64) {
    let mut next = 0;
    while next < n {
        let upto = (next + SIZE_PENDING_MAX).min(n);
        for i in next..upto {
            book.lock().unwrap().facts(&path_of(i), now);
        }
        resolve_pending(book, now, &|_| true, &|_| looked(1));
        next = upto;
    }
}

#[test]
fn kill_an_entry_exactly_as_old_as_the_ttl_is_expired_for_the_eviction() {
    let book = Mutex::new(SizeBook::default());
    let t0 = 1_000;
    fill(&book, SIZE_CACHE_MAX, t0);
    let probe = path_of(500);
    let before = book.lock().unwrap().facts(&probe, t0 + 1);
    assert_eq!((before.len, before.changed_ms), (Some(1), Some(5)));
    // a new path arrives when every entry is exactly `SIZE_CACHE_TTL_MS` old
    let now = t0 + SIZE_CACHE_TTL_MS;
    book.lock().unwrap().facts(r"C:\new", now);
    resolve_pending(&book, now, &|_| true, &|_| looked(2));
    // every old entry was expired and went; none is kept for its change time
    let after = book.lock().unwrap().facts(&probe, now);
    assert_eq!((after.len, after.changed_ms), (None, None));
    let fresh = book.lock().unwrap().facts(r"C:\new", now);
    assert_eq!(fresh.len, Some(2));
}

#[test]
fn kill_the_change_time_queue_is_bounded_to_its_size() {
    let book = Mutex::new(SizeBook::default());
    let n = SIZE_PENDING_MAX + 1;
    fill(&book, n, 0);
    let due = CHANGED_TTL_MS;
    for i in 0..n {
        let f = book.lock().unwrap().facts(&path_of(i), due);
        assert_eq!(f.len, Some(1));
    }
    let asked = AtomicUsize::new(0);
    resolve_pending(&book, due, &|_| true, &|_| {
        asked.fetch_add(1, Ordering::SeqCst);
        looked(1)
    });
    assert_eq!(asked.load(Ordering::SeqCst), SIZE_PENDING_MAX);
}

// ---------------------------------------------------------------------------------------------
// source.rs: the demo data is a fixed, deterministic story
// ---------------------------------------------------------------------------------------------

const DEMO_NOW_MS: u64 = 1_800_000_000_000;

fn demo_disks() -> Vec<DiskInfo> {
    let mut d = Demo::new();
    d.step(DEMO_NOW_MS);
    d.disks(DEMO_NOW_MS)
}

#[test]
fn kill_the_demo_disks_derive_their_figures_from_their_rates() {
    let disks = demo_disks();
    assert_eq!(disks.len(), 3);
    for d in &disks {
        let sum = d.read_bps + d.write_bps;
        assert!(sum > 0.0, "disk {} is busy", d.disk);
        assert_eq!(d.queue, sum / 40_000_000.0);
        assert_eq!(d.latency_ms, 2.0 + sum / 20_000_000.0);
        assert_eq!(
            d.active_percent,
            Some((sum / 1_000_000.0).clamp(0.0, 100.0))
        );
        let n = u64::from(d.disk);
        assert_eq!(
            d.space,
            Some((
                120_000_000_000 + n * 50_000_000_000,
                500_000_000_000 + n * 500_000_000_000
            ))
        );
        assert_eq!(d.history.last().copied(), Some((d.read_bps, d.write_bps)));
    }
    // the first disk is light enough for the percentage not to be cut at 100
    assert!(disks[0].active_percent.unwrap() < 100.0);
    assert!(disks[0].active_percent.unwrap() > 0.1);
}

#[test]
fn kill_the_demo_story_is_the_same_every_run() {
    // Golden numbers of the xorshift story: a change to `Demo::next` or to how a second's chunk
    // sizes are drawn changes them. Update them only together with a deliberate change of the
    // demo data.
    let disks = demo_disks();
    let totals: Vec<(u32, u64, u64)> = disks
        .iter()
        .map(|d| {
            let (r, w) = d
                .history
                .iter()
                .fold((0.0, 0.0), |(r, w), (a, b)| (r + a, w + b));
            (d.disk, r as u64, w as u64)
        })
        .collect();
    assert_eq!(totals, GOLDEN_TOTALS);
}

/// (disk, bytes read, bytes written) over the demo's first minute.
const GOLDEN_TOTALS: [(u32, u64, u64); 3] = [
    (0, 370_131_015, 135_940_015),
    (1, 2_253_172_902, 2_883_498_182),
    (2, 281_682_942, 4_746_581_445),
];

// ---------------------------------------------------------------------------------------------
// main.rs: the window itself (built, never opened)
// ---------------------------------------------------------------------------------------------

#[test]
fn kill_the_window_starts_with_its_title_sizes_and_icon() {
    let viewport = crate::window_options().viewport;
    let title = viewport.title.expect("a title");
    assert!(title.starts_with("diskwatch "), "{title}");
    assert!(title.contains(env!("CARGO_PKG_VERSION")), "{title}");
    assert_eq!(viewport.inner_size, Some(egui::vec2(1280.0, 800.0)));
    assert_eq!(viewport.min_inner_size, Some(egui::vec2(640.0, 400.0)));
    assert!(viewport.icon.is_some());
}
