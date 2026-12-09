//! Everything here runs unelevated: no trace is started, no helper process and no Windows
//! prompt. The "helper" of the connection tests is the real pipe server on a thread of this
//! process with a made-up data source.

use super::*;
use crate::export::{ExportFormat, ExportOptions};
use crate::live::{HelperPlan, Link, Live, RowObserver};
use diskwatch_core::delta::DeltaLimits;
use diskwatch_core::{Config, Counters, Filter, IoKind, KindTally, SortBy, Tally};
use diskwatch_ipc::collector::proto::Fault;
use diskwatch_ipc::collector::{
    current_user_sid, new_launch_args, ClientPolicy, ClientTiming, Helper, Launcher,
};
use diskwatch_mcp::ReportSource;
use std::sync::atomic::AtomicUsize;
use std::sync::mpsc::Sender;
use std::time::Instant;

const LONG: Duration = Duration::from_secs(30);

fn until(what: &str, mut done: impl FnMut() -> bool) {
    let end = Instant::now() + LONG;
    while !done() {
        assert!(Instant::now() < end, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[derive(Clone, Default)]
struct Sink(Arc<Mutex<Vec<u8>>>);

impl Write for Sink {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn the_printer_writes_every_queued_line_before_it_finishes() {
    let sink = Sink::default();
    let p = Printer::new(sink.clone());
    assert!(p.say("one"));
    assert!(p.say(String::from("two")));
    assert!(p.finish(LONG));
    assert_eq!(*sink.0.lock().unwrap(), b"one\ntwo\n");
}

/// A console nobody reads: every write blocks until the test lets go.
struct Stuck(Receiver<()>);

impl Write for Stuck {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        let _ = self.0.recv();
        Ok(b.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn a_blocked_console_blocks_neither_saying_nor_finishing() {
    let (release, wait) = channel();
    let p = Printer::new(Stuck(wait));
    let (said, result) = channel();
    std::thread::spawn(move || {
        let taken = (0..1000).filter(|_| p.say("line")).count();
        let finished = p.finish(Duration::from_millis(50));
        said.send((taken, finished)).unwrap();
    });
    let (taken, finished) = result.recv_timeout(LONG).expect("never blocked");
    assert!((PRINT_QUEUE..=PRINT_QUEUE + 1).contains(&taken), "{taken}");
    assert!(!finished);
    drop(release);
}

fn shutdown_with_count() -> (Arc<Shutdown>, Arc<AtomicUsize>) {
    let forced = Arc::new(AtomicUsize::new(0));
    let f = Arc::clone(&forced);
    let s = Shutdown::new(
        StopSignal::new().unwrap(),
        Box::new(move || {
            f.fetch_add(1, Ordering::SeqCst);
        }),
    );
    (Arc::new(s), forced)
}

#[test]
fn a_handler_that_gets_no_answer_stops_the_trace_itself() {
    let (s, forced) = shutdown_with_count();
    let begun = Instant::now();
    s.request(Duration::from_millis(150));
    assert!(begun.elapsed() >= Duration::from_millis(140));
    assert_eq!(forced.load(Ordering::SeqCst), 1);
    assert!(s.stop.is_set());
}

#[test]
fn a_handler_waits_for_the_server_to_report_that_it_cleaned_up() {
    let (s, forced) = shutdown_with_count();
    let h = Arc::clone(&s);
    let handler = std::thread::spawn(move || h.request(LONG));
    until("the stop request", || s.stop.is_set());
    std::thread::sleep(Duration::from_millis(100));
    assert!(!handler.is_finished(), "returned before the clean-up");
    s.cleaned.set();
    until("the handler", || handler.is_finished());
    assert_eq!(forced.load(Ordering::SeqCst), 0);
}

#[derive(Default)]
struct Seen {
    started: AtomicBool,
    dropped: AtomicBool,
}

/// A made-up source: some rows of the present second, handed out once.
struct FakeFeed {
    rows: Vec<DeltaRow>,
    seen: Arc<Seen>,
    /// How long stopping takes.
    slow_drop: Duration,
}

impl Feed for FakeFeed {
    fn start(&mut self) -> bool {
        self.seen.started.store(true, Ordering::SeqCst);
        true
    }

    fn healthy(&mut self) -> bool {
        true
    }

    fn take(&mut self, max_rows: usize, fits: &mut dyn FnMut(&DeltaRow) -> bool) -> Option<Batch> {
        let n = self.rows.len().min(max_rows);
        let rows: Vec<_> = self.rows.drain(..n).filter(|r| fits(r)).collect();
        Some(Batch {
            rows,
            more: false,
            stats: WireStats {
                etw_lost: Some(4),
                channel_drops: 3,
                folded: 5,
                dropped: 6,
                ..WireStats::default()
            },
        })
    }
}

impl Drop for FakeFeed {
    fn drop(&mut self) {
        std::thread::sleep(self.slow_drop);
        self.seen.dropped.store(true, Ordering::SeqCst);
    }
}

fn row(disk: u32, process: &str, bytes: u64) -> DeltaRow {
    DeltaRow {
        sec: now_ms() / 1000,
        disk,
        volume: Some(Arc::from("C:")),
        pid: 7,
        process: Arc::from(process),
        file: Some(Arc::from("C:\\data\\x.bin")),
        counters: Counters {
            read_bytes: bytes,
            read_ops: 1,
            ..Counters::default()
        },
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

struct Server {
    seen: Arc<Seen>,
    shutdown: Arc<Shutdown>,
    forced: Arc<AtomicUsize>,
    end: Receiver<ExitReason>,
}

/// A plan whose "helper" serves `rows` from a thread of this process, through the real pipe.
fn plan(rows: Vec<DeltaRow>, slow_drop: Duration, server: Sender<Server>) -> HelperPlan {
    let me = std::env::current_exe().unwrap();
    let sid = current_user_sid().unwrap();
    let policy = ServerPolicy::for_this_user(&sid, vec![me.clone()]).unwrap();
    let launcher: Launcher = Box::new(move |args| {
        let (shutdown, forced) = shutdown_with_count();
        let seen = Arc::new(Seen::default());
        let feed = FakeFeed {
            rows,
            seen: Arc::clone(&seen),
            slow_drop,
        };
        let (ended, end) = channel();
        let (waiting, ready) = channel();
        let (a, s) = (args.clone(), Arc::clone(&shutdown));
        std::thread::spawn(move || {
            let reason = serve_session(&a, &policy, ServerTiming::default(), feed, &s, &|st| {
                if st == ServerStatus::Waiting {
                    let _ = waiting.send(());
                }
            });
            let _ = ended.send(reason);
        });
        ready.recv_timeout(LONG).expect("the pipe");
        server
            .send(Server {
                seen,
                shutdown,
                forced,
                end,
            })
            .unwrap();
        Ok(Box::new(Running) as Box<dyn Helper>)
    });
    HelperPlan {
        args: new_launch_args().unwrap(),
        launcher,
        policy: ClientPolicy {
            owners: vec![sid],
            server_image: me,
        },
        timing: ClientTiming {
            poll: Duration::from_millis(50),
            ..ClientTiming::default()
        },
    }
}

fn link(live: &Live) -> Link {
    live.helper().expect("a helper connection").link
}

#[test]
fn rows_of_a_helper_reach_the_aggregator_and_dropping_the_view_ends_the_helper() {
    let (tx, rx) = channel();
    let totals = Arc::new(Mutex::new(crate::cumulative::Cumulative::new(now_ms())));
    let observer: RowObserver = crate::cumulative::row_observer(Some(Arc::clone(&totals)));
    let rows = vec![row(3, "a.exe", 100), row(3, "b.exe", 50)];
    let live = Live::connect(Config::default(), plan(rows, Duration::ZERO, tx), observer).unwrap();
    let server = rx.recv_timeout(LONG).unwrap();
    until("the rows", || live.stats().is_some());
    let h = live.helper().unwrap();
    assert_eq!(
        (h.link, h.folded, h.dropped, h.skipped),
        (Link::Connected, 5, 6, 0)
    );
    // both rows are late only when this machine took seconds to deliver them
    assert!(h.late == 0 || h.late == 2, "{}", h.late);
    assert_eq!(live.stats().unwrap().etw_lost, Some(4));
    assert_eq!(live.with(|a, _| a.disks()), Some(vec![3]));
    let t = totals
        .lock()
        .unwrap()
        .totals(crate::cumulative::Scope::Disk(3));
    assert_eq!(t.read_bytes, 150);
    assert!(live.physical().is_none());
    assert_eq!(
        live.disk_status(),
        diskwatch_etw::session::DiskStatus::Off,
        "a helper has no disk events"
    );
    assert!(!server.seen.dropped.load(Ordering::SeqCst));
    drop(live);
    assert_eq!(server.end.recv_timeout(LONG), Ok(ExitReason::Bye));
    assert!(server.seen.dropped.load(Ordering::SeqCst));
}

#[test]
fn closing_the_console_stops_the_source_before_the_handler_returns() {
    let (tx, rx) = channel();
    let live = Live::connect(
        Config::default(),
        plan(vec![row(1, "a.exe", 1)], Duration::from_millis(300), tx),
        Box::new(|_| {}),
    )
    .unwrap();
    let server = rx.recv_timeout(LONG).unwrap();
    until("the connection", || link(&live) == Link::Connected);
    assert!(server.seen.started.load(Ordering::SeqCst));
    // what the console handler does
    server.shutdown.request(LONG);
    assert!(
        server.seen.dropped.load(Ordering::SeqCst),
        "the source must be gone when the handler returns"
    );
    assert_eq!(server.forced.load(Ordering::SeqCst), 0);
    assert_eq!(server.end.recv_timeout(LONG), Ok(ExitReason::Stopped));
    // the view says the data ended, and keeps what it has
    until("the loss", || link(&live) == Link::Lost(Fault::Gone));
    assert_eq!(live.with(|a, _| a.disks()), Some(vec![1]));
}

fn json_export(live: &Live) -> serde_json::Value {
    let text = live.export(ExportFormat::Json, |now_ms| ExportOptions {
        now_ms,
        secs: 3600,
        top: 5,
        by: SortBy::Bytes,
        filter: Filter::default(),
        disk: None,
        volume: None,
        include_paths: false,
        summary: true,
        lost_events: 0,
    });
    serde_json::from_str(&text.expect("an export")).unwrap()
}

#[test]
fn what_the_collector_lost_is_in_the_export() {
    let (tx, rx) = channel();
    let outside = DeltaRow {
        sec: 0,
        ..row(3, "old.exe", 1)
    };
    let rows = vec![row(3, "a.exe", 100), outside];
    let live = Live::connect(
        Config::default(),
        plan(rows, Duration::ZERO, tx),
        Box::new(|_| {}),
    )
    .unwrap();
    let server = rx.recv_timeout(LONG).unwrap();
    until("the rows", || live.stats().is_some());
    assert_eq!(live.helper().map(|h| h.skipped), Some(1));
    // 4 lost by ETW, 3 by the full channel, 6 dropped by the helper and 1 row outside the
    // history; the counters are running totals, so a second export says the same
    for _ in 0..2 {
        let v = json_export(&live);
        assert_eq!(v["lost_events"], 14);
        assert_eq!(v["disks"][0]["disk"], 3);
    }
    drop(live);
    assert_eq!(server.end.recv_timeout(LONG), Ok(ExitReason::Bye));
}

#[test]
fn a_collector_that_never_answered_has_lost_nothing() {
    let live = Live::connect(
        Config::default(),
        refused_plan(Box::new(|_| Err(Fault::LaunchCancelled))),
        Box::new(|_| {}),
    )
    .unwrap();
    assert_eq!(json_export(&live)["lost_events"], 0);
}

#[test]
fn a_report_counts_the_drops_of_the_full_channel_as_lost() {
    let (tx, rx) = channel();
    let live = Live::connect(
        Config::default(),
        plan(vec![row(3, "a.exe", 100)], Duration::ZERO, tx),
        Box::new(|_| {}),
    )
    .unwrap();
    let server = rx.recv_timeout(LONG).unwrap();
    until("the rows", || live.stats().is_some());
    let source = crate::monitor::LiveSource::over(live);
    // 4 lost by ETW and 3 by the full channel
    assert_eq!(source.report(5).lost_events, 7);
    drop(source);
    assert_eq!(server.end.recv_timeout(LONG), Ok(ExitReason::Bye));
}

fn refused_plan(launcher: Launcher) -> HelperPlan {
    HelperPlan {
        args: new_launch_args().unwrap(),
        launcher,
        policy: ClientPolicy {
            owners: Vec::new(),
            server_image: std::path::PathBuf::new(),
        },
        timing: ClientTiming::default(),
    }
}

#[test]
fn a_cancelled_prompt_is_a_lost_connection_without_data() {
    let live = Live::connect(
        Config::default(),
        refused_plan(Box::new(|_| Err(Fault::LaunchCancelled))),
        Box::new(|_| {}),
    )
    .unwrap();
    until("the refusal", || {
        link(&live) == Link::Lost(Fault::LaunchCancelled)
    });
    assert!(live.stats().is_none());
}

#[test]
fn a_view_can_be_closed_while_the_prompt_is_still_open() {
    let (release, prompt) = channel::<()>();
    let (entered, shown) = channel();
    let live = Live::connect(
        Config::default(),
        refused_plan(Box::new(move |_| {
            entered.send(()).unwrap();
            let _ = prompt.recv();
            Err(Fault::LaunchCancelled)
        })),
        Box::new(|_| {}),
    )
    .unwrap();
    shown.recv_timeout(LONG).unwrap();
    assert_eq!(link(&live), Link::Connecting);
    let (closed, done) = channel();
    std::thread::spawn(move || {
        drop(live);
        closed.send(()).unwrap();
    });
    done.recv_timeout(LONG).expect("closing never hangs");
    drop(release);
}

fn event(ts_ms: u64) -> IoEvent {
    IoEvent {
        ts_ms,
        disk: 2,
        volume: None,
        pid: 1,
        process: Arc::from("p.exe"),
        file: None,
        kind: IoKind::Write,
        bytes: 10,
        latency_us: None,
    }
}

fn quiet_pump(events: Receiver<IoEvent>) -> Pump {
    Pump::start(events, None, Arc::new(|| ()), u64::MAX, |()| {})
}

fn one_letter() -> VolumeMap {
    let mut map = VolumeMap::new();
    map.insert("C:", vec![7]);
    map
}

#[test]
fn a_value_built_in_time_is_used_and_nothing_is_left_pending() {
    let (v, late) = build_within(|| 5u32, LONG);
    assert_eq!(v, 5);
    assert!(late.is_none());
}

#[test]
fn a_hung_build_gives_the_default_after_the_wait_and_arrives_later() {
    let (release, gate) = channel::<()>();
    let (done, result) = channel();
    std::thread::spawn(move || {
        let build = move || {
            let _ = gate.recv();
            5u32
        };
        done.send(build_within(build, Duration::from_millis(20)))
            .unwrap();
    });
    let (v, late) = result.recv_timeout(LONG).expect("the wait is bounded");
    assert_eq!(v, 0);
    release.send(()).unwrap();
    assert_eq!(late.expect("still coming").recv_timeout(LONG), Ok(5));
}

#[test]
fn a_failed_build_gives_the_default_and_nothing_pending() {
    let (v, late) = build_within(|| -> u32 { panic!("no volumes") }, LONG);
    assert_eq!(v, 0);
    assert!(late.is_none());
}

#[test]
fn preparing_the_feed_builds_the_volume_map_and_starts_nothing() {
    let mut feed = EtwFeed::new(one_letter, LONG);
    feed.prepare();
    assert_eq!(feed.first.0.disk_for_path("C:\\x"), Some(7));
    assert!(feed.first.1.is_none());
    assert!(feed.running.is_none());
    let usual = EtwFeed::default();
    assert_eq!(usual.wait, VOLUME_WAIT);
    // inside the client's wait for the answer to `hello`
    assert!(VOLUME_WAIT < ClientTiming::default().io);
}

#[test]
fn the_pump_fills_the_buffer_and_notices_that_nothing_more_can_come() {
    let (tx, rx) = channel();
    let (volumes, applied) = channel();
    let pump = Pump::start(rx, None, Arc::new(|| 9u8), 0, move |v| {
        let _ = volumes.send(v);
    });
    assert_eq!(applied.recv_timeout(LONG), Ok(9), "the volume refresh");
    assert!(pump.healthy());
    let t = now_ms();
    tx.send(event(t - 1000)).unwrap();
    tx.send(event(t)).unwrap();
    // older than the history: dropped when taken
    tx.send(event(t - 400_000)).unwrap();
    until("the events", || {
        let b = pump.buffer.lock().unwrap();
        b.len() == 2 && b.dropped() == 1
    });
    let first = pump.take(t, 1, &mut |_| true).unwrap();
    assert_eq!(first.rows.len(), 1);
    assert!(first.more);
    assert_eq!(first.stats.dropped, 1);
    let second = pump.take(t, 10, &mut |_| true).unwrap();
    assert_eq!(second.rows.len(), 1);
    assert!(!second.more);
    tx.send(event(t)).unwrap();
    until("the event", || !pump.buffer.lock().unwrap().is_empty());
    let late = pump.take(t + 1_000_000, 10, &mut |_| true).unwrap();
    assert!(late.rows.is_empty(), "expired before taking");
    drop(tx);
    until("the end of the thread", || !pump.healthy());
}

#[test]
fn the_pump_says_what_it_had_to_fold() {
    let (tx, rx) = channel();
    let pump = quiet_pump(rx);
    let t = now_ms();
    let keys = u32::try_from(DeltaLimits::default().keys).unwrap();
    for pid in 0..keys + 3 {
        tx.send(IoEvent { pid, ..event(t) }).unwrap();
    }
    until("the folded rows", || {
        pump.buffer.lock().unwrap().folded() == 3
    });
    let batch = pump.take(t, 1, &mut |_| true).unwrap();
    assert_eq!((batch.stats.folded, batch.stats.dropped), (3, 0));
}

#[test]
fn a_poisoned_buffer_is_a_broken_source_and_dropping_the_pump_ends_its_thread() {
    let (tx, rx) = channel();
    let pump = quiet_pump(rx);
    let buffer = Arc::clone(&pump.buffer);
    let _ = std::thread::spawn(move || {
        let _guard = buffer.lock().unwrap();
        panic!("poison");
    })
    .join();
    assert!(!pump.healthy());
    assert!(pump.take(now_ms(), 10, &mut |_| true).is_none());
    let (closed, done) = channel();
    std::thread::spawn(move || {
        drop(pump);
        closed.send(()).unwrap();
    });
    done.recv_timeout(LONG).expect("the pump stops");
    assert!(
        tx.send(event(0)).is_err(),
        "the receiver went with the thread"
    );
}

#[test]
fn the_counters_survive_the_wire() {
    let tally = Tally {
        events: 3,
        ..Tally::default()
    };
    let from = CollectorStats {
        decode: DecodeStats {
            unnamed: 1,
            unmapped: 2,
            not_attributable: KindTally {
                network: tally,
                ..KindTally::default()
            },
            ..DecodeStats::default()
        },
        name_evictions: 4,
        backpressure_drops: 5,
        etw_lost: Some(6),
        ..CollectorStats::default()
    };
    let mut wire = WireStats {
        folded: 8,
        dropped: 9,
        ..WireStats::default()
    };
    wire_stats(&from, &mut wire);
    assert_eq!((wire.folded, wire.dropped), (8, 9), "the buffer's own stay");
    let back = collector_stats(&wire);
    assert_eq!(back.decode, from.decode);
    assert_eq!(back.name_evictions, 4);
    assert_eq!(back.backpressure_drops, 5);
    assert_eq!(back.etw_lost, Some(6));
}
