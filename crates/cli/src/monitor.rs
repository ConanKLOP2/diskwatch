//! Data source of `diskwatch mcp`: a PDH sampling thread (per-disk numbers, history, no admin)
//! plus, when elevated, the ETW collector (process and file tables). Also holds the watchdog tick
//! and the file-size cache that `diskwatch watch` uses.

use crate::live::{Live, LiveOptions};
use crate::reconcile::next_sample_at;
use crate::reconcile::push_sample;
use diskwatch_core::aggregate::{FileRow, ProcessRow};
use diskwatch_core::cache::DiskReadHistory;
use diskwatch_core::profile::Profile;
use diskwatch_core::report::{fold_processes, DiskReport, Report};
use diskwatch_core::watch::{
    Alert, ChangeMemo, FileFacts, FileStat, FileTimes, ProcessLabeler, Watchdog,
};
use diskwatch_core::{Config, Filter, SortBy};
use diskwatch_etw::services::ServiceLabeler;
use diskwatch_etw::session::Error as EtwError;
use diskwatch_etw::volumes::is_fixed_drive;
use diskwatch_mcp::ReportSource;
use diskwatch_pdh::{DiskSample, Sampler, VolumeSample, VolumeSampler};
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender, TryRecvError};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime};

/// Seconds of history kept per disk (also the longest `disk_history` request).
const HISTORY_SECS: usize = 300;
/// Rows of each table put into a report.
const REPORT_ROWS: usize = 50;
/// How long the first report waits for the first PDH sample.
const FIRST_SAMPLE_WAIT: Duration = Duration::from_secs(5);

/// How many file sizes the watchdog's size cache keeps before it starts over.
const SIZE_CACHE_MAX: usize = 1024;

/// How long a file's change time is trusted before it is asked again (D97).
const CHANGED_TTL_MS: u64 = 30_000;

/// Most paths waiting for the next batch of change times.
const DUE_MAX: usize = 256;

/// What `SizeCache` remembers of one path.
#[derive(Clone, Copy)]
struct Cached {
    len: Option<u64>,
    change: ChangeMemo,
    /// When the change time was last asked for (or queued).
    asked_ms: u64,
}

impl Cached {
    fn facts(&self) -> FileFacts {
        FileFacts {
            len: self.len,
            changed_ms: self.change.changed_ms(),
        }
    }
}

/// File sizes for the watchdog, read with `std::fs::metadata` and remembered (also when the file
/// is missing), so the size of a file that is read over and over is taken once. The time the file
/// changed is asked again every `CHANGED_TTL_MS` (D97): `facts` only queues that question,
/// `refresh_changed` hands the queue to a thread of its own and a later look finds the answer, so
/// that no tick and no shutdown waits for a drive here (D98). The first look at a path is taken
/// by `facts` itself. Only paths on a local drive letter (`C:\...`) are looked at: never a UNC
/// path, a device path or a relative path.
pub struct SizeCache {
    sizes: RefCell<HashMap<String, Cached>>,
    refresh: RefCell<Refresh>,
}

/// The change times that are being asked again.
struct Refresh {
    fixed: FixedHook,
    stat: StatHook,
    /// Paths for the next batch: no duplicates, at most `DUE_MAX`.
    due: Vec<String>,
    /// Paths of the batch the worker holds that it has not answered yet.
    asked: Vec<String>,
    /// Started with the first batch.
    worker: Option<Worker>,
}

impl Refresh {
    /// Queue `path` unless it already waits for an answer; false when there is no room for it.
    fn queue(&mut self, path: &str) -> bool {
        if self.due.iter().chain(&self.asked).any(|p| p == path) {
            return true;
        }
        if self.due.len() >= DUE_MAX {
            return false;
        }
        self.due.push(path.to_string());
        true
    }
}

/// The ends of the thread that asks a drive again. It is never joined and holds nothing but the
/// two questions, so a drive that does not answer delays neither a tick nor the end of the trace.
/// It ends when these are dropped (after the question it is in).
struct Worker {
    batches: Sender<Vec<String>>,
    answers: Receiver<Answer>,
}

/// A path and what the drive said about its times.
type Answer = (String, Option<FileTimes>);

impl Worker {
    fn start(fixed: FixedHook, stat: StatHook) -> Self {
        let (batches, todo) = channel::<Vec<String>>();
        let (done, answers) = channel();
        std::thread::spawn(move || {
            for path in todo.into_iter().flatten() {
                let times = if fixed(&path) {
                    stat(&path).times
                } else {
                    None
                };
                if done.send((path, times)).is_err() {
                    return;
                }
            }
        });
        Self { batches, answers }
    }
}

type FixedHook = Arc<dyn Fn(&str) -> bool + Send + Sync>;
type StatHook = Arc<dyn Fn(&str) -> FileStat + Send + Sync>;

impl SizeCache {
    pub fn new() -> Self {
        Self::with_refresh(is_fixed_drive, stat_file)
    }

    /// `new` with the two questions a refresh asks of a drive.
    fn with_refresh(
        fixed: impl Fn(&str) -> bool + Send + Sync + 'static,
        stat: impl Fn(&str) -> FileStat + Send + Sync + 'static,
    ) -> Self {
        Self {
            sizes: RefCell::new(HashMap::new()),
            refresh: RefCell::new(Refresh {
                fixed: Arc::new(fixed),
                stat: Arc::new(stat),
                due: Vec::new(),
                asked: Vec::new(),
                worker: None,
            }),
        }
    }

    /// The size of `path`, or `None` when it is not a plain drive-letter path or cannot be read.
    #[cfg(test)]
    fn get(&self, path: &str) -> Option<u64> {
        self.facts(path, diskwatch_core::clock::now_ms()).len
    }

    /// The size and change time of `path` at `now_ms` (the watchdog's clock). Only a path seen
    /// for the first time is looked at here.
    pub fn facts(&self, path: &str, now_ms: u64) -> FileFacts {
        self.facts_with(path, now_ms, &stat_file)
    }

    fn facts_with(&self, path: &str, now_ms: u64, stat: &dyn Fn(&str) -> FileStat) -> FileFacts {
        if !is_drive_path(path) {
            return FileFacts::default();
        }
        self.take_answers();
        let mut map = self.sizes.borrow_mut();
        if let Some(c) = map.get_mut(path) {
            // With the queue full the path stays due and is queued by a later look.
            if now_ms.saturating_sub(c.asked_ms) >= CHANGED_TTL_MS
                && self.refresh.borrow_mut().queue(path)
            {
                c.asked_ms = now_ms;
            }
            return c.facts();
        }
        let first = stat(path);
        let mut change = ChangeMemo::default();
        change.note(first.times);
        let c = Cached {
            len: first.len,
            change,
            asked_ms: now_ms,
        };
        if map.len() >= SIZE_CACHE_MAX {
            map.clear();
        }
        map.insert(path.to_string(), c);
        c.facts()
    }

    /// Hand the queued change times to the worker, which asks only about files on fixed local
    /// disks. Never waits: while the worker still holds a batch the queue stays as it is.
    pub fn refresh_changed(&self) {
        self.take_answers();
        let mut r = self.refresh.borrow_mut();
        if !r.asked.is_empty() || r.due.is_empty() {
            return;
        }
        let batch = std::mem::take(&mut r.due);
        if r.worker.is_none() {
            r.worker = Some(Worker::start(Arc::clone(&r.fixed), Arc::clone(&r.stat)));
        }
        let sent = r
            .worker
            .as_ref()
            .is_some_and(|w| w.batches.send(batch.clone()).is_ok());
        if sent {
            r.asked = batch;
        } else {
            r.worker = None;
            r.due = batch;
        }
    }

    /// Note what the worker has answered so far, without waiting.
    fn take_answers(&self) {
        let mut r = self.refresh.borrow_mut();
        let Some(worker) = &r.worker else {
            return;
        };
        let mut answers = Vec::new();
        let ended = loop {
            match worker.answers.try_recv() {
                Ok(answer) => answers.push(answer),
                Err(TryRecvError::Empty) => break false,
                Err(TryRecvError::Disconnected) => break true,
            }
        };
        for answer in answers {
            self.note(&mut r, answer);
        }
        if ended {
            // It only ends by itself when a question panicked: the next batch gets a new one.
            r.worker = None;
            r.asked.clear();
        }
    }

    fn note(&self, r: &mut Refresh, (path, times): Answer) {
        r.asked.retain(|p| *p != path);
        // Only the change time moves: the size decides whether there is an alert at all, so it
        // stays as first seen.
        if let Some(c) = self.sizes.borrow_mut().get_mut(&path) {
            c.change.note(times);
        }
    }

    /// Wait for the whole batch the worker holds.
    #[cfg(test)]
    fn wait_for_answers(&self) {
        let mut r = self.refresh.borrow_mut();
        while !r.asked.is_empty() {
            let answer = r
                .worker
                .as_ref()
                .expect("a worker holds the batch")
                .answers
                .recv_timeout(Duration::from_secs(30))
                .expect("an answer");
            self.note(&mut r, answer);
        }
    }
}

/// The metadata of a file; nothing for a directory or what cannot be read.
fn stat_file(path: &str) -> FileStat {
    match std::fs::metadata(path) {
        Ok(m) if m.is_file() => FileStat {
            len: Some(m.len()),
            times: Some(FileTimes {
                modified: m.modified().ok(),
                created: m.created().ok(),
                sys_now: SystemTime::now(),
                now_ms: diskwatch_core::clock::now_ms(),
            }),
        },
        _ => FileStat::default(),
    }
}

impl Default for SizeCache {
    fn default() -> Self {
        Self::new()
    }
}

/// `X:\...` or `X:/...` with an ASCII drive letter.
fn is_drive_path(path: &str) -> bool {
    let b = path.as_bytes();
    b.len() > 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && matches!(b[2], b'\\' | b'/')
}

/// Feed the watchdog one tick from the live aggregator.
pub fn watch_tick(live: &Live, wd: &mut Watchdog, labeler: &dyn ProcessLabeler, sizes: &SizeCache) {
    observe_tick(live, wd, labeler, sizes, &|_, _| None);
    sizes.refresh_changed();
}

/// `watch_tick` for a shared watchdog (the queued files are handed on after it is let go), plus
/// the physical read bytes of a disk over the last N seconds (D49), which only feed the alerts'
/// cache flag. `disk_reads` runs while the aggregator is locked: it must take no lock that is ever
/// held while waiting for the aggregator.
fn watch_tick_shared(
    live: &Live,
    watchdog: &Mutex<Watchdog>,
    labeler: &dyn ProcessLabeler,
    sizes: &SizeCache,
    disk_reads: &dyn Fn(u32, u64) -> Option<u64>,
) {
    if let Ok(mut wd) = watchdog.lock() {
        observe_tick(live, &mut wd, labeler, sizes, disk_reads);
    }
    sizes.refresh_changed();
}

/// The part of a tick that runs while the aggregator is locked.
fn observe_tick(
    live: &Live,
    wd: &mut Watchdog,
    labeler: &dyn ProcessLabeler,
    sizes: &SizeCache,
    disk_reads: &dyn Fn(u32, u64) -> Option<u64>,
) {
    let _ = live.with(|agg, now| {
        wd.observe_files(
            now,
            agg,
            labeler,
            &|p: &str| sizes.facts(p, now),
            disk_reads,
        )
    });
}

#[derive(Default)]
struct State {
    latest: Vec<DiskSample>,
    history: BTreeMap<u32, VecDeque<(f64, f64)>>,
    space: BTreeMap<u32, Option<(u64, u64)>>,
    /// Latest `LogicalDisk` samples (empty when the counters are not available).
    vol_latest: Vec<VolumeSample>,
    /// Free and total bytes per drive letter (`C:`).
    vol_space: BTreeMap<String, Option<(u64, u64)>>,
    /// One entry a second per disk, the values a report averages over its window.
    load: BTreeMap<u32, VecDeque<Load>>,
    /// The same for each drive letter.
    vol_load: BTreeMap<String, VecDeque<VolumeSample>>,
    /// Samples in a row in which a disk with history was not listed.
    absent: BTreeMap<u32, u32>,
    /// The disk counters cannot be read.
    pdh_down: bool,
}

/// Seconds of samples kept for the averages (the longest report window).
const LOAD_SECS: usize = 3600;

/// One `PhysicalDisk` sample of one disk.
#[derive(Clone, Copy)]
struct Load {
    read_bps: f64,
    write_bps: f64,
    queue: f64,
    sec_per_transfer: f64,
    active_percent: Option<f64>,
}

fn mean(values: impl Iterator<Item = f64>) -> Option<f64> {
    let (mut sum, mut n) = (0.0, 0u32);
    for v in values {
        sum += v;
        n = n.saturating_add(1);
    }
    (n > 0).then(|| sum / f64::from(n))
}

/// The last `secs` entries of a history.
fn recent<T>(q: &VecDeque<T>, secs: u64) -> impl Iterator<Item = &T> {
    let take = usize::try_from(secs).unwrap_or(usize::MAX).min(q.len());
    q.iter().skip(q.len().saturating_sub(take))
}

/// The averages over the last `secs` samples; `latest` when there are none. The response time
/// is that of the seconds with transfers: an idle second has none to average in.
fn average_load(q: Option<&VecDeque<Load>>, secs: u64, latest: &DiskSample) -> Load {
    let empty = VecDeque::new();
    let q = q.unwrap_or(&empty);
    let of = |f: fn(&Load) -> f64| mean(recent(q, secs).map(f));
    Load {
        read_bps: of(|l| l.read_bps).unwrap_or(latest.read_bytes_per_sec),
        write_bps: of(|l| l.write_bps).unwrap_or(latest.write_bytes_per_sec),
        queue: of(|l| l.queue).unwrap_or(latest.queue_length),
        sec_per_transfer: if q.is_empty() {
            latest.sec_per_transfer
        } else {
            mean(
                recent(q, secs)
                    .map(|l| l.sec_per_transfer)
                    .filter(|x| *x > 0.0),
            )
            .unwrap_or(0.0)
        },
        active_percent: mean(recent(q, secs).filter_map(|l| l.active_percent))
            .or(latest.active_percent),
    }
}

/// The latest volume samples with their rates, queue and response time averaged over `secs`.
fn average_volumes(st: &State, secs: u64) -> Vec<VolumeSample> {
    st.vol_latest
        .iter()
        .map(|latest| {
            let mut v = latest.clone();
            if let Some(q) = st.vol_load.get(&v.volume) {
                let of = |f: fn(&VolumeSample) -> Option<f64>| mean(recent(q, secs).filter_map(f));
                v.read_bytes_per_sec =
                    of(|s| Some(s.read_bytes_per_sec)).unwrap_or(v.read_bytes_per_sec);
                v.write_bytes_per_sec =
                    of(|s| Some(s.write_bytes_per_sec)).unwrap_or(v.write_bytes_per_sec);
                v.queue_length = of(|s| s.queue_length);
                v.sec_per_transfer = of(|s| s.sec_per_transfer.filter(|x| *x > 0.0))
                    .or_else(|| of(|s| s.sec_per_transfer));
            }
            v
        })
        .collect()
}

/// The aggregator config of the live source: an hour of history, so any window of the tools fits.
pub fn live_source_config() -> Config {
    Config {
        history_secs: 3600,
        ..Config::default()
    }
}

/// Live report source. ETW is optional: without administrator rights only per-disk totals exist.
pub struct LiveSource {
    state: Arc<Mutex<State>>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    /// The thread that feeds the watchdog once per second (only while ETW runs).
    watch_thread: Option<JoinHandle<()>>,
    watchdog: Arc<Mutex<Watchdog>>,
    live: Result<Arc<Live>, String>,
    /// Set when the first-sample wait timed out: later reports do not block again.
    wait_failed: AtomicBool,
}

impl LiveSource {
    /// Start sampling and, when elevated, tracing, with the watchdog thresholds of `profile`.
    /// `options` are the live options (`--disk-io`, D67); the default ones change nothing.
    pub fn start_with(profile: Profile, options: LiveOptions) -> Self {
        let state = Arc::new(Mutex::new(State::default()));
        let stop = Arc::new(AtomicBool::new(false));
        let live = Live::start_with(live_source_config(), options)
            .map(Arc::new)
            .map_err(|e| {
                match e {
            EtwError::NotElevated => {
                "not elevated: per-disk totals only; run the agent or terminal as Administrator \
                 for process and file data"
                    .to_string()
            }
            other => other.to_string(),
        }
            });
        // Physical read bytes per disk for the alerts' cache flag. Its own small lock, never held
        // together with another one (the watchdog reads it while the aggregator is locked).
        let reads = Arc::new(Mutex::new(DiskReadHistory::new()));
        let (s, st, rd) = (Arc::clone(&state), Arc::clone(&stop), Arc::clone(&reads));
        let thread = std::thread::spawn(move || pdh_loop(s, st, rd));
        let (s2, st2) = (Arc::clone(&state), Arc::clone(&stop));
        // Detached: GetDiskFreeSpaceExW may block on a sleeping drive and nothing may wait on it.
        std::thread::spawn(move || space_loop(s2, st2));
        let watchdog = Arc::new(Mutex::new(Watchdog::new(profile.watch_config())));
        let watch_thread = live.as_ref().ok().map(|l| {
            let (l, w, st) = (Arc::clone(l), Arc::clone(&watchdog), Arc::clone(&stop));
            let rd = Arc::clone(&reads);
            std::thread::spawn(move || watch_loop(&l, &w, &st, &rd, &SizeCache::new()))
        });
        Self {
            state,
            stop,
            thread: Some(thread),
            watch_thread,
            watchdog,
            live,
            wait_failed: AtomicBool::new(false),
        }
    }

    /// Wait (bounded) until the first PDH sample AND the free-space figures of its disks exist,
    /// so the very first report is complete.
    fn wait_for_first_sample(&self) {
        let ready = || {
            self.state
                .lock()
                .map(|st| {
                    !st.latest.is_empty()
                        && st.latest.iter().all(|s| st.space.contains_key(&s.disk))
                })
                .unwrap_or(true)
        };
        wait_ready(
            ready,
            FIRST_SAMPLE_WAIT,
            Duration::from_millis(100),
            &self.wait_failed,
        );
    }
}

/// Wait up to `limit` for `ready`. When it never becomes true the failure is remembered in
/// `failed`, and later calls only check once (no repeated blocking) until `ready` is true again.
fn wait_ready(ready: impl Fn() -> bool, limit: Duration, step: Duration, failed: &AtomicBool) {
    if failed.load(Ordering::Relaxed) {
        if ready() {
            failed.store(false, Ordering::Relaxed);
        }
        return;
    }
    let start = Instant::now();
    while start.elapsed() < limit {
        if ready() {
            return;
        }
        std::thread::sleep(step);
    }
    if !ready() {
        failed.store(true, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod status_tests {
    use super::running_status;
    use diskwatch_etw::session::{DiskStatus, DiskUnavailable};

    #[test]
    fn the_status_says_why_the_disk_events_are_missing() {
        let plain = running_status(DiskStatus::Off);
        assert!(!plain.contains("--disk-io"), "{plain}");
        for why in [DiskUnavailable::NoFreeLogger, DiskUnavailable::Stopped] {
            let text = running_status(DiskStatus::Unavailable(why));
            assert!(text.starts_with(&plain), "{text}");
            assert!(text.contains(&why.to_string()), "{text}");
            assert!(text.contains("sampled"), "{text}");
        }
    }
}

#[cfg(test)]
impl LiveSource {
    /// A source over `live`, without sampling threads and so without disks.
    pub(crate) fn over(live: Live) -> Self {
        Self {
            state: Arc::default(),
            stop: Arc::default(),
            thread: None,
            watch_thread: None,
            watchdog: Arc::new(Mutex::new(Watchdog::new(Profile::default().watch_config()))),
            live: Ok(Arc::new(live)),
            // never wait for a first sample: none will come
            wait_failed: AtomicBool::new(true),
        }
    }

    /// `over` an offline view in which `a.exe` has been writing for the last minutes, with a
    /// watchdog that is one catch-up away from saying so.
    pub(crate) fn about_to_alert() -> Self {
        let s = Self::over(Live::offline(tests::busy_minutes()));
        tests::prime(&mut s.watchdog.lock().unwrap());
        s
    }

    /// `over` an offline view whose watchdog has seen one alert come and go.
    pub(crate) fn with_a_cleared_alert() -> Self {
        let s = Self::over(Live::offline(Vec::new()));
        tests::clear_one(&mut s.watchdog.lock().unwrap());
        s
    }

    /// One tick of what the watch thread does.
    pub(crate) fn tick(&self) {
        if let Ok(l) = &self.live {
            let mut wd = self.watchdog.lock().unwrap();
            watch_tick(l, &mut wd, &tests::NoLabel, &SizeCache::new());
        }
    }
}

impl Drop for LiveSource {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        if let Some(t) = self.watch_thread.take() {
            let _ = t.join();
        }
        // `Live` stops and deletes the ETW session when dropped.
    }
}

impl ReportSource for LiveSource {
    fn report(&self, window_secs: u64) -> Report {
        self.wait_for_first_sample();
        // The window the rows really cover (D83): rates are divided by it.
        let mut window_secs = window_secs.max(1);
        if let Ok(l) = &self.live {
            window_secs = window_secs.min(l.window_limit_secs(crate::live::now_ms()));
        } else if let Ok(st) = self.state.lock() {
            // Without a trace only the counter samples say how much time is covered.
            if let Some(n) = st.load.values().map(VecDeque::len).max() {
                window_secs = window_secs.min(u64::try_from(n).unwrap_or(u64::MAX).max(1));
            }
        }
        let tables = |disk: u32| -> (Vec<ProcessRow>, Vec<FileRow>) {
            match &self.live {
                Ok(l) => l
                    .with(|agg, now| {
                        let f = Filter::default();
                        (
                            // every row, so the ones cut from the table are summed
                            fold_processes(
                                agg.top_processes(
                                    disk,
                                    now,
                                    window_secs,
                                    SortBy::Bytes,
                                    usize::MAX,
                                    &f,
                                ),
                                REPORT_ROWS,
                            ),
                            agg.top_files(disk, now, window_secs, SortBy::Bytes, REPORT_ROWS, &f),
                        )
                    })
                    .unwrap_or_default(),
                Err(_) => (Vec::new(), Vec::new()),
            }
        };
        let vol_tables = |letter: &str| -> (Vec<ProcessRow>, Vec<FileRow>) {
            match &self.live {
                Ok(l) => l
                    .with(|agg, now| {
                        let f = Filter::default();
                        (
                            fold_processes(
                                agg.top_processes_volume(
                                    letter,
                                    now,
                                    window_secs,
                                    SortBy::Bytes,
                                    usize::MAX,
                                    &f,
                                ),
                                REPORT_ROWS,
                            ),
                            agg.top_files_volume(
                                letter,
                                now,
                                window_secs,
                                SortBy::Bytes,
                                REPORT_ROWS,
                                &f,
                            ),
                        )
                    })
                    .unwrap_or_default(),
                Err(_) => (Vec::new(), Vec::new()),
            }
        };
        // Kind and span of each letter (D70); the volume map is cheap to build and a report is
        // asked for rarely.
        let notes = diskwatch_etw::volumes::build_volume_map().notes();
        let mut disks = Vec::new();
        if let Ok(st) = self.state.lock() {
            // A letter PDH lists under two disks is shown under the first one only.
            let owned = diskwatch_pdh::owned_letters(
                st.latest.iter().map(|s| (s.disk, s.volumes.as_slice())),
            );
            let volumes = average_volumes(&st, window_secs);
            for s in &st.latest {
                let load = average_load(st.load.get(&s.disk), window_secs, s);
                let (top_processes, top_files) = tables(s.disk);
                let space = st.space.get(&s.disk).copied().flatten();
                let history: Vec<(f64, f64)> = st
                    .history
                    .get(&s.disk)
                    .map(|h| h.iter().copied().collect())
                    .unwrap_or_default();
                let reconcile = self
                    .live
                    .as_ref()
                    .ok()
                    .and_then(|l| l.gap(s.disk, window_secs, &history));
                disks.push(DiskReport {
                    reconcile,
                    volumes: crate::volume::volume_reports(
                        owned.get(&s.disk).map_or(&[][..], Vec::as_slice),
                        &volumes,
                        &st.vol_space,
                        &notes,
                        vol_tables,
                    ),
                    disk: s.disk,
                    label: s.volumes.join(" "),
                    read_bps: load.read_bps,
                    write_bps: load.write_bps,
                    queue: load.queue,
                    latency_ms: load.sec_per_transfer * 1000.0,
                    active_percent: load.active_percent,
                    free_bytes: space.map(|x| x.0),
                    total_bytes: space.map(|x| x.1),
                    history,
                    top_processes,
                    top_files,
                });
            }
            // With the counters broken the disks still show who used them; their counter numbers
            // are unknown: NaN, `null` to the agent. With counters that work, a disk they do not
            // list is gone (unplugged) and is not reported from its old rows.
            let traced = self
                .live
                .as_ref()
                .ok()
                .filter(|_| st.latest.is_empty())
                .and_then(|l| l.with(|agg, _| agg.disks()))
                .unwrap_or_default();
            for disk in traced {
                if disks.iter().any(|d| d.disk == disk) {
                    continue;
                }
                let (top_processes, top_files) = tables(disk);
                if top_processes.is_empty() && top_files.is_empty() {
                    continue;
                }
                let reconcile = self
                    .live
                    .as_ref()
                    .ok()
                    .and_then(|l| l.gap(disk, window_secs, &[]));
                disks.push(DiskReport {
                    reconcile,
                    volumes: Vec::new(),
                    disk,
                    label: String::new(),
                    read_bps: f64::NAN,
                    write_bps: f64::NAN,
                    queue: f64::NAN,
                    latency_ms: f64::NAN,
                    active_percent: None,
                    free_bytes: None,
                    total_bytes: None,
                    history: Vec::new(),
                    top_processes,
                    top_files,
                });
            }
            disks.sort_by_key(|d| d.disk);
        }
        let stats = self.live.as_ref().ok().and_then(|l| l.stats());
        Report {
            window_secs,
            disks,
            etw_available: self.live.is_ok(),
            lost_events: stats.as_ref().map_or(0, |s| s.lost_events()),
            unnamed_events: stats.as_ref().map_or(0, |s| s.decode.unnamed),
            unmapped_events: stats.as_ref().map_or(0, |s| s.decode.unmapped),
        }
    }

    fn alerts(&self) -> Vec<Alert> {
        self.watchdog.lock().map(|w| w.alerts()).unwrap_or_default()
    }

    fn ended_alerts(&self) -> Vec<Alert> {
        self.watchdog
            .lock()
            .map(|w| w.ended_alerts())
            .unwrap_or_default()
    }

    fn status(&self) -> String {
        let mut text = match &self.live {
            Ok(l) => running_status(l.disk_status()),
            Err(e) => e.clone(),
        };
        if self.state.lock().is_ok_and(|st| st.pdh_down) {
            text.push_str(
                "; the disk performance counters cannot be read, so per-disk rates, queue and \
                 response time are unknown",
            );
        }
        text
    }
}

/// The status of a running trace. With `--disk-io` and no disk events, say why: the reconcile
/// figures then come from the counters and nothing else would tell.
fn running_status(disk: diskwatch_etw::session::DiskStatus) -> String {
    let mut text = "ETW running: per-disk totals plus process and file data".to_string();
    if let diskwatch_etw::session::DiskStatus::Unavailable(why) = disk {
        text.push_str(&format!(
            "; --disk-io has no effect: {why}; the disk bytes are sampled from the performance \
             counters"
        ));
    }
    text
}

fn watch_loop(
    live: &Live,
    watchdog: &Mutex<Watchdog>,
    stop: &AtomicBool,
    reads: &Mutex<DiskReadHistory>,
    sizes: &SizeCache,
) {
    let labeler = ServiceLabeler::new();
    while !stop.load(Ordering::Relaxed) {
        let disk_reads = |disk: u32, secs: u64| {
            reads
                .lock()
                .ok()
                .and_then(|r| r.bytes_in(disk, crate::live::now_ms(), secs))
        };
        watch_tick_shared(live, watchdog, &labeler, sizes, &disk_reads);
        pause_unless_stopped(
            Duration::from_secs(1),
            Duration::from_millis(100),
            stop,
            std::thread::sleep,
        );
    }
}

/// Keep one `LogicalDisk` result: a non-empty sample replaces the last one; an empty one keeps
/// the old value only while the sampler is warming up (the first collection of a rate counter
/// is always empty) and clears it later, when the volumes really vanished; an error clears it.
/// Returns false when the sampler has to be re-created.
fn store_volume_samples<E>(
    st: &mut State,
    result: Result<Vec<VolumeSample>, E>,
    warming_up: bool,
) -> bool {
    match result {
        Ok(rows) => {
            if !rows.is_empty() || !warming_up {
                st.vol_load
                    .retain(|letter, _| rows.iter().any(|r| r.volume == *letter));
                for r in &rows {
                    let q = st.vol_load.entry(r.volume.clone()).or_default();
                    q.push_back(r.clone());
                    let excess = q.len().saturating_sub(LOAD_SECS);
                    q.drain(..excess);
                }
                st.vol_latest = rows;
            }
            true
        }
        Err(_) => {
            st.vol_latest.clear();
            st.vol_load.clear();
            false
        }
    }
}

/// Keep one `PhysicalDisk` result: it becomes the latest and one more second of each history.
fn store_disk_samples(st: &mut State, rows: Vec<DiskSample>) {
    for r in &rows {
        push_sample(
            &mut st.history,
            r.disk,
            r.read_bytes_per_sec,
            r.write_bytes_per_sec,
            HISTORY_SECS,
        );
        st.absent.remove(&r.disk);
        let q = st.load.entry(r.disk).or_default();
        q.push_back(Load {
            read_bps: r.read_bytes_per_sec,
            write_bps: r.write_bytes_per_sec,
            queue: r.queue_length,
            sec_per_transfer: r.sec_per_transfer,
            active_percent: r.active_percent,
        });
        let excess = q.len().saturating_sub(LOAD_SECS);
        q.drain(..excess);
    }
    // A disk that stays away is gone: another one may get its number (as the GUI, D140).
    let missing: Vec<u32> = st
        .history
        .keys()
        .filter(|d| rows.iter().all(|r| r.disk != **d))
        .copied()
        .collect();
    for disk in missing {
        let n = st.absent.entry(disk).or_default();
        *n = n.saturating_add(1);
        if *n >= DISK_RECREATE_AFTER {
            st.absent.remove(&disk);
            st.history.remove(&disk);
            st.load.remove(&disk);
            st.space.remove(&disk);
        }
    }
    st.pdh_down = false;
    st.latest = rows;
}

/// Failed `PhysicalDisk` samples in a row before the sampler is re-created (as the GUI, D41).
const DISK_RECREATE_AFTER: u32 = 5;

/// Counts the failed `PhysicalDisk` samples in a row.
#[derive(Default)]
struct DiskRecovery {
    fails: u32,
    /// The sampler has delivered rows: an empty result before that is the normal warm-up.
    seen_data: bool,
}

impl DiskRecovery {
    /// Keep one `PhysicalDisk` result. Returns false when the sampler has to be re-created;
    /// the disk rates and their history are then dropped instead of passing for current ones.
    fn store<E>(&mut self, st: &mut State, result: Result<Vec<DiskSample>, E>) -> bool {
        match result {
            Ok(rows) if !rows.is_empty() => {
                self.fails = 0;
                self.seen_data = true;
                store_disk_samples(st, rows);
                return true;
            }
            Ok(_) if !self.seen_data => return true,
            _ => {}
        }
        self.fails = self.fails.saturating_add(1);
        if self.fails < DISK_RECREATE_AFTER {
            return true;
        }
        *self = Self::default();
        st.latest.clear();
        st.history.clear();
        st.load.clear();
        st.absent.clear();
        st.pdh_down = true;
        false
    }
}

/// Sleep `total` in steps of `step`, giving up as soon as `stop` is set.
fn pause_unless_stopped(
    total: Duration,
    step: Duration,
    stop: &AtomicBool,
    mut sleep: impl FnMut(Duration),
) {
    let mut waited = Duration::ZERO;
    while waited < total && !stop.load(Ordering::Relaxed) {
        let step = step.min(total.saturating_sub(waited));
        sleep(step);
        waited = waited.saturating_add(step);
    }
}

fn pdh_loop(state: Arc<Mutex<State>>, stop: Arc<AtomicBool>, reads: Arc<Mutex<DiskReadHistory>>) {
    let Ok(mut sampler) = Sampler::new() else {
        if let Ok(mut st) = state.lock() {
            st.pdh_down = true;
        }
        return;
    };
    // Optional: without the LogicalDisk counters the report simply has no volume numbers.
    let mut vol_sampler = VolumeSampler::new().ok();
    let mut vol_warming = true;
    let mut recovery = DiskRecovery::default();
    let mut due = Instant::now();
    while !stop.load(Ordering::Relaxed) {
        if let Some(v) = vol_sampler.as_mut() {
            let result = v.sample();
            let keep = state
                .lock()
                .map(|mut st| store_volume_samples(&mut st, result, vol_warming))
                .unwrap_or(true);
            vol_warming = false;
            vol_sampler = vol_sampler.take().filter(|_| keep);
        } else {
            vol_sampler = VolumeSampler::new().ok();
            vol_warming = true;
        }
        let result = sampler.sample();
        if let Ok(rows) = &result {
            if let Ok(mut r) = reads.lock() {
                let now = crate::live::now_ms();
                for row in rows {
                    r.record(row.disk, now, row.read_bytes_per_sec);
                }
            }
        }
        let keep = state
            .lock()
            .map(|mut st| recovery.store(&mut st, result))
            .unwrap_or(true);
        if !keep {
            // When this fails too, the old sampler stays and is replaced after more failures.
            if let Ok(s) = Sampler::new() {
                sampler = s;
            }
        }
        // by the clock, not after the work: each history entry counts as one second
        due = next_sample_at(due, Instant::now());
        pause_unless_stopped(
            due.saturating_duration_since(Instant::now()),
            Duration::from_millis(100),
            &stop,
            std::thread::sleep,
        );
    }
}

fn space_loop(state: Arc<Mutex<State>>, stop: Arc<AtomicBool>) {
    while !stop.load(Ordering::Relaxed) {
        let volumes: Vec<(u32, Vec<String>)> = match state.lock() {
            Ok(st) => st
                .latest
                .iter()
                .map(|s| (s.disk, s.volumes.clone()))
                .collect(),
            Err(_) => return,
        };
        if volumes.is_empty() {
            // No disk known yet: look again soon instead of waiting a full period.
            std::thread::sleep(Duration::from_millis(300));
            continue;
        }
        let owned = diskwatch_pdh::owned_letters(volumes.iter().map(|(d, v)| (*d, v.as_slice())));
        for (disk, _) in volumes {
            let vols = owned.get(&disk).cloned().unwrap_or_default();
            let each: Vec<_> = vols
                .iter()
                .map(|v| diskwatch_pdh::volume_space(v))
                .collect();
            let sum = diskwatch_pdh::sum_space(&each);
            if let Ok(mut st) = state.lock() {
                st.space.insert(disk, sum);
                for (letter, space) in vols.iter().zip(&each) {
                    if let Some(key) = diskwatch_core::parse_volume_arg(letter) {
                        st.vol_space.insert(key, *space);
                    }
                }
            }
        }
        pause_unless_stopped(
            Duration::from_secs(5),
            Duration::from_millis(200),
            &stop,
            std::thread::sleep,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use diskwatch_core::{Aggregator, IoEvent, IoKind};

    pub(super) struct NoLabel;

    impl ProcessLabeler for NoLabel {
        fn label(&self, _: u32, _: &str) -> Option<String> {
            None
        }
    }

    /// 50 MB a second from `a.exe` on disk 3, from two minutes ago to a minute from now.
    pub(super) fn busy_minutes() -> Vec<IoEvent> {
        let now = crate::live::now_ms();
        (0..180u64)
            .map(|i| IoEvent {
                ts_ms: now - 120_000 + i * 1000,
                disk: 3,
                pid: 7,
                process: Arc::from("a.exe"),
                file: None,
                kind: IoKind::Write,
                bytes: 50 * 1024 * 1024,
                latency_us: None,
                volume: None,
            })
            .collect()
    }

    /// Show the watchdog an empty past, so that its next look catches up on a whole minute.
    pub(super) fn prime(wd: &mut Watchdog) {
        let past = crate::live::now_ms() - 100_000;
        let empty = Aggregator::new(Config::default());
        wd.observe_with_disk_reads(past, &empty, &NoLabel, &|_| None, &|_, _| None);
    }

    fn primed() -> Watchdog {
        let mut wd = Watchdog::new(Profile::default().watch_config());
        prime(&mut wd);
        wd
    }

    #[test]
    fn a_tick_feeds_the_watchdog_from_the_live_view() {
        let live = Live::offline(busy_minutes());
        let mut wd = primed();
        watch_tick(&live, &mut wd, &NoLabel, &SizeCache::new());
        let alerts = wd.alerts();
        assert_eq!(alerts.len(), 1, "{alerts:?}");
        assert_eq!((alerts[0].disk, &*alerts[0].process), (3, "a.exe"));
    }

    #[test]
    fn the_watch_thread_feeds_the_watchdog_until_it_is_stopped() {
        let live = Live::offline(busy_minutes());
        let watchdog = Mutex::new(primed());
        let stop = AtomicBool::new(false);
        let reads = Mutex::new(DiskReadHistory::new());
        let seen = std::thread::scope(|s| {
            let worker = s.spawn(|| watch_loop(&live, &watchdog, &stop, &reads, &SizeCache::new()));
            let begun = Instant::now();
            let mut seen = false;
            while !seen && !worker.is_finished() && begun.elapsed() < Duration::from_secs(30) {
                std::thread::sleep(Duration::from_millis(10));
                seen = !watchdog.lock().unwrap().alerts().is_empty();
            }
            // a thread that ended by itself may have done so right after its only look
            seen |= !watchdog.lock().unwrap().alerts().is_empty();
            stop.store(true, Ordering::Relaxed);
            seen
        });
        assert!(seen);
    }

    #[test]
    fn the_source_hands_out_the_alerts_of_its_watchdog() {
        let source = LiveSource::about_to_alert();
        assert!(source.alerts().is_empty());
        source.tick();
        assert_eq!(source.alerts().len(), 1);
    }

    #[test]
    fn the_source_hands_out_the_cleared_alerts_of_its_watchdog() {
        let source = LiveSource::over(Live::offline(Vec::new()));
        clear_one(&mut source.watchdog.lock().unwrap());
        assert!(source.alerts().is_empty());
        assert_eq!(source.ended_alerts().len(), 1);
    }

    /// Let `a.exe` write for two minutes and then be quiet until its alert clears.
    pub(crate) fn clear_one(wd: &mut Watchdog) {
        let mut agg = Aggregator::new(Config::default());
        for ev in busy_minutes() {
            agg.record(&ev);
        }
        let now = crate::live::now_ms();
        for sec in 0..600u64 {
            let at = now - 120_000 + sec * 1000;
            wd.observe_with_disk_reads(at, &agg, &NoLabel, &|_| None, &|_, _| None);
        }
    }

    #[test]
    fn the_status_says_whether_tracing_runs_or_why_not() {
        let mut source = LiveSource::over(Live::offline(Vec::new()));
        assert_eq!(
            source.status(),
            "ETW running: per-disk totals plus process and file data"
        );
        source.live = Err("no rights".to_string());
        assert_eq!(source.status(), "no rights");
    }

    #[test]
    fn a_report_gives_the_latency_in_milliseconds() {
        let source = LiveSource::over(Live::offline(Vec::new()));
        let mut sample = DiskSample::new(3, Vec::new());
        sample.sec_per_transfer = 0.0025;
        store_disk_samples(&mut source.state.lock().unwrap(), vec![sample]);
        let report = source.report(5);
        assert_eq!(report.disks.len(), 1);
        assert!((report.disks[0].latency_ms - 2.5).abs() < 1e-9);
    }

    #[test]
    fn a_report_covers_no_more_time_than_has_been_collected() {
        let mut live = Live::offline(busy_minutes());
        live.started_ago(100);
        let source = LiveSource::over(live);
        let sample = DiskSample::new(3, Vec::new());
        store_disk_samples(&mut source.state.lock().unwrap(), vec![sample]);
        let report = source.report(300);
        assert!(
            (100..=101).contains(&report.window_secs),
            "{}",
            report.window_secs
        );
        // the rate of the table is over that time too: 50 MiB/s, not a third of it
        let row = &report.disks[0].top_processes[0];
        let rate = row.counters.write_bytes / report.window_secs;
        assert!(rate > 40 * 1024 * 1024, "{row:?}");
        // a shorter window than what was collected stays as asked
        assert_eq!(source.report(30).window_secs, 30);
    }

    #[test]
    fn a_disk_sampler_that_keeps_failing_is_replaced_and_its_data_dropped() {
        let mut st = State::default();
        let mut r = DiskRecovery::default();
        let row = || vec![DiskSample::new(1, Vec::new())];
        // empty results before the first data are the warm-up
        for _ in 0..DISK_RECREATE_AFTER {
            assert!(r.store::<()>(&mut st, Ok(Vec::new())));
        }
        assert!(r.store::<()>(&mut st, Ok(row())));
        for _ in 1..DISK_RECREATE_AFTER {
            assert!(r.store(&mut st, Err("gone")));
        }
        assert_eq!(st.latest.len(), 1, "a short failure keeps the last sample");
        // a good sample starts the count again
        assert!(r.store::<()>(&mut st, Ok(row())));
        for _ in 1..DISK_RECREATE_AFTER {
            assert!(r.store(&mut st, Err("gone")));
        }
        assert!(!r.store(&mut st, Err("gone")));
        assert!(st.latest.is_empty() && st.history.is_empty());
    }

    /// A sample of disk `disk` reading `read` bytes a second.
    fn reading(disk: u32, read: f64) -> DiskSample {
        let mut s = DiskSample::new(disk, vec!["E:".to_string()]);
        s.read_bytes_per_sec = read;
        s
    }

    #[test]
    fn a_report_averages_the_counters_over_its_window() {
        let mut source = LiveSource::over(Live::offline(Vec::new()));
        source.live = Err("no rights".to_string());
        {
            let mut st = source.state.lock().unwrap();
            // busy for three seconds, then one idle second: the last sample says nothing
            for (read, queue, latency) in [
                (900.0, 2.0, 0.004),
                (900.0, 4.0, 0.002),
                (600.0, 2.0, 0.003),
                (0.0, 0.0, 0.0),
            ] {
                let mut s = reading(1, read);
                s.queue_length = queue;
                s.sec_per_transfer = latency;
                store_disk_samples(&mut st, vec![s]);
                let volume = VolumeSample {
                    volume: "E:".to_string(),
                    read_bytes_per_sec: read,
                    write_bytes_per_sec: 0.0,
                    queue_length: Some(queue),
                    sec_per_transfer: Some(latency),
                    free_bytes: None,
                    free_percent: None,
                };
                store_volume_samples::<()>(&mut st, Ok(vec![volume]), false);
            }
        }
        let report = source.report(60);
        // without a trace the window is what the samples cover
        assert_eq!(report.window_secs, 4);
        let d = &report.disks[0];
        assert_eq!((d.read_bps, d.queue), (600.0, 2.0));
        assert!((d.latency_ms - 3.0).abs() < 1e-9, "{}", d.latency_ms);
        assert_eq!(d.volumes[0].read_bps, 600.0);
        assert_eq!(d.volumes[0].queue, Some(2.0));
        assert!((d.volumes[0].latency_ms.unwrap() - 3.0).abs() < 1e-9);
        // only the last two seconds
        assert_eq!(source.report(2).disks[0].read_bps, 300.0);
    }

    #[test]
    fn a_disk_that_went_away_does_not_hand_its_history_to_the_next_one() {
        let mut st = State::default();
        store_disk_samples(&mut st, vec![reading(0, 1.0), reading(2, 500.0)]);
        // a short absence keeps it
        for _ in 1..DISK_RECREATE_AFTER {
            store_disk_samples(&mut st, vec![reading(0, 1.0)]);
        }
        assert_eq!(st.history[&2].len(), 1);
        store_disk_samples(&mut st, vec![reading(0, 1.0)]);
        assert!(!st.history.contains_key(&2) && !st.load.contains_key(&2));
        store_disk_samples(&mut st, vec![reading(0, 1.0), reading(2, 7.0)]);
        assert_eq!(st.history[&2], [(7.0, 0.0)]);
        assert_eq!(st.load[&2].len(), 1);
    }

    #[test]
    fn processes_that_do_not_fit_a_report_keep_their_bytes() {
        let now = crate::live::now_ms();
        let count = u32::try_from(REPORT_ROWS).unwrap() + 10;
        let events = (0..count)
            .map(|pid| IoEvent {
                ts_ms: now - 1000,
                disk: 3,
                pid,
                process: Arc::from(format!("p{pid}.exe")),
                file: None,
                kind: IoKind::Write,
                bytes: 1000,
                latency_us: None,
                volume: None,
            })
            .collect();
        let source = LiveSource::over(Live::offline(events));
        store_disk_samples(&mut source.state.lock().unwrap(), vec![reading(3, 1.0)]);
        let report = source.report(60);
        let rows = &report.disks[0].top_processes;
        assert_eq!(rows.len(), REPORT_ROWS);
        let sum: u64 = rows.iter().map(|p| p.counters.bytes()).sum();
        assert_eq!(sum, u64::from(count) * 1000);
    }

    #[test]
    fn without_the_counters_the_traced_disks_are_still_reported() {
        let source = LiveSource::over(Live::offline(busy_minutes()));
        {
            let mut st = source.state.lock().unwrap();
            let mut r = DiskRecovery::default();
            r.store::<()>(&mut st, Ok(vec![reading(3, 1.0)]));
            for _ in 0..DISK_RECREATE_AFTER {
                r.store(&mut st, Err("broken"));
            }
        }
        let report = source.report(60);
        assert_eq!(report.disks.len(), 1);
        let d = &report.disks[0];
        assert_eq!(d.disk, 3);
        assert_eq!(&*d.top_processes[0].process, "a.exe");
        assert!(d.read_bps.is_nan() && d.queue.is_nan() && d.latency_ms.is_nan());
        assert!(
            source.status().contains("cannot be read"),
            "{}",
            source.status()
        );
    }

    #[test]
    fn a_report_right_after_the_start_covers_one_second() {
        let mut live = Live::offline(Vec::new());
        live.started_ago(0);
        assert_eq!(LiveSource::over(live).report(300).window_secs, 1);
    }

    #[test]
    fn the_history_of_a_disk_keeps_the_last_five_minutes() {
        let mut st = State::default();
        for i in 0..HISTORY_SECS + 2 {
            let mut sample = DiskSample::new(1, Vec::new());
            sample.read_bytes_per_sec = i as f64;
            store_disk_samples(&mut st, vec![sample]);
            assert_eq!(st.history[&1].len(), (i + 1).min(HISTORY_SECS));
        }
        assert_eq!(st.history[&1][0].0, 2.0);
        assert_eq!(st.latest[0].read_bytes_per_sec, (HISTORY_SECS + 1) as f64);
    }

    /// The steps slept in a pause of one second when the stop flag is set during step `stop_at`.
    fn steps(stop_at: u32) -> u32 {
        let stop = AtomicBool::new(stop_at == 0);
        let mut n = 0;
        pause_unless_stopped(
            Duration::from_secs(1),
            Duration::from_millis(200),
            &stop,
            |step| {
                assert_eq!(step, Duration::from_millis(200));
                n += 1;
                assert!(n <= 100, "the pause never ends");
                if n == stop_at {
                    stop.store(true, Ordering::Relaxed);
                }
            },
        );
        n
    }

    #[test]
    fn a_pause_that_is_not_whole_steps_does_not_run_over() {
        let mut slept = Vec::new();
        pause_unless_stopped(
            Duration::from_millis(250),
            Duration::from_millis(100),
            &AtomicBool::new(false),
            |d| slept.push(d.as_millis()),
        );
        assert_eq!(slept, [100, 100, 50]);
    }

    #[test]
    fn a_pause_lasts_its_time_or_until_the_stop_flag() {
        assert_eq!(steps(u32::MAX), 5);
        assert_eq!(steps(2), 2);
        assert_eq!(steps(0), 0);
    }

    #[test]
    fn dropping_the_source_stops_and_joins_its_threads() {
        let mut source = LiveSource::over(Live::offline(Vec::new()));
        let ended = Arc::new(AtomicBool::new(false));
        let spawn = |stop: Arc<AtomicBool>, ended: Arc<AtomicBool>| {
            std::thread::spawn(move || {
                let begun = Instant::now();
                while !stop.load(Ordering::Relaxed) && begun.elapsed() < Duration::from_secs(30) {
                    std::thread::sleep(Duration::from_millis(5));
                }
                // joining is what makes this visible right after the drop
                std::thread::sleep(Duration::from_millis(100));
                ended.store(true, Ordering::SeqCst);
            })
        };
        source.watch_thread = Some(spawn(Arc::clone(&source.stop), Arc::clone(&ended)));
        let stop = Arc::clone(&source.stop);
        drop(source);
        assert!(stop.load(Ordering::Relaxed));
        assert!(ended.load(Ordering::SeqCst), "not joined");
    }

    #[test]
    fn the_live_source_keeps_an_hour_of_file_level_history() {
        let c = live_source_config();
        assert_eq!(c.history_secs, 3600);
        assert_eq!(c.max_keys_per_bucket, Config::default().max_keys_per_bucket);
    }

    #[test]
    fn only_drive_letter_paths_are_looked_at() {
        assert!(is_drive_path(r"C:\Windows\x.exe"));
        assert!(is_drive_path("d:/a/b"));
        for bad in [
            "",
            "C:",
            r"C:\",
            r"\\server\share\x.exe",
            // names a helper could send (D75): none of them is looked at
            r"\\?\C:\x.exe",
            r"\\?\UNC\server\share\x.exe",
            r"\\.\PhysicalDrive0",
            r"\Device\HarddiskVolume3\x.exe",
            r"relative\x.exe",
            r"1:\x.exe",
        ] {
            assert!(!is_drive_path(bad), "{bad}");
        }
        let c = SizeCache::new();
        assert_eq!(c.get(r"\\server\share\x.exe"), None);
    }

    #[test]
    fn sizes_are_read_and_remembered() {
        let dir = std::env::temp_dir().join(format!("dw-size-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("a.bin");
        std::fs::write(&file, [0u8; 123]).unwrap();
        let path = file.to_string_lossy().to_string();
        let c = SizeCache::new();
        assert_eq!(c.get(&path), Some(123));
        // Remembered: the answer does not change when the file does, also after other lookups.
        std::fs::write(&file, [0u8; 5]).unwrap();
        assert_eq!(c.get(&path), Some(123));
        assert_eq!(c.get(&format!("{path}.other")), None);
        assert_eq!(c.get(&path), Some(123));
        // A directory is not a file; a missing file is remembered as unknown.
        assert_eq!(c.get(&dir.to_string_lossy()), None);
        assert_eq!(c.get(&format!("{path}.missing")), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A look at a file of `len` bytes whose change time lands at `at` on the watchdog's clock.
    fn looked(len: u64, at: u64) -> FileStat {
        use std::time::UNIX_EPOCH;
        let now_ms = 100_000_000;
        FileStat {
            len: Some(len),
            times: Some(FileTimes {
                modified: Some(UNIX_EPOCH + Duration::from_millis(at)),
                created: None,
                sys_now: UNIX_EPOCH + Duration::from_millis(now_ms),
                now_ms,
            }),
        }
    }

    /// A pretend drive: what the next look finds, and how often it was looked at.
    #[derive(Clone)]
    struct Drive(Arc<Mutex<(FileStat, u32)>>);

    impl Drive {
        fn holding(stat: FileStat) -> Self {
            Self(Arc::new(Mutex::new((stat, 0))))
        }

        fn set(&self, stat: FileStat) {
            self.0.lock().unwrap().0 = stat;
        }

        fn look(&self) -> FileStat {
            let mut d = self.0.lock().unwrap();
            d.1 += 1;
            d.0
        }

        fn looks(&self) -> u32 {
            self.0.lock().unwrap().1
        }

        fn cache(&self) -> SizeCache {
            let drive = self.clone();
            SizeCache::with_refresh(|_| true, move |_| drive.look())
        }
    }

    #[test]
    fn the_change_time_is_asked_again_apart_and_the_size_stays_remembered() {
        let disk = Drive::holding(looked(100, 1));
        let c = disk.cache();
        let ask = |now| {
            let f = c.facts_with(r"C:\x\f.log", now, &|_| disk.look());
            (f.len, f.changed_ms)
        };
        let refresh = || {
            c.refresh_changed();
            c.wait_for_answers();
        };
        assert_eq!(ask(1_000), (Some(100), Some(1)));
        // The file grows and is written again.
        disk.set(looked(900, 2_000));
        assert_eq!(ask(1_000 + CHANGED_TTL_MS - 1), (Some(100), Some(1)));
        refresh();
        assert_eq!(disk.looks(), 1);
        // Due: the lookup, which runs under the aggregator's lock, only queues the question.
        for t in 0..3 {
            assert_eq!(ask(1_000 + CHANGED_TTL_MS + t), (Some(100), Some(1)));
        }
        assert_eq!(disk.looks(), 1);
        refresh();
        assert_eq!(disk.looks(), 2, "asked once");
        // The size decides whether there is an alert at all: it is not refreshed.
        let new = (Some(100), Some(2_000));
        assert_eq!(ask(1_000 + CHANGED_TTL_MS + 3), new);
        // A file that vanished keeps what was seen of it.
        disk.set(FileStat::default());
        ask(1_000 + 3 * CHANGED_TTL_MS);
        refresh();
        assert_eq!(disk.looks(), 3);
        assert_eq!(ask(1_000 + 3 * CHANGED_TTL_MS + 1), new);
    }

    #[test]
    fn a_drive_that_is_not_fixed_is_not_asked_again() {
        let disk = Drive::holding(looked(100, 2_000));
        let look = disk.clone();
        let c = SizeCache::with_refresh(|_| false, move |_| look.look());
        c.facts_with(r"Z:\f", 0, &|_| FileStat::default());
        c.facts_with(r"Z:\f", CHANGED_TTL_MS, &|_| panic!("asked under the lock"));
        c.refresh_changed();
        c.wait_for_answers();
        assert_eq!(disk.looks(), 0);
    }

    const HUNG: &str = r"C:\x\hung.log";

    /// A cache with one path due on a drive that answers only after `release` was used or
    /// dropped (or, so that a failing test ends, after ten seconds).
    struct Hung {
        cache: SizeCache,
        release: std::sync::mpsc::Sender<()>,
        entered: std::sync::mpsc::Receiver<()>,
        answered: Arc<AtomicBool>,
    }

    fn hung() -> Hung {
        let (release, gate) = std::sync::mpsc::channel::<()>();
        let (enter, entered) = std::sync::mpsc::channel();
        let (gate, enter) = (Mutex::new(gate), Mutex::new(enter));
        let answered = Arc::new(AtomicBool::new(false));
        let done = Arc::clone(&answered);
        let cache = SizeCache::with_refresh(
            |_| true,
            move |_| {
                let _ = enter.lock().unwrap().send(());
                let _ = gate.lock().unwrap().recv_timeout(Duration::from_secs(10));
                done.store(true, Ordering::SeqCst);
                looked(900, 2_000)
            },
        );
        cache.facts_with(HUNG, 1_000, &|_| looked(100, 1));
        cache.facts_with(HUNG, 1_000 + CHANGED_TTL_MS, &|_| panic!("asked again"));
        Hung {
            cache,
            release,
            entered,
            answered,
        }
    }

    #[test]
    fn a_tick_does_not_wait_for_a_hung_drive() {
        let h = hung();
        h.cache.refresh_changed();
        assert!(!h.answered.load(Ordering::SeqCst), "the tick waited");
        h.entered
            .recv_timeout(Duration::from_secs(10))
            .expect("asked");
        // later ticks serve the old answer meanwhile
        h.cache.refresh_changed();
        let now = 1_000 + CHANGED_TTL_MS + 1;
        let f = h.cache.facts_with(HUNG, now, &|_| panic!("asked again"));
        assert_eq!((f.len, f.changed_ms), (Some(100), Some(1)));
        // and the answer arrives when the drive gives it
        h.release.send(()).unwrap();
        h.cache.wait_for_answers();
        let f = h.cache.facts_with(HUNG, now, &|_| panic!("asked again"));
        assert_eq!((f.len, f.changed_ms), (Some(100), Some(2_000)));
    }

    #[test]
    fn one_batch_at_a_time_holds_each_path_once_and_the_queue_is_bounded() {
        let h = hung();
        let c = &h.cache;
        let path = |i: usize| format!(r"C:\x\{i}.log");
        for i in 0..DUE_MAX + 5 {
            c.facts_with(&path(i), 1_000, &|_| FileStat::default());
        }
        c.refresh_changed();
        // The worker hangs on the first batch: the others wait, each once.
        for round in 1..4 {
            for i in 0..DUE_MAX + 5 {
                c.facts_with(&path(i), 1_000 + round * CHANGED_TTL_MS, &|_| {
                    panic!("asked")
                });
            }
            c.facts_with(HUNG, 1_000 + (round + 1) * CHANGED_TTL_MS, &|_| {
                panic!("asked")
            });
            c.refresh_changed();
            let r = c.refresh.borrow();
            assert_eq!(r.asked, [HUNG]);
            assert_eq!(r.due.len(), DUE_MAX);
            assert!(!r.due.iter().any(|p| p == HUNG), "already being asked");
            let mut once = r.due.clone();
            once.sort();
            once.dedup();
            assert_eq!(once.len(), DUE_MAX);
        }
        // A path that found no room stays due: it gets in once there is room.
        let left_out = path(DUE_MAX + 4);
        assert!(!c.refresh.borrow().due.contains(&left_out));
        h.release.send(()).unwrap();
        drop(h.release);
        c.wait_for_answers();
        c.refresh_changed();
        c.facts_with(&left_out, 1_000 + 3 * CHANGED_TTL_MS + 1, &|_| {
            panic!("asked")
        });
        assert_eq!(c.refresh.borrow().due, [left_out]);
        c.wait_for_answers();
        assert!(c.refresh.borrow().asked.is_empty());
    }

    #[test]
    fn a_worker_that_died_is_replaced() {
        let calls = Arc::new(Mutex::new(0u32));
        let counted = Arc::clone(&calls);
        let c = SizeCache::with_refresh(
            |_| true,
            move |_| {
                let n = {
                    let mut n = counted.lock().unwrap();
                    *n += 1;
                    *n
                };
                assert!(n > 1, "the first question fails on purpose");
                looked(900, 2_000)
            },
        );
        c.facts_with(HUNG, 0, &|_| looked(100, 1));
        c.facts_with(HUNG, CHANGED_TTL_MS, &|_| panic!("asked"));
        c.refresh_changed();
        let begun = Instant::now();
        while c.refresh.borrow().worker.is_some() && begun.elapsed() < Duration::from_secs(30) {
            std::thread::sleep(Duration::from_millis(5));
            c.take_answers();
        }
        c.facts_with(HUNG, 2 * CHANGED_TTL_MS, &|_| panic!("asked"));
        c.refresh_changed();
        c.wait_for_answers();
        let f = c.facts_with(HUNG, 2 * CHANGED_TTL_MS + 1, &|_| panic!("asked"));
        assert_eq!(f.changed_ms, Some(2_000));
    }

    #[test]
    fn dropping_the_source_does_not_wait_for_a_hung_drive() {
        let Hung {
            cache,
            release,
            entered,
            answered,
        } = hung();
        let mut source = LiveSource::over(Live::offline(Vec::new()));
        let live = Arc::clone(source.live.as_ref().unwrap());
        let view = Arc::downgrade(&live);
        let (watchdog, stop) = (Arc::clone(&source.watchdog), Arc::clone(&source.stop));
        source.watch_thread = Some(std::thread::spawn(move || {
            let reads = Mutex::new(DiskReadHistory::new());
            watch_loop(&live, &watchdog, &stop, &reads, &cache);
        }));
        entered
            .recv_timeout(Duration::from_secs(30))
            .expect("the watch thread asked");
        drop(source);
        assert!(!answered.load(Ordering::SeqCst), "shutdown waited");
        // nothing of the view, and so of the trace, is held by whoever still waits
        assert!(view.upgrade().is_none());
        drop(release);
    }

    /// A new empty folder of this test run.
    fn scratch(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("dw-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn a_real_file_reports_when_it_changed_and_a_directory_does_not() {
        let dir = scratch("changed");
        let file = dir.join("a.bin");
        std::fs::write(&file, [0u8; 7]).unwrap();
        let now = diskwatch_core::clock::now_ms();
        let f = SizeCache::new().facts(&file.to_string_lossy(), now);
        let after = diskwatch_core::clock::now_ms();
        let d = SizeCache::new().facts(&dir.to_string_lossy(), now);
        let unc = SizeCache::new().facts(r"\\server\share\x.exe", now);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(f.len, Some(7));
        assert!(
            f.changed_ms
                .is_some_and(|at| at <= after && at + 60_000 > now),
            "{f:?}"
        );
        assert_eq!(d, FileFacts::default());
        assert_eq!(unc, FileFacts::default());
    }

    #[test]
    fn a_tick_says_that_a_re_read_file_was_written_since() {
        use diskwatch_core::watch::AlertParams;
        let dir = scratch("reread");
        let file = dir.join("a.bin");
        std::fs::write(&file, vec![0u8; 1 << 20]).unwrap();
        let path: Arc<str> = Arc::from(&*file.to_string_lossy());
        // Reads that began two minutes before the file was written.
        let events: Vec<IoEvent> = busy_minutes()
            .into_iter()
            .map(|e| IoEvent {
                file: Some(Arc::clone(&path)),
                kind: IoKind::Read,
                bytes: 20 << 20,
                ..e
            })
            .collect();
        let live = Live::offline(events);
        let mut wd = primed();
        watch_tick(&live, &mut wd, &NoLabel, &SizeCache::new());
        let alerts = wd.alerts();
        let _ = std::fs::remove_dir_all(&dir);
        let a = alerts
            .iter()
            .find(|a| a.code == "repeated_read")
            .unwrap_or_else(|| panic!("{alerts:?}"));
        assert!(
            matches!(
                a.params(),
                Some(AlertParams::RepeatedRead {
                    modified_between_reads: true,
                    ..
                })
            ),
            "{a:?}"
        );
    }

    #[test]
    fn both_kinds_of_tick_ask_the_queued_files() {
        let dir = scratch("queued");
        let live = Live::offline(Vec::new());
        for (name, shared) in [("a.bin", false), ("b.bin", true)] {
            let path = dir.join(name).to_string_lossy().into_owned();
            let sizes = SizeCache::new();
            let now = diskwatch_core::clock::now_ms();
            // Missing at first, written, then due.
            assert_eq!(sizes.facts(&path, 0), FileFacts::default());
            std::fs::write(&path, [0u8; 3]).unwrap();
            assert_eq!(sizes.facts(&path, now), FileFacts::default());
            if shared {
                let wd = Mutex::new(primed());
                watch_tick_shared(&live, &wd, &NoLabel, &sizes, &|_, _| None);
            } else {
                watch_tick(&live, &mut primed(), &NoLabel, &sizes);
            }
            sizes.wait_for_answers();
            let f = sizes.facts(&path, now);
            assert!(f.changed_ms.is_some(), "shared {shared}: {f:?}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn failed_wait_is_remembered_and_not_repeated() {
        use std::cell::Cell;
        let failed = AtomicBool::new(false);
        let calls = Cell::new(0u32);
        let never = || {
            calls.set(calls.get() + 1);
            false
        };
        wait_ready(
            never,
            Duration::from_millis(30),
            Duration::from_millis(5),
            &failed,
        );
        assert!(failed.load(Ordering::Relaxed));
        let first = calls.get();
        assert!(first > 1, "first wait polls repeatedly");
        // Later calls check exactly once instead of blocking again.
        wait_ready(
            never,
            Duration::from_secs(60),
            Duration::from_millis(5),
            &failed,
        );
        assert_eq!(calls.get(), first + 1);
        // When data finally arrives the failure state is cleared.
        wait_ready(
            || true,
            Duration::from_secs(60),
            Duration::from_millis(5),
            &failed,
        );
        assert!(!failed.load(Ordering::Relaxed));
    }

    #[test]
    fn a_wait_without_time_looks_exactly_once() {
        // Repeated because the clock may or may not tick between two readings.
        for _ in 0..1000 {
            let calls = std::cell::Cell::new(0u32);
            let ready = || {
                calls.set(calls.get() + 1);
                false
            };
            let failed = AtomicBool::new(false);
            wait_ready(ready, Duration::ZERO, Duration::ZERO, &failed);
            assert_eq!(calls.get(), 1);
            assert!(failed.load(Ordering::Relaxed));
        }
    }

    #[test]
    fn cache_stays_bounded() {
        let c = SizeCache::new();
        for i in 0..(SIZE_CACHE_MAX * 2 + 5) {
            let _ = c.get(&format!(r"Z:\no\such\{i}.bin"));
        }
        assert!(c.sizes.borrow().len() <= SIZE_CACHE_MAX);
    }

    #[test]
    fn volume_samples_replace_keep_or_clear_the_last_result() {
        let mut st = State::default();
        let sample = |l: &str| VolumeSample::new(l.to_string());
        // the first collection of a rate counter is empty: nothing to keep yet, still healthy
        assert!(store_volume_samples::<()>(&mut st, Ok(vec![]), true));
        assert!(st.vol_latest.is_empty());
        assert!(store_volume_samples::<()>(
            &mut st,
            Ok(vec![sample("C:")]),
            false
        ));
        assert_eq!(st.vol_latest.len(), 1);
        // an empty warm-up result (a re-created sampler) does not wipe the last good one
        assert!(store_volume_samples::<()>(&mut st, Ok(vec![]), true));
        assert_eq!(st.vol_latest.len(), 1);
        // a new non-empty result replaces it
        assert!(store_volume_samples::<()>(
            &mut st,
            Ok(vec![sample("D:"), sample("E:")]),
            false
        ));
        assert_eq!(st.vol_latest.len(), 2);
        // an empty result after warm-up means the volumes are gone: clear, sampler stays
        assert!(store_volume_samples::<()>(&mut st, Ok(vec![]), false));
        assert!(st.vol_latest.is_empty());
        // an error clears it and asks for a new sampler
        st.vol_latest = vec![sample("C:")];
        assert!(!store_volume_samples(&mut st, Err("boom"), false));
        assert!(st.vol_latest.is_empty());
    }
}
