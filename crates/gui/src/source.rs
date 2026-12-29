//! Data source of the GUI: PDH sampling thread (per-disk graphs and Storage table, no admin),
//! the ETW collector (process and file tables, admin) or a synthetic demo.

use crate::clock::now_ms;
use crate::cumulative::{DiskTotals, TotalRows};
use crate::level::{disk_notice, DiskNotice, Level, LevelStatus};
use diskwatch::export::{self, ExportFormat};
use diskwatch::live::{HelperPlan, Link, Live, LiveOptions};
use diskwatch::reconcile::next_sample_at;
use diskwatch_core::activity::{active_files, active_processes};
pub use diskwatch_core::activity::{ActiveKeys, ACTIVE_SECS};
use diskwatch_core::aggregate::{FileRow, ProcessRow};
use diskwatch_core::cache::DiskReadHistory;
use diskwatch_core::delta::SETTLE_SECS;
use diskwatch_core::profile::Profile;
use diskwatch_core::reconcile::DiskTraffic;
use diskwatch_core::watch::{
    Alert, ChangeMemo, FileFacts, FileStat, FileTimes, ProcessLabeler, WatchConfig, Watchdog,
};
use diskwatch_core::{Aggregator, Config, Filter, IoEvent, IoKind, KindTally, SortBy, VolumeNotes};
use diskwatch_etw::services::ServiceLabeler;
use diskwatch_etw::session::Error as EtwError;
use diskwatch_etw::session::{DiskStatus, DiskUnavailable};
use diskwatch_etw::volumes::is_fixed_drive;
use diskwatch_pdh::Sampler;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock, RwLockReadGuard};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime};

/// Seconds of history kept in the aggregator, and the graph's default time range.
pub const HISTORY_SECS: usize = 120;
/// Seconds of per-disk rates kept for the graphs alone: the longest time range (D73). Numbers
/// only; no process or file name is kept longer because of it.
pub const GRAPH_SECS: usize = 300;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EtwState {
    Running,
    NeedsAdmin,
    Failed(String),
    /// Not elevated, and the data comes (or came) from the elevated helper (D75).
    Helper(Link),
    Demo,
}

/// One disk as shown in the Storage table and the graphs.
#[derive(Clone, Debug)]
pub struct DiskInfo {
    pub disk: u32,
    pub label: String,
    pub read_bps: f64,
    pub write_bps: f64,
    pub queue: f64,
    pub latency_ms: f64,
    /// Busy time in percent (Resource Monitor's "Active Time").
    pub active_percent: Option<f64>,
    /// Free and total bytes of the disk's volumes; `None` when not readable.
    pub space: Option<(u64, u64)>,
    /// `(read, write)` bytes per second, oldest first, at most `HISTORY_SECS` of them.
    pub history: Vec<(f64, f64)>,
    /// The seconds before `history`, oldest first, up to `GRAPH_SECS` with it: only the graph's
    /// longer time ranges look here (reports, exports and the bridge do not).
    pub older: Vec<(f64, f64)>,
    /// The drive letters on this disk with their own rates (`crate::volumes`).
    pub volumes: Vec<crate::volumes::VolumeInfo>,
    /// File-level against physical bytes over the averaging window (D67); `None` when ETW is not
    /// running or there is nothing to compare yet. The panel hides its line then.
    pub gap: Option<diskwatch_core::reconcile::DiskGap>,
}

/// Process and file rows of one disk (unfiltered; the UI filters and sorts).
#[derive(Clone, Default)]
pub struct DiskTables {
    pub procs: Vec<ProcessRow>,
    pub files: Vec<FileRow>,
    /// The rows "Active only" shows (`core::activity`): those with I/O in the last
    /// `ACTIVE_SECS` seconds, picked from every row of the window before the cut to
    /// `TABLE_ROWS`.
    pub active_procs: Vec<ProcessRow>,
    pub active_files: Vec<FileRow>,
    /// "Cumulative since start" totals; `None` unless the user switched it on for this disk.
    pub totals: Option<Arc<TotalRows>>,
    /// The same rows of each volume of this disk, when it has more than one (D100): C: and D: on
    /// one physical disk. The nested tables have no totals and no volumes of their own.
    pub volumes: Vec<(Arc<str>, Arc<DiskTables>)>,
}

pub struct Snapshot {
    pub disks: Vec<DiskInfo>,
    pub tables: HashMap<u32, DiskTables>,
    pub etw: EtwState,
    /// ETW counters for the status line: (lost by ETW or unknown, dropped, unnamed, unmapped).
    pub stats: Option<(Option<u64>, u64, u64, u64)>,
    /// Collector quality counters (0 in demo or without ETW).
    pub lost_events: u64,
    pub unnamed_events: u64,
    pub unmapped_events: u64,
    /// Named I/O that cannot be put on a physical disk, by kind (D70); empty in demo or without
    /// ETW. Part of no disk's numbers.
    pub not_attributable: KindTally,
    /// Why events have no file name (D80); `None` in demo, without ETW or through the helper.
    pub name_diag: Option<diskwatch_etw::session::NameDiag>,
    /// The processes behind the unnamed events (D89); empty wherever `name_diag` is `None`.
    pub unnamed_processes: Vec<diskwatch_etw::decode::UnnamedProcess>,
    /// Operations of the helper that arrived too late (`HelperState::late`); 0 without one.
    pub helper_late: u64,
    /// Active watchdog alerts (all of them; the UI decides whether to show them).
    pub alerts: Vec<Alert>,
    /// Alerts raised since the previous snapshot (for the one-time notification).
    pub new_alerts: Vec<Alert>,
}

/// What `snapshot` needs from the watchdog; `Watchdog` implements it and tests use a fake.
pub trait AlertEngine {
    fn observe(
        &mut self,
        now_ms: u64,
        agg: &Aggregator,
        labeler: &dyn ProcessLabeler,
        file_size: &dyn Fn(&str) -> Option<u64>,
    );
    /// `observe` plus the physical read bytes of a disk over the last N seconds (D49), which
    /// only feeds the alerts' cache flag. Fakes without a use for it keep this default.
    fn observe_with_disk_reads(
        &mut self,
        now_ms: u64,
        agg: &Aggregator,
        labeler: &dyn ProcessLabeler,
        file_size: &dyn Fn(&str) -> Option<u64>,
        _disk_reads: &dyn Fn(u32, u64) -> Option<u64>,
    ) {
        self.observe(now_ms, agg, labeler, file_size);
    }
    /// `observe_with_disk_reads` with the time a file changed next to its size (D97). Fakes
    /// without a use for it keep this default.
    fn observe_files(
        &mut self,
        now_ms: u64,
        agg: &Aggregator,
        labeler: &dyn ProcessLabeler,
        file_facts: &dyn Fn(&str) -> FileFacts,
        disk_reads: &dyn Fn(u32, u64) -> Option<u64>,
    ) {
        let size = |p: &str| file_facts(p).len;
        self.observe_with_disk_reads(now_ms, agg, labeler, &size, disk_reads);
    }
    /// The rows start over at `now_ms` (fakes may leave it a no-op).
    fn source_restarted(&mut self, _now_ms: u64) {}
    fn alerts(&self) -> Vec<Alert>;
    /// The alerts that cleared (fakes may leave it empty).
    fn ended_alerts(&self) -> Vec<Alert> {
        Vec::new()
    }
    fn take_new(&mut self) -> Vec<Alert>;
    fn dismiss(&mut self, key: &str, now_ms: u64);
    /// Undo `dismiss` (fakes may leave it a no-op).
    fn undismiss(&mut self, _key: &str) {}
    /// How long a dismissed alert stays hidden, in seconds.
    fn snooze_secs(&self) -> u64 {
        WatchConfig::default().snooze_secs
    }
    fn ignore_process(&mut self, image: &str);
    /// Undo `ignore_process` (fakes may leave it a no-op).
    fn unignore_process(&mut self, _image: &str) {}
    /// The ignored image names, sorted.
    fn ignored_processes(&self) -> Vec<String> {
        Vec::new()
    }
    /// Read each second this much later, see `Watchdog::set_settle_secs` (fakes may leave it
    /// a no-op).
    fn set_settle_secs(&mut self, _secs: u64) {}
    /// Swap the thresholds at run time (fakes may leave it a no-op).
    fn set_config(&mut self, _cfg: WatchConfig) {}
}

impl AlertEngine for Watchdog {
    fn set_settle_secs(&mut self, secs: u64) {
        Watchdog::set_settle_secs(self, secs);
    }
    fn source_restarted(&mut self, now_ms: u64) {
        Watchdog::source_restarted(self, now_ms);
    }
    fn set_config(&mut self, cfg: WatchConfig) {
        Watchdog::set_config(self, cfg);
    }
    fn observe(
        &mut self,
        now_ms: u64,
        agg: &Aggregator,
        labeler: &dyn ProcessLabeler,
        file_size: &dyn Fn(&str) -> Option<u64>,
    ) {
        Watchdog::observe(self, now_ms, agg, labeler, file_size);
    }
    fn observe_with_disk_reads(
        &mut self,
        now_ms: u64,
        agg: &Aggregator,
        labeler: &dyn ProcessLabeler,
        file_size: &dyn Fn(&str) -> Option<u64>,
        disk_reads: &dyn Fn(u32, u64) -> Option<u64>,
    ) {
        Watchdog::observe_with_disk_reads(self, now_ms, agg, labeler, file_size, disk_reads);
    }
    fn observe_files(
        &mut self,
        now_ms: u64,
        agg: &Aggregator,
        labeler: &dyn ProcessLabeler,
        file_facts: &dyn Fn(&str) -> FileFacts,
        disk_reads: &dyn Fn(u32, u64) -> Option<u64>,
    ) {
        Watchdog::observe_files(self, now_ms, agg, labeler, file_facts, disk_reads);
    }
    fn alerts(&self) -> Vec<Alert> {
        Watchdog::alerts(self)
    }
    fn ended_alerts(&self) -> Vec<Alert> {
        Watchdog::ended_alerts(self)
    }
    fn take_new(&mut self) -> Vec<Alert> {
        Watchdog::take_new(self)
    }
    fn dismiss(&mut self, key: &str, now_ms: u64) {
        Watchdog::dismiss(self, key, now_ms);
    }
    fn undismiss(&mut self, key: &str) {
        Watchdog::undismiss(self, key);
    }
    fn snooze_secs(&self) -> u64 {
        self.config().snooze_secs
    }
    fn ignore_process(&mut self, image: &str) {
        Watchdog::ignore_process(self, image);
    }
    fn unignore_process(&mut self, image: &str) {
        Watchdog::unignore_process(self, image);
    }
    fn ignored_processes(&self) -> Vec<String> {
        Watchdog::ignored_processes(self)
    }
}

/// One watchdog tick with an injected clock: feed the aggregator, return `(active, new)`.
/// The app itself uses `tick_watchdog_with_reads`; this form (no PDH data) is for the tests.
#[cfg(test)]
pub fn tick_watchdog<E: AlertEngine + ?Sized>(
    engine: &mut E,
    now_ms: u64,
    agg: &Aggregator,
    labeler: &dyn ProcessLabeler,
    file_size: &dyn Fn(&str) -> Option<u64>,
) -> (Vec<Alert>, Vec<Alert>) {
    engine.observe(now_ms, agg, labeler, file_size);
    (engine.alerts(), engine.take_new())
}

/// `tick_watchdog` with the disk's physical read bytes (D49).
pub fn tick_watchdog_with_reads<E: AlertEngine + ?Sized>(
    engine: &mut E,
    now_ms: u64,
    agg: &Aggregator,
    labeler: &dyn ProcessLabeler,
    file_facts: &dyn Fn(&str) -> FileFacts,
    disk_reads: &dyn Fn(u32, u64) -> Option<u64>,
) -> (Vec<Alert>, Vec<Alert>) {
    engine.observe_files(now_ms, agg, labeler, file_facts, disk_reads);
    (engine.alerts(), engine.take_new())
}

/// Most entries the file-size cache keeps.
pub const SIZE_CACHE_MAX: usize = 1000;
/// How long a cached size (or a cached "unknown") is trusted.
pub const SIZE_CACHE_TTL_MS: u64 = 10 * 60 * 1000;

/// `C:\...`: a letter, a colon and a backslash. UNC (`\\server\share`), `\\?\` and relative
/// paths are not local drive paths: asking Windows about them could block on the network.
pub fn is_local_drive_path(p: &str) -> bool {
    matches!(p.as_bytes(), [d, b':', b'\\', ..] if d.is_ascii_alphabetic())
}

/// How long a file's change time is trusted before it is asked again (D97).
pub const CHANGED_TTL_MS: u64 = 30_000;

#[derive(Clone, Copy)]
struct CachedFile {
    /// When the size was taken, in ms.
    at: u64,
    size: Option<u64>,
    /// When the change time was last asked for (or queued).
    changed_at: u64,
    change: ChangeMemo,
}

/// Bounded, expiring cache of file sizes for the watchdog. `None` (unknown) is cached too, so a
/// vanished file is not asked about every second. Each entry also holds when the file changed,
/// refreshed on its own, shorter clock (D97). Time is passed in.
#[derive(Default)]
pub struct FileSizeCache {
    map: HashMap<String, CachedFile>,
}

impl FileSizeCache {
    #[cfg(test)]
    fn len(&self) -> usize {
        self.map.len()
    }

    /// Cached answer for `path` while fresh: `Some(size)` is a known answer (the inner `None`
    /// means "unknown", cached too). `None` means not cached or expired. Never touches the disk.
    pub fn peek(&self, path: &str, now_ms: u64) -> Option<Option<u64>> {
        let f = self.map.get(path)?;
        (now_ms.saturating_sub(f.at) < SIZE_CACHE_TTL_MS).then_some(f.size)
    }

    /// The last known change time of `path`, however old the entry is.
    fn changed(&self, path: &str) -> Option<u64> {
        self.map.get(path)?.change.changed_ms()
    }

    /// True when the change time of a cached `path` should be asked again.
    fn changed_due(&self, path: &str, now_ms: u64) -> bool {
        self.map
            .get(path)
            .is_some_and(|f| now_ms.saturating_sub(f.changed_at) >= CHANGED_TTL_MS)
    }

    /// The question was queued: not due again for another `CHANGED_TTL_MS`.
    fn mark_asked(&mut self, path: &str, now_ms: u64) {
        if let Some(f) = self.map.get_mut(path) {
            f.changed_at = now_ms;
        }
    }

    /// Store the answer about the change time of a cached `path`; the size is untouched.
    fn set_changed(&mut self, path: &str, now_ms: u64, look: Option<FileTimes>) {
        if let Some(f) = self.map.get_mut(path) {
            f.changed_at = now_ms;
            f.change.note(look);
        }
    }

    /// Remember `size` for `path` (bounded: expired entries go first, then the oldest).
    pub fn insert(&mut self, path: &str, now_ms: u64, size: Option<u64>) {
        if self.map.len() >= SIZE_CACHE_MAX && !self.map.contains_key(path) {
            self.map
                .retain(|_, f| now_ms.saturating_sub(f.at) < SIZE_CACHE_TTL_MS);
            if self.map.len() >= SIZE_CACHE_MAX {
                // still full: drop the oldest entry (ties broken by path, deterministic)
                let oldest = self
                    .map
                    .iter()
                    .min_by(|a, b| a.1.at.cmp(&b.1.at).then_with(|| a.0.cmp(b.0)))
                    .map(|(k, _)| k.clone());
                if let Some(k) = oldest {
                    self.map.remove(&k);
                }
            }
        }
        let change = self.map.get(path).map(|f| f.change).unwrap_or_default();
        self.map.insert(
            path.to_string(),
            CachedFile {
                at: now_ms,
                size,
                changed_at: now_ms,
                change,
            },
        );
    }
}

/// Most paths waiting for the size worker.
pub const SIZE_PENDING_MAX: usize = 256;

/// What the watchdog's `file_size` closure reads on the UI thread: a cache and a queue of
/// misses. It never touches the disk; a worker thread (`resolve_pending`) answers the queue.
#[derive(Default)]
pub struct SizeBook {
    cache: FileSizeCache,
    pending: VecDeque<String>,
    /// Paths whose size is still fresh but whose change time is due (D97).
    pending_changed: VecDeque<String>,
}

impl SizeBook {
    /// The size part of `facts`.
    #[cfg(test)]
    pub fn lookup(&mut self, path: &str, now_ms: u64) -> Option<u64> {
        self.facts(path, now_ms).len
    }

    /// Non-blocking lookup. Non-local paths answer nothing and are ignored; a miss answers an
    /// unknown size now and queues the path (bounded, no duplicates) for the worker. A change
    /// time that is due is queued once while the old one is still served.
    pub fn facts(&mut self, path: &str, now_ms: u64) -> FileFacts {
        if !is_local_drive_path(path) {
            return FileFacts::default();
        }
        let changed_ms = self.cache.changed(path);
        if let Some(len) = self.cache.peek(path, now_ms) {
            if self.cache.changed_due(path, now_ms) && self.pending_changed.len() < SIZE_PENDING_MAX
            {
                self.pending_changed.push_back(path.to_string());
                self.cache.mark_asked(path, now_ms);
            }
            return FileFacts { len, changed_ms };
        }
        if self.pending.len() < SIZE_PENDING_MAX && !self.pending.iter().any(|p| p == path) {
            self.pending.push_back(path.to_string());
        }
        FileFacts {
            len: None,
            changed_ms,
        }
    }

    /// Take the whole queue.
    fn take_pending(&mut self) -> Vec<String> {
        self.pending.drain(..).collect()
    }

    /// Take the whole queue of change times.
    fn take_pending_changed(&mut self) -> Vec<String> {
        self.pending_changed.drain(..).collect()
    }
}

/// Answer the queued paths. The blocking calls (`fixed`, `stat`) run with NO lock held; only the
/// short cache insert takes the lock. Paths on drives that are not fixed local disks (network,
/// removable, optical, RAM) are never asked about and are cached as unknown.
pub fn resolve_pending(
    book: &Mutex<SizeBook>,
    now_ms: u64,
    fixed: &dyn Fn(&str) -> bool,
    stat: &dyn Fn(&str) -> FileStat,
) {
    let (paths, due) = match book.lock() {
        Ok(mut b) => (b.take_pending(), b.take_pending_changed()),
        Err(_) => return,
    };
    let ask = |p: &str| {
        if fixed(p) {
            stat(p)
        } else {
            FileStat::default()
        }
    };
    for p in paths {
        let look = ask(&p);
        if let Ok(mut b) = book.lock() {
            b.cache.insert(&p, now_ms, look.len);
            b.cache.set_changed(&p, now_ms, look.times);
        }
    }
    for p in due {
        let look = ask(&p);
        if let Ok(mut b) = book.lock() {
            b.cache.set_changed(&p, now_ms, look.times);
        }
    }
}

/// Worker: resolve queued sizes every 200 ms, off the UI thread and outside every lock.
fn size_loop(book: Arc<Mutex<SizeBook>>, stop: Arc<AtomicBool>) {
    while !stop.load(Ordering::Relaxed) {
        resolve_pending(&book, now_ms(), &is_fixed_drive, &fs_stat);
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// The size of what is at `path`, and for a file when it changed.
fn fs_stat(path: &str) -> FileStat {
    let Ok(m) = std::fs::metadata(path) else {
        return FileStat::default();
    };
    FileStat {
        len: Some(m.len()),
        times: m.is_file().then(|| FileTimes {
            modified: m.modified().ok(),
            created: m.created().ok(),
            sys_now: SystemTime::now(),
            now_ms: now_ms(),
        }),
    }
}

/// Watchdog thresholds of the demo: an alert appears within two minutes.
pub fn demo_watch_config() -> WatchConfig {
    WatchConfig {
        window_secs: 60,
        sustained_warn_bps: 1024.0 * 1024.0,
        repeat_read_bytes: 32 * 1024 * 1024,
        ..WatchConfig::default()
    }
}

/// The watchdog thresholds to apply for `profile`, or `None` when they must stay as they are:
/// the demo keeps its short, sensitive `demo_watch_config` whatever the profile.
pub fn profile_watch_config(demo: bool, profile: Profile) -> Option<WatchConfig> {
    (!demo).then(|| profile.watch_config())
}

/// The demo has no service control manager: it only knows the one demo service host.
pub struct DemoLabeler;

impl ProcessLabeler for DemoLabeler {
    fn label(&self, pid: u32, _image: &str) -> Option<String> {
        (pid == DEMO_SVCHOST_PID).then(|| "camsvc".to_string())
    }
}

const DEMO_SVCHOST_PID: u32 = 4360;

#[derive(Default)]
pub(crate) struct PdhShared {
    latest: Vec<diskwatch_pdh::DiskSample>,
    hist: BTreeMap<u32, VecDeque<(f64, f64)>>,
    space: BTreeMap<u32, Option<(u64, u64)>>,
    /// Drive letters per disk, for the space thread.
    volumes: BTreeMap<u32, Vec<String>>,
    /// Latest `LogicalDisk` samples (one per drive letter); empty when the counters are missing.
    vol_latest: Vec<diskwatch_pdh::VolumeSample>,
    /// Graph ring per drive letter (`C:`), like `hist` per disk.
    vol_hist: BTreeMap<String, VecDeque<(f64, f64)>>,
    /// Free and total bytes per drive letter (`C:`), from the space thread.
    vol_space: BTreeMap<String, Option<(u64, u64)>>,
    /// Kind and span per drive letter (D70), from the volume map; refreshed by the space thread.
    vol_notes: VolumeNotes,
    error: Option<String>,
    /// Traffic of all disks, to notice a silent disk level (D112).
    traffic: DiskTraffic,
    /// Samples in a row that did not have a disk or a drive letter seen before.
    disk_missing: BTreeMap<u32, u8>,
    vol_missing: BTreeMap<String, u8>,
    /// Disk numbers and drive letters that stopped meaning what they did (forgotten, or another
    /// disk took the number) since the totals last looked: those kept for them start again.
    stale_disks: BTreeSet<u32>,
    stale_letters: BTreeSet<String>,
}

/// A disk or drive letter is forgotten after this many samples in a row without it: one omitted
/// sample must not lose a graph.
const FORGET_AFTER: u8 = 5;

/// Count in `missing` the `known` keys that are not `present`; returns those gone for good.
fn gone<K: Ord + Clone>(
    missing: &mut BTreeMap<K, u8>,
    known: impl Iterator<Item = K>,
    present: &BTreeSet<K>,
) -> Vec<K> {
    let mut out = Vec::new();
    missing.retain(|k, _| !present.contains(k));
    for k in known.filter(|k| !present.contains(k)) {
        let n = missing.entry(k.clone()).or_default();
        *n = n.saturating_add(1);
        if *n >= FORGET_AFTER {
            missing.remove(&k);
            out.push(k);
        }
    }
    out
}

impl PdhShared {
    /// Take one non-empty sample of the disks, read at `now_ms`.
    fn apply_sample(&mut self, now_ms: u64, rows: Vec<diskwatch_pdh::DiskSample>) {
        self.traffic.push(
            now_ms,
            rows.iter()
                .map(|r| (r.read_bytes_per_sec, r.write_bytes_per_sec)),
        );
        for r in &rows {
            push_history(
                self.hist.entry(r.disk).or_default(),
                (r.read_bytes_per_sec, r.write_bytes_per_sec),
            );
            let old = self.volumes.insert(r.disk, r.volumes.clone());
            // no letter in common: a swap faster than the samples that forget a disk
            if old.is_some_and(|old| {
                !old.is_empty()
                    && !r.volumes.is_empty()
                    && !old
                        .iter()
                        .any(|a| r.volumes.iter().any(|b| a.eq_ignore_ascii_case(b)))
            }) {
                self.stale_disks.insert(r.disk);
            }
        }
        let present: BTreeSet<u32> = rows.iter().map(|r| r.disk).collect();
        for disk in gone(&mut self.disk_missing, self.hist.keys().copied(), &present) {
            self.hist.remove(&disk);
            self.volumes.remove(&disk);
            self.stale_disks.insert(disk);
        }
        // by the history: the space thread may write a disk that was forgotten meanwhile
        self.space.retain(|d, _| self.hist.contains_key(d));
        self.latest = rows;
        self.error = None;
    }
}

/// The aggregator config of the live source: it keeps the same seconds the PDH history does.
fn live_config() -> Config {
    Config {
        history_secs: HISTORY_SECS as u64,
        ..Config::default()
    }
}

/// Rows per disk and kind in the history export (D68).
const EXPORT_TOP: usize = 200;

/// What "Export history..." asks of the export code: all disks, the whole kept history, the
/// largest rows by bytes, no filter, and the paths only when the user switched them on.
fn history_export_options(now_ms: u64, include_paths: bool) -> export::ExportOptions {
    export::ExportOptions {
        now_ms,
        secs: HISTORY_SECS as u64,
        top: EXPORT_TOP,
        by: SortBy::Bytes,
        filter: Filter::default(),
        disk: None,
        volume: None,
        include_paths,
        summary: false,
        // filled in from the collector by `Live::export`; the demo loses nothing
        lost_events: 0,
    }
}

/// What the live source collects beyond the default (D67). Everything is off by default.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SourceOptions {
    /// Also trace the disk events (D112) so the physical bytes are measured, not sampled.
    pub disk_io: bool,
    /// Keep what reaches the physical disk (D100): the default level of the GUI.
    pub physical_level: bool,
    /// `--connect-collector` (D75): never trace in this process, the data is to come from the
    /// elevated helper.
    pub helper_only: bool,
}

/// The level a source starts at: the one its options ask for, when it has a collector of its own
/// that could start the disk trace.
/// `disk` is where the collector's disk events stand; `None` without a collector.
fn level_at_start(disk: Option<DiskStatus>, options: SourceOptions) -> LevelState {
    let (active, unavailable) = disk.map_or((Level::File, None), |disk| {
        started_at(options.physical_level, disk)
    });
    LevelState {
        wanted: if options.physical_level {
            Level::Disk
        } else {
            Level::File
        },
        active,
        unavailable,
        ..LevelState::default()
    }
}

/// The level of a collector that was asked for the disk level (`want_disk`) and whose disk trace
/// stands at `disk`, and why it is not the one asked for.
fn started_at(want_disk: bool, disk: DiskStatus) -> (Level, Option<DiskUnavailable>) {
    match disk {
        _ if !want_disk => (Level::File, None),
        DiskStatus::Unavailable(why) => (Level::File, Some(why)),
        _ => (Level::Disk, None),
    }
}

/// Whether the collector that started for the level `want` replaces the running one, which
/// counts at `running`. One without the disk trace it was started for does not: `Some(true)` says
/// to try again for what is wanted meanwhile, `Some(false)` to leave things as they are.
fn refused(state: &mut LevelState, want: Level, running: Level, disk: DiskStatus) -> Option<bool> {
    let (_, why) = started_at(want == Level::Disk, disk);
    let why = why?;
    if state.wanted == want {
        state.failed = true;
        state.unavailable = Some(why);
    } else if state.wanted != running {
        return Some(true);
    }
    // the running collector is what stays
    state.restarting = false;
    Some(false)
}

/// Start a collector for the level that is wanted and swap it in; repeat while the wish changed
/// meanwhile. The old collector is stopped after the swap, outside the lock. A failed start keeps
/// the old one and says so.
fn restart_for_level(
    mode: &RwLock<Mode>,
    state: &Mutex<LevelState>,
    totals: &Mutex<BTreeMap<u32, DiskTotals>>,
    restarted: &AtomicU64,
    options: SourceOptions,
) {
    loop {
        let want = state.lock().map_or(Level::File, |s| s.wanted);
        let started = Live::start_with(
            live_config(),
            LiveOptions {
                disk_io: options.disk_io,
                physical_level: want == Level::Disk,
            },
        );
        match started {
            Ok(live) => {
                // No disk trace for the disk level: the running collector stays (the new one
                // is dropped, which stops its sessions), and the reason is shown.
                let running = match &*mode
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                {
                    Mode::Real(l) if l.as_ref().as_ref().is_ok_and(Live::has_physical) => {
                        Level::Disk
                    }
                    _ => Level::File,
                };
                let disk = live.disk_status();
                let again = state
                    .lock()
                    .ok()
                    .and_then(|mut s| refused(&mut s, want, running, disk));
                match again {
                    Some(true) => continue,
                    Some(false) => return,
                    None => {}
                }
                // Before the swap: a tick must not read the new rows as old ones.
                restarted.store(now_ms(), Ordering::Relaxed);
                let old = {
                    let mut g = mode
                        .write()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    std::mem::replace(&mut *g, Mode::Real(Box::new(Ok(live))))
                };
                drop(old);
                if let Ok(mut t) = totals.lock() {
                    t.values_mut().for_each(DiskTotals::reset);
                }
            }
            Err(e) => {
                diskwatch_core::error_log::log_error("gui-etw", &format!("level: {e}"));
                if let Ok(mut s) = state.lock() {
                    s.restarting = false;
                    s.failed = true;
                }
                return;
            }
        }
        if let Ok(mut s) = state.lock() {
            if s.wanted == want {
                s.restarting = false;
                return;
            }
        }
    }
}

/// This process's own collector, or why there is none. With `helper_only` nothing is started.
fn local_collector<T>(
    options: SourceOptions,
    start: impl FnOnce(LiveOptions) -> Result<T, EtwError>,
) -> Result<T, EtwState> {
    if options.helper_only {
        return Err(EtwState::NeedsAdmin);
    }
    match start(LiveOptions {
        disk_io: options.disk_io,
        physical_level: options.physical_level,
    }) {
        Ok(l) => Ok(l),
        Err(EtwError::NotElevated) => Err(EtwState::NeedsAdmin),
        Err(e) => {
            diskwatch_core::error_log::log_error("gui-etw", &e.to_string());
            Err(EtwState::Failed(e.to_string()))
        }
    }
}

enum Mode {
    Real(Box<Result<Live, EtwState>>),
    Demo(Box<Mutex<Demo>>),
}

/// The level choice and what became of it (D100).
#[derive(Debug, Default)]
struct LevelState {
    wanted: Level,
    active: Level,
    restarting: bool,
    failed: bool,
    /// Why the disk trace could not be started, until the level is chosen again.
    unavailable: Option<DiskUnavailable>,
}

pub struct Source {
    pdh: Arc<Mutex<PdhShared>>,
    /// Physical read bytes per disk from the PDH thread (D49). Own lock, never held together
    /// with another: the watchdog reads it while the aggregator is locked.
    reads: Arc<Mutex<DiskReadHistory>>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    /// Replaced when the level changes (D100): a new collector for the new level.
    mode: Arc<RwLock<Mode>>,
    options: SourceOptions,
    level: Arc<Mutex<LevelState>>,
    /// Tests: where the demo's disk trace stands, and whether it was started with `--disk-io`.
    #[cfg(test)]
    demo_disk: Mutex<(DiskStatus, bool)>,
    /// The connection to the elevated helper (D75), once the user asked for it. Only ever set
    /// when this process has no collector of its own. Shared, so no reader holds the lock while
    /// it looks at the data.
    helper: Mutex<Option<Arc<Live>>>,
    watch: Mutex<Box<dyn AlertEngine + Send>>,
    /// When a new collector took over the rows, not yet told to the watchdog; 0 otherwise.
    restarted: Arc<AtomicU64>,
    sizes: Arc<Mutex<SizeBook>>,
    labeler: Box<dyn ProcessLabeler + Send + Sync>,
    /// The disks whose totals the user switched on (D73). Empty by default.
    totals: Arc<Mutex<BTreeMap<u32, DiskTotals>>>,
}

impl Source {
    fn mode(&self) -> RwLockReadGuard<'_, Mode> {
        self.mode
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// What the tables count and how the choice stands (D100).
    pub fn level_status(&self) -> LevelStatus {
        let st = self
            .level
            .lock()
            .map_or((Level::default(), false, false, Level::default()), |s| {
                (s.wanted, s.restarting, s.failed, s.active)
            });
        let (wanted, restarting, failed, shown) = st;
        let (active, available) = match &*self.mode() {
            Mode::Demo(_) => (shown, true),
            Mode::Real(live) => match live.as_ref() {
                Ok(l) => (
                    if l.has_physical() {
                        Level::Disk
                    } else {
                        Level::File
                    },
                    true,
                ),
                Err(_) => (Level::File, false),
            },
        };
        LevelStatus {
            wanted,
            active,
            restarting,
            failed,
            available,
        }
    }

    /// What to say above the tables about the disk level (D112).
    pub fn disk_notice(&self) -> Option<DiskNotice> {
        let unavailable = self.level.lock().ok()?.unavailable;
        // Cheap enough for every frame: no question to ETW.
        let (disk, disk_io) = match &*self.mode() {
            #[cfg(test)]
            Mode::Demo(_) => *self.demo_disk.lock().ok()?,
            #[cfg(not(test))]
            Mode::Demo(_) => (DiskStatus::Off, false),
            Mode::Real(live) => {
                let disk = live.as_ref().as_ref().map(Live::disk_status);
                (disk.unwrap_or(DiskStatus::Off), self.options.disk_io)
            }
        };
        disk_notice(self.level_status(), unavailable, disk, disk_io, |since| {
            self.pdh
                .lock()
                .is_ok_and(|mut p| p.traffic.events_missing(now_ms(), since))
        })
    }

    /// Tests: a demo whose disk trace has been quiet since `since_ms`.
    #[cfg(test)]
    pub(crate) fn set_disk_quiet_since(&self, since_ms: u64) {
        self.set_disk_status(DiskStatus::Running(diskwatch_etw::session::DiskActivity {
            started_ms: since_ms,
            last_event_ms: None,
            events: 0,
        }));
    }

    #[cfg(test)]
    pub(crate) fn set_disk_status(&self, disk: DiskStatus) {
        self.demo_disk.lock().unwrap().0 = disk;
    }

    /// Tests: a demo started with `--disk-io` whose disk trace could not be started.
    #[cfg(test)]
    pub(crate) fn set_disk_io_without_events(&self) {
        let gone = DiskStatus::Unavailable(DiskUnavailable::NoFreeLogger);
        *self.demo_disk.lock().unwrap() = (gone, true);
    }

    /// Tests: one second of counter traffic on one disk, now.
    #[cfg(test)]
    pub(crate) fn add_disk_traffic(&self, bytes_per_sec: f64) {
        let mut p = self.pdh.lock().unwrap();
        p.traffic.push(now_ms(), [(0.0, bytes_per_sec)]);
    }

    /// Tests: a demo whose disk trace could not be started.
    #[cfg(test)]
    pub(crate) fn set_disk_unavailable(&self, why: DiskUnavailable) {
        let mut st = self.level.lock().unwrap();
        st.active = Level::File;
        st.unavailable = Some(why);
    }

    /// Count at this level from now on, for every disk (D100). The demo only remembers it. With
    /// a collector of this process, a different level starts a new trace in the background: the
    /// tables keep the old level until it runs, and the history starts again.
    pub fn set_level(&self, level: Level) {
        let Ok(mut st) = self.level.lock() else {
            return;
        };
        st.wanted = level;
        st.failed = false;
        st.unavailable = None;
        let has_physical = match &*self.mode() {
            Mode::Demo(_) => {
                st.active = level;
                return;
            }
            Mode::Real(live) => match live.as_ref() {
                Ok(l) => l.has_physical(),
                // no trace of this process: nothing to restart
                Err(_) => return,
            },
        };
        if has_physical == (level == Level::Disk) || st.restarting {
            return;
        }
        st.restarting = true;
        drop(st);
        let restarted = Arc::clone(&self.restarted);
        let (mode, state, totals, options) = (
            Arc::clone(&self.mode),
            Arc::clone(&self.level),
            Arc::clone(&self.totals),
            self.options,
        );
        std::thread::spawn(move || restart_for_level(&mode, &state, &totals, &restarted, options));
    }

    #[cfg(test)]
    pub fn new(demo: bool) -> Self {
        Self::with_options(demo, SourceOptions::default())
    }

    /// `new` with options; the default options give exactly the plain source.
    pub fn with_options(demo: bool, options: SourceOptions) -> Self {
        // Tests never start the real collector or its PDH / space / size threads (D58): their
        // results depend on the machine and on real time.
        #[cfg(test)]
        assert!(
            demo,
            "tests must use the demo source (no ETW, PDH or worker threads)"
        );
        if demo {
            return Self::demo(|c| Box::new(Watchdog::new(c)));
        }
        let pdh = Arc::new(Mutex::new(PdhShared::default()));
        let stop = Arc::new(AtomicBool::new(false));
        let mode = Mode::Real(Box::new(local_collector(options, |o| {
            Live::start_with(live_config(), o)
        })));
        let level = Arc::new(Mutex::new(level_at_start(
            match &mode {
                Mode::Real(live) => live.as_ref().as_ref().ok().map(Live::disk_status),
                Mode::Demo(_) => None,
            },
            options,
        )));
        let reads = Arc::new(Mutex::new(DiskReadHistory::new()));
        let (p, s, rd) = (Arc::clone(&pdh), Arc::clone(&stop), Arc::clone(&reads));
        let thread = std::thread::spawn(move || pdh_loop(p, s, rd));
        let (p2, s2) = (Arc::clone(&pdh), Arc::clone(&stop));
        // Detached on purpose: `GetDiskFreeSpaceExW` can block for a long time on a sleeping or
        // failing drive, and neither the UI nor `Drop` may wait for it.
        std::thread::spawn(move || space_loop(p2, s2));
        let sizes = Arc::new(Mutex::new(SizeBook::default()));
        let (b, s3) = (Arc::clone(&sizes), Arc::clone(&stop));
        // Detached too: `fs::metadata` may block on a failing drive; only this thread waits.
        std::thread::spawn(move || size_loop(b, s3));
        Self {
            pdh,
            reads,
            stop,
            thread: Some(thread),
            mode: Arc::new(RwLock::new(mode)),
            options,
            level,
            helper: Mutex::default(),
            #[cfg(test)]
            demo_disk: Mutex::default(),
            watch: Mutex::new(Box::new(Watchdog::new(WatchConfig::default()))),
            restarted: Arc::default(),
            sizes,
            labeler: Box::new(ServiceLabeler::new()),
            totals: Arc::default(),
        }
    }

    /// The demo source: synthetic data, the demo's short watchdog thresholds and the demo
    /// labeler. `make` builds the engine from those thresholds.
    pub(crate) fn demo(make: impl FnOnce(WatchConfig) -> Box<dyn AlertEngine + Send>) -> Self {
        Self::idle(
            Mode::Demo(Box::new(Mutex::new(Demo::new()))),
            make(demo_watch_config()),
            Box::new(DemoLabeler),
        )
    }

    /// A source with no collector threads and nothing collected yet.
    fn idle(
        mode: Mode,
        watch: Box<dyn AlertEngine + Send>,
        labeler: Box<dyn ProcessLabeler + Send + Sync>,
    ) -> Self {
        Self {
            pdh: Arc::new(Mutex::new(PdhShared::default())),
            reads: Arc::new(Mutex::new(DiskReadHistory::new())),
            stop: Arc::new(AtomicBool::new(false)),
            thread: None,
            mode: Arc::new(RwLock::new(mode)),
            options: SourceOptions::default(),
            level: Arc::default(),
            helper: Mutex::default(),
            #[cfg(test)]
            demo_disk: Mutex::default(),
            watch: Mutex::new(watch),
            restarted: Arc::default(),
            sizes: Arc::new(Mutex::new(SizeBook::default())),
            labeler,
            totals: Arc::default(),
        }
    }

    /// A source that never collects anything and reports `state` (UI checks only): the states
    /// without Administrator rights or with a failed ETW start, with `disks` known from PDH.
    #[cfg(test)]
    pub(crate) fn fixed_state(state: EtwState, disks: Vec<diskwatch_pdh::DiskSample>) -> Self {
        Self::fixed_state_with(state, disks, |c| Box::new(Watchdog::new(c)))
    }

    /// `fixed_state` with the engine `make` builds from the default thresholds (UI checks only).
    #[cfg(test)]
    pub(crate) fn fixed_state_with(
        state: EtwState,
        disks: Vec<diskwatch_pdh::DiskSample>,
        make: impl FnOnce(WatchConfig) -> Box<dyn AlertEngine + Send>,
    ) -> Self {
        let pdh = PdhShared {
            space: disks
                .iter()
                .map(|d| (d.disk, Some((200_000_000_000, 500_000_000_000))))
                .collect(),
            latest: disks,
            ..PdhShared::default()
        };
        let mut source = Self::idle(
            Mode::Real(Box::new(Err(state))),
            make(WatchConfig::default()),
            Box::new(DemoLabeler),
        );
        source.pdh = Arc::new(Mutex::new(pdh));
        source
    }

    /// Pretend the PDH thread failed with `error` (UI checks only).
    #[cfg(test)]
    pub(crate) fn set_pdh_error(&self, error: &str) {
        self.pdh.lock().unwrap().error = Some(error.to_string());
    }

    /// Everything the UI needs for one frame: all disks and the tables of every disk.
    pub fn snapshot(&self, window: u64) -> Snapshot {
        self.snapshot_at(window, now_ms())
    }

    /// Like `snapshot` but READ-ONLY with respect to the watchdog: it does not tick it, does not
    /// consume the "new alerts" list and queues nothing. For other threads (the bridge) that must
    /// not disturb the UI's own alert state. `new_alerts` is always empty.
    pub fn snapshot_readonly(&self, window: u64) -> Snapshot {
        self.snapshot_inner(window, now_ms(), false)
    }

    /// Replace the watchdog thresholds; the collected history and the active alerts stay.
    pub fn set_watch_config(&self, cfg: WatchConfig) {
        if let Ok(mut wd) = self.watch.lock() {
            wd.set_config(cfg);
        }
    }

    /// Apply a threshold profile to the watchdog (not in demo mode, see `profile_watch_config`).
    pub fn set_profile(&self, profile: Profile) {
        if let Some(cfg) = profile_watch_config(matches!(*self.mode(), Mode::Demo(_)), profile) {
            self.set_watch_config(cfg);
        }
    }

    /// The active alerts right now, without consuming anything.
    pub fn alerts_now(&self) -> Vec<Alert> {
        self.watch.lock().map(|w| w.alerts()).unwrap_or_default()
    }

    /// The alerts that cleared, without consuming anything.
    pub fn ended_alerts(&self) -> Vec<Alert> {
        self.watch
            .lock()
            .map(|w| w.ended_alerts())
            .unwrap_or_default()
    }

    /// The most seconds a window asked now can cover in this process's own trace; `None` for
    /// the demo and without a trace.
    pub fn collected_secs(&self) -> Option<u64> {
        match &*self.mode() {
            Mode::Real(live) => Some(live.as_ref().as_ref().ok()?.window_limit_secs(now_ms())),
            Mode::Demo(_) => None,
        }
    }

    /// Counters about events without a file name (D80), for a trace of this process.
    pub fn name_diag(&self) -> Option<diskwatch_etw::session::NameDiag> {
        match &*self.mode() {
            Mode::Real(live) => live.as_ref().as_ref().ok()?.stats()?.name_diag(),
            Mode::Demo(_) => None,
        }
    }

    /// What the collector is doing, without taking a snapshot.
    pub fn etw_state(&self) -> EtwState {
        match &*self.mode() {
            Mode::Demo(_) => EtwState::Demo,
            Mode::Real(live) => match live.as_ref() {
                Ok(_) => EtwState::Running,
                Err(state) => self
                    .helper_live()
                    .and_then(|l| l.helper())
                    .map_or_else(|| state.clone(), |h| EtwState::Helper(h.link)),
            },
        }
    }

    fn helper_live(&self) -> Option<Arc<Live>> {
        self.helper.lock().ok().and_then(|h| h.clone())
    }

    /// Get the data from an elevated helper (D75): this raises its prompt. `Ok(false)` when
    /// there is nothing to do: this process traces itself, it is the demo, or a helper is
    /// already starting or running. After a loss a new helper starts a new history.
    pub fn connect_helper(&self, plan: HelperPlan) -> std::io::Result<bool> {
        if !matches!(&*self.mode(), Mode::Real(live) if live.is_err()) {
            return Ok(false);
        }
        let Ok(mut slot) = self.helper.lock() else {
            return Ok(false);
        };
        let busy = slot
            .as_ref()
            .and_then(|l| l.helper())
            .is_some_and(|h| !matches!(h.link, Link::Lost(_)));
        if busy {
            return Ok(false);
        }
        let live = Live::connect(live_config(), plan, Box::new(|_| {}))?;
        *slot = Some(Arc::new(live));
        // The helper's rows arrive after their second is over, and the watchdog reads each
        // second only once. This process has no data of its own, so the delay stays.
        if let Ok(mut wd) = self.watch.lock() {
            wd.set_settle_secs(SETTLE_SECS);
            wd.source_restarted(now_ms());
        }
        if let Ok(mut totals) = self.totals.lock() {
            totals.values_mut().for_each(DiskTotals::reset);
        }
        Ok(true)
    }

    /// Run `f` on the aggregator and the current time, read-only: the history export (D68) must
    /// not tick the watchdog or step the demo. `None` without a collector (no Administrator
    /// rights, a failed ETW start).
    fn with_aggregator<R>(&self, f: impl FnOnce(&Aggregator, u64) -> R) -> Option<R> {
        match &*self.mode() {
            Mode::Demo(d) => {
                let d = d.lock().ok()?;
                Some(f(&d.agg, now_ms()))
            }
            Mode::Real(live) => match live.as_ref() {
                Ok(l) => l.with(f),
                Err(_) => self.helper_live()?.with(f),
            },
        }
    }

    /// True when the history holds anything to export.
    pub fn has_history(&self) -> bool {
        self.with_aggregator(|agg, _| !agg.disks().is_empty())
            .unwrap_or(false)
    }

    /// The whole in-memory history as text for "Export history..." (D68): every disk, the
    /// last `HISTORY_SECS` seconds. File rows are included only with `include_paths`. `None`
    /// when there is nothing to export. Writes nothing: the caller owns the file.
    pub fn export_history(&self, format: ExportFormat, include_paths: bool) -> Option<String> {
        if !self.has_history() {
            return None;
        }
        let options = |now| history_export_options(now, include_paths);
        match &*self.mode() {
            Mode::Demo(_) => {
                self.with_aggregator(|agg, now| export::render(agg, &options(now), format))
            }
            Mode::Real(live) => match live.as_ref() {
                Ok(l) => l.export(format, options),
                Err(_) => self.helper_live()?.export(format, options),
            },
        }
    }

    /// Switch the totals of a disk on or off (D73). Off drops them at once. True when this
    /// changed anything.
    pub fn set_cumulative(&self, disk: u32, on: bool) -> bool {
        let Ok(mut t) = self.totals.lock() else {
            return false;
        };
        if !on {
            return t.remove(&disk).is_some();
        }
        let new = !t.contains_key(&disk);
        t.entry(disk).or_default();
        new
    }

    /// Start the totals of a disk again (nothing happens while they are off).
    pub fn reset_cumulative(&self, disk: u32) {
        if let Ok(mut t) = self.totals.lock() {
            if let Some(d) = t.get_mut(&disk) {
                d.reset();
            }
        }
    }

    /// Bring the switched-on totals up to date and hang them on the tables.
    fn add_totals(
        &self,
        tables: &mut HashMap<u32, DiskTables>,
        agg: &Aggregator,
        now: u64,
        helper_late: u64,
    ) {
        let (disks, letters) = self.pdh.lock().map_or_else(
            |_| Default::default(),
            |mut g| {
                (
                    std::mem::take(&mut g.stale_disks),
                    std::mem::take(&mut g.stale_letters),
                )
            },
        );
        let Ok(mut totals) = self.totals.lock() else {
            return;
        };
        for (panel, t) in totals.iter_mut() {
            let gone = match crate::volume_tabs::parts(*panel) {
                Some((disk, l)) => disks.contains(&disk) || letters.contains(&format!("{l}:")),
                None => disks.contains(panel),
            };
            // not from the kept history: it still holds the seconds of what was there before
            if gone {
                t.reset();
            }
        }
        for (disk, t) in totals.iter_mut() {
            let slot = match crate::volume_tabs::parts(*disk) {
                Some(_) => crate::volume_tabs::rows_mut(tables, *disk),
                None => tables.get_mut(disk),
            };
            if let Some(tb) = slot {
                let mut rows = t.advance(agg, *disk, now, HISTORY_SECS as u64);
                rows.late_ops = t.late_since_start(helper_late);
                tb.totals = Some(Arc::new(rows));
            }
        }
    }

    /// `snapshot` with an injected clock (the demo and the watchdog follow it).
    fn snapshot_at(&self, window: u64, now: u64) -> Snapshot {
        self.snapshot_inner(window, now, true)
    }

    /// `tick`: advance the watchdog (UI frame) or only read its active alerts (other threads).
    fn snapshot_inner(&self, window: u64, now: u64, tick: bool) -> Snapshot {
        let window = window.max(1);
        match &*self.mode() {
            Mode::Demo(d) => {
                let Ok(mut d) = d.lock() else {
                    return empty(EtwState::Demo);
                };
                d.step(now);
                let mut disks = d.disks(now);
                for disk in &mut disks {
                    // The demo's PDH-like history ends with the running second; real PDH has
                    // samples for complete seconds only.
                    let complete = disk.history.len().saturating_sub(1);
                    disk.gap = diskwatch_core::reconcile::disk_gap(
                        &d.agg,
                        disk.disk,
                        now,
                        window,
                        HISTORY_SECS as u64,
                        &disk.history[..complete],
                        None,
                    );
                }
                let tables = self.tables_of(&d.agg, &disks, now, window, tick, 0);
                let (alerts, new_alerts) = self.alerts_for(&d.agg, now, tick);
                Snapshot {
                    disks,
                    tables,
                    alerts,
                    new_alerts,
                    ..empty(EtwState::Demo)
                }
            }
            Mode::Real(live) => {
                let disks = self.pdh_disks();
                match live.as_ref() {
                    Ok(l) => self.live_snapshot(l, disks, EtwState::Running, window, tick),
                    Err(state) => {
                        // What a helper sent is for this window only: the other readers (the
                        // bridge, `tick` false) never see it.
                        let helper = self.helper_live().filter(|_| tick);
                        let link = helper.as_ref().and_then(|l| l.helper()).map(|h| h.link);
                        match (helper, link) {
                            (Some(l), Some(link)) => {
                                self.live_snapshot(&l, disks, EtwState::Helper(link), window, tick)
                            }
                            _ => Snapshot {
                                disks,
                                ..empty(state.clone())
                            },
                        }
                    }
                }
            }
        }
    }

    /// The snapshot of a collector, here or behind the helper.
    fn live_snapshot(
        &self,
        l: &Live,
        mut disks: Vec<DiskInfo>,
        etw: EtwState,
        window: u64,
        tick: bool,
    ) -> Snapshot {
        let helper_late = l.helper().map_or(0, |h| h.late);
        let (tables, alerts, new_alerts) = l
            .with(|agg, n| {
                let (a, na) = self.alerts_for(agg, n, tick);
                // `gap_in`, not `gap`: the aggregator is already locked here.
                for d in &mut disks {
                    d.gap = l.gap_in(agg, n, d.disk, window, &d.history);
                }
                // Lock order: the file aggregator, then the physical one.
                let tables = l
                    .with_physical(|p, pn| self.tables_of(p, &disks, pn, window, tick, helper_late))
                    .unwrap_or_else(|| self.tables_of(agg, &disks, n, window, tick, helper_late));
                (tables, a, na)
            })
            .unwrap_or_default();
        let cs = l.stats();
        let (lost_events, unnamed_events, unmapped_events) = cs.as_ref().map_or((0, 0, 0), |s| {
            (s.lost_events(), s.decode.unnamed, s.decode.unmapped)
        });
        let not_attributable = cs
            .as_ref()
            .map(|s| s.decode.not_attributable.clone())
            .unwrap_or_default();
        let name_diag = cs.as_ref().and_then(|s| s.name_diag());
        let unnamed_processes = cs
            .as_ref()
            .map(|s| s.unnamed_processes.clone())
            .unwrap_or_default();
        let stats = cs.map(|s| {
            (
                s.etw_lost,
                s.backpressure_drops,
                s.decode.unnamed,
                s.decode.unmapped,
            )
        });
        Snapshot {
            disks,
            tables,
            etw,
            stats,
            lost_events,
            unnamed_events,
            unmapped_events,
            not_attributable,
            name_diag,
            unnamed_processes,
            helper_late,
            alerts,
            new_alerts,
        }
    }

    /// The tables of every disk; `tick` also brings the switched-on totals up to date.
    fn tables_of(
        &self,
        agg: &Aggregator,
        disks: &[DiskInfo],
        now: u64,
        window: u64,
        tick: bool,
        helper_late: u64,
    ) -> HashMap<u32, DiskTables> {
        let mut tables = all_tables(agg, disks, now, window);
        if tick {
            self.add_totals(&mut tables, agg, now, helper_late);
        }
        tables
    }

    /// `tick` runs the watchdog; otherwise only the active alerts are read (no new ones).
    fn alerts_for(&self, agg: &Aggregator, now: u64, tick: bool) -> (Vec<Alert>, Vec<Alert>) {
        if tick {
            self.tick(agg, now)
        } else {
            (self.alerts_now(), Vec::new())
        }
    }

    /// One watchdog tick at `now` (milliseconds). Returns `(active, new)` alerts.
    fn tick(&self, agg: &Aggregator, now: u64) -> (Vec<Alert>, Vec<Alert>) {
        let Ok(mut wd) = self.watch.lock() else {
            return (Vec::new(), Vec::new());
        };
        let since = self.restarted.swap(0, Ordering::Relaxed);
        if since != 0 {
            wd.source_restarted(since);
        }
        // Cache-only: never touches the disk here (the aggregator lock is held by the caller).
        let sizes = &self.sizes;
        let facts = |p: &str| {
            sizes
                .lock()
                .map(|mut b| b.facts(p, now))
                .unwrap_or_default()
        };
        // Cache-only as well: a short lock on the PDH read history, nothing else held.
        let reads = &self.reads;
        let disk_reads =
            |disk: u32, secs: u64| reads.lock().ok().and_then(|r| r.bytes_in(disk, now, secs));
        tick_watchdog_with_reads(
            &mut **wd,
            now,
            agg,
            self.labeler.as_ref(),
            &facts,
            &disk_reads,
        )
    }

    /// The user dismissed the alert with this key (hidden for the watchdog's snooze time).
    pub fn dismiss_alert(&self, key: &str) {
        if let Ok(mut wd) = self.watch.lock() {
            wd.dismiss(key, now_ms());
        }
    }

    /// Take back a dismissal: the alert shows again.
    pub fn undismiss_alert(&self, key: &str) {
        if let Ok(mut wd) = self.watch.lock() {
            wd.undismiss(key);
        }
    }

    /// How long a dismissed alert stays hidden (the watchdog's configured snooze, seconds).
    pub fn snooze_secs(&self) -> u64 {
        self.watch
            .lock()
            .map(|wd| wd.snooze_secs())
            .unwrap_or_else(|_| WatchConfig::default().snooze_secs)
    }

    /// Never alert about this process image again (memory only).
    pub fn ignore_process(&self, image: &str) {
        if let Ok(mut wd) = self.watch.lock() {
            wd.ignore_process(image);
        }
    }

    /// Watch this process image again.
    pub fn unignore_process(&self, image: &str) {
        if let Ok(mut wd) = self.watch.lock() {
            wd.unignore_process(image);
        }
    }

    /// The process images the user chose to ignore, sorted.
    pub fn ignored_processes(&self) -> Vec<String> {
        self.watch
            .lock()
            .map(|wd| wd.ignored_processes())
            .unwrap_or_default()
    }

    fn pdh_disks(&self) -> Vec<DiskInfo> {
        let Ok(g) = self.pdh.lock() else {
            return Vec::new();
        };
        // A letter PDH lists under two disks is shown under the first one only.
        let owned =
            diskwatch_pdh::owned_letters(g.latest.iter().map(|s| (s.disk, s.volumes.as_slice())));
        g.latest
            .iter()
            .map(|s| {
                let (older, history) = g.hist.get(&s.disk).map(split_history).unwrap_or_default();
                let mut volumes = crate::volumes::infos(
                    owned.get(&s.disk).map_or(&[][..], Vec::as_slice),
                    &g.vol_latest,
                    &g.vol_space,
                    &g.vol_notes,
                );
                for v in &mut volumes {
                    v.graph = g
                        .vol_hist
                        .get(&v.letter)
                        .map(split_history)
                        .unwrap_or_default();
                }
                DiskInfo {
                    volumes,
                    disk: s.disk,
                    label: s.volumes.join(" "),
                    read_bps: s.read_bytes_per_sec,
                    write_bps: s.write_bytes_per_sec,
                    queue: s.queue_length,
                    latency_ms: s.sec_per_transfer * 1000.0,
                    active_percent: s.active_percent,
                    space: g.space.get(&s.disk).copied().flatten(),
                    history,
                    older,
                    gap: None,
                }
            })
            .collect()
    }

    pub fn pdh_error(&self) -> Option<String> {
        self.pdh.lock().ok().and_then(|g| g.error.clone())
    }
}

impl Drop for Source {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        // `Live` stops and deletes the ETW session when dropped with `self.mode`.
    }
}

pub(crate) fn empty(etw: EtwState) -> Snapshot {
    Snapshot {
        disks: Vec::new(),
        tables: HashMap::new(),
        etw,
        stats: None,
        lost_events: 0,
        unnamed_events: 0,
        unmapped_events: 0,
        not_attributable: KindTally::default(),
        name_diag: None,
        unnamed_processes: Vec::new(),
        helper_late: 0,
        alerts: Vec::new(),
        new_alerts: Vec::new(),
    }
}

fn all_tables(
    agg: &Aggregator,
    disks: &[DiskInfo],
    now: u64,
    window: u64,
) -> HashMap<u32, DiskTables> {
    disks
        .iter()
        .map(|d| {
            let letters: Vec<&str> = d.volumes.iter().map(|v| v.letter.as_str()).collect();
            (d.disk, disk_tables(agg, d.disk, now, window, &letters))
        })
        .collect()
}

/// Most rows a table of a disk holds.
pub(crate) const TABLE_ROWS: usize = 500;

fn disk_tables(agg: &Aggregator, disk: u32, now: u64, window: u64, letters: &[&str]) -> DiskTables {
    let none = Filter::default();
    let procs = agg.top_processes(disk, now, window, SortBy::Bytes, usize::MAX, &none);
    let files = agg.top_files(disk, now, window, SortBy::Bytes, usize::MAX, &none);
    let running = ActiveKeys::of_disk(agg, disk, now, &none);
    let mut tables = cut_tables(procs, files, &running);
    // the drive letters the disk has, and any other volume it was seen to serve
    let mut volumes = agg.volumes_of_disk(disk);
    for l in letters {
        if !volumes.iter().any(|v| v.eq_ignore_ascii_case(l)) {
            volumes.push((*l).into());
        }
    }
    if volumes.len() > 1 {
        tables.volumes = volumes
            .into_iter()
            .map(|v| {
                let procs =
                    agg.top_processes_volume(&v, now, window, SortBy::Bytes, usize::MAX, &none);
                let files = agg.top_files_volume(&v, now, window, SortBy::Bytes, usize::MAX, &none);
                let running = ActiveKeys::of_volume(agg, &v, now, &none);
                let rows = cut_tables(procs, files, &running);
                (v, Arc::new(rows))
            })
            .collect();
    }
    tables
}

/// The rows of a table pair as the snapshot keeps them: the active ones picked from the uncut
/// lists, then every list cut to `TABLE_ROWS`.
fn cut_tables(
    mut procs: Vec<ProcessRow>,
    mut files: Vec<FileRow>,
    running: &ActiveKeys,
) -> DiskTables {
    // the rule needs the uncut lists: a light row that is running now may rank below the cut
    let mut active_procs = active_processes(procs.clone(), &running.procs, TABLE_ROWS);
    let mut active_files = active_files(files.clone(), &running.files, TABLE_ROWS);
    procs.truncate(TABLE_ROWS);
    files.truncate(TABLE_ROWS);
    // the snapshot is kept: do not keep the room of the full lists with it
    procs.shrink_to_fit();
    files.shrink_to_fit();
    active_procs.shrink_to_fit();
    active_files.shrink_to_fit();
    DiskTables {
        procs,
        files,
        active_procs,
        active_files,
        totals: None,
        volumes: Vec::new(),
    }
}

/// Add one second of rates to a disk's graph ring, which keeps `GRAPH_SECS` of them.
fn push_history(ring: &mut VecDeque<(f64, f64)>, rates: (f64, f64)) {
    ring.push_back(rates);
    let excess = ring.len().saturating_sub(GRAPH_SECS);
    ring.drain(..excess);
}

/// Per-second `(read, write)` rates, oldest first.
pub(crate) type Rates = Vec<(f64, f64)>;

/// A graph ring as `(older, history)`: the newest `HISTORY_SECS` samples are the history, what
/// came before them is only for the longer time ranges.
fn split_history(ring: &VecDeque<(f64, f64)>) -> (Rates, Rates) {
    let cut = ring.len().saturating_sub(HISTORY_SECS);
    (
        ring.iter().take(cut).copied().collect(),
        ring.iter().skip(cut).copied().collect(),
    )
}

/// Consecutive PDH errors before the sampler is dropped and re-created.
const PDH_RECREATE_AFTER: u32 = 5;

/// What the PDH loop does after a sample attempt.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
enum PdhAction {
    Keep,
    /// Drop the sampler, clear stale per-disk data and build a new sampler.
    Recreate,
}

/// Pure state machine counting consecutive PDH failures (sleep/wake, counter set changes).
#[derive(Default, Debug)]
struct PdhRecovery {
    fails: u32,
    /// A non-empty sample arrived since the sampler was (re)created. Rate counters
    /// legitimately return nothing at first, so empties only count as failures after this.
    seen_data: bool,
}

impl PdhRecovery {
    fn on_result(&mut self, ok: bool) -> PdhAction {
        if ok {
            self.fails = 0;
            return PdhAction::Keep;
        }
        self.fails = self.fails.saturating_add(1);
        if self.fails >= PDH_RECREATE_AFTER {
            self.fails = 0;
            self.seen_data = false;
            PdhAction::Recreate
        } else {
            PdhAction::Keep
        }
    }

    /// An `Ok` sample: `has_rows` is false when PDH turned INVALID_DATA/NO_DATA into `Ok([])`.
    fn on_sample(&mut self, has_rows: bool) -> PdhAction {
        if has_rows {
            self.seen_data = true;
            return self.on_result(true);
        }
        if self.seen_data {
            self.on_result(false)
        } else {
            PdhAction::Keep
        }
    }
}

impl PdhShared {
    /// Keep one `LogicalDisk` result: a non-empty sample replaces the last one; an empty one
    /// keeps the old value only while the sampler is warming up (the first collection of a rate
    /// counter is always empty) and clears it later; an error clears it. Returns false when the
    /// sampler has to be re-created.
    fn store_volume_samples<E>(
        &mut self,
        result: Result<Vec<diskwatch_pdh::VolumeSample>, E>,
        warming_up: bool,
    ) -> bool {
        match result {
            Ok(rows) => {
                if !rows.is_empty() || !warming_up {
                    for r in &rows {
                        push_history(
                            self.vol_hist
                                .entry(r.volume.to_ascii_uppercase())
                                .or_default(),
                            (r.read_bytes_per_sec, r.write_bytes_per_sec),
                        );
                    }
                    if !rows.is_empty() {
                        let present: BTreeSet<String> =
                            rows.iter().map(|r| r.volume.to_ascii_uppercase()).collect();
                        let known = self.vol_hist.keys().cloned();
                        for letter in gone(&mut self.vol_missing, known, &present) {
                            self.vol_hist.remove(&letter);
                            self.vol_space.remove(&letter);
                            self.stale_letters.insert(letter);
                        }
                    }
                    self.vol_latest = rows;
                }
                true
            }
            Err(_) => {
                self.vol_latest.clear();
                false
            }
        }
    }

    /// Forget per-disk numbers so the UI does not show frozen values as live.
    fn clear_stale(&mut self) {
        self.latest.clear();
        self.hist.clear();
        self.space.clear();
        self.volumes.clear();
        self.vol_latest.clear();
        self.vol_hist.clear();
        self.vol_space.clear();
        self.disk_missing.clear();
        self.vol_missing.clear();
    }
}

pub(crate) fn pdh_loop(
    shared: Arc<Mutex<PdhShared>>,
    stop: Arc<AtomicBool>,
    reads: Arc<Mutex<DiskReadHistory>>,
) {
    let mut sampler: Option<Sampler> = None;
    let mut vol_sampler: Option<diskwatch_pdh::VolumeSampler> = None;
    let mut vol_warming = true;
    let mut recovery = PdhRecovery::default();
    let mut due = Instant::now();
    while !stop.load(Ordering::Relaxed) {
        if sampler.is_none() {
            match Sampler::new() {
                Ok(s) => sampler = Some(s),
                Err(e) => report_pdh_error(&shared, &e),
            }
        }
        if let Some(sm) = sampler.as_mut() {
            match sm.sample() {
                Ok(rows) => {
                    if recovery.on_sample(!rows.is_empty()) == PdhAction::Recreate {
                        sampler = None;
                        if let Ok(mut g) = shared.lock() {
                            g.clear_stale();
                        }
                        if let Ok(mut r) = reads.lock() {
                            r.clear();
                        }
                    } else if !rows.is_empty() {
                        if let Ok(mut r) = reads.lock() {
                            let now = now_ms();
                            for row in &rows {
                                r.record(row.disk, now, row.read_bytes_per_sec);
                            }
                        }
                        if let Ok(mut g) = shared.lock() {
                            g.apply_sample(now_ms(), rows);
                        }
                    }
                }
                Err(e) => {
                    // Repeats every second while it lasts; the error log de-duplicates.
                    report_pdh_error(&shared, &e);
                    if recovery.on_result(false) == PdhAction::Recreate {
                        sampler = None;
                        // This path empties the read history first.
                        if let Ok(mut r) = reads.lock() {
                            r.clear();
                        }
                        if let Ok(mut g) = shared.lock() {
                            g.clear_stale();
                        }
                    }
                }
            }
        }
        sample_volumes(&shared, &mut vol_sampler, &mut vol_warming);
        // By the clock, not after the work: each history entry counts as one second. In small
        // steps so Drop does not wait that long.
        due = next_sample_at(due, Instant::now());
        loop {
            if stop.load(Ordering::Relaxed) {
                return;
            }
            let left = due.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            std::thread::sleep(left.min(Duration::from_millis(100)));
        }
    }
}

/// Log a PDH failure and keep it for the UI.
fn report_pdh_error(shared: &Mutex<PdhShared>, e: &impl std::fmt::Display) {
    diskwatch_core::error_log::log_error("gui-pdh", &e.to_string());
    if let Ok(mut g) = shared.lock() {
        g.error = Some(e.to_string());
    }
}

/// One `LogicalDisk` sample per drive letter, stored for the Storage table. The counters are
/// optional: a machine without them just shows no volume rows (the error is logged once).
fn sample_volumes(
    shared: &Mutex<PdhShared>,
    sampler: &mut Option<diskwatch_pdh::VolumeSampler>,
    warming_up: &mut bool,
) {
    if sampler.is_none() {
        match diskwatch_pdh::VolumeSampler::new() {
            Ok(s) => {
                *sampler = Some(s);
                *warming_up = true;
            }
            Err(e) => {
                diskwatch_core::error_log::log_error("gui-pdh-volume", &e.to_string());
                return;
            }
        }
    }
    let Some(sm) = sampler.as_mut() else {
        return;
    };
    let result = sm.sample();
    if let Err(e) = &result {
        diskwatch_core::error_log::log_error("gui-pdh-volume", &e.to_string());
    }
    // An error drops the sampler: it is re-created next second (sleep/wake can invalidate the
    // counters).
    let keep = shared
        .lock()
        .map(|mut g| g.store_volume_samples(result, *warming_up))
        .unwrap_or(true);
    *warming_up = false;
    *sampler = sampler.take().filter(|_| keep);
}

/// The volume notes (kind, span) are rebuilt every this many rounds of the space thread (30 s).
const NOTES_EVERY_ROUNDS: u64 = 6;

/// True on the first round and then every `every` rounds; never when `every` is 0.
fn notes_due(round: u64, every: u64) -> bool {
    every != 0 && round % every == 0
}

/// How long the space thread waits while PDH has not named any disk yet.
const SPACE_RETRY: Duration = Duration::from_millis(200);

/// Refresh free/total space every few seconds, OUTSIDE the shared lock: the syscall may block.
pub(crate) fn space_loop(shared: Arc<Mutex<PdhShared>>, stop: Arc<AtomicBool>) {
    const EVERY: Duration = Duration::from_secs(5);
    let mut round: u64 = 0;
    while !stop.load(Ordering::Relaxed) {
        // Right after the start the first sample is still to come: look again soon. Not a
        // round, so the notes are not rebuilt on every look.
        match shared.lock() {
            Ok(g) if g.volumes.is_empty() => {
                drop(g);
                std::thread::sleep(SPACE_RETRY);
                continue;
            }
            Ok(_) => {}
            Err(_) => return,
        }
        // The volume map is built outside the lock too (it opens every volume).
        if notes_due(round, NOTES_EVERY_ROUNDS) {
            let notes = diskwatch_etw::volumes::build_volume_map().notes();
            if let Ok(mut g) = shared.lock() {
                g.vol_notes = notes;
            }
        }
        round = round.wrapping_add(1);
        let volumes: Vec<(u32, Vec<String>)> = match shared.lock() {
            Ok(g) => g.volumes.iter().map(|(d, v)| (*d, v.clone())).collect(),
            Err(_) => return,
        };
        let owned = diskwatch_pdh::owned_letters(volumes.iter().map(|(d, v)| (*d, v.as_slice())));
        for (disk, vols) in owned {
            let each: Vec<Option<(u64, u64)>> = vols
                .iter()
                .map(|v| diskwatch_pdh::volume_space(v))
                .collect();
            let sum = diskwatch_pdh::sum_space(&each);
            if let Ok(mut g) = shared.lock() {
                g.space.insert(disk, sum);
                for (letter, space) in vols.iter().zip(&each) {
                    if let Some(key) = diskwatch_core::parse_volume_arg(letter) {
                        g.vol_space.insert(key, *space);
                    }
                }
            }
        }
        // Sleep in small steps so the thread notices `stop` promptly.
        let mut waited = Duration::ZERO;
        while waited < EVERY && !stop.load(Ordering::Relaxed) {
            std::thread::sleep(Duration::from_millis(200));
            waited += Duration::from_millis(200);
        }
    }
}

/// Synthetic activity on three disks, so the UI can be seen without administrator rights.
pub struct Demo {
    agg: Aggregator,
    /// The same events kept `GRAPH_SECS` long for the graphs, with next to no names.
    long: Aggregator,
    last_sec: u64,
    rng: u64,
}

const DEMO_DISKS: [(u32, &str); 3] = [(0, "C:"), (1, "D: E:"), (2, "F:")];

impl Demo {
    pub fn new() -> Self {
        Self {
            agg: Aggregator::new(Config {
                history_secs: HISTORY_SECS as u64,
                ..Config::default()
            }),
            long: Aggregator::new(Config {
                history_secs: GRAPH_SECS as u64,
                max_keys_per_bucket: 1,
            }),
            last_sec: 0,
            rng: 0x9E37_79B9_7F4A_7C15,
        }
    }

    fn next(&mut self) -> u64 {
        // xorshift64: deterministic, no dependency.
        self.rng ^= self.rng << 13;
        self.rng ^= self.rng >> 7;
        self.rng ^= self.rng << 17;
        self.rng
    }

    pub fn step(&mut self, now_ms: u64) {
        let now = now_ms / 1000;
        if self.last_sec == 0 {
            self.last_sec = now.saturating_sub(60);
        }
        let from = self.last_sec.max(now.saturating_sub(GRAPH_SECS as u64));
        for sec in (from + 1)..=now {
            self.second(sec);
        }
        self.last_sec = now;
    }

    fn second(&mut self, sec: u64) {
        let table: [(u32, &str, u32, &str, IoKind, u64); 9] = [
            (
                0,
                "chrome.exe",
                4100,
                r"C:\Users\me\AppData\Local\Google\Chrome\Cache\data_3",
                IoKind::Read,
                600_000,
            ),
            (
                0,
                "svchost.exe",
                1040,
                r"C:\ProgramData\Microsoft\Windows\wer.db",
                IoKind::Write,
                200_000,
            ),
            (
                0,
                "svchost.exe",
                DEMO_SVCHOST_PID,
                r"C:\Program Files\Cloudflare\Cloudflare WARP\warp-svc.exe",
                IoKind::Read,
                5 * 1024 * 1024,
            ),
            (
                0,
                "Code.exe",
                8800,
                r"C:\Projects\app\target\debug\app.pdb",
                IoKind::Write,
                2_000_000,
            ),
            (
                1,
                "backup.exe",
                5200,
                r"D:\Backup\archive-2026.zip",
                IoKind::Write,
                48_000_000,
            ),
            (
                1,
                "backup.exe",
                5200,
                r"E:\Photos\2025\IMG_0001.raw",
                IoKind::Read,
                30_000_000,
            ),
            (
                1,
                "player.exe",
                7700,
                r"E:\Video\movie.mkv",
                IoKind::Read,
                9_000_000,
            ),
            (
                2,
                "robocopy.exe",
                9100,
                r"F:\Transfer\disk-image.iso",
                IoKind::Write,
                80_000_000,
            ),
            (
                2,
                "robocopy.exe",
                9100,
                r"F:\Transfer\disk-image.iso",
                IoKind::Read,
                5_000_000,
            ),
        ];
        for (disk, proc_, pid, file, kind, avg) in table {
            // 0..=2x the average, in a few chunks per second.
            for _ in 0..3 {
                let bytes = (self.next() % (avg.max(1) * 2 / 3 + 1)).max(512);
                // 0.3 ms .. 12 ms, slower on the disks that are busier
                let latency = 300 + self.next() % (4_000 + u64::from(disk) * 4_000);
                let ev = IoEvent {
                    // the drive letter of the path, as the real collector reports it
                    volume: diskwatch_core::split_volume(file).map(|(k, _)| Arc::from(k.as_str())),
                    latency_us: Some(latency),
                    ts_ms: sec * 1000 + 500,
                    disk,
                    pid,
                    process: Arc::from(proc_),
                    file: Some(Arc::from(file)),
                    kind,
                    bytes,
                };
                self.agg.record(&ev);
                self.long.record(&ev);
            }
        }
    }

    pub fn disks(&self, now_ms: u64) -> Vec<DiskInfo> {
        DEMO_DISKS
            .iter()
            .map(|(d, label)| {
                let hist: Vec<(f64, f64)> = self
                    .agg
                    .history(*d, now_ms, HISTORY_SECS as u64)
                    .iter()
                    .map(|(_, c)| (c.read_bytes as f64, c.write_bytes as f64))
                    .collect();
                let last = hist.last().copied().unwrap_or((0.0, 0.0));
                let older: Vec<(f64, f64)> = self
                    .long
                    .history(*d, now_ms, GRAPH_SECS as u64)
                    .iter()
                    .take(GRAPH_SECS - HISTORY_SECS)
                    .map(|(_, c)| (c.read_bytes as f64, c.write_bytes as f64))
                    .collect();
                DiskInfo {
                    volumes: crate::volumes::from_aggregator(&self.agg, *d, now_ms),
                    disk: *d,
                    label: (*label).to_string(),
                    read_bps: last.0,
                    write_bps: last.1,
                    queue: (last.0 + last.1) / 40_000_000.0,
                    latency_ms: 2.0 + (last.0 + last.1) / 20_000_000.0,
                    active_percent: Some(((last.0 + last.1) / 1_000_000.0).clamp(0.0, 100.0)),
                    space: Some((
                        120_000_000_000 + u64::from(*d) * 50_000_000_000,
                        500_000_000_000 + u64::from(*d) * 500_000_000_000,
                    )),
                    history: hist,
                    older,
                    gap: None,
                }
            })
            .collect()
    }
}

impl Default for Demo {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use diskwatch_core::aggregate::OTHER;

    #[test]
    fn a_collector_without_its_disk_trace_starts_at_the_file_level_and_says_why() {
        let gone = DiskStatus::Unavailable(DiskUnavailable::NoFreeLogger);
        assert_eq!(
            started_at(true, gone),
            (Level::File, Some(DiskUnavailable::NoFreeLogger))
        );
        assert_eq!(started_at(false, gone), (Level::File, None));
        let running = DiskStatus::Running(diskwatch_etw::session::DiskActivity {
            started_ms: 1,
            last_event_ms: None,
            events: 0,
        });
        assert_eq!(started_at(true, running), (Level::Disk, None));
        assert_eq!(started_at(false, DiskStatus::Off), (Level::File, None));
    }

    #[test]
    fn a_source_starts_at_the_level_its_collector_can_deliver() {
        let asked = SourceOptions {
            physical_level: true,
            ..SourceOptions::default()
        };
        let gone = DiskStatus::Unavailable(DiskUnavailable::Failed);
        let s = level_at_start(Some(gone), asked);
        assert_eq!(
            (s.wanted, s.active, s.unavailable),
            (Level::Disk, Level::File, Some(DiskUnavailable::Failed))
        );
        let s = level_at_start(Some(DiskStatus::Off), asked);
        assert_eq!((s.active, s.unavailable), (Level::Disk, None));
        let s = level_at_start(None, asked);
        assert_eq!((s.active, s.unavailable), (Level::File, None));
    }

    #[test]
    fn a_collector_without_its_disk_trace_does_not_replace_the_running_one() {
        let gone = DiskStatus::Unavailable(DiskUnavailable::NoFreeLogger);
        let asking = |wanted| LevelState {
            wanted,
            restarting: true,
            ..LevelState::default()
        };
        // still wanted: stays, and says why
        let mut s = asking(Level::Disk);
        assert_eq!(refused(&mut s, Level::Disk, Level::File, gone), Some(false));
        assert!(!s.restarting && s.failed);
        assert_eq!(s.unavailable, Some(DiskUnavailable::NoFreeLogger));
        // the user went back meanwhile: the running one is what is wanted, nothing to start
        let mut s = asking(Level::File);
        assert_eq!(refused(&mut s, Level::Disk, Level::File, gone), Some(false));
        assert!(!s.restarting && !s.failed && s.unavailable.is_none());
        // wanted something the running one does not give: go on
        let mut s = asking(Level::File);
        assert_eq!(refused(&mut s, Level::Disk, Level::Disk, gone), Some(true));
        assert!(s.restarting);
        // a collector with what it was asked for takes over
        let mut s = asking(Level::Disk);
        assert_eq!(
            refused(&mut s, Level::Disk, Level::File, DiskStatus::Off),
            None
        );
        assert_eq!(refused(&mut s, Level::File, Level::Disk, gone), None);
    }

    #[test]
    fn the_counter_samples_of_all_disks_are_logged_for_the_silence_check() {
        let mut p = PdhShared::default();
        let row = |disk, read, write| diskwatch_pdh::DiskSample {
            disk,
            volumes: Vec::new(),
            read_bytes_per_sec: read,
            write_bytes_per_sec: write,
            queue_length: 0.0,
            sec_per_transfer: 0.0,
            active_percent: None,
        };
        let half = (diskwatch_core::reconcile::SILENT_MIN_BYTES / 2) as f64;
        p.apply_sample(20_000, vec![row(0, half, 0.0), row(1, 0.0, half)]);
        assert!(p.traffic.events_missing(30_000, 0));
        assert_eq!(p.latest.len(), 2);
    }

    #[test]
    fn the_volume_notes_are_rebuilt_on_the_first_round_and_then_every_n() {
        assert!(notes_due(0, 6));
        assert!(!notes_due(1, 6));
        assert!(!notes_due(5, 6));
        assert!(notes_due(6, 6));
        assert!(notes_due(12, 6));
        assert!(!notes_due(13, 6));
        assert!(notes_due(0, 1) && notes_due(7, 1));
        // an interval of zero never fires (and never divides by zero)
        assert!(!notes_due(0, 0) && !notes_due(5, 0));
        assert!(notes_due(u64::MAX - (u64::MAX % 6), 6));
        assert_eq!(NOTES_EVERY_ROUNDS * 5, 30, "five seconds a round: 30 s");
    }

    #[test]
    fn pdh_recovery_recreates_after_n_consecutive_errors_only() {
        let mut r = PdhRecovery::default();
        for _ in 0..PDH_RECREATE_AFTER - 1 {
            assert_eq!(r.on_result(false), PdhAction::Keep);
        }
        assert_eq!(r.on_result(false), PdhAction::Recreate);
        // Counter restarts after a recreate.
        assert_eq!(r.on_result(false), PdhAction::Keep);
    }

    #[test]
    fn pdh_recovery_success_resets_the_streak() {
        let mut r = PdhRecovery::default();
        for _ in 0..PDH_RECREATE_AFTER - 1 {
            r.on_result(false);
        }
        assert_eq!(r.on_result(true), PdhAction::Keep);
        for _ in 0..PDH_RECREATE_AFTER - 1 {
            assert_eq!(r.on_result(false), PdhAction::Keep);
        }
        assert_eq!(r.on_result(false), PdhAction::Recreate);
    }

    #[test]
    fn pdh_recovery_first_empty_samples_are_ignored() {
        let mut r = PdhRecovery::default();
        for _ in 0..PDH_RECREATE_AFTER * 3 {
            assert_eq!(r.on_sample(false), PdhAction::Keep);
        }
    }

    #[test]
    fn pdh_recovery_empty_after_data_counts() {
        let mut r = PdhRecovery::default();
        r.on_sample(true);
        for _ in 0..PDH_RECREATE_AFTER - 1 {
            assert_eq!(r.on_sample(false), PdhAction::Keep);
        }
        assert_eq!(r.on_sample(false), PdhAction::Recreate);
        // After a recreate the new sampler's first empties are ignored again.
        for _ in 0..PDH_RECREATE_AFTER * 2 {
            assert_eq!(r.on_sample(false), PdhAction::Keep);
        }
    }

    #[test]
    fn pdh_recovery_interleaved_err_and_empty_reaches_threshold() {
        let mut r = PdhRecovery::default();
        r.on_sample(true);
        for i in 0..PDH_RECREATE_AFTER - 1 {
            let a = if i % 2 == 0 {
                r.on_result(false)
            } else {
                r.on_sample(false)
            };
            assert_eq!(a, PdhAction::Keep);
        }
        assert_eq!(r.on_sample(false), PdhAction::Recreate);
    }

    #[test]
    fn pdh_recovery_non_empty_sample_resets_empty_streak() {
        let mut r = PdhRecovery::default();
        r.on_sample(true);
        for _ in 0..PDH_RECREATE_AFTER - 1 {
            r.on_sample(false);
        }
        assert_eq!(r.on_sample(true), PdhAction::Keep);
        for _ in 0..PDH_RECREATE_AFTER - 1 {
            assert_eq!(r.on_sample(false), PdhAction::Keep);
        }
        assert_eq!(r.on_sample(false), PdhAction::Recreate);
    }

    #[test]
    fn pdh_disks_give_each_letter_the_note_of_the_volume_map() {
        use diskwatch_core::{VolumeKind, VolumeNote};
        let mut disk = diskwatch_pdh::DiskSample::new(1, vec!["D:".into(), "E:".into()]);
        disk.sec_per_transfer = 0.002;
        let src = Source::fixed_state(EtwState::Demo, vec![disk]);
        let note = VolumeNote {
            kind: VolumeKind::Removable,
            spans: 1,
        };
        src.pdh
            .lock()
            .unwrap()
            .vol_notes
            .insert("E:".to_string(), note);
        let snap = src.snapshot_readonly(5);
        assert_eq!(snap.disks.len(), 1);
        assert_eq!(snap.disks[0].latency_ms, 2.0);
        let v = &snap.disks[0].volumes;
        assert_eq!(
            (v[0].letter.as_str(), v[0].note),
            ("D:", VolumeNote::default())
        );
        assert_eq!((v[1].letter.as_str(), v[1].note), ("E:", note));
        // without a collector nothing is counted as not attributable
        assert_eq!(snap.not_attributable, KindTally::default());
    }

    #[test]
    fn each_drive_letter_keeps_its_own_graph_history() {
        let mut g = PdhShared::default();
        let sample = |l: &str, read: f64| {
            let mut s = diskwatch_pdh::VolumeSample::new(l.to_string());
            s.read_bytes_per_sec = read;
            s.write_bytes_per_sec = read * 2.0;
            s
        };
        assert!(g.store_volume_samples::<()>(Ok(vec![sample("c:", 1.0), sample("D:", 3.0)]), false));
        assert!(g.store_volume_samples::<()>(Ok(vec![sample("C:", 2.0)]), false));
        // an empty answer and an error add nothing
        assert!(g.store_volume_samples::<()>(Ok(vec![]), false));
        assert!(!g.store_volume_samples(Err(()), false));
        let of = |g: &PdhShared, l: &str| g.vol_hist[l].iter().copied().collect::<Vec<_>>();
        assert_eq!(of(&g, "C:"), [(1.0, 2.0), (2.0, 4.0)]);
        assert_eq!(of(&g, "D:"), [(3.0, 6.0)]);
        g.clear_stale();
        assert!(g.vol_hist.is_empty());
    }

    #[test]
    fn a_disk_or_letter_is_forgotten_only_after_several_samples_without_it() {
        let mut missing = BTreeMap::new();
        let step = |m: &mut BTreeMap<u32, u8>, present: &[u32]| {
            let present: BTreeSet<u32> = present.iter().copied().collect();
            gone(m, [0, 1].into_iter(), &present)
        };
        for _ in 1..FORGET_AFTER {
            assert!(step(&mut missing, &[0]).is_empty());
        }
        // back in time: the count starts again
        assert!(step(&mut missing, &[0, 1]).is_empty());
        for _ in 1..FORGET_AFTER {
            assert!(step(&mut missing, &[0]).is_empty());
        }
        assert_eq!(step(&mut missing, &[0]), [1]);
        assert!(missing.is_empty());

        let mut g = PdhShared::default();
        let sample = |l: &str| diskwatch_pdh::VolumeSample::new(l.to_string());
        assert!(g.store_volume_samples::<()>(Ok(vec![sample("C:"), sample("E:")]), false));
        for _ in 0..FORGET_AFTER {
            assert!(g.store_volume_samples::<()>(Ok(vec![sample("C:")]), false));
        }
        assert_eq!(g.vol_hist.keys().collect::<Vec<_>>(), ["C:"]);
    }

    #[test]
    fn volume_samples_replace_keep_or_clear_the_last_result() {
        let mut g = PdhShared::default();
        let sample = |l: &str| diskwatch_pdh::VolumeSample::new(l.to_string());
        assert!(g.store_volume_samples::<()>(Ok(vec![]), true));
        assert!(g.vol_latest.is_empty());
        assert!(g.store_volume_samples::<()>(Ok(vec![sample("C:")]), false));
        assert_eq!(g.vol_latest.len(), 1);
        // an empty warm-up result (a re-created sampler) does not wipe the last good one
        assert!(g.store_volume_samples::<()>(Ok(vec![]), true));
        assert_eq!(g.vol_latest.len(), 1);
        assert!(g.store_volume_samples::<()>(Ok(vec![sample("D:"), sample("E:")]), false));
        assert_eq!(g.vol_latest.len(), 2);
        // an empty result after warm-up means the volumes are gone: clear, sampler stays
        assert!(g.store_volume_samples::<()>(Ok(vec![]), false));
        assert!(g.vol_latest.is_empty());
        // an error clears it and asks for a new sampler
        g.vol_latest = vec![sample("C:")];
        assert!(!g.store_volume_samples(Err("boom"), false));
        assert!(g.vol_latest.is_empty());
    }

    #[test]
    fn pdh_clear_stale_empties_per_disk_data_but_keeps_error() {
        let mut g = PdhShared::default();
        g.latest
            .push(diskwatch_pdh::DiskSample::new(0, vec!["C:".into()]));
        g.hist.entry(0).or_default().push_back((1.0, 2.0));
        g.space.insert(0, Some((1, 2)));
        g.volumes.insert(0, vec!["C:".into()]);
        g.vol_latest
            .push(diskwatch_pdh::VolumeSample::new("C:".into()));
        g.vol_space.insert("C:".into(), Some((1, 2)));
        g.error = Some("boom".into());
        g.clear_stale();
        assert!(g.latest.is_empty() && g.hist.is_empty());
        assert!(g.space.is_empty() && g.volumes.is_empty());
        assert!(g.vol_latest.is_empty() && g.vol_space.is_empty());
        assert_eq!(g.error.as_deref(), Some("boom"));
    }

    #[test]
    fn only_local_drive_paths_are_local() {
        assert!(is_local_drive_path(r"C:\Windows\x.exe"));
        assert!(is_local_drive_path(r"d:\a"));
        assert!(!is_local_drive_path(r"\\server\share\x.exe"));
        assert!(!is_local_drive_path(r"\\?\UNC\server\share\x"));
        assert!(!is_local_drive_path(r"\\?\C:\x"));
        assert!(!is_local_drive_path("C:x"));
        assert!(!is_local_drive_path("C:"));
        assert!(!is_local_drive_path("1:\\x"));
        assert!(!is_local_drive_path("relative\\x"));
        assert!(!is_local_drive_path(""));
    }

    #[test]
    fn size_book_refuses_non_local_paths_and_never_queues_them() {
        let mut b = SizeBook::default();
        assert_eq!(b.lookup(r"\\nas\share\f.bin", 0), None);
        assert_eq!(b.lookup(r"\\?\UNC\nas\share\f.bin", 0), None);
        // names a helper could send (D75)
        assert_eq!(b.lookup(r"\\?\C:\f.bin", 0), None);
        assert_eq!(b.lookup(r"\\.\PhysicalDrive0", 0), None);
        assert_eq!(b.lookup(r"\Device\HarddiskVolume3\f.bin", 0), None);
        assert!(b.pending.is_empty());
        assert_eq!(b.cache.len(), 0);
    }

    #[test]
    fn with_helper_only_nothing_is_traced_here() {
        let options = SourceOptions {
            helper_only: true,
            ..SourceOptions::default()
        };
        let got = local_collector::<()>(options, |_| panic!("must not start"));
        assert_eq!(got, Err(EtwState::NeedsAdmin));
    }

    #[test]
    fn the_local_collector_passes_the_options_and_names_the_failures() {
        assert!(!SourceOptions::default().helper_only);
        for disk_io in [false, true] {
            let options = SourceOptions {
                disk_io,
                physical_level: !disk_io,
                helper_only: false,
            };
            assert_eq!(local_collector(options, |o| Ok(o.disk_io)), Ok(disk_io));
            assert_eq!(
                local_collector(options, |o| Ok(o.physical_level)),
                Ok(!disk_io)
            );
        }
        let fail = |e: EtwError| local_collector::<()>(SourceOptions::default(), |_| Err(e));
        assert_eq!(fail(EtwError::NotElevated), Err(EtwState::NeedsAdmin));
        let trace = EtwError::Trace("boom".into());
        let text = trace.to_string();
        assert_eq!(fail(trace), Err(EtwState::Failed(text)));
    }

    #[test]
    fn a_process_with_its_own_data_never_gets_a_helper() {
        let src = Source::new(true);
        let plan = HelperPlan {
            args: diskwatch_ipc::collector::new_launch_args().unwrap(),
            launcher: Box::new(|_| panic!("never started")),
            policy: diskwatch_ipc::collector::ClientPolicy::strict(std::path::Path::new("C:\\x")),
            timing: Default::default(),
        };
        assert!(!src.connect_helper(plan).unwrap());
        assert_eq!(src.etw_state(), EtwState::Demo);
    }

    /// Remembers the settling time it was given.
    struct SettleSpy(Arc<std::sync::atomic::AtomicU64>);

    impl AlertEngine for SettleSpy {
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
        fn set_settle_secs(&mut self, secs: u64) {
            self.0.store(secs, Ordering::SeqCst);
        }
    }

    #[test]
    fn connecting_a_helper_makes_the_watchdog_wait_for_late_rows() {
        let src = Source::fixed_state(EtwState::NeedsAdmin, Vec::new());
        let settle = Arc::new(std::sync::atomic::AtomicU64::new(0));
        *src.watch.lock().unwrap() = Box::new(SettleSpy(Arc::clone(&settle)));
        let plan = HelperPlan {
            args: diskwatch_ipc::collector::new_launch_args().unwrap(),
            launcher: Box::new(|_| Err(diskwatch_ipc::collector::proto::Fault::LaunchCancelled)),
            policy: diskwatch_ipc::collector::ClientPolicy::strict(std::path::Path::new("C:\\x")),
            timing: Default::default(),
        };
        assert!(src.connect_helper(plan).unwrap());
        assert_eq!(settle.load(Ordering::SeqCst), SETTLE_SECS);
    }

    #[test]
    fn the_real_watchdog_takes_the_settling_time_through_the_engine() {
        let alerts_after = |settle: u64| {
            let mut engine: Box<dyn AlertEngine> = Box::new(Watchdog::new(demo_watch_config()));
            engine.set_settle_secs(settle);
            let mut agg = Aggregator::new(live_config());
            for sec in 1000..1200 {
                agg.record(&IoEvent {
                    ts_ms: sec * 1000,
                    disk: 0,
                    pid: 1,
                    process: "a.exe".into(),
                    file: None,
                    kind: IoKind::Write,
                    bytes: 64 * 1024 * 1024,
                    latency_us: None,
                    volume: None,
                });
                engine.observe((sec + 1) * 1000, &agg, &DemoLabeler, &|_| None);
            }
            engine.alerts().len()
        };
        assert!(alerts_after(0) > 0);
        // nothing is old enough to be read yet
        assert_eq!(alerts_after(10_000), 0);
    }

    #[test]
    fn size_book_miss_queues_once_and_never_blocks() {
        let mut b = SizeBook::default();
        assert_eq!(b.lookup(r"C:\a", 0), None);
        assert_eq!(b.lookup(r"C:\a", 1), None);
        assert_eq!(b.lookup(r"C:\b", 1), None);
        assert_eq!(b.take_pending(), [r"C:\a", r"C:\b"]);
        assert!(b.take_pending().is_empty());
    }

    #[test]
    fn size_book_pending_queue_is_bounded() {
        let mut b = SizeBook::default();
        for i in 0..(SIZE_PENDING_MAX + 50) {
            b.lookup(&format!(r"C:\f{i}"), 0);
        }
        assert_eq!(b.pending.len(), SIZE_PENDING_MAX);
    }

    #[test]
    fn resolve_pending_fills_the_cache_and_skips_non_fixed_drives() {
        let book = Mutex::new(SizeBook::default());
        for p in [r"C:\a", r"Z:\net", r"C:\gone"] {
            book.lock().unwrap().lookup(p, 100);
        }
        let asked = std::cell::RefCell::new(Vec::new());
        resolve_pending(&book, 100, &|p| p.starts_with("C:"), &|p| {
            asked.borrow_mut().push(p.to_string());
            sized((p == r"C:\a").then_some(64))
        });
        // the network drive was never asked about
        assert_eq!(*asked.borrow(), [r"C:\a", r"C:\gone"]);
        let mut b = book.lock().unwrap();
        assert_eq!(b.lookup(r"C:\a", 101), Some(64));
        assert_eq!(b.lookup(r"Z:\net", 101), None);
        assert_eq!(b.lookup(r"C:\gone", 101), None);
        // all three are now answered from the cache: nothing is queued again
        assert!(b.pending.is_empty());
    }

    #[test]
    fn resolve_pending_runs_the_blocking_calls_without_the_book_lock() {
        let book = Mutex::new(SizeBook::default());
        book.lock().unwrap().lookup(r"C:\a", 0);
        resolve_pending(&book, 0, &|_| true, &|_| {
            assert!(book.try_lock().is_ok(), "lock held during a blocking call");
            sized(Some(1))
        });
        assert_eq!(book.lock().unwrap().lookup(r"C:\a", 1), Some(1));
    }

    fn sized(len: Option<u64>) -> FileStat {
        FileStat { len, times: None }
    }

    /// A look whose change time lands at `changed_ms` on the watchdog's clock.
    fn looked(len: Option<u64>, changed_ms: Option<u64>) -> FileStat {
        use std::time::UNIX_EPOCH;
        let now_ms = 100_000_000;
        FileStat {
            len,
            times: changed_ms.map(|at| FileTimes {
                modified: Some(UNIX_EPOCH + Duration::from_millis(at)),
                created: None,
                sys_now: UNIX_EPOCH + Duration::from_millis(now_ms),
                now_ms,
            }),
        }
    }

    #[test]
    fn the_change_time_is_refreshed_apart_from_the_size_and_queued_once() {
        let book = Mutex::new(SizeBook::default());
        let path = r"C:\f";
        let ask = |now| book.lock().unwrap().facts(path, now);
        let answer = |now, len, changed_ms| {
            let stats = std::cell::Cell::new(0);
            resolve_pending(&book, now, &|_| true, &|_| {
                stats.set(stats.get() + 1);
                looked(len, changed_ms)
            });
            stats.get()
        };
        assert_eq!(ask(0), FileFacts::default());
        assert_eq!(answer(0, Some(10), Some(5)), 1);
        let first = FileFacts {
            len: Some(10),
            changed_ms: Some(5),
        };
        assert_eq!(ask(CHANGED_TTL_MS - 1), first);
        assert_eq!(answer(CHANGED_TTL_MS - 1, Some(99), Some(99)), 0);
        // Due: the old values are served (never an "unknown" tick), one question is queued.
        for t in 0..5 {
            assert_eq!(ask(CHANGED_TTL_MS + t), first);
        }
        assert_eq!(answer(CHANGED_TTL_MS + 5, Some(999), Some(20_000)), 1);
        // Only the change time moved: the size keeps its own ten minutes.
        let second = FileFacts {
            len: Some(10),
            changed_ms: Some(20_000),
        };
        assert_eq!(ask(CHANGED_TTL_MS + 6), second);
        // A vanished file keeps what was seen of it.
        assert_eq!(ask(3 * CHANGED_TTL_MS), second);
        assert_eq!(answer(3 * CHANGED_TTL_MS, None, None), 1);
        assert_eq!(ask(3 * CHANGED_TTL_MS + 1), second);
        // The size expires when it did before: unknown, while the change time stays.
        let later = ask(SIZE_CACHE_TTL_MS);
        assert_eq!((later.len, later.changed_ms), (None, Some(20_000)));
        assert_eq!(answer(SIZE_CACHE_TTL_MS, Some(11), Some(30_000)), 1);
        assert_eq!(ask(SIZE_CACHE_TTL_MS + 1).len, Some(11));
    }

    #[test]
    fn the_size_worker_reads_real_files() {
        let dir = std::env::temp_dir().join(format!("dw-gui-stat-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("a.bin");
        std::fs::write(&file, [0u8; 7]).unwrap();
        let path = file.to_string_lossy().into_owned();
        let folder = dir.to_string_lossy().into_owned();
        let before = now_ms();
        let book = Arc::new(Mutex::new(SizeBook::default()));
        book.lock().unwrap().facts(&path, before);
        book.lock().unwrap().facts(&folder, before);
        let stop = Arc::new(AtomicBool::new(false));
        let worker = {
            let (book, stop) = (Arc::clone(&book), Arc::clone(&stop));
            std::thread::spawn(move || size_loop(book, stop))
        };
        let known = |p: &str| book.lock().unwrap().cache.peek(p, now_ms()).is_some();
        let begun = std::time::Instant::now();
        while !(known(&path) && known(&folder)) && begun.elapsed() < Duration::from_secs(30) {
            std::thread::sleep(Duration::from_millis(10));
        }
        stop.store(true, Ordering::Relaxed);
        worker.join().unwrap();
        let after = now_ms();
        let got = book.lock().unwrap().facts(&path, after);
        let of_folder = book.lock().unwrap().facts(&folder, after);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(got.len, Some(7));
        assert!(
            got.changed_ms
                .is_some_and(|at| at <= after && at + 60_000 > before),
            "{got:?}"
        );
        assert_eq!(
            of_folder.changed_ms, None,
            "a folder has no change to report"
        );
        assert_eq!(fs_stat(&format!("{path}.gone")), FileStat::default());
    }

    #[test]
    fn a_drive_that_is_not_fixed_is_not_asked_when_the_change_time_is_due() {
        let book = Mutex::new(SizeBook::default());
        book.lock().unwrap().facts(r"Z:\f", 0);
        resolve_pending(&book, 0, &|_| false, &|_| panic!("asked"));
        book.lock().unwrap().facts(r"Z:\f", CHANGED_TTL_MS);
        resolve_pending(&book, CHANGED_TTL_MS, &|_| false, &|_| panic!("asked"));
    }

    #[test]
    fn the_tick_hands_the_change_time_to_the_watchdog() {
        let (src, seen) = rec_source(r"C:\f");
        src.snapshot_at(5, 1_000);
        resolve_pending(&src.sizes, 1_000, &|_| true, &|_| looked(Some(3), Some(77)));
        src.snapshot_at(5, 2_000);
        assert_eq!(
            seen.lock().unwrap().local_facts,
            Some(FileFacts {
                len: Some(3),
                changed_ms: Some(77)
            })
        );
    }

    #[test]
    fn size_cache_hits_expire_with_the_injected_clock_and_cache_none() {
        let mut c = FileSizeCache::default();
        assert_eq!(c.peek(r"C:\a", 0), None);
        c.insert(r"C:\a", 1_000, Some(7));
        assert_eq!(
            c.peek(r"C:\a", 1_000 + SIZE_CACHE_TTL_MS - 1),
            Some(Some(7))
        );
        assert_eq!(c.peek(r"C:\a", 1_000 + SIZE_CACHE_TTL_MS), None);
        // unknown is cached too
        c.insert(r"C:\gone", 0, None);
        assert_eq!(c.peek(r"C:\gone", 10), Some(None));
    }

    #[test]
    fn size_cache_is_bounded_and_prefers_dropping_expired_then_oldest() {
        let mut c = FileSizeCache::default();
        for i in 0..SIZE_CACHE_MAX {
            c.insert(&format!(r"C:\f{i}"), i as u64, Some(1));
        }
        assert_eq!(c.len(), SIZE_CACHE_MAX);
        // all fresh: the oldest (f0) goes, size stays at the bound
        c.insert(r"C:\new", 5_000, Some(2));
        assert_eq!(c.len(), SIZE_CACHE_MAX);
        assert_eq!(c.peek(r"C:\f0", 5_001), None, "oldest entry was evicted");
        assert_eq!(c.peek(r"C:\f1", 5_001), Some(Some(1)));
        // far in the future everything is expired: they are purged in one go
        c.insert(r"C:\late", 10 * SIZE_CACHE_TTL_MS, Some(3));
        assert_eq!(c.len(), 1);
        // many more inserts than the bound never grow it
        for i in 0..(3 * SIZE_CACHE_MAX) {
            c.insert(&format!(r"C:\g{i}"), 11 * SIZE_CACHE_TTL_MS, None);
            assert!(c.len() <= SIZE_CACHE_MAX);
        }
    }

    #[test]
    fn garbage_is_not_a_fixed_drive() {
        assert!(!is_fixed_drive(""));
        assert!(!is_fixed_drive(r"\\nas\share"));
        assert!(!is_fixed_drive(r"1:\x"));
    }

    #[derive(Default)]
    struct Fake {
        observed: Vec<u64>,
        sized: Option<Option<u64>>,
        new: Vec<Alert>,
        active: Vec<Alert>,
    }

    impl AlertEngine for Fake {
        fn observe(
            &mut self,
            now_ms: u64,
            _agg: &Aggregator,
            labeler: &dyn ProcessLabeler,
            file_size: &dyn Fn(&str) -> Option<u64>,
        ) {
            self.observed.push(now_ms);
            assert_eq!(
                labeler.label(4360, "svchost.exe").as_deref(),
                Some("camsvc")
            );
            self.sized = Some(file_size(r"\\nas\share\x"));
        }
        fn alerts(&self) -> Vec<Alert> {
            self.active.clone()
        }
        fn take_new(&mut self) -> Vec<Alert> {
            std::mem::take(&mut self.new)
        }
        fn dismiss(&mut self, _key: &str, _now_ms: u64) {}
        fn ignore_process(&mut self, _image: &str) {}
    }

    fn an_alert() -> Alert {
        Alert {
            key: "k".into(),
            severity: diskwatch_core::report::Severity::Warning,
            code: "sustained_io",
            disk: 0,
            process: "svchost.exe".into(),
            pid: 4360,
            label: None,
            file: None,
            title: "t".into(),
            detail: "d".into(),
            suggestion: None,
            first_seen_ms: 0,
            last_seen_ms: 0,
            cache_served: None,
            params: None,
            top_files: Vec::new(),
            top_files_secs: 0,
        }
    }

    #[test]
    fn tick_observes_once_with_the_given_clock_and_returns_both_lists() {
        let agg = Aggregator::new(Config::default());
        let mut f = Fake {
            new: vec![an_alert()],
            active: vec![an_alert()],
            ..Fake::default()
        };
        let (active, new) = tick_watchdog(&mut f, 123_456, &agg, &DemoLabeler, &|_| None);
        assert_eq!(f.observed, vec![123_456]);
        assert_eq!((active.len(), new.len()), (1, 1));
        // the size closure given to the engine is the caller's
        assert_eq!(f.sized, Some(None));
        // new alerts are taken once
        let (_, new2) = tick_watchdog(&mut f, 124_456, &agg, &DemoLabeler, &|_| None);
        assert!(new2.is_empty());
        assert_eq!(f.observed, vec![123_456, 124_456]);
    }

    #[test]
    fn demo_labeler_only_knows_the_demo_service_host() {
        assert_eq!(
            DemoLabeler.label(4360, "svchost.exe").as_deref(),
            Some("camsvc")
        );
        assert_eq!(DemoLabeler.label(1040, "svchost.exe"), None);
    }

    #[test]
    fn demo_config_is_short_and_sensitive() {
        let c = demo_watch_config();
        assert_eq!(c.window_secs, 60);
        assert_eq!(c.sustained_warn_bps, 1024.0 * 1024.0);
        assert_eq!(c.repeat_read_bytes, 32 * 1024 * 1024);
    }

    #[test]
    fn demo_reads_the_warp_executable_through_svchost_at_a_few_mib_per_second() {
        let mut d = Demo::new();
        let now = 10_000_000;
        d.step(now);
        let files = d
            .agg
            .top_files(0, now, 30, SortBy::Bytes, 50, &Filter::default());
        let warp = files
            .iter()
            .find(|f| f.path.ends_with("warp-svc.exe"))
            .expect("demo warp-svc.exe row");
        let per_sec = warp.counters.read_bytes / 30;
        assert!(
            (2_000_000..12_000_000).contains(&per_sec),
            "{per_sec} bytes/s"
        );
        let procs = d
            .agg
            .top_processes(0, now, 30, SortBy::Bytes, 50, &Filter::default());
        assert!(procs
            .iter()
            .any(|p| p.pid == 4360 && &*p.process == "svchost.exe"));
    }

    /// Everything a `Rec` engine saw, shared with the test.
    #[derive(Default)]
    struct Seen {
        observed: Vec<u64>,
        config: Option<WatchConfig>,
        camsvc_label: Option<Option<String>>,
        unc_size: Option<Option<u64>>,
        local_size: Option<Option<u64>>,
        local_facts: Option<FileFacts>,
        dismissed: Vec<(String, u64)>,
        /// Every config the engine was given by `set_config`.
        swapped: Vec<WatchConfig>,
        ignored: Vec<String>,
        alerts: Vec<Alert>,
        taken: usize,
    }

    struct Rec {
        seen: Arc<Mutex<Seen>>,
        probe: String,
    }

    impl AlertEngine for Rec {
        fn observe(
            &mut self,
            now_ms: u64,
            _agg: &Aggregator,
            labeler: &dyn ProcessLabeler,
            file_size: &dyn Fn(&str) -> Option<u64>,
        ) {
            let mut s = self.seen.lock().unwrap();
            s.observed.push(now_ms);
            s.camsvc_label = Some(labeler.label(DEMO_SVCHOST_PID, "svchost.exe"));
            s.unc_size = Some(file_size(r"\\nas\share\x"));
            s.local_size = Some(file_size(&self.probe));
        }
        fn observe_files(
            &mut self,
            now_ms: u64,
            agg: &Aggregator,
            labeler: &dyn ProcessLabeler,
            file_facts: &dyn Fn(&str) -> FileFacts,
            _disk_reads: &dyn Fn(u32, u64) -> Option<u64>,
        ) {
            self.seen.lock().unwrap().local_facts = Some(file_facts(&self.probe));
            self.observe(now_ms, agg, labeler, &|p| file_facts(p).len);
        }
        fn alerts(&self) -> Vec<Alert> {
            self.seen.lock().unwrap().alerts.clone()
        }
        fn take_new(&mut self) -> Vec<Alert> {
            let mut s = self.seen.lock().unwrap();
            s.taken += 1;
            s.alerts.clone()
        }
        fn dismiss(&mut self, key: &str, now_ms: u64) {
            self.seen
                .lock()
                .unwrap()
                .dismissed
                .push((key.to_string(), now_ms));
        }
        fn ignore_process(&mut self, image: &str) {
            self.seen.lock().unwrap().ignored.push(image.to_string());
        }
        fn set_config(&mut self, cfg: WatchConfig) {
            self.seen.lock().unwrap().swapped.push(cfg);
        }
    }

    fn rec_source(probe: &str) -> (Source, Arc<Mutex<Seen>>) {
        let seen = Arc::new(Mutex::new(Seen::default()));
        let (s2, probe) = (Arc::clone(&seen), probe.to_string());
        let src = Source::demo(move |c| {
            s2.lock().unwrap().config = Some(c);
            Box::new(Rec { seen: s2, probe })
        });
        (src, seen)
    }

    #[test]
    fn demo_source_uses_the_demo_config_and_labeler_and_passes_the_clock() {
        let (src, seen) = rec_source(r"C:\nope");
        let snap = src.snapshot_at(5, 10_000_000);
        assert_eq!(snap.disks.len(), 3);
        let s = seen.lock().unwrap();
        assert_eq!(s.observed, [10_000_000]);
        let c = s.config.as_ref().expect("config");
        let d = demo_watch_config();
        assert_eq!(c.window_secs, d.window_secs);
        assert_eq!(c.sustained_warn_bps, d.sustained_warn_bps);
        assert_eq!(c.repeat_read_bytes, d.repeat_read_bytes);
        assert_eq!(s.camsvc_label, Some(Some("camsvc".to_string())));
    }

    #[test]
    fn demo_snapshot_carries_a_gap_per_disk_over_the_asked_window() {
        use diskwatch_core::reconcile::PhysicalSource;
        let (src, _) = rec_source(r"C:\nope");
        let snap = src.snapshot_at(5, 10_000_000);
        assert_eq!(snap.disks.len(), 3);
        for d in &snap.disks {
            let g = d
                .gap
                .unwrap_or_else(|| panic!("disk {} has no gap", d.disk));
            assert_eq!(g.window_secs, 5);
            // the demo has no separate physical measurement: its PDH-like history is the
            // aggregator's own bytes, so the two sides agree exactly
            assert_eq!(g.source, PhysicalSource::Pdh);
            let t = g.total();
            assert_eq!(t.file_bytes, t.physical_bytes);
            assert_eq!(t.gap_bytes, 0);
        }
        // another window is used as asked
        let snap = src.snapshot_at(2, 10_000_000);
        assert!(snap
            .disks
            .iter()
            .all(|d| d.gap.is_some_and(|g| g.window_secs == 2)));
    }

    #[test]
    fn the_live_aggregator_keeps_as_long_as_the_pdh_history() {
        let c = live_config();
        assert_eq!(c.history_secs, HISTORY_SECS as u64);
        assert_eq!(c.max_keys_per_bucket, Config::default().max_keys_per_bucket);
    }

    #[test]
    fn the_export_note_states_the_row_limit_in_every_language() {
        use crate::i18n::{t, Lang, Text};
        for lang in Lang::ALL {
            let note = t(lang, Text::ExportNote);
            assert!(note.contains(&EXPORT_TOP.to_string()), "{lang:?}: {note}");
        }
    }

    #[test]
    fn disk_io_is_off_in_the_default_options() {
        assert!(!SourceOptions::default().disk_io);
    }

    #[test]
    fn tick_returns_the_engine_lists_in_the_snapshot() {
        let (src, seen) = rec_source(r"C:\nope");
        seen.lock().unwrap().alerts = vec![an_alert()];
        let snap = src.snapshot_at(5, 10_000_000);
        assert_eq!(snap.alerts.len(), 1);
        assert_eq!(snap.new_alerts.len(), 1);
    }

    #[test]
    fn set_watch_config_reaches_the_engine() {
        let (src, seen) = rec_source(r"C:\nope");
        assert!(seen.lock().unwrap().swapped.is_empty());
        src.set_watch_config(Profile::Nvme.watch_config());
        let s = seen.lock().unwrap();
        assert_eq!(s.swapped.len(), 1);
        assert_eq!(
            s.swapped[0].sustained_warn_bps,
            Profile::Nvme.watch_config().sustained_warn_bps
        );
    }

    #[test]
    fn a_demo_source_keeps_its_own_thresholds_whatever_the_profile() {
        let (src, seen) = rec_source(r"C:\nope");
        src.set_profile(Profile::Nvme);
        src.set_profile(Profile::Standard);
        assert!(seen.lock().unwrap().swapped.is_empty());
    }

    #[test]
    fn profile_config_is_the_profile_outside_the_demo_and_nothing_inside_it() {
        assert!(profile_watch_config(true, Profile::Nvme).is_none());
        assert!(profile_watch_config(true, Profile::Standard).is_none());
        let n = profile_watch_config(false, Profile::Nvme).expect("config");
        assert_eq!(
            n.sustained_warn_bps,
            Profile::Nvme.watch_config().sustained_warn_bps
        );
        let s = profile_watch_config(false, Profile::Standard).expect("config");
        assert_eq!(
            s.sustained_warn_bps,
            WatchConfig::default().sustained_warn_bps
        );
        assert_eq!(s.window_secs, WatchConfig::default().window_secs);
    }

    #[test]
    fn a_real_watchdog_behind_the_trait_object_takes_the_swap() {
        let mut wd = Watchdog::new(WatchConfig::default());
        AlertEngine::set_config(&mut wd, Profile::Nvme.watch_config());
        assert_eq!(
            wd.config().sustained_warn_bps,
            Profile::Nvme.watch_config().sustained_warn_bps
        );
        // the trait default is a no-op for fakes: it must not panic
        struct Plain;
        impl AlertEngine for Plain {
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
        Plain.set_config(WatchConfig::default());
    }

    #[test]
    fn readonly_snapshot_reads_alerts_without_ticking_or_consuming() {
        let (src, seen) = rec_source(r"C:\nope");
        seen.lock().unwrap().alerts = vec![an_alert()];
        let snap = src.snapshot_readonly(5);
        assert_eq!(snap.disks.len(), 3);
        assert_eq!(snap.alerts.len(), 1);
        assert!(snap.new_alerts.is_empty());
        assert_eq!(src.alerts_now().len(), 1);
        let s = seen.lock().unwrap();
        assert!(s.observed.is_empty(), "the watchdog was ticked");
        assert_eq!(s.taken, 0, "new alerts were consumed");
        assert_eq!(src.etw_state(), EtwState::Demo);
    }

    #[test]
    fn size_closure_is_cache_only_and_refuses_unc() {
        // A real file: the closure must NOT read it on the calling thread.
        let path = std::env::temp_dir().join(format!("dw-gui-size-{}.bin", std::process::id()));
        std::fs::write(&path, [0u8; 123]).unwrap();
        let p = path.to_string_lossy().to_string();
        let (src, seen) = rec_source(&p);
        src.snapshot_at(5, 10_000_000);
        let _ = std::fs::remove_file(&path);
        let s = seen.lock().unwrap();
        assert_eq!(s.unc_size, Some(None));
        assert_eq!(s.local_size, Some(None), "metadata was read on the tick");
        let b = src.sizes.lock().unwrap();
        assert_eq!(b.pending, [p], "the miss is queued for the worker");
    }

    #[test]
    fn history_export_is_empty_until_there_is_data_and_never_writes_paths_by_default() {
        let src = Source::demo(|c| Box::new(Watchdog::new(c)));
        // nothing collected yet: no history, nothing to export
        assert!(!src.has_history());
        assert!(src.export_history(ExportFormat::Csv, true).is_none());
        let _ = src.snapshot(60); // the demo steps and fills its aggregator
        assert!(src.has_history());
        let off = src.export_history(ExportFormat::Csv, false).unwrap();
        assert!(off.starts_with("disk,kind,name,"), "{off}");
        assert!(!off.contains(",file,"), "{off}");
        assert!(
            off.contains(",history,"),
            "history rows are part of the export"
        );
        let on = src.export_history(ExportFormat::Csv, true).unwrap();
        assert!(on.contains(",file,"), "{on}");
        let json = src.export_history(ExportFormat::Json, false).unwrap();
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(v["paths_included"], false);
        assert_eq!(v["window_secs"], HISTORY_SECS as u64);
        assert_eq!(v["disks"].as_array().unwrap().len(), DEMO_DISKS.len());
        assert!(v["disks"][0]["files"].as_array().unwrap().is_empty());
        assert!(!v["disks"][0]["history"].as_array().unwrap().is_empty());
    }

    #[test]
    fn a_source_without_a_collector_has_nothing_to_export() {
        let src = Source::fixed_state(EtwState::NeedsAdmin, Vec::new());
        assert!(!src.has_history());
        assert!(src.export_history(ExportFormat::Json, true).is_none());
    }

    #[test]
    fn history_export_options_cover_everything_and_nothing_else() {
        let o = history_export_options(5000, true);
        assert_eq!((o.now_ms, o.secs, o.top), (5000, 120, EXPORT_TOP));
        assert!(o.include_paths && !o.summary);
        assert!(o.disk.is_none() && o.volume.is_none());
        assert_eq!(o.by, SortBy::Bytes);
        assert!(!history_export_options(0, false).include_paths);
    }

    #[test]
    fn the_demo_source_starts_no_thread_and_never_answers_file_sizes() {
        // The deterministic test setup (D58): no PDH / space / size worker exists in the demo,
        // so a file size is always "unknown" and nothing depends on how fast a thread runs.
        let src = Source::demo(|c| Box::new(Watchdog::new(c)));
        assert!(src.thread.is_none());
        let _ = src.snapshot(60);
        crate::clock::advance(10_000);
        let _ = src.snapshot(60);
        let mut book = src.sizes.lock().unwrap();
        assert_eq!(book.lookup(r"C:\x\y.bin", now_ms()), None);
        assert_eq!(book.lookup(r"C:\x\y.bin", now_ms()), None, "still unknown");
    }

    #[test]
    fn dismiss_and_ignore_reach_the_engine_with_their_arguments() {
        let (src, seen) = rec_source(r"C:\nope");
        let before = now_ms();
        src.dismiss_alert("sustained:4360");
        src.ignore_process("backup.exe");
        let after = now_ms();
        let s = seen.lock().unwrap();
        assert_eq!(s.dismissed.len(), 1);
        assert_eq!(s.dismissed[0].0, "sustained:4360");
        assert!((before..=after).contains(&s.dismissed[0].1));
        assert_eq!(s.ignored, ["backup.exe"]);
    }

    #[test]
    fn demo_fills_three_separate_disks() {
        let mut d = Demo::new();
        let now = 10_000_000;
        d.step(now);
        let disks = d.disks(now);
        assert_eq!(disks.len(), 3);
        for x in &disks {
            assert_eq!(x.history.len(), HISTORY_SECS);
            assert!(
                x.history.iter().any(|(r, w)| r + w > 0.0),
                "disk {} idle",
                x.disk
            );
        }
        let files = d
            .agg
            .top_files(2, now, 30, SortBy::Bytes, 5, &Filter::default());
        assert!(
            files.iter().all(|f| f.path.starts_with("F:")),
            "disks mixed up"
        );
        // stepping again at the same time adds nothing
        let before = d.agg.disk_totals(0, now, 60).counters;
        d.step(now);
        assert_eq!(d.agg.disk_totals(0, now, 60).counters, before);
    }

    /// The REAL watchdog on the demo data: the camsvc-style situation (svchost.exe reading one
    /// 64 MB executable at ~5 MB/s) must raise an alert within two minutes, with the service name.
    #[test]
    fn demo_data_raises_the_camsvc_alert_with_the_real_watchdog() {
        let mut demo = Demo::new();
        let mut wd = Watchdog::new(demo_watch_config());
        let start_ms: u64 = 10_000_000_000;
        let mut first: Option<(u64, Vec<Alert>)> = None;
        for t in 0..150u64 {
            let now = start_ms + t * 1000;
            demo.step(now);
            let (_active, new) = tick_watchdog(&mut wd, now, &demo.agg, &DemoLabeler, &|_| None);
            if first.is_none() && !new.is_empty() {
                first = Some((t, new));
            }
        }
        let (t, new) = first.expect("no alert in 150 simulated seconds");
        assert!(t <= 120, "first alert only after {t} s");
        assert!(
            new.iter().any(|a| a.process == "svchost.exe"
                && a.label.as_deref() == Some("camsvc")
                && a.pid == 4360),
            "alerts: {new:?}"
        );
        // and it stays one alert per situation, not one per second
        let active = wd.alerts();
        let svc = active.iter().filter(|a| a.process == "svchost.exe").count();
        assert!((1..=2).contains(&svc), "svchost alerts: {svc}");
    }

    #[test]
    fn the_graph_ring_keeps_five_minutes_and_the_history_stays_two() {
        let mut ring = VecDeque::new();
        for i in 0..400u32 {
            push_history(&mut ring, (f64::from(i), 0.0));
        }
        assert_eq!(ring.len(), GRAPH_SECS);
        let (older, history) = split_history(&ring);
        assert_eq!((older.len(), history.len()), (180, HISTORY_SECS));
        assert_eq!((older[0].0, older[179].0), (100.0, 279.0));
        assert_eq!((history[0].0, history[119].0), (280.0, 399.0));
        // a short ring is all history
        let short: VecDeque<(f64, f64)> = (0..3).map(|_| (1.0, 1.0)).collect();
        let (older, history) = split_history(&short);
        assert_eq!((older.len(), history.len()), (0, 3));
    }

    #[test]
    fn active_only_picks_from_every_row_of_the_window_before_the_cut() {
        const HEAVY: usize = TABLE_ROWS + 100;
        let mut agg = Aggregator::new(Config {
            // the last names of the heavy second fold into a heavy `<other>`
            max_keys_per_bucket: HEAVY,
            ..live_config()
        });
        let put = |agg: &mut Aggregator, sec: u64, pid: u32, bytes: u64| {
            agg.record(&IoEvent {
                ts_ms: sec * 1000,
                disk: 0,
                pid,
                process: Arc::from("p"),
                file: Some(Arc::from(format!("C:\\f{pid}"))),
                kind: IoKind::Write,
                bytes,
                latency_us: None,
                volume: None,
            });
        };
        let heavy = u32::try_from(HEAVY).unwrap();
        for pid in 1..=heavy + 50 {
            put(&mut agg, 70, pid, 1_000_000);
        }
        put(&mut agg, 100, 9_999, 1);
        let t = disk_tables(&agg, 0, 100_500, 60, &[]);
        assert_eq!((t.procs.len(), t.files.len()), (TABLE_ROWS, TABLE_ROWS));
        // the stopped `<other>` ranks first, the running row below the cut
        assert!(t.procs.iter().any(|r| &*r.process == OTHER));
        assert!(t.files.iter().any(|r| &*r.path == OTHER));
        assert!(t.procs.iter().all(|r| r.pid != 9_999));
        assert!(t.files.iter().all(|r| r.pid != 9_999));
        let view = crate::view_opts::ViewChoice {
            active_only: true,
            ..Default::default()
        };
        let shown = crate::view_opts::view_tables(&t, view);
        let procs: Vec<u32> = shown.procs.iter().map(|r| r.pid).collect();
        let files: Vec<u32> = shown.files.iter().map(|r| r.pid).collect();
        assert_eq!((procs, files), (vec![9_999], vec![9_999]));
        // more running rows than a table holds: cut like any table
        for pid in 1..=heavy {
            put(&mut agg, 100, pid, 10);
        }
        let t = disk_tables(&agg, 0, 100_500, 60, &[]);
        assert_eq!(
            (t.active_procs.len(), t.active_files.len()),
            (TABLE_ROWS, TABLE_ROWS)
        );
    }

    #[test]
    fn the_demo_older_seconds_are_the_ones_before_the_history() {
        let mut demo = Demo::new();
        let now = 1_000_000u64;
        for sec in now - 310..=now {
            demo.step(sec * 1000);
        }
        // a peak at the oldest second of the graph, and a different one further in
        for (age, bytes) in [(299u64, 1u64 << 50), (200, 1 << 52)] {
            demo.long.record(&IoEvent {
                ts_ms: (now - age) * 1000,
                disk: 0,
                pid: 1,
                process: Arc::from("peak"),
                file: None,
                kind: IoKind::Read,
                bytes,
                latency_us: None,
                volume: None,
            });
        }
        let disks = demo.disks(now * 1000);
        let older = &disks[0].older;
        let peaks: Vec<(usize, bool)> = older
            .iter()
            .enumerate()
            .filter(|(_, (r, _))| *r >= (1u64 << 50) as f64)
            .map(|(i, (r, _))| (i, *r >= (1u64 << 52) as f64))
            .collect();
        assert_eq!(peaks, vec![(0, false), (99, true)]);
    }

    #[test]
    fn the_demo_keeps_older_seconds_for_the_graph_only() {
        let src = Source::new(true);
        let start = 10_000_000_000u64;
        src.snapshot_at(5, start);
        let mut snap = src.snapshot_at(5, start + 1000);
        for t in 2..=320u64 {
            snap = src.snapshot_at(5, start + t * 1000);
        }
        for d in &snap.disks {
            assert_eq!(d.history.len(), HISTORY_SECS);
            assert_eq!(d.older.len(), GRAPH_SECS - HISTORY_SECS);
            assert!(d.older.iter().all(|(r, w)| r + w > 0.0), "disk {}", d.disk);
        }
        // reports (AI, copy, bridge) do not grow with it
        let report = crate::report_build::build_report(&snap, 5);
        assert!(report.disks.iter().all(|d| d.history.len() == HISTORY_SECS));
    }

    #[test]
    fn active_rows_are_those_with_io_in_the_last_three_seconds() {
        let mut agg = Aggregator::new(live_config());
        let mut put = |sec: u64, pid: u32, file: &str| {
            agg.record(&IoEvent {
                ts_ms: sec * 1000,
                disk: 0,
                pid,
                process: Arc::from("p"),
                file: Some(Arc::from(file)),
                kind: IoKind::Read,
                bytes: 1,
                latency_us: None,
                volume: None,
            });
        };
        put(96, 1, "old");
        put(97, 2, "edge-out");
        put(98, 3, "edge-in");
        put(100, 4, "now");
        let a = ActiveKeys::of_disk(&agg, 0, 100_500, &Filter::default());
        let mut pids: Vec<u32> = a.procs.iter().map(|k| k.0).collect();
        pids.sort_unstable();
        assert_eq!(pids, vec![3, 4]);
        assert_eq!(a.files.len(), 2);
        assert!(a.files.contains(&(Arc::from("now"), 4, Arc::from("p"))));
        let other = ActiveKeys::of_disk(&agg, 7, 100_500, &Filter::default());
        assert!(other.procs.is_empty());
    }

    #[test]
    fn totals_exist_only_for_switched_on_disks_and_only_for_the_ui() {
        let src = Source::new(true);
        let start = 10_000_000_000u64;
        let snap = src.snapshot_at(5, start);
        assert!(
            snap.tables.values().all(|t| t.totals.is_none()),
            "off by default"
        );
        // reset while off does nothing
        src.reset_cumulative(0);
        src.set_cumulative(0, true);
        let snap = src.snapshot_at(5, start + 1000);
        assert!(snap.tables[&0].totals.is_some());
        assert!(snap.tables[&1].totals.is_none());
        let first = snap.tables[&0].totals.as_ref().unwrap().secs;
        assert!(first >= 60, "the kept history counts: {first}");
        // other threads (the bridge) neither get them nor move them on
        let other = src.snapshot_inner(5, start + 1000, false);
        assert!(other.tables.values().all(|t| t.totals.is_none()));
        let snap = src.snapshot_at(5, start + 2000);
        let t = snap.tables[&0].totals.as_ref().unwrap();
        assert_eq!((t.secs, t.missed_secs), (first + 1, 0));
        src.reset_cumulative(0);
        let snap = src.snapshot_at(5, start + 3000);
        assert_eq!(snap.tables[&0].totals.as_ref().unwrap().secs, 0);
        src.set_cumulative(0, false);
        let snap = src.snapshot_at(5, start + 4000);
        assert!(snap.tables[&0].totals.is_none());
        // switched on again it starts over from what the history holds, not from before
        src.set_cumulative(0, true);
        let snap = src.snapshot_at(5, start + 5000);
        let t = snap.tables[&0].totals.as_ref().unwrap();
        assert!(t.secs <= HISTORY_SECS as u64 && !t.procs.is_empty());
    }

    #[test]
    fn totals_start_again_when_a_disk_number_or_letter_changes_hands() {
        let row = |disk: u32, letters: &[&str]| {
            diskwatch_pdh::DiskSample::new(disk, letters.iter().map(|l| l.to_string()).collect())
        };
        let src = Source::new(true);
        let mut now = 10_000_000_000u64;
        let panel = crate::volume_tabs::id(1, "D:").unwrap();
        let mut secs = |src: &Source, id: u32| {
            now += 1000;
            let mut snap = src.snapshot_at(5, now);
            crate::volume_tabs::split(&mut snap);
            let tb = match crate::volume_tabs::parts(id) {
                Some(_) => crate::volume_tabs::rows_mut(&mut snap.tables, id),
                None => snap.tables.get_mut(&id),
            };
            tb.and_then(|t| t.totals.as_ref().map(|t| t.secs))
        };
        let feed = |rows: Vec<diskwatch_pdh::DiskSample>| {
            src.pdh.lock().unwrap().apply_sample(0, rows);
        };
        feed(vec![row(0, &["C:"]), row(2, &["F:"])]);
        src.set_cumulative(0, true);
        src.set_cumulative(2, true);
        assert!(secs(&src, 2).is_some_and(|s| s >= 60));
        // one more letter, or one sample without the disk: the same disk
        feed(vec![row(0, &["C:"]), row(2, &["F:", "G:"])]);
        feed(vec![row(0, &["C:"])]);
        assert!(secs(&src, 2).is_some_and(|s| s >= 60));
        // another disk under the number at once
        feed(vec![row(0, &["C:"]), row(2, &["H:"])]);
        assert_eq!(secs(&src, 2), Some(0));
        assert!(secs(&src, 0).is_some_and(|s| s >= 60), "disk 0 stayed");
        // unplugged long enough to be forgotten
        src.reset_cumulative(0);
        src.set_cumulative(2, false);
        src.set_cumulative(2, true);
        assert!(secs(&src, 2).is_some_and(|s| s >= 60));
        for _ in 0..FORGET_AFTER {
            feed(vec![row(0, &["C:"])]);
        }
        assert_eq!(secs(&src, 2), Some(0));
        // a drive letter that went away takes its panel's totals with it
        src.set_cumulative(panel, true);
        assert!(secs(&src, panel).is_some_and(|s| s >= 60));
        src.pdh.lock().unwrap().stale_letters.insert("D:".into());
        assert_eq!(secs(&src, panel), Some(0));
        let mut g = PdhShared::default();
        let vol = |l: &str| diskwatch_pdh::VolumeSample::new(l.to_string());
        assert!(g.store_volume_samples::<()>(Ok(vec![vol("C:"), vol("D:")]), false));
        for _ in 0..FORGET_AFTER {
            assert!(g.store_volume_samples::<()>(Ok(vec![vol("C:")]), false));
        }
        assert_eq!(g.stale_letters.iter().collect::<Vec<_>>(), ["D:"]);
    }

    #[test]
    fn the_graph_ring_keeps_the_newest_graph_seconds() {
        let mut ring = VecDeque::new();
        for i in 0..GRAPH_SECS + 3 {
            push_history(&mut ring, (i as f64, 0.0));
            assert_eq!(ring.len(), (i + 1).min(GRAPH_SECS));
        }
        assert_eq!(ring.front(), Some(&(3.0, 0.0)));
    }

    #[test]
    fn demo_latencies_stay_in_their_range_and_grow_with_the_disk_number() {
        let mut d = Demo::new();
        for s in 1..200u64 {
            d.step(1_000_000 + s * 1000);
        }
        let end = 1_000_000 + 199_000;
        for disk in [0u32, 2] {
            let c = d.agg.disk_totals(disk, end, 120).counters;
            let mean = c.latency_us_sum / c.ops().max(1);
            // uniform in 300 .. 300 + 4000 * (disk + 1) microseconds
            let middle = 300 + 2_000 * (u64::from(disk) + 1);
            assert!(mean.abs_diff(middle) < 600, "disk {disk}: {mean}");
        }
    }
}
