//! Data source of the GUI: PDH sampling thread (per-disk graphs and Storage table, no admin),
//! the ETW collector (process and file tables, admin) or a synthetic demo.

use diskwatch::live::{disk_labels, now_ms, Live};
use diskwatch_core::aggregate::{FileRow, ProcessRow};
use diskwatch_core::watch::{Alert, ProcessLabeler, WatchConfig, Watchdog};
use diskwatch_core::{Aggregator, Config, Filter, IoEvent, IoKind, SortBy};
use diskwatch_etw::services::ServiceLabeler;
use diskwatch_etw::session::Error as EtwError;
use diskwatch_pdh::Sampler;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

/// Seconds of history kept for the graphs.
pub const HISTORY_SECS: usize = 120;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EtwState {
    Running,
    NeedsAdmin,
    Failed(String),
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
    /// `(read, write)` bytes per second, oldest first.
    pub history: Vec<(f64, f64)>,
}

/// Process and file rows of one disk (unfiltered; the UI filters and sorts).
#[derive(Clone, Default)]
pub struct DiskTables {
    pub procs: Vec<ProcessRow>,
    pub files: Vec<FileRow>,
}

pub struct Snapshot {
    pub disks: Vec<DiskInfo>,
    pub tables: HashMap<u32, DiskTables>,
    pub etw: EtwState,
    pub stats: String,
    /// Collector quality counters (0 in demo or without ETW).
    pub lost_events: u64,
    pub unnamed_events: u64,
    pub unmapped_events: u64,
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
    fn alerts(&self) -> Vec<Alert>;
    fn take_new(&mut self) -> Vec<Alert>;
}

impl AlertEngine for Watchdog {
    fn observe(
        &mut self,
        now_ms: u64,
        agg: &Aggregator,
        labeler: &dyn ProcessLabeler,
        file_size: &dyn Fn(&str) -> Option<u64>,
    ) {
        Watchdog::observe(self, now_ms, agg, labeler, file_size);
    }
    fn alerts(&self) -> Vec<Alert> {
        Watchdog::alerts(self)
    }
    fn take_new(&mut self) -> Vec<Alert> {
        Watchdog::take_new(self)
    }
}

/// One watchdog tick with an injected clock: feed the aggregator, return `(active, new)`.
pub fn tick_watchdog<E: AlertEngine>(
    engine: &mut E,
    now_ms: u64,
    agg: &Aggregator,
    labeler: &dyn ProcessLabeler,
    file_size: &dyn Fn(&str) -> Option<u64>,
) -> (Vec<Alert>, Vec<Alert>) {
    engine.observe(now_ms, agg, labeler, file_size);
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

/// Bounded, expiring cache of file sizes for the watchdog. `None` (unknown) is cached too, so a
/// vanished file is not asked about every second. Time is passed in.
#[derive(Default)]
pub struct FileSizeCache {
    /// path -> (time inserted in ms, size)
    map: HashMap<String, (u64, Option<u64>)>,
}

impl FileSizeCache {
    #[cfg(test)]
    fn len(&self) -> usize {
        self.map.len()
    }

    /// Size of `path`: from the cache while fresh, else from `lookup` (called only for local
    /// drive paths). Non-local paths answer `None` and are neither looked up nor cached.
    pub fn get(
        &mut self,
        path: &str,
        now_ms: u64,
        lookup: impl FnOnce(&str) -> Option<u64>,
    ) -> Option<u64> {
        if !is_local_drive_path(path) {
            return None;
        }
        if let Some((at, size)) = self.map.get(path) {
            if now_ms.saturating_sub(*at) < SIZE_CACHE_TTL_MS {
                return *size;
            }
        }
        let size = lookup(path);
        if self.map.len() >= SIZE_CACHE_MAX && !self.map.contains_key(path) {
            self.map
                .retain(|_, (at, _)| now_ms.saturating_sub(*at) < SIZE_CACHE_TTL_MS);
            if self.map.len() >= SIZE_CACHE_MAX {
                // still full: drop the oldest entry (ties broken by path, deterministic)
                let oldest = self
                    .map
                    .iter()
                    .min_by(|a, b| a.1 .0.cmp(&b.1 .0).then_with(|| a.0.cmp(b.0)))
                    .map(|(k, _)| k.clone());
                if let Some(k) = oldest {
                    self.map.remove(&k);
                }
            }
        }
        self.map.insert(path.to_string(), (now_ms, size));
        size
    }
}

fn fs_len(path: &str) -> Option<u64> {
    std::fs::metadata(path).ok().map(|m| m.len())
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

/// The demo has no service control manager: it only knows the one demo service host.
pub struct DemoLabeler;

impl ProcessLabeler for DemoLabeler {
    fn label(&self, pid: u32, _image: &str) -> Option<String> {
        (pid == DEMO_SVCHOST_PID).then(|| "camsvc".to_string())
    }
}

const DEMO_SVCHOST_PID: u32 = 4360;

#[derive(Default)]
struct PdhShared {
    latest: Vec<diskwatch_pdh::DiskSample>,
    hist: BTreeMap<u32, VecDeque<(f64, f64)>>,
    space: BTreeMap<u32, Option<(u64, u64)>>,
    /// Drive letters per disk, for the space thread.
    volumes: BTreeMap<u32, Vec<String>>,
    error: Option<String>,
}

enum Mode {
    Real(Box<Result<Live, EtwState>>),
    Demo(Mutex<Demo>),
}

pub struct Source {
    pdh: Arc<Mutex<PdhShared>>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    labels: HashMap<u32, String>,
    mode: Mode,
    watch: Mutex<Watchdog>,
    sizes: Mutex<FileSizeCache>,
    labeler: Box<dyn ProcessLabeler>,
}

impl Source {
    pub fn new(demo: bool) -> Self {
        let pdh = Arc::new(Mutex::new(PdhShared::default()));
        let stop = Arc::new(AtomicBool::new(false));
        if demo {
            return Self {
                pdh,
                stop,
                thread: None,
                labels: HashMap::new(),
                mode: Mode::Demo(Mutex::new(Demo::new())),
                watch: Mutex::new(Watchdog::new(demo_watch_config())),
                sizes: Mutex::new(FileSizeCache::default()),
                labeler: Box::new(DemoLabeler),
            };
        }
        let mode = Mode::Real(Box::new(
            match Live::start(Config {
                history_secs: HISTORY_SECS as u64,
                ..Config::default()
            }) {
                Ok(l) => Ok(l),
                Err(EtwError::NotElevated) => Err(EtwState::NeedsAdmin),
                Err(e) => Err(EtwState::Failed(e.to_string())),
            },
        ));
        let (p, s) = (Arc::clone(&pdh), Arc::clone(&stop));
        let thread = std::thread::spawn(move || pdh_loop(p, s));
        let (p2, s2) = (Arc::clone(&pdh), Arc::clone(&stop));
        // Detached on purpose: `GetDiskFreeSpaceExW` can block for a long time on a sleeping or
        // failing drive, and neither the UI nor `Drop` may wait for it.
        std::thread::spawn(move || space_loop(p2, s2));
        Self {
            pdh,
            stop,
            thread: Some(thread),
            labels: disk_labels(),
            mode,
            watch: Mutex::new(Watchdog::new(WatchConfig::default())),
            sizes: Mutex::new(FileSizeCache::default()),
            labeler: Box::new(ServiceLabeler::new()),
        }
    }

    /// Everything the UI needs for one frame: all disks and the tables of every disk.
    pub fn snapshot(&self, window: u64) -> Snapshot {
        let now = now_ms();
        let window = window.max(1);
        match &self.mode {
            Mode::Demo(d) => {
                let Ok(mut d) = d.lock() else {
                    return empty(EtwState::Demo);
                };
                d.step(now);
                let disks = d.disks(now);
                let tables = all_tables(&d.agg, &disks, now, window);
                let (alerts, new_alerts) = self.tick(&d.agg, now);
                Snapshot {
                    disks,
                    tables,
                    etw: EtwState::Demo,
                    stats: "demo data (synthetic)".into(),
                    lost_events: 0,
                    unnamed_events: 0,
                    unmapped_events: 0,
                    alerts,
                    new_alerts,
                }
            }
            Mode::Real(live) => {
                let disks = self.pdh_disks();
                match live.as_ref() {
                    Ok(l) => {
                        let (tables, alerts, new_alerts) = l
                            .with(|agg, n| {
                                let (a, na) = self.tick(agg, n);
                                (all_tables(agg, &disks, n, window), a, na)
                            })
                            .unwrap_or_default();
                        let cs = l.stats();
                        let (lost_events, unnamed_events, unmapped_events) =
                            cs.as_ref().map_or((0, 0, 0), |s| {
                                (
                                    s.etw_lost.unwrap_or(0).saturating_add(s.backpressure_drops),
                                    s.decode.unnamed,
                                    s.decode.unmapped,
                                )
                            });
                        let stats = cs
                            .map(|s| {
                                format!(
                                    "lost by ETW: {}   dropped: {}   unnamed: {}   unmapped: {}",
                                    s.etw_lost.map_or("?".to_string(), |v| v.to_string()),
                                    s.backpressure_drops,
                                    s.decode.unnamed,
                                    s.decode.unmapped
                                )
                            })
                            .unwrap_or_default();
                        Snapshot {
                            disks,
                            tables,
                            etw: EtwState::Running,
                            stats,
                            lost_events,
                            unnamed_events,
                            unmapped_events,
                            alerts,
                            new_alerts,
                        }
                    }
                    Err(state) => Snapshot {
                        disks,
                        tables: HashMap::new(),
                        etw: state.clone(),
                        stats: String::new(),
                        lost_events: 0,
                        unnamed_events: 0,
                        unmapped_events: 0,
                        alerts: Vec::new(),
                        new_alerts: Vec::new(),
                    },
                }
            }
        }
    }

    /// One watchdog tick at `now` (milliseconds). Returns `(active, new)` alerts.
    fn tick(&self, agg: &Aggregator, now: u64) -> (Vec<Alert>, Vec<Alert>) {
        let Ok(mut wd) = self.watch.lock() else {
            return (Vec::new(), Vec::new());
        };
        let sizes = &self.sizes;
        let size = |p: &str| sizes.lock().ok().and_then(|mut c| c.get(p, now, fs_len));
        tick_watchdog(&mut *wd, now, agg, self.labeler.as_ref(), &size)
    }

    /// The user dismissed the alert with this key (hidden for the watchdog's snooze time).
    pub fn dismiss_alert(&self, key: &str) {
        if let Ok(mut wd) = self.watch.lock() {
            wd.dismiss(key, now_ms());
        }
    }

    /// Never alert about this process image again (memory only).
    pub fn ignore_process(&self, image: &str) {
        if let Ok(mut wd) = self.watch.lock() {
            wd.ignore_process(image);
        }
    }

    fn pdh_disks(&self) -> Vec<DiskInfo> {
        let Ok(g) = self.pdh.lock() else {
            return Vec::new();
        };
        g.latest
            .iter()
            .map(|s| DiskInfo {
                disk: s.disk,
                label: if s.volumes.is_empty() {
                    self.labels.get(&s.disk).cloned().unwrap_or_default()
                } else {
                    s.volumes.join(" ")
                },
                read_bps: s.read_bytes_per_sec,
                write_bps: s.write_bytes_per_sec,
                queue: s.queue_length,
                latency_ms: s.sec_per_transfer * 1000.0,
                active_percent: s.active_percent,
                space: g.space.get(&s.disk).copied().flatten(),
                history: g
                    .hist
                    .get(&s.disk)
                    .map(|h| h.iter().copied().collect())
                    .unwrap_or_default(),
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

fn empty(etw: EtwState) -> Snapshot {
    Snapshot {
        disks: Vec::new(),
        tables: HashMap::new(),
        etw,
        stats: String::new(),
        lost_events: 0,
        unnamed_events: 0,
        unmapped_events: 0,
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
    let none = Filter::default();
    disks
        .iter()
        .map(|d| {
            (
                d.disk,
                DiskTables {
                    procs: agg.top_processes(d.disk, now, window, SortBy::Bytes, 500, &none),
                    files: agg.top_files(d.disk, now, window, SortBy::Bytes, 500, &none),
                },
            )
        })
        .collect()
}

fn pdh_loop(shared: Arc<Mutex<PdhShared>>, stop: Arc<AtomicBool>) {
    let mut sampler = match Sampler::new() {
        Ok(s) => s,
        Err(e) => {
            if let Ok(mut g) = shared.lock() {
                g.error = Some(e.to_string());
            }
            return;
        }
    };
    while !stop.load(Ordering::Relaxed) {
        match sampler.sample() {
            Ok(rows) if !rows.is_empty() => {
                if let Ok(mut g) = shared.lock() {
                    for r in &rows {
                        let h = g.hist.entry(r.disk).or_default();
                        h.push_back((r.read_bytes_per_sec, r.write_bytes_per_sec));
                        while h.len() > HISTORY_SECS {
                            h.pop_front();
                        }
                    }
                    for r in &rows {
                        g.volumes.insert(r.disk, r.volumes.clone());
                    }
                    g.latest = rows;
                    g.error = None;
                }
            }
            Ok(_) => {}
            Err(e) => {
                if let Ok(mut g) = shared.lock() {
                    g.error = Some(e.to_string());
                }
            }
        }
        // Sleep in small steps so Drop does not wait a whole second.
        for _ in 0..10 {
            if stop.load(Ordering::Relaxed) {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

/// Refresh free/total space every few seconds, OUTSIDE the shared lock: the syscall may block.
fn space_loop(shared: Arc<Mutex<PdhShared>>, stop: Arc<AtomicBool>) {
    const EVERY: Duration = Duration::from_secs(5);
    while !stop.load(Ordering::Relaxed) {
        let volumes: Vec<(u32, Vec<String>)> = match shared.lock() {
            Ok(g) => g.volumes.iter().map(|(d, v)| (*d, v.clone())).collect(),
            Err(_) => return,
        };
        for (disk, vols) in volumes {
            let each: Vec<Option<(u64, u64)>> = vols
                .iter()
                .map(|v| diskwatch_pdh::volume_space(v))
                .collect();
            let sum = diskwatch_pdh::sum_space(&each);
            if let Ok(mut g) = shared.lock() {
                g.space.insert(disk, sum);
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
        let from = self.last_sec.max(now.saturating_sub(HISTORY_SECS as u64));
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
                self.agg.record(&IoEvent {
                    latency_us: Some(latency),
                    ts_ms: sec * 1000 + 500,
                    disk,
                    pid,
                    process: Arc::from(proc_),
                    file: Some(Arc::from(file)),
                    kind,
                    bytes,
                });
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
                DiskInfo {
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
    use std::cell::Cell;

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
    fn size_cache_refuses_unc_and_never_calls_lookup_for_it() {
        let mut c = FileSizeCache::default();
        let calls = Cell::new(0);
        let r = c.get(r"\\nas\share\f.bin", 0, |_| {
            calls.set(calls.get() + 1);
            Some(5)
        });
        assert_eq!(r, None);
        assert_eq!(calls.get(), 0);
        assert_eq!(c.len(), 0);
    }

    #[test]
    fn size_cache_hits_expire_with_the_injected_clock_and_cache_none() {
        let mut c = FileSizeCache::default();
        let calls = Cell::new(0);
        let look = |size: Option<u64>| {
            let calls = &calls;
            move |_: &str| {
                calls.set(calls.get() + 1);
                size
            }
        };
        assert_eq!(c.get(r"C:\a", 1_000, look(Some(7))), Some(7));
        assert_eq!(
            c.get(r"C:\a", 1_000 + SIZE_CACHE_TTL_MS - 1, look(Some(9))),
            Some(7)
        );
        assert_eq!(calls.get(), 1, "fresh entry is served from the cache");
        // expired: asked again and the new answer replaces the old one
        assert_eq!(
            c.get(r"C:\a", 1_000 + SIZE_CACHE_TTL_MS, look(Some(9))),
            Some(9)
        );
        assert_eq!(calls.get(), 2);
        // a missing file is cached as unknown
        assert_eq!(c.get(r"C:\gone", 0, look(None)), None);
        assert_eq!(c.get(r"C:\gone", 10, look(Some(1))), None);
        assert_eq!(calls.get(), 3);
    }

    #[test]
    fn size_cache_is_bounded_and_prefers_dropping_expired_then_oldest() {
        let mut c = FileSizeCache::default();
        for i in 0..SIZE_CACHE_MAX {
            c.get(&format!(r"C:\f{i}"), i as u64, |_| Some(1));
        }
        assert_eq!(c.len(), SIZE_CACHE_MAX);
        // all fresh: the oldest (f0) goes, size stays at the bound
        c.get(r"C:\new", 5_000, |_| Some(2));
        assert_eq!(c.len(), SIZE_CACHE_MAX);
        let again = Cell::new(false);
        c.get(r"C:\f0", 5_001, |_| {
            again.set(true);
            Some(1)
        });
        assert!(again.get(), "oldest entry was evicted");
        assert_eq!(c.len(), SIZE_CACHE_MAX);
        // far in the future everything is expired: they are purged in one go
        c.get(r"C:\late", 10 * SIZE_CACHE_TTL_MS, |_| Some(3));
        assert_eq!(c.len(), 1);
        // many more inserts than the bound never grow it
        for i in 0..(3 * SIZE_CACHE_MAX) {
            c.get(&format!(r"C:\g{i}"), 11 * SIZE_CACHE_TTL_MS, |_| None);
            assert!(c.len() <= SIZE_CACHE_MAX);
        }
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

    #[test]
    fn dismiss_and_ignore_reach_the_watchdog_without_panicking() {
        let s = Source::new(true);
        s.dismiss_alert("nope");
        s.ignore_process("backup.exe");
        let snap = s.snapshot(5);
        assert_eq!(snap.disks.len(), 3);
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
}
