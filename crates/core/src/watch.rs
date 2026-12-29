//! Long-term watchdog: notices I/O that is harmless second by second but wrong over minutes
//! (a service re-reading the same executable forever, a process that never stops writing) and
//! turns it into alerts the user can act on. Pure: it only reads the `Aggregator` it is shown.
//!
//! Each completed second is read from the aggregator exactly once and folded into bounded
//! per-series windows (sparse: only seconds with traffic are stored). Two rules run on them:
//! `sustained_io` (a process keeps the disk busy) and `repeated_read` (a process re-reads the
//! same file again and again). Alerts clear with hysteresis and can be snoozed or ignored.

use crate::aggregate::{Aggregator, Filter, SortBy, OTHER, UNKNOWN_FILE};
use crate::cache::{classify, CacheClass, CacheEvidence};
use crate::report::Severity;
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::time::SystemTime;

/// Seconds that must be observed before anything is raised (also scaled by `window_secs / 5`).
pub const MIN_WARMUP_SECS: u64 = 60;
/// An alert clears after its metric stayed below `CLEAR_FRACTION` of the warning threshold for
/// this many consecutive seconds.
pub const CLEAR_SECS: u32 = 60;
/// See `CLEAR_SECS`.
pub const CLEAR_FRACTION: f64 = 0.7;
/// `repeated_read` becomes Critical at this multiple of `repeat_read_bytes`.
pub const CRITICAL_READ_MULTIPLE: u64 = 4;
/// A file series over `repeat_read_bytes` whose size is unknown is judged without a size on its
/// `SIZE_GRACE_SECS`-th consecutive evaluated tick (seconds); the ticks before that (this
/// minus one) give the caller time to resolve the size (the GUI does it asynchronously) and
/// neither raise nor clear anything.
pub const SIZE_GRACE_SECS: u32 = 3;
/// When the size stays unknown after the grace period (file deleted, access denied), only a read
/// of at least this multiple of `repeat_read_bytes` raises `repeated_read`.
pub const UNKNOWN_SIZE_MULTIPLE: u64 = CRITICAL_READ_MULTIPLE;
/// `observe` catches up at most this many missed seconds.
pub const MAX_CATCHUP_SECS: u64 = 60;
/// Rows read from the aggregator per disk and second.
pub const TOP_ROWS: usize = 50;
/// Over `max_series`, one place in this many goes to a series that would be too light to stay
/// but had traffic last, so that a new one can build up its history.
const NEW_SERIES_SHARE: usize = 5;
/// Most files kept with a `sustained_io` alert.
pub const MAX_ALERT_FILES: usize = 10;
/// Most cleared alerts remembered (memory only); the oldest goes first.
pub const MAX_ENDED_ALERTS: usize = 20;

/// Gives a human label to a process, e.g. `svchost.exe` -> `camsvc` (the services it hosts).
/// Implemented by the Windows layer.
pub trait ProcessLabeler {
    /// `Some("camsvc")` when there is something more precise than the image name.
    fn label(&self, pid: u32, image: &str) -> Option<String>;
}

/// Thresholds. The defaults are the product defaults; every value is a named, documented knob.
#[derive(Debug, Clone)]
pub struct WatchConfig {
    /// Length of the long window in seconds (default 300 = 5 minutes).
    pub window_secs: u64,
    /// A process whose average rate over the window reaches this (bytes per second) is worth a
    /// Warning (default 2 MB/s) ...
    pub sustained_warn_bps: f64,
    /// ... or a Critical (default 20 MB/s).
    pub sustained_crit_bps: f64,
    /// ... but only when it was active in at least this fraction of the window's seconds
    /// (default 0.8): a one-off copy is not "sustained".
    pub min_active_fraction: f64,
    /// A (process, file) pair that READ at least this many bytes over the window is a
    /// repeated-read candidate (default 256 MB).
    pub repeat_read_bytes: u64,
    /// When the file size is known, flag a repeated read once the bytes read are at least this
    /// many times the file size (default 10.0). Without a size (after `SIZE_GRACE_SECS`), the
    /// read must reach `UNKNOWN_SIZE_MULTIPLE` times `repeat_read_bytes`.
    pub repeat_read_ratio: f64,
    /// An alert that was dismissed stays quiet for this many seconds (default 3600).
    pub snooze_secs: u64,
    /// Keep at most this many (disk, process) and (process, file) series (default 500);
    /// the quietest are dropped first. Memory must stay bounded under any load.
    pub max_series: usize,
}

impl Default for WatchConfig {
    fn default() -> Self {
        Self {
            window_secs: 300,
            sustained_warn_bps: 2.0 * 1024.0 * 1024.0,
            sustained_crit_bps: 20.0 * 1024.0 * 1024.0,
            min_active_fraction: 0.8,
            repeat_read_bytes: 256 * 1024 * 1024,
            repeat_read_ratio: 10.0,
            snooze_secs: 3600,
            max_series: 500,
        }
    }
}

/// One file of the process behind a `sustained_io` alert, with the bytes moved in the window
/// the list was taken over. All ids of the image (and service label) are added together.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlertFile {
    /// The path, or `<unknown>` for the bytes no file name is known for.
    pub path: String,
    pub read_bytes: u64,
    pub write_bytes: u64,
}

/// Something the user should look at.
#[derive(Debug, Clone, PartialEq)]
pub struct Alert {
    /// Stable identity, e.g. `sustained_io:0:svchost.exe:camsvc` or
    /// `repeated_read:0:svchost.exe:C:\Program Files\X\x.exe`. Used to de-duplicate and to
    /// dismiss. Never changes while the same situation lasts.
    pub key: String,
    pub severity: Severity,
    /// `sustained_io`, `repeated_read`, or a disk-level preset code of `watch_presets`
    /// (`low_free_space`, `long_queue`, `busy_disk`).
    pub code: &'static str,
    pub disk: u32,
    /// Process image name, e.g. `svchost.exe`. Empty (and `pid` 0) for preset alerts.
    pub process: String,
    pub pid: u32,
    /// What `ProcessLabeler` said (hosted service names), when it said something.
    pub label: Option<String>,
    /// The file, for `repeated_read`.
    pub file: Option<String>,
    pub title: String,
    /// Numbers and duration: what was observed, in plain English.
    pub detail: String,
    /// What the user can try. Text only: diskwatch never runs it. `None` when there is no
    /// specific advice.
    pub suggestion: Option<String>,
    /// Milliseconds timestamps (the clock passed to `observe`).
    pub first_seen_ms: u64,
    pub last_seen_ms: u64,
    /// Extra information only (D49): whether the reads can have been served from the OS cache,
    /// judged against the disk's physical read bytes. `None` = unknown (no PDH data, or a
    /// write-dominated `sustained_io`). Never changes severity, ordering or whether it alerts.
    pub cache_served: Option<CacheEvidence>,
    /// The facts behind `detail` and `suggestion` (D56), so a front end can phrase them in
    /// its own language. `None` for alerts that did not come from `observe` (preset alerts of
    /// `watch_presets`, old peers, tests).
    /// The English strings are built from these very values, so the two cannot drift.
    pub params: Option<AlertParams>,
    /// For `sustained_io`: the files the process moved the most bytes in, taken when the alert
    /// was raised or escalated and kept as they were afterwards. The list can be incomplete:
    /// it holds at most `MAX_ALERT_FILES` and rows the aggregator folded into `<other>` have no
    /// process and are not in it. Memory only.
    pub top_files: Vec<AlertFile>,
    /// The seconds before that moment `top_files` was taken over; 0 when it was not taken.
    pub top_files_secs: u64,
}

impl Alert {
    /// The structured facts behind the texts, when known.
    pub fn params(&self) -> Option<&AlertParams> {
        self.params.as_ref()
    }
}

/// What `suggestion` tells the user to do (D56). Names are the ones already visible in the
/// English suggestion text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SuggestionKind {
    /// `Restart-Service <name>` from an elevated PowerShell (`svchost.exe` with one safe name).
    RestartService { name: String },
    /// `reader` keeps reading the program file `file_name`, which is not the reader itself.
    ProgramFileOther { file_name: String, reader: String },
    /// `image` keeps reading the same file: restart or update it.
    KeepsReadingSameFile { image: String },
    /// Look at what `image` is doing in Task Manager / Resource Monitor.
    CheckProcess { image: String },
}

/// The numbers (and the few names) the English `detail` and `suggestion` are built from.
/// Window lengths are seconds; byte counts are bytes; rates are bytes per second.
#[derive(Debug, Clone, PartialEq)]
pub enum AlertParams {
    SustainedIo {
        avg_bps: f64,
        read_bps: f64,
        write_bps: f64,
        /// 0.0..=1.0, the share of the window with any I/O.
        active_fraction: f64,
        window_secs: f64,
        /// Several hosted service names, only when there is more than one.
        hosted_services: Option<String>,
        suggestion: Option<SuggestionKind>,
    },
    RepeatedRead {
        read_bytes: u64,
        window_secs: f64,
        file_size: Option<u64>,
        /// `read_bytes / file_size`, when the size is known.
        ratio: Option<f64>,
        /// The file was modified or created after the first read second of the series ended,
        /// so the reads may not all be of the same contents (D97). `false` also when unknown:
        /// it never means the file did not change.
        modified_between_reads: bool,
        /// Distinct process ids of this image name seen reading the file in the window, a
        /// lower bound (D97). `None` when unknown or hidden.
        process_count: Option<u32>,
        suggestion: Option<SuggestionKind>,
    },
}

impl AlertParams {
    pub fn suggestion(&self) -> Option<&SuggestionKind> {
        match self {
            Self::SustainedIo { suggestion, .. } | Self::RepeatedRead { suggestion, .. } => {
                suggestion.as_ref()
            }
        }
    }

    /// The reduced form for anything that hides names or file details (the privacy rule of
    /// D56): numbers that the redacted text of today also keeps stay; everything that names a
    /// service, a file or a program (hosted services, suggestion) and everything that
    /// fingerprints a file (its size and the read/size ratio) is dropped.
    #[must_use]
    pub fn numbers_only(&self) -> Self {
        match self {
            Self::SustainedIo {
                avg_bps,
                read_bps,
                write_bps,
                active_fraction,
                window_secs,
                ..
            } => Self::SustainedIo {
                avg_bps: *avg_bps,
                read_bps: *read_bps,
                write_bps: *write_bps,
                active_fraction: *active_fraction,
                window_secs: *window_secs,
                hosted_services: None,
                suggestion: None,
            },
            Self::RepeatedRead {
                read_bytes,
                window_secs,
                ..
            } => Self::RepeatedRead {
                read_bytes: *read_bytes,
                window_secs: *window_secs,
                file_size: None,
                ratio: None,
                modified_between_reads: false,
                process_count: None,
                suggestion: None,
            },
        }
    }

    /// The English `detail` sentence. `image`, `label`, `pid` and `path` are the alert's own
    /// fields (they are not repeated inside the params).
    pub fn english_detail(
        &self,
        image: &str,
        label: Option<&str>,
        pid: u32,
        path: Option<&str>,
    ) -> String {
        match self {
            Self::SustainedIo {
                avg_bps,
                read_bps,
                write_bps,
                active_fraction,
                window_secs,
                hosted_services,
                ..
            } => {
                let mut detail = format!(
                    "{} on average over {} ({} read, {} write), active {:.0}% of the time.",
                    rate_text(*avg_bps),
                    last_phrase(*window_secs),
                    rate_text(*read_bps),
                    rate_text(*write_bps),
                    active_fraction * 100.0
                );
                if let Some(h) = hosted_services {
                    detail = format!("Hosted services: {h}. {detail}");
                }
                detail
            }
            Self::RepeatedRead {
                read_bytes,
                window_secs,
                file_size,
                ratio,
                modified_between_reads,
                process_count,
                ..
            } => {
                let pid = crate::model::pid_text(pid);
                let mut who_text = match label {
                    Some(l) => format!("{image} ({l}, pid {pid})"),
                    None => format!("{image} (pid {pid})"),
                };
                if is_multi(label) {
                    who_text.push_str(", hosting several services");
                }
                let mut detail = format!(
                    "{who_text} read {} {} in {}",
                    path.unwrap_or_default(),
                    crate::fmt::human_bytes(*read_bytes as f64),
                    last_phrase(*window_secs)
                );
                if let (Some(sz), Some(r)) = (file_size, ratio) {
                    detail.push_str(&format!(
                        " (about {:.0} times the file size of {})",
                        r,
                        crate::fmt::human_bytes(*sz as f64)
                    ));
                }
                detail.push('.');
                if let Some(n) = process_count.filter(|n| *n > 1) {
                    // The series is per image name: a service name belongs to one process too.
                    let shown = match label {
                        Some(_) => "the PID and service name shown are those of only one of them",
                        None => "the PID shown is only one of them",
                    };
                    detail.push_str(&format!(
                        " At least {n} processes with this name read it in this time; the amount \
                         is for all of them together, and {shown}."
                    ));
                }
                if *modified_between_reads {
                    detail.push_str(
                        " The file was modified after the first of these reads, so they may not \
                         all be reads of the same contents.",
                    );
                }
                detail
            }
        }
    }

    /// The English `suggestion` sentence, `None` when the params carry no advice.
    pub fn english_suggestion(&self) -> Option<String> {
        self.suggestion().map(SuggestionKind::english)
    }
}

impl SuggestionKind {
    pub fn english(&self) -> String {
        match self {
            Self::ProgramFileOther {
                file_name: base,
                reader: image,
            } => format!(
                "{base} is a program file read by {image}, not by itself. Windows and security \
                 services read program files, for example after an install or update or while \
                 programs are being built or started. If you do not recognise {image}, check \
                 where it comes from. If the reads go on for more than an hour with none of that \
                 happening, close the program {base} belongs to, or pause what starts it, for a \
                 minute: if the reads stop, using that program is what triggers them, which alone \
                 does not mean it is damaged. Check for updates of both programs; reinstalling is \
                 worth trying only if that program also misbehaves."
            ),
            Self::RestartService { name } => {
                format!("Restart the service from an elevated PowerShell: Restart-Service {name}")
            }
            Self::KeepsReadingSameFile { image } => format!(
                "{image} keeps reading the same file; if this continues, restart or update {image}."
            ),
            Self::CheckProcess { image } => format!(
                "Check what {image} is doing (Task Manager / Resource Monitor) and close or update it if it is not needed."
            ),
        }
    }
}

/// Most process ids a file series remembers (D97); more are not counted.
const MAX_SERIES_PIDS: usize = 1024;

/// (disk, image lower-case, label or file path)
type SeriesKey = (u32, String, String);

#[derive(Clone, PartialEq, Eq, Hash)]
enum AlertId {
    Sustained(SeriesKey),
    Repeated(SeriesKey),
}

struct Series {
    disk: u32,
    image: String,
    label: Option<String>,
    path: Option<String>,
    pid: u32,
    /// File series only: process id -> last second it read the file.
    pids: HashMap<u32, u64>,
    /// (second, bytes, read bytes) for seconds with traffic only, oldest first.
    entries: VecDeque<(u64, u64, u64)>,
    total: u128,
    read: u128,
    /// Last cache class given to an alert of this series (hysteresis, D49).
    cache_class: Option<CacheClass>,
}

impl Series {
    fn new(disk: u32, image: &str, label: Option<String>, path: Option<String>, pid: u32) -> Self {
        Self {
            disk,
            image: image.to_string(),
            label,
            path,
            pid,
            pids: HashMap::new(),
            entries: VecDeque::new(),
            total: 0,
            read: 0,
            cache_class: None,
        }
    }

    /// Remember that process `pid` read the file in second `sec`. When `MAX_SERIES_PIDS` are
    /// remembered a new one is not added: the count is a lower bound anyway.
    fn saw_pid(&mut self, pid: u32, sec: u64) {
        // I/O of no known process is not one more process.
        if pid == crate::model::NO_PID {
            return;
        }
        if self.pids.len() < MAX_SERIES_PIDS || self.pids.contains_key(&pid) {
            self.pids.insert(pid, sec);
        }
    }

    /// Whether the file changed after the first read second still in the window had ended.
    fn changed_after_first_read(&self, changed_ms: Option<u64>) -> bool {
        match (self.entries.front(), changed_ms) {
            (Some(&(sec, _, _)), Some(at)) => at >= sec.saturating_add(1).saturating_mul(1000),
            _ => false,
        }
    }

    fn push(&mut self, sec: u64, bytes: u64, read: u64) {
        self.entries.push_back((sec, bytes, read));
        self.total = self.total.saturating_add(u128::from(bytes));
        self.read = self.read.saturating_add(u128::from(read));
    }

    fn evict(&mut self, cur: u64, window: u64) {
        self.pids.retain(|_, sec| sec.saturating_add(window) > cur);
        while let Some(&(sec, bytes, read)) = self.entries.front() {
            if sec.saturating_add(window) > cur {
                break;
            }
            self.entries.pop_front();
            self.total = self.total.saturating_sub(u128::from(bytes));
            self.read = self.read.saturating_sub(u128::from(read));
        }
    }
}

/// The rows of one series in one second, added up.
#[derive(Default)]
struct Tally {
    bytes: u64,
    read: u64,
    /// The bytes of the heaviest row so far; `pid`, `image` and `label` are that row's.
    top: u64,
    pid: u32,
    image: String,
    label: Option<String>,
    /// File series only: the process id of every row.
    pids: Vec<u32>,
}

impl Tally {
    /// Take in one row; `bytes` is not 0, so the first row is the heaviest so far.
    fn add(&mut self, bytes: u64, read: u64, pid: u32, image: &str, label: Option<String>) {
        self.bytes = self.bytes.saturating_add(bytes);
        self.read = self.read.saturating_add(read);
        if bytes > self.top {
            self.top = bytes;
            self.pid = pid;
            self.image = image.to_string();
            self.label = label;
        }
    }
}

/// Fold the tallies of second `sec` into their series. The key of a file series ends in its path.
fn push_tallies(
    map: &mut HashMap<SeriesKey, Series>,
    tallies: HashMap<SeriesKey, Tally>,
    disk: u32,
    sec: u64,
    files: bool,
) {
    for (key, t) in tallies {
        let s = map.entry(key).or_insert_with_key(|k| {
            let path = files.then(|| k.2.clone());
            Series::new(disk, &t.image, t.label.clone(), path, t.pid)
        });
        s.pid = t.pid;
        s.image = t.image;
        s.label = t.label;
        s.push(sec, t.bytes, t.read);
        for pid in t.pids {
            s.saw_pid(pid, sec);
        }
    }
}

struct AlertState {
    alert: Alert,
    below: u32,
    /// The highest severity queued for `take_new` since the alert was raised.
    announced: Severity,
}

enum Verdict {
    Hold(Box<Alert>),
    Zone,
    Below,
}

/// What a front end cheaply knows about a file.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FileFacts {
    /// Size in bytes.
    pub len: Option<u64>,
    /// When the file was last modified or created, in ms on the watchdog's clock (see
    /// [`ChangeMemo`]).
    pub changed_ms: Option<u64>,
}

/// One look at a file, as a front end takes it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FileStat {
    /// Size in bytes.
    pub len: Option<u64>,
    /// `None` when the file could not be asked.
    pub times: Option<FileTimes>,
}

/// What the file system says about when a file changed, with both clocks as they were when it
/// was asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileTimes {
    pub modified: Option<SystemTime>,
    pub created: Option<SystemTime>,
    /// The system clock.
    pub sys_now: SystemTime,
    /// The watchdog's clock, in ms.
    pub now_ms: u64,
}

impl FileTimes {
    fn newest(&self) -> Option<SystemTime> {
        self.modified.into_iter().chain(self.created).max()
    }

    /// The newer of the two times, moved to the watchdog's clock by the file's age:
    /// `now_ms - (sys_now - time)`. `None` when neither time is known, when the newer one lies
    /// in the future (set on purpose, or the system clock moved) or when the age is larger than
    /// `now_ms`.
    fn changed_ms(&self) -> Option<u64> {
        let age = self.sys_now.duration_since(self.newest()?).ok()?;
        self.now_ms
            .checked_sub(u64::try_from(age.as_millis()).ok()?)
    }
}

/// When a file changed, on the watchdog's clock, as a front end remembers it from one look to
/// the next (D97).
///
/// A file time is moved to the watchdog's clock once, when it is first seen: asking again about
/// an unchanged file cannot move it, even after the system clock was set. A change once seen is
/// never taken back: not by a look that fails, and not by an older file put in its place.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ChangeMemo {
    file_time: Option<SystemTime>,
    changed_ms: Option<u64>,
}

impl ChangeMemo {
    /// Take in one look at the file; `None` when it could not be asked.
    pub fn note(&mut self, look: Option<FileTimes>) {
        let Some(look) = look else { return };
        let newest = look.newest();
        if newest.is_none() || newest == self.file_time {
            return;
        }
        // Remembered also when it says nothing (a time in the future), so that the clock
        // catching up with it later does not turn it into a change.
        self.file_time = newest;
        self.changed_ms = self.changed_ms.max(look.changed_ms());
    }

    /// For [`FileFacts::changed_ms`].
    pub fn changed_ms(&self) -> Option<u64> {
        self.changed_ms
    }
}

/// Watches the aggregator over time. Call `observe` about once per second.
pub struct Watchdog {
    cfg: WatchConfig,
    last_sec: Option<u64>,
    /// Seconds a completed second is left alone before it is read, see `set_settle_secs`.
    settle_secs: u64,
    /// Seconds read so far. Seconds skipped by a stall are not among them.
    observed: u64,
    /// Some read second had I/O: from then on a series may hold entries a stall ages.
    seen_io: bool,
    /// Seconds a stall skipped since the first I/O.
    skipped: u64,
    now_ms: u64,
    procs: HashMap<SeriesKey, Series>,
    files: HashMap<SeriesKey, Series>,
    /// Consecutive evaluated ticks a file series was over `repeat_read_bytes` while its size
    /// was still unknown (see `SIZE_GRACE_SECS`). Absent means 0.
    unknown_ticks: HashMap<SeriesKey, u32>,
    alerts: HashMap<AlertId, AlertState>,
    /// Cleared alerts, the newest first.
    ended: VecDeque<Alert>,
    /// Alerts whose files are to be taken at the end of this tick.
    capture: Vec<AlertId>,
    /// The second the source of the rows last started over, see `source_restarted`.
    restarted_sec: Option<u64>,
    pending: BTreeSet<String>,
    snoozed: HashMap<String, u64>,
    ignored: HashSet<String>,
}

impl Watchdog {
    pub fn new(cfg: WatchConfig) -> Self {
        Self {
            cfg,
            last_sec: None,
            settle_secs: 0,
            observed: 0,
            seen_io: false,
            skipped: 0,
            now_ms: 0,
            procs: HashMap::new(),
            files: HashMap::new(),
            unknown_ticks: HashMap::new(),
            alerts: HashMap::new(),
            ended: VecDeque::new(),
            capture: Vec::new(),
            restarted_sec: None,
            pending: BTreeSet::new(),
            snoozed: HashMap::new(),
            ignored: HashSet::new(),
        }
    }

    pub fn config(&self) -> &WatchConfig {
        &self.cfg
    }

    /// Replace the thresholds while running (for example when the user picks another threshold
    /// profile). The collected series stay: the next evaluation judges the same history with the
    /// new numbers. Active alerts are not touched here; one that no longer qualifies clears
    /// through the usual hysteresis, and a smaller window only shortens what is kept at the next
    /// `observe`.
    pub fn set_config(&mut self, cfg: WatchConfig) {
        self.cfg = cfg;
    }

    /// For a source whose rows arrive late (the elevated helper, D75): each second is read only
    /// once it has been over for `secs` more seconds, because it is never read again. Only the
    /// data is judged late: snoozes and alert times keep the clock given to `observe`.
    pub fn set_settle_secs(&mut self, secs: u64) {
        self.settle_secs = secs;
    }

    /// The aggregator given to `observe` from now on started over at `now_ms` (a new collector):
    /// it holds nothing older, whatever the series here have seen. Only the file lists care.
    pub fn source_restarted(&mut self, now_ms: u64) {
        self.restarted_sec = Some(now_ms / 1000);
    }

    fn window(&self) -> u64 {
        self.cfg.window_secs.max(1)
    }

    /// Feed one tick. Reads the last second from `agg`, updates the long window and raises,
    /// updates or clears alerts. `file_size` returns the size of a file when cheaply known
    /// (never read the disk for it from here: the caller decides). Safe to call at any rate:
    /// a second is processed once, repeated calls within the same second do nothing.
    pub fn observe(
        &mut self,
        now_ms: u64,
        agg: &Aggregator,
        labeler: &dyn ProcessLabeler,
        file_size: &dyn Fn(&str) -> Option<u64>,
    ) {
        self.observe_with_disk_reads(now_ms, agg, labeler, file_size, &|_, _| None);
    }

    /// Like `observe`, plus `disk_reads(disk, secs)`: the physical bytes the disk READ in the
    /// last `secs` seconds (PDH), or `None` when that is not known for the whole span. It only
    /// feeds `Alert::cache_served`; nothing else depends on it (D49). Must not block.
    pub fn observe_with_disk_reads(
        &mut self,
        now_ms: u64,
        agg: &Aggregator,
        labeler: &dyn ProcessLabeler,
        file_size: &dyn Fn(&str) -> Option<u64>,
        disk_reads: &dyn Fn(u32, u64) -> Option<u64>,
    ) {
        let facts = |path: &str| FileFacts {
            len: file_size(path),
            changed_ms: None,
        };
        self.observe_files(now_ms, agg, labeler, &facts, disk_reads);
    }

    /// Like `observe_with_disk_reads`, with the time the file was modified next to its size:
    /// it only adds a sentence to a `repeated_read` alert (D97). `file_facts` must not block.
    pub fn observe_files(
        &mut self,
        now_ms: u64,
        agg: &Aggregator,
        labeler: &dyn ProcessLabeler,
        file_facts: &dyn Fn(&str) -> FileFacts,
        disk_reads: &dyn Fn(u32, u64) -> Option<u64>,
    ) {
        self.now_ms = self.now_ms.max(now_ms);
        self.snoozed.retain(|_, until| *until > self.now_ms);
        let Some(target) = (now_ms / 1000).checked_sub(self.settle_secs.saturating_add(1)) else {
            return;
        };
        let start = match self.last_sec {
            None => target,
            Some(last) if target <= last => return,
            Some(last) => last
                .saturating_add(1)
                .max(target.saturating_sub(MAX_CATCHUP_SECS - 1)),
        };
        if let Some(last) = self.last_sec.filter(|_| self.seen_io) {
            let gap = start.saturating_sub(last).saturating_sub(1);
            self.skipped = self.skipped.saturating_add(gap);
        }
        for sec in start..=target {
            self.last_sec = Some(sec);
            self.observed = self.observed.saturating_add(1);
            self.ingest(sec, agg, labeler);
            self.seen_io |= !self.procs.is_empty() || !self.files.is_empty();
            self.evict_and_cap(sec);
            self.evaluate(file_facts, disk_reads);
            self.capture_files(sec, agg, labeler);
        }
    }

    fn ingest(&mut self, sec: u64, agg: &Aggregator, labeler: &dyn ProcessLabeler) {
        let f = Filter::default();
        let at_ms = sec.saturating_mul(1000);
        for disk in agg.disks() {
            let mut procs: HashMap<SeriesKey, Tally> = HashMap::new();
            // Every row: a series is the sum over the pids of one image, so a cut before that sum
            // would lose traffic. The aggregator already caps the keys of a second.
            for row in agg.top_processes(disk, at_ms, 1, SortBy::Bytes, usize::MAX, &f) {
                let bytes = row.counters.bytes();
                if &*row.process == OTHER || bytes == 0 {
                    continue;
                }
                // The labeler gets the raw name; everything shown or keyed gets the clean one.
                let raw_image: &str = &row.process;
                let clean_image = clean_text(raw_image);
                let image: &str = &clean_image;
                let lc = image.to_lowercase();
                if self.ignored.contains(&lc) {
                    continue;
                }
                let label = clean_label(labeler.label(row.pid, raw_image));
                let key = (disk, lc, label.clone().unwrap_or_default());
                let t = procs.entry(key).or_default();
                t.add(bytes, row.counters.read_bytes, row.pid, image, label);
            }
            push_tallies(&mut self.procs, procs, disk, sec, false);

            let mut files: HashMap<SeriesKey, Tally> = HashMap::new();
            // The `TOP_ROWS` heaviest readers: rows that are never judged, write-only ones
            // included, must not take their places.
            let mut rows = agg.top_files(disk, at_ms, 1, SortBy::Bytes, usize::MAX, &f);
            rows.retain(|r| {
                &*r.process != OTHER
                    && &*r.path != UNKNOWN_FILE
                    && &*r.path != OTHER
                    && r.counters.read_bytes > 0
            });
            rows.sort_by_key(|r| std::cmp::Reverse(r.counters.read_bytes));
            rows.truncate(TOP_ROWS);
            for row in rows {
                let read = row.counters.read_bytes;
                let raw_image: &str = &row.process;
                let clean_image = clean_text(raw_image);
                let image: &str = &clean_image;
                let clean_path = clean_text(&row.path);
                let lc = image.to_lowercase();
                if self.ignored.contains(&lc) {
                    continue;
                }
                let label = clean_label(labeler.label(row.pid, raw_image));
                let key = (disk, lc, clean_path);
                let t = files.entry(key).or_default();
                t.add(read, read, row.pid, image, label);
                t.pids.push(row.pid);
            }
            push_tallies(&mut self.files, files, disk, sec, true);
        }
    }

    fn evict_and_cap(&mut self, sec: u64) {
        let window = self.window();
        let cap = self.cfg.max_series;
        for map in [&mut self.procs, &mut self.files] {
            for s in map.values_mut() {
                s.evict(sec, window);
            }
            map.retain(|_, s| !s.entries.is_empty());
            if map.len() > cap {
                // Sort borrowed keys: only the few that go are cloned.
                let mut order: Vec<(u128, &SeriesKey, &Series)> =
                    map.iter().map(|(k, s)| (s.total, k, s)).collect();
                order.sort_by(|a, b| (a.0, a.1).cmp(&(b.0, b.1)));
                let excess = map.len() - cap;
                // The heaviest keep their places. The rest compete for the few left by their
                // last second with traffic, then by bytes per second since their first one:
                // by total alone a new series would be dropped every second and never grow.
                let rest = excess + cap / NEW_SERIES_SHARE;
                order[..rest].sort_by_key(|&(total, _, s)| {
                    let first = s.entries.front().map_or(sec, |e| e.0);
                    let age = u128::from(sec.saturating_sub(first)) + 1;
                    (s.entries.back().map(|e| e.0), total / age)
                });
                let gone: Vec<SeriesKey> = order
                    .into_iter()
                    .take(excess)
                    .map(|(_, k, _)| k.clone())
                    .collect();
                for k in &gone {
                    map.remove(k);
                }
            }
        }
    }

    /// The seconds the series are judged over: those read plus those a stall skipped after
    /// the first I/O (entries age by the clock, so the divisor must too), at most the window.
    fn span_secs(&self) -> u64 {
        self.observed
            .saturating_add(self.skipped)
            .min(self.window())
    }

    fn evaluate(
        &mut self,
        file_facts: &dyn Fn(&str) -> FileFacts,
        disk_reads: &dyn Fn(u32, u64) -> Option<u64>,
    ) {
        let warm = MIN_WARMUP_SECS.max(self.window() / 5);
        if self.observed < warm {
            return;
        }
        let secs = self.span_secs();
        let denom = secs as f64;
        let now = self.now_ms;
        let mut verdicts: Vec<(AlertId, Verdict)> = Vec::new();
        for (key, s) in &mut self.procs {
            let mut v = sustained_verdict(&self.cfg, s, denom, now);
            if let Verdict::Hold(a) = &mut v {
                a.cache_served = cache_evidence(s, true, secs, disk_reads);
            }
            verdicts.push((AlertId::Sustained(key.clone()), v));
        }
        for (key, s) in &mut self.files {
            let mut n = self.unknown_ticks.get(key).copied().unwrap_or(0);
            let mut v = repeated_verdict(&self.cfg, s, denom, now, file_facts, &mut n);
            if let Verdict::Hold(a) = &mut v {
                a.cache_served = cache_evidence(s, false, secs, disk_reads);
            }
            if n == 0 {
                self.unknown_ticks.remove(key);
            } else {
                self.unknown_ticks.insert(key.clone(), n);
            }
            verdicts.push((AlertId::Repeated(key.clone()), v));
        }
        let files = &self.files;
        self.unknown_ticks.retain(|k, _| files.contains_key(k));
        // Alerts whose series is gone count as below.
        let seen: HashSet<&AlertId> = verdicts.iter().map(|(id, _)| id).collect();
        let gone: Vec<AlertId> = self
            .alerts
            .keys()
            .filter(|id| !seen.contains(id))
            .cloned()
            .collect();
        verdicts.extend(gone.into_iter().map(|id| (id, Verdict::Below)));
        for (id, verdict) in verdicts {
            self.apply(id, verdict, now);
        }
    }

    /// Take the files of the `sustained_io` alerts raised or escalated at second `sec`
    /// (a `repeated_read` alert names its file already).
    fn capture_files(&mut self, sec: u64, agg: &Aggregator, labeler: &dyn ProcessLabeler) {
        let held = self.span_secs().min(agg.kept_secs_at(sec));
        let since = self
            .restarted_sec
            .map_or(u64::MAX, |start| (sec + 1).saturating_sub(start).max(1));
        let win = held.min(since);
        for id in std::mem::take(&mut self.capture) {
            let AlertId::Sustained(key) = &id else {
                continue;
            };
            if let Some(st) = self.alerts.get_mut(&id) {
                // Right after a restart the list taken before it says far more than a new one.
                if since < held && win < st.alert.top_files_secs / 2 {
                    continue;
                }
                st.alert.top_files = top_files_of(key, sec, win, agg, labeler);
                st.alert.top_files_secs = win;
            }
        }
    }

    fn apply(&mut self, id: AlertId, verdict: Verdict, now: u64) {
        match verdict {
            Verdict::Hold(new) => match self.alerts.get_mut(&id) {
                Some(st) => {
                    st.below = 0;
                    // Coming back up after a dip is not news.
                    let escalated = new.severity > st.announced;
                    st.announced = st.announced.max(new.severity);
                    let (key, first) = (st.alert.key.clone(), st.alert.first_seen_ms);
                    let files = std::mem::take(&mut st.alert.top_files);
                    let files_secs = st.alert.top_files_secs;
                    st.alert = *new;
                    st.alert.top_files = files;
                    st.alert.top_files_secs = files_secs;
                    st.alert.key = key;
                    st.alert.first_seen_ms = first;
                    st.alert.last_seen_ms = now;
                    if escalated {
                        self.pending.insert(st.alert.key.clone());
                        self.capture.push(id);
                        self.cap_pending();
                    }
                }
                None => {
                    let mut alert = *new;
                    alert.first_seen_ms = now;
                    alert.last_seen_ms = now;
                    self.pending.insert(alert.key.clone());
                    self.capture.push(id.clone());
                    let announced = alert.severity;
                    let state = AlertState {
                        alert,
                        below: 0,
                        announced,
                    };
                    self.alerts.insert(id, state);
                    self.cap_pending();
                }
            },
            Verdict::Zone => {
                if let Some(st) = self.alerts.get_mut(&id) {
                    st.below = 0;
                }
            }
            Verdict::Below => {
                if let Some(st) = self.alerts.get_mut(&id) {
                    st.below = st.below.saturating_add(1);
                    if st.below >= CLEAR_SECS {
                        if let Some(gone) = self.alerts.remove(&id) {
                            // A cleared alert must not stay queued for `take_new`.
                            self.pending.remove(&gone.alert.key);
                            self.ended.push_front(gone.alert);
                            self.ended.truncate(MAX_ENDED_ALERTS);
                        }
                    }
                }
            }
        }
    }

    /// Keep `pending` within `max_series` (at least 1): drop the entries of the oldest alerts
    /// first (and any key without an active alert), so a consumer that never calls
    /// `take_new` (the MCP server) cannot make it grow without bound.
    fn cap_pending(&mut self) {
        let cap = self.cfg.max_series.max(1);
        if self.pending.len() <= cap {
            return;
        }
        let first_seen: HashMap<&str, u64> = self
            .alerts
            .values()
            .map(|st| (st.alert.key.as_str(), st.alert.first_seen_ms))
            .collect();
        let mut order: Vec<(u64, String)> = self
            .pending
            .iter()
            .map(|k| (first_seen.get(k.as_str()).copied().unwrap_or(0), k.clone()))
            .collect();
        order.sort();
        let excess = order.len() - cap;
        for (_, k) in order.into_iter().take(excess) {
            self.pending.remove(&k);
        }
    }

    fn visible(&self, key: &str) -> bool {
        self.snoozed
            .get(key)
            .is_none_or(|until| *until <= self.now_ms)
    }

    fn sorted(mut v: Vec<Alert>) -> Vec<Alert> {
        v.sort_by(|a, b| {
            b.severity
                .cmp(&a.severity)
                .then(a.first_seen_ms.cmp(&b.first_seen_ms))
                .then_with(|| a.key.cmp(&b.key))
        });
        v
    }

    /// Currently active alerts: critical first, then by how long they have lasted (longest
    /// first), then by key. Dismissed (snoozed) alerts are not returned.
    pub fn alerts(&self) -> Vec<Alert> {
        Self::sorted(
            self.alerts
                .values()
                .filter(|st| self.visible(&st.alert.key))
                .map(|st| st.alert.clone())
                .collect(),
        )
    }

    /// Alerts that cleared since the start, the last cleared first, as they were when last
    /// seen; at most `MAX_ENDED_ALERTS`. Never part of `alerts`. Dismissed (snoozed) ones are
    /// not returned.
    pub fn ended_alerts(&self) -> Vec<Alert> {
        self.ended
            .iter()
            .filter(|a| self.visible(&a.key))
            .cloned()
            .collect()
    }

    /// Alerts raised since the previous call (new keys only, or an alert that escalated to a
    /// higher severity). Used to notify the user exactly once per event.
    pub fn take_new(&mut self) -> Vec<Alert> {
        let pending = std::mem::take(&mut self.pending);
        Self::sorted(
            self.alerts
                .values()
                .filter(|st| pending.contains(&st.alert.key) && self.visible(&st.alert.key))
                .map(|st| st.alert.clone())
                .collect(),
        )
    }

    /// The user dismissed this alert: hide it for `snooze_secs`. Unknown keys are ignored.
    pub fn dismiss(&mut self, key: &str, now_ms: u64) {
        if !self.alerts.values().any(|st| st.alert.key == key) {
            return;
        }
        self.now_ms = self.now_ms.max(now_ms);
        let until = now_ms.saturating_add(self.cfg.snooze_secs.saturating_mul(1000));
        self.snoozed.insert(key.to_string(), until);
        self.pending.remove(key);
    }

    /// Take back `dismiss`: the alert may show again at once (it is not announced as new a
    /// second time). Unknown or not snoozed keys are ignored.
    pub fn undismiss(&mut self, key: &str) {
        self.snoozed.remove(key);
    }

    /// Never alert about this process image name again (case-insensitive), e.g. a backup tool
    /// the user knows is heavy. Kept in memory only.
    pub fn ignore_process(&mut self, image: &str) {
        let lc = clean_text(image).to_lowercase();
        self.procs.retain(|k, _| k.1 != lc);
        self.files.retain(|k, _| k.1 != lc);
        self.ended.retain(|a| a.process.to_lowercase() != lc);
        let gone: Vec<AlertId> = self
            .alerts
            .keys()
            .filter(|id| match id {
                AlertId::Sustained(k) | AlertId::Repeated(k) => k.1 == lc,
            })
            .cloned()
            .collect();
        for id in gone {
            if let Some(st) = self.alerts.remove(&id) {
                self.pending.remove(&st.alert.key);
            }
        }
        self.ignored.insert(lc);
    }

    /// Undo `ignore_process`: the image is watched again from the next observation (its series
    /// start empty, so an alert needs the usual time to build up again).
    pub fn unignore_process(&mut self, image: &str) {
        let lc = clean_text(image).to_lowercase();
        self.ignored.remove(&lc);
    }

    /// The ignored image names (lower case), sorted.
    pub fn ignored_processes(&self) -> Vec<String> {
        let mut v: Vec<String> = self.ignored.iter().cloned().collect();
        v.sort();
        v
    }
}

/// The files of the series `key` over the `win` seconds up to `sec`: the rows of its image and
/// service label, added up per path, the most bytes first, at most `MAX_ALERT_FILES`.
fn top_files_of(
    key: &SeriesKey,
    sec: u64,
    win: u64,
    agg: &Aggregator,
    labeler: &dyn ProcessLabeler,
) -> Vec<AlertFile> {
    let (disk, image, label) = key;
    let at_ms = sec.saturating_mul(1000);
    let mut labels: HashMap<u32, String> = HashMap::new();
    let mut by_path: HashMap<String, (u64, u64)> = HashMap::new();
    let f = Filter::default();
    for row in agg.top_files(*disk, at_ms, win, SortBy::Bytes, usize::MAX, &f) {
        if row.counters.bytes() == 0 || clean_text(&row.process).to_lowercase() != *image {
            continue;
        }
        let of_row = labels.entry(row.pid).or_insert_with(|| {
            clean_label(labeler.label(row.pid, &row.process)).unwrap_or_default()
        });
        if of_row != label {
            continue;
        }
        let e = by_path.entry(clean_text(&row.path)).or_default();
        e.0 = e.0.saturating_add(row.counters.read_bytes);
        e.1 = e.1.saturating_add(row.counters.write_bytes);
    }
    let mut files: Vec<AlertFile> = by_path
        .into_iter()
        .map(|(path, (read_bytes, write_bytes))| AlertFile {
            path,
            read_bytes,
            write_bytes,
        })
        .collect();
    let total = |f: &AlertFile| f.read_bytes.saturating_add(f.write_bytes);
    files.sort_by(|a, b| total(b).cmp(&total(a)).then_with(|| a.path.cmp(&b.path)));
    files.truncate(MAX_ALERT_FILES);
    files
}

/// The cache flag of a held alert (D49). A `sustained_io` series gets one only when reads are
/// the larger part of its traffic; a write-dominated one is left unflagged (and forgets its
/// class). `None` also when the physical read bytes are unknown.
fn cache_evidence(
    s: &mut Series,
    sustained: bool,
    secs: u64,
    disk_reads: &dyn Fn(u32, u64) -> Option<u64>,
) -> Option<CacheEvidence> {
    if sustained && s.read.saturating_mul(2) <= s.total {
        s.cache_class = None;
        return None;
    }
    let file_read = u64::try_from(s.read).unwrap_or(u64::MAX);
    let disk = disk_reads(s.disk, secs);
    let class = classify(file_read, disk, s.cache_class)?;
    s.cache_class = Some(class);
    Some(CacheEvidence {
        class,
        file_read_bytes: file_read,
        disk_read_bytes: disk?,
    })
}

/// Image names and paths come from the event stream and any process can choose them: replace
/// control characters (newlines, ESC) so they cannot forge lines or terminal escapes in the
/// CLI or MCP output.
fn clean_text(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

/// Labels come from the OS: drop control characters and empty strings before showing them.
fn clean_label(label: Option<String>) -> Option<String> {
    let l = clean_text(&label?);
    let l = l.trim().to_string();
    if l.is_empty() {
        None
    } else {
        Some(l)
    }
}

/// A single service name that is safe to put in a `Restart-Service` command.
fn is_safe_service_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 256
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

/// The file name of a program file (`.exe`, `.dll`, `.sys`) that is not the reader itself.
fn other_program(image: &str, file: Option<&str>) -> Option<String> {
    let base = file?.rsplit(['\\', '/']).next()?.trim();
    let lc = base.to_ascii_lowercase();
    let program = [".exe", ".dll", ".sys"].iter().any(|e| lc.ends_with(e));
    (program && !lc.eq_ignore_ascii_case(image)).then(|| base.to_string())
}

fn suggestion_kind(
    code: &str,
    image: &str,
    label: Option<&str>,
    file: Option<&str>,
) -> SuggestionKind {
    // A service re-reading another program's executable is either that program calling the
    // service again and again (seen live: camsvc re-reading warp-svc.exe stopped when the WARP
    // service stopped) or the service inspecting a new or updated program (seen live:
    // InventorySvc reading a freshly installed claude.exe). Restarting the service helps in
    // neither case, so say what to look at and how to tell the two apart.
    if code == "repeated_read" {
        if let Some(base) = other_program(image, file) {
            return SuggestionKind::ProgramFileOther {
                file_name: base,
                reader: image.to_string(),
            };
        }
    }
    if image.eq_ignore_ascii_case("svchost.exe") {
        if let Some(name) = label.filter(|l| is_safe_service_name(l)) {
            return SuggestionKind::RestartService {
                name: name.to_string(),
            };
        }
    }
    if code == "repeated_read" {
        SuggestionKind::KeepsReadingSameFile {
            image: image.to_string(),
        }
    } else {
        SuggestionKind::CheckProcess {
            image: image.to_string(),
        }
    }
}

#[cfg(test)]
fn suggestion(code: &str, image: &str, label: Option<&str>, file: Option<&str>) -> String {
    suggestion_kind(code, image, label, file).english()
}

fn who(image: &str, label: Option<&str>) -> String {
    match label {
        Some(l) => format!("{image} ({l})"),
        None => image.to_string(),
    }
}

fn is_multi(label: Option<&str>) -> bool {
    label.is_some_and(|l| l.contains(',') || l.contains(' '))
}

fn rate_text(bps: f64) -> String {
    format!("{}/s", crate::fmt::human_bytes(bps))
}

fn last_phrase(secs: f64) -> String {
    // The value is a small non-negative number of seconds; the cast saturates.
    let s = secs.max(0.0).round() as u64;
    if s < 60 {
        format!("the last {s} seconds")
    } else {
        let m = s.saturating_add(30) / 60;
        if m == 1 {
            "the last minute".to_string()
        } else {
            format!("the last {m} minutes")
        }
    }
}

fn tier(value: f64, warn: f64, crit: f64) -> Option<Severity> {
    // NaN fails every comparison and yields `None`.
    if value >= crit {
        Some(Severity::Critical)
    } else if value >= warn {
        Some(Severity::Warning)
    } else {
        None
    }
}

/// `code:disk:image[:label]`, the image in lower case. It is what `dismiss` goes by.
fn alert_key(code: &str, s: &Series) -> String {
    let mut key = format!("{code}:{}:{}", s.disk, s.image.to_lowercase());
    if let Some(l) = &s.label {
        key.push(':');
        key.push_str(l);
    }
    key
}

fn sustained_verdict(cfg: &WatchConfig, s: &Series, denom: f64, now: u64) -> Verdict {
    let avg = s.total as f64 / denom;
    let frac = (s.entries.len() as f64 / denom).min(1.0);
    let active_ok = frac >= cfg.min_active_fraction - 1e-9;
    let sev = if active_ok && !s.entries.is_empty() {
        tier(avg, cfg.sustained_warn_bps, cfg.sustained_crit_bps)
    } else {
        None
    };
    let Some(severity) = sev else {
        return if avg < CLEAR_FRACTION * cfg.sustained_warn_bps {
            Verdict::Below
        } else {
            Verdict::Zone
        };
    };
    let label = s.label.as_deref();
    let read = s.read as f64 / denom;
    let write = s.total.saturating_sub(s.read) as f64 / denom;
    let params = AlertParams::SustainedIo {
        avg_bps: avg,
        read_bps: read,
        write_bps: write,
        active_fraction: frac,
        window_secs: denom,
        hosted_services: label.filter(|l| is_multi(Some(l))).map(str::to_string),
        suggestion: Some(suggestion_kind("sustained_io", &s.image, label, None)),
    };
    let detail = params.english_detail(&s.image, label, s.pid, None);
    let suggestion = params.english_suggestion();
    Verdict::Hold(Box::new(Alert {
        key: alert_key("sustained_io", s),
        severity,
        code: "sustained_io",
        disk: s.disk,
        process: s.image.clone(),
        pid: s.pid,
        label: s.label.clone(),
        file: None,
        title: format!("{} keeps using Disk {}", who(&s.image, label), s.disk),
        detail,
        suggestion,
        first_seen_ms: now,
        last_seen_ms: now,
        cache_served: None,
        params: Some(params),
        top_files: Vec::new(),
        top_files_secs: 0,
    }))
}

fn repeated_verdict(
    cfg: &WatchConfig,
    s: &Series,
    denom: f64,
    now: u64,
    file_facts: &dyn Fn(&str) -> FileFacts,
    unknown_ticks: &mut u32,
) -> Verdict {
    let read = u64::try_from(s.read).unwrap_or(u64::MAX);
    let below = (s.read as f64) < CLEAR_FRACTION * cfg.repeat_read_bytes as f64;
    let (Some(path), true) = (s.path.as_deref(), read >= cfg.repeat_read_bytes) else {
        *unknown_ticks = 0;
        return if below { Verdict::Below } else { Verdict::Zone };
    };
    let facts = file_facts(path);
    let size = facts.len.filter(|sz| *sz > 0);
    match size {
        Some(sz) => {
            *unknown_ticks = 0;
            // Known size: the read must be at least `ratio` times the file. Below that it is a
            // normal read of a big file, so an existing alert may clear (after `CLEAR_SECS`).
            // The band between `CLEAR_FRACTION * limit` and `limit` is the hysteresis zone: it
            // keeps an alert alive and resets the clear counter, so a series hovering at the
            // boundary does not flap.
            let limit = cfg.repeat_read_ratio * sz as f64;
            if (read as f64) < limit {
                return if (read as f64) < CLEAR_FRACTION * limit {
                    Verdict::Below
                } else {
                    Verdict::Zone
                };
            }
        }
        None => {
            *unknown_ticks = unknown_ticks.saturating_add(1);
            // The size is usually resolved by a worker a moment later: wait before judging.
            if *unknown_ticks < SIZE_GRACE_SECS {
                return Verdict::Zone;
            }
            // Unknown for good (deleted, access denied): only a clearly huge read is reported.
            if read < cfg.repeat_read_bytes.saturating_mul(UNKNOWN_SIZE_MULTIPLE) {
                return Verdict::Zone;
            }
        }
    }
    let severity = if read >= cfg.repeat_read_bytes.saturating_mul(CRITICAL_READ_MULTIPLE) {
        Severity::Critical
    } else {
        Severity::Warning
    };
    let label = s.label.as_deref();
    let params = AlertParams::RepeatedRead {
        read_bytes: read,
        window_secs: denom,
        file_size: size,
        ratio: size.map(|sz| read as f64 / sz as f64),
        modified_between_reads: s.changed_after_first_read(facts.changed_ms),
        process_count: u32::try_from(s.pids.len()).ok().filter(|n| *n > 0),
        suggestion: Some(suggestion_kind(
            "repeated_read",
            &s.image,
            label,
            Some(path),
        )),
    };
    let detail = params.english_detail(&s.image, label, s.pid, Some(path));
    let suggestion = params.english_suggestion();
    let base = path.rsplit(['\\', '/']).next().unwrap_or(path);
    Verdict::Hold(Box::new(Alert {
        key: format!("{}:{path}", alert_key("repeated_read", s)),
        severity,
        code: "repeated_read",
        disk: s.disk,
        process: s.image.clone(),
        pid: s.pid,
        label: s.label.clone(),
        file: Some(path.to_string()),
        title: format!("{} keeps re-reading {base}", who(&s.image, label)),
        detail,
        suggestion,
        first_seen_ms: now,
        last_seen_ms: now,
        cache_served: None,
        params: Some(params),
        top_files: Vec::new(),
        top_files_secs: 0,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aggregate::Config;
    use crate::model::{IoEvent, IoKind};

    /// A labeler that never has anything to add.
    struct NoLabels;

    impl ProcessLabeler for NoLabels {
        fn label(&self, _pid: u32, _image: &str) -> Option<String> {
            None
        }
    }
    use std::sync::Arc;

    const MIB: u64 = 1024 * 1024;
    const START_SEC: u64 = 1000;

    struct Labels(Vec<(u32, &'static str)>);
    impl ProcessLabeler for Labels {
        fn label(&self, pid: u32, _image: &str) -> Option<String> {
            self.0
                .iter()
                .find(|(p, _)| *p == pid)
                .map(|(_, l)| l.to_string())
        }
    }

    fn ev(
        disk: u32,
        pid: u32,
        proc_: &str,
        file: Option<&str>,
        kind: IoKind,
        bytes: u64,
    ) -> IoEvent {
        IoEvent {
            volume: None,
            ts_ms: 0,
            disk,
            pid,
            process: Arc::from(proc_),
            file: file.map(Arc::from),
            kind,
            bytes,
            latency_us: None,
        }
    }

    fn wr(pid: u32, proc_: &str, bytes: u64) -> IoEvent {
        ev(0, pid, proc_, None, IoKind::Write, bytes)
    }

    fn rd(pid: u32, proc_: &str, file: &str, bytes: u64) -> IoEvent {
        ev(0, pid, proc_, Some(file), IoKind::Read, bytes)
    }

    struct Rig {
        agg: Aggregator,
        wd: Watchdog,
        sec: u64,
        labels: Labels,
        size: Option<u64>,
        /// Physical read bytes of every disk over the asked window; `None` = PDH unavailable.
        disk_read: Option<u64>,
    }

    impl Rig {
        fn new(cfg: WatchConfig) -> Self {
            Self {
                agg: Aggregator::new(Config::default()),
                wd: Watchdog::new(cfg),
                sec: START_SEC,
                labels: Labels(Vec::new()),
                // A small file by default (every read is many times its size); tests about an
                // unknown size set `None` explicitly.
                size: Some(1000),
                disk_read: None,
            }
        }

        fn now(&self) -> u64 {
            self.sec * 1000 + 5
        }

        fn record(&mut self, evs: &[IoEvent]) {
            for e in evs {
                let mut e = e.clone();
                e.ts_ms = self.sec * 1000 + 10;
                self.agg.record(&e);
            }
        }

        fn observe_now(&mut self) {
            let size = self.size;
            let reads = self.disk_read;
            let now = self.now();
            self.wd.observe_with_disk_reads(
                now,
                &self.agg,
                &self.labels,
                &move |_| size,
                &move |_, _| reads,
            );
        }

        /// Record one second of events, then let the clock pass into the next second.
        fn tick(&mut self, evs: &[IoEvent]) {
            self.record(evs);
            self.sec += 1;
            self.observe_now();
        }

        fn run(&mut self, n: u64, evs: &[IoEvent]) {
            for _ in 0..n {
                self.tick(evs);
            }
        }
    }

    fn cfg60() -> WatchConfig {
        WatchConfig {
            window_secs: 60,
            ..WatchConfig::default()
        }
    }

    /// Rows of second S that reach the aggregator after the tick at S+1, as behind a helper.
    fn late_rows(settle: u64) -> Rig {
        let mut r = Rig::new(WatchConfig::default());
        r.wd.set_settle_secs(settle);
        let first = r.sec;
        for sec in first..first + 70 {
            // the tick right after the second ended, then its rows, then the next tick
            r.sec = sec + 1;
            r.observe_now();
            r.sec = sec;
            r.record(&[wr(10, "a.exe", 3 * MIB)]);
            r.sec = sec + 1;
            r.observe_now();
        }
        r
    }

    #[test]
    fn rows_that_arrive_after_the_next_tick_count_once_the_watchdog_settles() {
        // read right away, every second is seen empty and never again
        assert!(late_rows(0).wd.alerts().is_empty());
        let r = late_rows(3);
        let a = r.wd.alerts();
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].code, "sustained_io");
    }

    #[test]
    fn settling_delays_the_data_but_not_the_clock() {
        let mut r = Rig::new(WatchConfig::default());
        r.wd.set_settle_secs(3);
        r.run(10, &[wr(10, "a.exe", 3 * MIB)]);
        assert_eq!(r.wd.last_sec, Some(r.sec - 4), "three seconds are settling");
        r.run(60, &[wr(10, "a.exe", 3 * MIB)]);
        let a = r.wd.alerts();
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].last_seen_ms, r.now(), "times are those of the tick");
        // a snooze ends by the real clock, not 3 s later
        let key = a[0].key.clone();
        let (now, snooze) = (r.now(), r.wd.config().snooze_secs);
        r.wd.dismiss(&key, now);
        r.wd.observe(now + snooze * 1000 - 1, &r.agg, &NoLabels, &|_| None);
        assert!(!r.wd.visible(&key));
        r.wd.observe(now + snooze * 1000, &r.agg, &NoLabels, &|_| None);
        assert!(r.wd.visible(&key));
    }

    #[test]
    fn a_clock_younger_than_the_settling_time_reads_nothing() {
        let mut wd = Watchdog::new(WatchConfig::default());
        wd.set_settle_secs(3);
        let agg = Rig::new(WatchConfig::default()).agg;
        wd.observe(3999, &agg, &NoLabels, &|_| None);
        assert_eq!(wd.observed, 0);
        wd.observe(4000, &agg, &NoLabels, &|_| None);
        assert_eq!(wd.observed, 1);
    }

    #[test]
    fn warmup_boundary() {
        let mut r = Rig::new(WatchConfig::default());
        r.run(59, &[wr(10, "a.exe", 3 * MIB)]);
        assert!(r.wd.alerts().is_empty());
        r.tick(&[wr(10, "a.exe", 3 * MIB)]);
        let a = r.wd.alerts();
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].severity, Severity::Warning);
        assert_eq!(a[0].code, "sustained_io");
    }

    #[test]
    fn warmup_scales_with_window() {
        let mut r = Rig::new(WatchConfig {
            window_secs: 600,
            ..WatchConfig::default()
        });
        r.run(119, &[wr(10, "a.exe", 3 * MIB)]);
        assert!(r.wd.alerts().is_empty());
        r.tick(&[wr(10, "a.exe", 3 * MIB)]);
        assert_eq!(r.wd.alerts().len(), 1);
    }

    #[test]
    fn sustained_thresholds() {
        let sev = |bytes: u64| {
            let mut r = Rig::new(WatchConfig::default());
            r.run(60, &[wr(10, "a.exe", bytes)]);
            r.wd.alerts().first().map(|a| a.severity)
        };
        assert_eq!(sev(2 * MIB - 1), None);
        assert_eq!(sev(2 * MIB), Some(Severity::Warning));
        assert_eq!(sev(20 * MIB - 1), Some(Severity::Warning));
        assert_eq!(sev(20 * MIB), Some(Severity::Critical));
    }

    #[test]
    fn burst_is_not_sustained() {
        // 40 busy seconds of 60 is 67 % active: huge average, still no alert.
        let mut r = Rig::new(WatchConfig::default());
        r.run(40, &[wr(10, "a.exe", 60 * MIB)]);
        r.run(20, &[]);
        assert!(r.wd.alerts().is_empty());
    }

    #[test]
    fn active_fraction_boundary() {
        let run = |busy: u64| {
            let mut r = Rig::new(WatchConfig::default());
            r.run(60 - busy, &[]);
            r.run(busy, &[wr(10, "a.exe", 10 * MIB)]);
            r.wd.alerts().len()
        };
        assert_eq!(run(47), 0);
        assert_eq!(run(48), 1);
    }

    fn small_read_cfg() -> WatchConfig {
        WatchConfig {
            repeat_read_bytes: 60_000,
            ..WatchConfig::default()
        }
    }

    fn repeated(per_sec: u64, size: Option<u64>) -> Option<Alert> {
        // 60 s window; the extra ticks let a series with an unknown size pass the grace period.
        let mut r = Rig::new(repeated_cfg60());
        r.size = size;
        r.run(
            60 + u64::from(SIZE_GRACE_SECS) - 1,
            &[rd(10, "a.exe", "C:\\x\\f.dat", per_sec)],
        );
        r.wd.alerts()
            .into_iter()
            .find(|a| a.code == "repeated_read")
    }

    #[test]
    fn repeated_read_threshold_and_severity() {
        // Known (small) file: the byte threshold and the Critical multiple decide.
        let small = Some(1000);
        assert!(repeated(999, small).is_none());
        assert_eq!(repeated(1000, small).unwrap().severity, Severity::Warning);
        assert_eq!(repeated(3999, small).unwrap().severity, Severity::Warning);
        assert_eq!(repeated(4000, small).unwrap().severity, Severity::Critical);
        // Unknown size: only from 4x, because an alert from 1x raises false alarms before the
        // size is resolved.
        assert!(repeated(3999, None).is_none());
        assert_eq!(repeated(4000, None).unwrap().severity, Severity::Critical);
    }

    #[test]
    fn repeated_read_ratio_boundary() {
        // 60_000 bytes read; ratio 10 => alert only when the file is at most 6_000 bytes.
        assert!(repeated(1000, Some(6001)).is_none());
        assert!(repeated(1000, Some(6000)).is_some());
        // A zero size counts as unknown: 1x the threshold is not enough, 4x is.
        assert!(repeated(1000, Some(0)).is_none());
        assert!(repeated(4000, Some(0)).is_some());
    }

    #[test]
    fn repeated_read_detail_and_label() {
        let mut r = Rig::new(small_read_cfg());
        r.labels = Labels(vec![(4360, "camsvc")]);
        r.size = Some(1000);
        r.run(
            60,
            &[rd(
                4360,
                "svchost.exe",
                "C:\\Program Files\\W\\warp-svc.exe",
                1000,
            )],
        );
        let a = only(&r, "repeated_read");
        assert_eq!(
            a.key,
            "repeated_read:0:svchost.exe:camsvc:C:\\Program Files\\W\\warp-svc.exe"
        );
        assert_eq!(
            a.title,
            "svchost.exe (camsvc) keeps re-reading warp-svc.exe"
        );
        assert!(a
            .detail
            .starts_with("svchost.exe (camsvc, pid 4360) read C:\\Program Files\\W\\warp-svc.exe 58.6 KB in the last minute"));
        assert!(a
            .detail
            .contains("(about 60 times the file size of 1000 B)"));
        assert_eq!(
            a.file.as_deref(),
            Some("C:\\Program Files\\W\\warp-svc.exe")
        );
        // The service only reads WARP's program file because WARP keeps calling it.
        let s = a.suggestion.as_deref().unwrap_or("");
        assert!(
            s.starts_with("warp-svc.exe is a program file read by svchost.exe"),
            "{s}"
        );
    }

    #[test]
    fn sustained_label_in_key_and_title() {
        let mut r = Rig::new(WatchConfig::default());
        r.labels = Labels(vec![(4360, "camsvc")]);
        r.run(60, &[wr(4360, "svchost.exe", 5 * MIB)]);
        let a = r.wd.alerts().remove(0);
        assert_eq!(a.key, "sustained_io:0:svchost.exe:camsvc");
        assert_eq!(a.title, "svchost.exe (camsvc) keeps using Disk 0");
        assert_eq!(a.label.as_deref(), Some("camsvc"));
        assert!(a.detail.contains("5.0 MB/s"));
        assert!(a.detail.contains("100%"));
        assert!(a.detail.contains("the last minute"));
        assert!(a.detail.contains("write"));
    }

    #[test]
    fn multi_service_label_names_services_without_command() {
        let mut r = Rig::new(WatchConfig::default());
        r.labels = Labels(vec![(4, "camsvc, Dhcp")]);
        r.run(60, &[wr(4, "svchost.exe", 5 * MIB)]);
        let a = r.wd.alerts().remove(0);
        assert!(a.detail.contains("camsvc, Dhcp"));
        assert!(!a.suggestion.unwrap().contains("Restart-Service"));
    }

    #[test]
    fn pid_change_keeps_alert() {
        let mut r = Rig::new(WatchConfig::default());
        r.run(30, &[wr(10, "a.exe", 5 * MIB)]);
        r.run(30, &[wr(11, "a.exe", 5 * MIB)]);
        let a = r.wd.alerts();
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].pid, 11);
        assert_eq!(r.wd.take_new().len(), 1);
    }

    #[test]
    fn image_name_is_case_insensitive() {
        let mut r = Rig::new(WatchConfig::default());
        r.run(30, &[wr(10, "A.EXE", 5 * MIB)]);
        r.run(30, &[wr(10, "a.exe", 5 * MIB)]);
        assert_eq!(r.wd.alerts().len(), 1);
    }

    #[test]
    fn clear_needs_sixty_seconds_below() {
        let mut r = Rig::new(cfg60());
        r.run(60, &[wr(10, "a.exe", 5 * MIB)]);
        assert_eq!(r.wd.alerts().len(), 1);
        // The average (5 MB/s * (60 - k) / 60) first drops below 70 % of the warning rate
        // (1.4 MB/s) after k = 44 quiet seconds, so 59 s below is k = 102.
        r.run(102, &[]);
        assert_eq!(r.wd.alerts().len(), 1, "59 s below 70 % must not clear");
        r.tick(&[]);
        assert!(r.wd.alerts().is_empty(), "60 s below 70 % clears");
        // And it can be raised again as a new alert.
        r.run(60, &[wr(10, "a.exe", 5 * MIB)]);
        assert_eq!(r.wd.alerts().len(), 1);
        assert!(!r.wd.take_new().is_empty());
    }

    #[test]
    fn hysteresis_zone_resets_the_clear_counter() {
        let mut r = Rig::new(cfg60());
        r.run(60, &[wr(10, "a.exe", 5 * MIB)]);
        // 30 s below 70 %, then 20 busy seconds bring the average back to 70..100 %.
        r.run(43 + 30, &[]);
        r.run(20, &[wr(10, "a.exe", 5 * MIB)]);
        // Without the reset the alert would clear well before this; with it, 59 s below
        // are needed again, counted from the moment the average fell below 70 % a second time.
        r.run(102, &[]);
        assert_eq!(r.wd.alerts().len(), 1);
        r.tick(&[]);
        assert!(r.wd.alerts().is_empty());
    }

    #[test]
    fn last_seen_updates_while_condition_holds() {
        let mut r = Rig::new(WatchConfig::default());
        r.run(60, &[wr(10, "a.exe", 5 * MIB)]);
        let first = r.wd.alerts().remove(0);
        r.run(10, &[wr(10, "a.exe", 5 * MIB)]);
        let later = r.wd.alerts().remove(0);
        assert_eq!(later.first_seen_ms, first.first_seen_ms);
        assert_eq!(later.last_seen_ms, first.last_seen_ms + 10_000);
    }

    #[test]
    fn escalation_reported_once_and_ordering() {
        let mut r = Rig::new(cfg60());
        r.run(60, &[wr(10, "a.exe", 3 * MIB)]);
        let n = r.wd.take_new();
        assert_eq!(n.len(), 1);
        assert_eq!(n[0].severity, Severity::Warning);
        assert!(r.wd.take_new().is_empty());
        let first_seen = r.wd.alerts()[0].first_seen_ms;
        r.run(40, &[wr(10, "a.exe", 30 * MIB)]);
        let n = r.wd.take_new();
        assert_eq!(n.len(), 1);
        assert_eq!(n[0].severity, Severity::Critical);
        assert_eq!(n[0].first_seen_ms, first_seen);
        assert!(r.wd.take_new().is_empty());
        assert_eq!(r.wd.alerts().len(), 1);
    }

    #[test]
    fn de_escalation_lowers_severity_without_new_notification() {
        let mut r = Rig::new(cfg60());
        r.run(60, &[wr(10, "a.exe", 30 * MIB)]);
        assert_eq!(r.wd.take_new()[0].severity, Severity::Critical);
        r.run(40, &[wr(10, "a.exe", 3 * MIB)]);
        let a = r.wd.alerts();
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].severity, Severity::Warning);
        assert!(r.wd.take_new().is_empty());
        // Critical again, without having cleared: already announced.
        r.run(60, &[wr(10, "a.exe", 30 * MIB)]);
        assert_eq!(r.wd.alerts()[0].severity, Severity::Critical);
        assert!(r.wd.take_new().is_empty());
    }

    #[test]
    fn critical_sorts_first_then_oldest() {
        let mut r = Rig::new(cfg60());
        r.run(
            60,
            &[
                wr(10, "a.exe", 3 * MIB),
                wr(11, "b.exe", 30 * MIB),
                wr(12, "c.exe", 3 * MIB),
            ],
        );
        let keys: Vec<String> = r.wd.alerts().into_iter().map(|a| a.key).collect();
        assert_eq!(
            keys,
            [
                "sustained_io:0:b.exe",
                "sustained_io:0:a.exe",
                "sustained_io:0:c.exe"
            ]
        );
    }

    #[test]
    fn dedupe_one_alert_not_one_per_second() {
        let mut r = Rig::new(WatchConfig::default());
        let mut total_new = 0;
        for _ in 0..180 {
            r.tick(&[wr(10, "a.exe", 5 * MIB)]);
            total_new += r.wd.take_new().len();
        }
        assert_eq!(total_new, 1);
        assert_eq!(r.wd.alerts().len(), 1);
    }

    #[test]
    fn dismiss_snooze_and_expiry() {
        let cfg = WatchConfig {
            snooze_secs: 100,
            ..WatchConfig::default()
        };
        let mut r = Rig::new(cfg);
        r.run(60, &[wr(10, "a.exe", 5 * MIB)]);
        let key = r.wd.alerts()[0].key.clone();
        r.wd.dismiss("nope", r.now());
        assert_eq!(r.wd.alerts().len(), 1, "unknown key is ignored");
        r.wd.dismiss(&key, r.now());
        assert!(r.wd.alerts().is_empty());
        assert!(r.wd.take_new().is_empty());
        r.run(98, &[wr(10, "a.exe", 5 * MIB)]);
        assert!(r.wd.alerts().is_empty(), "still snoozed");
        r.run(3, &[wr(10, "a.exe", 5 * MIB)]);
        assert_eq!(r.wd.alerts().len(), 1, "snooze expired");
    }

    #[test]
    fn undismiss_shows_the_alert_again_without_announcing_it_twice() {
        let mut r = Rig::new(WatchConfig::default());
        r.run(60, &[wr(10, "a.exe", 5 * MIB)]);
        let key = r.wd.alerts()[0].key.clone();
        r.wd.dismiss(&key, r.now());
        assert!(r.wd.alerts().is_empty());
        r.wd.undismiss("nope");
        assert!(r.wd.alerts().is_empty(), "unknown key changes nothing");
        r.wd.undismiss(&key);
        assert_eq!(r.wd.alerts().len(), 1);
        assert!(r.wd.take_new().is_empty(), "not a new alert");
        assert_eq!(r.wd.config().snooze_secs, 3600);
    }

    #[test]
    fn dismissed_alert_stays_hidden_when_it_reraises_inside_the_snooze() {
        let mut r = Rig::new(cfg60());
        r.run(60, &[wr(10, "a.exe", 3 * MIB)]);
        let key = r.wd.alerts()[0].key.clone();
        r.wd.dismiss(&key, r.now());
        r.run(32 + 60, &[]);
        r.run(60, &[wr(10, "a.exe", 3 * MIB)]);
        assert!(r.wd.alerts().is_empty());
        assert!(r.wd.take_new().is_empty());
    }

    #[test]
    fn unignore_process_watches_the_image_again() {
        let mut r = Rig::new(WatchConfig::default());
        r.wd.ignore_process("Backup.exe");
        r.wd.ignore_process("a.exe");
        assert_eq!(r.wd.ignored_processes(), ["a.exe", "backup.exe"]);
        r.wd.unignore_process("BACKUP.EXE");
        assert_eq!(r.wd.ignored_processes(), ["a.exe"]);
        // unknown names are a no-op
        r.wd.unignore_process("nope.exe");
        assert_eq!(r.wd.ignored_processes(), ["a.exe"]);
    }

    #[test]
    fn ignore_process_removes_and_prevents() {
        let mut r = Rig::new(WatchConfig::default());
        r.run(
            60,
            &[wr(10, "Backup.exe", 5 * MIB), wr(11, "other.exe", 5 * MIB)],
        );
        assert_eq!(r.wd.alerts().len(), 2);
        r.wd.ignore_process("bACKUP.EXE");
        let a = r.wd.alerts();
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].process, "other.exe");
        r.run(
            120,
            &[wr(10, "Backup.exe", 50 * MIB), wr(11, "other.exe", 5 * MIB)],
        );
        assert_eq!(r.wd.alerts().len(), 1);
        assert!(r.wd.take_new().iter().all(|a| a.process == "other.exe"));
    }

    #[test]
    fn same_second_is_processed_once_and_older_clock_ignored() {
        let mut r = Rig::new(WatchConfig::default());
        r.record(&[wr(10, "a.exe", MIB)]);
        r.sec += 1;
        r.observe_now();
        r.observe_now();
        r.wd.observe(r.now() + 400, &r.agg, &NoLabels, &|_| None);
        assert_eq!(r.wd.observed, 1);
        r.wd.observe(r.now() - 5000, &r.agg, &NoLabels, &|_| None);
        assert_eq!(r.wd.observed, 1);
        // The window holds the second exactly once.
        assert_eq!(r.wd.procs.values().next().unwrap().total, u128::from(MIB));
        r.wd.observe(0, &r.agg, &NoLabels, &|_| None);
        assert_eq!(r.wd.observed, 1);
    }

    #[test]
    fn catches_up_second_by_second_at_most_sixty() {
        let mut r = Rig::new(WatchConfig::default());
        r.tick(&[]);
        // 100 seconds pass without a call.
        for _ in 0..100 {
            r.record(&[wr(10, "a.exe", 5 * MIB)]);
            r.sec += 1;
        }
        r.observe_now();
        assert_eq!(r.wd.observed, 1 + 60);
        assert_eq!(r.wd.procs.values().next().unwrap().entries.len(), 60);
        assert_eq!(r.wd.alerts().len(), 1);
    }

    /// Time passes without a call: `idle` seconds without traffic, then seconds with `evs`.
    /// The next call comes at the end of the last of them and catches up on at most
    /// `MAX_CATCHUP_SECS`; here exactly the busy ones.
    fn stall(r: &mut Rig, idle: u64, evs: &[IoEvent]) {
        r.sec += idle;
        for _ in 1..MAX_CATCHUP_SECS {
            r.record(evs);
            r.sec += 1;
        }
        r.tick(evs);
    }

    fn only(r: &Rig, code: &str) -> Alert {
        r.wd.alerts().into_iter().find(|a| a.code == code).unwrap()
    }

    #[test]
    fn a_stall_while_warming_up_raises_no_false_alert() {
        // 50 busy seconds, 90 idle ones nobody looked at, 60 busy ones: busy for 110 of 200 s.
        let mut r = Rig::new(WatchConfig::default());
        let busy = [wr(10, "a.exe", 3 * MIB)];
        r.run(50, &busy);
        stall(&mut r, 90, &busy);
        assert!(r.wd.alerts().is_empty(), "{:?}", r.wd.alerts());
        assert!(r.wd.take_new().is_empty());
    }

    #[test]
    fn sustained_numbers_after_a_stall_follow_the_elapsed_time() {
        // 160 busy seconds in 190 s of time.
        let mut r = Rig::new(WatchConfig::default());
        let busy = [wr(10, "a.exe", 3 * MIB)];
        r.run(100, &busy);
        stall(&mut r, 30, &busy);
        assert_eq!(
            only(&r, "sustained_io").detail,
            "2.5 MB/s on average over the last 3 minutes (0 B/s read, 2.5 MB/s write), active 84% of the time."
        );
    }

    #[test]
    fn disk_reads_are_asked_over_the_same_span_as_the_file_reads_after_a_stall() {
        // Every file read went to the disk, and PDH kept sampling through the stall.
        let mut r = Rig::new(small_read_cfg());
        let busy = [rd(10, "a.exe", r"C:\x\f.dat", 3 * MIB)];
        r.run(100, &busy);
        r.sec += 100;
        for _ in 0..MAX_CATCHUP_SECS {
            r.record(&busy);
            r.sec += 1;
        }
        let mut pdh = crate::cache::DiskReadHistory::new();
        for sec in START_SEC..r.sec {
            let idle = (START_SEC + 100..START_SEC + 200).contains(&sec);
            let bps = if idle { 0.0 } else { (3 * MIB) as f64 };
            pdh.record(0, (sec + 1) * 1000, bps);
        }
        let (now, size) = (r.now(), r.size);
        r.wd.observe_with_disk_reads(now, &r.agg, &NoLabels, &move |_| size, &|d, secs| {
            pdh.bytes_in(d, now, secs)
        });
        let a = only(&r, "repeated_read");
        let c = a.cache_served.expect("flag");
        assert_eq!(c.file_read_bytes, 160 * 3 * MIB);
        assert_eq!(c.disk_read_bytes, 160 * 3 * MIB);
        assert_eq!(c.class, CacheClass::DiskBacked);
        assert!(a.detail.contains("in the last 4 minutes"), "{}", a.detail);
    }

    #[test]
    fn a_stall_after_quiet_seconds_that_were_read_still_adds_to_the_divisor() {
        // 30 quiet seconds read, then busy for 160 of the next 190.
        let mut r = Rig::new(WatchConfig::default());
        let busy = [wr(10, "a.exe", 3 * MIB)];
        r.run(30, &[]);
        r.run(100, &busy);
        stall(&mut r, 30, &busy);
        // 160 busy seconds of 220: under the active share an alert needs
        assert!(r.wd.alerts().is_empty(), "{:?}", r.wd.alerts());
    }

    #[test]
    fn the_warm_up_counts_the_seconds_read_not_the_time_that_passed() {
        let mut r = Rig::new(WatchConfig {
            window_secs: 600,
            ..small_read_cfg()
        });
        let busy = [rd(10, "a.exe", r"C:\x\f.dat", 3 * MIB)];
        r.run(10, &busy);
        stall(&mut r, 60, &busy);
        assert_eq!(r.wd.observed, 70);
        assert!(r.wd.alerts().is_empty(), "{:?}", r.wd.alerts());
    }

    #[test]
    fn the_sustained_cache_evidence_covers_the_skipped_time() {
        let mut r = Rig::new(small_read_cfg());
        let busy = [rd(10, "a.exe", r"C:\x\f.dat", 3 * MIB)];
        r.run(100, &busy);
        r.sec += 30;
        for _ in 0..MAX_CATCHUP_SECS {
            r.record(&busy);
            r.sec += 1;
        }
        let mut pdh = crate::cache::DiskReadHistory::new();
        for sec in START_SEC..r.sec {
            pdh.record(0, (sec + 1) * 1000, (3 * MIB) as f64);
        }
        let asked = std::cell::RefCell::new(Vec::new());
        let (now, size) = (r.now(), r.size);
        r.wd.observe_with_disk_reads(now, &r.agg, &NoLabels, &move |_| size, &|d, secs| {
            asked.borrow_mut().push(secs);
            pdh.bytes_in(d, now, secs)
        });
        assert!(only(&r, "sustained_io").cache_served.is_some());
        // each caught-up second is judged over its own span, the 30 skipped ones included
        let asked = asked.into_inner();
        assert_eq!(
            (asked.first(), asked.last()),
            (Some(&131), Some(&190)),
            "{asked:?}"
        );
    }

    #[test]
    fn a_stall_longer_than_the_window_while_warming_up_leaves_a_full_window() {
        let mut r = Rig::new(small_read_cfg());
        let busy = [rd(10, "a.exe", r"C:\x\f.dat", 3 * MIB)];
        r.run(100, &busy);
        stall(&mut r, 1000, &busy);
        // Only the caught-up minute is left, and it is a minute of the whole window.
        let a = only(&r, "repeated_read");
        assert!(a.detail.contains("in the last 5 minutes"), "{}", a.detail);
    }

    #[test]
    fn series_are_bounded_and_the_heaviest_survive() {
        let cfg = WatchConfig {
            max_series: 20,
            ..WatchConfig::default()
        };
        let mut r = Rig::new(cfg);
        for t in 0..100u64 {
            let mut evs = vec![rd(1, "heavy.exe", "C:\\heavy.dat", 10_000)];
            for i in 0..40u64 {
                let n = t * 40 + i;
                evs.push(rd(
                    u32::try_from(n).unwrap(),
                    &format!("p{n}.exe"),
                    &format!("C:\\f{n}.dat"),
                    1,
                ));
            }
            r.tick(&evs);
            assert!(r.wd.procs.len() <= 20);
            assert!(r.wd.files.len() <= 20);
        }
        assert!(r.wd.procs.keys().any(|k| k.1 == "heavy.exe"));
        assert!(r.wd.files.keys().any(|k| k.1 == "heavy.exe"));
    }

    #[test]
    fn a_new_reader_builds_history_in_a_full_map() {
        let mut r = Rig::new(WatchConfig {
            max_series: 10,
            ..cfg60()
        });
        let old: Vec<IoEvent> = (0..10u32)
            .map(|i| rd(i, "old.exe", &format!("C:\\old{i}"), 100 * MIB))
            .collect();
        r.tick(&old);
        r.run(5, &[rd(99, "new.exe", "C:\\new", 1000)]);
        assert_eq!(r.wd.files.len(), 10);
        let new = r.wd.files.iter().find(|(k, _)| k.1 == "new.exe");
        assert_eq!(new.map(|(_, s)| s.entries.len()), Some(5));
    }

    #[test]
    fn a_program_of_many_processes_is_summed_over_all_of_them() {
        let mut r = Rig::new(cfg60());
        let count = 4 * u32::try_from(TOP_ROWS).unwrap();
        let evs: Vec<IoEvent> = (0..count).map(|i| wr(i, "many.exe", 1000)).collect();
        r.tick(&evs);
        let many = r.wd.procs.iter().find(|(k, _)| k.1 == "many.exe");
        assert_eq!(many.map(|(_, s)| s.total), Some(u128::from(count) * 1000));
    }

    #[test]
    fn writers_do_not_take_the_places_of_readers() {
        let mut r = Rig::new(cfg60());
        let mut evs: Vec<IoEvent> = (0..TOP_ROWS)
            .map(|i| {
                let file = format!("C:\\w{i}");
                ev(0, 1, "w.exe", Some(&file), IoKind::Write, 10 * MIB)
            })
            .collect();
        evs.push(rd(2, "r.exe", "C:\\r", 1000));
        r.tick(&evs);
        assert!(r.wd.files.keys().any(|k| k.1 == "r.exe"));
    }

    #[test]
    fn idle_series_are_dropped_after_a_window() {
        let mut r = Rig::new(cfg60());
        r.run(5, &[wr(10, "a.exe", MIB)]);
        r.run(60, &[]);
        assert!(r.wd.procs.is_empty());
        assert!(r.wd.files.is_empty());
    }

    #[test]
    fn a_service_re_reading_another_program_points_at_that_program() {
        let warp = r"C:\Program Files\Cloudflare\Cloudflare WARP\warp-svc.exe";
        let s = suggestion("repeated_read", "svchost.exe", Some("camsvc"), Some(warp));
        assert!(
            s.starts_with("warp-svc.exe is a program file read by svchost.exe"),
            "{s}"
        );
        assert!(!s.contains("Restart-Service"), "{s}");
        // one sentence with single spaces: a line break in the source must not leave a run of them
        assert!(!s.contains("  "), "{s}");
        // a data file, or the reader's own image, gets the general advice
        let data = suggestion(
            "repeated_read",
            "svchost.exe",
            Some("camsvc"),
            Some(r"C:\x\a.db"),
        );
        assert!(data.contains("Restart-Service camsvc"), "{data}");
        let own = suggestion("repeated_read", "app.exe", None, Some(r"C:\x\APP.EXE"));
        assert!(own.contains("keeps reading the same file"), "{own}");
        // sustained I/O is unchanged
        assert!(
            suggestion("sustained_io", "svchost.exe", Some("camsvc"), Some(warp))
                .contains("Restart-Service camsvc")
        );
        assert_eq!(
            other_program("x.exe", Some("C:/a/B.DLL")).as_deref(),
            Some("B.DLL")
        );
        assert_eq!(other_program("x.exe", None), None);
    }

    #[test]
    fn suggestion_is_validated() {
        for bad in [
            "bad name", "a;b", "a&b", "a\"b", "a'b", "séc", "a,b", "", "a|b", "$(x)", "a`b",
        ] {
            let s = suggestion("sustained_io", "svchost.exe", Some(bad), None);
            assert!(!s.contains("Restart-Service"), "{bad:?} -> {s}");
        }
        assert_eq!(
            suggestion("sustained_io", "svchost.exe", Some("Cap-Acc_Mgr.1"), None),
            "Restart the service from an elevated PowerShell: Restart-Service Cap-Acc_Mgr.1"
        );
        assert!(
            !suggestion("sustained_io", "chrome.exe", Some("camsvc"), None)
                .contains("Restart-Service")
        );
        assert!(suggestion("sustained_io", "chrome.exe", None, None)
            .starts_with("Check what chrome.exe is doing"));
        assert!(suggestion("repeated_read", "chrome.exe", None, None)
            .contains("keeps reading the same file"));
    }

    #[test]
    fn hostile_label_never_yields_a_command() {
        let mut r = Rig::new(WatchConfig::default());
        r.labels = Labels(vec![(4, "x; calc.exe\n& y")]);
        r.run(60, &[wr(4, "svchost.exe", 5 * MIB)]);
        let a = r.wd.alerts().remove(0);
        assert!(!a.suggestion.unwrap().contains("Restart-Service"));
        assert!(!a.title.contains('\n'));
    }

    #[test]
    fn extreme_numbers_do_not_panic() {
        let mut r = Rig::new(WatchConfig::default());
        r.run(
            70,
            &[
                wr(10, "a.exe", u64::MAX),
                wr(10, "a.exe", u64::MAX),
                rd(10, "a.exe", "C:\\f", u64::MAX),
                rd(11, "b.exe", "C:\\g", u64::MAX),
            ],
        );
        assert!(r
            .wd
            .alerts()
            .iter()
            .any(|a| a.severity == Severity::Critical));
        assert!(!r.wd.alerts()[0].detail.is_empty());
    }

    #[test]
    fn nan_and_degenerate_config_never_panics() {
        let cfg = WatchConfig {
            window_secs: 0,
            sustained_warn_bps: f64::NAN,
            sustained_crit_bps: f64::NAN,
            min_active_fraction: f64::NAN,
            repeat_read_bytes: 0,
            repeat_read_ratio: f64::NAN,
            snooze_secs: u64::MAX,
            max_series: 0,
        };
        let mut r = Rig::new(cfg);
        r.size = Some(5);
        r.run(80, &[wr(10, "a.exe", MIB), rd(10, "a.exe", "C:\\f", MIB)]);
        let _ = r.wd.alerts();
        let _ = r.wd.take_new();
        r.wd.dismiss("x", u64::MAX);
        let infinite = WatchConfig {
            sustained_warn_bps: f64::INFINITY,
            sustained_crit_bps: f64::NEG_INFINITY,
            repeat_read_ratio: f64::INFINITY,
            ..WatchConfig::default()
        };
        let mut r = Rig::new(infinite);
        r.size = Some(1);
        r.run(
            70,
            &[wr(10, "a.exe", MIB), rd(10, "a.exe", "C:\\f", 300 * MIB)],
        );
        let _ = r.wd.alerts();
    }

    fn has_ctl(a: &Alert) -> bool {
        let bad = |s: &str| s.chars().any(char::is_control);
        bad(&a.key)
            || bad(&a.title)
            || bad(&a.detail)
            || bad(&a.process)
            || a.file.as_deref().is_some_and(bad)
            || a.label.as_deref().is_some_and(bad)
            || a.suggestion.as_deref().is_some_and(bad)
    }

    #[test]
    fn hostile_image_and_path_carry_no_control_characters() {
        let image = "evil\n\x1b[2J.exe";
        let path = "C:\\d\nir\x1b[0m\\f.dat";
        let mut r = Rig::new(small_read_cfg());
        r.run(60, &[rd(10, image, path, 3 * MIB)]);
        let alerts = r.wd.alerts();
        assert!(alerts.iter().any(|a| a.code == "sustained_io"));
        assert!(alerts.iter().any(|a| a.code == "repeated_read"));
        for a in &alerts {
            assert!(!has_ctl(a), "control character in {a:?}");
        }
        let rep = alerts.iter().find(|a| a.code == "repeated_read").unwrap();
        assert_eq!(rep.process, "evil  [2J.exe");
        assert_eq!(rep.file.as_deref(), Some("C:\\d ir [0m\\f.dat"));
        // The same hostile name can be ignored, in raw or cleaned form.
        r.wd.ignore_process(image);
        r.run(5, &[rd(10, image, path, 3 * MIB)]);
        assert!(r.wd.alerts().is_empty());
        assert!(r.wd.procs.is_empty() && r.wd.files.is_empty());
    }

    #[test]
    fn two_svchost_instances_with_different_labels_are_two_alerts() {
        let mut r = Rig::new(WatchConfig::default());
        r.labels = Labels(vec![(4, "camsvc"), (5, "Dhcp")]);
        r.run(
            60,
            &[wr(4, "svchost.exe", 5 * MIB), wr(5, "svchost.exe", 5 * MIB)],
        );
        let mut keys: Vec<String> = r.wd.alerts().into_iter().map(|a| a.key).collect();
        keys.sort();
        assert_eq!(
            keys,
            [
                "sustained_io:0:svchost.exe:Dhcp",
                "sustained_io:0:svchost.exe:camsvc"
            ]
        );
        let a = r.wd.alerts();
        let cam = a
            .iter()
            .find(|a| a.label.as_deref() == Some("camsvc"))
            .unwrap();
        assert_eq!(cam.pid, 4);
        assert!(
            cam.detail.contains("5.0 MB/s"),
            "not merged: {}",
            cam.detail
        );
    }

    #[test]
    fn file_writes_do_not_count_as_repeated_reads() {
        // Write-only traffic never raises repeated_read.
        let mut r = Rig::new(small_read_cfg());
        r.run(
            60,
            &[ev(
                0,
                10,
                "a.exe",
                Some("C:\\f.dat"),
                IoKind::Write,
                1 << 30,
            )],
        );
        assert!(r.wd.alerts().iter().all(|a| a.code != "repeated_read"));
        // 6000 bytes read (below the 60_000 threshold) next to 54 000 bytes written to the
        // same file.
        let mut r = Rig::new(small_read_cfg());
        r.run(
            60,
            &[
                rd(10, "a.exe", "C:\\f.dat", 100),
                ev(0, 10, "a.exe", Some("C:\\f.dat"), IoKind::Write, 900),
            ],
        );
        assert!(r.wd.alerts().iter().all(|a| a.code != "repeated_read"));
        assert_eq!(r.wd.files.values().next().unwrap().total, 6000);
    }

    #[test]
    fn same_process_on_two_disks_is_two_alerts() {
        let mut r = Rig::new(small_read_cfg());
        r.run(
            60,
            &[
                ev(0, 10, "a.exe", Some("C:\\f.dat"), IoKind::Read, 3 * MIB),
                ev(1, 10, "a.exe", Some("C:\\f.dat"), IoKind::Read, 3 * MIB),
            ],
        );
        let alerts = r.wd.alerts();
        let mut sustained: Vec<&str> = alerts
            .iter()
            .filter(|a| a.code == "sustained_io")
            .map(|a| a.title.as_str())
            .collect();
        sustained.sort_unstable();
        assert_eq!(
            sustained,
            ["a.exe keeps using Disk 0", "a.exe keeps using Disk 1"]
        );
        let mut repeated: Vec<u32> = alerts
            .iter()
            .filter(|a| a.code == "repeated_read")
            .map(|a| a.disk)
            .collect();
        repeated.sort_unstable();
        assert_eq!(repeated, [0, 1]);
        let keys: HashSet<&str> = alerts.iter().map(|a| a.key.as_str()).collect();
        assert_eq!(keys.len(), 4);
    }

    #[test]
    fn sustained_detail_has_exact_read_and_write_rates() {
        let mut r = Rig::new(WatchConfig::default());
        r.run(
            60,
            &[
                ev(0, 10, "a.exe", None, IoKind::Read, 3 * MIB),
                wr(10, "a.exe", MIB),
            ],
        );
        let a = r.wd.alerts().remove(0);
        assert_eq!(
            a.detail,
            "4.0 MB/s on average over the last minute (3.0 MB/s read, 1.0 MB/s write), active 100% of the time."
        );
    }

    #[test]
    fn other_and_unknown_file_rows_are_never_alerted() {
        // With one key per bucket, the second process folds into <other>.
        let mut r = Rig::new(small_read_cfg());
        r.agg = Aggregator::new(Config {
            history_secs: 600,
            max_keys_per_bucket: 1,
        });
        r.run(
            60,
            &[
                wr(1, "first.exe", 1),
                rd(2, "big.exe", "C:\\big.dat", 5 * MIB),
            ],
        );
        assert!(r.wd.alerts().is_empty(), "{:?}", r.wd.alerts());
        assert!(r.wd.files.is_empty());
        // Reads without a file name land on <unknown>: no repeated_read series.
        let mut r = Rig::new(small_read_cfg());
        r.run(60, &[ev(0, 10, "a.exe", None, IoKind::Read, 3 * MIB)]);
        assert!(r.wd.files.is_empty());
        let codes: Vec<&str> = r.wd.alerts().iter().map(|a| a.code).collect();
        assert_eq!(codes, ["sustained_io"]);
    }

    #[test]
    fn ignore_process_also_drops_file_series_and_their_alerts() {
        let mut r = Rig::new(small_read_cfg());
        r.run(60, &[rd(10, "A.exe", "C:\\f.dat", 1000)]);
        assert!(r.wd.alerts().iter().any(|a| a.code == "repeated_read"));
        r.wd.ignore_process("a.EXE");
        assert!(r.wd.files.is_empty() && r.wd.procs.is_empty());
        assert!(r.wd.alerts().is_empty());
        assert!(r.wd.take_new().is_empty());
        // A leftover file series would raise the alert again on the next tick.
        r.run(3, &[]);
        assert!(r.wd.alerts().is_empty());
    }

    fn repeated_cfg60() -> WatchConfig {
        WatchConfig {
            window_secs: 60,
            ..small_read_cfg()
        }
    }

    #[test]
    fn repeated_read_clear_needs_sixty_seconds_below_seventy_percent() {
        let mut r = Rig::new(repeated_cfg60());
        r.run(60, &[rd(10, "a.exe", "C:\\f.dat", 1000)]);
        assert_eq!(r.wd.alerts().len(), 1);
        // The window read total (1000 * (60 - k)) first drops below 70 % of 60_000 at k = 19
        // (41_000; k = 18 is exactly 42_000), so 59 s below is k = 77.
        r.run(77, &[]);
        assert_eq!(r.wd.alerts().len(), 1, "59 s below 70 % must not clear");
        r.tick(&[]);
        assert!(r.wd.alerts().is_empty(), "60 s below 70 % clears");
    }

    #[test]
    fn repeated_read_hysteresis_zone_resets_the_clear_counter() {
        let mut r = Rig::new(repeated_cfg60());
        r.run(60, &[rd(10, "a.exe", "C:\\f.dat", 1000)]);
        // 22 s below 70 % (the window read total is 20_000 after 40 quiet seconds), then 15
        // busy seconds at 3000 B/s bring it back to 50_000: the zone, neither hold nor below.
        r.run(40, &[]);
        r.run(15, &[rd(10, "a.exe", "C:\\f.dat", 3000)]);
        // The busy seconds age out of the window and the total falls below 70 % again after 46
        // quiet seconds: 59 s below (105 in all) must not clear, and without the reset the
        // alert would have cleared about 40 s earlier.
        r.run(46 + 59, &[]);
        assert_eq!(r.wd.alerts().len(), 1);
        r.tick(&[]);
        assert!(r.wd.alerts().is_empty());
    }

    #[test]
    fn repeated_read_escalates_to_critical_once() {
        let mut r = Rig::new(repeated_cfg60());
        r.run(60, &[rd(10, "a.exe", "C:\\f.dat", 1000)]);
        let n = r.wd.take_new();
        assert_eq!(n.len(), 1);
        assert_eq!(n[0].severity, Severity::Warning);
        let first = n[0].first_seen_ms;
        // 5000 B/s for a full window is 300_000 B, at least four times the threshold.
        r.run(60, &[rd(10, "a.exe", "C:\\f.dat", 5000)]);
        let n = r.wd.take_new();
        assert_eq!(n.len(), 1);
        assert_eq!(n[0].severity, Severity::Critical);
        assert_eq!(n[0].code, "repeated_read");
        assert_eq!(n[0].first_seen_ms, first);
        assert!(r.wd.take_new().is_empty());
    }

    #[test]
    fn alerts_pending_and_snoozed_stay_bounded() {
        let cfg = WatchConfig {
            max_series: 5,
            ..WatchConfig::default()
        };
        let mut r = Rig::new(cfg);
        for t in 0..150u64 {
            // 12 steady processes of different weight: only the 5 heaviest are kept.
            let evs: Vec<IoEvent> = (0..12u32)
                .map(|i| wr(100 + i, &format!("p{i}.exe"), u64::from(i + 3) * MIB))
                .collect();
            r.tick(&evs);
            if t % 10 == 0 {
                for a in r.wd.alerts() {
                    r.wd.dismiss(&a.key, r.now());
                }
            }
            assert!(r.wd.alerts.len() <= 5);
            assert!(r.wd.pending.len() <= 5);
            assert!(r.wd.snoozed.len() <= 5);
        }
        let mut names: Vec<String> =
            r.wd.alerts
                .values()
                .map(|s| s.alert.process.clone())
                .collect();
        names.sort();
        assert_eq!(names, ["p10.exe", "p11.exe", "p7.exe", "p8.exe", "p9.exe"]);
    }

    #[test]
    fn cleared_alerts_leave_the_pending_queue() {
        let mut r = Rig::new(cfg60());
        r.run(70, &[wr(100, "a.exe", 20 * MIB)]);
        assert!(!r.wd.alerts().is_empty());
        assert!(!r.wd.pending.is_empty());
        // The load stops: the alert clears, and nobody ever calls take_new (MCP).
        r.run(u64::from(CLEAR_SECS) + 70, &[]);
        assert!(r.wd.alerts.is_empty());
        assert!(r.wd.pending.is_empty(), "{:?}", r.wd.pending);
        assert!(r.wd.take_new().is_empty());
    }

    #[test]
    fn pending_is_capped_dropping_the_oldest() {
        let cfg = WatchConfig {
            max_series: 3,
            ..cfg60()
        };
        let mut wd = Watchdog::new(cfg);
        let mk = |k: &str, t: u64| AlertState {
            alert: Alert {
                key: k.to_string(),
                severity: Severity::Warning,
                code: "sustained_io",
                disk: 0,
                process: k.to_string(),
                pid: 1,
                label: None,
                file: None,
                title: String::new(),
                detail: String::new(),
                suggestion: None,
                first_seen_ms: t,
                last_seen_ms: t,
                cache_served: None,
                params: None,
                top_files: Vec::new(),
                top_files_secs: 0,
            },
            below: 0,
            announced: Severity::Warning,
        };
        for (i, k) in ["a", "b", "c", "d", "e"].iter().enumerate() {
            wd.alerts.insert(
                AlertId::Sustained((i as u32, k.to_string(), String::new())),
                mk(k, i as u64),
            );
            wd.pending.insert(k.to_string());
            wd.cap_pending();
        }
        let left: Vec<&str> = wd.pending.iter().map(String::as_str).collect();
        assert_eq!(left, ["c", "d", "e"]);
    }

    #[test]
    fn clock_before_one_second_is_harmless() {
        let agg = Aggregator::new(Config::default());
        let mut wd = Watchdog::new(WatchConfig::default());
        wd.observe(0, &agg, &NoLabels, &|_| None);
        wd.observe(999, &agg, &NoLabels, &|_| None);
        assert_eq!(wd.observed, 0);
        assert!(wd.alerts().is_empty());
    }

    fn nvme_like_cfg60() -> WatchConfig {
        WatchConfig {
            window_secs: 60,
            sustained_warn_bps: 20.0 * 1024.0 * 1024.0,
            sustained_crit_bps: 100.0 * 1024.0 * 1024.0,
            ..WatchConfig::default()
        }
    }

    #[test]
    fn set_config_replaces_the_thresholds_and_keeps_the_series() {
        let mut r = Rig::new(cfg60());
        r.run(60, &[wr(10, "a.exe", 3 * MIB)]);
        assert_eq!(r.wd.alerts().len(), 1);
        let (procs, observed) = (r.wd.procs.len(), r.wd.observed);
        let total: Vec<u128> = r.wd.procs.values().map(|s| s.total).collect();
        r.wd.set_config(nvme_like_cfg60());
        assert_eq!(r.wd.config().sustained_warn_bps, 20.0 * 1024.0 * 1024.0);
        assert_eq!(r.wd.procs.len(), procs);
        assert_eq!(r.wd.observed, observed);
        assert_eq!(
            r.wd.procs.values().map(|s| s.total).collect::<Vec<_>>(),
            total
        );
        assert_eq!(
            r.wd.alerts().len(),
            1,
            "the alert is not dropped by the swap itself"
        );
    }

    #[test]
    fn a_rate_that_alerted_before_the_swap_does_not_newly_alert_after_it() {
        let mut r = Rig::new(cfg60());
        r.run(60, &[wr(10, "a.exe", 3 * MIB)]);
        assert_eq!(r.wd.alerts().len(), 1);
        r.wd.take_new();
        r.wd.set_config(nvme_like_cfg60());
        // A second process at the same rate: with the NVMe numbers it never alerts.
        r.run(60, &[wr(10, "a.exe", 3 * MIB), wr(11, "b.exe", 3 * MIB)]);
        assert!(
            r.wd.alerts().iter().all(|a| a.process != "b.exe"),
            "{:?}",
            r.wd.alerts()
        );
        assert!(r.wd.take_new().is_empty());
        // The old alert clears through the hysteresis (60 s below the clear level), not at once.
        r.run(10, &[wr(10, "a.exe", 3 * MIB)]);
        assert!(r.wd.alerts().is_empty(), "{:?}", r.wd.alerts());
    }

    #[test]
    fn swapping_back_to_the_stricter_config_alerts_again() {
        let mut r = Rig::new(nvme_like_cfg60());
        r.run(60, &[wr(10, "a.exe", 3 * MIB)]);
        assert!(r.wd.alerts().is_empty());
        r.wd.set_config(cfg60());
        // The collected minute is judged with the stricter numbers at the next tick.
        r.tick(&[wr(10, "a.exe", 3 * MIB)]);
        let a = r.wd.alerts();
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].severity, Severity::Warning);
        r.wd.set_config(nvme_like_cfg60());
        r.wd.set_config(cfg60());
        r.tick(&[wr(10, "a.exe", 3 * MIB)]);
        assert_eq!(r.wd.alerts().len(), 1);
    }

    #[test]
    fn set_config_survives_odd_values() {
        let mut r = Rig::new(cfg60());
        r.run(30, &[wr(10, "a.exe", 3 * MIB)]);
        r.wd.set_config(WatchConfig {
            window_secs: 0,
            max_series: 0,
            sustained_warn_bps: f64::NAN,
            ..WatchConfig::default()
        });
        r.run(5, &[wr(10, "a.exe", 3 * MIB)]);
        r.wd.set_config(WatchConfig {
            window_secs: 10,
            ..WatchConfig::default()
        });
        r.run(5, &[wr(10, "a.exe", 3 * MIB)]);
    }

    #[test]
    fn config_returns_the_configuration_it_was_built_with() {
        let wd = Watchdog::new(WatchConfig {
            window_secs: 123,
            sustained_warn_bps: 7.0,
            sustained_crit_bps: 9.0,
            min_active_fraction: 0.25,
            repeat_read_bytes: 77,
            repeat_read_ratio: 3.5,
            snooze_secs: 9,
            max_series: 7,
        });
        let c = wd.config();
        assert_eq!(c.window_secs, 123);
        assert_eq!(c.sustained_warn_bps, 7.0);
        assert_eq!(c.sustained_crit_bps, 9.0);
        assert_eq!(c.min_active_fraction, 0.25);
        assert_eq!(c.repeat_read_bytes, 77);
        assert_eq!(c.repeat_read_ratio, 3.5);
        assert_eq!(c.snooze_secs, 9);
        assert_eq!(c.max_series, 7);
    }

    #[test]
    fn snooze_entry_is_forgotten_exactly_when_it_expires() {
        let cfg = WatchConfig {
            snooze_secs: 100,
            ..WatchConfig::default()
        };
        let mut r = Rig::new(cfg);
        r.run(60, &[wr(10, "a.exe", 5 * MIB)]);
        let key = r.wd.alerts()[0].key.clone();
        let until = r.now() + 100_000;
        r.wd.dismiss(&key, r.now());
        assert_eq!(r.wd.snoozed.get(&key), Some(&until));
        r.wd.observe(until - 1, &r.agg, &NoLabels, &|_| None);
        assert_eq!(r.wd.snoozed.len(), 1, "one ms before the end it is kept");
        r.wd.observe(until, &r.agg, &NoLabels, &|_| None);
        assert!(r.wd.snoozed.is_empty(), "at the end it is dropped");
    }

    #[test]
    fn heaviest_process_row_names_the_series_and_ties_keep_the_first() {
        // Same key (image lower-case, no label); equal bytes: the first row in report order
        // (by name, then pid) stays, a later equal row must not take over.
        let mut r = Rig::new(WatchConfig::default());
        r.run(60, &[wr(10, "A.exe", 3 * MIB), wr(11, "a.exe", 3 * MIB)]);
        let a = r.wd.alerts().remove(0);
        assert_eq!(a.pid, 10);
        assert_eq!(a.process, "A.exe");
        assert!(a.detail.contains("6.0 MB/s"), "{}", a.detail);
    }

    #[test]
    fn heaviest_reader_names_the_file_series() {
        let f = r"C:\x\f.dat";
        let find = |r: &Rig| {
            r.wd.alerts()
                .into_iter()
                .find(|a| a.code == "repeated_read")
                .unwrap()
        };
        // The first row has more bytes in total (writes) but fewer reads: the second row
        // read the most and names the series (pid, image and label).
        let mut r = Rig::new(small_read_cfg());
        r.labels = Labels(vec![(10, "x"), (11, "y")]);
        r.run(
            60,
            &[
                rd(10, "A.exe", f, 1000),
                ev(0, 10, "A.exe", Some(f), IoKind::Write, 5000),
                rd(11, "a.exe", f, 3000),
            ],
        );
        let a = find(&r);
        assert_eq!(a.pid, 11);
        assert_eq!(a.process, "a.exe");
        assert_eq!(a.label.as_deref(), Some("y"));
        assert_eq!(a.key, format!("repeated_read:0:a.exe:y:{f}"));
        // Equal reads: the first row stays.
        let mut r = Rig::new(small_read_cfg());
        r.labels = Labels(vec![(10, "x"), (11, "y")]);
        r.run(60, &[rd(10, "A.exe", f, 2000), rd(11, "a.exe", f, 2000)]);
        let a = find(&r);
        assert_eq!(a.pid, 10);
        assert_eq!(a.process, "A.exe");
        assert_eq!(a.label.as_deref(), Some("x"));
    }

    #[test]
    fn write_only_file_rows_create_no_file_series() {
        let mut r = Rig::new(small_read_cfg());
        r.run(
            5,
            &[ev(0, 10, "a.exe", Some(r"C:\f.dat"), IoKind::Write, 1000)],
        );
        assert!(r.wd.files.is_empty());
        assert_eq!(r.wd.procs.len(), 1);
    }

    #[test]
    fn is_multi_needs_a_comma_or_a_space() {
        assert!(is_multi(Some("a,b")));
        assert!(is_multi(Some("a b")));
        assert!(is_multi(Some("a, b")));
        assert!(!is_multi(Some("ab")));
        assert!(!is_multi(Some("")));
        assert!(!is_multi(None));
    }

    #[test]
    fn last_phrase_exact_text() {
        assert_eq!(last_phrase(-5.0), "the last 0 seconds");
        assert_eq!(last_phrase(0.0), "the last 0 seconds");
        assert_eq!(last_phrase(1.0), "the last 1 seconds");
        assert_eq!(last_phrase(30.0), "the last 30 seconds");
        assert_eq!(last_phrase(59.0), "the last 59 seconds");
        assert_eq!(last_phrase(60.0), "the last minute");
        assert_eq!(last_phrase(89.0), "the last minute");
        assert_eq!(last_phrase(90.0), "the last 2 minutes");
        assert_eq!(last_phrase(300.0), "the last 5 minutes");
    }

    #[test]
    fn sustained_below_versus_zone_boundary() {
        // 70 % of 1000 B/s is 700 B/s; over 60 s that is 42_000 bytes. One busy second out of
        // 60 is far below the active fraction, so only the clear/zone decision is left.
        let cfg = WatchConfig {
            sustained_warn_bps: 1000.0,
            sustained_crit_bps: 2000.0,
            min_active_fraction: 1.0,
            ..WatchConfig::default()
        };
        assert_eq!(CLEAR_FRACTION * cfg.sustained_warn_bps, 700.0);
        let verdict = |total: u64| {
            let mut s = Series::new(0, "a.exe", None, None, 1);
            s.push(1, total, 0);
            sustained_verdict(&cfg, &s, 60.0, 0)
        };
        assert!(matches!(verdict(41_999), Verdict::Below));
        assert!(matches!(verdict(42_000), Verdict::Zone));
        assert!(matches!(verdict(42_001), Verdict::Zone));
    }

    #[test]
    fn repeated_read_zero_size_is_unknown_in_the_detail_too() {
        let a = repeated(4000, Some(0)).unwrap();
        assert_eq!(
            a.detail,
            r"a.exe (pid 10) read C:\x\f.dat 234.4 KB in the last minute."
        );
        let a = repeated(1000, Some(1000)).unwrap();
        assert!(a
            .detail
            .ends_with(" (about 60 times the file size of 1000 B)."));
    }

    const FILE: &str = r"C:\x\f.dat";

    /// Tick `ticks` seconds reading `per_sec` bytes of `FILE`, the size answering `size`.
    fn size_run(r: &mut Rig, ticks: u64, per_sec: u64, size: Option<u64>) -> Vec<Alert> {
        for _ in 0..ticks {
            r.size = size;
            r.tick(&[rd(10, "a.exe", FILE, per_sec)]);
        }
        r.wd.alerts()
            .into_iter()
            .filter(|a| a.code == "repeated_read")
            .collect()
    }

    #[test]
    fn size_unknown_for_the_first_ticks_then_low_ratio_never_alerts() {
        // 60_000 B read of an 85_714 B file (0.7x). The series crosses the byte threshold at
        // the first evaluated tick; the size is unknown for the grace period, then known.
        let mut r = Rig::new(small_read_cfg());
        r.run(59, &[rd(10, "a.exe", FILE, 1000)]);
        r.size = None;
        for _ in 0..SIZE_GRACE_SECS - 1 {
            r.tick(&[rd(10, "a.exe", FILE, 1000)]);
            assert!(r.wd.alerts().is_empty(), "no alert during the grace");
        }
        for _ in 0..200 {
            r.size = Some(85_714);
            r.tick(&[rd(10, "a.exe", FILE, 1000)]);
            assert!(r.wd.alerts().is_empty());
            assert!(r.wd.take_new().is_empty());
        }
    }

    #[test]
    fn size_unknown_forever_needs_four_times_the_threshold() {
        let cfg = WatchConfig {
            window_secs: 60,
            ..WatchConfig::default()
        };
        // 300 MB over the window is 1.2x the 256 MB threshold: not enough without a size.
        let mut r = Rig::new(cfg.clone());
        assert!(size_run(&mut r, 90, 5 * MIB, None).is_empty());
        // 1 GB (4x the threshold) does alert.
        let mut r = Rig::new(cfg);
        let a = size_run(&mut r, 90, 18 * MIB, None);
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].severity, Severity::Critical);
    }

    #[test]
    fn size_known_and_far_over_the_ratio_alerts() {
        let mut r = Rig::new(small_read_cfg());
        let a = size_run(&mut r, 60, 1000, Some(361));
        assert_eq!(a.len(), 1);
        assert!(a[0].detail.contains("(about 166 times the file size"));
    }

    #[test]
    fn alert_clears_after_clear_secs_once_the_size_shows_a_low_ratio() {
        let mut r = Rig::new(small_read_cfg());
        assert_eq!(size_run(&mut r, 60, 1000, Some(1000)).len(), 1);
        // The size is really 100_000 B: 60_000 B read is far below 70 % of the 1_000_000 B
        // limit, so the alert clears after CLEAR_SECS.
        let n = u64::from(CLEAR_SECS);
        assert_eq!(size_run(&mut r, n - 1, 1000, Some(100_000)).len(), 1);
        assert!(size_run(&mut r, 1, 1000, Some(100_000)).is_empty());
        r.wd.take_new();
        assert!(r.wd.alerts().is_empty());
    }

    #[test]
    fn ratio_boundary_band_keeps_the_alert_without_flapping() {
        // Size 7_000: limit 70_000, 70 % of it is 49_000. 60_000 B read is in the band.
        let mut r = Rig::new(small_read_cfg());
        assert_eq!(size_run(&mut r, 60, 1000, Some(1000)).len(), 1);
        assert_eq!(size_run(&mut r, 300, 1000, Some(7000)).len(), 1);
    }

    #[test]
    fn unknown_tick_counters_go_away_with_the_series() {
        let mut r = Rig::new(repeated_cfg60());
        size_run(&mut r, 61, 1000, None);
        assert!(!r.wd.unknown_ticks.is_empty());
        r.size = None;
        r.run(70, &[]);
        assert!(r.wd.unknown_ticks.is_empty());
    }

    // ---- cache flag (D49): extra information only ----

    const CMIB: u64 = 1024 * 1024;

    /// A 60 s window reading 18 MB/s of one tiny file (about 1.05 GB: a Critical
    /// `repeated_read`) while the disk read `disk` bytes over the same window.
    fn cache_run(disk: Option<u64>) -> Vec<Alert> {
        let mut r = Rig::new(cfg60());
        r.disk_read = disk;
        r.run(70, &[rd(10, "a.exe", r"C:\x\f.dat", 18 * CMIB)]);
        r.wd.alerts()
            .into_iter()
            .filter(|a| a.code == "repeated_read")
            .collect()
    }

    fn without_flag(mut v: Vec<Alert>) -> Vec<Alert> {
        for a in &mut v {
            a.cache_served = None;
        }
        v
    }

    #[test]
    fn mostly_cache_when_the_disk_read_far_less_and_nothing_else_changes() {
        let plain = cache_run(None);
        let flagged = cache_run(Some(100 * CMIB));
        assert_eq!(plain.len(), 1);
        assert_eq!(plain[0].severity, Severity::Critical);
        assert_eq!(plain[0].cache_served, None);
        let c = flagged[0].cache_served.expect("flag");
        assert_eq!(c.class, CacheClass::MostlyCache);
        assert_eq!(c.disk_read_bytes, 100 * CMIB);
        assert_eq!(c.file_read_bytes, 60 * 18 * CMIB);
        // Severity, key, texts, times: exactly as without the flag.
        assert_eq!(without_flag(flagged), plain);
    }

    #[test]
    fn disk_backed_when_the_disk_read_as_much() {
        for d in [60 * 18 * CMIB, 100 * 1024 * CMIB] {
            let a = cache_run(Some(d));
            assert_eq!(a[0].cache_served.unwrap().class, CacheClass::DiskBacked);
            assert_eq!(a[0].severity, Severity::Critical);
        }
    }

    #[test]
    fn unknown_disk_reads_mean_no_flag_and_unchanged_behaviour() {
        let a = cache_run(None);
        assert!(a.iter().all(|x| x.cache_served.is_none()));
        // `observe` (no PDH input at all) is the same as an unknown answer.
        let mut r = Rig::new(cfg60());
        for _ in 0..70 {
            r.record(&[rd(10, "a.exe", r"C:\x\f.dat", 18 * CMIB)]);
            r.sec += 1;
            let (size, now) = (r.size, r.now());
            r.wd.observe(now, &r.agg, &r.labels, &move |_| size);
        }
        let b: Vec<Alert> =
            r.wd.alerts()
                .into_iter()
                .filter(|x| x.code == "repeated_read")
                .collect();
        assert_eq!(a, b);
    }

    #[test]
    fn cache_flag_has_hysteresis() {
        let mut r = Rig::new(cfg60());
        let ev = [rd(10, "a.exe", r"C:\x\f.dat", 18 * CMIB)];
        let rr = 60 * 18 * CMIB;
        let class_at = |r: &mut Rig, d: u64| {
            r.disk_read = Some(d);
            r.tick(&ev);
            r.wd.alerts()
                .into_iter()
                .find(|a| a.code == "repeated_read")
                .and_then(|a| a.cache_served)
                .map(|c| c.class)
        };
        r.run(65, &ev);
        let pct = |p: u64| rr / 100 * p;
        assert_eq!(class_at(&mut r, pct(10)), Some(CacheClass::MostlyCache));
        // Between 50 % and 70 %: still MostlyCache.
        assert_eq!(class_at(&mut r, pct(60)), Some(CacheClass::MostlyCache));
        assert_eq!(class_at(&mut r, pct(69)), Some(CacheClass::MostlyCache));
        assert_eq!(class_at(&mut r, pct(71)), Some(CacheClass::DiskBacked));
        // Back in the band: stays DiskBacked until it drops under 50 %.
        assert_eq!(class_at(&mut r, pct(60)), Some(CacheClass::DiskBacked));
        assert_eq!(class_at(&mut r, pct(49)), Some(CacheClass::MostlyCache));
    }

    #[test]
    fn write_heavy_sustained_io_gets_no_flag_read_heavy_does() {
        let mut w = Rig::new(cfg60());
        w.disk_read = Some(0);
        w.run(70, &[wr(10, "a.exe", 30 * CMIB)]);
        let a = w.wd.alerts();
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].code, "sustained_io");
        assert_eq!(a[0].severity, Severity::Critical);
        assert_eq!(a[0].cache_served, None);

        // Mostly reads (a tiny write on top): flagged, same severity as without the PDH data.
        let run = |disk: Option<u64>| {
            let mut r = Rig::new(cfg60());
            r.disk_read = disk;
            r.run(
                70,
                &[
                    rd(10, "a.exe", r"C:\x\f.dat", 30 * CMIB),
                    wr(10, "a.exe", CMIB),
                ],
            );
            r.wd.alerts()
                .into_iter()
                .filter(|x| x.code == "sustained_io")
                .collect::<Vec<_>>()
        };
        let (plain, flagged) = (run(None), run(Some(CMIB)));
        assert_eq!(plain.len(), 1);
        assert_eq!(plain[0].cache_served, None);
        assert_eq!(
            flagged[0].cache_served.map(|c| c.class),
            Some(CacheClass::MostlyCache)
        );
        assert_eq!(without_flag(flagged), plain);
    }

    #[test]
    fn warp_camsvc_case_keeps_its_severity_and_advice_with_the_flag() {
        let run = |disk: Option<u64>| {
            let mut r = Rig::new(small_read_cfg());
            r.labels = Labels(vec![(4360, "camsvc")]);
            r.disk_read = disk;
            r.run(
                60,
                &[rd(
                    4360,
                    "svchost.exe",
                    r"C:\Program Files\W\warp-svc.exe",
                    1000,
                )],
            );
            r.wd.alerts()
        };
        let plain = run(None);
        let flagged = run(Some(0));
        assert!(!plain.is_empty());
        assert!(plain.iter().all(|a| a.severity >= Severity::Warning));
        assert!(flagged
            .iter()
            .any(|a| a.cache_served.map(|c| c.class) == Some(CacheClass::MostlyCache)));
        assert_eq!(without_flag(flagged), plain);
    }

    #[test]
    fn srudb_style_case_flag_never_creates_or_hides_an_alert() {
        // A 355 MB file read 256 MB (0.7x its size): no alert, whatever the disk says.
        let run = |disk: Option<u64>| {
            let mut r = Rig::new(WatchConfig::default());
            r.size = Some(355 * CMIB);
            r.disk_read = disk;
            r.run(
                310,
                &[rd(10, "svchost.exe", r"C:\Win\SRUDB.dat", 1_000_000)],
            );
            r.wd.alerts()
        };
        assert!(run(None).is_empty());
        assert!(run(Some(0)).is_empty());
        assert!(run(Some(u64::MAX)).is_empty());
    }

    // ---- D56: structured parameters behind the English texts ------------------------------

    /// The English texts of an alert are exactly what its params say.
    fn assert_texts_come_from_params(a: &Alert) {
        let p = a.params().expect("params are filled by the watchdog");
        assert_eq!(
            p.english_detail(&a.process, a.label.as_deref(), a.pid, a.file.as_deref()),
            a.detail
        );
        assert_eq!(p.english_suggestion(), a.suggestion);
    }

    #[test]
    fn sustained_params_equal_the_numbers_in_the_text() {
        let mut r = Rig::new(WatchConfig::default());
        r.labels = Labels(vec![(4360, "camsvc")]);
        r.run(60, &[wr(4360, "svchost.exe", 5 * MIB)]);
        let a = r.wd.alerts().remove(0);
        assert_texts_come_from_params(&a);
        match a.params().unwrap() {
            AlertParams::SustainedIo {
                avg_bps,
                read_bps,
                write_bps,
                active_fraction,
                window_secs,
                hosted_services,
                suggestion,
            } => {
                assert_eq!(*avg_bps, 5.0 * MIB as f64);
                assert_eq!(*read_bps, 0.0);
                assert_eq!(*write_bps, 5.0 * MIB as f64);
                assert_eq!(*active_fraction, 1.0);
                assert_eq!(*window_secs, 60.0);
                assert_eq!(*hosted_services, None);
                assert_eq!(
                    *suggestion,
                    Some(SuggestionKind::RestartService {
                        name: "camsvc".into()
                    })
                );
            }
            other => panic!("{other:?}"),
        }
        assert!(a.detail.contains("5.0 MB/s"));
    }

    #[test]
    fn sustained_hosted_services_and_plain_process() {
        let mut r = Rig::new(WatchConfig::default());
        r.labels = Labels(vec![(4, "camsvc, Dhcp")]);
        r.run(60, &[wr(4, "svchost.exe", 5 * MIB)]);
        let a = r.wd.alerts().remove(0);
        assert_texts_come_from_params(&a);
        let Some(AlertParams::SustainedIo {
            hosted_services,
            suggestion,
            ..
        }) = a.params()
        else {
            panic!()
        };
        assert_eq!(hosted_services.as_deref(), Some("camsvc, Dhcp"));
        assert_eq!(
            *suggestion,
            Some(SuggestionKind::CheckProcess {
                image: "svchost.exe".into()
            })
        );
        let mut r = Rig::new(WatchConfig::default());
        r.run(60, &[wr(10, "a.exe", 5 * MIB)]);
        let a = r.wd.alerts().remove(0);
        assert_texts_come_from_params(&a);
        let Some(AlertParams::SustainedIo {
            hosted_services, ..
        }) = a.params()
        else {
            panic!()
        };
        assert_eq!(*hosted_services, None);
    }

    #[test]
    fn repeated_params_with_size_camsvc_warp_case() {
        let mut r = Rig::new(small_read_cfg());
        r.labels = Labels(vec![(4360, "camsvc")]);
        r.size = Some(1000);
        r.run(
            60,
            &[rd(
                4360,
                "svchost.exe",
                r"C:\Program Files\W\warp-svc.exe",
                1000,
            )],
        );
        let a = only(&r, "repeated_read");
        assert_texts_come_from_params(&a);
        let Some(AlertParams::RepeatedRead {
            read_bytes,
            window_secs,
            file_size,
            ratio,
            suggestion,
            ..
        }) = a.params()
        else {
            panic!()
        };
        assert_eq!(*read_bytes, 60_000);
        assert_eq!(*window_secs, 60.0);
        assert_eq!(*file_size, Some(1000));
        assert_eq!(*ratio, Some(60.0));
        assert_eq!(
            *suggestion,
            Some(SuggestionKind::ProgramFileOther {
                file_name: "warp-svc.exe".into(),
                reader: "svchost.exe".into()
            })
        );
        assert!(a
            .detail
            .contains("(about 60 times the file size of 1000 B)"));
    }

    #[test]
    fn repeated_params_without_size_and_srudb_style_file() {
        // Unknown (zero) size: no size, no ratio, and the text has no "times the file size".
        let a = repeated(4000, Some(0)).unwrap();
        assert_texts_come_from_params(&a);
        let Some(AlertParams::RepeatedRead {
            file_size,
            ratio,
            suggestion,
            ..
        }) = a.params()
        else {
            panic!()
        };
        assert_eq!((*file_size, *ratio), (None, None));
        assert_eq!(
            *suggestion,
            Some(SuggestionKind::KeepsReadingSameFile {
                image: "a.exe".into()
            })
        );
        // A data file read by a service host (SRUDB.dat style) advises restarting the service.
        let mut r = Rig::new(small_read_cfg());
        r.labels = Labels(vec![(10, "DPS")]);
        r.size = Some(1000);
        r.run(60, &[rd(10, "svchost.exe", r"C:\Win\SRUDB.dat", 1000)]);
        let a = only(&r, "repeated_read");
        assert_texts_come_from_params(&a);
        assert_eq!(
            a.params().and_then(AlertParams::suggestion),
            Some(&SuggestionKind::RestartService { name: "DPS".into() })
        );
    }

    #[test]
    fn numbers_only_drops_every_name_and_file_fact() {
        let full = AlertParams::RepeatedRead {
            read_bytes: 5,
            window_secs: 60.0,
            file_size: Some(7),
            ratio: Some(0.7),
            modified_between_reads: true,
            process_count: Some(9),
            suggestion: Some(SuggestionKind::ProgramFileOther {
                file_name: "x.exe".into(),
                reader: "y.exe".into(),
            }),
        };
        assert_eq!(
            full.numbers_only(),
            AlertParams::RepeatedRead {
                read_bytes: 5,
                window_secs: 60.0,
                file_size: None,
                ratio: None,
                modified_between_reads: false,
                process_count: None,
                suggestion: None
            }
        );
        let s = AlertParams::SustainedIo {
            avg_bps: 1.0,
            read_bps: 2.0,
            write_bps: 3.0,
            active_fraction: 0.5,
            window_secs: 60.0,
            hosted_services: Some("camsvc, Dhcp".into()),
            suggestion: Some(SuggestionKind::RestartService { name: "n".into() }),
        };
        let AlertParams::SustainedIo {
            avg_bps,
            hosted_services,
            suggestion,
            ..
        } = s.numbers_only()
        else {
            panic!()
        };
        assert_eq!((avg_bps, hosted_services, suggestion), (1.0, None, None));
        // Reducing twice changes nothing.
        assert_eq!(s.numbers_only().numbers_only(), s.numbers_only());
    }

    #[test]
    fn params_with_nan_and_infinite_numbers_never_panic() {
        let bad = [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -1.0, 1e300];
        for v in bad {
            let p = AlertParams::SustainedIo {
                avg_bps: v,
                read_bps: v,
                write_bps: v,
                active_fraction: v,
                window_secs: v,
                hosted_services: Some("a b".into()),
                suggestion: None,
            };
            let _ = p.english_detail("a.exe", None, 1, None);
            let _ = p.numbers_only();
            let p = AlertParams::RepeatedRead {
                read_bytes: u64::MAX,
                window_secs: v,
                file_size: Some(u64::MAX),
                ratio: Some(v),
                modified_between_reads: true,
                process_count: Some(u32::MAX),
                suggestion: None,
            };
            let _ = p.english_detail("a.exe", Some("x, y"), u32::MAX, Some("C:\\f"));
            assert_eq!(p.english_suggestion(), None);
        }
    }

    // ---- D97: a file modified between the reads, and many processes of one name ---------

    const MODIFIED: &str = "The file was modified after the first of these reads, so they may not all be reads of the same contents.";

    /// One tick whose file facts are `size` 1000 and `changed_ms`.
    fn observe_changed(r: &mut Rig, changed_ms: Option<u64>) {
        let now = r.now();
        r.wd.observe_files(
            now,
            &r.agg,
            &r.labels,
            &move |_| FileFacts {
                len: Some(1000),
                changed_ms,
            },
            &|_, _| None,
        );
    }

    /// 60 seconds of reads (the first in second `START_SEC`), then judged with `changed_ms`.
    fn judged_with_change(changed_ms: Option<u64>) -> Alert {
        let mut r = Rig::new(repeated_cfg60());
        for _ in 0..60 {
            r.record(&[rd(10, "a.exe", r"C:\x\f.dat", 1000)]);
            r.sec += 1;
            observe_changed(&mut r, changed_ms);
        }
        only(&r, "repeated_read")
    }

    fn flags(a: &Alert) -> (bool, Option<u32>) {
        match a.params() {
            Some(AlertParams::RepeatedRead {
                modified_between_reads,
                process_count,
                ..
            }) => (*modified_between_reads, *process_count),
            p => panic!("{p:?}"),
        }
    }

    #[test]
    fn a_write_after_the_first_read_second_is_said_and_changes_nothing_else() {
        let plain = judged_with_change(None);
        let changed = judged_with_change(Some((START_SEC + 30) * 1000));
        assert!(!flags(&plain).0);
        assert!(flags(&changed).0);
        assert_eq!(changed.detail, format!("{} {MODIFIED}", plain.detail));
        assert_texts_come_from_params(&changed);
        assert_eq!(
            (&changed.key, changed.severity, &changed.title),
            (&plain.key, plain.severity, &plain.title)
        );
        assert_eq!(changed.suggestion, plain.suggestion);
    }

    #[test]
    fn a_write_before_or_within_the_first_read_second_is_not_flagged() {
        let plain = judged_with_change(None);
        for at in [0, (START_SEC - 100) * 1000, (START_SEC + 1) * 1000 - 1] {
            let a = judged_with_change(Some(at));
            assert!(!flags(&a).0, "{at}");
            assert_eq!(a.detail, plain.detail, "{at}");
        }
        assert!(flags(&judged_with_change(Some((START_SEC + 1) * 1000))).0);
    }

    #[test]
    fn the_flag_goes_once_the_reads_before_the_write_left_the_window() {
        let mut r = Rig::new(repeated_cfg60());
        let at = Some((START_SEC + 30) * 1000);
        let second = |r: &mut Rig| {
            r.record(&[rd(10, "a.exe", r"C:\x\f.dat", 2000)]);
            r.sec += 1;
            observe_changed(r, at);
        };
        // The last second read is S; the window holds S-59..=S, and its first second must have
        // ended by the write: S-59+1 <= 30, so S <= START+88.
        for _ in 0..89 {
            second(&mut r);
        }
        assert!(flags(&only(&r, "repeated_read")).0);
        second(&mut r);
        assert!(!flags(&only(&r, "repeated_read")).0);
    }

    #[test]
    fn the_flag_does_not_depend_on_the_settling_time() {
        let mut r = Rig::new(repeated_cfg60());
        r.wd.set_settle_secs(3);
        let at = Some((START_SEC + 30) * 1000);
        // Rows are there when their second is read, three seconds after it ended.
        let second = |r: &mut Rig| {
            r.record(&[rd(10, "a.exe", r"C:\x\f.dat", 3000)]);
            r.sec += 1;
            observe_changed(r, at);
        };
        // As without settling, the boundary is the first read second still counted, not the
        // time of the tick: it goes when second S = START+89 is read, at the tick of S+4.
        while r.sec < START_SEC + 92 {
            second(&mut r);
        }
        assert_eq!(r.wd.last_sec, Some(START_SEC + 88));
        assert!(flags(&only(&r, "repeated_read")).0);
        second(&mut r);
        assert!(!flags(&only(&r, "repeated_read")).0);
    }

    fn times(modified: Option<u64>, created: Option<u64>, sys: u64, now_ms: u64) -> FileTimes {
        use std::time::{Duration, UNIX_EPOCH};
        let at = |s: u64| UNIX_EPOCH + Duration::from_secs(s);
        FileTimes {
            modified: modified.map(at),
            created: created.map(at),
            sys_now: at(sys),
            now_ms,
        }
    }

    fn noted(looks: &[Option<FileTimes>]) -> Option<u64> {
        let mut memo = ChangeMemo::default();
        for look in looks {
            memo.note(*look);
        }
        memo.changed_ms()
    }

    #[test]
    fn a_file_time_takes_the_newer_one_and_moves_it_by_the_age() {
        // The watchdog's clock is not the system clock: only the age is carried over.
        let one = |m, c| noted(&[Some(times(m, c, 10_000, 500_000))]);
        assert_eq!(one(Some(9_970), Some(9_910)), Some(470_000));
        assert_eq!(one(Some(9_910), Some(9_970)), Some(470_000));
        assert_eq!(one(None, Some(9_970)), Some(470_000));
        assert_eq!(one(Some(9_970), None), Some(470_000));
        assert_eq!(one(Some(10_000), None), Some(500_000));
        assert_eq!(one(None, None), None);
        // A time in the future (set on purpose, or the clock moved) says nothing.
        assert_eq!(one(Some(10_001), Some(9_970)), None);
        // Older than the watchdog's clock can express.
        assert_eq!(one(Some(9_499), None), None);
    }

    #[test]
    fn setting_the_system_clock_does_not_move_a_file_time_already_seen() {
        let first = Some(times(Some(9_000), None, 10_000, 5_000_000));
        // 30 s later, the system clock set back ten minutes, or forward.
        let back = Some(times(Some(9_000), None, 9_430, 5_030_000));
        let forward = Some(times(Some(9_000), None, 20_000, 5_030_000));
        assert_eq!(noted(&[first]), Some(4_000_000));
        assert_eq!(noted(&[first, back]), Some(4_000_000));
        assert_eq!(noted(&[first, forward]), Some(4_000_000));
        // A real write afterwards is taken.
        let written = Some(times(Some(9_420), None, 9_430, 5_030_000));
        assert_eq!(noted(&[first, back, written]), Some(5_020_000));
    }

    #[test]
    fn a_time_in_the_future_stays_silent_when_the_clock_catches_up() {
        let ahead = Some(times(Some(10_060), None, 10_000, 500_000));
        let caught_up = Some(times(Some(10_060), None, 10_090, 590_000));
        assert_eq!(noted(&[ahead, caught_up]), None);
    }

    #[test]
    fn a_change_once_seen_is_not_taken_back() {
        let written = Some(times(Some(9_970), None, 10_000, 500_000));
        // Not by a failed look, one without times, or an older file renamed into its place.
        let nothing = Some(times(None, None, 10_030, 530_000));
        let older = Some(times(Some(9_700), None, 10_030, 530_000));
        let future = Some(times(Some(11_000), None, 10_030, 530_000));
        assert_eq!(noted(&[written, None, nothing]), Some(470_000));
        assert_eq!(noted(&[written, older]), Some(470_000));
        assert_eq!(noted(&[written, future]), Some(470_000));
    }

    /// 60 seconds in which every pid of `pids(second)` reads the font once.
    fn font_reads(pids: impl Fn(u64) -> Vec<u32>) -> Alert {
        let mut r = Rig::new(repeated_cfg60());
        for s in 0..60 {
            let evs: Vec<IoEvent> = pids(s)
                .into_iter()
                .map(|p| rd(p, "t.exe", r"C:\Windows\Fonts\msyh.ttc", 1000))
                .collect();
            r.tick(&evs);
        }
        only(&r, "repeated_read")
    }

    #[test]
    fn many_processes_of_one_name_are_counted_and_the_alert_stays() {
        let one = font_reads(|_| vec![10, 10]);
        assert_eq!(flags(&one).1, Some(1));
        assert!(!one.detail.contains("processes"), "{}", one.detail);
        // 60 processes, one read each; the same bytes as one process reading twice a second.
        let many = font_reads(|s| vec![100 + 2 * s as u32, 101 + 2 * s as u32]);
        assert_eq!(flags(&many).1, Some(120));
        assert!(
            many.detail.ends_with(
                " At least 120 processes with this name read it in this time; the amount is for all of them together, and the PID shown is only one of them."
            ),
            "{}",
            many.detail
        );
        assert_texts_come_from_params(&many);
        assert_eq!(
            (&many.key, many.severity, &many.title, &many.suggestion),
            (&one.key, one.severity, &one.title, &one.suggestion)
        );
    }

    #[test]
    fn many_processes_with_a_service_name_say_that_the_name_is_of_only_one() {
        let mut r = Rig::new(repeated_cfg60());
        r.labels = Labels(vec![(10, "camsvc"), (11, "InventorySvc")]);
        let f = r"C:\x\f.dat";
        r.run(
            60,
            &[
                rd(10, "svchost.exe", f, 3000),
                rd(11, "svchost.exe", f, 2000),
            ],
        );
        let a = only(&r, "repeated_read");
        assert_eq!(a.label.as_deref(), Some("camsvc"));
        assert!(
            a.detail.ends_with(
                " At least 2 processes with this name read it in this time; the amount is for all of them together, and the PID and service name shown are those of only one of them."
            ),
            "{}",
            a.detail
        );
        assert_texts_come_from_params(&a);
    }

    #[test]
    fn a_process_that_left_the_window_is_not_counted() {
        let mut r = Rig::new(repeated_cfg60());
        let f = r"C:\x\f.dat";
        r.run(30, &[rd(1, "a.exe", f, 3000), rd(2, "a.exe", f, 3000)]);
        r.run(30, &[rd(3, "a.exe", f, 3000)]);
        assert_eq!(flags(&only(&r, "repeated_read")).1, Some(3));
        // pid 3 reads on; 1 and 2 age out.
        r.run(30, &[rd(3, "a.exe", f, 3000)]);
        assert_eq!(flags(&only(&r, "repeated_read")).1, Some(1));
    }

    #[test]
    fn the_remembered_pids_of_a_series_are_bounded() {
        let mut s = Series::new(0, "a.exe", None, Some(r"C:\f".into()), 1);
        let all = u32::try_from(MAX_SERIES_PIDS).unwrap() + 10;
        for pid in 0..all {
            s.saw_pid(pid, 5);
        }
        assert_eq!(s.pids.len(), MAX_SERIES_PIDS);
        // A known pid is still refreshed when full.
        s.saw_pid(0, 9);
        assert_eq!(s.pids.get(&0), Some(&9));
    }

    #[test]
    fn the_advice_for_a_program_file_does_not_tell_to_reinstall_first() {
        let s = suggestion(
            "repeated_read",
            "svchost.exe",
            Some("InventorySvc"),
            Some(r"C:\Program Files\R\cargo.exe"),
        );
        assert!(
            s.starts_with("cargo.exe is a program file read by svchost.exe, not by itself."),
            "{s}"
        );
        assert!(!s.contains("update or reinstall it"), "{s}");
        assert!(s.contains("If you do not recognise svchost.exe"), "{s}");
        assert!(s.contains("only if that program also misbehaves"), "{s}");
        // A .dll or .sys cannot be closed or run by itself.
        let dll = suggestion("repeated_read", "svchost.exe", None, Some(r"C:\p\x.sys"));
        for bad in ["close x.sys", "running x.sys", "reinstalling x.sys"] {
            assert!(!dll.contains(bad), "{dll}");
        }
        assert!(dll.contains("close the program x.sys belongs to"), "{dll}");
        assert!(!s.contains("  ") && !s.contains("Restart-Service"), "{s}");
    }

    #[test]
    fn a_far_overfull_pending_queue_is_cut_to_the_cap_at_once() {
        let mut wd = Watchdog::new(WatchConfig {
            max_series: 3,
            ..cfg60()
        });
        // Keys without an active alert count as the oldest, then they go by name.
        for k in ["a", "b", "c", "d", "e", "f", "g", "h", "i", "j"] {
            wd.pending.insert(k.to_string());
        }
        wd.cap_pending();
        let left: Vec<&str> = wd.pending.iter().map(String::as_str).collect();
        assert_eq!(left, ["h", "i", "j"]);
    }

    /// `repeated_verdict` for a file series that read `read` bytes in the window.
    fn judge(read: u64, size: Option<u64>, unknown_ticks: &mut u32) -> Verdict {
        let mut s = Series::new(0, "a.exe", None, Some("C:\\f.dat".into()), 10);
        s.read = u128::from(read);
        s.total = s.read;
        let facts = |_: &str| FileFacts {
            len: size,
            changed_ms: None,
        };
        repeated_verdict(&small_read_cfg(), &s, 60.0, 1_000, &facts, unknown_ticks)
    }

    #[test]
    fn a_read_of_seventy_percent_of_the_ratio_limit_is_in_the_zone() {
        // Size 10_000 at ratio 10: the limit is 100_000 bytes.
        let v = |read| judge(read, Some(10_000), &mut 0);
        assert!(matches!(v(69_999), Verdict::Below));
        assert!(matches!(v(70_000), Verdict::Zone));
        assert!(matches!(v(99_999), Verdict::Zone));
        assert!(matches!(v(100_000), Verdict::Hold(_)));
    }

    #[test]
    fn an_unknown_size_is_waited_for_before_judging() {
        let mut ticks = 0;
        for t in 1..SIZE_GRACE_SECS {
            assert!(
                matches!(judge(1_000_000, None, &mut ticks), Verdict::Zone),
                "tick {t}"
            );
        }
        assert!(matches!(
            judge(1_000_000, None, &mut ticks),
            Verdict::Hold(_)
        ));
        assert_eq!(ticks, SIZE_GRACE_SECS);
    }

    /// A write of `bytes` to `file`.
    fn wrf(pid: u32, proc_: &str, file: &str, bytes: u64) -> IoEvent {
        ev(0, pid, proc_, Some(file), IoKind::Write, bytes)
    }

    fn sustained(alerts: &[Alert]) -> &Alert {
        alerts
            .iter()
            .find(|a| a.code == "sustained_io")
            .unwrap_or_else(|| panic!("{alerts:?}"))
    }

    fn paths(a: &Alert) -> Vec<&str> {
        a.top_files.iter().map(|f| f.path.as_str()).collect()
    }

    #[test]
    fn a_new_sustained_alert_names_the_files_of_that_process_only() {
        let mut r = Rig::new(cfg60());
        let mut load = vec![
            wrf(1, "a.exe", r"C:\small", 4 * MIB),
            wrf(1, "a.exe", r"C:\big", 6 * MIB),
            // the same file by another process id of the image, and by a read
            wrf(2, "A.exe", r"C:\big", 3 * MIB),
            ev(0, 2, "a.exe", Some(r"C:\big"), IoKind::Read, MIB),
            ev(0, 1, "a.exe", Some(r"C:\big"), IoKind::Read, MIB),
            // bytes without a file name stay visible
            wr(1, "a.exe", 5 * MIB),
            // another process, and the same process on another disk
            wrf(3, "b.exe", r"C:\other-process", 100 * 1024),
            ev(1, 1, "a.exe", Some(r"D:\other-disk"), IoKind::Write, 100),
        ];
        r.run(60, &load);
        let a = sustained(&r.wd.alerts()).clone();
        assert_eq!(a.disk, 0);
        assert_eq!(paths(&a), [r"C:\big", UNKNOWN_FILE, r"C:\small"]);
        let secs = a.top_files_secs;
        assert_eq!(secs, 60);
        assert_eq!(a.top_files[0].write_bytes, 9 * MIB * secs);
        assert_eq!(a.top_files[0].read_bytes, 2 * MIB * secs);

        // never more than ten, the biggest ones
        load = (0..14u64)
            .map(|i| wrf(1, "c.exe", &format!(r"C:\f{i:02}"), MIB + i * 1000))
            .collect();
        let mut r = Rig::new(cfg60());
        r.run(60, &load);
        let a = sustained(&r.wd.alerts()).clone();
        assert_eq!(a.top_files.len(), MAX_ALERT_FILES);
        assert_eq!(a.top_files[0].path, r"C:\f13");
        assert_eq!(a.top_files[9].path, r"C:\f04");
    }

    #[test]
    fn the_files_of_a_service_alert_are_those_of_that_service() {
        let mut r = Rig::new(cfg60());
        r.labels = Labels(vec![(1, "camsvc"), (2, "dnscache")]);
        r.run(
            60,
            &[
                wrf(1, "svchost.exe", r"C:\cam", 3 * MIB),
                wrf(2, "svchost.exe", r"C:\dns", 3 * MIB),
                wrf(3, "svchost.exe", r"C:\unlabelled", 3 * MIB),
            ],
        );
        let alerts = r.wd.alerts();
        let of = |label: Option<&str>| {
            let a = alerts
                .iter()
                .find(|a| a.label.as_deref() == label)
                .unwrap_or_else(|| panic!("{alerts:?}"));
            paths(a)
        };
        assert_eq!(of(Some("camsvc")), [r"C:\cam"]);
        assert_eq!(of(Some("dnscache")), [r"C:\dns"]);
        assert_eq!(of(None), [r"C:\unlabelled"]);
    }

    #[test]
    fn the_files_say_the_window_they_were_really_taken_over() {
        let mut r = Rig::new(WatchConfig::default());
        r.agg = Aggregator::new(Config {
            history_secs: 120,
            ..Config::default()
        });
        r.run(20, &[wrf(1, "a.exe", r"C:\early", MIB)]);
        r.run(180, &[wrf(1, "a.exe", r"C:\late", MIB)]);
        assert!(r.wd.alerts().is_empty());
        r.run(60, &[wrf(1, "a.exe", r"C:\burst", 30 * MIB)]);
        let a = sustained(&r.wd.alerts()).clone();
        assert_eq!(a.top_files_secs, 120, "not the window of 300");
        // what is older than the history is not in the list
        assert_eq!(paths(&a), [r"C:\burst", r"C:\late"]);
    }

    #[test]
    fn newer_rows_in_the_history_shorten_the_window_of_the_files() {
        // As behind a helper: second S is read when rows up to S+3 have arrived, and those
        // pushed the three oldest seconds of the window out of the history.
        let mut r = Rig::new(WatchConfig::default());
        r.agg = Aggregator::new(Config {
            history_secs: 120,
            ..Config::default()
        });
        r.wd.set_settle_secs(3);
        r.run(200, &[wrf(1, "a.exe", r"C:\late", MIB)]);
        r.run(60, &[wrf(1, "a.exe", r"C:\burst", 30 * MIB)]);
        let a = sustained(&r.wd.alerts()).clone();
        assert_eq!(a.top_files_secs, 117);
        let bytes: u64 = a.top_files.iter().map(|f| f.write_bytes).sum();
        let burst = a.top_files.iter().find(|f| f.path == r"C:\burst").unwrap();
        let burst_secs = burst.write_bytes / (30 * MIB);
        assert_eq!(bytes, burst.write_bytes + (117 - burst_secs) * MIB);
    }

    #[test]
    fn the_files_stay_as_they_were_until_the_alert_escalates() {
        let mut r = Rig::new(cfg60());
        r.run(60, &[wrf(1, "a.exe", r"C:\first", 3 * MIB)]);
        let first = sustained(&r.wd.alerts()).clone();
        assert_eq!(first.severity, Severity::Warning);
        assert_eq!(paths(&first), [r"C:\first"]);
        // Still held, other files: the numbers move on, the files do not.
        r.run(30, &[wrf(1, "a.exe", r"C:\second", 4 * MIB)]);
        let held = sustained(&r.wd.alerts()).clone();
        assert_eq!(held.severity, Severity::Warning);
        assert!(held.last_seen_ms > first.last_seen_ms);
        assert_eq!(
            (&held.top_files, held.top_files_secs),
            (&first.top_files, first.top_files_secs)
        );
        // Escalated: taken again.
        r.run(60, &[wrf(1, "a.exe", r"C:\third", 60 * MIB)]);
        let escalated = sustained(&r.wd.alerts()).clone();
        assert_eq!(escalated.severity, Severity::Critical);
        assert_eq!(paths(&escalated)[0], r"C:\third");
    }

    #[test]
    fn a_restarted_source_covers_only_the_time_since_and_keeps_a_longer_list() {
        let restart = |r: &mut Rig| {
            r.agg = Aggregator::new(Config::default());
            let now = r.now();
            r.wd.source_restarted(now);
        };
        // A list taken before the restart outlives an escalation right after it.
        let mut r = Rig::new(cfg60());
        r.run(60, &[wrf(1, "a.exe", r"C:\first", 3 * MIB)]);
        let first = sustained(&r.wd.alerts()).clone();
        restart(&mut r);
        r.run(10, &[wrf(1, "a.exe", r"C:\burst", 200 * MIB)]);
        let escalated = sustained(&r.wd.alerts()).clone();
        assert_eq!(escalated.severity, Severity::Critical);
        assert_eq!(paths(&escalated), paths(&first));
        assert_eq!(escalated.top_files_secs, first.top_files_secs);

        // An alert raised after it says how little the list covers.
        let mut r = Rig::new(cfg60());
        r.run(50, &[wrf(1, "a.exe", r"C:\before", 3 * MIB)]);
        restart(&mut r);
        r.run(10, &[wrf(1, "a.exe", r"C:\after", 3 * MIB)]);
        let a = sustained(&r.wd.alerts()).clone();
        assert_eq!(paths(&a), [r"C:\after"]);
        assert!(a.top_files_secs <= 10, "{}", a.top_files_secs);
    }

    #[test]
    fn a_repeated_read_alert_takes_no_file_list() {
        let mut r = Rig::new(cfg60());
        r.run(60, &[rd(1, "a.exe", r"C:\x.bin", 10 * MIB)]);
        let alerts = r.wd.alerts();
        let a = alerts.iter().find(|a| a.code == "repeated_read").unwrap();
        assert!(a.top_files.is_empty() && a.top_files_secs == 0, "{a:?}");
        assert_eq!(paths(sustained(&alerts)), [r"C:\x.bin"]);
    }

    /// Long enough for every alert of a 60 s window to clear.
    const QUIET: u64 = CLEAR_SECS as u64 + 70;

    #[test]
    fn a_cleared_alert_is_kept_apart_with_its_files() {
        let mut r = Rig::new(cfg60());
        r.run(60, &[wrf(1, "a.exe", r"C:\a", 3 * MIB)]);
        assert!(r.wd.ended_alerts().is_empty());
        r.run(QUIET, &[]);
        assert!(r.wd.alerts().is_empty());
        let ended = r.wd.ended_alerts();
        assert_eq!(ended.len(), 1, "{ended:?}");
        assert_eq!(paths(&ended[0]), [r"C:\a"]);
        // the newest first
        r.run(60, &[wrf(1, "b.exe", r"C:\b", 3 * MIB)]);
        r.run(QUIET, &[]);
        let names: Vec<String> = r.wd.ended_alerts().into_iter().map(|a| a.process).collect();
        assert_eq!(names, ["b.exe", "a.exe"]);

        // dismissed ones are hidden for the snooze time
        let key = r.wd.ended_alerts()[0].key.clone();
        r.run(60, &[wrf(1, "b.exe", r"C:\b", 3 * MIB)]);
        r.wd.dismiss(&key, r.now());
        let names: Vec<String> = r.wd.ended_alerts().into_iter().map(|a| a.process).collect();
        assert_eq!(names, ["a.exe"]);
        r.wd.undismiss(&key);
        assert_eq!(r.wd.ended_alerts().len(), 2);

        // an ignored process is forgotten, also after it is watched again
        r.wd.ignore_process("B.EXE");
        r.wd.unignore_process("b.exe");
        let names: Vec<String> = r.wd.ended_alerts().into_iter().map(|a| a.process).collect();
        assert_eq!(names, ["a.exe"]);
    }

    #[test]
    fn only_the_last_cleared_alerts_are_kept() {
        let mut r = Rig::new(cfg60());
        let n = MAX_ENDED_ALERTS + 5;
        let load: Vec<IoEvent> = (0..n)
            .map(|i| wr(u32::try_from(i).unwrap(), &format!("p{i:02}.exe"), 3 * MIB))
            .collect();
        r.run(60, &load);
        assert_eq!(r.wd.alerts().len(), n);
        r.run(QUIET, &[]);
        assert_eq!(r.wd.ended.len(), MAX_ENDED_ALERTS);
        assert_eq!(r.wd.ended_alerts().len(), MAX_ENDED_ALERTS);
    }

    #[test]
    fn io_of_no_known_process_is_no_pid_and_no_extra_process() {
        let a = font_reads(|_| vec![10, crate::model::NO_PID]);
        assert_eq!(flags(&a).1, Some(1), "{}", a.detail);
        let a = font_reads(|_| vec![crate::model::NO_PID, crate::model::NO_PID]);
        assert!(a.detail.starts_with("t.exe (pid -) read "), "{}", a.detail);
    }
}
