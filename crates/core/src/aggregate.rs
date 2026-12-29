//! Per-disk ring buffers of one-second buckets with per-process and per-file counters.

pub use crate::filter::Filter;
use crate::model::{Counters, DeltaRow, IoEvent, Totals};
use crate::volume::{canonical_volume, is_canonical_volume};
use std::cmp::Ordering;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, LazyLock};

/// Name used when an event has no file name.
pub const UNKNOWN_FILE: &str = "<unknown>";
/// Name used when a bucket hit its key cap (D5).
pub const OTHER: &str = "<other>";

// Shared keys, so that recording an event does not allocate for these two names.
static UNKNOWN_FILE_KEY: LazyLock<Arc<str>> = LazyLock::new(|| Arc::from(UNKNOWN_FILE));
static OTHER_KEY: LazyLock<Arc<str>> = LazyLock::new(|| Arc::from(OTHER));

/// Aggregator limits.
#[derive(Debug, Clone)]
pub struct Config {
    /// History length in seconds (ring buffer size).
    pub history_secs: u64,
    /// Max distinct processes and max distinct files per bucket; extra keys fold into `<other>`.
    pub max_keys_per_bucket: usize,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            history_secs: 300,
            max_keys_per_bucket: 1000,
        }
    }
}

/// Ranking metric for top-N queries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortBy {
    Bytes,
    Iops,
}

/// One row of a process ranking.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessRow {
    pub pid: u32,
    pub process: Arc<str>,
    pub counters: Counters,
}

/// One row of a file ranking.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileRow {
    pub path: Arc<str>,
    pub pid: u32,
    pub process: Arc<str>,
    pub counters: Counters,
}

type ProcKey = (u32, Arc<str>);
type FileKey = (Arc<str>, u32, Arc<str>);

#[derive(Default)]
struct Bucket {
    sec: u64,
    disk: Counters,
    procs: HashMap<ProcKey, Counters>,
    files: HashMap<FileKey, Counters>,
}

/// What a query looks at: a whole disk, or one volume (drive letter) on it.
#[derive(Debug, Clone, Copy)]
enum Scope<'a> {
    Disk(u32),
    Volume(&'a str),
}

/// History of one volume plus the disk its events are attributed to (it follows the volume
/// when its events move to another disk).
struct VolRing {
    disk: u32,
    ring: VecDeque<Bucket>,
}

/// Collects `IoEvent`s and answers window queries per disk and per volume.
pub struct Aggregator {
    cfg: Config,
    disks: HashMap<u32, VecDeque<Bucket>>,
    /// Per-volume rings (key: canonical volume name such as `C:`). Events without a volume only
    /// reach `disks`. A volume's events are always also in its disk's ring.
    vols: HashMap<Arc<str>, VolRing>,
    /// One `Arc` per file path and process name, shared by the buckets of all rings.
    names: HashSet<Arc<str>>,
    lost: u64,
    late: u64,
    /// Newest second seen on any disk, and the second the rings were last pruned at.
    latest_sec: u64,
    pruned_sec: u64,
}

impl Aggregator {
    pub fn new(cfg: Config) -> Self {
        Self {
            cfg,
            disks: HashMap::new(),
            vols: HashMap::new(),
            names: HashSet::new(),
            lost: 0,
            late: 0,
            latest_sec: 0,
            pruned_sec: 0,
        }
    }

    /// How many of the seconds up to and including `sec` the history can still hold: all of it
    /// unless something newer than `sec` has arrived, which pushes the oldest ones out.
    pub fn kept_secs_at(&self, sec: u64) -> u64 {
        let newer = self.latest_sec.saturating_sub(sec);
        self.cfg.history_secs.max(1).saturating_sub(newer)
    }

    /// Record an event. Events older than the kept history are counted in `late_dropped`.
    pub fn record(&mut self, ev: &IoEvent) {
        self.record_counters(&DeltaRow::from(ev));
    }

    /// Record the summed counters of one key and second (D75). `record` goes through here, so
    /// bucket, volume-ring and late rules exist once. A late row adds its operations (at least
    /// one) to the late counters.
    pub fn record_counters(&mut self, ev: &DeltaRow) {
        let sec = ev.sec;
        let events = ev.counters.ops().max(1);
        let cap = self.cfg.max_keys_per_bucket;
        let history = self.cfg.history_secs.max(1);
        self.latest_sec = self.latest_sec.max(sec);
        // Idle disks get no events of their own, so trim every ring once per new second.
        if self.latest_sec > self.pruned_sec {
            self.pruned_sec = self.latest_sec;
            self.prune_secs(self.latest_sec);
        }
        let latest = self.latest_sec;
        // A first event that is already older than the whole history must not create a disk.
        if !self.disks.contains_key(&ev.disk) && sec.saturating_add(history) <= latest {
            self.late = self.late.saturating_add(events);
            return;
        }
        let ring = self.disks.entry(ev.disk).or_default();
        if put(ring, ev, &mut self.names, cap, history, latest) == Put::Late {
            self.late = self.late.saturating_add(events);
            return;
        }
        // The disk accepted the event, so the volume ring (if any) sees the same event. A late
        // volume event is not counted again in `late_dropped`: it counts events, not rings.
        if let Some(vol) = &ev.volume {
            let key = canonical_arc(vol);
            // A volume lives on one disk at a time (D66): when its events show up on another
            // disk the ring starts over there, so the volume rings of a disk never sum to more
            // than the disk itself. An older event of the disk it left is not mixed in.
            let moved_from = self.vols.get(&key).filter(|v| v.disk != ev.disk);
            if let Some(v) = moved_from {
                if v.ring.back().is_some_and(|b| sec < b.sec) {
                    return;
                }
                self.vols.remove(&key);
            }
            if let Some(v) = self.vols.get_mut(&key) {
                put(&mut v.ring, ev, &mut self.names, cap, history, latest);
            } else {
                let mut v = VolRing {
                    disk: ev.disk,
                    ring: VecDeque::new(),
                };
                put(&mut v.ring, ev, &mut self.names, cap, history, latest);
                // The disk took the event, so it is inside the history and the ring is not
                // empty; the check keeps a volume with nothing in it from ever being listed.
                if !v.ring.is_empty() {
                    self.vols.insert(key, v);
                }
            }
        }
    }

    /// Drop buckets that are fully older than the history at second `now` on every disk (idle
    /// disks included). The disk numbers stay listed.
    fn prune_secs(&mut self, now: u64) {
        let history = self.cfg.history_secs.max(1);
        let rings = self
            .disks
            .values_mut()
            .chain(self.vols.values_mut().map(|v| &mut v.ring));
        let mut dropped = false;
        for ring in rings {
            while ring
                .front()
                .is_some_and(|b| b.sec.saturating_add(history) <= now)
            {
                ring.pop_front();
                dropped = true;
            }
        }
        // Forget the names and paths no bucket (and no row handed out) holds any more.
        if dropped {
            self.names.retain(|p| Arc::strong_count(p) > 1);
        }
    }

    /// Add events the collector reported as lost (ETW buffer overruns).
    pub fn note_lost(&mut self, n: u64) {
        self.lost = self.lost.saturating_add(n);
    }

    pub fn lost(&self) -> u64 {
        self.lost
    }

    /// Events dropped because they were older than the kept history.
    pub fn late_dropped(&self) -> u64 {
        self.late
    }

    /// Disk numbers seen so far, sorted.
    pub fn disks(&self) -> Vec<u32> {
        let mut v: Vec<u32> = self.disks.keys().copied().collect();
        v.sort_unstable();
        v
    }

    fn ring(&self, scope: Scope<'_>) -> Option<&VecDeque<Bucket>> {
        match scope {
            Scope::Disk(d) => self.disks.get(&d),
            Scope::Volume(v) => self.vols.get(canonical_volume(v).as_str()).map(|r| &r.ring),
        }
    }

    fn window<'a>(
        &'a self,
        scope: Scope<'a>,
        now_ms: u64,
        secs: u64,
    ) -> impl Iterator<Item = &'a Bucket> + 'a {
        let now = now_ms / 1000;
        self.ring(scope)
            .into_iter()
            .flatten()
            .filter(move |b| b.sec <= now && b.sec.saturating_add(secs) > now)
    }

    /// Volumes seen so far (canonical names such as `C:`), sorted.
    pub fn volumes(&self) -> Vec<Arc<str>> {
        let mut v: Vec<Arc<str>> = self.vols.keys().cloned().collect();
        v.sort();
        v
    }

    /// The disk a volume is attributed to (the latest one its events came from),
    /// case-insensitive on the name.
    pub fn volume_disk(&self, volume: &str) -> Option<u32> {
        self.vols
            .get(canonical_volume(volume).as_str())
            .map(|v| v.disk)
    }

    /// Volumes attributed to a disk, sorted.
    pub fn volumes_of_disk(&self, disk: u32) -> Vec<Arc<str>> {
        let mut v: Vec<Arc<str>> = self
            .vols
            .iter()
            .filter(|(_, r)| r.disk == disk)
            .map(|(k, _)| k.clone())
            .collect();
        v.sort();
        v
    }

    /// Totals of a volume over the last `secs` seconds ending at `now_ms`.
    pub fn volume_totals(&self, volume: &str, now_ms: u64, secs: u64) -> Totals {
        self.totals(Scope::Volume(volume), now_ms, secs)
    }

    /// Per-second history of a volume (same shape as `history`).
    pub fn volume_history(&self, volume: &str, now_ms: u64, secs: u64) -> Vec<(u64, Counters)> {
        self.history_of(Scope::Volume(volume), now_ms, secs)
    }

    /// Top `n` processes of a volume in the window.
    pub fn top_processes_volume(
        &self,
        volume: &str,
        now_ms: u64,
        secs: u64,
        by: SortBy,
        n: usize,
        filter: &Filter,
    ) -> Vec<ProcessRow> {
        self.procs(Scope::Volume(volume), now_ms, secs, by, n, filter)
    }

    /// Top `n` (file, process) pairs of a volume in the window.
    pub fn top_files_volume(
        &self,
        volume: &str,
        now_ms: u64,
        secs: u64,
        by: SortBy,
        n: usize,
        filter: &Filter,
    ) -> Vec<FileRow> {
        self.files(Scope::Volume(volume), now_ms, secs, by, n, filter)
    }

    /// Totals of a disk over the last `secs` seconds ending at `now_ms`.
    pub fn disk_totals(&self, disk: u32, now_ms: u64, secs: u64) -> Totals {
        self.totals(Scope::Disk(disk), now_ms, secs)
    }

    fn totals(&self, scope: Scope<'_>, now_ms: u64, secs: u64) -> Totals {
        let mut c = Counters::default();
        for b in self.window(scope, now_ms, secs) {
            c.merge(&b.disk);
        }
        Totals { counters: c, secs }
    }

    /// One entry per second (oldest first) for the last `secs` seconds, empty seconds included.
    pub fn history(&self, disk: u32, now_ms: u64, secs: u64) -> Vec<(u64, Counters)> {
        self.history_of(Scope::Disk(disk), now_ms, secs)
    }

    fn history_of(&self, scope: Scope<'_>, now_ms: u64, secs: u64) -> Vec<(u64, Counters)> {
        if secs == 0 {
            // Same as `window`: a zero-second window holds nothing.
            return Vec::new();
        }
        let now = now_ms / 1000;
        let start = now.saturating_sub(secs.saturating_sub(1));
        let by_sec: HashMap<u64, Counters> = self
            .window(scope, now_ms, secs)
            .map(|b| (b.sec, b.disk))
            .collect();
        (start..=now)
            .map(|s| (s, by_sec.get(&s).copied().unwrap_or_default()))
            .collect()
    }

    /// The process and file keys of a disk in the window: those of `top_processes` and
    /// `top_files` without counters or order.
    pub(crate) fn keys_of_disk(
        &self,
        disk: u32,
        now_ms: u64,
        secs: u64,
        filter: &Filter,
    ) -> (HashSet<ProcKey>, HashSet<FileKey>) {
        self.keys(Scope::Disk(disk), now_ms, secs, filter)
    }

    /// `keys_of_disk` for a volume.
    pub(crate) fn keys_of_volume(
        &self,
        volume: &str,
        now_ms: u64,
        secs: u64,
        filter: &Filter,
    ) -> (HashSet<ProcKey>, HashSet<FileKey>) {
        self.keys(Scope::Volume(volume), now_ms, secs, filter)
    }

    fn keys(
        &self,
        scope: Scope<'_>,
        now_ms: u64,
        secs: u64,
        filter: &Filter,
    ) -> (HashSet<ProcKey>, HashSet<FileKey>) {
        let (mut procs, mut files) = (HashSet::new(), HashSet::new());
        for b in self.window(scope, now_ms, secs) {
            let p = b.procs.keys();
            procs.extend(p.filter(|k| filter.matches_process(k.0, &k.1)).cloned());
            let f = b.files.keys();
            files.extend(f.filter(|k| filter.matches_file(&k.0, k.1, &k.2)).cloned());
        }
        (procs, files)
    }

    /// Top `n` processes of a disk in the window.
    pub fn top_processes(
        &self,
        disk: u32,
        now_ms: u64,
        secs: u64,
        by: SortBy,
        n: usize,
        filter: &Filter,
    ) -> Vec<ProcessRow> {
        self.procs(Scope::Disk(disk), now_ms, secs, by, n, filter)
    }

    fn procs(
        &self,
        scope: Scope<'_>,
        now_ms: u64,
        secs: u64,
        by: SortBy,
        n: usize,
        filter: &Filter,
    ) -> Vec<ProcessRow> {
        let mut acc: HashMap<&ProcKey, Counters> = HashMap::new();
        for b in self.window(scope, now_ms, secs) {
            for (k, c) in &b.procs {
                acc.entry(k).or_default().merge(c);
            }
        }
        // The filter depends on the key only, so it runs once per key, not once per bucket.
        let mut rows: Vec<ProcessRow> = acc
            .into_iter()
            .filter(|(k, _)| filter.matches_process(k.0, &k.1))
            .map(|((pid, process), counters)| ProcessRow {
                pid: *pid,
                process: process.clone(),
                counters,
            })
            .collect();
        keep_top(&mut rows, n, |a, b| {
            metric(&b.counters, by)
                .cmp(&metric(&a.counters, by))
                .then_with(|| a.process.cmp(&b.process))
                .then_with(|| a.pid.cmp(&b.pid))
        });
        rows
    }

    /// Top `n` (file, process) pairs of a disk in the window.
    pub fn top_files(
        &self,
        disk: u32,
        now_ms: u64,
        secs: u64,
        by: SortBy,
        n: usize,
        filter: &Filter,
    ) -> Vec<FileRow> {
        self.files(Scope::Disk(disk), now_ms, secs, by, n, filter)
    }

    fn files(
        &self,
        scope: Scope<'_>,
        now_ms: u64,
        secs: u64,
        by: SortBy,
        n: usize,
        filter: &Filter,
    ) -> Vec<FileRow> {
        let mut acc: HashMap<&FileKey, Counters> = HashMap::new();
        for b in self.window(scope, now_ms, secs) {
            for (k, c) in &b.files {
                acc.entry(k).or_default().merge(c);
            }
        }
        let mut rows: Vec<FileRow> = acc
            .into_iter()
            .filter(|(k, _)| filter.matches_file(&k.0, k.1, &k.2))
            .map(|((path, pid, process), counters)| FileRow {
                path: path.clone(),
                pid: *pid,
                process: process.clone(),
                counters,
            })
            .collect();
        keep_top(&mut rows, n, |a, b| {
            metric(&b.counters, by)
                .cmp(&metric(&a.counters, by))
                .then_with(|| a.path.cmp(&b.path))
                .then_with(|| a.pid.cmp(&b.pid))
        });
        rows
    }
}

/// Sort `rows` by `cmp` and keep the first `n`. Rows past the cut are set aside first, so they
/// are never sorted.
fn keep_top<T>(rows: &mut Vec<T>, n: usize, cmp: impl Fn(&T, &T) -> Ordering) {
    if n < rows.len() {
        rows.select_nth_unstable_by(n, &cmp);
        rows.truncate(n);
    }
    rows.sort_by(cmp);
}

#[derive(PartialEq, Eq)]
enum Put {
    Stored,
    Late,
}

/// Add an event to one ring: the newest bucket, a late bucket, or a new bucket; evict old ones.
fn put(
    ring: &mut VecDeque<Bucket>,
    ev: &DeltaRow,
    names: &mut HashSet<Arc<str>>,
    cap: usize,
    history: u64,
    latest: u64,
) -> Put {
    let sec = ev.sec;
    match ring.back().map(|b| b.sec) {
        None if sec.saturating_add(history) <= latest => {
            // Older than the whole kept history.
            return Put::Late;
        }
        Some(n) if sec < n => {
            // Late event: find its bucket. A second without one (idle, or a sparser volume ring)
            // gets it in sorted position when still in history.
            if let Some(b) = ring.iter_mut().rev().find(|b| b.sec == sec) {
                add_to_bucket(b, ev, names, cap);
                return Put::Stored;
            }
            if sec.saturating_add(history) > latest {
                let pos = ring.partition_point(|b| b.sec < sec);
                ring.insert(
                    pos,
                    Bucket {
                        sec,
                        ..Bucket::default()
                    },
                );
                if let Some(b) = ring.get_mut(pos) {
                    add_to_bucket(b, ev, names, cap);
                }
                return Put::Stored;
            }
            return Put::Late;
        }
        Some(n) if sec == n => {}
        _ => ring.push_back(Bucket {
            sec,
            ..Bucket::default()
        }),
    }
    if let Some(b) = ring.back_mut() {
        add_to_bucket(b, ev, names, cap);
    }
    while ring
        .front()
        .is_some_and(|b| b.sec.saturating_add(history) <= sec)
    {
        ring.pop_front();
    }
    Put::Stored
}

/// The volume name as stored: the event's own `Arc` when it is already canonical (the collector
/// interns it), otherwise a canonical copy.
fn canonical_arc(v: &Arc<str>) -> Arc<str> {
    if is_canonical_volume(v) {
        v.clone()
    } else {
        Arc::from(canonical_volume(v).as_str())
    }
}

fn metric(c: &Counters, by: SortBy) -> u64 {
    match by {
        SortBy::Bytes => c.bytes(),
        SortBy::Iops => c.ops(),
    }
}

fn add_to_bucket(b: &mut Bucket, ev: &DeltaRow, names: &mut HashSet<Arc<str>>, cap: usize) {
    b.disk.merge(&ev.counters);

    // A key the bucket already has, the usual case, is hashed once.
    let pk: ProcKey = (ev.pid, ev.process.clone());
    if let Some(c) = b.procs.get_mut(&pk) {
        c.merge(&ev.counters);
    } else {
        let pk = if b.procs.len() < cap {
            (pk.0, intern(names, pk.1))
        } else {
            (0, OTHER_KEY.clone())
        };
        b.procs.entry(pk).or_default().merge(&ev.counters);
    }

    let path: Arc<str> = ev.file.clone().unwrap_or_else(|| UNKNOWN_FILE_KEY.clone());
    let fk: FileKey = (path, ev.pid, ev.process.clone());
    if let Some(c) = b.files.get_mut(&fk) {
        c.merge(&ev.counters);
    } else {
        let fk = if b.files.len() < cap {
            (intern(names, fk.0), fk.1, intern(names, fk.2))
        } else {
            (OTHER_KEY.clone(), 0, OTHER_KEY.clone())
        };
        b.files.entry(fk).or_default().merge(&ev.counters);
    }
}

/// The `Arc` already held for this name or path, or `text` itself from now on. A collector
/// behind the helper makes a new string for every row it reads, so process names are shared
/// too, not only paths.
fn intern(names: &mut HashSet<Arc<str>>, text: Arc<str>) -> Arc<str> {
    if let Some(known) = names.get(&text) {
        return known.clone();
    }
    names.insert(text.clone());
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::IoKind;

    fn ev(
        ms: u64,
        disk: u32,
        pid: u32,
        proc_: &str,
        file: Option<&str>,
        kind: IoKind,
        bytes: u64,
    ) -> IoEvent {
        IoEvent {
            volume: None,
            latency_us: None,
            ts_ms: ms,
            disk,
            pid,
            process: Arc::from(proc_),
            file: file.map(Arc::from),
            kind,
            bytes,
        }
    }

    #[test]
    fn disks_are_kept_separate() {
        let mut a = Aggregator::new(Config::default());
        a.record(&ev(1000, 0, 1, "a.exe", Some("C:\\x"), IoKind::Read, 100));
        a.record(&ev(1100, 1, 2, "b.exe", Some("D:\\y"), IoKind::Write, 300));
        assert_eq!(a.disks(), vec![0, 1]);
        let t0 = a.disk_totals(0, 1500, 10);
        assert_eq!(t0.counters.read_bytes, 100);
        assert_eq!(t0.counters.write_bytes, 0);
        let t1 = a.disk_totals(1, 1500, 10);
        assert_eq!(t1.counters.write_bytes, 300);
        assert_eq!(t1.counters.read_bytes, 0);
    }

    #[test]
    fn rate_uses_window_length() {
        let mut a = Aggregator::new(Config::default());
        a.record(&ev(1000, 0, 1, "a", None, IoKind::Read, 1000));
        let t = a.disk_totals(0, 1999, 4);
        assert_eq!(t.bytes_per_sec(), 250.0);
        assert_eq!(t.iops(), 0.25);
        assert_eq!(
            Totals {
                counters: Counters::default(),
                secs: 0
            }
            .bytes_per_sec(),
            0.0
        );
    }

    #[test]
    fn window_excludes_old_and_future_seconds() {
        let mut a = Aggregator::new(Config::default());
        a.record(&ev(1000, 0, 1, "a", None, IoKind::Read, 1));
        a.record(&ev(5000, 0, 1, "a", None, IoKind::Read, 10));
        a.record(&ev(9000, 0, 1, "a", None, IoKind::Read, 100));
        // now = 5s, window 3s -> seconds 3,4,5
        assert_eq!(a.disk_totals(0, 5500, 3).counters.read_bytes, 10);
        // now = 9s, window 5s -> seconds 5..=9
        assert_eq!(a.disk_totals(0, 9000, 5).counters.read_bytes, 110);
    }

    #[test]
    fn ring_buffer_drops_old_buckets() {
        let mut a = Aggregator::new(Config {
            history_secs: 3,
            max_keys_per_bucket: 10,
        });
        for s in 0..10u64 {
            a.record(&ev(s * 1000, 0, 1, "a", None, IoKind::Read, 1));
        }
        // only seconds 7,8,9 remain even for a huge window
        assert_eq!(a.disk_totals(0, 9000, 100).counters.read_ops, 3);
    }

    fn buckets(a: &Aggregator, disk: u32) -> usize {
        a.disks.get(&disk).map_or(0, VecDeque::len)
    }

    #[test]
    fn idle_disk_rings_are_pruned_by_events_on_other_disks() {
        let mut a = Aggregator::new(Config {
            history_secs: 3,
            max_keys_per_bucket: 10,
        });
        a.record(&ev(1000, 1, 1, "a", None, IoKind::Read, 1));
        a.record(&ev(2000, 1, 1, "a", None, IoKind::Read, 1));
        assert_eq!(buckets(&a, 1), 2);
        a.record(&ev(10_000, 0, 1, "a", None, IoKind::Read, 1));
        assert_eq!(buckets(&a, 1), 0, "idle disk ring must be trimmed");
        assert_eq!(buckets(&a, 0), 1);
        assert_eq!(a.disks(), vec![0, 1]);
        // A straggler older than the whole history for the emptied ring is late, not stored.
        a.record(&ev(1000, 1, 1, "a", None, IoKind::Read, 5));
        assert_eq!(buckets(&a, 1), 0);
        assert_eq!(a.late_dropped(), 1);
    }

    #[test]
    fn stale_first_event_does_not_create_a_disk() {
        let mut a = Aggregator::new(Config {
            history_secs: 3,
            max_keys_per_bucket: 10,
        });
        a.record(&ev(10_000, 0, 1, "a", None, IoKind::Read, 1));
        a.record(&ev(1000, 9, 1, "a", None, IoKind::Read, 1));
        assert_eq!(a.disks(), vec![0], "no phantom disk 9");
        assert_eq!(a.late_dropped(), 1);
    }

    #[test]
    fn pruning_keeps_the_window_and_drops_the_rest() {
        let mut a = Aggregator::new(Config {
            history_secs: 3,
            max_keys_per_bucket: 10,
        });
        for s in 1..=3u64 {
            a.record(&ev(s * 1000, 0, 1, "a", None, IoKind::Read, 1));
        }
        assert_eq!(buckets(&a, 0), 3);
        // an event of another disk at second 4 keeps seconds 2,3 (sec + 3 > 4)
        a.record(&ev(4000, 1, 1, "a", None, IoKind::Read, 1));
        assert_eq!(buckets(&a, 0), 2);
        a.record(&ev(6000, 1, 1, "a", None, IoKind::Read, 1));
        assert_eq!(buckets(&a, 0), 0);
    }

    #[test]
    fn late_event_goes_to_its_bucket_or_is_counted() {
        let mut a = Aggregator::new(Config {
            history_secs: 3,
            max_keys_per_bucket: 10,
        });
        a.record(&ev(5000, 0, 1, "a", None, IoKind::Read, 1));
        a.record(&ev(6000, 0, 1, "a", None, IoKind::Read, 1));
        a.record(&ev(5500, 0, 1, "a", None, IoKind::Read, 10)); // bucket 5 exists
        a.record(&ev(1000, 0, 1, "a", None, IoKind::Read, 99)); // no bucket 1
        assert_eq!(a.late_dropped(), 1);
        assert_eq!(a.disk_totals(0, 6000, 10).counters.read_bytes, 12);
    }

    #[test]
    fn top_files_ranked_by_bytes_and_by_iops() {
        let mut a = Aggregator::new(Config::default());
        a.record(&ev(
            1000,
            0,
            1,
            "big.exe",
            Some("C:\\big"),
            IoKind::Read,
            1_000_000,
        ));
        for _ in 0..5 {
            a.record(&ev(
                1000,
                0,
                2,
                "small.exe",
                Some("C:\\small"),
                IoKind::Write,
                10,
            ));
        }
        let f = Filter::default();
        let by_bytes = a.top_files(0, 1000, 5, SortBy::Bytes, 10, &f);
        assert_eq!(&*by_bytes[0].path, "C:\\big");
        assert_eq!(&*by_bytes[0].process, "big.exe");
        let by_iops = a.top_files(0, 1000, 5, SortBy::Iops, 10, &f);
        assert_eq!(&*by_iops[0].path, "C:\\small");
        assert_eq!(by_iops[0].counters.write_ops, 5);
        assert_eq!(a.top_files(0, 1000, 5, SortBy::Bytes, 1, &f).len(), 1);
    }

    #[test]
    fn same_file_is_merged_across_seconds_but_split_by_process() {
        let mut a = Aggregator::new(Config::default());
        a.record(&ev(1000, 0, 1, "a", Some("C:\\f"), IoKind::Read, 5));
        a.record(&ev(2000, 0, 1, "a", Some("C:\\f"), IoKind::Write, 7));
        a.record(&ev(2000, 0, 2, "b", Some("C:\\f"), IoKind::Read, 1));
        let rows = a.top_files(0, 2000, 5, SortBy::Bytes, 10, &Filter::default());
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].counters.read_bytes, 5);
        assert_eq!(rows[0].counters.write_bytes, 7);
    }

    #[test]
    fn filters_by_process_and_path_case_insensitive() {
        let mut a = Aggregator::new(Config::default());
        a.record(&ev(
            1000,
            0,
            1,
            "Chrome.exe",
            Some("C:\\Cache\\a"),
            IoKind::Read,
            5,
        ));
        a.record(&ev(
            1000,
            0,
            2,
            "game.exe",
            Some("D:\\Games\\b"),
            IoKind::Read,
            9,
        ));
        let p = Filter::legacy(Some("chrome"), None).unwrap();
        let rows = a.top_processes(0, 1000, 5, SortBy::Bytes, 10, &p);
        assert_eq!(rows.len(), 1);
        assert_eq!(&*rows[0].process, "Chrome.exe");
        let f = Filter::legacy(None, Some("GAMES")).unwrap();
        let rows = a.top_files(0, 1000, 5, SortBy::Bytes, 10, &f);
        assert_eq!(rows.len(), 1);
        assert_eq!(&*rows[0].path, "D:\\Games\\b");
    }

    #[test]
    fn key_cap_folds_extras_into_other_without_losing_bytes() {
        let mut a = Aggregator::new(Config {
            history_secs: 10,
            max_keys_per_bucket: 2,
        });
        for i in 0..5u32 {
            let name = format!("C:\\f{i}");
            a.record(&ev(
                1000,
                0,
                i + 1,
                &format!("p{i}"),
                Some(&name),
                IoKind::Read,
                10,
            ));
        }
        let f = Filter::default();
        let files = a.top_files(0, 1000, 5, SortBy::Bytes, 100, &f);
        assert_eq!(files.len(), 3); // 2 real + <other>
        assert!(files
            .iter()
            .any(|r| &*r.path == OTHER && r.counters.read_ops == 3));
        let procs = a.top_processes(0, 1000, 5, SortBy::Bytes, 100, &f);
        assert_eq!(procs.len(), 3);
        let total: u64 = procs.iter().map(|r| r.counters.bytes()).sum();
        assert_eq!(total, 50);
        assert_eq!(a.disk_totals(0, 1000, 5).counters.bytes(), 50);
    }

    #[test]
    fn missing_file_name_is_unknown() {
        let mut a = Aggregator::new(Config::default());
        a.record(&ev(1000, 0, 1, "a", None, IoKind::Read, 1));
        let rows = a.top_files(0, 1000, 5, SortBy::Bytes, 5, &Filter::default());
        assert_eq!(&*rows[0].path, UNKNOWN_FILE);
    }

    #[test]
    fn counters_saturate_instead_of_wrapping() {
        let mut c = Counters::default();
        c.add(IoKind::Read, u64::MAX);
        c.add(IoKind::Read, 5);
        assert_eq!(c.read_bytes, u64::MAX);
        c.add(IoKind::Write, 1);
        assert_eq!(c.bytes(), u64::MAX);
    }

    #[test]
    fn history_is_dense_and_ordered() {
        let mut a = Aggregator::new(Config::default());
        a.record(&ev(3000, 0, 1, "a", None, IoKind::Read, 7));
        let h = a.history(0, 5000, 4); // seconds 2,3,4,5
        assert_eq!(h.iter().map(|x| x.0).collect::<Vec<_>>(), vec![2, 3, 4, 5]);
        assert_eq!(h[1].1.read_bytes, 7);
        assert_eq!(h[0].1, Counters::default());
        assert!(a
            .history(9, 5000, 4)
            .iter()
            .all(|x| x.1 == Counters::default()));
    }

    #[test]
    fn zero_second_history_matches_empty_window() {
        let mut a = Aggregator::new(Config::default());
        a.record(&ev(5000, 0, 1, "a", None, IoKind::Read, 7));
        assert_eq!(a.disk_totals(0, 5000, 0).counters, Counters::default());
        assert!(a.history(0, 5000, 0).is_empty());
        assert_eq!(a.history(0, 5000, 1).len(), 1);
        assert_eq!(a.history(0, 5000, 1)[0].1.read_bytes, 7);
    }

    #[test]
    fn lost_events_are_counted() {
        let mut a = Aggregator::new(Config::default());
        a.note_lost(3);
        a.note_lost(u64::MAX);
        assert_eq!(a.lost(), u64::MAX);
    }

    #[test]
    fn window_start_is_exclusive_and_late_counter_starts_at_zero() {
        let mut a = Aggregator::new(Config::default());
        assert_eq!(a.late_dropped(), 0);
        a.record(&ev(2000, 0, 1, "a", None, IoKind::Read, 1000));
        a.record(&ev(5000, 0, 1, "a", None, IoKind::Read, 1));
        // now = 5s, window 3s covers seconds 3,4,5: second 2 is out
        assert_eq!(a.disk_totals(0, 5000, 3).counters.read_bytes, 1);
        assert_eq!(a.disk_totals(0, 5000, 4).counters.read_bytes, 1001);
    }

    fn ev_lat(ms: u64, pid: u32, file: &str, us: Option<u64>) -> IoEvent {
        IoEvent {
            volume: None,
            latency_us: us,
            ts_ms: ms,
            disk: 0,
            pid,
            process: Arc::from("p"),
            file: Some(Arc::from(file)),
            kind: IoKind::Read,
            bytes: 10,
        }
    }

    #[test]
    fn latency_reaches_disk_process_and_file_counters_across_buckets() {
        let mut a = Aggregator::new(Config::default());
        // two seconds; 3 operations, only 2 of them measured
        a.record(&ev_lat(1_000, 1, "C:/f", Some(1_000)));
        a.record(&ev_lat(2_000, 1, "C:/f", Some(5_000)));
        a.record(&ev_lat(2_000, 1, "C:/f", None));
        let f = Filter::default();
        let disk = a.disk_totals(0, 2_000, 5).counters;
        assert_eq!(
            (disk.latency_us_sum, disk.latency_ops, disk.read_ops),
            (6_000, 2, 3)
        );
        assert_eq!(disk.avg_latency_ms(), Some(3.0)); // over the 2 measured, not the 3 ops
        let p = &a.top_processes(0, 2_000, 5, SortBy::Bytes, 5, &f)[0];
        assert_eq!(
            (p.counters.latency_us_sum, p.counters.latency_ops),
            (6_000, 2)
        );
        let r = &a.top_files(0, 2_000, 5, SortBy::Bytes, 5, &f)[0];
        assert_eq!(
            (r.counters.latency_us_sum, r.counters.latency_ops),
            (6_000, 2)
        );
    }

    #[test]
    fn latency_counters_saturate_and_merge() {
        let mut c = Counters::default();
        c.add_latency(u64::MAX);
        c.add_latency(5);
        assert_eq!((c.latency_us_sum, c.latency_ops), (u64::MAX, 2));
        let mut d = Counters::default();
        d.add_latency(7);
        let mut m = Counters::default();
        m.merge(&d);
        m.merge(&d);
        assert_eq!((m.latency_us_sum, m.latency_ops), (14, 2));
        m.merge(&c);
        assert_eq!(m.latency_us_sum, u64::MAX);
        assert_eq!(Counters::default().avg_latency_ms(), None);
    }

    fn vev(
        ms: u64,
        disk: u32,
        vol: Option<&str>,
        pid: u32,
        file: &str,
        kind: IoKind,
        bytes: u64,
    ) -> IoEvent {
        let mut e = ev(ms, disk, pid, "p.exe", Some(file), kind, bytes);
        e.volume = vol.map(Arc::from);
        e
    }

    #[test]
    fn volumes_are_counted_separately_and_roll_up_into_the_disk() {
        let mut a = Aggregator::new(Config::default());
        a.record(&vev(1000, 0, Some("C:"), 1, "C:\\a", IoKind::Read, 100));
        a.record(&vev(1100, 0, Some("D:"), 2, "D:\\b", IoKind::Write, 300));
        a.record(&vev(1200, 0, Some("C:"), 1, "C:\\a", IoKind::Write, 50));
        assert_eq!(a.volumes(), vec![Arc::from("C:"), Arc::from("D:")]);
        let c = a.volume_totals("C:", 1500, 10).counters;
        assert_eq!(
            (c.read_bytes, c.write_bytes, c.read_ops, c.write_ops),
            (100, 50, 1, 1)
        );
        let d = a.volume_totals("D:", 1500, 10).counters;
        assert_eq!((d.read_bytes, d.write_bytes), (0, 300));
        // the disk still holds everything
        let disk = a.disk_totals(0, 1500, 10).counters;
        assert_eq!((disk.read_bytes, disk.write_bytes), (100, 350));
    }

    #[test]
    fn events_without_a_volume_only_count_at_disk_level() {
        let mut a = Aggregator::new(Config::default());
        a.record(&vev(
            1000,
            0,
            None,
            1,
            "\\\\srv\\share\\f",
            IoKind::Read,
            70,
        ));
        a.record(&vev(1000, 0, Some("C:"), 1, "C:\\f", IoKind::Read, 30));
        assert_eq!(a.volumes().len(), 1);
        assert_eq!(a.disk_totals(0, 1500, 10).counters.read_bytes, 100);
        assert_eq!(a.volume_totals("C:", 1500, 10).counters.read_bytes, 30);
        // nothing at all without any volume event
        let mut b = Aggregator::new(Config::default());
        b.record(&vev(1000, 0, None, 1, "x", IoKind::Read, 5));
        assert!(b.volumes().is_empty());
    }

    #[test]
    fn volume_lookup_is_case_insensitive_and_unknown_is_empty() {
        let mut a = Aggregator::new(Config::default());
        a.record(&vev(1000, 0, Some("c:"), 1, "C:\\a", IoKind::Read, 10));
        a.record(&vev(1000, 0, Some("C:"), 1, "C:\\a", IoKind::Read, 20));
        assert_eq!(a.volumes(), vec![Arc::from("C:")]);
        assert_eq!(a.volume_totals("c:", 1500, 10).counters.read_bytes, 30);
        assert_eq!(a.volume_totals("C:", 1500, 10).counters.read_bytes, 30);
        assert_eq!(a.volume_disk("c:"), Some(0));
        let z = a.volume_totals("Z:", 1500, 10);
        assert_eq!(z.counters, Counters::default());
        assert_eq!(a.volume_disk("Z:"), None);
        assert!(a
            .volume_history("Z:", 1500, 3)
            .iter()
            .all(|(_, c)| c.bytes() == 0));
        assert!(a
            .top_processes_volume("Z:", 1500, 10, SortBy::Bytes, 5, &Filter::default())
            .is_empty());
        assert!(a
            .top_files_volume("", 1500, 10, SortBy::Bytes, 5, &Filter::default())
            .is_empty());
    }

    #[test]
    fn device_style_volume_keys_are_lower_case() {
        let mut a = Aggregator::new(Config::default());
        a.record(&vev(
            1000,
            3,
            Some("\\Device\\HarddiskVolume9"),
            1,
            "x",
            IoKind::Read,
            10,
        ));
        a.record(&vev(
            1000,
            3,
            Some("\\device\\harddiskvolume9"),
            1,
            "x",
            IoKind::Read,
            5,
        ));
        assert_eq!(a.volumes().len(), 1);
        assert_eq!(&*a.volumes()[0], "\\device\\harddiskvolume9");
        assert_eq!(
            a.volume_totals("\\DEVICE\\HarddiskVolume9", 1500, 10)
                .counters
                .read_bytes,
            15
        );
    }

    #[test]
    fn top_processes_and_files_can_be_limited_to_a_volume() {
        let mut a = Aggregator::new(Config::default());
        a.record(&vev(1000, 0, Some("C:"), 1, "C:\\a", IoKind::Read, 100));
        a.record(&vev(1000, 0, Some("D:"), 2, "D:\\b", IoKind::Read, 900));
        a.record(&vev(1000, 0, Some("D:"), 3, "D:\\c", IoKind::Write, 10));
        let f = Filter::default();
        let c = a.top_processes_volume("C:", 1500, 10, SortBy::Bytes, 5, &f);
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].pid, 1);
        let d = a.top_processes_volume("d:", 1500, 10, SortBy::Bytes, 5, &f);
        assert_eq!(d.iter().map(|r| r.pid).collect::<Vec<_>>(), vec![2, 3]);
        let files = a.top_files_volume("D:", 1500, 10, SortBy::Bytes, 5, &f);
        assert_eq!(
            files.iter().map(|r| &*r.path).collect::<Vec<_>>(),
            vec!["D:\\b", "D:\\c"]
        );
        // the disk view still ranks all three
        assert_eq!(a.top_processes(0, 1500, 10, SortBy::Bytes, 5, &f).len(), 3);
        // process filter applies inside the volume
        let only = Filter::legacy(Some("zzz"), None).unwrap();
        assert!(a
            .top_processes_volume("D:", 1500, 10, SortBy::Bytes, 5, &only)
            .is_empty());
    }

    #[test]
    fn volume_history_has_one_entry_per_second() {
        let mut a = Aggregator::new(Config::default());
        a.record(&vev(2000, 0, Some("C:"), 1, "x", IoKind::Read, 10));
        a.record(&vev(4000, 0, Some("C:"), 1, "x", IoKind::Write, 20));
        let h = a.volume_history("C:", 4500, 4);
        assert_eq!(
            h.iter().map(|(s, _)| *s).collect::<Vec<_>>(),
            vec![1, 2, 3, 4]
        );
        assert_eq!(h[1].1.read_bytes, 10);
        assert_eq!(h[3].1.write_bytes, 20);
        assert!(a.volume_history("C:", 4500, 0).is_empty());
    }

    #[test]
    fn volume_ring_evicts_with_the_history_and_survives_empty() {
        let mut a = Aggregator::new(Config {
            history_secs: 3,
            max_keys_per_bucket: 10,
        });
        for s in 0..6u64 {
            a.record(&vev(s * 1000, 0, Some("C:"), 1, "x", IoKind::Read, 1));
        }
        // only seconds 3,4,5 are kept
        assert_eq!(a.volume_totals("C:", 5500, 100).counters.read_bytes, 3);
        // idle: events elsewhere drop everything, but the volume stays listed
        a.record(&vev(60_000, 1, None, 1, "x", IoKind::Read, 1));
        assert_eq!(a.volume_totals("C:", 60_000, 100).counters.read_bytes, 0);
        assert_eq!(a.volumes().len(), 1);
    }

    #[test]
    fn late_volume_events_follow_the_disk_and_are_counted_once() {
        let mut a = Aggregator::new(Config {
            history_secs: 3,
            max_keys_per_bucket: 10,
        });
        a.record(&vev(10_000, 0, Some("C:"), 1, "x", IoKind::Read, 1));
        // older than the whole history: dropped, counted once as late, no ring side effects
        a.record(&vev(1_000, 0, Some("C:"), 1, "x", IoKind::Read, 99));
        assert_eq!(a.late_dropped(), 1);
        assert_eq!(a.volume_totals("C:", 10_500, 100).counters.read_bytes, 1);
        // a first event for a new volume that is already too old creates nothing
        a.record(&vev(1_000, 0, Some("E:"), 1, "x", IoKind::Read, 5));
        assert!(!a.volumes().iter().any(|v| &**v == "E:"));
        // a late-but-kept event lands in the right bucket of both rings
        a.record(&vev(11_000, 0, Some("C:"), 1, "x", IoKind::Read, 2));
        a.record(&vev(10_200, 0, Some("C:"), 1, "x", IoKind::Read, 4));
        assert_eq!(a.volume_totals("C:", 11_500, 100).counters.read_bytes, 7);
        assert_eq!(a.disk_totals(0, 11_500, 100).counters.read_bytes, 7);
        assert_eq!(a.late_dropped(), 2);
    }

    #[test]
    fn volume_counters_saturate_instead_of_overflowing() {
        let mut a = Aggregator::new(Config::default());
        a.record(&vev(1000, 0, Some("C:"), 1, "x", IoKind::Read, u64::MAX));
        a.record(&vev(1000, 0, Some("C:"), 1, "x", IoKind::Read, 10));
        let c = a.volume_totals("C:", 1500, 10).counters;
        assert_eq!((c.read_bytes, c.read_ops), (u64::MAX, 2));
        let d = a.disk_totals(0, 1500, 10).counters;
        assert_eq!((d.read_bytes, d.read_ops), (u64::MAX, 2));
        // a far-future event evicts the old bucket and is the only thing left in the window
        a.record(&vev(u64::MAX, 0, Some("C:"), 1, "x", IoKind::Read, 1));
        let c = a.volume_totals("C:", u64::MAX, u64::MAX).counters;
        assert_eq!((c.read_bytes, c.read_ops), (1, 1));
    }

    #[test]
    fn volumes_are_listed_sorted_with_their_disk_and_rate() {
        let mut a = Aggregator::new(Config::default());
        a.record(&vev(1000, 1, Some("E:"), 1, "x", IoKind::Read, 400));
        a.record(&vev(1000, 0, Some("D:"), 1, "x", IoKind::Write, 200));
        a.record(&vev(1000, 0, Some("C:"), 1, "x", IoKind::Read, 100));
        assert_eq!(
            a.volumes(),
            vec![Arc::from("C:"), Arc::from("D:"), Arc::from("E:")]
        );
        let disks: Vec<_> = ["C:", "D:", "E:"].map(|v| a.volume_disk(v)).into();
        assert_eq!(disks, vec![Some(0), Some(0), Some(1)]);
        assert_eq!(a.volume_totals("E:", 1999, 4).bytes_per_sec(), 100.0);
        assert_eq!(a.volumes_of_disk(0), vec![Arc::from("C:"), Arc::from("D:")]);
        assert_eq!(a.volumes_of_disk(1), vec![Arc::from("E:")]);
        assert!(a.volumes_of_disk(7).is_empty());
    }

    #[test]
    fn a_volume_follows_its_events_to_another_disk_and_never_exceeds_its_disk() {
        let mut a = Aggregator::new(Config::default());
        a.record(&vev(1000, 2, Some("C:"), 1, "x", IoKind::Read, 1));
        a.record(&vev(2000, 5, Some("C:"), 1, "x", IoKind::Read, 10));
        assert_eq!(a.volume_disk("C:"), Some(5));
        assert!(a.volumes_of_disk(2).is_empty());
        assert_eq!(a.volumes_of_disk(5), vec![Arc::from("C:")]);
        // the ring started over on disk 5: only what disk 5 saw
        assert_eq!(a.volume_totals("C:", 2500, 10).counters.read_bytes, 10);
        assert_eq!(a.disk_totals(5, 2500, 10).counters.read_bytes, 10);
        // an older event of the disk it left is not mixed in, and is not a late event
        a.record(&vev(1500, 2, Some("C:"), 1, "x", IoKind::Read, 100));
        assert_eq!(a.volume_disk("C:"), Some(5));
        assert_eq!(a.volume_totals("C:", 2500, 10).counters.read_bytes, 10);
        assert_eq!(a.late_dropped(), 0);
        for d in [2u32, 5] {
            let sum: u64 = a
                .volumes_of_disk(d)
                .iter()
                .map(|v| a.volume_totals(v, 2500, 10).counters.read_bytes)
                .sum();
            assert!(sum <= a.disk_totals(d, 2500, 10).counters.read_bytes);
        }
    }

    #[test]
    fn a_late_event_the_disk_keeps_reaches_a_sparser_volume_ring() {
        let mut a = Aggregator::new(Config::default());
        a.record(&vev(8_000, 0, Some("D:"), 1, "x", IoKind::Read, 8));
        a.record(&vev(9_000, 0, Some("D:"), 1, "x", IoKind::Read, 2));
        a.record(&vev(10_000, 0, Some("C:"), 1, "x", IoKind::Read, 1));
        // disk has seconds 8, 9 and 10; C: only has 10. The late C: event for second 9 must count.
        a.record(&vev(9_500, 0, Some("C:"), 1, "x", IoKind::Read, 4));
        assert_eq!(a.volume_totals("C:", 10_500, 100).counters.read_bytes, 5);
        let h = a.volume_history("C:", 10_500, 3);
        assert_eq!(
            h.iter()
                .map(|(s, c)| (*s, c.read_bytes))
                .collect::<Vec<_>>(),
            vec![(8, 0), (9, 4), (10, 1)]
        );
        assert_eq!(a.disk_totals(0, 10_500, 100).counters.read_bytes, 15);
        assert_eq!(a.late_dropped(), 0);
        // a bucket older than the first one is inserted at the front, order stays sorted
        a.record(&vev(8_100, 0, Some("C:"), 1, "x", IoKind::Read, 16));
        let h = a.volume_history("C:", 10_500, 3);
        assert_eq!(
            h.iter()
                .map(|(s, c)| (*s, c.read_bytes))
                .collect::<Vec<_>>(),
            vec![(8, 16), (9, 4), (10, 1)]
        );
    }

    #[test]
    fn a_late_bucket_goes_between_the_volume_buckets_around_it() {
        let mut a = Aggregator::new(Config::default());
        a.record(&vev(8_000, 0, Some("C:"), 1, "x", IoKind::Read, 1));
        a.record(&vev(9_000, 0, Some("D:"), 1, "x", IoKind::Read, 2));
        a.record(&vev(10_000, 0, Some("C:"), 1, "x", IoKind::Read, 4));
        a.record(&vev(9_500, 0, Some("C:"), 1, "x", IoKind::Read, 8));
        let h = a.volume_history("C:", 10_500, 3);
        assert_eq!(
            h.iter()
                .map(|(s, c)| (*s, c.read_bytes))
                .collect::<Vec<_>>(),
            vec![(8, 1), (9, 8), (10, 4)]
        );
        // a later event for the newest second still lands in the newest bucket
        a.record(&vev(10_900, 0, Some("C:"), 1, "x", IoKind::Read, 16));
        assert_eq!(a.volume_totals("C:", 10_950, 100).counters.read_bytes, 29);
    }

    #[test]
    fn an_inserted_late_bucket_keeps_the_volume_ring_sorted_for_eviction() {
        let mut a = Aggregator::new(Config {
            history_secs: 5,
            max_keys_per_bucket: 4,
        });
        a.record(&vev(8_000, 0, Some("C:"), 1, "x", IoKind::Read, 1));
        a.record(&vev(9_000, 0, Some("D:"), 1, "x", IoKind::Read, 2));
        a.record(&vev(10_000, 0, Some("C:"), 1, "x", IoKind::Read, 4));
        a.record(&vev(11_000, 0, Some("D:"), 1, "x", IoKind::Read, 2));
        a.record(&vev(12_000, 0, Some("C:"), 1, "x", IoKind::Read, 32));
        // C: has seconds 8, 10, 12; the late seconds 9 and 11 go in the middle
        a.record(&vev(9_500, 0, Some("C:"), 1, "x", IoKind::Read, 8));
        a.record(&vev(11_500, 0, Some("C:"), 1, "x", IoKind::Read, 64));
        // second 14 evicts seconds 8 and 9 only; an unsorted ring would keep one of them behind a newer front
        a.record(&vev(14_000, 0, Some("D:"), 1, "x", IoKind::Read, 16));
        assert_eq!(a.volume_totals("C:", 14_500, 100).counters.read_bytes, 100);
    }

    #[test]
    fn the_disk_ring_keeps_a_late_event_inside_the_history() {
        let mut a = Aggregator::new(Config::default());
        a.record(&vev(5_000, 0, Some("C:"), 1, "x", IoKind::Read, 1));
        a.record(&vev(10_000, 0, Some("C:"), 1, "x", IoKind::Read, 2));
        // second 7 is inside the history and has no bucket yet: it gets one
        a.record(&vev(7_000, 0, Some("C:"), 1, "x", IoKind::Read, 4));
        assert_eq!(a.late_dropped(), 0);
        assert_eq!(a.disk_totals(0, 10_500, 100).counters.read_bytes, 7);
        assert_eq!(a.volume_totals("C:", 10_500, 100).counters.read_bytes, 7);
    }

    #[test]
    fn a_volume_event_from_the_same_second_on_another_disk_restarts_the_ring() {
        let mut a = Aggregator::new(Config::default());
        a.record(&vev(2_000, 2, Some("C:"), 1, "x", IoKind::Read, 1));
        a.record(&vev(2_400, 5, Some("C:"), 1, "x", IoKind::Read, 10));
        assert_eq!(a.volume_disk("C:"), Some(5));
        assert_eq!(a.volume_totals("C:", 2_500, 10).counters.read_bytes, 10);
    }

    #[test]
    fn volume_totals_of_a_disk_sum_exactly_when_every_event_has_a_volume() {
        // deterministic xorshift, no clock
        let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        let vols = ["C:", "D:", "E:"];
        let mut a = Aggregator::new(Config {
            history_secs: 20,
            max_keys_per_bucket: 4,
        });
        for _ in 0..600 {
            let r = next();
            let sec = 100 + (r % 15);
            let vi = usize::try_from((r >> 16) % 3).unwrap_or(0);
            // each volume sticks to one disk so the sum is exact
            let disk = u32::from(vi == 2);
            let kind = if (r >> 24) % 2 == 0 {
                IoKind::Read
            } else {
                IoKind::Write
            };
            let pid = u32::try_from((r >> 32) % 7).unwrap_or(0);
            a.record(&vev(
                sec * 1000 + (r >> 40) % 1000,
                disk,
                Some(vols[vi]),
                pid,
                "p",
                kind,
                (r >> 48) % 4096,
            ));
        }
        let now = 115_000;
        for d in a.disks() {
            let disk = a.disk_totals(d, now, 20).counters;
            assert!(disk.bytes() > 0);
            let mut sum = Counters::default();
            for v in a.volumes_of_disk(d) {
                sum.merge(&a.volume_totals(&v, now, 20).counters);
            }
            assert_eq!(sum, disk, "disk {d}");
        }
    }

    #[test]
    fn a_name_is_stored_once_for_all_seconds_and_forgotten_with_the_history() {
        let mut a = Aggregator::new(Config {
            history_secs: 3,
            max_keys_per_bucket: 10,
        });
        // Each event brings its own `Arc`, as the collector does.
        a.record(&ev(1000, 0, 1, "a", Some("C:\\f"), IoKind::Read, 1));
        a.record(&ev(2000, 0, 1, "a", Some("C:\\f"), IoKind::Read, 1));
        let held: Vec<&Arc<str>> = a.disks[&0]
            .iter()
            .flat_map(|b| b.files.keys().map(|k| &k.0))
            .collect();
        assert_eq!(held.len(), 2);
        assert!(Arc::ptr_eq(held[0], held[1]));
        // The process name too: one copy for both seconds and both tables.
        let processes: Vec<&Arc<str>> = a.disks[&0]
            .iter()
            .flat_map(|b| {
                b.procs
                    .keys()
                    .map(|k| &k.1)
                    .chain(b.files.keys().map(|k| &k.2))
            })
            .collect();
        assert_eq!(processes.len(), 4);
        assert!(processes.iter().all(|p| Arc::ptr_eq(p, processes[0])));
        a.record(&ev(10_000, 0, 1, "a", Some("C:\\g"), IoKind::Read, 1));
        let mut kept: Vec<&str> = a.names.iter().map(|p| &**p).collect();
        kept.sort_unstable();
        assert_eq!(kept, ["C:\\g", "a"]);
    }

    #[test]
    fn a_cut_ranking_is_the_head_of_the_full_one() {
        let mut a = Aggregator::new(Config::default());
        for i in 0..50u32 {
            let file = format!("C:\\f{i}");
            let bytes = u64::from(i * 7 % 13);
            a.record(&ev(
                1000,
                0,
                i,
                &format!("p{i}"),
                Some(&file),
                IoKind::Read,
                bytes,
            ));
        }
        let f = Filter::default();
        let files = a.top_files(0, 1000, 5, SortBy::Bytes, usize::MAX, &f);
        let procs = a.top_processes(0, 1000, 5, SortBy::Bytes, usize::MAX, &f);
        for n in [0, 1, 7, 49, 50] {
            assert_eq!(a.top_files(0, 1000, 5, SortBy::Bytes, n, &f), files[..n]);
            assert_eq!(
                a.top_processes(0, 1000, 5, SortBy::Bytes, n, &f),
                procs[..n]
            );
        }
    }

    #[test]
    fn volume_bucket_key_cap_folds_into_other() {
        let mut a = Aggregator::new(Config {
            history_secs: 10,
            max_keys_per_bucket: 1,
        });
        a.record(&vev(1000, 0, Some("C:"), 1, "a", IoKind::Read, 1));
        a.record(&vev(1000, 0, Some("C:"), 2, "b", IoKind::Read, 1));
        let rows = a.top_processes_volume("C:", 1500, 10, SortBy::Bytes, 5, &Filter::default());
        assert!(rows.iter().any(|r| &*r.process == OTHER));
    }
}
