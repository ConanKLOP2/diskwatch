//! Per-disk ring buffers of one-second buckets with per-process and per-file counters.

use crate::model::{Counters, IoEvent, Totals};
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

/// Name used when an event has no file name.
pub const UNKNOWN_FILE: &str = "<unknown>";
/// Name used when a bucket hit its key cap (D5).
pub const OTHER: &str = "<other>";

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

/// Case-insensitive substring filters; `None` means no filter.
#[derive(Debug, Clone, Default)]
pub struct Filter {
    pub process: Option<String>,
    pub path: Option<String>,
}

impl Filter {
    fn proc_ok(&self, name: &str) -> bool {
        contains_ci(name, self.process.as_deref())
    }
    fn path_ok(&self, path: &str) -> bool {
        contains_ci(path, self.path.as_deref())
    }
}

fn contains_ci(hay: &str, needle: Option<&str>) -> bool {
    match needle {
        None => true,
        Some(n) => hay.to_lowercase().contains(&n.to_lowercase()),
    }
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

/// Collects `IoEvent`s and answers window queries per disk.
pub struct Aggregator {
    cfg: Config,
    disks: HashMap<u32, VecDeque<Bucket>>,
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
            lost: 0,
            late: 0,
            latest_sec: 0,
            pruned_sec: 0,
        }
    }

    /// Record an event. Events older than the oldest kept second are counted in `late_dropped`.
    pub fn record(&mut self, ev: &IoEvent) {
        let sec = ev.ts_ms / 1000;
        let cap = self.cfg.max_keys_per_bucket;
        let history = self.cfg.history_secs.max(1);
        // Idle disks get no events of their own, so trim every ring once per new second.
        if sec > self.latest_sec {
            self.latest_sec = sec;
        }
        if self.latest_sec > self.pruned_sec {
            self.pruned_sec = self.latest_sec;
            self.prune_secs(self.latest_sec);
        }
        let latest = self.latest_sec;
        // A first event that is already older than the whole history must not create a disk.
        if !self.disks.contains_key(&ev.disk) && sec.saturating_add(history) <= latest {
            self.late = self.late.saturating_add(1);
            return;
        }
        let ring = self.disks.entry(ev.disk).or_default();

        let newest = ring.back().map(|b| b.sec);
        match newest {
            None if sec.saturating_add(history) <= latest => {
                // Older than the whole kept history: same as a late event.
                self.late = self.late.saturating_add(1);
                return;
            }
            Some(n) if sec < n => {
                // Late event: find its bucket, or drop it.
                match ring.iter_mut().rev().find(|b| b.sec == sec) {
                    Some(b) => add_to_bucket(b, ev, cap),
                    None => self.late = self.late.saturating_add(1),
                }
                return;
            }
            Some(n) if sec == n => {}
            _ => ring.push_back(Bucket {
                sec,
                ..Bucket::default()
            }),
        }
        if let Some(b) = ring.back_mut() {
            add_to_bucket(b, ev, cap);
        }
        while ring
            .front()
            .is_some_and(|b| b.sec.saturating_add(history) <= sec)
        {
            ring.pop_front();
        }
    }

    /// Drop buckets that are fully older than the history at `now_ms` on every disk (idle disks
    /// included). The disk numbers stay listed. `record` does this itself once per new second.
    pub fn prune(&mut self, now_ms: u64) {
        let now = now_ms / 1000;
        // Raise the watermark too: an event older than the pruned time is then counted as
        // late instead of being stored again in a bucket that was just dropped.
        self.latest_sec = self.latest_sec.max(now);
        self.pruned_sec = self.pruned_sec.max(now);
        self.prune_secs(now);
    }

    fn prune_secs(&mut self, now: u64) {
        let history = self.cfg.history_secs.max(1);
        for ring in self.disks.values_mut() {
            while ring
                .front()
                .is_some_and(|b| b.sec.saturating_add(history) <= now)
            {
                ring.pop_front();
            }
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

    fn window<'a>(
        &'a self,
        disk: u32,
        now_ms: u64,
        secs: u64,
    ) -> impl Iterator<Item = &'a Bucket> + 'a {
        let now = now_ms / 1000;
        self.disks
            .get(&disk)
            .into_iter()
            .flatten()
            .filter(move |b| b.sec <= now && b.sec.saturating_add(secs) > now)
    }

    /// Totals of a disk over the last `secs` seconds ending at `now_ms`.
    pub fn disk_totals(&self, disk: u32, now_ms: u64, secs: u64) -> Totals {
        let mut c = Counters::default();
        for b in self.window(disk, now_ms, secs) {
            c.merge(&b.disk);
        }
        Totals { counters: c, secs }
    }

    /// One entry per second (oldest first) for the last `secs` seconds, empty seconds included.
    pub fn history(&self, disk: u32, now_ms: u64, secs: u64) -> Vec<(u64, Counters)> {
        if secs == 0 {
            // Same as `window`: a zero-second window holds nothing.
            return Vec::new();
        }
        let now = now_ms / 1000;
        let start = now.saturating_sub(secs.saturating_sub(1));
        let by_sec: HashMap<u64, Counters> = self
            .window(disk, now_ms, secs)
            .map(|b| (b.sec, b.disk))
            .collect();
        (start..=now)
            .map(|s| (s, by_sec.get(&s).copied().unwrap_or_default()))
            .collect()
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
        let mut acc: HashMap<ProcKey, Counters> = HashMap::new();
        for b in self.window(disk, now_ms, secs) {
            for (k, c) in &b.procs {
                if filter.proc_ok(&k.1) {
                    acc.entry(k.clone()).or_default().merge(c);
                }
            }
        }
        let mut rows: Vec<ProcessRow> = acc
            .into_iter()
            .map(|((pid, process), counters)| ProcessRow {
                pid,
                process,
                counters,
            })
            .collect();
        rows.sort_by(|a, b| {
            metric(&b.counters, by)
                .cmp(&metric(&a.counters, by))
                .then_with(|| a.process.cmp(&b.process))
                .then_with(|| a.pid.cmp(&b.pid))
        });
        rows.truncate(n);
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
        let mut acc: HashMap<FileKey, Counters> = HashMap::new();
        for b in self.window(disk, now_ms, secs) {
            for (k, c) in &b.files {
                if filter.path_ok(&k.0) && filter.proc_ok(&k.2) {
                    acc.entry(k.clone()).or_default().merge(c);
                }
            }
        }
        let mut rows: Vec<FileRow> = acc
            .into_iter()
            .map(|((path, pid, process), counters)| FileRow {
                path,
                pid,
                process,
                counters,
            })
            .collect();
        rows.sort_by(|a, b| {
            metric(&b.counters, by)
                .cmp(&metric(&a.counters, by))
                .then_with(|| a.path.cmp(&b.path))
                .then_with(|| a.pid.cmp(&b.pid))
        });
        rows.truncate(n);
        rows
    }
}

fn metric(c: &Counters, by: SortBy) -> u64 {
    match by {
        SortBy::Bytes => c.bytes(),
        SortBy::Iops => c.ops(),
    }
}

fn count(c: &mut Counters, ev: &IoEvent) {
    c.add(ev.kind, ev.bytes);
    if let Some(us) = ev.latency_us {
        c.add_latency(us);
    }
}

fn add_to_bucket(b: &mut Bucket, ev: &IoEvent, cap: usize) {
    count(&mut b.disk, ev);

    let pk: ProcKey = (ev.pid, ev.process.clone());
    let pk = if b.procs.contains_key(&pk) || b.procs.len() < cap {
        pk
    } else {
        (0, Arc::from(OTHER))
    };
    count(b.procs.entry(pk).or_default(), ev);

    let path: Arc<str> = ev.file.clone().unwrap_or_else(|| Arc::from(UNKNOWN_FILE));
    let fk: FileKey = (path, ev.pid, ev.process.clone());
    let fk = if b.files.contains_key(&fk) || b.files.len() < cap {
        fk
    } else {
        (Arc::from(OTHER), 0, Arc::from(OTHER))
    };
    count(b.files.entry(fk).or_default(), ev);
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
    fn explicit_prune_keeps_the_window_and_drops_the_rest() {
        let mut a = Aggregator::new(Config {
            history_secs: 3,
            max_keys_per_bucket: 10,
        });
        for s in 1..=3u64 {
            a.record(&ev(s * 1000, 0, 1, "a", None, IoKind::Read, 1));
        }
        assert_eq!(buckets(&a, 0), 3);
        a.prune(4000); // keeps seconds 2,3 (sec + 3 > 4)
        assert_eq!(buckets(&a, 0), 2);
        a.prune(6000);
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
        let p = Filter {
            process: Some("chrome".into()),
            path: None,
        };
        let rows = a.top_processes(0, 1000, 5, SortBy::Bytes, 10, &p);
        assert_eq!(rows.len(), 1);
        assert_eq!(&*rows[0].process, "Chrome.exe");
        let f = Filter {
            process: None,
            path: Some("GAMES".into()),
        };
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

    #[test]
    fn prune_raises_the_watermark_so_a_late_event_is_not_restored() {
        let mut a = Aggregator::new(Config::default());
        let h = a.cfg.history_secs.max(1);
        let ev = ev(100_000, 0, 1, "a", None, IoKind::Read, 1);
        a.record(&ev);
        // Time passes with no events; the pruner drops the old bucket.
        a.prune((100 + h + 50) * 1000);
        assert_eq!(a.late_dropped(), 0);
        a.record(&ev);
        assert_eq!(a.late_dropped(), 1, "older than the pruned time");
    }
}
