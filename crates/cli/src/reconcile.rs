//! Glue between the live collectors and `core::reconcile` (D67): how long the file-level events
//! have been collected, and the gap of one disk computed from the aggregator, the PDH history
//! and the optional disk event history.

use diskwatch_core::reconcile::{disk_gap, DiskGap, DiskTraffic, PhysicalHistory};
use diskwatch_core::Aggregator;
use std::collections::{BTreeMap, VecDeque};
use std::sync::Mutex;

/// How long `disks --reconcile` collects to compare a window of `window_secs`: one second more
/// because the running second is not compared against PDH, and one more because the first PDH
/// collection of a rate counter gives no sample.
pub fn collect_secs(window_secs: u64) -> u64 {
    window_secs.saturating_add(2)
}

/// The aggregator config of `disks --reconcile`: it keeps exactly the collected time.
pub fn window_config(window_secs: u64) -> diskwatch_core::Config {
    diskwatch_core::Config {
        history_secs: collect_secs(window_secs),
        ..diskwatch_core::Config::default()
    }
}

/// Per-disk PDH `(read, write)` bytes per second, one entry a second, oldest first.
pub type RateHistory = BTreeMap<u32, VecDeque<(f64, f64)>>;

/// Seconds of PDH rates kept per disk.
pub const RATE_HISTORY_SECS: usize = 3600;

/// Append one sample to a disk's history, dropping the oldest beyond `cap`.
pub fn push_sample(h: &mut RateHistory, disk: u32, read_bps: f64, write_bps: f64, cap: usize) {
    let q = h.entry(disk).or_default();
    q.push_back((read_bps, write_bps));
    let excess = q.len().saturating_sub(cap);
    q.drain(..excess);
}

/// How far apart the PDH samples are.
const SAMPLE_PERIOD: std::time::Duration = std::time::Duration::from_secs(1);

/// When the sample after the one that was due at `due` is due, seen at `now`: one period after
/// `due`, so the time a sample takes does not stretch the period (each entry of a history counts
/// as one second). A schedule that fell a whole period behind starts again from `now`.
pub fn next_sample_at(due: std::time::Instant, now: std::time::Instant) -> std::time::Instant {
    match due.checked_add(SAMPLE_PERIOD) {
        Some(next) if next > now => next,
        _ => now.checked_add(SAMPLE_PERIOD).unwrap_or(now),
    }
}

/// A thread that samples the PDH `PhysicalDisk` counters once a second into a `RateHistory`, for
/// the commands that have no GUI or MCP source of their own (`top --reconcile`).
#[cfg(windows)]
pub struct PdhRecorder {
    traffic: std::sync::Arc<Mutex<DiskTraffic>>,
    hist: std::sync::Arc<Mutex<RateHistory>>,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

#[cfg(windows)]
impl PdhRecorder {
    pub fn start() -> Self {
        use std::sync::atomic::Ordering;
        use std::sync::Arc;
        use std::time::Duration;
        let hist = Arc::new(Mutex::new(RateHistory::new()));
        let traffic = Arc::new(Mutex::new(DiskTraffic::default()));
        let log = Arc::clone(&traffic);
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (h, s) = (Arc::clone(&hist), Arc::clone(&stop));
        let thread = std::thread::spawn(move || {
            let Ok(mut sampler) = diskwatch_pdh::Sampler::new() else {
                return;
            };
            let mut due = std::time::Instant::now();
            let mut fails = 0;
            while !s.load(Ordering::Relaxed) {
                let result = sampler.sample();
                if let Ok(rows) = &result {
                    log_traffic(&log, diskwatch_core::clock::now_ms(), rows);
                }
                let keep = h
                    .lock()
                    .map(|mut g| record_rates(&mut g, &mut fails, result))
                    .unwrap_or(true);
                if !keep {
                    if let Ok(new) = diskwatch_pdh::Sampler::new() {
                        sampler = new;
                    }
                }
                due = next_sample_at(due, std::time::Instant::now());
                loop {
                    if s.load(Ordering::Relaxed) {
                        return;
                    }
                    let left = due.saturating_duration_since(std::time::Instant::now());
                    if left.is_zero() {
                        break;
                    }
                    std::thread::sleep(left.min(Duration::from_millis(100)));
                }
            }
        });
        Self {
            traffic,
            hist,
            stop,
            thread: Some(thread),
        }
    }

    /// A recorder that samples nothing: tests give it the samples with `feed`.
    #[doc(hidden)]
    pub fn offline() -> Self {
        Self {
            traffic: Default::default(),
            hist: std::sync::Arc::new(Mutex::new(RateHistory::new())),
            stop: Default::default(),
            thread: None,
        }
    }

    #[doc(hidden)]
    pub fn feed(&self, at_ms: u64, rows: &[diskwatch_pdh::DiskSample]) {
        log_traffic(&self.traffic, at_ms, rows);
    }

    /// Whether the counters saw traffic that the disk trace, quiet since `quiet_since_ms`,
    /// should have reported (D112).
    pub fn events_missing(&self, now_ms: u64, quiet_since_ms: u64) -> bool {
        self.traffic
            .lock()
            .is_ok_and(|mut t| t.events_missing(now_ms, quiet_since_ms))
    }

    /// The rate history of `disk`, oldest first.
    pub fn history(&self, disk: u32) -> Vec<(f64, f64)> {
        self.hist
            .lock()
            .ok()
            .and_then(|g| g.get(&disk).map(|q| q.iter().copied().collect()))
            .unwrap_or_default()
    }
}

#[cfg(windows)]
impl Drop for PdhRecorder {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// Failed samples in a row before the rates are dropped and the sampler is re-created (D139).
#[cfg(windows)]
const RECREATE_AFTER: u32 = 5;

/// Keep the rates of one `PhysicalDisk` result. A disk that is not listed loses its history:
/// its last seconds must not pass for the current ones. Returns false when the sampler has to
/// be re-created.
#[cfg(windows)]
fn record_rates<E>(
    hist: &mut RateHistory,
    fails: &mut u32,
    result: Result<Vec<diskwatch_pdh::DiskSample>, E>,
) -> bool {
    match result {
        Ok(rows) if !rows.is_empty() => {
            *fails = 0;
            hist.retain(|disk, _| rows.iter().any(|r| r.disk == *disk));
            for r in &rows {
                push_sample(
                    hist,
                    r.disk,
                    r.read_bytes_per_sec,
                    r.write_bytes_per_sec,
                    RATE_HISTORY_SECS,
                );
            }
            true
        }
        // nothing yet: the warm-up of the first collection
        Ok(_) if hist.is_empty() && *fails == 0 => true,
        _ => {
            *fails = fails.saturating_add(1);
            if *fails < RECREATE_AFTER {
                return true;
            }
            *fails = 0;
            hist.clear();
            false
        }
    }
}

/// Keep one counter sample for the silence check; an empty one says nothing about the disks.
#[cfg(windows)]
fn log_traffic(log: &Mutex<DiskTraffic>, at_ms: u64, rows: &[diskwatch_pdh::DiskSample]) {
    if rows.is_empty() {
        return;
    }
    if let Ok(mut t) = log.lock() {
        t.push(
            at_ms,
            rows.iter()
                .map(|r| (r.read_bytes_per_sec, r.write_bytes_per_sec)),
        );
    }
}

/// Seconds of file-level events the aggregator can answer for: the time since collection started,
/// never more than the history it keeps.
pub fn covered_secs(started_ms: u64, now_ms: u64, history_secs: u64) -> u64 {
    (now_ms.saturating_sub(started_ms) / 1000).min(history_secs)
}

/// The gap of `disk` at `now_ms`. `disk_io` is the disk event history when the user opted in;
/// its lock is taken only for the call, never while another lock of ours is waited for.
#[allow(clippy::too_many_arguments)]
pub fn gap_at(
    agg: &Aggregator,
    started_ms: u64,
    history_secs: u64,
    now_ms: u64,
    disk: u32,
    window_secs: u64,
    pdh_history: &[(f64, f64)],
    disk_io: Option<&Mutex<PhysicalHistory>>,
) -> Option<DiskGap> {
    let guard = disk_io.and_then(|m| m.lock().ok());
    disk_gap(
        agg,
        disk,
        now_ms,
        window_secs,
        covered_secs(started_ms, now_ms, history_secs),
        pdh_history,
        guard.as_deref(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use diskwatch_core::reconcile::PhysicalSource;
    use diskwatch_core::{Config, IoEvent, IoKind};
    use std::sync::Arc;

    fn read(disk: u32, sec: u64, bytes: u64) -> IoEvent {
        IoEvent {
            ts_ms: sec * 1000,
            disk,
            pid: 1,
            process: Arc::from("p.exe"),
            file: Some(Arc::from("C:\\f")),
            kind: IoKind::Read,
            bytes,
            latency_us: None,
            volume: None,
        }
    }

    #[test]
    fn the_collection_is_two_seconds_longer_than_the_window() {
        assert_eq!(collect_secs(1), 3);
        assert_eq!(collect_secs(300), 302);
        assert_eq!(collect_secs(u64::MAX), u64::MAX);
    }

    #[test]
    fn the_collection_is_enough_to_compare_the_whole_window_with_pdh() {
        for window in [1u64, 5, 60] {
            let mut agg = Aggregator::new(window_config(window));
            let start = 100_000;
            let now = start + collect_secs(window) * 1000;
            for s in start / 1000..=now / 1000 {
                agg.record(&read(0, s, 1_000));
            }
            // one entry a second except for the first, empty collection
            let n = usize::try_from(collect_secs(window) - 1).unwrap();
            let hist = vec![(1_000.0, 0.0); n];
            let history = window_config(window).history_secs;
            let g = gap_at(&agg, start, history, now, 0, window, &hist, None).unwrap();
            assert_eq!(g.window_secs, window);
            assert_eq!(g.read.file_bytes, window * 1_000, "window {window}");
            assert_eq!(g.read.physical_bytes, window * 1_000);
        }
    }

    #[test]
    fn samples_are_due_one_period_apart_however_long_a_sample_takes() {
        use std::time::{Duration, Instant};
        let due = Instant::now();
        let at = |ms| due + Duration::from_millis(ms);
        assert_eq!(next_sample_at(due, due), at(1000));
        assert_eq!(next_sample_at(due, at(150)), at(1000));
        assert_eq!(next_sample_at(due, at(999)), at(1000));
        // a whole period or more behind: start again instead of sampling in a burst
        assert_eq!(next_sample_at(due, at(1000)), at(2000));
        assert_eq!(next_sample_at(due, at(7500)), at(8500));
    }

    #[test]
    fn window_config_keeps_exactly_the_collected_time() {
        assert_eq!(window_config(7).history_secs, 9);
        assert_eq!(window_config(300).history_secs, 302);
        assert_eq!(
            window_config(7).max_keys_per_bucket,
            diskwatch_core::Config::default().max_keys_per_bucket
        );
    }

    #[test]
    fn push_sample_keeps_the_newest_entries_per_disk() {
        let mut h = RateHistory::new();
        for i in 0..5 {
            push_sample(&mut h, 0, f64::from(i), 0.0, 3);
        }
        push_sample(&mut h, 1, 9.0, 8.0, 3);
        let zero: Vec<f64> = h[&0].iter().map(|x| x.0).collect();
        assert_eq!(zero, vec![2.0, 3.0, 4.0]);
        assert_eq!(h[&1].len(), 1);
        assert_eq!(h[&1][0], (9.0, 8.0));
        // a cap of zero keeps nothing
        push_sample(&mut h, 2, 1.0, 1.0, 0);
        assert!(h[&2].is_empty());
    }

    #[cfg(windows)]
    #[test]
    fn the_recorder_judges_the_silence_by_the_samples_it_took() {
        let rec = PdhRecorder::offline();
        let half = (diskwatch_core::reconcile::SILENT_MIN_BYTES / 2) as f64;
        rec.feed(20_000, &[]);
        assert!(!rec.events_missing(40_000, 0));
        let row = |disk, read, write| diskwatch_pdh::DiskSample {
            disk,
            volumes: Vec::new(),
            read_bytes_per_sec: read,
            write_bytes_per_sec: write,
            queue_length: 0.0,
            sec_per_transfer: 0.0,
            active_percent: None,
        };
        rec.feed(20_000, &[row(0, half, 0.0), row(1, 0.0, half)]);
        assert!(rec.events_missing(40_000, 0));
    }

    #[cfg(windows)]
    #[test]
    fn a_removed_disk_and_a_failing_sampler_leave_no_old_rates() {
        let row = |disk| {
            let mut s = diskwatch_pdh::DiskSample::new(disk, Vec::new());
            s.write_bytes_per_sec = 1e8;
            s
        };
        let mut h = RateHistory::new();
        let mut fails = 0;
        assert!(record_rates::<()>(&mut h, &mut fails, Ok(Vec::new())));
        assert!(record_rates::<()>(
            &mut h,
            &mut fails,
            Ok(vec![row(0), row(2)])
        ));
        // the USB disk 2 is pulled out
        assert!(record_rates::<()>(&mut h, &mut fails, Ok(vec![row(0)])));
        assert_eq!(h.keys().copied().collect::<Vec<_>>(), [0]);
        assert_eq!(h[&0].len(), 2);
        for _ in 1..RECREATE_AFTER {
            assert!(record_rates(&mut h, &mut fails, Err("gone")));
        }
        assert_eq!(h[&0].len(), 2, "a short failure keeps the history");
        assert!(!record_rates(&mut h, &mut fails, Err("gone")));
        assert!(h.is_empty());
    }

    #[test]
    fn covered_secs_is_the_run_time_capped_by_the_history() {
        assert_eq!(covered_secs(1_000, 1_999, 300), 0);
        assert_eq!(covered_secs(1_000, 2_000, 300), 1);
        assert_eq!(covered_secs(0, 299_999, 300), 299);
        assert_eq!(covered_secs(0, 300_000, 300), 300);
        assert_eq!(covered_secs(0, 9_000_000, 300), 300);
        // a clock that went back counts as not started
        assert_eq!(covered_secs(5_000, 1_000, 300), 0);
    }

    #[test]
    fn gap_at_uses_the_start_time_and_the_history_cap() {
        let mut agg = Aggregator::new(Config::default());
        for s in 100..110 {
            agg.record(&read(0, s, 1_000));
        }
        let hist = [(500.0, 0.0); 10];
        let now = 109_500;
        // collection started 5 s ago: only 4 complete seconds are compared although 10 were
        // asked
        let g = gap_at(&agg, now - 5_000, 300, now, 0, 10, &hist, None).unwrap();
        assert_eq!(g.window_secs, 4);
        assert_eq!(g.read.file_bytes, 4_000);
        assert_eq!(g.read.physical_bytes, 2_000);
        // a history shorter than the window caps it too
        let g = gap_at(&agg, 0, 6, now, 0, 10, &hist, None).unwrap();
        assert_eq!(g.window_secs, 5);
        // not even a second of collection: nothing to say
        assert!(gap_at(&agg, now - 500, 300, now, 0, 10, &hist, None).is_none());
    }

    #[test]
    fn gap_at_prefers_the_disk_io_history_when_given() {
        let mut agg = Aggregator::new(Config::default());
        for s in 100..110 {
            agg.record(&read(0, s, 1_000));
        }
        let now = 109_500;
        let io = Mutex::new(PhysicalHistory::new(now - 5_000));
        io.lock()
            .unwrap()
            .record(0, now - 1_000, IoKind::Read, 777, true);
        let hist = [(500.0, 0.0); 10];
        let g = gap_at(&agg, 0, 300, now, 0, 5, &hist, Some(&io)).unwrap();
        assert_eq!(g.source, PhysicalSource::DiskIo);
        assert_eq!(g.read.physical_bytes, 777);
        // without the history the same call is PDH
        let g = gap_at(&agg, 0, 300, now, 0, 5, &hist, None).unwrap();
        assert_eq!(g.source, PhysicalSource::Pdh);
    }

    #[test]
    fn a_poisoned_disk_io_lock_falls_back_to_pdh() {
        let mut agg = Aggregator::new(Config::default());
        agg.record(&read(0, 100, 1_000));
        let io = Arc::new(Mutex::new(PhysicalHistory::new(0)));
        let io2 = Arc::clone(&io);
        let _ = std::thread::spawn(move || {
            let _g = io2.lock().unwrap();
            panic!("poison");
        })
        .join();
        let hist = [(1.0, 0.0); 5];
        let g = gap_at(&agg, 0, 300, 105_000, 0, 5, &hist, Some(&io)).unwrap();
        assert_eq!(g.source, PhysicalSource::Pdh);
    }
}
