//! Glue between the live collectors and `core::reconcile` (D67): how long the file-level events
//! have been collected, and the gap of one disk computed from the aggregator, the PDH history
//! and the optional Kernel-Disk history.

use diskwatch_core::reconcile::{disk_gap, DiskGap, PhysicalHistory};
use diskwatch_core::Aggregator;
use std::collections::{BTreeMap, VecDeque};
use std::sync::Mutex;

/// The aggregator config of `disks --reconcile`: it keeps exactly the collected window.
pub fn window_config(window_secs: u64) -> diskwatch_core::Config {
    diskwatch_core::Config {
        history_secs: window_secs,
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
    while q.len() > cap {
        q.pop_front();
    }
}

/// A thread that samples the PDH `PhysicalDisk` counters once a second into a `RateHistory`, for
/// the commands that have no GUI or MCP source of their own (`top --reconcile`).
#[cfg(windows)]
pub struct PdhRecorder {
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
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (h, s) = (Arc::clone(&hist), Arc::clone(&stop));
        let thread = std::thread::spawn(move || {
            let Ok(mut sampler) = diskwatch_pdh::Sampler::new() else {
                return;
            };
            while !s.load(Ordering::Relaxed) {
                if let Ok(rows) = sampler.sample() {
                    if let Ok(mut g) = h.lock() {
                        for r in &rows {
                            push_sample(
                                &mut g,
                                r.disk,
                                r.read_bytes_per_sec,
                                r.write_bytes_per_sec,
                                RATE_HISTORY_SECS,
                            );
                        }
                    }
                }
                for _ in 0..10 {
                    if s.load(Ordering::Relaxed) {
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
        });
        Self {
            hist,
            stop,
            thread: Some(thread),
        }
    }

    /// The disks seen so far.
    pub fn disks(&self) -> Vec<u32> {
        self.hist
            .lock()
            .map(|g| g.keys().copied().collect())
            .unwrap_or_default()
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

/// Seconds of file-level events the aggregator can answer for: the time since collection started,
/// never more than the history it keeps.
pub fn covered_secs(started_ms: u64, now_ms: u64, history_secs: u64) -> u64 {
    (now_ms.saturating_sub(started_ms) / 1000).min(history_secs)
}

/// The gap of `disk` at `now_ms`. `disk_io` is the Kernel-Disk history when the user opted in;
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
    fn window_config_keeps_exactly_the_window() {
        assert_eq!(window_config(7).history_secs, 7);
        assert_eq!(window_config(300).history_secs, 300);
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
        // collection started 4 s ago: only 4 s are compared although 10 were asked
        let g = gap_at(&agg, now - 4_000, 300, now, 0, 10, &hist, None).unwrap();
        assert_eq!(g.window_secs, 4);
        assert_eq!(g.read.file_bytes, 4_000);
        assert_eq!(g.read.physical_bytes, 2_000);
        // a history shorter than the window caps it too
        let g = gap_at(&agg, 0, 6, now, 0, 10, &hist, None).unwrap();
        assert_eq!(g.window_secs, 6);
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
