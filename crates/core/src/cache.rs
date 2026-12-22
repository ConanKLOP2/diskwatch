//! "Was this served from the OS cache?" evidence for watchdog alerts (D49).
//!
//! The ETW Kernel-File provider reports file-system level reads, which include reads answered
//! from the OS cache that never touch the disk. PDH reports what the physical disk really read.
//! If the disk read far fewer bytes than the process asked the file system for in the same
//! time, the reads cannot have mostly gone to the disk. That is a NECESSARY condition only: the
//! flag is extra information and never changes whether, or how severely, something is alerted.

use std::collections::{BTreeMap, VecDeque};

/// The disk's physical read bytes below this fraction of the series' file-level read bytes mean
/// the reads were mostly served from the cache.
pub const CACHE_SERVED_FRACTION: f64 = 0.5;
/// Once flagged `MostlyCache`, the flag goes back to `DiskBacked` only when the disk's read bytes
/// reach this fraction of the file-level read bytes (hysteresis: no flapping near the limit).
pub const DISK_BACKED_FRACTION: f64 = 0.7;

/// What the numbers say about where the reads were served from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CacheClass {
    /// The disk read too little to have served these reads.
    MostlyCache,
    /// The disk read at least half as much as the file-level reads (70 % to leave `MostlyCache`):
    /// the disk plausibly did them.
    DiskBacked,
}

impl CacheClass {
    /// Stable machine-readable name (MCP, IPC, alert log).
    pub fn as_str(self) -> &'static str {
        match self {
            CacheClass::MostlyCache => "mostly_cache",
            CacheClass::DiskBacked => "disk_backed",
        }
    }

    /// Inverse of `as_str`.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "mostly_cache" => Some(CacheClass::MostlyCache),
            "disk_backed" => Some(CacheClass::DiskBacked),
            _ => None,
        }
    }
}

/// The evidence behind a flag: numbers only (no names), over the same window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CacheEvidence {
    pub class: CacheClass,
    /// File-level read bytes of the alert's series (ETW).
    pub file_read_bytes: u64,
    /// Physical read bytes of the whole disk over the same window (PDH).
    pub disk_read_bytes: u64,
}

/// Classify one series. `None` when there is nothing to say (no file-level reads, or `disk` is
/// `None` because PDH data is missing). `prev` is the previous class of the same series.
pub fn classify(file_read: u64, disk: Option<u64>, prev: Option<CacheClass>) -> Option<CacheClass> {
    let d = disk? as f64;
    if file_read == 0 {
        return None;
    }
    let r = file_read as f64;
    // Below 50 % it is flagged; a series already flagged stays so until 70 % (hysteresis).
    let limit = if prev == Some(CacheClass::MostlyCache) {
        DISK_BACKED_FRACTION
    } else {
        CACHE_SERVED_FRACTION
    };
    Some(if d < limit * r {
        CacheClass::MostlyCache
    } else {
        CacheClass::DiskBacked
    })
}

/// Most disks and most samples per disk the history keeps (memory stays bounded).
const MAX_DISKS: usize = 64;
const MAX_SAMPLES: usize = 3600;
/// A sample covers at most this long (a stalled sampler must not invent traffic).
const MAX_INTERVAL_MS: u64 = 2000;
/// The newest sample may be at most this old for an answer to be given.
const STALE_MS: u64 = 5000;
/// The samples must cover at least this fraction of the asked window.
const MIN_COVERAGE: f64 = 0.9;

/// Rolling record of the physical read bytes per disk (from PDH rates), so the watchdog can ask
/// "how much did the disk read in the last N seconds". Pure: the clock is passed in. A window
/// that is not (nearly) fully covered answers `None`, never a guess.
#[derive(Debug, Default, Clone)]
pub struct DiskReadHistory {
    /// disk -> (sample time ms, bytes the sample stands for, ms it covers), oldest first.
    disks: BTreeMap<u32, VecDeque<(u64, u64, u64)>>,
}

impl DiskReadHistory {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record one PDH sample: `read_bps` bytes per second at `now_ms`.
    pub fn record(&mut self, disk: u32, now_ms: u64, read_bps: f64) {
        if !self.disks.contains_key(&disk) && self.disks.len() >= MAX_DISKS {
            return;
        }
        let q = self.disks.entry(disk).or_default();
        let covers = match q.back() {
            Some(&(last, _, _)) if now_ms > last => (now_ms - last).min(MAX_INTERVAL_MS),
            Some(_) => return,
            None => 1000,
        };
        let rate = if read_bps.is_finite() {
            read_bps.max(0.0)
        } else {
            0.0
        };
        // Non-negative and finite: the cast saturates.
        let bytes = (rate * covers as f64 / 1000.0) as u64;
        q.push_back((now_ms, bytes, covers));
        while q.len() > MAX_SAMPLES {
            q.pop_front();
        }
    }

    /// Forget everything (the sampler was re-created: old numbers may be stale).
    pub fn clear(&mut self) {
        self.disks.clear();
    }

    /// Physical read bytes of `disk` in the last `secs` seconds ending at `now_ms`; `None` when
    /// the disk is unknown, the newest sample is stale or the window is not covered.
    pub fn bytes_in(&self, disk: u32, now_ms: u64, secs: u64) -> Option<u64> {
        let q = self.disks.get(&disk)?;
        let &(last, _, _) = q.back()?;
        if now_ms.saturating_sub(last) > STALE_MS || secs == 0 {
            return None;
        }
        let from = now_ms.saturating_sub(secs.saturating_mul(1000));
        let (mut bytes, mut covered) = (0u64, 0u64);
        for &(t, b, c) in q.iter().rev() {
            if t <= from {
                break;
            }
            bytes = bytes.saturating_add(b);
            covered = covered.saturating_add(c);
        }
        let want = secs.saturating_mul(1000) as f64;
        (covered as f64 >= MIN_COVERAGE * want).then_some(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIB: u64 = 1024 * 1024;
    const GIB: u64 = 1024 * MIB;

    #[test]
    fn far_less_disk_than_file_reads_is_mostly_cache() {
        assert_eq!(
            classify(GIB, Some(100 * MIB), None),
            Some(CacheClass::MostlyCache)
        );
    }

    #[test]
    fn disk_at_least_as_big_is_disk_backed() {
        assert_eq!(classify(GIB, Some(GIB), None), Some(CacheClass::DiskBacked));
        assert_eq!(
            classify(GIB, Some(2 * GIB), None),
            Some(CacheClass::DiskBacked)
        );
    }

    #[test]
    fn unknown_disk_or_no_reads_say_nothing() {
        assert_eq!(classify(GIB, None, None), None);
        assert_eq!(classify(0, Some(GIB), None), None);
    }

    #[test]
    fn boundary_is_half_and_hysteresis_is_seventy_percent() {
        let r = 1000;
        // Exactly half is not below half.
        assert_eq!(classify(r, Some(500), None), Some(CacheClass::DiskBacked));
        assert_eq!(classify(r, Some(499), None), Some(CacheClass::MostlyCache));
        // Once MostlyCache, it needs 70 % to go back.
        let m = Some(CacheClass::MostlyCache);
        assert_eq!(classify(r, Some(600), m), Some(CacheClass::MostlyCache));
        assert_eq!(classify(r, Some(699), m), Some(CacheClass::MostlyCache));
        assert_eq!(classify(r, Some(700), m), Some(CacheClass::DiskBacked));
        // A DiskBacked series between 50 and 70 % stays DiskBacked.
        let d = Some(CacheClass::DiskBacked);
        assert_eq!(classify(r, Some(600), d), Some(CacheClass::DiskBacked));
        assert_eq!(classify(r, Some(499), d), Some(CacheClass::MostlyCache));
    }

    #[test]
    fn history_sums_a_covered_window() {
        let mut h = DiskReadHistory::new();
        for s in 0..120u64 {
            h.record(0, 1_000_000 + s * 1000, MIB as f64);
        }
        let now = 1_000_000 + 119_000;
        assert_eq!(h.bytes_in(0, now, 60), Some(60 * MIB));
        assert_eq!(h.bytes_in(0, now, 120), Some(120 * MIB));
        // Not covered: asked for more than was recorded.
        assert_eq!(h.bytes_in(0, now, 300), None);
        // Unknown disk.
        assert_eq!(h.bytes_in(1, now, 60), None);
    }

    #[test]
    fn stale_history_and_bad_rates_are_safe() {
        let mut h = DiskReadHistory::new();
        for s in 0..70u64 {
            h.record(0, s * 1000, f64::NAN);
            h.record(0, s * 1000 + 500, -5.0);
        }
        assert_eq!(h.bytes_in(0, 69_000, 60), Some(0));
        // The newest sample is older than the staleness limit.
        assert_eq!(h.bytes_in(0, 69_000 + 6000, 60), None);
        h.clear();
        assert_eq!(h.bytes_in(0, 69_000, 60), None);
    }

    #[test]
    fn history_is_bounded() {
        let mut h = DiskReadHistory::new();
        for s in 0..(MAX_SAMPLES as u64 + 50) {
            h.record(0, s * 1000, 1.0);
        }
        assert!(h.disks[&0].len() <= MAX_SAMPLES);
        for d in 0..(MAX_DISKS as u32 + 10) {
            h.record(d, 1, 1.0);
        }
        assert!(h.disks.len() <= MAX_DISKS);
    }

    #[test]
    fn class_names_round_trip() {
        for (class, name) in [
            (CacheClass::MostlyCache, "mostly_cache"),
            (CacheClass::DiskBacked, "disk_backed"),
        ] {
            assert_eq!(class.as_str(), name);
            assert_eq!(CacheClass::parse(name), Some(class));
        }
        assert_eq!(CacheClass::parse("Mostly_Cache"), None);
        assert_eq!(CacheClass::parse(""), None);
    }

    #[test]
    fn a_second_sample_of_the_same_instant_takes_no_room() {
        let mut h = DiskReadHistory::new();
        h.record(0, 1000, 100.0);
        h.record(0, 1000, 900.0);
        h.record(0, 999, 900.0);
        assert_eq!(h.disks[&0].len(), 1);
        assert_eq!(h.bytes_in(0, 1000, 1), Some(100));
    }

    #[test]
    fn an_infinite_rate_counts_as_nothing() {
        let mut h = DiskReadHistory::new();
        h.record(0, 1000, f64::INFINITY);
        assert_eq!(h.bytes_in(0, 1000, 1), Some(0));
    }

    #[test]
    fn exactly_the_most_samples_are_kept() {
        let mut h = DiskReadHistory::new();
        for s in 1..=MAX_SAMPLES as u64 {
            h.record(0, s * 1000, 1.0);
        }
        assert_eq!(h.disks[&0].len(), MAX_SAMPLES);
        h.record(0, (MAX_SAMPLES as u64 + 1) * 1000, 1.0);
        assert_eq!(h.disks[&0].len(), MAX_SAMPLES);
        assert_eq!(h.disks[&0][0].0, 2000, "the oldest went");
    }

    #[test]
    fn a_sample_exactly_at_the_staleness_limit_still_answers() {
        // The 60 s window ends 5 s after the newest sample, so 55 s of it are covered.
        let mut full = DiskReadHistory::new();
        for s in 1..=100u64 {
            full.record(0, s * 1000, 1.0);
        }
        assert_eq!(full.bytes_in(0, 100_000 + STALE_MS, 60), Some(55));
        assert_eq!(full.bytes_in(0, 100_000 + STALE_MS + 1, 60), None);
    }
}
