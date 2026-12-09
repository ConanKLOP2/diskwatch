//! Physical versus file-system I/O reconciliation (D67).
//!
//! The ETW Kernel-File provider reports I/O at the FILE SYSTEM level: it includes reads answered
//! from the OS cache and does not include metadata, paging or journal traffic the system does on
//! its own. What the DISK really did is measured either by the optional disk (DiskIo)
//! events (`PhysicalHistory`, administrator only, opt-in) or, without them, by the PDH
//! `PhysicalDisk` byte rates. This module puts the two side by side over the same window and
//! says which source the physical number came from, so a front end never claims more than it
//! knows. Everything here is pure: no clock, no disk, no Windows.
//!
//! Sign convention: `gap = physical - file`. Negative: fewer bytes reached the disk than the file
//! system was asked for (the cache answered, or the numbers do not cover the same instants).
//! Positive: the disk did more than any file event explains (metadata, paging, other callers).

use crate::aggregate::Aggregator;
use crate::model::IoKind;
use std::collections::{BTreeMap, VecDeque};

/// Where the physical byte count came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PhysicalSource {
    /// Measured: the kernel disk events (opt-in).
    DiskIo,
    /// Sampled: PDH `PhysicalDisk` read and write bytes per second, one sample a second.
    Pdh,
}

impl PhysicalSource {
    /// Stable machine-readable name (MCP, IPC).
    pub fn as_str(self) -> &'static str {
        match self {
            PhysicalSource::DiskIo => "diskio",
            PhysicalSource::Pdh => "pdh",
        }
    }

    /// Inverse of `as_str`.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "diskio" => Some(PhysicalSource::DiskIo),
            "pdh" => Some(PhysicalSource::Pdh),
            _ => None,
        }
    }
}

/// File-level bytes against physical bytes for one direction (or both added up).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Gap {
    /// Bytes the file system was asked to move (ETW Kernel-File).
    pub file_bytes: u64,
    /// Bytes the disk moved.
    pub physical_bytes: u64,
    /// `physical - file`, saturated to the `i64` range.
    pub gap_bytes: i64,
    /// `gap` as a percentage of the file-level bytes; `None` when there are none (a percentage
    /// of zero says nothing).
    pub gap_percent: Option<f64>,
    /// Physical bytes no file event accounts for (`physical - file`, never below zero): the
    /// "System / not attributable" bucket.
    pub unattributed_bytes: u64,
}

impl Gap {
    pub fn new(file_bytes: u64, physical_bytes: u64) -> Gap {
        let diff = i128::from(physical_bytes) - i128::from(file_bytes);
        // The clamp makes the conversion infallible.
        let gap_bytes =
            i64::try_from(diff.clamp(i128::from(i64::MIN), i128::from(i64::MAX))).unwrap_or(0);
        let gap_percent = if file_bytes == 0 {
            None
        } else {
            // Precision loss above 2^53 is irrelevant for a display percentage.
            Some(diff as f64 / file_bytes as f64 * 100.0)
        };
        Gap {
            file_bytes,
            physical_bytes,
            gap_bytes,
            gap_percent,
            unattributed_bytes: physical_bytes.saturating_sub(file_bytes),
        }
    }
}

/// The reconciliation of one disk over one window.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DiskGap {
    /// Seconds the numbers cover: the asked window, cut to what both sides really measured.
    pub window_secs: u64,
    pub source: PhysicalSource,
    pub read: Gap,
    pub write: Gap,
    /// Physical bytes whose disk event carried no file object (metadata, paging, flushes).
    /// Measured, so only present with `PhysicalSource::DiskIo`.
    pub no_file_bytes: Option<u64>,
}

impl DiskGap {
    /// Reads and writes added up. The not attributable bucket is the sum of the two directions'
    /// own buckets: cache-served reads must not hide writes no file event explains.
    pub fn total(&self) -> Gap {
        let mut g = Gap::new(
            self.read.file_bytes.saturating_add(self.write.file_bytes),
            self.read
                .physical_bytes
                .saturating_add(self.write.physical_bytes),
        );
        g.unattributed_bytes = self
            .read
            .unattributed_bytes
            .saturating_add(self.write.unattributed_bytes);
        g
    }
}

/// Physical bytes of a window from the disk events.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PhysWindow {
    pub read: u64,
    pub write: u64,
    /// Bytes of events without a file object.
    pub no_file: u64,
    /// Seconds of the asked window the recording really covers.
    pub covered_secs: u64,
}

/// Most disks and one-second buckets per disk `PhysicalHistory` keeps (memory stays bounded).
const MAX_DISKS: usize = 64;
const MAX_BUCKETS: u64 = 3700;

#[derive(Debug, Clone, Copy)]
struct Bucket {
    sec: u64,
    read: u64,
    write: u64,
    no_file: u64,
}

/// Rolling per-second record of the bytes the disk events reported, per disk.
///
/// An idle second produces no event, so a missing bucket means zero bytes, but only while the
/// provider is known to work: until the first event of ANY disk arrived the history answers
/// `None` (a provider that never delivered must not make the disk look idle).
#[derive(Debug, Clone)]
pub struct PhysicalHistory {
    started_ms: u64,
    seen_any: bool,
    disks: BTreeMap<u32, VecDeque<Bucket>>,
}

impl PhysicalHistory {
    /// `started_ms`: when the provider was enabled.
    pub fn new(started_ms: u64) -> Self {
        Self {
            started_ms,
            seen_any: false,
            disks: BTreeMap::new(),
        }
    }

    /// Count one disk transfer. `has_file` is false for an event without a file object.
    pub fn record(&mut self, disk: u32, ts_ms: u64, kind: IoKind, bytes: u64, has_file: bool) {
        if !self.disks.contains_key(&disk) && self.disks.len() >= MAX_DISKS {
            return;
        }
        self.seen_any = true;
        let sec = ts_ms / 1000;
        let ring = self.disks.entry(disk).or_default();
        // Events arrive in time order; a late one lands in its own (older) bucket if it is kept.
        let idx = match ring.iter().rposition(|b| b.sec <= sec) {
            Some(i) if ring[i].sec == sec => i,
            Some(i) => {
                ring.insert(
                    i + 1,
                    Bucket {
                        sec,
                        read: 0,
                        write: 0,
                        no_file: 0,
                    },
                );
                i + 1
            }
            None => {
                ring.push_front(Bucket {
                    sec,
                    read: 0,
                    write: 0,
                    no_file: 0,
                });
                0
            }
        };
        let b = &mut ring[idx];
        match kind {
            IoKind::Read => b.read = b.read.saturating_add(bytes),
            IoKind::Write => b.write = b.write.saturating_add(bytes),
        }
        if !has_file {
            b.no_file = b.no_file.saturating_add(bytes);
        }
        let newest = ring.back().map_or(sec, |b| b.sec);
        while ring
            .front()
            .is_some_and(|b| b.sec.saturating_add(MAX_BUCKETS) <= newest)
        {
            ring.pop_front();
        }
    }

    /// The bytes of `disk` in the last `secs` seconds ending at `now_ms` (the seconds
    /// `now-secs+1 ..= now`, like `Aggregator::disk_totals`). `None` when the provider has not
    /// delivered anything yet, the window is empty or recording has not run for a whole second.
    /// A window longer than the recording is cut to it (`covered_secs`).
    pub fn window(&self, disk: u32, now_ms: u64, secs: u64) -> Option<PhysWindow> {
        if !self.seen_any || secs == 0 {
            return None;
        }
        let running = now_ms.saturating_sub(self.started_ms) / 1000;
        let covered = secs.min(running);
        if covered == 0 {
            return None;
        }
        let now = now_ms / 1000;
        let from = now.saturating_sub(covered - 1);
        let mut w = PhysWindow {
            read: 0,
            write: 0,
            no_file: 0,
            covered_secs: covered,
        };
        if let Some(ring) = self.disks.get(&disk) {
            for b in ring.iter().rev().take_while(|b| b.sec >= from) {
                if b.sec <= now {
                    w.read = w.read.saturating_add(b.read);
                    w.write = w.write.saturating_add(b.write);
                    w.no_file = w.no_file.saturating_add(b.no_file);
                }
            }
        }
        Some(w)
    }
}

/// Bytes a PDH rate history stands for: the last `secs` one-second samples (`(read, write)` bytes
/// per second, oldest first), each counted as one second of traffic. A sample that is not a
/// finite non-negative number counts as zero.
pub fn pdh_bytes(history: &[(f64, f64)], secs: u64) -> (u64, u64) {
    let take = usize::try_from(secs)
        .unwrap_or(usize::MAX)
        .min(history.len());
    let (mut read, mut write) = (0u64, 0u64);
    for &(r, w) in &history[history.len() - take..] {
        read = read.saturating_add(to_bytes(r));
        write = write.saturating_add(to_bytes(w));
    }
    (read, write)
}

fn to_bytes(rate: f64) -> u64 {
    if rate.is_finite() && rate > 0.0 {
        // Non-negative and finite: the cast saturates.
        rate as u64
    } else {
        0
    }
}

/// How long the disk trace must have delivered nothing before it can be called silent (D111).
pub const SILENT_AFTER_MS: u64 = 15_000;
/// Traffic this close to the last event (or the start) or to now says nothing: events reach the
/// consumer a second or two after the transfer, and the counters are sampled once a second.
pub const SILENT_LAG_MS: u64 = 3_000;
/// Bytes the counters must have seen, without one event, to call the disk trace silent.
pub const SILENT_MIN_BYTES: u64 = 4 * 1024 * 1024;
/// Most traffic samples kept: five minutes of one a second.
const TRAFFIC_CAP: usize = 300;

/// Whether disk events are missing: none since `quiet_since_ms` (the last event, or the start of
/// the trace) for `SILENT_AFTER_MS`, while the performance counters saw at least
/// `SILENT_MIN_BYTES` in between. `traffic` holds `(time_ms, bytes of that second)`. An idle
/// disk, a trace that just started and a delivery that works are all `false`.
pub fn disk_events_missing(
    now_ms: u64,
    quiet_since_ms: u64,
    traffic: impl IntoIterator<Item = (u64, u64)>,
) -> bool {
    if now_ms.saturating_sub(quiet_since_ms) < SILENT_AFTER_MS {
        return false;
    }
    let from = quiet_since_ms.saturating_add(SILENT_LAG_MS);
    let to = now_ms.saturating_sub(SILENT_LAG_MS);
    traffic
        .into_iter()
        .filter(|(at, _)| (from..=to).contains(at))
        .fold(0u64, |sum, (_, bytes)| sum.saturating_add(bytes))
        >= SILENT_MIN_BYTES
}

/// The recent physical traffic of all disks together, from the performance counters, one entry a
/// sample.
#[derive(Debug, Clone, Default)]
pub struct DiskTraffic {
    samples: VecDeque<(u64, u64)>,
    /// The `quiet_since_ms` that was already found silent.
    silent_since: Option<u64>,
}

impl DiskTraffic {
    /// Add one sample: the `(read, write)` bytes per second of each disk, taken at `at_ms`.
    pub fn push(&mut self, at_ms: u64, rates: impl IntoIterator<Item = (f64, f64)>) {
        let bytes = rates.into_iter().fold(0u64, |sum, (r, w)| {
            sum.saturating_add(to_bytes(r)).saturating_add(to_bytes(w))
        });
        if self.samples.len() >= TRAFFIC_CAP {
            self.samples.pop_front();
        }
        self.samples.push_back((at_ms, bytes));
    }

    /// `disk_events_missing` over the samples kept. Once true it stays true until an event
    /// arrives (a new `quiet_since_ms`): a disk that calmed down must not take the warning away
    /// when the busy samples leave the log.
    pub fn events_missing(&mut self, now_ms: u64, quiet_since_ms: u64) -> bool {
        if self.silent_since == Some(quiet_since_ms) {
            return true;
        }
        let missing = disk_events_missing(now_ms, quiet_since_ms, self.samples.iter().copied());
        if missing {
            self.silent_since = Some(quiet_since_ms);
        }
        missing
    }
}

/// The last millisecond of the last whole second before `now_ms` (0 inside the first second).
fn last_complete_second_end(now_ms: u64) -> u64 {
    (now_ms / 1000).saturating_mul(1000).saturating_sub(1)
}

/// Reconcile one disk. `file_covered_secs` is how long the file-level events have been collected
/// (and kept). `file_in(end_ms, secs)` returns the file-level `(read, write)` bytes of the `secs`
/// seconds ending with the second of `end_ms`. The window is the asked one cut to what every side
/// covers; `None` when nothing is known: no window, no physical source, or no bytes on either
/// side.
///
/// With `DiskIo` both sides are events, so both end at `now_ms` and include the running second.
/// A PDH sample stands for a whole second, so against PDH the file side takes the `secs` COMPLETE
/// seconds before the running one (else it would miss up to a second of bytes and show a false
/// surplus on the disk); the running second therefore does not count as covered.
pub fn reconcile(
    disk: u32,
    now_ms: u64,
    window_secs: u64,
    file_covered_secs: u64,
    pdh_history: &[(f64, f64)],
    disk_io: Option<&PhysicalHistory>,
    file_in: impl FnOnce(u64, u64) -> (u64, u64),
) -> Option<DiskGap> {
    let cap = window_secs.min(file_covered_secs);
    if cap == 0 {
        return None;
    }
    let (end_ms, secs, source, phys, no_file) =
        match disk_io.and_then(|h| h.window(disk, now_ms, cap)) {
            Some(w) => (
                now_ms,
                w.covered_secs,
                PhysicalSource::DiskIo,
                (w.read, w.write),
                Some(w.no_file),
            ),
            None => {
                let secs = cap
                    .min(file_covered_secs.saturating_sub(1))
                    .min(u64::try_from(pdh_history.len()).unwrap_or(u64::MAX));
                if secs == 0 {
                    return None;
                }
                (
                    last_complete_second_end(now_ms),
                    secs,
                    PhysicalSource::Pdh,
                    pdh_bytes(pdh_history, secs),
                    None,
                )
            }
        };
    let (file_read, file_write) = file_in(end_ms, secs);
    let gap = DiskGap {
        window_secs: secs,
        source,
        read: Gap::new(file_read, phys.0),
        write: Gap::new(file_write, phys.1),
        no_file_bytes: no_file,
    };
    let t = gap.total();
    (t.file_bytes != 0 || t.physical_bytes != 0).then_some(gap)
}

/// `reconcile` with the file-level bytes taken from the aggregator.
pub fn disk_gap(
    agg: &Aggregator,
    disk: u32,
    now_ms: u64,
    window_secs: u64,
    file_covered_secs: u64,
    pdh_history: &[(f64, f64)],
    disk_io: Option<&PhysicalHistory>,
) -> Option<DiskGap> {
    reconcile(
        disk,
        now_ms,
        window_secs,
        file_covered_secs,
        pdh_history,
        disk_io,
        |end_ms, secs| {
            let c = agg.disk_totals(disk, end_ms, secs).counters;
            (c.read_bytes, c.write_bytes)
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aggregate::Config;
    use crate::model::IoEvent;
    use std::sync::Arc;

    /// Samples of `bytes` once a second from `from_s` to `to_s` seconds.
    fn busy(from_s: u64, to_s: u64, bytes: u64) -> Vec<(u64, u64)> {
        (from_s..=to_s).map(|s| (s * 1000, bytes)).collect()
    }

    #[test]
    fn a_busy_disk_without_events_is_silent_only_after_the_quiet_time() {
        let t = busy(0, 100, 1 << 20);
        let since = 10_000;
        let at = since + SILENT_AFTER_MS;
        assert!(!disk_events_missing(at - 1, since, t.clone()));
        assert!(disk_events_missing(at, since, t.clone()));
        // an event now: quiet starts again
        assert!(!disk_events_missing(at, at - 500, t.clone()));
        // a clock that reads earlier than the last event
        assert!(!disk_events_missing(5_000, since, t));
    }

    #[test]
    fn an_idle_disk_is_never_silent() {
        assert!(!disk_events_missing(1_000_000, 0, Vec::new()));
        assert!(!disk_events_missing(1_000_000, 0, busy(0, 1000, 0)));
        // a trickle below the threshold, however long the quiet
        let trickle = vec![(500_000, SILENT_MIN_BYTES - 1)];
        assert!(!disk_events_missing(1_000_000, 0, trickle));
        let enough = vec![(500_000, SILENT_MIN_BYTES - 1), (501_000, 1)];
        assert!(disk_events_missing(1_000_000, 0, enough));
    }

    #[test]
    fn traffic_right_after_the_last_event_or_just_now_does_not_count() {
        let (since, now) = (100_000, 200_000);
        let one = |at| vec![(at, SILENT_MIN_BYTES)];
        // before the last event, or within the lag after it: its own events explain it
        for at in [0, since, since + SILENT_LAG_MS - 1] {
            assert!(!disk_events_missing(now, since, one(at)), "{at}");
        }
        // so recent that its events may still be on the way
        assert!(!disk_events_missing(
            now,
            since,
            one(now - SILENT_LAG_MS + 1)
        ));
        for at in [since + SILENT_LAG_MS, now - SILENT_LAG_MS] {
            assert!(disk_events_missing(now, since, one(at)), "{at}");
        }
    }

    #[test]
    fn the_traffic_log_sums_all_disks_ignores_nonsense_and_stays_bounded() {
        let mut t = DiskTraffic::default();
        let half = (SILENT_MIN_BYTES / 4) as f64;
        t.push(20_000, [(half, half), (half, half), (f64::NAN, -1.0)]);
        assert!(t.clone().events_missing(30_000, 0));
        for s in 0..TRAFFIC_CAP as u64 {
            t.push(21_000 + s, [(0.0, 0.0)]);
        }
        assert_eq!(t.samples.len(), TRAFFIC_CAP);
        assert!(!t.events_missing(30_000, 0), "the old sample left the log");
    }

    #[test]
    fn a_silence_once_found_is_kept_until_an_event_arrives() {
        let mut t = DiskTraffic::default();
        t.push(20_000, [(SILENT_MIN_BYTES as f64, 0.0)]);
        assert!(t.events_missing(30_000, 0));
        // the disk calms down and the busy sample leaves the log
        for s in 0..TRAFFIC_CAP as u64 {
            t.push(31_000 + s * 1000, [(0.0, 0.0)]);
        }
        assert!(t.events_missing(1_000_000, 0), "still nothing arrived");
        // an event (or a new trace): judged afresh
        assert!(!t.events_missing(1_000_000, 900_000));
    }

    const T0: u64 = 1_000_000_000; // an arbitrary start (ms)

    fn ev(disk: u32, sec: u64, kind: IoKind, bytes: u64) -> IoEvent {
        IoEvent {
            ts_ms: sec * 1000,
            disk,
            pid: 1,
            process: Arc::from("p.exe"),
            file: Some(Arc::from("C:\\f")),
            kind,
            bytes,
            latency_us: None,
            volume: None,
        }
    }

    #[test]
    fn gap_negative_when_the_cache_answered() {
        let g = Gap::new(1000, 250);
        assert_eq!(g.gap_bytes, -750);
        assert_eq!(g.gap_percent, Some(-75.0));
        assert_eq!(g.unattributed_bytes, 0);
        assert_eq!((g.file_bytes, g.physical_bytes), (1000, 250));
    }

    #[test]
    fn gap_positive_is_the_not_attributable_bucket() {
        let g = Gap::new(200, 500);
        assert_eq!(g.gap_bytes, 300);
        assert_eq!(g.gap_percent, Some(150.0));
        assert_eq!(g.unattributed_bytes, 300);
    }

    #[test]
    fn gap_with_no_file_bytes_has_no_percentage() {
        let g = Gap::new(0, 500);
        assert_eq!(g.gap_percent, None);
        assert_eq!((g.gap_bytes, g.unattributed_bytes), (500, 500));
        let z = Gap::new(0, 0);
        assert_eq!(
            (z.gap_bytes, z.gap_percent, z.unattributed_bytes),
            (0, None, 0)
        );
        let eq = Gap::new(7, 7);
        assert_eq!((eq.gap_bytes, eq.gap_percent), (0, Some(0.0)));
    }

    #[test]
    fn gap_saturates_instead_of_wrapping() {
        let g = Gap::new(0, u64::MAX);
        assert_eq!(g.gap_bytes, i64::MAX);
        assert_eq!(g.unattributed_bytes, u64::MAX);
        let n = Gap::new(u64::MAX, 0);
        assert_eq!(n.gap_bytes, i64::MIN);
        assert_eq!(n.unattributed_bytes, 0);
        assert!(n.gap_percent.unwrap() < -99.0);
    }

    #[test]
    fn total_adds_both_directions_with_saturation() {
        let d = DiskGap {
            window_secs: 5,
            source: PhysicalSource::Pdh,
            read: Gap::new(100, 10),
            write: Gap::new(50, 200),
            no_file_bytes: None,
        };
        let t = d.total();
        assert_eq!((t.file_bytes, t.physical_bytes), (150, 210));
        assert_eq!(t.gap_bytes, 60);
        // the reads' surplus of file bytes does not cancel the writes' unexplained bytes
        assert_eq!(t.unattributed_bytes, 150);
        let big = DiskGap {
            read: Gap::new(u64::MAX, u64::MAX),
            write: Gap::new(5, 5),
            ..d
        };
        let t = big.total();
        assert_eq!((t.file_bytes, t.physical_bytes), (u64::MAX, u64::MAX));
        let huge = DiskGap {
            read: Gap::new(0, u64::MAX),
            write: Gap::new(0, u64::MAX),
            ..d
        };
        assert_eq!(huge.total().unattributed_bytes, u64::MAX);
    }

    #[test]
    fn source_names_round_trip() {
        for s in [PhysicalSource::DiskIo, PhysicalSource::Pdh] {
            assert_eq!(PhysicalSource::parse(s.as_str()), Some(s));
        }
        assert_eq!(PhysicalSource::DiskIo.as_str(), "diskio");
        assert_eq!(PhysicalSource::Pdh.as_str(), "pdh");
        assert_eq!(PhysicalSource::parse("x"), None);
    }

    #[test]
    fn pdh_bytes_sums_the_newest_samples_only() {
        let h = [(1.0, 10.0), (2.0, 20.0), (4.0, 40.0)];
        assert_eq!(pdh_bytes(&h, 2), (6, 60));
        assert_eq!(pdh_bytes(&h, 3), (7, 70));
        // a longer window than the history takes what exists
        assert_eq!(pdh_bytes(&h, 99), (7, 70));
        assert_eq!(pdh_bytes(&h, 0), (0, 0));
        assert_eq!(pdh_bytes(&[], 5), (0, 0));
        assert_eq!(pdh_bytes(&h, u64::MAX), (7, 70));
    }

    #[test]
    fn pdh_bytes_ignores_garbage_rates_and_saturates() {
        let h = [
            (f64::NAN, -5.0),
            (f64::INFINITY, f64::NEG_INFINITY),
            (0.0, 0.0),
            (1.9, 2.9),
        ];
        // truncated towards zero, garbage counted as nothing
        assert_eq!(pdh_bytes(&h, 4), (1, 2));
        let big = [(1e30, 1e30), (1e30, 5.0)];
        assert_eq!(pdh_bytes(&big, 2), (u64::MAX, u64::MAX));
    }

    fn rec(h: &mut PhysicalHistory, disk: u32, sec: u64, kind: IoKind, bytes: u64, file: bool) {
        h.record(disk, sec * 1000 + 500, kind, bytes, file);
    }

    #[test]
    fn physical_history_is_silent_until_the_provider_delivered() {
        let h = PhysicalHistory::new(T0);
        assert_eq!(h.window(0, T0 + 10_000, 5), None);
        let mut h = PhysicalHistory::new(T0);
        // an event of disk 1 proves the provider works: disk 0 is then really idle
        h.record(1, T0 + 1000, IoKind::Read, 5, true);
        let w = h.window(0, T0 + 10_000, 5).unwrap();
        assert_eq!((w.read, w.write, w.no_file, w.covered_secs), (0, 0, 0, 5));
    }

    #[test]
    fn physical_history_window_edges_are_exact() {
        let base = T0 / 1000;
        let mut h = PhysicalHistory::new(T0);
        for s in 0..10u64 {
            rec(&mut h, 0, base + s, IoKind::Read, 1 << s, true);
        }
        let now = (base + 9) * 1000 + 999;
        // last 3 seconds: s = 7, 8, 9
        let w = h.window(0, now, 3).unwrap();
        assert_eq!(w.read, (1 << 7) + (1 << 8) + (1 << 9));
        // 9.999 s of recording: nine whole seconds are covered, the window is cut to them
        let w = h.window(0, now, 10).unwrap();
        assert_eq!((w.read, w.covered_secs), ((1 << 10) - 2, 9));
        // a much longer window is cut the same way
        let w = h.window(0, now, 600).unwrap();
        assert_eq!((w.read, w.covered_secs), ((1 << 10) - 2, 9));
        // ten whole seconds of recording
        let w = h.window(0, (base + 10) * 1000, 10).unwrap();
        assert_eq!((w.read, w.covered_secs), ((1 << 10) - 2, 10));
        // events after `now` are not part of an older window
        let w = h.window(0, (base + 5) * 1000, 3).unwrap();
        assert_eq!(w.read, (1 << 3) + (1 << 4) + (1 << 5));
        // zero seconds and not even one second of recording
        assert_eq!(h.window(0, now, 0), None);
        assert_eq!(h.window(0, T0 + 999, 5), None);
        assert!(h.window(0, T0 + 1000, 5).is_some());
    }

    #[test]
    fn physical_history_splits_reads_writes_and_unfiled() {
        let base = T0 / 1000;
        let mut h = PhysicalHistory::new(T0);
        rec(&mut h, 2, base + 1, IoKind::Read, 100, true);
        rec(&mut h, 2, base + 1, IoKind::Write, 40, false);
        rec(&mut h, 2, base + 1, IoKind::Read, 7, false);
        rec(&mut h, 3, base + 1, IoKind::Read, 9_999, true);
        let w = h.window(2, (base + 2) * 1000, 2).unwrap();
        assert_eq!((w.read, w.write, w.no_file), (107, 40, 47));
    }

    #[test]
    fn physical_history_keeps_late_events_in_their_own_second() {
        let base = T0 / 1000;
        let mut h = PhysicalHistory::new(T0);
        rec(&mut h, 0, base + 5, IoKind::Read, 5, true);
        rec(&mut h, 0, base + 2, IoKind::Read, 2, true);
        rec(&mut h, 0, base + 5, IoKind::Read, 50, true);
        rec(&mut h, 0, base + 3, IoKind::Read, 3, true);
        // one bucket per second, kept in time order
        let secs: Vec<u64> = h.disks[&0].iter().map(|b| b.sec - base).collect();
        assert_eq!(secs, vec![2, 3, 5]);
        let now = (base + 6) * 1000;
        assert_eq!(h.window(0, now, 2).unwrap().read, 55); // seconds 5 and 6
        assert_eq!(h.window(0, now, 4).unwrap().read, 58); // 3..=6
        assert_eq!(h.window(0, now, 5).unwrap().read, 60); // 2..=6
    }

    #[test]
    fn physical_history_saturates_and_is_bounded() {
        let base = T0 / 1000;
        let mut h = PhysicalHistory::new(T0);
        rec(&mut h, 0, base + 1, IoKind::Read, u64::MAX, true);
        rec(&mut h, 0, base + 1, IoKind::Read, 10, true);
        assert_eq!(h.window(0, (base + 2) * 1000, 2).unwrap().read, u64::MAX);
        let mut h = PhysicalHistory::new(0);
        for s in 0..(MAX_BUCKETS + 50) {
            h.record(0, s * 1000, IoKind::Read, 1, true);
        }
        assert_eq!(h.disks[&0].len() as u64, MAX_BUCKETS);
        for d in 0..(MAX_DISKS as u32 + 10) {
            h.record(d, 1, IoKind::Read, 1, true);
        }
        assert_eq!(h.disks.len(), MAX_DISKS);
    }

    #[test]
    fn reconcile_uses_pdh_and_cuts_the_window_to_what_is_known() {
        let hist = [(100.0, 10.0); 4];
        let seen = std::cell::Cell::new((0, 0));
        let g = reconcile(0, T0 + 437, 10, 100, &hist, None, |end, s| {
            seen.set((end, s));
            (30, 5)
        })
        .unwrap();
        // 4 PDH samples exist: the window is 4 s and the file side is asked for the 4 complete
        // seconds before the running one
        assert_eq!(seen.get(), (T0 - 1, 4));
        assert_eq!(g.window_secs, 4);
        assert_eq!(g.source, PhysicalSource::Pdh);
        assert_eq!((g.read.file_bytes, g.read.physical_bytes), (30, 400));
        assert_eq!((g.write.file_bytes, g.write.physical_bytes), (5, 40));
        assert_eq!(g.no_file_bytes, None);
        // file-level coverage shorter than the PDH history cuts it too: of 3 covered seconds
        // one is the running one
        let g = reconcile(0, T0 + 999, 10, 3, &hist, None, |end, s| {
            seen.set((end, s));
            (1, 1)
        })
        .unwrap();
        assert_eq!(
            (seen.get(), g.window_secs, g.read.physical_bytes),
            ((T0 - 1, 2), 2, 200)
        );
        // a shorter asked window wins over both
        let g = reconcile(0, T0, 1, 100, &hist, None, |_, _| (1, 1)).unwrap();
        assert_eq!((g.window_secs, g.read.physical_bytes), (1, 100));
    }

    #[test]
    fn reconcile_says_nothing_without_a_window_or_a_source_or_bytes() {
        let hist = [(1.0, 1.0); 3];
        assert!(reconcile(0, T0, 0, 10, &hist, None, |_, _| (1, 1)).is_none());
        assert!(reconcile(0, T0, 10, 0, &hist, None, |_, _| (1, 1)).is_none());
        // one covered second is the running one: no complete second to hold against PDH
        assert!(reconcile(0, T0, 10, 1, &hist, None, |_, _| (1, 1)).is_none());
        assert!(reconcile(0, T0, 10, 2, &hist, None, |_, _| (1, 1)).is_some());
        assert!(reconcile(0, T0, 10, 10, &[], None, |_, _| (1, 1)).is_none());
        // idle on both sides: nothing to show
        let idle = [(0.0, 0.0); 3];
        assert!(reconcile(0, T0, 3, 3, &idle, None, |_, _| (0, 0)).is_none());
        // any bytes on either side is data
        assert!(reconcile(0, T0, 3, 3, &idle, None, |_, _| (0, 1)).is_some());
        assert!(reconcile(0, T0, 3, 3, &hist, None, |_, _| (0, 0)).is_some());
    }

    #[test]
    fn reconcile_prefers_diskio_when_it_has_data_else_falls_back_to_pdh() {
        let hist = [(1000.0, 0.0); 30];
        let now = T0 + 20_000;
        let mut io = PhysicalHistory::new(T0);
        io.record(0, now - 1000, IoKind::Read, 700, true);
        io.record(0, now - 500, IoKind::Write, 300, false);
        let g = reconcile(0, now + 321, 10, 100, &hist, Some(&io), |end, _| {
            // measured events: the file side includes the running second, like the disk side
            assert_eq!(end, now + 321);
            (900, 0)
        })
        .unwrap();
        assert_eq!(g.source, PhysicalSource::DiskIo);
        assert_eq!((g.read.physical_bytes, g.write.physical_bytes), (700, 300));
        assert_eq!(g.no_file_bytes, Some(300));
        assert_eq!(g.window_secs, 10);
        // a history that has delivered nothing yet must not hide the PDH numbers
        let silent = PhysicalHistory::new(T0);
        let g = reconcile(0, now, 10, 100, &hist, Some(&silent), |_, _| (900, 0)).unwrap();
        assert_eq!(g.source, PhysicalSource::Pdh);
        assert_eq!(g.read.physical_bytes, 10_000);
        // DiskIo recording shorter than the asked window cuts the window, PDH is not mixed in
        let young = PhysicalHistory::new(now - 3000);
        let mut young = young;
        young.record(0, now - 1000, IoKind::Read, 1, true);
        let g = reconcile(0, now, 10, 100, &hist, Some(&young), |_, s| (s, 0)).unwrap();
        assert_eq!(
            (g.source, g.window_secs, g.read.file_bytes),
            (PhysicalSource::DiskIo, 3, 3)
        );
    }

    #[test]
    fn a_steady_writer_shows_no_gap_wherever_inside_the_second_it_is_asked() {
        let mut agg = Aggregator::new(Config::default());
        let base = T0 / 1000;
        for s in 0..8 {
            agg.record(&ev(0, base + s, IoKind::Write, 1_000));
        }
        // second 8 is running and has written only a little so far
        agg.record(&ev(0, base + 8, IoKind::Write, 10));
        let hist = [(0.0, 1_000.0); 8];
        for ms in [0, 1, 500, 999] {
            let g = disk_gap(&agg, 0, (base + 8) * 1000 + ms, 5, 100, &hist, None).unwrap();
            assert_eq!((g.write.file_bytes, g.write.physical_bytes), (5_000, 5_000));
            assert_eq!(g.write.unattributed_bytes, 0, "{ms} ms into the second");
        }
    }

    #[test]
    fn the_last_complete_second_ends_just_before_the_running_one() {
        assert_eq!(last_complete_second_end(12_000), 11_999);
        assert_eq!(last_complete_second_end(12_999), 11_999);
        assert_eq!(last_complete_second_end(999), 0);
        assert_eq!(
            last_complete_second_end(u64::MAX),
            u64::MAX / 1000 * 1000 - 1
        );
    }

    #[test]
    fn disk_gap_reads_the_aggregator_window() {
        let mut agg = Aggregator::new(Config::default());
        let base = T0 / 1000;
        // 1 MB read each second for 5 s on disk 0, one write, and traffic on another disk
        for s in 0..5 {
            agg.record(&ev(0, base + s, IoKind::Read, 1_000_000));
        }
        agg.record(&ev(0, base + 4, IoKind::Write, 500));
        agg.record(&ev(1, base + 4, IoKind::Read, 9_999_999));
        // the running second has only part of its bytes: PDH has no sample for it yet
        agg.record(&ev(0, base + 5, IoKind::Read, 123));
        let now = (base + 5) * 1000 + 700;
        let hist = [(400_000.0, 1_000.0); 5];
        let g = disk_gap(&agg, 0, now, 5, 100, &hist, None).unwrap();
        assert_eq!(g.window_secs, 5);
        assert_eq!(g.read.file_bytes, 5_000_000);
        assert_eq!(g.read.physical_bytes, 2_000_000);
        assert_eq!(g.read.gap_bytes, -3_000_000);
        assert_eq!(g.read.gap_percent, Some(-60.0));
        assert_eq!((g.write.file_bytes, g.write.physical_bytes), (500, 5_000));
        assert_eq!(g.write.unattributed_bytes, 4_500);
        // only the last 2 seconds
        let g = disk_gap(&agg, 0, now, 2, 100, &hist, None).unwrap();
        assert_eq!((g.window_secs, g.read.file_bytes), (2, 2_000_000));
        // an unknown disk has no file bytes but still has the PDH numbers it was given
        let g = disk_gap(&agg, 7, now, 5, 100, &hist, None).unwrap();
        assert_eq!((g.read.file_bytes, g.read.gap_percent), (0, None));
    }
}
