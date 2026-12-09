//! "Cumulative since start" totals of one disk (D73): per-process and per-file counters added up
//! from the one-second history while the user has the switch on. Memory only, a hard cap on the
//! number of names, every sum saturating. Pure: the caller passes the aggregator and the time.

use diskwatch_core::activity::{active_files, active_processes, ActiveKeys, FileKey, ProcKey};
use diskwatch_core::aggregate::{FileRow, ProcessRow, OTHER};
use diskwatch_core::capped::Capped;
// A second is added for good only when it is this old. Younger seconds are shown too, but read
// again each time.
use diskwatch_core::delta::SETTLE_SECS;
use diskwatch_core::{Aggregator, Counters, Filter, SortBy};
use std::hash::Hash;
use std::sync::Arc;

/// Most processes kept by name per disk (plus the `<other>` entry).
pub const MAX_PROCS: usize = 2000;
/// Most (file, process) pairs kept by name per disk (plus the `<other>` entry).
pub const MAX_FILES: usize = 5000;
/// Longest history ever walked, whatever the caller says it keeps.
const MAX_HISTORY_SECS: u64 = 3600;
/// Rows handed to the tables (the largest by bytes), as many as the window tables hold.
pub const SHOWN_ROWS: usize = 500;

/// The drive letter (`C:`) when `panel` is a volume panel, else it is a disk number.
fn letter(panel: u32) -> Option<String> {
    crate::volume_tabs::parts(panel).map(|(_, l)| format!("{l}:"))
}

/// Every entry of a table, the largest by bytes first, ties by key.
fn ranked<K: Clone + Eq + Hash + Ord>(table: &Capped<K>) -> Vec<(K, Counters)> {
    let mut v: Vec<(K, Counters)> = table.iter().map(|(k, c)| (k.clone(), *c)).collect();
    v.sort_by(|a, b| b.1.bytes().cmp(&a.1.bytes()).then_with(|| a.0.cmp(&b.0)));
    v
}

#[derive(Clone, Debug)]
struct Sums {
    procs: Capped<ProcKey>,
    files: Capped<FileKey>,
}

impl Sums {
    fn new(max_procs: usize, max_files: usize) -> Self {
        let other: Arc<str> = Arc::from(OTHER);
        Self {
            procs: Capped::new(max_procs, (0, other.clone())),
            files: Capped::new(max_files, (other.clone(), 0, other)),
        }
    }

    /// Add the seconds `from..=to` of a disk, or of one volume (a panel number of D103).
    fn add(&mut self, agg: &Aggregator, disk: u32, from: u64, to: u64) {
        let Some(secs) = to.checked_sub(from).map(|d| d.saturating_add(1)) else {
            return;
        };
        let end_ms = to.saturating_mul(1000);
        let all = Filter::default();
        let by = SortBy::Bytes;
        let (procs, files) = match letter(disk) {
            Some(v) => (
                agg.top_processes_volume(&v, end_ms, secs, by, usize::MAX, &all),
                agg.top_files_volume(&v, end_ms, secs, by, usize::MAX, &all),
            ),
            None => (
                agg.top_processes(disk, end_ms, secs, by, usize::MAX, &all),
                agg.top_files(disk, end_ms, secs, by, usize::MAX, &all),
            ),
        };
        for r in procs {
            self.procs.add((r.pid, r.process), &r.counters);
        }
        for r in files {
            self.files.add((r.path, r.pid, r.process), &r.counters);
        }
    }
}

/// What the tables show in cumulative mode.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct TotalRows {
    pub procs: Vec<ProcessRow>,
    pub files: Vec<FileRow>,
    /// The rows "Active only" shows: the totals of what is active now (`core::activity`, the
    /// same rule as the CLI's `--active-only --cumulative`).
    pub active_procs: Vec<ProcessRow>,
    pub active_files: Vec<FileRow>,
    /// Seconds the totals span.
    pub secs: u64,
    /// Seconds in that span that had left the history before they could be added.
    pub missed_secs: u64,
    /// Operations of the helper that arrived after their second may already have been added:
    /// they can be missing here. Set by the caller, see `DiskTotals::late_since_start`.
    pub late_ops: u64,
    /// Some names were folded into `<other>`: a row may be lower than what really happened.
    pub merged: bool,
}

#[derive(Clone, Copy, Debug)]
enum Mark {
    /// Just switched on: the seconds the history still holds count.
    Fresh,
    /// Just reset: counting starts after the running second.
    Reset,
    /// `since`: the first second of the span; `next`: the first second not yet added for good.
    Counting { since: u64, next: u64 },
}

/// The totals of one disk.
#[derive(Clone, Debug)]
pub struct DiskTotals {
    sums: Sums,
    mark: Mark,
    missed: u64,
    /// The caller's count of late operations when this span began.
    late_base: Option<u64>,
}

impl Default for DiskTotals {
    fn default() -> Self {
        Self::with_caps(MAX_PROCS, MAX_FILES)
    }
}

impl DiskTotals {
    fn with_caps(max_procs: usize, max_files: usize) -> Self {
        Self {
            sums: Sums::new(max_procs, max_files),
            mark: Mark::Fresh,
            missed: 0,
            late_base: None,
        }
    }

    /// Forget everything; the totals start again from the next call.
    pub fn reset(&mut self) {
        self.sums = Sums::new(self.sums.procs.cap(), self.sums.files.cap());
        self.mark = Mark::Reset;
        self.missed = 0;
        self.late_base = None;
    }

    /// Of `count` (late operations since the data source started) those since these totals did.
    pub fn late_since_start(&mut self, count: u64) -> u64 {
        count.saturating_sub(*self.late_base.get_or_insert(count))
    }

    /// Take in what `agg` (which keeps `history_secs` seconds) holds for `disk` up to `now_ms`
    /// and return the totals.
    pub fn advance(
        &mut self,
        agg: &Aggregator,
        disk: u32,
        now_ms: u64,
        history_secs: u64,
    ) -> TotalRows {
        let now = now_ms / 1000;
        let history_secs = history_secs.min(MAX_HISTORY_SECS);
        let oldest = now.saturating_sub(history_secs.saturating_sub(1));
        let (since, mut next) = match self.mark {
            Mark::Fresh => {
                // the first second of the kept history that has any I/O
                let history = match letter(disk) {
                    Some(v) => agg.volume_history(&v, now_ms, history_secs),
                    None => agg.history(disk, now_ms, history_secs),
                };
                let first = history
                    .into_iter()
                    .find(|(_, c)| c.ops() > 0)
                    .map_or(now, |(s, _)| s);
                (first, first)
            }
            Mark::Reset => {
                let after = now.saturating_add(1);
                (after, after)
            }
            Mark::Counting { since, next } => (since, next),
        };
        // seconds that left the history before they could be settled
        self.missed = self.missed.saturating_add(oldest.saturating_sub(next));
        next = next.max(oldest);
        if let Some(settled) = now.checked_sub(SETTLE_SECS) {
            if settled >= next {
                self.sums.add(agg, disk, next, settled);
                next = settled.saturating_add(1);
            }
        }
        self.mark = Mark::Counting { since, next };
        // the seconds still settling are added to a copy only
        let live;
        let view = if now >= next {
            let mut copy = self.sums.clone();
            copy.add(agg, disk, next, now);
            live = copy;
            &live
        } else {
            &self.sums
        };
        let mut procs: Vec<ProcessRow> = ranked(&view.procs)
            .into_iter()
            .map(|((pid, process), counters)| ProcessRow {
                pid,
                process,
                counters,
            })
            .collect();
        let mut files: Vec<FileRow> = ranked(&view.files)
            .into_iter()
            .map(|((path, pid, process), counters)| FileRow {
                path,
                pid,
                process,
                counters,
            })
            .collect();
        // "Active only" picks from every total kept, before the cut to `SHOWN_ROWS`
        let running = match letter(disk) {
            Some(v) => ActiveKeys::of_volume(agg, &v, now_ms, &Filter::default()),
            None => ActiveKeys::of_disk(agg, disk, now_ms, &Filter::default()),
        };
        let active_procs = active_processes(procs.clone(), &running.procs, SHOWN_ROWS);
        let active_files = active_files(files.clone(), &running.files, SHOWN_ROWS);
        procs.truncate(SHOWN_ROWS);
        files.truncate(SHOWN_ROWS);
        TotalRows {
            procs,
            files,
            active_procs,
            active_files,
            secs: now.saturating_add(1).saturating_sub(since),
            missed_secs: self.missed,
            late_ops: 0,
            merged: view.procs.merged() || view.files.merged(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use diskwatch_core::{Config, IoEvent, IoKind};

    const HISTORY: u64 = 20;

    fn agg() -> Aggregator {
        Aggregator::new(Config {
            history_secs: HISTORY,
            ..Config::default()
        })
    }

    fn put(a: &mut Aggregator, sec: u64, pid: u32, file: &str, bytes: u64) {
        a.record(&IoEvent {
            ts_ms: sec * 1000 + 100,
            disk: 0,
            pid,
            process: Arc::from(format!("p{pid}")),
            file: Some(Arc::from(file)),
            kind: IoKind::Read,
            bytes,
            latency_us: None,
            volume: None,
        });
    }

    fn bytes_of(t: &TotalRows, pid: u32) -> u64 {
        t.procs
            .iter()
            .find(|r| r.pid == pid)
            .map_or(0, |r| r.counters.read_bytes)
    }

    fn at(t: &mut DiskTotals, a: &Aggregator, sec: u64) -> TotalRows {
        t.advance(a, 0, sec * 1000 + 500, HISTORY)
    }

    fn on(a: &mut Aggregator, sec: u64, pid: u32, volume: &str, bytes: u64) {
        a.record(&IoEvent {
            ts_ms: sec * 1000 + 100,
            disk: 0,
            pid,
            process: Arc::from(format!("p{pid}")),
            file: Some(Arc::from(format!("{volume}file"))),
            kind: IoKind::Read,
            bytes,
            latency_us: None,
            volume: Some(Arc::from(volume)),
        });
    }

    #[test]
    fn a_volume_panel_adds_up_only_its_own_drive_letter() {
        let panel = |l: &str| crate::volume_tabs::id(0, l).expect("panel");
        let mut a = agg();
        // D: starts first; C: ten seconds later
        on(&mut a, 1000, 2, "D:", 5);
        on(&mut a, 1010, 1, "C:", 70);
        on(&mut a, 1010, 2, "D:", 1);
        let now = 1015 * 1000 + 500;
        let (mut c, mut d, mut whole) = Default::default();
        let advance = |t: &mut DiskTotals, id| t.advance(&a, id, now, HISTORY);
        let c = advance(&mut c, panel("C:"));
        let d = advance(&mut d, panel("D:"));
        let whole = advance(&mut whole, 0);
        assert_eq!((bytes_of(&c, 1), bytes_of(&c, 2)), (70, 0));
        assert_eq!((bytes_of(&d, 1), bytes_of(&d, 2)), (0, 6));
        assert_eq!((bytes_of(&whole, 1), bytes_of(&whole, 2)), (70, 6));
        let paths = |t: &TotalRows| {
            t.files
                .iter()
                .map(|f| f.path.to_string())
                .collect::<Vec<_>>()
        };
        assert_eq!(paths(&c), ["C:file"]);
        assert_eq!(paths(&d), ["D:file"]);
        // each span begins at the first I/O of its own volume
        assert_eq!(c.secs + 10, d.secs);
        // "Active only" asks the volume, not the disk: C: moved 5 s ago, D: too
        assert!(c.active_procs.iter().all(|r| r.pid == 1));
        assert!(d.active_procs.iter().all(|r| r.pid == 2));
    }

    #[test]
    fn late_operations_count_from_the_start_of_the_span() {
        let mut t = DiskTotals::default();
        assert_eq!(t.late_since_start(10), 0);
        assert_eq!(t.late_since_start(17), 7);
        t.reset();
        assert_eq!(t.late_since_start(20), 0);
        assert_eq!(t.late_since_start(21), 1);
        // a new data source counts from zero again: never an underflow
        assert_eq!(t.late_since_start(3), 0);
    }

    #[test]
    fn totals_outlive_the_history_and_count_every_second_once() {
        let mut a = agg();
        let mut t = DiskTotals::default();
        let mut last = TotalRows::default();
        // 100 s, five times the history; asked twice a second like a UI
        for sec in 1000..1100 {
            put(&mut a, sec, 1, "f", 10);
            at(&mut t, &a, sec);
            last = at(&mut t, &a, sec);
        }
        assert_eq!(bytes_of(&last, 1), 1000);
        assert_eq!(last.files.len(), 1);
        assert_eq!(last.files[0].counters.read_ops, 100);
        assert_eq!((last.secs, last.missed_secs, last.merged), (100, 0, false));
        // quiet time adds nothing, and nothing is lost as the history empties
        let later = at(&mut t, &a, 1105);
        assert_eq!(bytes_of(&later, 1), 1000);
        assert_eq!(later.secs, 106);
    }

    #[test]
    fn a_late_event_inside_the_settle_time_is_counted_once() {
        let mut a = agg();
        let mut t = DiskTotals::default();
        put(&mut a, 1000, 1, "f", 1);
        put(&mut a, 1001, 1, "f", 1);
        assert_eq!(bytes_of(&at(&mut t, &a, 1001), 1), 2);
        // arrives late for second 1000, still unsettled
        put(&mut a, 1000, 1, "f", 100);
        assert_eq!(bytes_of(&at(&mut t, &a, 1002), 1), 102);
        assert_eq!(bytes_of(&at(&mut t, &a, 1010), 1), 102);
        assert_eq!(bytes_of(&at(&mut t, &a, 1011), 1), 102);
    }

    #[test]
    fn switching_on_takes_what_the_history_still_holds() {
        let mut a = agg();
        for sec in 1000..1050 {
            put(&mut a, sec, 1, "f", 1);
        }
        let got = at(&mut DiskTotals::default(), &a, 1049);
        assert_eq!(bytes_of(&got, 1), HISTORY);
        assert_eq!((got.secs, got.missed_secs), (HISTORY, 0));
        // a disk that was quiet claims only the running second
        let got = at(&mut DiskTotals::default(), &agg(), 1049);
        assert_eq!((got.secs, got.procs.len()), (1, 0));
    }

    #[test]
    fn reset_starts_again_after_the_running_second() {
        let mut a = agg();
        let mut t = DiskTotals::default();
        put(&mut a, 1000, 1, "f", 50);
        at(&mut t, &a, 1000);
        t.reset();
        let empty = at(&mut t, &a, 1000);
        assert_eq!(
            (empty.procs.len(), empty.files.len(), empty.secs),
            (0, 0, 0)
        );
        put(&mut a, 1001, 1, "f", 7);
        let got = at(&mut t, &a, 1001);
        assert_eq!((bytes_of(&got, 1), got.secs), (7, 1));
        assert_eq!(bytes_of(&at(&mut t, &a, 1019), 1), 7);
    }

    #[test]
    fn a_gap_longer_than_the_history_is_reported_not_hidden() {
        let mut a = agg();
        let mut t = DiskTotals::default();
        put(&mut a, 1000, 1, "f", 1);
        at(&mut t, &a, 1000);
        for sec in 1001..=1100 {
            put(&mut a, sec, 1, "f", 1);
        }
        let got = at(&mut t, &a, 1100);
        // seconds 1000..=1080 left the history before they were settled
        assert_eq!(got.missed_secs, 81);
        assert_eq!(bytes_of(&got, 1), HISTORY);
        assert_eq!(got.secs, 101);
        // a clock that jumps back neither counts again nor underflows
        let back = at(&mut t, &a, 900);
        assert_eq!(back.secs, 0);
        assert_eq!(back.missed_secs, 81);
    }

    #[test]
    fn names_are_capped_the_big_ones_stay_and_no_byte_is_lost() {
        let mut a = agg();
        let mut t = DiskTotals::with_caps(8, 8);
        put(&mut a, 1000, 999, "big", 1_000_000);
        for i in 0..200u32 {
            let sec = 1000 + u64::from(i / 20);
            put(&mut a, sec, i, &format!("f{i}"), 10);
            at(&mut t, &a, sec);
        }
        // a late heavy user still gets its own row
        put(&mut a, 1009, 5000, "late", 500_000);
        let got = at(&mut t, &a, 1020);
        assert_eq!(got.missed_secs, 0);
        assert!(got.merged);
        assert!(got.procs.len() <= 9 && got.files.len() <= 9);
        assert_eq!(bytes_of(&got, 999), 1_000_000);
        assert_eq!(bytes_of(&got, 5000), 500_000);
        let sum = |c: Vec<u64>| c.into_iter().sum::<u64>();
        let all = 1_000_000 + 500_000 + 200 * 10;
        assert_eq!(
            sum(got.procs.iter().map(|r| r.counters.read_bytes).collect()),
            all
        );
        assert_eq!(
            sum(got.files.iter().map(|r| r.counters.read_bytes).collect()),
            all
        );
        assert!(got.files.iter().any(|r| &*r.path == OTHER));
    }

    #[test]
    fn active_rows_are_picked_from_every_total_before_the_cut() {
        let mut a = agg();
        let mut t = DiskTotals::default();
        // more heavy, stopped users than a table shows, then one light running one
        let n = u32::try_from(SHOWN_ROWS).unwrap();
        for pid in 1..=n {
            put(&mut a, 1000, pid, &format!("f{pid}"), 1_000);
        }
        put(&mut a, 1010, 9_999, "light", 1);
        let got = at(&mut t, &a, 1010);
        assert_eq!((got.procs.len(), got.files.len()), (SHOWN_ROWS, SHOWN_ROWS));
        assert_eq!(bytes_of(&got, 9_999), 0, "cut from the plain table");
        assert_eq!(got.active_procs.len(), 1);
        assert_eq!(got.active_procs[0].pid, 9_999);
        assert_eq!(got.active_files.len(), 1);
        assert_eq!(&*got.active_files[0].path, "light");
        // quiet again: nothing is active, the totals stay
        let later = at(&mut t, &a, 1013);
        assert!(later.active_procs.is_empty() && later.active_files.is_empty());
        assert_eq!(later.procs.len(), SHOWN_ROWS);
    }

    #[test]
    fn a_running_name_folded_into_other_keeps_the_other_row_active() {
        let mut a = agg();
        let mut t = DiskTotals::with_caps(1, 1);
        put(&mut a, 1000, 1, "big", 1_000);
        put(&mut a, 1010, 2, "small", 1);
        let got = at(&mut t, &a, 1010);
        assert!(got.merged);
        assert_eq!(got.active_procs.len(), 1);
        assert_eq!(&*got.active_procs[0].process, OTHER);
        assert_eq!(got.active_files.len(), 1);
        assert_eq!(&*got.active_files[0].path, OTHER);
    }

    #[test]
    fn sums_saturate() {
        let mut a = agg();
        let mut t = DiskTotals::default();
        put(&mut a, 1000, 1, "f", u64::MAX);
        at(&mut t, &a, 1010);
        put(&mut a, 1011, 1, "f", u64::MAX);
        let got = at(&mut t, &a, 1020);
        assert_eq!(bytes_of(&got, 1), u64::MAX);
        assert_eq!(got.files[0].counters.read_bytes, u64::MAX);
        // times at the end of the range do not overflow
        let mut end = DiskTotals::default();
        end.advance(&a, 0, u64::MAX, u64::MAX);
        end.reset();
        assert_eq!(end.advance(&a, 0, u64::MAX, 0).missed_secs, 0);
    }

    #[test]
    fn folding_either_table_marks_the_totals() {
        for (procs, files) in [(1, 8), (8, 1)] {
            let mut a = agg();
            put(&mut a, 1000, 1, "a", 5);
            put(&mut a, 1000, 2, "b", 5);
            let got = at(&mut DiskTotals::with_caps(procs, files), &a, 1000);
            assert!(got.merged, "{procs} {files}");
        }
    }
}
