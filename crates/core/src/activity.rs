//! "Active only", the one definition the CLI, the TUI and the GUI share (D72, D73): a row, a
//! volume or a disk is active when it did I/O in the last `ACTIVE_SECS` seconds, the running
//! one included, whatever the averaging window or the totals span. Pure.

use crate::aggregate::{FileRow, ProcessRow, OTHER};
use crate::{Aggregator, Filter, SortBy};
use std::collections::HashSet;
use std::hash::Hash;
use std::sync::Arc;

/// "Active only" means I/O in this many seconds, the running one included.
pub const ACTIVE_SECS: u64 = 3;

pub type ProcKey = (u32, Arc<str>);
pub type FileKey = (Arc<str>, u32, Arc<str>);

/// The processes and (file, process) pairs of a scope with I/O in the last `ACTIVE_SECS`
/// seconds.
#[derive(Clone, Debug, Default)]
pub struct ActiveKeys {
    pub procs: HashSet<ProcKey>,
    pub files: HashSet<FileKey>,
}

impl ActiveKeys {
    pub fn from_rows(procs: Vec<ProcessRow>, files: Vec<FileRow>) -> Self {
        Self {
            procs: procs.into_iter().map(|r| (r.pid, r.process)).collect(),
            files: files
                .into_iter()
                .map(|r| (r.path, r.pid, r.process))
                .collect(),
        }
    }

    /// Pass the filter the rows were chosen with, so a row it hides is not taken for one folded
    /// into `<other>`.
    pub fn of_disk(agg: &Aggregator, disk: u32, now_ms: u64, filter: &Filter) -> Self {
        let (by, n) = (SortBy::Bytes, usize::MAX);
        Self::from_rows(
            agg.top_processes(disk, now_ms, ACTIVE_SECS, by, n, filter),
            agg.top_files(disk, now_ms, ACTIVE_SECS, by, n, filter),
        )
    }

    /// Pass the filter the rows were chosen with, so a row it hides is not taken for one folded
    /// into `<other>`.
    pub fn of_volume(agg: &Aggregator, volume: &str, now_ms: u64, filter: &Filter) -> Self {
        let (by, n) = (SortBy::Bytes, usize::MAX);
        Self::from_rows(
            agg.top_processes_volume(volume, now_ms, ACTIVE_SECS, by, n, filter),
            agg.top_files_volume(volume, now_ms, ACTIVE_SECS, by, n, filter),
        )
    }
}

pub fn disk_is_active(agg: &Aggregator, disk: u32, now_ms: u64) -> bool {
    agg.disk_totals(disk, now_ms, ACTIVE_SECS).counters.ops() > 0
}

pub fn volume_is_active(agg: &Aggregator, volume: &str, now_ms: u64) -> bool {
    agg.volume_totals(volume, now_ms, ACTIVE_SECS)
        .counters
        .ops()
        > 0
}

/// The first `count` rows of `all` whose key is in `live`, in their order. Rows are hidden
/// before the cut, so an idle heavy row does not use up a place. The `<other>` row also stays
/// when something live has no row of its own in `all` (it was folded into it), so pass `all`
/// uncut.
fn keep<R, K: Eq + Hash>(
    all: Vec<R>,
    live: &HashSet<K>,
    count: usize,
    key: impl Fn(&R) -> K,
    is_other: impl Fn(&R) -> bool,
) -> Vec<R> {
    let known: HashSet<K> = all.iter().map(&key).collect();
    let folded = live.iter().any(|k| !known.contains(k));
    all.into_iter()
        .filter(|r| live.contains(&key(r)) || (folded && is_other(r)))
        .take(count)
        .collect()
}

/// The active ones of the process rows `all` (window rates or totals), see `keep`.
pub fn active_processes(
    all: Vec<ProcessRow>,
    live: &HashSet<ProcKey>,
    count: usize,
) -> Vec<ProcessRow> {
    keep(
        all,
        live,
        count,
        |r| (r.pid, r.process.clone()),
        |r| &*r.process == OTHER,
    )
}

/// `active_processes` for the (file, process) rows.
pub fn active_files(all: Vec<FileRow>, live: &HashSet<FileKey>, count: usize) -> Vec<FileRow> {
    keep(
        all,
        live,
        count,
        |r| (r.path.clone(), r.pid, r.process.clone()),
        |r| &*r.path == OTHER,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Config, Counters, IoEvent, IoKind};

    fn row(pid: u32, name: &str) -> ProcessRow {
        ProcessRow {
            pid,
            process: Arc::from(name),
            counters: Counters::default(),
        }
    }

    fn file(path: &str) -> FileRow {
        FileRow {
            path: Arc::from(path),
            pid: 1,
            process: Arc::from("p"),
            counters: Counters::default(),
        }
    }

    fn pkeys(rows: &[ProcessRow]) -> HashSet<ProcKey> {
        ActiveKeys::from_rows(rows.to_vec(), Vec::new()).procs
    }

    fn fkeys(rows: &[FileRow]) -> HashSet<FileKey> {
        ActiveKeys::from_rows(Vec::new(), rows.to_vec()).files
    }

    fn pids(rows: &[ProcessRow]) -> Vec<u32> {
        rows.iter().map(|r| r.pid).collect()
    }

    #[test]
    fn idle_rows_are_hidden_before_the_cut() {
        let all = vec![row(1, "a"), row(2, "b"), row(3, "c")];
        let live = pkeys(&[row(2, "b"), row(3, "c")]);
        assert_eq!(pids(&active_processes(all.clone(), &live, 10)), vec![2, 3]);
        assert_eq!(pids(&active_processes(all.clone(), &live, 1)), vec![2]);
        assert!(active_processes(all, &HashSet::new(), 10).is_empty());
        let files = vec![file("a"), file("b")];
        let got = active_files(files, &fkeys(&[file("b")]), 10);
        assert_eq!(got.len(), 1);
        assert_eq!(&*got[0].path, "b");
    }

    #[test]
    fn the_other_row_stays_only_when_a_live_key_was_folded_into_it() {
        let all = vec![row(0, OTHER), row(1, "a")];
        let got = active_processes(all.clone(), &pkeys(&[row(2, "b")]), 10);
        assert_eq!(pids(&got), vec![0]);
        let got = active_processes(all.clone(), &pkeys(&[row(1, "a")]), 10);
        assert_eq!(pids(&got), vec![1]);
        // `<other>` active by itself
        let got = active_processes(all, &pkeys(&[row(0, OTHER)]), 10);
        assert_eq!(pids(&got), vec![0]);
        let files = vec![file(OTHER), file("a")];
        let got = active_files(files.clone(), &fkeys(&[file("z")]), 10);
        assert_eq!(got.len(), 1);
        assert_eq!(&*got[0].path, OTHER);
        let got = active_files(files, &fkeys(&[file("a")]), 10);
        assert_eq!(&*got[0].path, "a");
        assert_eq!(got.len(), 1);
    }

    #[test]
    fn active_means_the_last_three_seconds_with_the_running_one() {
        let mut a = Aggregator::new(Config::default());
        a.record(&IoEvent {
            ts_ms: 100_000,
            disk: 0,
            pid: 7,
            process: Arc::from("p"),
            file: Some(Arc::from("C:\\f")),
            kind: IoKind::Read,
            bytes: 1,
            latency_us: None,
            volume: Some(Arc::from("C:")),
        });
        for (now, on) in [(100_000, true), (102_999, true), (103_000, false)] {
            assert_eq!(disk_is_active(&a, 0, now), on, "{now}");
            assert_eq!(volume_is_active(&a, "C:", now), on, "{now}");
            let d = ActiveKeys::of_disk(&a, 0, now, &Filter::default());
            let v = ActiveKeys::of_volume(&a, "C:", now, &Filter::default());
            for k in [d, v] {
                assert_eq!((k.procs.len() == 1, k.files.len() == 1), (on, on), "{now}");
            }
        }
        assert!(!disk_is_active(&a, 1, 100_000));
        assert!(!volume_is_active(&a, "D:", 100_000));
    }
}
