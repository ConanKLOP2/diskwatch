//! Totals since the start of a collection (`top --cumulative`, `tui --cumulative` and the
//! `run` summary, D72). The aggregator only keeps a window of seconds; this keeps one running
//! counter per disk, volume, process and file instead.
//!
//! Memory is bounded: every table holds at most `cap` names and folds the smallest into
//! `<other>` past that (`core::capped`, the same rule as the GUI's totals, D73), and every
//! counter saturates. Which rows "active only" keeps is `core::activity`. Nothing here is
//! written anywhere.

use diskwatch_core::activity::{FileKey, ProcKey};
use diskwatch_core::aggregate::{FileRow, ProcessRow, OTHER, UNKNOWN_FILE};
use diskwatch_core::capped::Capped;
use diskwatch_core::{canonical_volume, Counters, DeltaRow, Filter, IoEvent, SortBy};
use std::collections::BTreeMap;
use std::sync::{Arc, LazyLock};

/// Distinct processes, and distinct (file, process) pairs, kept by name per disk and volume.
pub const KEY_CAP: usize = 20_000;
/// Disks and volumes tracked at most (their numbers come from the system, not trusted blindly).
const MAX_SCOPES: usize = 256;
/// The one copy of the name of a row without a file, so recording it allocates nothing.
static UNKNOWN_FILE_KEY: LazyLock<Arc<str>> = LazyLock::new(|| Arc::from(UNKNOWN_FILE));

/// What a view says under totals whose small names were folded.
pub const FOLDED_NOTE: &str =
    "more names than are kept: the smallest were folded into <other>, so a row can be lower \
     than reality";

/// A whole disk, or one volume (canonical `C:`).
#[derive(Debug, Clone, Copy)]
pub enum Scope<'a> {
    Disk(u32),
    Volume(&'a str),
}

#[derive(Debug, Clone)]
struct Table {
    total: Counters,
    procs: Capped<ProcKey>,
    files: Capped<FileKey>,
}

impl Table {
    fn new(cap: usize) -> Self {
        let other: Arc<str> = Arc::from(OTHER);
        Self {
            total: Counters::default(),
            procs: Capped::new(cap, (0, other.clone())),
            files: Capped::new(cap, (other.clone(), 0, other)),
        }
    }

    fn record(&mut self, ev: &DeltaRow) {
        self.total.merge(&ev.counters);
        let pk: ProcKey = (ev.pid, ev.process.clone());
        self.procs.add_with(pk, |c| c.merge(&ev.counters));
        let path: Arc<str> = ev.file.clone().unwrap_or_else(|| UNKNOWN_FILE_KEY.clone());
        let fk: FileKey = (path, ev.pid, ev.process.clone());
        self.files.add_with(fk, |c| c.merge(&ev.counters));
    }
}

fn metric(c: &Counters, by: SortBy) -> u64 {
    match by {
        SortBy::Bytes => c.bytes(),
        SortBy::Iops => c.ops(),
    }
}

/// Running totals since `started_ms`. `Clone` so a paused view can keep a frozen copy.
#[derive(Debug, Clone)]
pub struct Cumulative {
    started_ms: u64,
    cap: usize,
    disks: BTreeMap<u32, Table>,
    /// Volume name to the disk its latest events came from, and its totals.
    volumes: BTreeMap<String, (u32, Table)>,
}

impl Cumulative {
    pub fn new(started_ms: u64) -> Self {
        Self::with_cap(started_ms, KEY_CAP)
    }

    pub fn with_cap(started_ms: u64, cap: usize) -> Self {
        Self {
            started_ms,
            cap,
            disks: BTreeMap::new(),
            volumes: BTreeMap::new(),
        }
    }

    /// Whole seconds collected at `now_ms` (0 when the clock stepped back).
    pub fn elapsed_secs(&self, now_ms: u64) -> u64 {
        now_ms.saturating_sub(self.started_ms) / 1000
    }

    pub fn record(&mut self, ev: &IoEvent) {
        self.record_counters(&DeltaRow::from(ev));
    }

    /// `record` for the summed rows of the collector process (D75).
    pub fn record_counters(&mut self, ev: &DeltaRow) {
        if !self.disks.contains_key(&ev.disk) && self.disks.len() >= MAX_SCOPES {
            return;
        }
        let cap = self.cap;
        self.disks
            .entry(ev.disk)
            .or_insert_with(|| Table::new(cap))
            .record(ev);
        let Some(volume) = &ev.volume else {
            return;
        };
        // No allocation for a name that is already a key: keys are canonical, so a hit is right.
        let entry = match self.volumes.get_mut(&**volume) {
            Some(entry) => entry,
            None => {
                let name = canonical_volume(volume);
                if !self.volumes.contains_key(&name) && self.volumes.len() >= MAX_SCOPES {
                    return;
                }
                self.volumes
                    .entry(name)
                    .or_insert_with(|| (ev.disk, Table::new(cap)))
            }
        };
        // As in the aggregator (D66): a volume that moves to another disk starts over there.
        if entry.0 != ev.disk {
            *entry = (ev.disk, Table::new(cap));
        }
        entry.1.record(ev);
    }

    /// Some names of the scope were folded into `<other>`: a row can be lower than reality.
    pub fn merged(&self, scope: Scope<'_>) -> bool {
        self.table(scope)
            .is_some_and(|t| t.procs.merged() || t.files.merged())
    }

    /// Disk numbers seen, sorted.
    pub fn disks(&self) -> Vec<u32> {
        self.disks.keys().copied().collect()
    }

    pub fn volume_disk(&self, volume: &str) -> Option<u32> {
        self.volumes.get(&canonical_volume(volume)).map(|v| v.0)
    }

    pub fn volumes_of_disk(&self, disk: u32) -> Vec<String> {
        self.volumes
            .iter()
            .filter(|(_, v)| v.0 == disk)
            .map(|(k, _)| k.clone())
            .collect()
    }

    fn table(&self, scope: Scope<'_>) -> Option<&Table> {
        match scope {
            Scope::Disk(d) => self.disks.get(&d),
            Scope::Volume(v) => self.volumes.get(&canonical_volume(v)).map(|v| &v.1),
        }
    }

    pub fn totals(&self, scope: Scope<'_>) -> Counters {
        self.table(scope).map(|t| t.total).unwrap_or_default()
    }

    /// Top `n` processes of the scope since the start.
    pub fn processes(
        &self,
        scope: Scope<'_>,
        by: SortBy,
        n: usize,
        filter: &Filter,
    ) -> Vec<ProcessRow> {
        let Some(t) = self.table(scope) else {
            return Vec::new();
        };
        let mut rows: Vec<ProcessRow> = t
            .procs
            .iter()
            .filter(|(k, _)| filter.matches_process(k.0, &k.1))
            .map(|(k, c)| ProcessRow {
                pid: k.0,
                process: k.1.clone(),
                counters: *c,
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

    /// Top `n` (file, process) pairs of the scope since the start.
    pub fn files(&self, scope: Scope<'_>, by: SortBy, n: usize, filter: &Filter) -> Vec<FileRow> {
        let Some(t) = self.table(scope) else {
            return Vec::new();
        };
        let mut rows: Vec<FileRow> = t
            .files
            .iter()
            .filter(|(k, _)| filter.matches_file(&k.0, k.1, &k.2))
            .map(|(k, c)| FileRow {
                path: k.0.clone(),
                pid: k.1,
                process: k.2.clone(),
                counters: *c,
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

/// Feed running totals with the rows of the elevated helper (D75); nothing without totals.
pub fn row_observer(
    totals: Option<std::sync::Arc<std::sync::Mutex<Cumulative>>>,
) -> Box<dyn FnMut(&DeltaRow) + Send> {
    Box::new(move |row| {
        if let Some(Ok(mut t)) = totals.as_ref().map(|t| t.lock()) {
            t.record_counters(row);
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use diskwatch_core::IoKind;

    fn ev(disk: u32, pid: u32, file: &str, bytes: u64) -> IoEvent {
        IoEvent {
            ts_ms: 1_000,
            disk,
            pid,
            process: Arc::from(format!("p{pid}.exe")),
            file: Some(Arc::from(file)),
            kind: IoKind::Write,
            bytes,
            latency_us: None,
            volume: Some(Arc::from("c:")),
        }
    }

    #[test]
    fn totals_accumulate_long_after_any_window() {
        let mut c = Cumulative::new(0);
        let mut e = ev(0, 1, "C:\\a", 10);
        c.record(&e);
        e.ts_ms = 10_000_000; // hours later: still the same totals
        c.record(&e);
        assert_eq!(c.totals(Scope::Disk(0)).write_bytes, 20);
        assert_eq!(c.totals(Scope::Volume("C:")).write_ops, 2);
        let p = c.processes(Scope::Disk(0), SortBy::Bytes, 5, &Filter::default());
        assert_eq!((p.len(), p[0].counters.write_bytes), (1, 20));
        assert_eq!(c.disks(), vec![0]);
        assert_eq!(c.volumes_of_disk(0), vec!["C:".to_string()]);
        assert_eq!(c.elapsed_secs(5_999), 5);
        assert_eq!(Cumulative::new(9_000).elapsed_secs(1_000), 0);
    }

    #[test]
    fn counters_saturate_instead_of_wrapping() {
        let mut c = Cumulative::new(0);
        let mut e = ev(0, 1, "C:\\a", u64::MAX);
        e.latency_us = Some(u64::MAX);
        c.record(&e);
        c.record(&e);
        let t = c.totals(Scope::Disk(0));
        assert_eq!((t.write_bytes, t.latency_us_sum), (u64::MAX, u64::MAX));
        assert_eq!(t.write_ops, 2);
    }

    #[test]
    fn keys_beyond_the_cap_fold_into_other_and_memory_stays_bounded() {
        let mut c = Cumulative::with_cap(0, 3);
        for pid in 1..=100u32 {
            c.record(&ev(0, pid, &format!("C:\\f{pid}"), 1));
        }
        let all = Filter::default();
        let p = c.processes(Scope::Disk(0), SortBy::Bytes, usize::MAX, &all);
        let f = c.files(Scope::Disk(0), SortBy::Bytes, usize::MAX, &all);
        assert_eq!((p.len(), f.len()), (4, 4));
        assert_eq!(&*p[0].process, OTHER);
        assert_eq!(p[0].counters.write_bytes, 97);
        assert_eq!(&*f[0].path, OTHER);
        // a key already kept keeps counting on its own row
        c.record(&ev(0, 1, "C:\\f1", 1000));
        let p = c.processes(Scope::Disk(0), SortBy::Bytes, 1, &all);
        assert_eq!((p[0].pid, p[0].counters.write_bytes), (1, 1001));
        // the disk total never loses anything to the cap
        assert_eq!(c.totals(Scope::Disk(0)).write_bytes, 1100);
    }

    #[test]
    fn a_late_heavy_user_keeps_its_name_and_the_folding_is_told() {
        let mut c = Cumulative::with_cap(0, 4);
        for pid in 1..=4u32 {
            c.record(&ev(0, pid, &format!("C:\\f{pid}"), u64::from(pid)));
        }
        assert!(!c.merged(Scope::Disk(0)) && !c.merged(Scope::Volume("C:")));
        c.record(&ev(0, 9, "C:\\late", 1000));
        let p = c.processes(Scope::Disk(0), SortBy::Bytes, 1, &Filter::default());
        assert_eq!(p[0].pid, 9);
        assert!(c.merged(Scope::Disk(0)) && c.merged(Scope::Volume("C:")));
        assert!(!c.merged(Scope::Disk(1)));
        // either table folding is enough: one process, many files
        let mut c = Cumulative::with_cap(0, 1);
        c.record(&ev(0, 1, "C:\\a", 1));
        c.record(&ev(0, 1, "C:\\b", 1));
        assert!(c.merged(Scope::Disk(0)));
        let mut c = Cumulative::with_cap(0, 1);
        c.record(&ev(0, 1, "C:\\a", 1));
        c.record(&ev(0, 2, "C:\\a", 1));
        assert!(c.merged(Scope::Disk(0)));
    }

    #[test]
    fn the_number_of_disks_is_capped() {
        let mut c = Cumulative::new(0);
        for d in 0..1000 {
            let mut e = ev(d, 1, "C:\\a", 1);
            e.volume = None;
            c.record(&e);
        }
        assert_eq!(c.disks().len(), MAX_SCOPES);
    }

    #[test]
    fn a_volume_that_moves_disks_starts_over() {
        let mut c = Cumulative::new(0);
        c.record(&ev(0, 1, "C:\\a", 10));
        c.record(&ev(1, 1, "C:\\a", 3));
        assert_eq!(c.volume_disk("c:"), Some(1), "any case of the letter");
        assert_eq!(c.volume_disk("C:"), Some(1));
        assert_eq!(c.totals(Scope::Volume("C:")).write_bytes, 3);
        assert_eq!(c.totals(Scope::Disk(0)).write_bytes, 10);
    }

    #[test]
    fn filters_and_sort_apply_to_totals() {
        let mut c = Cumulative::new(0);
        c.record(&ev(0, 1, "C:\\big", 1000));
        for _ in 0..3 {
            c.record(&ev(0, 2, "C:\\many", 1));
        }
        let all = Filter::default();
        assert_eq!(
            c.processes(Scope::Disk(0), SortBy::Bytes, 1, &all)[0].pid,
            1
        );
        assert_eq!(c.processes(Scope::Disk(0), SortBy::Iops, 1, &all)[0].pid, 2);
        let f = Filter::parse("path~many").unwrap();
        let rows = c.files(Scope::Disk(0), SortBy::Bytes, 9, &f);
        assert_eq!(rows.len(), 1);
        assert_eq!(&*rows[0].path, "C:\\many");
        assert!(c.files(Scope::Disk(7), SortBy::Bytes, 9, &all).is_empty());
    }

    #[test]
    fn a_full_volume_list_still_counts_the_volumes_it_has() {
        let mut c = Cumulative::new(0);
        for i in 0..=MAX_SCOPES {
            let mut e = ev(0, 1, "C:\\a", 1);
            e.volume = Some(Arc::from(format!("v{i}")));
            c.record(&e);
        }
        assert_eq!(c.volumes_of_disk(0).len(), MAX_SCOPES);
        let mut e = ev(0, 1, "C:\\a", 5);
        e.volume = Some(Arc::from("v0"));
        c.record(&e);
        assert_eq!(c.totals(Scope::Volume("v0")).write_bytes, 6);
    }
}
