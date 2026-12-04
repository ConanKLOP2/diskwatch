//! The rows the collector process holds between two polls of its client (D75): counters summed per
//! (second, disk, volume, process, file). Pure and bounded in every direction, because it lives in
//! an elevated process and is filled by whatever the disks do:
//!
//! - at most `keys` distinct rows by name and `string_bytes` bytes of distinct names; past either,
//!   further rows fold into one `<other>` row per (second, disk, volume), so disk and volume
//!   totals stay right;
//! - at most `other_keys` of those `<other>` rows; past that a row is dropped and counted;
//! - rows older than `history_secs` behind the newest second are dropped and counted;
//! - names longer than the wire allows become `<other>` (never cut into another real path);
//! - every distinct name is stored once.

use crate::aggregate::OTHER;
use crate::model::{Counters, DeltaRow, IoEvent};
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

/// How late a row may reach the views: the ETW flush, one poll of the helper and some slack.
/// Whoever reads a second only once (the watchdog behind a helper, the cumulative totals) waits
/// this long; a row that is older when it arrives counts as late.
pub const SETTLE_SECS: u64 = 3;
/// Longest volume name, in bytes.
pub const MAX_VOLUME_BYTES: usize = 260;
/// Longest process image name, in bytes.
pub const MAX_PROCESS_BYTES: usize = 1024;
/// Longest file path, in bytes.
pub const MAX_PATH_BYTES: usize = 32 * 1024;

/// How much a `DeltaBuffer` holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeltaLimits {
    /// Rows kept by name.
    pub keys: usize,
    /// Bytes of distinct names kept.
    pub string_bytes: usize,
    /// `<other>` rows.
    pub other_keys: usize,
    /// Seconds a row is kept behind the newest one.
    pub history_secs: u64,
}

impl Default for DeltaLimits {
    fn default() -> Self {
        Self {
            keys: 50_000,
            string_bytes: 32 * 1024 * 1024,
            other_keys: 8192,
            history_secs: 300,
        }
    }
}

/// Ordered by second first, so the oldest rows are at the front.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Key {
    sec: u64,
    disk: u32,
    volume: Option<Arc<str>>,
    pid: u32,
    process: Arc<str>,
    file: Option<Arc<str>>,
}

struct Value {
    counters: Counters,
    /// An `<other>` row (counted against `other_keys`, not `keys`).
    other: bool,
}

pub struct DeltaBuffer {
    limits: DeltaLimits,
    rows: BTreeMap<Key, Value>,
    /// Every distinct name held, with the number of rows using it.
    names: HashMap<Arc<str>, usize>,
    name_bytes: usize,
    others: usize,
    latest_sec: u64,
    folded: u64,
    dropped: u64,
}

fn capped(s: &Arc<str>, max: usize) -> Arc<str> {
    if s.len() > max {
        Arc::from(OTHER)
    } else {
        s.clone()
    }
}

impl Key {
    fn names(&self) -> impl Iterator<Item = &Arc<str>> {
        self.volume
            .iter()
            .chain(Some(&self.process))
            .chain(self.file.iter())
    }

    fn row(&self, counters: Counters) -> DeltaRow {
        DeltaRow {
            sec: self.sec,
            disk: self.disk,
            volume: self.volume.clone(),
            pid: self.pid,
            process: self.process.clone(),
            file: self.file.clone(),
            counters,
        }
    }
}

impl DeltaBuffer {
    pub fn new(limits: DeltaLimits) -> Self {
        Self {
            limits,
            rows: BTreeMap::new(),
            names: HashMap::new(),
            name_bytes: 0,
            others: 0,
            latest_sec: 0,
            folded: 0,
            dropped: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.rows.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    /// Bytes of distinct names held.
    #[cfg(test)]
    fn name_bytes(&self) -> usize {
        self.name_bytes
    }

    /// Operations folded into `<other>` rows because a limit was reached.
    pub fn folded(&self) -> u64 {
        self.folded
    }

    /// Operations thrown away: too old, or no `<other>` row left.
    pub fn dropped(&self) -> u64 {
        self.dropped
    }

    pub fn record(&mut self, ev: &IoEvent) {
        self.add(&DeltaRow::from(ev));
    }

    pub fn add(&mut self, row: &DeltaRow) {
        let ops = row.counters.ops().max(1);
        self.latest_sec = self.latest_sec.max(row.sec);
        self.expire(self.latest_sec);
        if row.sec.saturating_add(self.limits.history_secs) <= self.latest_sec {
            self.dropped = self.dropped.saturating_add(ops);
            return;
        }
        let key = Key {
            sec: row.sec,
            disk: row.disk,
            volume: row
                .volume
                .as_ref()
                .filter(|v| v.len() <= MAX_VOLUME_BYTES)
                .cloned(),
            pid: row.pid,
            process: capped(&row.process, MAX_PROCESS_BYTES),
            file: row.file.as_ref().map(|f| capped(f, MAX_PATH_BYTES)),
        };
        if let Some(v) = self.rows.get_mut(&key) {
            v.counters.merge(&row.counters);
            return;
        }
        let new_bytes: usize = key
            .names()
            .filter(|n| !self.names.contains_key(*n))
            .map(|n| n.len())
            .fold(0, usize::saturating_add);
        let named = self.rows.len().saturating_sub(self.others);
        if named < self.limits.keys
            && self.name_bytes.saturating_add(new_bytes) <= self.limits.string_bytes
        {
            self.insert(key, row.counters, false);
            return;
        }
        let other: Arc<str> = Arc::from(OTHER);
        let key = Key {
            pid: 0,
            process: other.clone(),
            file: Some(other),
            ..key
        };
        if let Some(v) = self.rows.get_mut(&key) {
            v.counters.merge(&row.counters);
        } else if self.others < self.limits.other_keys {
            self.insert(key, row.counters, true);
        } else {
            self.dropped = self.dropped.saturating_add(ops);
            return;
        }
        self.folded = self.folded.saturating_add(ops);
    }

    fn intern(&mut self, s: &Arc<str>) -> Arc<str> {
        if let Some((k, _)) = self.names.get_key_value(s) {
            let k = k.clone();
            if let Some(n) = self.names.get_mut(s) {
                *n = n.saturating_add(1);
            }
            return k;
        }
        self.name_bytes = self.name_bytes.saturating_add(s.len());
        self.names.insert(s.clone(), 1);
        s.clone()
    }

    fn release(&mut self, s: &Arc<str>) {
        let Some(n) = self.names.get_mut(s) else {
            return;
        };
        *n = n.saturating_sub(1);
        if *n == 0 {
            self.names.remove(s);
            self.name_bytes = self.name_bytes.saturating_sub(s.len());
        }
    }

    fn insert(&mut self, key: Key, counters: Counters, other: bool) {
        let key = Key {
            volume: key.volume.as_ref().map(|v| self.intern(v)),
            process: self.intern(&key.process),
            file: key.file.as_ref().map(|f| self.intern(f)),
            ..key
        };
        self.others = self.others.saturating_add(usize::from(other));
        self.rows.insert(key, Value { counters, other });
    }

    fn pop_oldest(&mut self) -> Option<DeltaRow> {
        let (key, value) = self.rows.pop_first()?;
        for n in key.names() {
            self.release(n);
        }
        self.others = self.others.saturating_sub(usize::from(value.other));
        Some(key.row(value.counters))
    }

    /// Drop the rows that are older than the history at second `now_sec`.
    pub fn expire(&mut self, now_sec: u64) {
        while self
            .rows
            .first_key_value()
            .is_some_and(|(k, _)| k.sec.saturating_add(self.limits.history_secs) <= now_sec)
        {
            let Some(r) = self.pop_oldest() else {
                break;
            };
            self.dropped = self.dropped.saturating_add(r.counters.ops().max(1));
        }
    }

    /// Take the oldest rows, at most `max_rows`, while `fits` accepts them. Progress is
    /// guaranteed: when `fits` refuses the very first row, that row is handed out with its names
    /// replaced by `<other>` (and `fits` is told about the replacement).
    pub fn take(
        &mut self,
        max_rows: usize,
        fits: &mut dyn FnMut(&DeltaRow) -> bool,
    ) -> Vec<DeltaRow> {
        let mut out = Vec::new();
        while out.len() < max_rows {
            let Some((k, v)) = self.rows.first_key_value() else {
                break;
            };
            let row = k.row(v.counters);
            let accepted = fits(&row);
            if !accepted && !out.is_empty() {
                break;
            }
            let Some(mut row) = self.pop_oldest() else {
                break;
            };
            if !accepted {
                let other: Arc<str> = Arc::from(OTHER);
                self.folded = self.folded.saturating_add(row.counters.ops().max(1));
                row.pid = 0;
                row.volume = None;
                row.process = other.clone();
                row.file = Some(other);
                fits(&row);
            }
            out.push(row);
        }
        out
    }
}

#[cfg(test)]
#[path = "delta_tests.rs"]
mod tests;
