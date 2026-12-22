//! "Keep log" for the local findings (D79). A finding is computed from the current window, so
//! it vanishes as soon as its cause stops; this keeps what was seen: `FindingHistory` turns the
//! per-second lists into episodes (start, end, highest severity), and `format_line` writes one
//! JSON line per change. Callers that write to disk must feed it REDACTED findings.

use crate::alert_log::{append_rotating, log_dir, push_json_str};
use crate::report::{Finding, Severity};
use std::io;
use std::path::{Path, PathBuf};

/// Most episodes kept in memory; the oldest finished ones go first.
pub const HISTORY_CAP: usize = 500;
/// A finding must be absent this long before its episode ends (a value hovering around a
/// threshold must not open a new episode every few seconds).
pub const GRACE_MS: u64 = 30_000;
/// Size cap of `findings.jsonl`; one rotated generation is kept (about 4 MiB in total).
pub const MAX_BYTES: u64 = 2 * 1024 * 1024;

/// `<log_dir>\findings.jsonl`.
pub fn default_path() -> Option<PathBuf> {
    Some(log_dir()?.join("findings.jsonl"))
}

/// One episode: a finding from the first time it was seen until it stayed away.
#[derive(Debug, Clone, PartialEq)]
pub struct FindingEntry {
    /// The latest copy (its text and numbers as last seen).
    pub finding: Finding,
    pub peak: Severity,
    pub started_ms: u64,
    pub last_seen_ms: u64,
    /// `None` while it is still going on.
    pub ended_ms: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeKind {
    Start,
    Escalate,
    End,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Change {
    pub kind: ChangeKind,
    pub entry: FindingEntry,
}

/// What makes two findings "the same one": the rule, the disk and the title with its numbers
/// blanked (so "95% active" and "97% active" are one episode).
fn identity(f: &Finding) -> (&'static str, Option<u32>, String) {
    let mut shape = String::with_capacity(f.title.len());
    for c in f.title.chars() {
        if c.is_ascii_digit() || (c == '.' && shape.ends_with('#')) {
            if !shape.ends_with('#') {
                shape.push('#');
            }
        } else {
            shape.push(c);
        }
    }
    (f.code, f.disk, shape)
}

#[derive(Debug, Clone, Default)]
pub struct FindingHistory {
    entries: Vec<FindingEntry>,
}

impl FindingHistory {
    /// Episodes, oldest first.
    pub fn entries(&self) -> &[FindingEntry] {
        &self.entries
    }

    /// Feed the findings that hold now; returns what changed.
    pub fn update(&mut self, current: &[Finding], now_ms: u64) -> Vec<Change> {
        let mut changes = Vec::new();
        for f in current {
            let id = identity(f);
            match self
                .entries
                .iter_mut()
                // The cheap fields first: `identity` allocates.
                .find(|e| {
                    e.ended_ms.is_none()
                        && e.finding.code == f.code
                        && e.finding.disk == f.disk
                        && identity(&e.finding) == id
                }) {
                Some(e) => {
                    e.finding = f.clone();
                    e.last_seen_ms = now_ms;
                    if f.severity > e.peak {
                        e.peak = f.severity;
                        changes.push(Change {
                            kind: ChangeKind::Escalate,
                            entry: e.clone(),
                        });
                    }
                }
                None => {
                    let e = FindingEntry {
                        finding: f.clone(),
                        peak: f.severity,
                        started_ms: now_ms,
                        last_seen_ms: now_ms,
                        ended_ms: None,
                    };
                    changes.push(Change {
                        kind: ChangeKind::Start,
                        entry: e.clone(),
                    });
                    self.entries.push(e);
                }
            }
        }
        for e in self.entries.iter_mut().filter(|e| e.ended_ms.is_none()) {
            if now_ms.saturating_sub(e.last_seen_ms) >= GRACE_MS {
                e.ended_ms = Some(e.last_seen_ms);
                changes.push(Change {
                    kind: ChangeKind::End,
                    entry: e.clone(),
                });
            }
        }
        self.trim();
        changes
    }

    /// End every open episode now (logging is being switched off or the app is closing).
    pub fn close_all(&mut self) -> Vec<Change> {
        let mut changes = Vec::new();
        for e in self.entries.iter_mut().filter(|e| e.ended_ms.is_none()) {
            e.ended_ms = Some(e.last_seen_ms);
            changes.push(Change {
                kind: ChangeKind::End,
                entry: e.clone(),
            });
        }
        changes
    }

    /// Forget the finished episodes; the ones still going on stay.
    pub fn clear_ended(&mut self) {
        self.entries.retain(|e| e.ended_ms.is_none());
    }

    fn trim(&mut self) {
        while self.entries.len() > HISTORY_CAP {
            let i = self
                .entries
                .iter()
                .position(|e| e.ended_ms.is_some())
                .unwrap_or(0);
            self.entries.remove(i);
        }
    }
}

/// One JSON line (with the trailing newline) for a change.
pub fn format_line(c: &Change) -> String {
    let e = &c.entry;
    let (event, ts) = match c.kind {
        ChangeKind::Start => ("start", e.started_ms),
        ChangeKind::Escalate => ("escalate", e.last_seen_ms),
        ChangeKind::End => ("end", e.ended_ms.unwrap_or(e.last_seen_ms)),
    };
    let mut s = String::with_capacity(256);
    s.push_str("{\"ts_ms\":");
    s.push_str(&ts.to_string());
    s.push_str(",\"event\":");
    push_json_str(&mut s, event);
    s.push_str(",\"severity\":");
    push_json_str(&mut s, e.peak.as_str());
    s.push_str(",\"code\":");
    push_json_str(&mut s, e.finding.code);
    if let Some(d) = e.finding.disk {
        s.push_str(",\"disk\":");
        s.push_str(&d.to_string());
    }
    s.push_str(",\"title\":");
    push_json_str(&mut s, &e.finding.title);
    s.push_str(",\"detail\":");
    push_json_str(&mut s, &e.finding.detail);
    if c.kind == ChangeKind::End {
        s.push_str(",\"duration_ms\":");
        s.push_str(&ts.saturating_sub(e.started_ms).to_string());
    }
    s.push_str("}\n");
    s
}

/// Append the changes to `path` (rotating at `MAX_BYTES`).
pub fn record(path: &Path, changes: &[Change]) -> io::Result<()> {
    for c in changes {
        append_rotating(path, MAX_BYTES, &format_line(c))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(sev: Severity, title: &str) -> Finding {
        Finding {
            severity: sev,
            disk: Some(0),
            code: "high_active_time",
            title: title.into(),
            detail: "detail".into(),
            params: None,
        }
    }

    #[test]
    fn an_episode_survives_changing_numbers_and_short_gaps() {
        let mut h = FindingHistory::default();
        let a = h.update(
            &[finding(Severity::Warning, "Disk 0 is 91.5% active")],
            1_000,
        );
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].kind, ChangeKind::Start);
        assert!(h
            .update(&[finding(Severity::Warning, "Disk 0 is 97% active")], 2_000)
            .is_empty());
        assert!(h.update(&[], 2_000 + GRACE_MS - 1).is_empty());
        assert!(h
            .update(
                &[finding(Severity::Warning, "Disk 0 is 93% active")],
                2_000 + GRACE_MS
            )
            .is_empty());
        assert_eq!(h.entries().len(), 1);
    }

    #[test]
    fn it_stays_listed_after_it_ends() {
        let mut h = FindingHistory::default();
        h.update(&[finding(Severity::Warning, "busy")], 1_000);
        let c = h.update(&[], 1_000 + GRACE_MS);
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].kind, ChangeKind::End);
        assert_eq!(h.entries().len(), 1);
        assert_eq!(h.entries()[0].ended_ms, Some(1_000));
        // The same thing coming back is a new episode.
        h.update(&[finding(Severity::Warning, "busy")], 100_000);
        assert_eq!(h.entries().len(), 2);
    }

    #[test]
    fn escalation_is_reported_once_and_the_peak_is_kept() {
        let mut h = FindingHistory::default();
        h.update(&[finding(Severity::Warning, "busy")], 1);
        let c = h.update(&[finding(Severity::Critical, "busy")], 2);
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].kind, ChangeKind::Escalate);
        assert!(h
            .update(&[finding(Severity::Warning, "busy")], 3)
            .is_empty());
        assert_eq!(h.entries()[0].peak, Severity::Critical);
    }

    #[test]
    fn close_and_clear() {
        let mut h = FindingHistory::default();
        h.update(&[finding(Severity::Info, "a")], 1);
        h.clear_ended();
        assert_eq!(h.entries().len(), 1, "open episodes are not cleared");
        assert_eq!(h.close_all().len(), 1);
        h.clear_ended();
        assert!(h.entries().is_empty());
    }

    #[test]
    fn memory_is_bounded() {
        let mut h = FindingHistory::default();
        for i in 0..(HISTORY_CAP as u64 + 50) {
            let mut f = finding(Severity::Info, "x");
            f.disk = Some(u32::try_from(i).unwrap());
            h.update(&[f], i);
        }
        assert_eq!(h.entries().len(), HISTORY_CAP);
    }

    #[test]
    fn lines_are_single_and_carry_the_duration() {
        let mut h = FindingHistory::default();
        let start = h.update(&[finding(Severity::Warning, "a\"\nb")], 5);
        let line = format_line(&start[0]);
        assert_eq!(line.matches('\n').count(), 1, "{line:?}");
        assert!(line.contains("\"event\":\"start\""));
        assert!(!line.contains("duration_ms"));
        h.update(&[finding(Severity::Warning, "a\"\nb")], 1_005);
        let end = h.close_all();
        assert!(format_line(&end[0]).contains("\"duration_ms\":1000"));
    }

    #[test]
    fn record_appends_to_the_file() {
        let dir = std::env::temp_dir().join(format!("diskwatch-findlog-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("findings.jsonl");
        record(&path, &[]).unwrap();
        assert!(!dir.exists(), "no change, no file");
        let mut h = FindingHistory::default();
        record(&path, &h.update(&[finding(Severity::Info, "a")], 1)).unwrap();
        record(&path, &h.close_all()).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap().lines().count(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
