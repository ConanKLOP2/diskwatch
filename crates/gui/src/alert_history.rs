//! Alerts that are over: a Warning or Critical alert that cleared (or was dismissed) stays listed
//! under "Earlier alerts" with its start and end time, so a problem that came and went while
//! nobody looked is still visible. In memory only and bounded; the on-disk record is the alert
//! log (`core::alert_log`, D34).

use diskwatch_core::report::Severity;
use diskwatch_core::watch::Alert;

/// At most this many entries are kept; the oldest finished ones go first.
pub const HISTORY_CAP: usize = 200;

#[derive(Debug, Clone, PartialEq)]
pub struct HistoryEntry {
    /// The last copy of the alert (its text and numbers as last seen).
    pub alert: Alert,
    /// The highest severity it reached.
    pub peak: Severity,
    /// When it was first seen and when it went away (Unix ms); `None` while active.
    pub started_ms: u64,
    pub ended_ms: Option<u64>,
}

#[derive(Debug, Clone, Default)]
pub struct AlertHistory {
    entries: Vec<HistoryEntry>,
}

impl AlertHistory {
    /// Feed the active alerts of this frame. A new key opens an entry, an open entry is
    /// refreshed (peak severity kept), an open entry whose key is gone is closed at `now_ms`.
    /// The same key coming back after it ended opens a new entry. Info alerts are not kept.
    pub fn update(&mut self, active: &[Alert], now_ms: u64) {
        for a in active.iter().filter(|a| a.severity >= Severity::Warning) {
            match self
                .entries
                .iter_mut()
                .find(|e| e.ended_ms.is_none() && e.alert.key == a.key)
            {
                Some(e) => {
                    e.peak = e.peak.max(a.severity);
                    e.alert = a.clone();
                }
                None => self.entries.push(HistoryEntry {
                    alert: a.clone(),
                    peak: a.severity,
                    started_ms: a.first_seen_ms.min(now_ms),
                    ended_ms: None,
                }),
            }
        }
        for e in self.entries.iter_mut().filter(|e| e.ended_ms.is_none()) {
            if !active.iter().any(|a| a.key == e.alert.key) {
                e.ended_ms = Some(now_ms.max(e.started_ms));
            }
        }
        while self.entries.len() > HISTORY_CAP {
            // Oldest finished entry first; only when everything is still active, the oldest.
            let i = self
                .entries
                .iter()
                .position(|e| e.ended_ms.is_some())
                .unwrap_or(0);
            self.entries.remove(i);
        }
    }

    /// Finished entries, most recently ended first.
    pub fn ended(&self) -> Vec<&HistoryEntry> {
        let mut v: Vec<&HistoryEntry> = self
            .entries
            .iter()
            .filter(|e| e.ended_ms.is_some())
            .collect();
        v.sort_by(|a, b| b.ended_ms.cmp(&a.ended_ms).then(b.peak.cmp(&a.peak)));
        v
    }

    /// Forget the finished entries (the active ones stay).
    pub fn clear_ended(&mut self) {
        self.entries.retain(|e| e.ended_ms.is_none());
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.entries.len()
    }
}

/// Local wall-clock time of a Unix ms timestamp: `2026-11-30 23:05:12`.
pub fn local_time(unix_ms: u64) -> String {
    match to_local(unix_ms) {
        Some(p) => format_parts(p),
        None => format!("{unix_ms} ms"),
    }
}

/// `(year, month, day, hour, minute, second)`.
type Parts = (u16, u16, u16, u16, u16, u16);

pub fn format_parts((y, mo, d, h, mi, s): Parts) -> String {
    format!("{y:04}-{mo:02}-{d:02} {h:02}:{mi:02}:{s:02}")
}

fn to_local(unix_ms: u64) -> Option<Parts> {
    use windows::Win32::Foundation::{FILETIME, SYSTEMTIME};
    use windows::Win32::System::Time::{FileTimeToSystemTime, SystemTimeToTzSpecificLocalTime};
    // 100 ns ticks since 1601-01-01.
    let ticks = unix_ms
        .checked_mul(10_000)?
        .checked_add(116_444_736_000_000_000)?;
    let ft = FILETIME {
        dwLowDateTime: ticks as u32,
        dwHighDateTime: (ticks >> 32) as u32,
    };
    let mut utc = SYSTEMTIME::default();
    let mut local = SYSTEMTIME::default();
    // SAFETY: both pointers refer to live, properly sized locals.
    unsafe {
        FileTimeToSystemTime(&ft, &mut utc).ok()?;
        SystemTimeToTzSpecificLocalTime(None, &utc, &mut local).ok()?;
    }
    Some((
        local.wYear,
        local.wMonth,
        local.wDay,
        local.wHour,
        local.wMinute,
        local.wSecond,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn alert(key: &str, sev: Severity, first: u64) -> Alert {
        Alert {
            key: key.to_string(),
            severity: sev,
            code: "sustained_io",
            disk: 0,
            process: "System".to_string(),
            pid: 4,
            label: None,
            file: None,
            title: format!("title {key}"),
            detail: "detail".to_string(),
            suggestion: None,
            first_seen_ms: first,
            last_seen_ms: first,
        }
    }

    #[test]
    fn an_alert_that_goes_away_is_kept_with_its_times() {
        let mut h = AlertHistory::default();
        h.update(&[alert("a", Severity::Warning, 1_000)], 5_000);
        assert!(h.ended().is_empty(), "still active");
        h.update(&[], 9_000);
        let e = h.ended();
        assert_eq!(e.len(), 1);
        assert_eq!((e[0].started_ms, e[0].ended_ms), (1_000, Some(9_000)));
        assert_eq!(e[0].alert.key, "a");
    }

    #[test]
    fn peak_severity_and_latest_text_are_kept() {
        let mut h = AlertHistory::default();
        h.update(&[alert("a", Severity::Warning, 0)], 1);
        let mut crit = alert("a", Severity::Critical, 0);
        crit.detail = "worse".into();
        h.update(&[crit], 2);
        // falls back to warning, then ends: peak stays critical
        h.update(&[alert("a", Severity::Warning, 0)], 3);
        h.update(&[], 4);
        let e = h.ended();
        assert_eq!(e[0].peak, Severity::Critical);
        assert_eq!(e[0].alert.severity, Severity::Warning);
        assert_eq!(h.len(), 1, "one entry, not one per frame");
    }

    #[test]
    fn info_alerts_are_not_kept_and_a_returning_key_is_a_new_entry() {
        let mut h = AlertHistory::default();
        h.update(&[alert("i", Severity::Info, 0)], 1);
        h.update(&[], 2);
        assert!(h.ended().is_empty());
        h.update(&[alert("a", Severity::Warning, 0)], 3);
        h.update(&[], 4);
        h.update(&[alert("a", Severity::Warning, 10)], 10);
        h.update(&[], 20);
        let e = h.ended();
        assert_eq!(e.len(), 2);
        assert_eq!(e[0].ended_ms, Some(20), "newest first");
        assert_eq!(e[1].ended_ms, Some(4));
    }

    #[test]
    fn bounded_and_drops_the_oldest_finished_first() {
        let mut h = AlertHistory::default();
        for i in 0..HISTORY_CAP as u64 + 10 {
            let k = format!("k{i}");
            h.update(&[alert(&k, Severity::Warning, i)], i);
            h.update(&[], i);
        }
        assert_eq!(h.len(), HISTORY_CAP);
        let keys: Vec<&str> = h.ended().iter().map(|e| e.alert.key.as_str()).collect();
        assert!(!keys.contains(&"k0") && keys.contains(&"k209"));
        // an active entry survives even when the list is full of finished ones
        h.update(&[alert("live", Severity::Critical, 500)], 500);
        h.update(&[alert("live", Severity::Critical, 500)], 501);
        assert_eq!(h.len(), HISTORY_CAP);
        h.update(&[], 600);
        assert_eq!(h.ended()[0].alert.key, "live");
    }

    #[test]
    fn clear_keeps_active_entries() {
        let mut h = AlertHistory::default();
        h.update(&[alert("a", Severity::Warning, 0)], 1);
        h.update(&[alert("b", Severity::Warning, 0)], 2);
        h.clear_ended();
        assert!(h.ended().is_empty());
        assert_eq!(h.len(), 1, "b is still active");
    }

    #[test]
    fn time_format() {
        assert_eq!(format_parts((2026, 11, 30, 9, 5, 7)), "2026-11-30 09:05:07");
        // a real conversion gives the same shape
        let s = local_time(1_764_500_000_000);
        assert_eq!(s.len(), 19, "{s}");
        assert!(
            s.starts_with("2025-11-30")
                || s.starts_with("2025-11-29")
                || s.starts_with("2025-12-01"),
            "{s}"
        );
    }
}
