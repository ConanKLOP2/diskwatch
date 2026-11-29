//! Long-term watchdog: notices I/O that is harmless second by second but wrong over minutes
//! (a service re-reading the same executable forever, a process that never stops writing) and
//! turns it into alerts the user can act on. Pure: it only reads the `Aggregator` it is shown.
//!
//! STATUS: interface skeleton. The behaviour documented on each item is the contract the GUI,
//! the CLI and the MCP server rely on; the watchdog work item fills in the bodies.

use crate::aggregate::Aggregator;
use crate::report::Severity;

/// Gives a human label to a process, e.g. `svchost.exe` -> `camsvc` (the services it hosts).
/// Implemented by the Windows layer; `NoLabels` is the neutral implementation.
pub trait ProcessLabeler {
    /// `Some("camsvc")` when there is something more precise than the image name.
    fn label(&self, pid: u32, image: &str) -> Option<String>;
}

/// A labeler that never has anything to add.
pub struct NoLabels;

impl ProcessLabeler for NoLabels {
    fn label(&self, _pid: u32, _image: &str) -> Option<String> {
        None
    }
}

/// Thresholds. The defaults are the product defaults; every value is a named, documented knob.
#[derive(Debug, Clone)]
pub struct WatchConfig {
    /// Length of the long window in seconds (default 300 = 5 minutes).
    pub window_secs: u64,
    /// A process whose average rate over the window reaches this (bytes per second) is worth a
    /// Warning (default 2 MiB/s) ...
    pub sustained_warn_bps: f64,
    /// ... or a Critical (default 20 MiB/s).
    pub sustained_crit_bps: f64,
    /// ... but only when it was active in at least this fraction of the window's seconds
    /// (default 0.8): a one-off copy is not "sustained".
    pub min_active_fraction: f64,
    /// A (process, file) pair that READ at least this many bytes over the window is a
    /// repeated-read candidate (default 256 MiB).
    pub repeat_read_bytes: u64,
    /// When the file size is known, flag a repeated read once the bytes read are at least this
    /// many times the file size (default 10.0). Without a size, `repeat_read_bytes` alone decides.
    pub repeat_read_ratio: f64,
    /// An alert that was dismissed stays quiet for this many seconds (default 3600).
    pub snooze_secs: u64,
    /// Keep at most this many (disk, process) and (process, file) series (default 500);
    /// the quietest are dropped first. Memory must stay bounded under any load.
    pub max_series: usize,
}

impl Default for WatchConfig {
    fn default() -> Self {
        Self {
            window_secs: 300,
            sustained_warn_bps: 2.0 * 1024.0 * 1024.0,
            sustained_crit_bps: 20.0 * 1024.0 * 1024.0,
            min_active_fraction: 0.8,
            repeat_read_bytes: 256 * 1024 * 1024,
            repeat_read_ratio: 10.0,
            snooze_secs: 3600,
            max_series: 500,
        }
    }
}

/// Something the user should look at.
#[derive(Debug, Clone, PartialEq)]
pub struct Alert {
    /// Stable identity, e.g. `sustained_io:0:svchost.exe:camsvc` or
    /// `repeated_read:0:svchost.exe:C:\Program Files\X\x.exe`. Used to de-duplicate and to
    /// dismiss. Never changes while the same situation lasts.
    pub key: String,
    pub severity: Severity,
    /// `sustained_io` or `repeated_read`.
    pub code: &'static str,
    pub disk: u32,
    /// Process image name, e.g. `svchost.exe`.
    pub process: String,
    pub pid: u32,
    /// What `ProcessLabeler` said (hosted service names), when it said something.
    pub label: Option<String>,
    /// The file, for `repeated_read`.
    pub file: Option<String>,
    pub title: String,
    /// Numbers and duration: what was observed, in plain English.
    pub detail: String,
    /// What the user can try. Text only: diskwatch never runs it. `None` when there is no
    /// specific advice.
    pub suggestion: Option<String>,
    /// Milliseconds timestamps (the clock passed to `observe`).
    pub first_seen_ms: u64,
    pub last_seen_ms: u64,
}

/// Watches the aggregator over time. Call `observe` about once per second.
pub struct Watchdog {
    cfg: WatchConfig,
    // internal state is added by the work item
}

impl Watchdog {
    pub fn new(cfg: WatchConfig) -> Self {
        Self { cfg }
    }

    pub fn config(&self) -> &WatchConfig {
        &self.cfg
    }

    /// Feed one tick. Reads the last second from `agg`, updates the long window and raises,
    /// updates or clears alerts. `file_size` returns the size of a file when cheaply known
    /// (never read the disk for it from here: the caller decides). Safe to call at any rate:
    /// a second is processed once, repeated calls within the same second do nothing.
    pub fn observe(
        &mut self,
        _now_ms: u64,
        _agg: &Aggregator,
        _labeler: &dyn ProcessLabeler,
        _file_size: &dyn Fn(&str) -> Option<u64>,
    ) {
        // TODO(watchdog work item)
    }

    /// Currently active alerts: critical first, then by how long they have lasted (longest
    /// first), then by key. Dismissed (snoozed) alerts are not returned.
    pub fn alerts(&self) -> Vec<Alert> {
        Vec::new() // TODO(watchdog work item)
    }

    /// Alerts raised since the previous call (new keys only, or an alert that escalated to a
    /// higher severity). Used to notify the user exactly once per event.
    pub fn take_new(&mut self) -> Vec<Alert> {
        Vec::new() // TODO(watchdog work item)
    }

    /// The user dismissed this alert: hide it for `snooze_secs`. Unknown keys are ignored.
    pub fn dismiss(&mut self, _key: &str, _now_ms: u64) {
        // TODO(watchdog work item)
    }

    /// Never alert about this process image name again (case-insensitive), e.g. a backup tool
    /// the user knows is heavy. Kept in memory only.
    pub fn ignore_process(&mut self, _image: &str) {
        // TODO(watchdog work item)
    }
}
