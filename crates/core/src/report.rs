//! A point-in-time report of what every disk is doing: the single data structure shared by the
//! local anomaly detector, the MCP server and the AI analysis. Pure data, no I/O.
//!
//! STATUS: interface skeleton. `analyze` and `redact` are implemented by the anomaly work item;
//! their documented behaviour is the contract other crates rely on.

use crate::aggregate::{FileRow, ProcessRow};

/// What one disk is doing over the report window.
#[derive(Debug, Clone, PartialEq)]
pub struct DiskReport {
    pub disk: u32,
    /// Drive letters, e.g. `C: D:` (may be empty).
    pub label: String,
    pub read_bps: f64,
    pub write_bps: f64,
    /// Average queue length (PDH).
    pub queue: f64,
    /// Physical response time in milliseconds (PDH `Avg. Disk sec/Transfer`).
    pub latency_ms: f64,
    /// Percentage of time the disk was busy, `None` when unknown.
    pub active_percent: Option<f64>,
    pub free_bytes: Option<u64>,
    pub total_bytes: Option<u64>,
    /// `(read, write)` bytes per second, one entry per second, oldest first.
    pub history: Vec<(f64, f64)>,
    /// Empty when the ETW collector is not running (no administrator rights).
    pub top_processes: Vec<ProcessRow>,
    pub top_files: Vec<FileRow>,
}

/// Everything known at one instant.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Report {
    /// Length of the averaging window used for the process and file rows, in seconds.
    pub window_secs: u64,
    pub disks: Vec<DiskReport>,
    /// True when process and file data are present (ETW running).
    pub etw_available: bool,
    /// Events the collector lost, could not name or could not map to a disk.
    pub lost_events: u64,
    pub unnamed_events: u64,
    pub unmapped_events: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Info,
    Warning,
    Critical,
}

/// One thing the local detector noticed.
#[derive(Debug, Clone, PartialEq)]
pub struct Finding {
    pub severity: Severity,
    /// The disk it concerns, `None` for machine-wide findings.
    pub disk: Option<u32>,
    /// Stable machine-readable code, e.g. `high_active_time`, `low_free_space`.
    pub code: &'static str,
    pub title: String,
    pub detail: String,
}

/// How much of a file path may leave the machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PathDetail {
    /// No file rows at all (default: file names reveal what the user does).
    #[default]
    None,
    /// Only the drive letter and the extension, e.g. `C:\*.mkv`.
    Extension,
    /// Full paths.
    Full,
}

/// What `redact` keeps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Redaction {
    pub paths: PathDetail,
    /// Keep process names (`chrome.exe`); when false they become `process-1`, `process-2`...
    pub process_names: bool,
}

impl Default for Redaction {
    /// The safe default: no file paths, process names kept.
    fn default() -> Self {
        Self {
            paths: PathDetail::None,
            process_names: true,
        }
    }
}

/// Run the local anomaly rules over a report. Pure and deterministic; findings are sorted by
/// severity (critical first), then disk, then code. See `anomaly` rules in the work item.
pub fn analyze(_report: &Report) -> Vec<Finding> {
    Vec::new() // TODO(anomaly work item)
}

/// A copy of the report that is safe to send elsewhere under `r`. Never adds information.
pub fn redact(report: &Report, _r: Redaction) -> Report {
    report.clone() // TODO(anomaly work item)
}
