//! A point-in-time report of what every disk is doing: the single data structure shared by the
//! local anomaly detector, the MCP server and the AI analysis. Pure data, no I/O.
//!
//! `analyze` runs the local anomaly rules, `redact` strips what must not leave the machine.

use std::collections::HashMap;
use std::hash::Hash;
use std::sync::Arc;

use crate::aggregate::{FileRow, ProcessRow, OTHER, UNKNOWN_FILE};
use crate::model::{pid_text, NO_PID};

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
    /// The drive letters on this disk with their own numbers (empty when unknown). Their rows
    /// are a subset of the disk's rows; redaction treats them exactly like the disk's.
    pub volumes: Vec<VolumeReport>,
    /// File-level against physical bytes over the window (D67); `None` when ETW is not running
    /// or nothing is known. Numbers only.
    pub reconcile: Option<crate::reconcile::DiskGap>,
}

/// What one volume (drive letter) of a disk is doing over the report window.
/// The name is a drive letter only (`C:`), never a path.
#[derive(Debug, Clone, PartialEq)]
pub struct VolumeReport {
    /// Canonical drive letter, e.g. `C:`.
    pub volume: String,
    pub read_bps: f64,
    pub write_bps: f64,
    /// PDH `LogicalDisk` queue length, `None` when the counter is not available.
    pub queue: Option<f64>,
    /// PDH `LogicalDisk` response time in milliseconds, `None` when not available.
    pub latency_ms: Option<f64>,
    pub free_bytes: Option<u64>,
    pub total_bytes: Option<u64>,
    /// Empty when the ETW collector is not running (no administrator rights).
    pub top_processes: Vec<ProcessRow>,
    pub top_files: Vec<FileRow>,
    /// Kind of the volume and how many disks it spans (D70). Letters and words only; the
    /// default (`unknown`, 0) when the volume map could not say.
    pub note: crate::target::VolumeNote,
}

impl DiskReport {
    /// The volume with this drive letter (any case, `C` or `C:`), if the disk has it.
    pub fn volume(&self, letter: &str) -> Option<&VolumeReport> {
        let want = crate::volume::parse_volume_arg(letter)?;
        self.volumes
            .iter()
            .find(|v| v.volume.eq_ignore_ascii_case(&want))
    }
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

impl Severity {
    /// The lower-case word used in logs, on the wire and by the tools.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Critical => "critical",
        }
    }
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
    /// The facts behind `title` and `detail` (D63), so a front end can phrase them in its own
    /// language. The English strings are built from these very values (`FindingParams::title`
    /// and `detail`), so the two cannot drift. `None` for findings that did not come from the
    /// analyser (old peers, tests).
    pub params: Option<FindingParams>,
}

/// Which direction a `throughput_spike` is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpikeKind {
    Read,
    Write,
}

impl SpikeKind {
    /// `read` or `write`, the word used in the English text.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
        }
    }
}

/// What a `slow_file_response` is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlowKind {
    Process,
    File,
}

impl SlowKind {
    /// `process` or `file`, the word used in the English text.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Process => "process",
            Self::File => "file",
        }
    }
}

/// The numbers (and the few names) the English `title` and `detail` of a finding are built from
/// (D63), one variant per code the analyser can emit. Percentages, rates and sizes are as the
/// text shows them before rounding; rates are bytes per second, times are milliseconds or
/// seconds as named. A name is `None` when the privacy level hides it.
#[derive(Debug, Clone, PartialEq)]
pub enum FindingParams {
    /// `high_active_time`
    HighActiveTime {
        percent: f64,
        warn_percent: f64,
        crit_percent: f64,
    },
    /// `high_queue`
    HighQueue { queue: f64, warn: f64, crit: f64 },
    /// `high_latency`
    HighLatency { ms: f64, warn_ms: f64, crit_ms: f64 },
    /// `low_free_space`
    LowFreeSpace {
        free_bytes: u64,
        total_bytes: u64,
        /// Whole percent free (rounded down), as in the text.
        percent: u64,
        warn_percent: u64,
        crit_percent: u64,
    },
    /// `throughput_spike`
    ThroughputSpike {
        what: SpikeKind,
        recent_bps: f64,
        median_bps: f64,
        recent_secs: u64,
        earlier_secs: u64,
        factor: f64,
    },
    /// `dominant_process`
    DominantProcess {
        process: Option<String>,
        pid: u32,
        share_percent: u64,
        disk_bps: f64,
        window_secs: u64,
    },
    /// `slow_file_response`
    SlowResponse {
        kind: SlowKind,
        /// The process image or the file path.
        name: Option<String>,
        pid: u32,
        avg_ms: f64,
        ops: u64,
        threshold_ms: f64,
    },
    /// `data_quality`
    DataQuality {
        lost: u64,
        unnamed: u64,
        unmapped: u64,
    },
    /// `etw_unavailable`
    EtwUnavailable,
}

impl FindingParams {
    /// The stable `Finding::code` of this variant.
    pub fn code(&self) -> &'static str {
        match self {
            Self::HighActiveTime { .. } => "high_active_time",
            Self::HighQueue { .. } => "high_queue",
            Self::HighLatency { .. } => "high_latency",
            Self::LowFreeSpace { .. } => "low_free_space",
            Self::ThroughputSpike { .. } => "throughput_spike",
            Self::DominantProcess { .. } => "dominant_process",
            Self::SlowResponse { .. } => "slow_file_response",
            Self::DataQuality { .. } => "data_quality",
            Self::EtwUnavailable => "etw_unavailable",
        }
    }

    /// The English title. `disk` is the disk's display name (`Disk 0 (C:)`); the machine-wide
    /// codes ignore it. A hidden name reads as `a process` / `a file`.
    pub fn title(&self, disk: &str) -> String {
        match self {
            Self::HighActiveTime { .. } => format!("{disk}: high active time"),
            Self::HighQueue { .. } => format!("{disk}: long disk queue"),
            Self::HighLatency { .. } => format!("{disk}: high response time"),
            Self::LowFreeSpace { .. } => format!("{disk}: low free space"),
            Self::ThroughputSpike { what, .. } => {
                format!("{disk}: {} throughput spike", what.as_str())
            }
            Self::DominantProcess { process, .. } => format!(
                "{disk}: {} dominates the traffic",
                process.as_deref().unwrap_or("a process")
            ),
            Self::SlowResponse { kind, name, .. } => format!(
                "{disk}: slow response for {}",
                name.as_deref().unwrap_or(match kind {
                    SlowKind::Process => "a process",
                    SlowKind::File => "a file",
                })
            ),
            Self::DataQuality { .. } => "Some events could not be used".to_string(),
            Self::EtwUnavailable => "Process and file data is missing".to_string(),
        }
    }

    /// The English detail.
    pub fn detail(&self) -> String {
        match self {
            Self::HighActiveTime {
                percent,
                warn_percent,
                crit_percent,
            } => format!(
                "The disk was busy {percent:.1}% of the time (warning at {warn_percent}%, \
                 critical at {crit_percent}%)."
            ),
            Self::HighQueue { queue, warn, crit } => format!(
                "The average queue length is {queue:.1} (warning at {warn}, critical at {crit})."
            ),
            Self::HighLatency {
                ms,
                warn_ms,
                crit_ms,
            } => format!(
                "The average response time is {ms:.1} ms (warning at {warn_ms} ms, critical at \
                 {crit_ms} ms)."
            ),
            Self::LowFreeSpace {
                free_bytes,
                total_bytes,
                percent,
                warn_percent,
                crit_percent,
            } => format!(
                "Only {free_bytes} of {total_bytes} bytes are free ({percent}%; warning below \
                 {warn_percent}%, critical below {crit_percent}%)."
            ),
            Self::ThroughputSpike {
                what,
                recent_bps,
                median_bps,
                recent_secs,
                earlier_secs,
                factor,
            } => format!(
                "The {} rate averaged {:.1} MB/s over the last {recent_secs} seconds, versus a \
                 median of {:.1} MB/s over the {earlier_secs} seconds before (spike factor \
                 {factor}).",
                what.as_str(),
                recent_bps / MIB,
                median_bps / MIB,
            ),
            Self::DominantProcess {
                process,
                pid,
                share_percent,
                disk_bps,
                window_secs,
            } => format!(
                "{} (pid {}) caused {share_percent}% of the {:.1} MB/s this disk moved over \
                 the last {window_secs} seconds.",
                process.as_deref().unwrap_or("A process"),
                pid_text(*pid),
                disk_bps / MIB
            ),
            Self::SlowResponse {
                kind,
                name,
                pid,
                avg_ms,
                ops,
                threshold_ms,
            } => {
                let who = match name {
                    Some(n) => format!("The {} {n}", kind.as_str()),
                    None => format!("A {}", kind.as_str()),
                };
                format!(
                    "{who} (pid {}) averaged {avg_ms:.1} ms per operation over {ops} \
                     measured operations (threshold {threshold_ms} ms).",
                    pid_text(*pid)
                )
            }
            Self::DataQuality {
                lost,
                unnamed,
                unmapped,
            } => format!(
                "{lost} events were lost, {unnamed} had no file name and {unmapped} could not be \
                 mapped to a disk, so process and file totals may be incomplete."
            ),
            Self::EtwUnavailable => "The ETW collector is not running, so there is no per-process \
                 or per-file data. Run diskwatch as Administrator to enable it."
                .to_string(),
        }
    }

    /// The form that leaves the machine under `r` (D63): where redaction hides a name today,
    /// the name is dropped here too and only the numbers stay. A process name goes when
    /// `process_names` is off (a file path too: a copy that hides names carries none); a file
    /// path goes when the paths level kept no files.
    #[must_use]
    pub fn limited(&self, r: Redaction) -> Self {
        let mut p = self.clone();
        let hide_file = !r.process_names || r.paths == PathDetail::None;
        match &mut p {
            Self::DominantProcess { process, .. } if !r.process_names => *process = None,
            Self::SlowResponse { kind, name, .. } => {
                let hide = match kind {
                    SlowKind::Process => !r.process_names,
                    SlowKind::File => hide_file,
                };
                if hide {
                    *name = None;
                }
            }
            _ => {}
        }
        p
    }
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

impl PathDetail {
    /// The lower-case word used on the wire and by the tools.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Extension => "extension",
            Self::Full => "full",
        }
    }

    /// The inverse of `as_str`; `None` for any other text.
    pub fn from_word(word: &str) -> Option<Self> {
        [Self::None, Self::Extension, Self::Full]
            .into_iter()
            .find(|p| p.as_str() == word)
    }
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

// ---------------------------------------------------------------------------------------------
// Local anomaly rules
// ---------------------------------------------------------------------------------------------

const MIB: f64 = 1024.0 * 1024.0;

/// `high_active_time`: busy-time percentage for a warning / critical finding (inclusive).
pub const ACTIVE_WARN_PERCENT: f64 = 90.0;
pub const ACTIVE_CRIT_PERCENT: f64 = 98.0;
/// `high_queue`: average queue length (inclusive).
pub const QUEUE_WARN: f64 = 4.0;
pub const QUEUE_CRIT: f64 = 16.0;
/// `high_latency`: physical response time in milliseconds (inclusive).
pub const LATENCY_WARN_MS: f64 = 50.0;
pub const LATENCY_CRIT_MS: f64 = 200.0;
/// `low_free_space`: free space as a percentage of the volume size (strictly below).
pub const FREE_WARN_PERCENT: u64 = 10;
pub const FREE_CRIT_PERCENT: u64 = 5;
/// `throughput_spike`: seconds in the recent part of the history.
pub const SPIKE_RECENT_SECS: usize = 5;
/// `throughput_spike`: minimum seconds in the earlier part of the history.
pub const SPIKE_MIN_EARLIER_SECS: usize = 20;
/// `throughput_spike`: recent mean must be at least this multiple of the earlier median.
pub const SPIKE_FACTOR: f64 = 4.0;
/// `throughput_spike`: recent mean must be at least this many bytes per second.
pub const SPIKE_MIN_BPS: f64 = 10.0 * MIB;
/// `dominant_process`: share of the disk's bytes in percent (inclusive).
pub const DOMINANT_SHARE_PERCENT: u64 = 80;
/// `dominant_process`: the disk must move at least this many bytes per second in the window.
pub const DOMINANT_MIN_BPS: f64 = MIB;
/// `slow_file_response`: average response time in milliseconds (inclusive).
pub const SLOW_RESPONSE_MS: f64 = 100.0;
/// `slow_file_response`: minimum number of measured operations.
pub const SLOW_MIN_OPS: u64 = 5;

/// The numbers the local rules compare against. `Thresholds::default()` is exactly the named
/// constants above (tuned for rotating disks and SATA SSDs); `Profile::thresholds` gives other
/// presets. Values that make no sense (NaN, negative, warning above critical) are repaired by
/// `sanitized`, which every entry point applies, so a bad setting can never hide or flip a rule.
#[derive(Debug, Clone, PartialEq)]
pub struct Thresholds {
    pub active_warn_percent: f64,
    pub active_crit_percent: f64,
    pub queue_warn: f64,
    pub queue_crit: f64,
    pub latency_warn_ms: f64,
    pub latency_crit_ms: f64,
    pub free_warn_percent: u64,
    pub free_crit_percent: u64,
    pub spike_factor: f64,
    pub spike_min_bps: f64,
    pub slow_response_ms: f64,
}

impl Default for Thresholds {
    fn default() -> Self {
        Self {
            active_warn_percent: ACTIVE_WARN_PERCENT,
            active_crit_percent: ACTIVE_CRIT_PERCENT,
            queue_warn: QUEUE_WARN,
            queue_crit: QUEUE_CRIT,
            latency_warn_ms: LATENCY_WARN_MS,
            latency_crit_ms: LATENCY_CRIT_MS,
            free_warn_percent: FREE_WARN_PERCENT,
            free_crit_percent: FREE_CRIT_PERCENT,
            spike_factor: SPIKE_FACTOR,
            spike_min_bps: SPIKE_MIN_BPS,
            slow_response_ms: SLOW_RESPONSE_MS,
        }
    }
}

impl Thresholds {
    /// A usable copy: a non-finite or non-positive float falls back to the default; active
    /// percentages are capped at 100 and free percentages clamped to `1..=100`; a critical level
    /// on the wrong side of its warning level is set equal to it (raised, or lowered for free
    /// space); `spike_factor` is at least 1.
    pub fn sanitized(&self) -> Thresholds {
        let d = Thresholds::default();
        let pos = |v: f64, fallback: f64| {
            if v.is_finite() && v > 0.0 {
                v
            } else {
                fallback
            }
        };
        let pct = |v: f64, fallback: f64| pos(v, fallback).min(100.0);
        let warn_a = pct(self.active_warn_percent, d.active_warn_percent);
        let warn_q = pos(self.queue_warn, d.queue_warn);
        let warn_l = pos(self.latency_warn_ms, d.latency_warn_ms);
        let free_w = self.free_warn_percent.clamp(1, 100);
        Thresholds {
            active_warn_percent: warn_a,
            active_crit_percent: pct(self.active_crit_percent, d.active_crit_percent).max(warn_a),
            queue_warn: warn_q,
            queue_crit: pos(self.queue_crit, d.queue_crit).max(warn_q),
            latency_warn_ms: warn_l,
            latency_crit_ms: pos(self.latency_crit_ms, d.latency_crit_ms).max(warn_l),
            free_warn_percent: free_w,
            free_crit_percent: self.free_crit_percent.clamp(1, 100).min(free_w),
            spike_factor: pos(self.spike_factor, d.spike_factor).max(1.0),
            spike_min_bps: pos(self.spike_min_bps, d.spike_min_bps),
            slow_response_ms: pos(self.slow_response_ms, d.slow_response_ms),
        }
    }
}

fn tier(value: f64, warn: f64, crit: f64) -> Option<Severity> {
    // NaN fails both comparisons and yields `None`.
    if value >= crit {
        Some(Severity::Critical)
    } else if value >= warn {
        Some(Severity::Warning)
    } else {
        None
    }
}

/// Build a finding whose title and detail come from its params, in this one place.
fn finding(severity: Severity, disk: Option<&DiskReport>, params: FindingParams) -> Finding {
    let name = disk.map(disk_name).unwrap_or_default();
    Finding {
        severity,
        disk: disk.map(|d| d.disk),
        code: params.code(),
        title: params.title(&name),
        detail: params.detail(),
        params: Some(params),
    }
}

fn disk_name(d: &DiskReport) -> String {
    if d.label.is_empty() {
        format!("Disk {}", d.disk)
    } else {
        format!("Disk {} ({})", d.disk, d.label)
    }
}

/// Negative, NaN and infinite samples count as zero.
fn clean(v: f64) -> f64 {
    if v.is_finite() && v > 0.0 {
        v
    } else {
        0.0
    }
}

fn median(sorted: &[f64]) -> f64 {
    let n = sorted.len();
    if n == 0 {
        return 0.0;
    }
    let mid = n / 2;
    if n % 2 == 1 {
        sorted[mid]
    } else {
        (sorted[mid - 1] + sorted[mid]) / 2.0
    }
}

fn spike(
    d: &DiskReport,
    t: &Thresholds,
    what: SpikeKind,
    pick: impl Fn(&(f64, f64)) -> f64,
    out: &mut Vec<Finding>,
) {
    let Some(split) = d.history.len().checked_sub(SPIKE_RECENT_SECS) else {
        return;
    };
    if split < SPIKE_MIN_EARLIER_SECS {
        return;
    }
    let (earlier, recent) = d.history.split_at(split);
    let mut base: Vec<f64> = earlier.iter().map(|s| clean(pick(s))).collect();
    base.sort_by(f64::total_cmp);
    let med = median(&base);
    let mean = recent.iter().map(|s| clean(pick(s))).sum::<f64>() / SPIKE_RECENT_SECS as f64;
    if mean >= t.spike_min_bps && mean >= t.spike_factor * med {
        out.push(finding(
            Severity::Warning,
            Some(d),
            FindingParams::ThroughputSpike {
                what,
                recent_bps: mean,
                median_bps: med,
                recent_secs: u64::try_from(SPIKE_RECENT_SECS).unwrap_or(u64::MAX),
                earlier_secs: u64::try_from(earlier.len()).unwrap_or(u64::MAX),
                factor: t.spike_factor,
            },
        ));
    }
}

fn dominant(d: &DiskReport, window: u64, out: &mut Vec<Finding>) {
    if window == 0 {
        return;
    }
    let total = d.top_processes.iter().fold(0u128, |a, p| {
        a.saturating_add(u128::from(p.counters.bytes()))
    });
    if total == 0 {
        return;
    }
    // Precision loss above 2^53 is irrelevant for a rate threshold.
    let bps = total as f64 / window as f64;
    if bps < DOMINANT_MIN_BPS {
        return;
    }
    // Which of equal maxima wins does not matter: a tie cannot reach the share threshold.
    // `<other>` counts in the total but is many processes, so it is never the one named.
    let named = d.top_processes.iter().filter(|p| &*p.process != OTHER);
    let Some(top) = named.max_by_key(|p| p.counters.bytes()) else {
        return;
    };
    let tb = top.counters.bytes();
    if u128::from(tb) * 100 >= total.saturating_mul(u128::from(DOMINANT_SHARE_PERCENT)) {
        let share = u128::from(tb) * 100 / total;
        out.push(finding(
            Severity::Info,
            Some(d),
            FindingParams::DominantProcess {
                process: Some(top.process.to_string()),
                pid: top.pid,
                share_percent: u64::try_from(share).unwrap_or(100),
                disk_bps: bps,
                window_secs: window,
            },
        ));
    }
}

fn slow(d: &DiskReport, t: &Thresholds, out: &mut Vec<Finding>) {
    let mut check = |kind: SlowKind, name: &str, pid: u32, c: &crate::model::Counters| {
        // A folded row is no one process or file that could be slow.
        if name == OTHER || c.latency_ops < SLOW_MIN_OPS {
            return;
        }
        if let Some(ms) = c.avg_latency_ms() {
            if ms >= t.slow_response_ms {
                out.push(finding(
                    Severity::Warning,
                    Some(d),
                    FindingParams::SlowResponse {
                        kind,
                        name: Some(name.to_string()),
                        pid,
                        avg_ms: ms,
                        ops: c.latency_ops,
                        threshold_ms: t.slow_response_ms,
                    },
                ));
            }
        }
    };
    for p in &d.top_processes {
        check(SlowKind::Process, &p.process, p.pid, &p.counters);
    }
    for f in &d.top_files {
        check(SlowKind::File, &f.path, f.pid, &f.counters);
    }
}

fn analyze_disk(d: &DiskReport, window: u64, t: &Thresholds, out: &mut Vec<Finding>) {
    if let Some(p) = d.active_percent {
        if let Some(sev) = tier(p, t.active_warn_percent, t.active_crit_percent) {
            out.push(finding(
                sev,
                Some(d),
                FindingParams::HighActiveTime {
                    percent: p,
                    warn_percent: t.active_warn_percent,
                    crit_percent: t.active_crit_percent,
                },
            ));
        }
    }
    if let Some(sev) = tier(d.queue, t.queue_warn, t.queue_crit) {
        out.push(finding(
            sev,
            Some(d),
            FindingParams::HighQueue {
                queue: d.queue,
                warn: t.queue_warn,
                crit: t.queue_crit,
            },
        ));
    }
    if let Some(sev) = tier(d.latency_ms, t.latency_warn_ms, t.latency_crit_ms) {
        out.push(finding(
            sev,
            Some(d),
            FindingParams::HighLatency {
                ms: d.latency_ms,
                warn_ms: t.latency_warn_ms,
                crit_ms: t.latency_crit_ms,
            },
        ));
    }
    if let (Some(free), Some(total)) = (d.free_bytes, d.total_bytes) {
        if total > 0 {
            let f = u128::from(free) * 100;
            let sev = if f < u128::from(total) * u128::from(t.free_crit_percent) {
                Some(Severity::Critical)
            } else if f < u128::from(total) * u128::from(t.free_warn_percent) {
                Some(Severity::Warning)
            } else {
                None
            };
            if let Some(sev) = sev {
                let pct = f / u128::from(total);
                out.push(finding(
                    sev,
                    Some(d),
                    FindingParams::LowFreeSpace {
                        free_bytes: free,
                        total_bytes: total,
                        percent: u64::try_from(pct).unwrap_or(100),
                        warn_percent: t.free_warn_percent,
                        crit_percent: t.free_crit_percent,
                    },
                ));
            }
        }
    }
    spike(d, t, SpikeKind::Read, |s| s.0, out);
    spike(d, t, SpikeKind::Write, |s| s.1, out);
    dominant(d, window, out);
    slow(d, t, out);
}

/// Run the local anomaly rules over a report. Pure and deterministic; findings are sorted by
/// severity (critical first), then disk (machine-wide last), then code.
///
/// The `title` and `detail` of a finding quote process names, pids and file paths found in the
/// report, so findings are as sensitive as the report they come from. Findings that leave the
/// machine must come from `analyze_redacted` (or from `analyze` run on an already redacted
/// report), never from `analyze` on the raw report.
pub fn analyze(report: &Report) -> Vec<Finding> {
    analyze_with(report, &Thresholds::default())
}

/// `analyze` with the given thresholds (repaired by `Thresholds::sanitized` first).
pub fn analyze_with(report: &Report, thresholds: &Thresholds) -> Vec<Finding> {
    let t = thresholds.sanitized();
    let mut out = Vec::new();
    for d in &report.disks {
        analyze_disk(d, report.window_secs, &t, &mut out);
    }
    let lost = report.lost_events;
    let unknown = report.unnamed_events.saturating_add(report.unmapped_events);
    if lost > 0 || unknown > 0 {
        out.push(finding(
            Severity::Info,
            None,
            FindingParams::DataQuality {
                lost,
                unnamed: report.unnamed_events,
                unmapped: report.unmapped_events,
            },
        ));
    }
    if !report.etw_available {
        out.push(finding(Severity::Info, None, FindingParams::EtwUnavailable));
    }
    out.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then(a.disk.is_none().cmp(&b.disk.is_none()))
            .then(a.disk.cmp(&b.disk))
            .then(a.code.cmp(b.code))
    });
    out
}

/// Findings that are safe to send elsewhere under `r`: the rules run on `redact(report, r)`, so
/// no title or detail can quote a path or process name that the redaction removed. Rules that
/// need removed data (for example `slow_file_response` on files when no paths are kept) simply
/// do not fire.
pub fn analyze_redacted(report: &Report, r: Redaction) -> Vec<Finding> {
    analyze_redacted_with(report, r, &Thresholds::default())
}

/// `analyze_redacted` with the given thresholds.
///
/// The params are limited to what the text of the same finding shows (`limit_finding_params`).
pub fn analyze_redacted_with(report: &Report, r: Redaction, t: &Thresholds) -> Vec<Finding> {
    let mut f = analyze_with(&redact(report, r), t);
    limit_finding_params(&mut f, r);
    f
}

/// Shrink the params of findings that leave the machine under `r` (D63, see
/// `FindingParams::limited`). Titles and details are not touched: they came from a report that
/// was already redacted.
pub fn limit_finding_params(findings: &mut [Finding], r: Redaction) {
    for f in findings {
        f.params = f.params.as_ref().map(|p| p.limited(r));
    }
}

// ---------------------------------------------------------------------------------------------
// Redaction
// ---------------------------------------------------------------------------------------------

/// Longest extension (in bytes) that is kept; anything longer or odd is dropped.
const MAX_EXT_LEN: usize = 16;

/// `C:\dir\Movie.MKV` -> `C:\*.mkv`; no extension -> `C:\*`; no drive letter -> `*`. This is
/// the only form of a path that `PathDetail::Extension` lets out.
pub fn extension_path(path: &str) -> String {
    let b = path.as_bytes();
    if !(b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':') {
        return "*".to_string();
    }
    let drive = b[0].to_ascii_uppercase() as char;
    let name = path.rsplit(['\\', '/']).next().unwrap_or("");
    // A leading dot alone (`.gitignore`) is a name, not an extension.
    let ext = match name.rfind('.') {
        Some(i) if i > 0 => &name[i + 1..],
        _ => "",
    };
    if !ext.is_empty() && ext.len() <= MAX_EXT_LEN && ext.bytes().all(|c| c.is_ascii_alphanumeric())
    {
        format!("{drive}:\\*.{}", ext.to_ascii_lowercase())
    } else {
        format!("{drive}:\\*")
    }
}

/// Cut a process table (heaviest first) to `n` rows without losing bytes: the rows that do not
/// fit, and an `<other>` row already there, become one `<other>` row at the end. Shares are
/// computed over a report's rows, so a table that is simply truncated overstates them.
pub fn fold_processes(mut rows: Vec<ProcessRow>, n: usize) -> Vec<ProcessRow> {
    if rows.len() <= n {
        return rows;
    }
    let Some(keep) = n.checked_sub(1) else {
        return Vec::new();
    };
    // taken out before the cut, so that a heavy one does not take the place of a named row
    let folded = rows.iter().position(|p| &*p.process == OTHER);
    let folded = folded.map(|i| rows.remove(i));
    let mut rest = rows.split_off(keep.min(rows.len()));
    rest.extend(folded);
    let mut counters = crate::model::Counters::default();
    for p in &rest {
        counters.merge(&p.counters);
    }
    rows.push(ProcessRow {
        pid: 0,
        process: Arc::from(OTHER),
        counters,
    });
    rows
}

/// `<unknown>` and `<other>` stand for bytes of no one process or file: they are not names, so
/// redaction neither hides nor renumbers them.
fn is_fixed_word(s: &str) -> bool {
    s == UNKNOWN_FILE || s == OTHER
}

/// Merge rows with the same key, keeping the order of first appearance.
fn merge_by<R, K: Hash + Eq>(
    rows: Vec<R>,
    key: impl Fn(&R) -> K,
    counters: impl Fn(&mut R) -> &mut crate::model::Counters,
) -> Vec<R> {
    let mut index: HashMap<K, usize> = HashMap::new();
    let mut out: Vec<R> = Vec::new();
    for mut r in rows {
        let k = key(&r);
        match index.get(&k) {
            Some(&i) => counters(&mut out[i]).merge(counters(&mut r)),
            None => {
                index.insert(k, out.len());
                out.push(r);
            }
        }
    }
    out
}

/// Merge file rows that became equal and rank them by bytes again.
fn merge_and_sort_files(files: &mut Vec<FileRow>) {
    *files = merge_by(
        std::mem::take(files),
        |f| (f.path.clone(), f.pid, f.process.clone()),
        |f| &mut f.counters,
    );
    files.sort_by_key(|f| std::cmp::Reverse(f.counters.bytes()));
}

/// Every (processes, files) table of the report: each disk's, then its volumes'.
fn row_sets(disks: &mut [DiskReport]) -> Vec<(&mut Vec<ProcessRow>, &mut Vec<FileRow>)> {
    let mut sets = Vec::new();
    for d in disks.iter_mut() {
        sets.push((&mut d.top_processes, &mut d.top_files));
        for v in d.volumes.iter_mut() {
            sets.push((&mut v.top_processes, &mut v.top_files));
        }
    }
    sets
}

fn anonymise_processes(disks: &mut [DiskReport]) {
    // Step 1: forget pids and merge, so that the renaming below is a plain relabelling and the
    // result is stable when redacted again.
    for (procs, files) in row_sets(disks) {
        // `NO_PID` is no process id: it stays, so that such a row is not read as pid 0.
        for p in procs.iter_mut().filter(|p| p.pid != NO_PID) {
            p.pid = 0;
        }
        for f in files.iter_mut().filter(|f| f.pid != NO_PID) {
            f.pid = 0;
        }
        let before = procs.len();
        *procs = merge_by(
            std::mem::take(procs),
            |p| (p.pid, p.process.clone()),
            |p| &mut p.counters,
        );
        // Rows that were added together may now outweigh the ones above them: a reader that
        // keeps only the first rows must not lose them. Untouched tables keep their order.
        if procs.len() < before {
            procs.sort_by_key(|p| std::cmp::Reverse(p.counters.bytes()));
        }
        merge_and_sort_files(files);
    }
    // Step 2: number the names by first appearance: the processes of the whole report first,
    // then its files, the disks' own tables before the volumes' (which repeat the same names).
    let mut numbers: HashMap<Arc<str>, Arc<str>> = HashMap::new();
    let vols = || disks.iter().flat_map(|d| d.volumes.iter());
    let names = disks
        .iter()
        .flat_map(|d| d.top_processes.iter().map(|p| p.process.clone()))
        .chain(
            disks
                .iter()
                .flat_map(|d| d.top_files.iter().map(|f| f.process.clone())),
        )
        .chain(vols().flat_map(|v| v.top_processes.iter().map(|p| p.process.clone())))
        .chain(vols().flat_map(|v| v.top_files.iter().map(|f| f.process.clone())));
    for n in names {
        if !is_fixed_word(&n) && !numbers.contains_key(&n) {
            let label: Arc<str> = Arc::from(format!("process-{}", numbers.len().saturating_add(1)));
            numbers.insert(n, label);
        }
    }
    for (procs, files) in row_sets(disks) {
        for p in procs.iter_mut() {
            if let Some(n) = numbers.get(&p.process) {
                p.process = n.clone();
            }
        }
        for f in files.iter_mut() {
            if let Some(n) = numbers.get(&f.process) {
                f.process = n.clone();
            }
        }
    }
}

/// A copy of the report that is safe to send elsewhere under `r`. Never adds information.
pub fn redact(report: &Report, r: Redaction) -> Report {
    let mut out = report.clone();
    for (_, files) in row_sets(&mut out.disks) {
        match r.paths {
            PathDetail::None => files.clear(),
            PathDetail::Extension => {
                for f in files.iter_mut().filter(|f| !is_fixed_word(&f.path)) {
                    f.path = Arc::from(extension_path(&f.path));
                }
                merge_and_sort_files(files);
            }
            PathDetail::Full => {}
        }
    }
    if !r.process_names {
        anonymise_processes(&mut out.disks);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Counters;
    use crate::profile::Profile;

    const M: f64 = MIB;

    fn disk(n: u32) -> DiskReport {
        DiskReport {
            reconcile: None,
            volumes: vec![],
            disk: n,
            label: "C:".into(),
            read_bps: 0.0,
            write_bps: 0.0,
            queue: 0.0,
            latency_ms: 0.0,
            active_percent: Some(0.0),
            free_bytes: Some(500),
            total_bytes: Some(1000),
            history: vec![],
            top_processes: vec![],
            top_files: vec![],
        }
    }

    fn report(d: DiskReport) -> Report {
        Report {
            window_secs: 10,
            disks: vec![d],
            etw_available: true,
            ..Report::default()
        }
    }

    fn codes(r: &Report) -> Vec<(&'static str, Severity)> {
        analyze(r).iter().map(|f| (f.code, f.severity)).collect()
    }

    fn counters(read: u64, write: u64) -> Counters {
        Counters {
            read_bytes: read,
            write_bytes: write,
            read_ops: 1,
            write_ops: 1,
            ..Counters::default()
        }
    }

    #[test]
    fn folded_rows_keep_their_bytes_and_are_never_the_one_blamed() {
        // one process of 100 MiB and 119 of 1 MiB, cut to 20 rows: 45 %, not 84 %
        let mut rows = vec![prow(1, "big.exe", 100 * 1024 * 1024)];
        rows.extend((2..121).map(|i| prow(i, "cl.exe", 1024 * 1024)));
        let mut d = disk(0);
        d.top_processes = fold_processes(rows.clone(), 20);
        assert_eq!(d.top_processes.len(), 20);
        let sum: u64 = d.top_processes.iter().map(|p| p.counters.bytes()).sum();
        assert_eq!(sum, 219 * 1024 * 1024);
        assert!(!codes(&report(d)).iter().any(|c| c.0 == "dominant_process"));
        // an `<other>` row already there is merged, not listed twice
        let had = vec![prow(0, OTHER, 9), prow(1, "a", 5), prow(2, "b", 1)];
        let got = fold_processes(had, 2);
        let got: Vec<(&str, u64)> = got
            .iter()
            .map(|p| (&*p.process, p.counters.bytes()))
            .collect();
        assert_eq!(got, [("a", 5), (OTHER, 10)]);
        assert_eq!(fold_processes(rows.clone(), 120), rows);
        assert!(fold_processes(rows, 0).is_empty());
    }

    #[test]
    fn the_folded_row_is_neither_dominant_nor_slow() {
        let mut d = disk(0);
        d.top_processes = vec![prow(0, OTHER, 900 * 1024 * 1024), prow(1, "a.exe", 1)];
        d.top_processes[0].counters.latency_ops = 1000;
        d.top_processes[0].counters.latency_us_sum = 1_000_000_000;
        assert!(codes(&report(d)).is_empty());
    }

    #[test]
    fn redaction_keeps_the_words_for_unnamed_and_folded_bytes() {
        let mut d = disk(0);
        d.top_processes = vec![
            prow(NO_PID, UNKNOWN_FILE, 30),
            prow(0, OTHER, 20),
            prow(7, "a.exe", 10),
        ];
        d.top_files = vec![
            frow(UNKNOWN_FILE, NO_PID, UNKNOWN_FILE, 30),
            frow(OTHER, 0, OTHER, 20),
            frow(r"\\host\share\a.txt", 7, "a.exe", 10),
        ];
        let out = redact(
            &report(d),
            Redaction {
                paths: PathDetail::Extension,
                process_names: false,
            },
        );
        let procs: Vec<(&str, u32)> = out.disks[0]
            .top_processes
            .iter()
            .map(|p| (&*p.process, p.pid))
            .collect();
        assert_eq!(
            procs,
            [(UNKNOWN_FILE, NO_PID), (OTHER, 0), ("process-1", 0)]
        );
        let files: Vec<(&str, &str)> = out.disks[0]
            .top_files
            .iter()
            .map(|f| (&*f.path, &*f.process))
            .collect();
        assert_eq!(
            files,
            [
                (UNKNOWN_FILE, UNKNOWN_FILE),
                (OTHER, OTHER),
                ("*", "process-1")
            ]
        );
    }

    #[test]
    fn hidden_names_rank_the_merged_processes_again() {
        let mut d = disk(0);
        d.top_processes = vec![
            prow(9, "b.exe", 500),
            prow(1, "a.exe", 300),
            prow(2, "a.exe", 300),
        ];
        let off = Redaction {
            process_names: false,
            ..Redaction::default()
        };
        let rows = &redact(&report(d.clone()), off).disks[0].top_processes;
        let bytes: Vec<u64> = rows.iter().map(|p| p.counters.bytes()).collect();
        assert_eq!(bytes, [600, 500]);
        // nothing merged: the order given stays
        d.top_processes = vec![prow(1, "a.exe", 100), prow(2, "b.exe", 900)];
        let rows = &redact(&report(d), off).disks[0].top_processes;
        let bytes: Vec<u64> = rows.iter().map(|p| p.counters.bytes()).collect();
        assert_eq!(bytes, [100, 900]);
    }

    fn prow(pid: u32, name: &str, bytes: u64) -> ProcessRow {
        ProcessRow {
            pid,
            process: Arc::from(name),
            counters: counters(bytes, 0),
        }
    }

    fn frow(path: &str, pid: u32, name: &str, bytes: u64) -> FileRow {
        FileRow {
            path: Arc::from(path),
            pid,
            process: Arc::from(name),
            counters: counters(bytes, 0),
        }
    }

    /// Check a threshold rule: nothing just below, `warn` at the warning threshold, `crit` at
    /// the critical one, and still critical above.
    fn check_tiers(
        code: &str,
        set: impl Fn(&mut DiskReport, f64),
        below_warn: f64,
        warn: f64,
        below_crit: f64,
        crit: f64,
        above: f64,
    ) {
        let run = |v: f64| {
            let mut d = disk(0);
            set(&mut d, v);
            let r = report(d);
            analyze(&r)
                .into_iter()
                .filter(|f| f.code == code)
                .map(|f| f.severity)
                .collect::<Vec<_>>()
        };
        assert!(run(below_warn).is_empty(), "{code} below warn");
        assert_eq!(run(warn), vec![Severity::Warning], "{code} at warn");
        assert_eq!(
            run(below_crit),
            vec![Severity::Warning],
            "{code} below crit"
        );
        assert_eq!(run(crit), vec![Severity::Critical], "{code} at crit");
        assert_eq!(run(above), vec![Severity::Critical], "{code} above crit");
    }

    #[test]
    fn healthy_idle_disk_has_no_finding() {
        assert!(analyze(&report(disk(0))).is_empty());
    }

    #[test]
    fn active_time_thresholds() {
        check_tiers(
            "high_active_time",
            |d, v| d.active_percent = Some(v),
            89.9,
            90.0,
            97.9,
            98.0,
            100.0,
        );
        let mut d = disk(0);
        d.active_percent = None;
        assert!(analyze(&report(d)).is_empty());
    }

    #[test]
    fn queue_thresholds() {
        check_tiers("high_queue", |d, v| d.queue = v, 3.9, 4.0, 15.9, 16.0, 40.0);
    }

    #[test]
    fn latency_thresholds() {
        check_tiers(
            "high_latency",
            |d, v| d.latency_ms = v,
            49.9,
            50.0,
            199.9,
            200.0,
            500.0,
        );
    }

    fn finding_codes(t: &Thresholds, d: DiskReport) -> Vec<(&'static str, Severity)> {
        analyze_with(&report(d), t)
            .iter()
            .map(|f| (f.code, f.severity))
            .collect()
    }

    #[test]
    fn default_thresholds_give_the_same_findings_as_analyze() {
        let mut d = disk(0);
        d.queue = 20.0;
        d.latency_ms = 60.0;
        assert_eq!(
            analyze_with(&report(d.clone()), &Thresholds::default()),
            analyze(&report(d))
        );
    }

    #[test]
    fn custom_thresholds_move_the_boundaries_and_the_text() {
        let t = Thresholds {
            queue_warn: 8.0,
            queue_crit: 32.0,
            latency_warn_ms: 30.0,
            latency_crit_ms: 100.0,
            ..Thresholds::default()
        };
        let mut d = disk(0);
        d.queue = 21.8; // Critical by default
        d.latency_ms = 71.3; // Warning by default, still Warning here
        assert_eq!(
            codes(&report(d.clone())),
            [
                ("high_queue", Severity::Critical),
                ("high_latency", Severity::Warning)
            ]
        );
        assert_eq!(
            finding_codes(&t, d.clone()),
            [
                ("high_latency", Severity::Warning),
                ("high_queue", Severity::Warning)
            ]
        );
        // just under / at each custom level
        d.queue = 7.9;
        d.latency_ms = 29.9;
        assert!(finding_codes(&t, d.clone()).is_empty());
        d.queue = 32.0;
        d.latency_ms = 100.0;
        assert_eq!(
            finding_codes(&t, d.clone()),
            [
                ("high_latency", Severity::Critical),
                ("high_queue", Severity::Critical)
            ]
        );
        // the detail quotes the thresholds in force, not the defaults
        let f = analyze_with(&report(d), &t);
        let q = f.iter().find(|f| f.code == "high_queue").unwrap();
        assert!(
            q.detail.contains("warning at 8, critical at 32"),
            "{}",
            q.detail
        );
        let l = f.iter().find(|f| f.code == "high_latency").unwrap();
        assert!(
            l.detail.contains("warning at 30 ms, critical at 100 ms"),
            "{}",
            l.detail
        );
    }

    #[test]
    fn spike_minimum_rate_and_factor_follow_the_thresholds() {
        let mut d = disk(0);
        let mut h = vec![(2.0 * MIB, 0.0); 30];
        h.extend(vec![(20.0 * MIB, 0.0); SPIKE_RECENT_SECS]);
        d.history = h;
        // 20 MB/s vs a 2 MB/s median: a spike by default (>= 10 MB/s, factor 4) ...
        assert_eq!(
            codes(&report(d.clone())),
            [("throughput_spike", Severity::Warning)]
        );
        // ... not when the minimum is 50 MB/s (the NVMe profile) ...
        assert!(finding_codes(&Profile::Nvme.thresholds(), d.clone()).is_empty());
        // ... and a higher factor also silences it
        let strict = Thresholds {
            spike_factor: 20.0,
            ..Thresholds::default()
        };
        assert!(finding_codes(&strict, d).is_empty());
    }

    #[test]
    fn nonsense_thresholds_are_repaired_never_trusted() {
        let bad = Thresholds {
            active_warn_percent: f64::NAN,
            active_crit_percent: -5.0,
            queue_warn: 50.0,
            queue_crit: 10.0, // below its warning level
            latency_warn_ms: f64::INFINITY,
            latency_crit_ms: 0.0,
            free_warn_percent: 0,
            free_crit_percent: 90, // above its warning level
            spike_factor: 0.1,
            spike_min_bps: f64::NAN,
            slow_response_ms: -1.0,
        };
        let s = bad.sanitized();
        let d = Thresholds::default();
        assert_eq!(s.active_warn_percent, d.active_warn_percent);
        assert_eq!(s.active_crit_percent, d.active_crit_percent);
        assert_eq!(
            (s.queue_warn, s.queue_crit),
            (50.0, 50.0),
            "critical raised to warning"
        );
        assert_eq!(s.latency_warn_ms, d.latency_warn_ms);
        assert!(s.latency_crit_ms >= s.latency_warn_ms);
        assert_eq!((s.free_warn_percent, s.free_crit_percent), (1, 1));
        assert_eq!(s.spike_factor, 1.0);
        assert_eq!(s.spike_min_bps, d.spike_min_bps);
        assert_eq!(s.slow_response_ms, d.slow_response_ms);
        // sanitizing is idempotent, and analyze_with never panics or inverts on bad input
        assert_eq!(s.sanitized(), s);
        let mut dr = disk(0);
        dr.queue = 60.0;
        let f = analyze_with(&report(dr), &bad);
        assert!(f
            .iter()
            .any(|f| f.code == "high_queue" && f.severity == Severity::Critical));
    }

    #[test]
    fn free_space_thresholds() {
        let run = |free: u64, total: u64| {
            let mut d = disk(0);
            d.free_bytes = Some(free);
            d.total_bytes = Some(total);
            codes(&report(d))
        };
        assert!(run(100, 1000).is_empty(), "exactly 10% is fine");
        assert_eq!(run(99, 1000), vec![("low_free_space", Severity::Warning)]);
        assert_eq!(run(50, 1000), vec![("low_free_space", Severity::Warning)]);
        assert_eq!(run(49, 1000), vec![("low_free_space", Severity::Critical)]);
        assert_eq!(run(0, 1000), vec![("low_free_space", Severity::Critical)]);
        assert!(run(900, 1000).is_empty());
        // free larger than total and huge values do not overflow or trigger
        assert!(run(u64::MAX, 1000).is_empty());
        assert!(run(u64::MAX, u64::MAX).is_empty());
        assert_eq!(
            run(u64::MAX / 100, u64::MAX),
            vec![("low_free_space", Severity::Critical)]
        );
    }

    #[test]
    fn free_space_skipped_when_unknown_or_empty() {
        for (free, total) in [(None, Some(1000)), (Some(1), None), (Some(0), Some(0))] {
            let mut d = disk(0);
            d.free_bytes = free;
            d.total_bytes = total;
            assert!(analyze(&report(d)).is_empty());
        }
    }

    fn history(earlier: usize, base: f64, recent: f64) -> Vec<(f64, f64)> {
        let mut h = vec![(base, 0.0); earlier];
        h.extend(vec![(recent, 0.0); SPIKE_RECENT_SECS]);
        h
    }

    fn spikes(h: Vec<(f64, f64)>) -> Vec<Finding> {
        let mut d = disk(0);
        d.history = h;
        analyze(&report(d))
            .into_iter()
            .filter(|f| f.code == "throughput_spike")
            .collect()
    }

    #[test]
    fn spike_factor_boundary() {
        let base = 5.0 * M;
        // recent mean 20 MB/s = exactly 4x
        assert_eq!(spikes(history(20, base, 4.0 * base)).len(), 1);
        // just below 4x
        assert!(spikes(history(20, base, 4.0 * base - 1.0)).is_empty());
        // above
        assert_eq!(spikes(history(20, base, 4.0 * base + 1.0)).len(), 1);
    }

    #[test]
    fn spike_minimum_rate_boundary() {
        // 4x of a tiny baseline but under 10 MB/s
        assert!(spikes(history(20, M, 10.0 * M - 1.0)).is_empty());
        assert_eq!(spikes(history(20, M, 10.0 * M)).len(), 1);
        assert_eq!(spikes(history(20, M, 10.0 * M + 1.0)).len(), 1);
        // idle baseline
        assert_eq!(spikes(history(20, 0.0, 10.0 * M)).len(), 1);
    }

    #[test]
    fn spike_history_length_boundary() {
        assert!(spikes(history(19, 0.0, 50.0 * M)).is_empty());
        assert_eq!(spikes(history(20, 0.0, 50.0 * M)).len(), 1);
        assert_eq!(spikes(history(21, 0.0, 50.0 * M)).len(), 1);
        assert!(spikes(vec![]).is_empty());
        assert!(spikes(vec![(50.0 * M, 0.0); 3]).is_empty());
    }

    #[test]
    fn spike_uses_median_not_mean_and_only_last_five() {
        // earlier: 11 seconds idle, 9 seconds very busy -> median 0, a mean-based rule would not fire
        let mut h = vec![(0.0, 0.0); 11];
        h.extend(vec![(500.0 * M, 0.0); 9]);
        h.extend(vec![(20.0 * M, 0.0); 5]);
        assert_eq!(spikes(h).len(), 1);
        // a burst of only 4 recent seconds is averaged with an older idle second
        let mut h = vec![(0.0, 0.0); 21];
        h.extend(vec![(12.0 * M, 0.0); 4]);
        assert!(spikes(h).is_empty(), "mean 9.6 MB/s");
    }

    #[test]
    fn spike_even_count_median_and_read_write_separate() {
        let mut d = disk(0);
        // earlier 20 values, median of (a, b) = mean of the two middle values
        let mut h: Vec<(f64, f64)> = vec![(0.0, 0.0); 10];
        h.extend(vec![(10.0 * M, 0.0); 10]); // median = 5 MB/s
        h.extend(vec![(19.0 * M, 30.0 * M); 5]);
        d.history = h;
        let f: Vec<_> = analyze(&report(d))
            .into_iter()
            .filter(|f| f.code == "throughput_spike")
            .collect();
        // read 19 < 4 * 5 = 20 -> no; write 30 MB/s vs idle -> yes
        assert_eq!(f.len(), 1);
        assert!(f[0].detail.contains("write"), "{}", f[0].detail);
        assert!(f[0].detail.contains("30.0"), "{}", f[0].detail);
        let mut d = disk(0);
        d.history = vec![(30.0 * M, 0.0); 25];
        d.history.splice(20..25, vec![(200.0 * M, 0.0); 5]);
        let f = spikes(d.history);
        assert_eq!(f.len(), 1);
        assert!(f[0].detail.contains("read"));
    }

    #[test]
    fn spike_robust_to_odd_samples() {
        let odd = [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -5.0, f64::MAX];
        for v in odd {
            let _ = spikes(history(20, v, v));
            let _ = spikes(history(20, 0.0, v));
            let _ = spikes(history(20, v, 0.0));
        }
        // NaN/inf/negative count as zero, never as a huge value
        assert!(spikes(history(20, 0.0, f64::INFINITY)).is_empty());
        assert!(spikes(history(20, 0.0, f64::NAN)).is_empty());
        assert!(spikes(history(20, 0.0, -1.0)).is_empty());
    }

    fn dom(window: u64, rows: Vec<ProcessRow>) -> Vec<Finding> {
        let mut d = disk(0);
        d.top_processes = rows;
        let mut r = report(d);
        r.window_secs = window;
        analyze(&r)
            .into_iter()
            .filter(|f| f.code == "dominant_process")
            .collect()
    }

    #[test]
    fn dominant_share_boundary() {
        let mib = 1024 * 1024;
        // total 100 MB over 10 s = 10 MB/s; 80 of 100 is exactly 80%
        let f = dom(
            10,
            vec![prow(1, "a.exe", 80 * mib), prow(2, "b.exe", 20 * mib)],
        );
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].severity, Severity::Info);
        assert_eq!(f[0].disk, Some(0));
        assert!(f[0].detail.contains("a.exe") && f[0].detail.contains("80%"));
        // 79.99...% is not dominant
        assert!(dom(
            10,
            vec![
                prow(1, "a.exe", 80 * mib - 1),
                prow(2, "b.exe", 20 * mib + 1)
            ]
        )
        .is_empty());
        let f = dom(
            10,
            vec![prow(1, "a.exe", 81 * mib), prow(2, "b.exe", 19 * mib)],
        );
        assert_eq!(f.len(), 1);
        // smaller row listed first does not hide the dominant one
        let f = dom(
            10,
            vec![prow(2, "b.exe", 19 * mib), prow(1, "a.exe", 81 * mib)],
        );
        assert!(f[0].detail.contains("a.exe"));
    }

    #[test]
    fn dominant_rate_boundary_and_skips() {
        let mib = 1024 * 1024;
        // exactly 1 MB/s over 10 s
        assert_eq!(dom(10, vec![prow(1, "a.exe", 10 * mib)]).len(), 1);
        assert!(dom(10, vec![prow(1, "a.exe", 10 * mib - 1)]).is_empty());
        assert!(dom(10, vec![]).is_empty());
        assert!(dom(0, vec![prow(1, "a.exe", 10 * mib)]).is_empty());
        assert!(dom(10, vec![prow(1, "a.exe", 0)]).is_empty());
        // overflow-safe
        assert_eq!(
            dom(
                1,
                vec![prow(1, "a.exe", u64::MAX), prow(2, "b.exe", u64::MAX)]
            )
            .len(),
            0,
            "50% each"
        );
        assert_eq!(dom(u64::MAX, vec![prow(1, "a.exe", u64::MAX)]).len(), 0);
        assert_eq!(dom(1, vec![prow(1, "a.exe", u64::MAX)]).len(), 1);
    }

    fn slow_rows(avg_ms: u64, ops: u64) -> Counters {
        Counters {
            latency_us_sum: avg_ms.saturating_mul(1000).saturating_mul(ops),
            latency_ops: ops,
            ..Counters::default()
        }
    }

    fn slow_findings(c: Counters, file: bool) -> Vec<Finding> {
        let mut d = disk(0);
        if file {
            d.top_files = vec![FileRow {
                path: Arc::from("C:\\x.bin"),
                pid: 4,
                process: Arc::from("p.exe"),
                counters: c,
            }];
        } else {
            d.top_processes = vec![ProcessRow {
                pid: 4,
                process: Arc::from("p.exe"),
                counters: c,
            }];
        }
        let mut r = report(d);
        r.window_secs = 0; // keep dominant_process out of the way
        analyze(&r)
            .into_iter()
            .filter(|f| f.code == "slow_file_response")
            .collect()
    }

    #[test]
    fn slow_response_boundaries() {
        for file in [false, true] {
            assert!(slow_findings(slow_rows(99, 5), file).is_empty());
            let mut c = slow_rows(100, 5);
            c.latency_us_sum -= 1; // 99.9998 ms average
            assert!(slow_findings(c, file).is_empty());
            let f = slow_findings(slow_rows(100, 5), file);
            assert_eq!(f.len(), 1);
            assert_eq!(f[0].severity, Severity::Warning);
            assert!(f[0].detail.contains("100.0 ms"), "{}", f[0].detail);
            assert_eq!(slow_findings(slow_rows(101, 5), file).len(), 1);
            // too few measured operations
            assert!(slow_findings(slow_rows(5000, 4), file).is_empty());
            assert_eq!(slow_findings(slow_rows(5000, 6), file).len(), 1);
            assert!(slow_findings(Counters::default(), file).is_empty());
        }
    }

    #[test]
    fn slow_response_saturated_counters_do_not_panic() {
        let c = Counters {
            latency_us_sum: u64::MAX,
            latency_ops: u64::MAX,
            ..Counters::default()
        };
        let _ = slow_findings(c, true);
    }

    #[test]
    fn data_quality_boundaries() {
        let mut r = report(disk(0));
        assert!(analyze(&r).is_empty());
        r.lost_events = 1;
        let f = analyze(&r);
        assert_eq!(f.len(), 1);
        assert_eq!(
            (f[0].code, f[0].severity, f[0].disk),
            ("data_quality", Severity::Info, None)
        );
        assert!(
            f[0].detail.starts_with("1 events were lost"),
            "{}",
            f[0].detail
        );
        r.lost_events = 0;
        r.unnamed_events = 3;
        let f = analyze(&r);
        assert_eq!(f.len(), 1);
        assert!(f[0].detail.contains("3 had no file name"));
        r.unnamed_events = 0;
        r.unmapped_events = 7;
        let f = analyze(&r);
        assert_eq!(f.len(), 1);
        assert!(f[0].detail.contains("7 could not be mapped"));
        r.unnamed_events = u64::MAX;
        r.unmapped_events = u64::MAX;
        r.lost_events = u64::MAX;
        assert_eq!(analyze(&r).len(), 1);
    }

    #[test]
    fn etw_unavailable_rule() {
        let mut r = report(disk(0));
        r.etw_available = false;
        let f = analyze(&r);
        assert_eq!(f.len(), 1);
        assert_eq!(
            (f[0].code, f[0].severity, f[0].disk),
            ("etw_unavailable", Severity::Info, None)
        );
        assert!(f[0].detail.contains("Administrator"));
        assert!(analyze(&Report {
            etw_available: true,
            ..Report::default()
        })
        .is_empty());
        // an empty default report has no ETW: exactly that finding
        assert_eq!(
            codes(&Report::default()),
            vec![("etw_unavailable", Severity::Info)]
        );
    }

    #[test]
    fn findings_are_sorted() {
        let mut a = disk(2);
        a.queue = 20.0; // critical
        a.latency_ms = 60.0; // warning
        a.active_percent = Some(91.0); // warning
        let mut b = disk(1);
        b.latency_ms = 60.0; // warning
        b.free_bytes = Some(1); // critical
        let mut r = report(a);
        r.disks.push(b);
        r.etw_available = false; // info, machine-wide
        r.lost_events = 1; // info, machine-wide
        let got: Vec<_> = analyze(&r)
            .iter()
            .map(|f| (f.severity, f.disk, f.code))
            .collect();
        assert_eq!(
            got,
            vec![
                (Severity::Critical, Some(1), "low_free_space"),
                (Severity::Critical, Some(2), "high_queue"),
                (Severity::Warning, Some(1), "high_latency"),
                (Severity::Warning, Some(2), "high_active_time"),
                (Severity::Warning, Some(2), "high_latency"),
                (Severity::Info, None, "data_quality"),
                (Severity::Info, None, "etw_unavailable"),
            ]
        );
    }

    #[test]
    fn info_with_disk_sorts_before_machine_wide_info() {
        let mib = 1024 * 1024;
        let mut d = disk(5);
        d.top_processes = vec![prow(1, "a.exe", 100 * mib)];
        let mut r = report(d);
        r.lost_events = 1;
        let got: Vec<_> = analyze(&r).iter().map(|f| (f.disk, f.code)).collect();
        assert_eq!(
            got,
            vec![(Some(5), "dominant_process"), (None, "data_quality")]
        );
    }

    #[test]
    fn analyze_is_deterministic_and_has_numbers_in_text() {
        let mut d = disk(3);
        d.queue = 7.5;
        let r = report(d);
        let a = analyze(&r);
        assert_eq!(a, analyze(&r));
        assert!(a[0].detail.contains("7.5"));
        assert!(a[0].title.contains("Disk 3"));
    }

    #[test]
    fn analyze_survives_odd_numbers() {
        let odd = [
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
            -1.0,
            f64::MAX,
            f64::MIN,
        ];
        for v in odd {
            let mut d = disk(u32::MAX);
            d.read_bps = v;
            d.write_bps = v;
            d.queue = v;
            d.latency_ms = v;
            d.active_percent = Some(v);
            d.free_bytes = Some(u64::MAX);
            d.total_bytes = Some(u64::MAX);
            d.history = vec![(v, v); 100];
            d.top_processes = vec![prow(u32::MAX, "x", u64::MAX), prow(1, "", u64::MAX)];
            d.top_files = vec![frow("", 0, "", u64::MAX)];
            let mut r = report(d);
            r.window_secs = u64::MAX;
            r.lost_events = u64::MAX;
            let _ = analyze(&r);
        }
        // NaN never triggers a threshold
        let mut d = disk(0);
        d.queue = f64::NAN;
        d.latency_ms = f64::NAN;
        d.active_percent = Some(f64::NAN);
        assert!(analyze(&report(d)).is_empty());
        // infinity and negative values
        let mut d = disk(0);
        d.queue = f64::INFINITY;
        d.latency_ms = -3.0;
        assert_eq!(codes(&report(d)), vec![("high_queue", Severity::Critical)]);
        let _ = analyze(&Report::default());
    }

    #[test]
    fn negative_samples_count_as_zero() {
        let n = 20.0 * M;
        // Earlier half: 10 negative and 10 large samples. Floored to zero the median is
        // n / 2 = 10 MB/s, so a 30 MB/s burst is below 4x and is no spike; left negative the
        // median would be far below zero and the burst would be flagged.
        let mut d = disk(0);
        let mut h = vec![(-100.0 * M, 0.0); 10];
        h.extend(vec![(n, 0.0); 10]);
        h.extend(vec![(30.0 * M, 0.0); SPIKE_RECENT_SECS]);
        d.history = h;
        assert!(codes(&report(d)).is_empty(), "negative earlier samples");
        // Recent half: one hugely negative sample must not cancel the burst of the others,
        // 4 x 20 MB/s / 5 = 16 MB/s against a 1 MB/s median.
        let mut d = disk(0);
        let mut h = vec![(M, 0.0); 20];
        h.extend(vec![(-1000.0 * M, 0.0)]);
        h.extend(vec![(20.0 * M, 0.0); SPIKE_RECENT_SECS - 1]);
        d.history = h;
        assert_eq!(
            codes(&report(d)),
            vec![("throughput_spike", Severity::Warning)],
            "negative recent sample"
        );
    }

    #[test]
    fn equal_severity_findings_on_one_disk_sort_by_code() {
        let mut d = disk(0);
        d.queue = 5.0; // high_queue, Warning (rule runs first)
        d.latency_ms = 60.0; // high_latency, Warning
        d.active_percent = Some(95.0); // high_active_time, Warning
        let got: Vec<_> = analyze(&report(d)).iter().map(|f| f.code).collect();
        assert_eq!(got, vec!["high_active_time", "high_latency", "high_queue"]);
    }

    fn leaky_report() -> Report {
        let mib = 1024 * 1024;
        let mut d = disk(0);
        let slow = Counters {
            read_bytes: 100 * mib,
            read_ops: 5,
            latency_ops: 5,
            latency_us_sum: 5_000_000,
            ..Counters::default()
        };
        d.top_processes = vec![ProcessRow {
            pid: 4242,
            process: Arc::from("secretproc.exe"),
            counters: slow,
        }];
        d.top_files = vec![FileRow {
            path: Arc::from(r"C:\Users\bob\secret.docx"),
            pid: 4242,
            process: Arc::from("secretproc.exe"),
            counters: slow,
        }];
        report(d)
    }

    fn finding_text(findings: &[Finding]) -> String {
        findings
            .iter()
            .map(|f| format!("{} {}", f.title, f.detail))
            .collect::<Vec<_>>()
            .join(
                "
",
            )
    }

    #[test]
    fn analyze_on_the_raw_report_quotes_names() {
        // Documents why `analyze_redacted` exists: the raw findings carry the originals.
        let text = finding_text(&analyze(&leaky_report()));
        assert!(text.contains("secret.docx"), "{text}");
        assert!(text.contains("secretproc.exe"), "{text}");
        assert!(text.contains("4242"), "{text}");
    }

    #[test]
    fn redacted_findings_do_not_leak_paths_or_names() {
        let raw = leaky_report();
        // default: no paths, names kept, so the process may still be named but never the file
        let text = finding_text(&analyze_redacted(&raw, Redaction::default()));
        assert!(
            !text.contains("secret.docx") && !text.contains("bob"),
            "{text}"
        );
        assert!(
            text.contains("secretproc.exe"),
            "process names are kept: {text}"
        );
        // anonymised: neither the file, the process name nor its pid
        let r = Redaction {
            paths: PathDetail::Full,
            process_names: false,
        };
        let findings = analyze_redacted(&raw, r);
        let text = finding_text(&findings);
        assert!(!text.contains("secretproc"), "{text}");
        assert!(!text.contains("4242"), "{text}");
        assert!(text.contains("process-1"), "{text}");
        // extension only: the directory and file name are gone
        let r = Redaction {
            paths: PathDetail::Extension,
            process_names: false,
        };
        let text = finding_text(&analyze_redacted(&raw, r));
        assert!(!text.contains("secret") && !text.contains("bob"), "{text}");
        assert!(text.contains(r"C:\*.docx"), "{text}");
    }

    // ----- redaction -----

    fn sample() -> Report {
        let mut a = disk(0);
        a.top_processes = vec![
            prow(10, "chrome.exe", 500),
            prow(11, "chrome.exe", 300),
            prow(20, "secret-tool.exe", 100),
        ];
        a.top_files = vec![
            frow("C:\\Users\\Alice\\Docs\\tax-2025.PDF", 10, "chrome.exe", 10),
            frow("C:\\Users\\Alice\\Docs\\other.pdf", 10, "chrome.exe", 20),
            frow("C:\\Users\\Alice\\video.mkv", 30, "player.exe", 900),
            frow("C:\\Users\\Alice\\Makefile", 30, "player.exe", 5),
            frow("C:\\Users\\Alice\\.gitignore", 30, "player.exe", 6),
            frow(
                "\\Device\\HarddiskVolume9\\hidden\\a.txt",
                31,
                "other.exe",
                7,
            ),
            frow("D:\\x\\y.", 31, "other.exe", 1),
            frow("C:\\a\\weird.ex e", 31, "other.exe", 2),
        ];
        let mut b = disk(1);
        b.label = "D:".into();
        b.top_processes = vec![prow(30, "player.exe", 50)];
        b.top_files = vec![frow("D:\\Private\\notes.txt", 99, "notepad.exe", 4)];
        Report {
            window_secs: 10,
            disks: vec![a, b],
            etw_available: true,
            lost_events: 3,
            unnamed_events: 4,
            unmapped_events: 5,
        }
    }

    fn all_text(r: &Report) -> String {
        let mut s = String::new();
        for d in &r.disks {
            for f in &d.top_files {
                s.push_str(&f.path);
                s.push('\n');
            }
        }
        s
    }

    fn bytes_total(r: &Report) -> u64 {
        r.disks
            .iter()
            .flat_map(|d| d.top_files.iter().map(|f| f.counters.bytes()))
            .sum()
    }

    #[test]
    fn defaults_are_safe() {
        let r = Redaction::default();
        assert_eq!(r.paths, PathDetail::None);
        assert!(r.process_names);
        assert_eq!(PathDetail::default(), PathDetail::None);
    }

    #[test]
    fn full_is_unchanged() {
        let rep = sample();
        let out = redact(
            &rep,
            Redaction {
                paths: PathDetail::Full,
                process_names: true,
            },
        );
        assert_eq!(out, rep);
    }

    #[test]
    fn none_clears_files_but_keeps_everything_else() {
        let rep = sample();
        let out = redact(&rep, Redaction::default());
        assert!(out.disks.iter().all(|d| d.top_files.is_empty()));
        assert_eq!(out.disks[0].top_processes, rep.disks[0].top_processes);
        assert_eq!(out.disks[0].label, "C:");
        assert_eq!(out.disks[1].label, "D:");
        assert_eq!(out.lost_events, 3);
        assert_eq!(out.window_secs, 10);
        assert_eq!(out.disks[0].queue, rep.disks[0].queue);
    }

    #[test]
    fn extension_keeps_only_drive_and_extension() {
        let rep = sample();
        let out = redact(
            &rep,
            Redaction {
                paths: PathDetail::Extension,
                process_names: true,
            },
        );
        let text = all_text(&out);
        for secret in [
            "Alice",
            "Docs",
            "tax",
            "other",
            "video",
            "Makefile",
            "gitignore",
            "hidden",
            "Private",
            "notes",
            "weird",
            "Users",
            "HarddiskVolume",
        ] {
            assert!(!text.contains(secret), "{secret} leaked in {text}");
        }
        let paths: Vec<String> = out.disks[0]
            .top_files
            .iter()
            .map(|f| f.path.to_string())
            .collect();
        // sorted by bytes: mkv 900 (pid 30), pdf rows merged by (path,pid,process), ...
        assert_eq!(paths[0], "C:\\*.mkv");
        assert!(paths.contains(&"C:\\*.pdf".to_string()));
        assert!(
            paths.contains(&"C:\\*".to_string()),
            "Makefile / .gitignore / odd ext"
        );
        assert!(
            paths.contains(&"*".to_string()),
            "device path has no drive letter"
        );
        assert!(paths.contains(&"D:\\*".to_string()), "trailing dot");
        assert_eq!(out.disks[1].top_files[0].path.as_ref(), "D:\\*.txt");
        let sorted = out.disks[0]
            .top_files
            .windows(2)
            .all(|w| w[0].counters.bytes() >= w[1].counters.bytes());
        assert!(sorted);
    }

    #[test]
    fn extension_lowercases_and_merges_same_key_only() {
        let mut d = disk(0);
        d.top_files = vec![
            frow("C:\\a\\One.PDF", 1, "p.exe", 10),
            frow("C:\\b\\two.pdf", 1, "p.exe", 30),
            frow("C:\\c\\three.pdf", 2, "p.exe", 5),
            frow("C:\\c\\four.pdf", 1, "q.exe", 4),
        ];
        let out = redact(
            &report(d),
            Redaction {
                paths: PathDetail::Extension,
                process_names: true,
            },
        );
        let rows = &out.disks[0].top_files;
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].path.as_ref(), "C:\\*.pdf");
        assert_eq!((rows[0].pid, rows[0].process.as_ref()), (1, "p.exe"));
        assert_eq!(rows[0].counters.read_bytes, 40, "merged sum");
        assert_eq!(rows[0].counters.read_ops, 2);
        assert_eq!(rows[1].counters.read_bytes, 5);
        assert_eq!(rows[2].counters.read_bytes, 4);
    }

    #[test]
    fn extension_drive_letter_is_upper_cased_and_odd_paths_are_safe() {
        assert_eq!(extension_path("c:/dir/a.Mp4"), "C:\\*.mp4");
        assert_eq!(extension_path(""), "*");
        assert_eq!(extension_path("C:"), "C:\\*");
        assert_eq!(extension_path("C:\\"), "C:\\*");
        assert_eq!(extension_path("relative\\x.doc"), "*");
        assert_eq!(extension_path("\\\\server\\share\\x.doc"), "*");
        assert_eq!(extension_path("C:\\dir.d\\file"), "C:\\*");
        assert_eq!(extension_path("C:\\a.tar.gz"), "C:\\*.gz");
        assert_eq!(extension_path("C:\\a.\u{e9}\u{e9}"), "C:\\*");
        assert_eq!(extension_path("\u{e9}:\\a.txt"), "*");
        assert_eq!(extension_path("C:\\a.abcdefghijklmnopq"), "C:\\*");
        assert_eq!(
            extension_path("C:\\a.abcdefghijklmnop"),
            "C:\\*.abcdefghijklmnop"
        );
    }

    #[test]
    fn severity_and_path_detail_words() {
        assert_eq!(Severity::Info.as_str(), "info");
        assert_eq!(Severity::Warning.as_str(), "warning");
        assert_eq!(Severity::Critical.as_str(), "critical");
        for (detail, word) in [
            (PathDetail::None, "none"),
            (PathDetail::Extension, "extension"),
            (PathDetail::Full, "full"),
        ] {
            assert_eq!(detail.as_str(), word);
            assert_eq!(PathDetail::from_word(word), Some(detail), "{word}");
        }
        for unknown in ["", "Full", "all", "extension "] {
            assert_eq!(PathDetail::from_word(unknown), None, "{unknown:?}");
        }
    }

    #[test]
    fn extension_path_edge_cases() {
        let ext = extension_path;
        assert_eq!(ext(r"C:\dir\Movie.MKV"), r"C:\*.mkv");
        assert_eq!(ext(r"c:\a.txt"), r"C:\*.txt");
        assert_eq!(ext("C:/dir/a.b"), r"C:\*.b");
        // Not a drive path.
        for no_drive in [
            "",
            "C",
            "1:",
            r"1:\a.txt",
            r"Cx\a.txt",
            r"\\host\a.txt",
            "a.txt",
        ] {
            assert_eq!(ext(no_drive), "*", "{no_drive}");
        }
        assert_eq!(ext("C:"), r"C:\*");
        // Leading dot only: a hidden file has no extension.
        assert_eq!(ext(r"C:\dir\.bashrc"), r"C:\*");
        assert_eq!(ext(r"C:\.git"), r"C:\*");
        // No dot, trailing dot, dot in a directory only.
        assert_eq!(ext(r"C:\dir\README"), r"C:\*");
        assert_eq!(ext(r"C:\dir\a."), r"C:\*");
        assert_eq!(ext(r"C:\dir.d\README"), r"C:\*");
        assert_eq!(ext("C:/dir.d/README"), r"C:\*");
        // The last dot wins.
        assert_eq!(ext(r"C:\a.tar.gz"), r"C:\*.gz");
        assert_eq!(ext(r"C:\.hidden.txt"), r"C:\*.txt");
        // Only ASCII letters and digits are kept.
        assert_eq!(ext(r"C:\a.t-x"), r"C:\*");
        assert_eq!(ext(r"C:\a.t_x"), r"C:\*");
        assert_eq!(ext("C:\\a.\u{f1}"), r"C:\*");
        assert_eq!(ext("C:\\\u{e9}.\u{e9}x"), r"C:\*");
        assert_eq!(ext(r"C:\a.7z"), r"C:\*.7z");
        // Length limit: 16 kept, 17 dropped.
        assert_eq!(
            ext(&format!(r"C:\a.{}", "B".repeat(16))),
            format!(r"C:\*.{}", "b".repeat(16))
        );
        assert_eq!(ext(&format!(r"C:\a.{}", "b".repeat(17))), r"C:\*");
    }

    #[test]
    fn process_names_are_numbered_consistently() {
        let rep = sample();
        let out = redact(
            &rep,
            Redaction {
                paths: PathDetail::Full,
                process_names: false,
            },
        );
        // processes first: chrome.exe (merged, pid 0), secret-tool.exe, then disk 1 player.exe
        let p0: Vec<_> = out.disks[0]
            .top_processes
            .iter()
            .map(|p| (p.pid, p.process.to_string(), p.counters.bytes()))
            .collect();
        assert_eq!(
            p0,
            vec![
                (0, "process-1".to_string(), 800),
                (0, "process-2".to_string(), 100)
            ]
        );
        assert_eq!(out.disks[1].top_processes[0].process.as_ref(), "process-3");
        // the files table agrees: player.exe is 3, files-only names come after
        for d in &out.disks {
            for f in &d.top_files {
                assert_eq!(f.pid, 0);
                assert!(f.process.starts_with("process-"));
            }
        }
        let name_of = |disk: usize, path: &str| {
            out.disks[disk]
                .top_files
                .iter()
                .find(|f| f.path.as_ref() == path)
                .map(|f| f.process.to_string())
                .unwrap()
        };
        assert_eq!(name_of(0, "C:\\Users\\Alice\\video.mkv"), "process-3");
        assert_eq!(name_of(0, "C:\\Users\\Alice\\Docs\\other.pdf"), "process-1");
        assert_eq!(
            name_of(0, "\\Device\\HarddiskVolume9\\hidden\\a.txt"),
            "process-4"
        );
        assert_eq!(name_of(1, "D:\\Private\\notes.txt"), "process-5");
        let text = format!("{out:?}");
        for original in ["chrome", "secret-tool", "player", "other.exe", "notepad"] {
            assert!(!text.contains(original), "{original} survived");
        }
    }

    #[test]
    fn anonymising_merges_rows_and_keeps_sums() {
        let mut d = disk(0);
        d.top_processes = vec![
            prow(1, "a.exe", 10),
            prow(2, "a.exe", 20),
            prow(3, "b.exe", 5),
        ];
        d.top_files = vec![
            frow("C:\\f", 1, "a.exe", 3),
            frow("C:\\f", 2, "a.exe", 4),
            frow("C:\\f", 3, "b.exe", 100),
        ];
        let rep = report(d);
        let out = redact(
            &rep,
            Redaction {
                paths: PathDetail::Full,
                process_names: false,
            },
        );
        let d = &out.disks[0];
        assert_eq!(d.top_processes.len(), 2);
        assert_eq!(d.top_processes[0].counters.read_bytes, 30);
        assert_eq!(d.top_processes[0].counters.read_ops, 2);
        assert_eq!(d.top_files.len(), 2);
        assert_eq!(
            d.top_files[0].counters.read_bytes, 100,
            "re-sorted by bytes"
        );
        assert_eq!(d.top_files[0].process.as_ref(), "process-2");
        assert_eq!(d.top_files[1].counters.read_bytes, 7);
        assert_eq!(bytes_total(&out), bytes_total(&rep));
    }

    #[test]
    fn extension_and_anonymised_together_keep_byte_sums() {
        let rep = sample();
        let total = bytes_total(&rep);
        let out = redact(
            &rep,
            Redaction {
                paths: PathDetail::Extension,
                process_names: false,
            },
        );
        assert_eq!(bytes_total(&out), total);
        let procs: u64 = out
            .disks
            .iter()
            .flat_map(|d| d.top_processes.iter().map(|p| p.counters.bytes()))
            .sum();
        let orig: u64 = rep
            .disks
            .iter()
            .flat_map(|d| d.top_processes.iter().map(|p| p.counters.bytes()))
            .sum();
        assert_eq!(procs, orig);
    }

    #[test]
    fn redaction_is_deterministic_and_idempotent() {
        let rep = sample();
        for paths in [PathDetail::None, PathDetail::Extension, PathDetail::Full] {
            for process_names in [true, false] {
                let r = Redaction {
                    paths,
                    process_names,
                };
                let once = redact(&rep, r);
                assert_eq!(
                    once,
                    redact(&rep, r),
                    "deterministic {paths:?} {process_names}"
                );
                assert_eq!(
                    once,
                    redact(&once, r),
                    "idempotent {paths:?} {process_names}"
                );
            }
        }
    }

    #[test]
    fn idempotent_when_file_only_processes_change_order() {
        // processes that only appear in the files table, where merging re-orders rows
        let mut d = disk(0);
        d.top_files = vec![
            frow("C:\\a.txt", 1, "small.exe", 1),
            frow("C:\\b.txt", 2, "big.exe", 100),
            frow("C:\\c.txt", 3, "small.exe", 1),
        ];
        let r = Redaction {
            paths: PathDetail::Extension,
            process_names: false,
        };
        let once = redact(&report(d), r);
        assert_eq!(once, redact(&once, r));
        assert_eq!(once.disks[0].top_files[0].process.as_ref(), "process-1");
    }

    #[test]
    fn redact_never_adds_information() {
        let rep = sample();
        for paths in [PathDetail::None, PathDetail::Extension, PathDetail::Full] {
            for process_names in [true, false] {
                let out = redact(
                    &rep,
                    Redaction {
                        paths,
                        process_names,
                    },
                );
                for (o, i) in out.disks.iter().zip(&rep.disks) {
                    assert!(o.top_files.len() <= i.top_files.len());
                    assert!(o.top_processes.len() <= i.top_processes.len());
                    assert_eq!(o.history, i.history);
                    assert_eq!(o.disk, i.disk);
                }
                assert_eq!(out.disks.len(), rep.disks.len());
            }
        }
    }

    #[test]
    fn redact_handles_empty_and_saturating_data() {
        let r = Redaction {
            paths: PathDetail::Extension,
            process_names: false,
        };
        assert_eq!(redact(&Report::default(), r), Report::default());
        let mut d = disk(0);
        d.top_files = vec![
            frow("C:\\a.txt", 1, "p", u64::MAX),
            frow("C:\\b.txt", 1, "p", u64::MAX),
        ];
        let out = redact(&report(d), r);
        assert_eq!(out.disks[0].top_files.len(), 1);
        assert_eq!(out.disks[0].top_files[0].counters.read_bytes, u64::MAX);
    }
    fn spike_detail(earlier: &[f64], recent: f64) -> String {
        let mut d = disk(0);
        d.history = earlier
            .iter()
            .map(|v| (*v, 0.0))
            .chain(std::iter::repeat_n((recent, 0.0), SPIKE_RECENT_SECS))
            .collect();
        let found: Vec<Finding> = analyze(&report(d))
            .into_iter()
            .filter(|f| f.code == "throughput_spike")
            .collect();
        assert_eq!(found.len(), 1, "exactly one spike expected");
        found[0].detail.clone()
    }

    #[test]
    fn spike_median_of_an_odd_number_of_samples_is_the_middle_one() {
        let earlier: Vec<f64> = (1..=21).rev().map(|k| f64::from(k) * M).collect();
        let detail = spike_detail(&earlier, 100.0 * M);
        assert!(
            detail.contains("median of 11.0 MB/s over the 21 seconds"),
            "{detail}"
        );
    }

    #[test]
    fn spike_median_of_an_even_number_of_samples_is_the_mean_of_the_middle_two() {
        let earlier: Vec<f64> = (1..=22).rev().map(|k| f64::from(k) * M).collect();
        let detail = spike_detail(&earlier, 100.0 * M);
        assert!(
            detail.contains("median of 11.5 MB/s over the 22 seconds"),
            "{detail}"
        );
    }

    #[test]
    fn spike_negative_zero_samples_count_as_plain_zero() {
        let earlier = vec![-0.0_f64; 20];
        let detail = spike_detail(&earlier, 100.0 * M);
        assert!(detail.contains("median of 0.0 MB/s"), "{detail}");
        assert!(!detail.contains("-0.0"), "{detail}");
    }

    #[test]
    fn dominant_share_is_the_integer_percentage_of_the_top_process() {
        let mut d = disk(0);
        // 17 MB over a 10 s window = 1.7 MB/s, top process 15 of 17 MB = 88%.
        d.top_processes = vec![
            prow(1, "big.exe", 15 * M as u64),
            prow(2, "small.exe", 2 * M as u64),
        ];
        let f = analyze(&report(d))
            .into_iter()
            .find(|f| f.code == "dominant_process")
            .expect("dominant finding");
        assert!(f.detail.contains("caused 88% of the"), "{}", f.detail);
    }

    #[test]
    fn low_free_space_reports_the_integer_free_percentage() {
        let mut d = disk(0);
        d.free_bytes = Some(40);
        d.total_bytes = Some(1000);
        let f = analyze(&report(d))
            .into_iter()
            .find(|f| f.code == "low_free_space")
            .expect("low free finding");
        assert_eq!(f.severity, Severity::Critical);
        assert!(f.detail.contains("(4%;"), "{}", f.detail);
        let mut d = disk(0);
        d.free_bytes = Some(75);
        d.total_bytes = Some(1000);
        let f = analyze(&report(d))
            .into_iter()
            .find(|f| f.code == "low_free_space")
            .expect("low free finding");
        assert_eq!(f.severity, Severity::Warning);
        assert!(f.detail.contains("(7%;"), "{}", f.detail);
    }

    // ----- finding params (D63) -----

    /// A report on which every code of the analyser fires, with names to leak.
    fn everything() -> Report {
        let mut r = leaky_report();
        let d = &mut r.disks[0];
        d.active_percent = Some(99.0);
        d.queue = 20.0;
        d.latency_ms = 300.0;
        d.free_bytes = Some(30);
        d.total_bytes = Some(1000);
        let mut h = vec![(M, 2.0 * M); 20];
        h.extend(vec![(50.0 * M, 40.0 * M); SPIKE_RECENT_SECS]);
        d.history = h;
        r.lost_events = 7;
        r.unnamed_events = 3;
        r.unmapped_events = 2;
        r.etw_available = false;
        r
    }

    const ALL_CODES: [&str; 9] = [
        "data_quality",
        "dominant_process",
        "etw_unavailable",
        "high_active_time",
        "high_latency",
        "high_queue",
        "low_free_space",
        "slow_file_response",
        "throughput_spike",
    ];

    fn sorted_codes(f: &[Finding]) -> Vec<&'static str> {
        let mut c: Vec<_> = f.iter().map(|x| x.code).collect();
        c.sort_unstable();
        c.dedup();
        c
    }

    fn display_name(f: &Finding) -> String {
        match f.disk {
            Some(_) => "Disk 0 (C:)".to_string(),
            None => String::new(),
        }
    }

    #[test]
    fn every_finding_carries_params_that_rebuild_its_english_text() {
        let f = analyze(&everything());
        assert_eq!(sorted_codes(&f), ALL_CODES.to_vec());
        for x in &f {
            let p = x.params.as_ref().expect("params");
            assert_eq!(p.code(), x.code);
            assert_eq!(p.title(&display_name(x)), x.title, "{}", x.code);
            assert_eq!(p.detail(), x.detail, "{}", x.code);
        }
    }

    #[test]
    fn params_hold_the_numbers_of_the_english_text() {
        let f = analyze(&everything());
        let get = |code: &str, n: usize| {
            f.iter()
                .filter(|x| x.code == code)
                .nth(n)
                .and_then(|x| x.params.clone())
                .unwrap_or_else(|| panic!("{code}"))
        };
        assert_eq!(
            get("high_active_time", 0),
            FindingParams::HighActiveTime {
                percent: 99.0,
                warn_percent: ACTIVE_WARN_PERCENT,
                crit_percent: ACTIVE_CRIT_PERCENT
            }
        );
        assert_eq!(
            get("high_queue", 0),
            FindingParams::HighQueue {
                queue: 20.0,
                warn: QUEUE_WARN,
                crit: QUEUE_CRIT
            }
        );
        assert_eq!(
            get("high_latency", 0),
            FindingParams::HighLatency {
                ms: 300.0,
                warn_ms: LATENCY_WARN_MS,
                crit_ms: LATENCY_CRIT_MS
            }
        );
        assert_eq!(
            get("low_free_space", 0),
            FindingParams::LowFreeSpace {
                free_bytes: 30,
                total_bytes: 1000,
                percent: 3,
                warn_percent: FREE_WARN_PERCENT,
                crit_percent: FREE_CRIT_PERCENT
            }
        );
        assert_eq!(
            get("data_quality", 0),
            FindingParams::DataQuality {
                lost: 7,
                unnamed: 3,
                unmapped: 2
            }
        );
        assert_eq!(get("etw_unavailable", 0), FindingParams::EtwUnavailable);
        let FindingParams::ThroughputSpike {
            what,
            recent_bps,
            median_bps,
            recent_secs,
            earlier_secs,
            factor,
        } = get("throughput_spike", 0)
        else {
            panic!("spike");
        };
        assert_eq!(what, SpikeKind::Read);
        assert_eq!((recent_bps, median_bps), (50.0 * M, M));
        assert_eq!((recent_secs, earlier_secs), (5, 20));
        assert_eq!(factor, SPIKE_FACTOR);
        let FindingParams::ThroughputSpike { what, .. } = get("throughput_spike", 1) else {
            panic!("spike");
        };
        assert_eq!(what, SpikeKind::Write);
        let FindingParams::DominantProcess {
            process,
            pid,
            share_percent,
            disk_bps,
            window_secs,
        } = get("dominant_process", 0)
        else {
            panic!("dominant");
        };
        assert_eq!(process.as_deref(), Some("secretproc.exe"));
        assert_eq!((pid, share_percent, window_secs), (4242, 100, 10));
        assert!((disk_bps - 10.0 * M).abs() < 1.0, "{disk_bps}");
        let FindingParams::SlowResponse {
            kind,
            name,
            pid,
            avg_ms,
            ops,
            threshold_ms,
        } = get("slow_file_response", 0)
        else {
            panic!("slow");
        };
        assert_eq!(pid, 4242);
        assert_eq!((avg_ms, ops, threshold_ms), (1000.0, 5, SLOW_RESPONSE_MS));
        assert!(
            (kind == SlowKind::Process && name.as_deref() == Some("secretproc.exe"))
                || (kind == SlowKind::File && name.as_deref() == Some(r"C:\Users\bob\secret.docx"))
        );
    }

    #[test]
    fn hidden_names_are_dropped_from_params_at_every_privacy_level() {
        let raw = everything();
        for paths in [PathDetail::None, PathDetail::Extension, PathDetail::Full] {
            for names in [true, false] {
                let r = Redaction {
                    paths,
                    process_names: names,
                };
                let f = analyze_redacted(&raw, r);
                assert!(!f.is_empty());
                let dbg = format!("{:?}", f.iter().map(|x| &x.params).collect::<Vec<_>>());
                if paths != PathDetail::Full {
                    assert!(!dbg.contains("bob"), "{r:?}: {dbg}");
                    assert!(!dbg.contains("secret.docx"), "{r:?}: {dbg}");
                }
                if names {
                    assert!(dbg.contains("secretproc.exe"), "{r:?}: {dbg}");
                } else {
                    assert!(
                        !dbg.contains("secretproc") && !dbg.contains("4242"),
                        "{r:?}: {dbg}"
                    );
                    assert!(!dbg.contains("process-1"), "dropped, not renamed: {dbg}");
                }
                if paths == PathDetail::None {
                    assert!(
                        !f.iter().any(|x| matches!(
                            x.params,
                            Some(FindingParams::SlowResponse {
                                kind: SlowKind::File,
                                ..
                            })
                        )),
                        "no file rows, no file finding"
                    );
                }
                // The texts are exactly what the plain analysis of the redacted report gives.
                let plain = analyze(&redact(&raw, r));
                assert_eq!(f.len(), plain.len());
                for (a, b) in f.iter().zip(plain.iter()) {
                    assert_eq!((&a.title, &a.detail, a.code), (&b.title, &b.detail, b.code));
                    assert_eq!(a.params.as_ref().map(FindingParams::code), Some(a.code));
                }
            }
        }
    }

    #[test]
    fn limited_keeps_every_number() {
        let f = analyze(&everything());
        let r = Redaction {
            paths: PathDetail::None,
            process_names: false,
        };
        for x in &f {
            let p = x.params.as_ref().expect("params");
            let l = p.limited(r);
            match (p, &l) {
                (
                    FindingParams::DominantProcess { process, .. },
                    FindingParams::DominantProcess { process: q, .. },
                ) => assert!(process.is_some() && q.is_none()),
                (
                    FindingParams::SlowResponse { name, .. },
                    FindingParams::SlowResponse { name: q, .. },
                ) => assert!(name.is_some() && q.is_none()),
                _ => assert_eq!(p, &l, "{}", x.code),
            }
        }
        // A hidden name still reads as a sentence.
        let dom = FindingParams::DominantProcess {
            process: None,
            pid: 0,
            share_percent: 90,
            disk_bps: 2.0 * M,
            window_secs: 10,
        };
        assert_eq!(
            dom.title("Disk 1"),
            "Disk 1: a process dominates the traffic"
        );
        assert!(dom.detail().starts_with("A process (pid 0) caused 90%"));
    }

    #[test]
    fn limit_finding_params_works_in_place() {
        let mut f = analyze(&everything());
        limit_finding_params(
            &mut f,
            Redaction {
                paths: PathDetail::Full,
                process_names: false,
            },
        );
        let dbg = format!("{:?}", f.iter().map(|x| &x.params).collect::<Vec<_>>());
        assert!(
            !dbg.contains("secretproc") && !dbg.contains("secret.docx"),
            "{dbg}"
        );
    }

    fn vol_report(letter: &str, files: Vec<FileRow>, procs: Vec<ProcessRow>) -> VolumeReport {
        VolumeReport {
            volume: letter.into(),
            read_bps: 1.0,
            write_bps: 2.0,
            queue: None,
            latency_ms: None,
            free_bytes: None,
            total_bytes: None,
            top_processes: procs,
            top_files: files,
            note: Default::default(),
        }
    }

    #[test]
    fn disk_report_finds_a_volume_by_any_spelling() {
        let mut d = disk(0);
        d.volumes = vec![
            vol_report("C:", vec![], vec![]),
            vol_report("D:", vec![], vec![]),
        ];
        for q in ["c", "C", "c:", "D:", "d"] {
            assert!(d.volume(q).is_some(), "{q}");
        }
        assert_eq!(d.volume("d").unwrap().volume, "D:");
        for q in ["", "E", "cd", "C:\\x", "1"] {
            assert!(d.volume(q).is_none(), "{q}");
        }
    }

    #[test]
    fn redaction_keeps_the_volume_kind_and_span_which_hold_no_names() {
        let mut d = disk(0);
        let mut v = vol_report("C:", vec![], vec![]);
        v.note = crate::target::VolumeNote {
            kind: crate::target::VolumeKind::Virtual,
            spans: 2,
        };
        d.volumes = vec![v.clone()];
        for paths in [PathDetail::None, PathDetail::Full] {
            let out = redact(
                &report(d.clone()),
                Redaction {
                    paths,
                    process_names: false,
                },
            );
            assert_eq!(out.disks[0].volumes[0].note, v.note);
        }
    }

    #[test]
    fn redaction_applies_the_path_limit_to_volume_rows_too() {
        let mut d = disk(0);
        d.top_files = vec![frow("C:\\Secret\\plan.docx", 1, "w.exe", 10)];
        d.volumes = vec![vol_report(
            "C:",
            vec![frow("C:\\Secret\\plan.docx", 1, "w.exe", 10)],
            vec![prow(1, "w.exe", 10)],
        )];
        let none = redact(
            &report(d.clone()),
            Redaction {
                paths: PathDetail::None,
                process_names: true,
            },
        );
        assert!(none.disks[0].top_files.is_empty());
        assert!(none.disks[0].volumes[0].top_files.is_empty());
        assert_eq!(none.disks[0].volumes[0].top_processes.len(), 1);
        let ext = redact(
            &report(d.clone()),
            Redaction {
                paths: PathDetail::Extension,
                process_names: true,
            },
        );
        assert_eq!(&*ext.disks[0].volumes[0].top_files[0].path, "C:\\*.docx");
        let full = redact(
            &report(d),
            Redaction {
                paths: PathDetail::Full,
                process_names: true,
            },
        );
        assert_eq!(
            &*full.disks[0].volumes[0].top_files[0].path,
            "C:\\Secret\\plan.docx"
        );
    }

    #[test]
    fn anonymised_names_match_between_a_disk_and_its_volumes() {
        let mut d = disk(0);
        d.top_processes = vec![prow(7, "alpha.exe", 20), prow(8, "beta.exe", 10)];
        // the volume lists beta first: the numbering must still follow the disk's order
        d.volumes = vec![vol_report(
            "C:",
            vec![frow("C:\\f", 8, "beta.exe", 10)],
            vec![prow(8, "beta.exe", 10), prow(7, "alpha.exe", 20)],
        )];
        let out = redact(
            &report(d),
            Redaction {
                paths: PathDetail::Full,
                process_names: false,
            },
        );
        let disk0 = &out.disks[0];
        assert_eq!(&*disk0.top_processes[0].process, "process-1");
        assert_eq!(&*disk0.top_processes[1].process, "process-2");
        let v = &disk0.volumes[0];
        assert_eq!(&*v.top_processes[0].process, "process-2");
        assert_eq!(&*v.top_processes[1].process, "process-1");
        assert_eq!(&*v.top_files[0].process, "process-2");
        assert!(v.top_processes.iter().all(|p| p.pid == 0));
        assert_eq!(v.top_files[0].pid, 0);
        // redacting twice changes nothing more
        let again = redact(
            &out,
            Redaction {
                paths: PathDetail::Full,
                process_names: false,
            },
        );
        assert_eq!(again, out);
    }

    #[test]
    fn a_process_only_seen_on_a_volume_still_gets_a_number() {
        let mut d = disk(0);
        d.top_processes = vec![prow(1, "a.exe", 5)];
        d.volumes = vec![vol_report("C:", vec![], vec![prow(2, "only-here.exe", 5)])];
        let out = redact(
            &report(d),
            Redaction {
                paths: PathDetail::Full,
                process_names: false,
            },
        );
        assert_eq!(
            &*out.disks[0].volumes[0].top_processes[0].process,
            "process-2"
        );
    }
}

#[cfg(test)]
mod reconcile_tests {
    use super::*;
    use crate::reconcile::{DiskGap, Gap, PhysicalSource};

    #[test]
    fn redaction_keeps_the_reconcile_numbers_and_never_adds_names() {
        let gap = DiskGap {
            window_secs: 9,
            source: PhysicalSource::DiskIo,
            read: Gap::new(100, 50),
            write: Gap::new(7, 70),
            no_file_bytes: Some(3),
        };
        let mut d = DiskReport {
            reconcile: Some(gap),
            volumes: vec![],
            disk: 0,
            label: "C:".into(),
            read_bps: 0.0,
            write_bps: 0.0,
            queue: 0.0,
            latency_ms: 0.0,
            active_percent: None,
            free_bytes: None,
            total_bytes: None,
            history: vec![],
            top_processes: vec![],
            top_files: vec![],
        };
        for paths in [PathDetail::None, PathDetail::Extension, PathDetail::Full] {
            for process_names in [false, true] {
                let r = Report {
                    disks: vec![d.clone()],
                    ..Report::default()
                };
                let out = redact(
                    &r,
                    Redaction {
                        paths,
                        process_names,
                    },
                );
                assert_eq!(out.disks[0].reconcile, Some(gap));
            }
        }
        d.reconcile = None;
        let out = redact(
            &Report {
                disks: vec![d],
                ..Report::default()
            },
            Redaction {
                paths: PathDetail::None,
                process_names: false,
            },
        );
        assert_eq!(out.disks[0].reconcile, None);
    }

    fn slow(kind: SlowKind, name: Option<&str>) -> FindingParams {
        FindingParams::SlowResponse {
            kind,
            name: name.map(String::from),
            pid: 5,
            avg_ms: 250.0,
            ops: 9,
            threshold_ms: 100.0,
        }
    }

    #[test]
    fn slow_response_text_says_what_was_slow() {
        assert!(slow(SlowKind::Process, Some("a.exe"))
            .detail()
            .starts_with("The process a.exe (pid 5) averaged 250.0 ms"));
        assert!(slow(SlowKind::File, None)
            .detail()
            .starts_with("A file (pid 5) averaged"));
    }

    #[test]
    fn limited_hides_only_what_the_redaction_hides() {
        let dom = FindingParams::DominantProcess {
            process: Some("a.exe".into()),
            pid: 5,
            share_percent: 90,
            disk_bps: 1.0,
            window_secs: 10,
        };
        let names_on = |paths| Redaction {
            paths,
            process_names: true,
        };
        for paths in [PathDetail::None, PathDetail::Extension, PathDetail::Full] {
            assert_eq!(dom.limited(names_on(paths)), dom, "{paths:?}");
            let process = slow(SlowKind::Process, Some("a.exe"));
            assert_eq!(process.limited(names_on(paths)), process, "{paths:?}");
        }
        let file = slow(SlowKind::File, Some(r"C:\*.mkv"));
        for paths in [PathDetail::Extension, PathDetail::Full] {
            assert_eq!(file.limited(names_on(paths)), file, "{paths:?}");
        }
        assert_eq!(
            file.limited(names_on(PathDetail::None)),
            slow(SlowKind::File, None)
        );
    }

    #[test]
    fn a_zero_threshold_falls_back_to_the_default() {
        let zero = Thresholds {
            active_warn_percent: 0.0,
            active_crit_percent: 0.0,
            queue_warn: 0.0,
            queue_crit: 0.0,
            latency_warn_ms: 0.0,
            latency_crit_ms: 0.0,
            spike_min_bps: 0.0,
            slow_response_ms: 0.0,
            ..Thresholds::default()
        };
        assert_eq!(zero.sanitized(), Thresholds::default());
    }

    #[test]
    fn a_finding_about_an_unknown_process_gives_a_dash_for_its_pid() {
        let none = crate::model::NO_PID;
        let dominant = FindingParams::DominantProcess {
            process: Some("<unknown>".into()),
            pid: none,
            share_percent: 58,
            disk_bps: 1e6,
            window_secs: 30,
        };
        assert!(dominant
            .detail()
            .starts_with("<unknown> (pid -) caused 58%"));
        let slow = FindingParams::SlowResponse {
            kind: SlowKind::Process,
            name: None,
            pid: none,
            avg_ms: 60.0,
            ops: 20,
            threshold_ms: 50.0,
        };
        assert!(slow.detail().starts_with("A process (pid -) averaged"));
    }
}
