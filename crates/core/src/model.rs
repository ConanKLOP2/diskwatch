//! Basic event and counter types.

use std::sync::Arc;

/// The `pid` of I/O whose process could not be told (D109): what a classic disk event header
/// carries then. It is no process id, so nothing prints it, matches it or counts it as one.
pub const NO_PID: u32 = u32::MAX;

/// `pid`, or `None` for `NO_PID`: what a JSON field holds (`null`).
pub fn known_pid(pid: u32) -> Option<u32> {
    (pid != NO_PID).then_some(pid)
}

/// `pid` as text, `-` (as every missing value) for `NO_PID`.
pub fn pid_text(pid: u32) -> String {
    known_pid(pid).map_or_else(|| "-".to_string(), |p| p.to_string())
}

/// Direction of an I/O.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IoKind {
    Read,
    Write,
}

/// One I/O observed by a collector. `file` is `None` when the name is unknown.
#[derive(Debug, Clone)]
pub struct IoEvent {
    pub ts_ms: u64,
    pub disk: u32,
    pub pid: u32,
    pub process: Arc<str>,
    pub file: Option<Arc<str>>,
    pub kind: IoKind,
    pub bytes: u64,
    /// Response time of the operation in microseconds, when the collector could measure it.
    pub latency_us: Option<u64>,
    /// Drive letter (`C:`) or device key of the volume the file lives on; `None` when the
    /// collector could not tell (network, virtual or unmapped path). Still counted at disk level.
    pub volume: Option<Arc<str>>,
}

/// The summed counters of one (second, disk, volume, process, file): what the collector process
/// hands to the unprivileged UI (D75), and the one form `Aggregator` stores events from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeltaRow {
    /// Second the operations happened in (Unix time).
    pub sec: u64,
    pub disk: u32,
    pub volume: Option<Arc<str>>,
    pub pid: u32,
    pub process: Arc<str>,
    pub file: Option<Arc<str>>,
    pub counters: Counters,
}

impl From<&IoEvent> for DeltaRow {
    fn from(ev: &IoEvent) -> Self {
        let mut counters = Counters::default();
        counters.add(ev.kind, ev.bytes);
        if let Some(us) = ev.latency_us {
            counters.add_latency(us);
        }
        Self {
            sec: ev.ts_ms / 1000,
            disk: ev.disk,
            volume: ev.volume.clone(),
            pid: ev.pid,
            process: ev.process.clone(),
            file: ev.file.clone(),
            counters,
        }
    }
}

/// Read/write bytes and operation counts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counters {
    pub read_bytes: u64,
    pub write_bytes: u64,
    pub read_ops: u64,
    pub write_ops: u64,
    /// Sum of the measured response times (microseconds) and how many operations had one.
    pub latency_us_sum: u64,
    pub latency_ops: u64,
}

impl Counters {
    pub fn add(&mut self, kind: IoKind, bytes: u64) {
        match kind {
            IoKind::Read => {
                self.read_bytes = self.read_bytes.saturating_add(bytes);
                self.read_ops = self.read_ops.saturating_add(1);
            }
            IoKind::Write => {
                self.write_bytes = self.write_bytes.saturating_add(bytes);
                self.write_ops = self.write_ops.saturating_add(1);
            }
        }
    }

    /// Record the response time of one operation.
    pub fn add_latency(&mut self, us: u64) {
        self.latency_us_sum = self.latency_us_sum.saturating_add(us);
        self.latency_ops = self.latency_ops.saturating_add(1);
    }

    /// Average response time in milliseconds over the operations that had one.
    pub fn avg_latency_ms(&self) -> Option<f64> {
        if self.latency_ops == 0 {
            None
        } else {
            // Precision loss above 2^53 is irrelevant for a display value.
            Some(self.latency_us_sum as f64 / self.latency_ops as f64 / 1000.0)
        }
    }

    pub fn merge(&mut self, o: &Counters) {
        self.latency_us_sum = self.latency_us_sum.saturating_add(o.latency_us_sum);
        self.latency_ops = self.latency_ops.saturating_add(o.latency_ops);
        self.read_bytes = self.read_bytes.saturating_add(o.read_bytes);
        self.write_bytes = self.write_bytes.saturating_add(o.write_bytes);
        self.read_ops = self.read_ops.saturating_add(o.read_ops);
        self.write_ops = self.write_ops.saturating_add(o.write_ops);
    }

    pub fn bytes(&self) -> u64 {
        self.read_bytes.saturating_add(self.write_bytes)
    }

    pub fn ops(&self) -> u64 {
        self.read_ops.saturating_add(self.write_ops)
    }
}

/// Counters over a window plus the window length, giving per-second rates.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Totals {
    pub counters: Counters,
    pub secs: u64,
}

impl Totals {
    pub fn bytes_per_sec(&self) -> f64 {
        rate(self.counters.bytes(), self.secs)
    }
    pub fn iops(&self) -> f64 {
        rate(self.counters.ops(), self.secs)
    }
}

fn rate(v: u64, secs: u64) -> f64 {
    if secs == 0 {
        0.0
    } else {
        // Precision loss above 2^53 is irrelevant for a display rate.
        v as f64 / secs as f64
    }
}
