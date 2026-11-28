//! Basic event and counter types.

use std::sync::Arc;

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
}

/// Read/write bytes and operation counts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counters {
    pub read_bytes: u64,
    pub write_bytes: u64,
    pub read_ops: u64,
    pub write_ops: u64,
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

    pub fn merge(&mut self, o: &Counters) {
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
