//! PDH per-disk counters (M2): cheap, no administrator rights.
//!
//! `PhysicalDisk(*)` read/write bytes per second, average queue length and
//! seconds per transfer. Used for per-disk totals and as a cross-check of ETW.

/// One physical disk at one sampling instant.
#[derive(Debug, Clone, PartialEq)]
pub struct DiskSample {
    pub disk: u32,
    /// Drive letters on this disk as PDH reports them, e.g. `["C:", "D:"]`.
    pub volumes: Vec<String>,
    pub read_bytes_per_sec: f64,
    pub write_bytes_per_sec: f64,
    pub queue_length: f64,
    pub sec_per_transfer: f64,
    /// Percentage of time the disk was busy (100 - `% Idle Time`), like Resource Monitor's
    /// "Active Time". Within `0..=100`; `None` until PDH reports an idle value, so a disk
    /// without data is not shown as 0 % busy.
    pub active_percent: Option<f64>,
}

/// Parse a `PhysicalDisk` instance name such as `0 C:` or `1 D: E:`.
/// Returns `None` for `_Total` and anything that does not start with a disk number.
pub fn parse_instance(name: &str) -> Option<(u32, Vec<String>)> {
    let mut parts = name.split_whitespace();
    let disk: u32 = parts.next()?.parse().ok()?;
    let volumes = parts.map(str::to_owned).collect();
    Some((disk, volumes))
}

/// Busy percentage from the idle percentage; PDH can report values slightly outside 0..=100.
pub fn active_from_idle(idle: f64) -> f64 {
    if idle.is_finite() {
        (100.0 - idle).clamp(0.0, 100.0)
    } else {
        0.0
    }
}

/// Which PDH counter a value belongs to (the order the sampler reads them in).
pub const COUNTER_READ: u8 = 0;
pub const COUNTER_WRITE: u8 = 1;
pub const COUNTER_QUEUE: u8 = 2;
pub const COUNTER_LATENCY: u8 = 3;
pub const COUNTER_IDLE: u8 = 4;

impl DiskSample {
    /// A sample with no data yet.
    pub fn new(disk: u32, volumes: Vec<String>) -> Self {
        Self {
            disk,
            volumes,
            read_bytes_per_sec: 0.0,
            write_bytes_per_sec: 0.0,
            queue_length: 0.0,
            sec_per_transfer: 0.0,
            active_percent: None,
        }
    }

    /// Store one counter value in the right field. Unknown counters are ignored.
    pub fn set(&mut self, counter: u8, value: f64) {
        match counter {
            COUNTER_READ => self.read_bytes_per_sec = value,
            COUNTER_WRITE => self.write_bytes_per_sec = value,
            COUNTER_QUEUE => self.queue_length = value,
            COUNTER_LATENCY => self.sec_per_transfer = value,
            COUNTER_IDLE => self.active_percent = Some(active_from_idle(value)),
            _ => {}
        }
    }
}

/// Free and total bytes summed over the volumes of one disk.
/// `None` entries (volume not readable) are skipped; `None` when no volume could be read.
pub fn sum_space(volumes: &[Option<(u64, u64)>]) -> Option<(u64, u64)> {
    let mut any = false;
    let (mut free, mut total) = (0u64, 0u64);
    for (f, t) in volumes.iter().flatten() {
        any = true;
        free = free.saturating_add(*f);
        total = total.saturating_add(*t);
    }
    any.then_some((free.min(total), total))
}

#[cfg(windows)]
mod bus;
mod sampler;
#[cfg(windows)]
mod space;
#[cfg(windows)]
pub use bus::{detect_nvme, disk_is_nvme};
#[cfg(windows)]
pub use sampler::{PdhError, Sampler};
pub use space::volume_space;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn active_time_is_the_complement_of_idle_and_clamped() {
        assert_eq!(active_from_idle(100.0), 0.0);
        assert_eq!(active_from_idle(0.0), 100.0);
        assert_eq!(active_from_idle(37.5), 62.5);
        assert_eq!(active_from_idle(104.0), 0.0); // PDH may overshoot
        assert_eq!(active_from_idle(-3.0), 100.0);
        assert_eq!(active_from_idle(f64::NAN), 0.0);
        assert_eq!(active_from_idle(f64::INFINITY), 0.0);
    }

    #[test]
    fn each_counter_lands_in_its_own_field() {
        let mut d = DiskSample::new(3, vec!["C:".into()]);
        assert_eq!(d.active_percent, None);
        d.set(COUNTER_READ, 1.0);
        d.set(COUNTER_WRITE, 2.0);
        d.set(COUNTER_QUEUE, 3.0);
        d.set(COUNTER_LATENCY, 4.0);
        d.set(COUNTER_IDLE, 75.0);
        assert_eq!(d.read_bytes_per_sec, 1.0);
        assert_eq!(d.write_bytes_per_sec, 2.0);
        assert_eq!(d.queue_length, 3.0);
        assert_eq!(d.sec_per_transfer, 4.0);
        assert_eq!(d.active_percent, Some(25.0));
        d.set(99, 5.0); // unknown counter: nothing changes
        assert_eq!((d.read_bytes_per_sec, d.queue_length), (1.0, 3.0));
        assert_eq!(d.disk, 3);
    }

    #[test]
    fn space_sums_readable_volumes_and_never_reports_free_above_total() {
        assert_eq!(sum_space(&[]), None);
        assert_eq!(sum_space(&[None, None]), None);
        assert_eq!(
            sum_space(&[Some((10, 100)), None, Some((5, 50))]),
            Some((15, 150))
        );
        assert_eq!(sum_space(&[Some((200, 100))]), Some((100, 100)));
        // free and total are summed independently, then free is capped by total
        assert_eq!(
            sum_space(&[Some((100, 100)), Some((1, 1_000))]),
            Some((101, 1_100))
        );
        assert_eq!(sum_space(&[Some((7, 9))]), Some((7, 9)));
        assert_eq!(
            sum_space(&[Some((u64::MAX, u64::MAX)), Some((1, 1))]),
            Some((u64::MAX, u64::MAX))
        );
    }

    #[test]
    fn parses_instances() {
        assert_eq!(parse_instance("0 C:"), Some((0, vec!["C:".into()])));
        assert_eq!(
            parse_instance("1 D: E:"),
            Some((1, vec!["D:".into(), "E:".into()]))
        );
        assert_eq!(parse_instance("2"), Some((2, vec![])));
        assert_eq!(parse_instance("_Total"), None);
        assert_eq!(parse_instance(""), None);
        assert_eq!(parse_instance("99999999999 C:"), None);
    }
}
