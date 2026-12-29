//! PDH disk counters (M2): cheap, no administrator rights.
//!
//! Physical disks (`PhysicalDisk(*)`: read/write bytes per second, average queue length, seconds
//! per transfer, active time) and drive letters (`LogicalDisk(*)`, including free space), plus
//! `volume_space` and NVMe detection. The per-disk values are used for per-disk totals and as a
//! cross-check of ETW.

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
    let (disk, letters) = split_instance(name)?;
    Some((disk, letters.map(str::to_owned).collect()))
}

/// `parse_instance` without the copies: the disk number and the still borrowed drive letters.
fn split_instance(name: &str) -> Option<(u32, std::str::SplitWhitespace<'_>)> {
    let mut parts = name.split_whitespace();
    let disk: u32 = parts.next()?.parse().ok()?;
    Some((disk, parts))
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

/// One logical volume (drive letter) at one sampling instant, from `LogicalDisk(*)`.
#[derive(Debug, Clone, PartialEq)]
pub struct VolumeSample {
    /// Drive letter in the canonical `C:` form.
    pub volume: String,
    pub read_bytes_per_sec: f64,
    pub write_bytes_per_sec: f64,
    /// `None` when this counter is not available on the machine.
    pub queue_length: Option<f64>,
    pub sec_per_transfer: Option<f64>,
    /// Free space in bytes, from `Free Megabytes`.
    pub free_bytes: Option<u64>,
    /// `% Free Space`, within `0..=100`.
    pub free_percent: Option<f64>,
}

/// `LogicalDisk` counters in the order the sampler reads them.
pub const VCOUNTER_READ: u8 = 0;
pub const VCOUNTER_WRITE: u8 = 1;
pub const VCOUNTER_QUEUE: u8 = 2;
pub const VCOUNTER_LATENCY: u8 = 3;
pub const VCOUNTER_FREE_MB: u8 = 4;
pub const VCOUNTER_FREE_PCT: u8 = 5;

/// Parse a `LogicalDisk` instance name. Only plain drive letters (`C:`, any case) are kept;
/// `_Total`, `HarddiskVolume3` (volumes without a letter) and mount-point names return `None`.
pub fn parse_logical_instance(name: &str) -> Option<String> {
    let b = name.trim().as_bytes();
    if b.len() == 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        Some(format!("{}:", char::from(b[0].to_ascii_uppercase())))
    } else {
        None
    }
}

/// Megabytes (PDH `Free Megabytes`, 1 MB = 1048576 bytes) to bytes; `None` for NaN, negative or
/// values that do not fit a `u64`.
pub fn megabytes_to_bytes(mb: f64) -> Option<u64> {
    if !mb.is_finite() || mb < 0.0 {
        return None;
    }
    let bytes = mb * 1_048_576.0;
    // 2^64 as f64 is exact; anything at or above it does not fit.
    if bytes >= 18_446_744_073_709_551_616.0 {
        return None;
    }
    // Truncating the fractional byte is intended; the range was checked above.
    Some(bytes as u64)
}

impl VolumeSample {
    /// A sample with no data yet.
    pub fn new(volume: String) -> Self {
        Self {
            volume,
            read_bytes_per_sec: 0.0,
            write_bytes_per_sec: 0.0,
            queue_length: None,
            sec_per_transfer: None,
            free_bytes: None,
            free_percent: None,
        }
    }

    /// Store one counter value in the right field. Unknown counters are ignored.
    pub fn set(&mut self, counter: u8, value: f64) {
        match counter {
            // A rate that is not a finite non-negative number is no rate: 0, never NaN or a
            // negative value that would reach a chart or a sum.
            VCOUNTER_READ => self.read_bytes_per_sec = finite_rate(value),
            VCOUNTER_WRITE => self.write_bytes_per_sec = finite_rate(value),
            VCOUNTER_QUEUE => self.queue_length = finite_rate_opt(value),
            VCOUNTER_LATENCY => self.sec_per_transfer = finite_rate_opt(value),
            VCOUNTER_FREE_MB => self.free_bytes = megabytes_to_bytes(value),
            VCOUNTER_FREE_PCT => {
                self.free_percent = value.is_finite().then(|| value.clamp(0.0, 100.0));
            }
            _ => {}
        }
    }
}

fn finite_rate(v: f64) -> f64 {
    finite_rate_opt(v).unwrap_or(0.0)
}

fn finite_rate_opt(v: f64) -> Option<f64> {
    (v.is_finite() && v >= 0.0).then_some(v)
}

/// The drive letters each disk owns when PDH lists one letter under more than one disk (a
/// spanned volume, or a stale instance): a letter belongs to the lowest disk number that lists it
/// (compared case-insensitively), so a volume row appears once and its space is counted once.
/// Every disk in the input has an entry, possibly empty. The strings are kept as PDH gave them.
pub fn owned_letters<'a>(
    disks: impl IntoIterator<Item = (u32, &'a [String])>,
) -> std::collections::BTreeMap<u32, Vec<String>> {
    let mut sorted: Vec<(u32, &[String])> = disks.into_iter().collect();
    sorted.sort_by_key(|(d, _)| *d);
    let mut seen = std::collections::BTreeSet::new();
    let mut out = std::collections::BTreeMap::new();
    for (disk, letters) in sorted {
        let mine: &mut Vec<String> = out.entry(disk).or_default();
        for l in letters {
            if seen.insert(l.trim().to_ascii_uppercase()) {
                mine.push(l.clone());
            }
        }
    }
    out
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
#[cfg(windows)]
mod logical;
#[cfg(windows)]
mod sampler;
#[cfg(windows)]
mod space;
#[cfg(windows)]
pub use bus::detect_nvme;
#[cfg(windows)]
pub use logical::VolumeSampler;
#[cfg(windows)]
pub use sampler::{PdhError, Sampler};
#[cfg(windows)]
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
    fn a_letter_listed_under_two_disks_belongs_to_the_lowest_one() {
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<String>>();
        let (a, b, c) = (s(&["C:", "D:"]), s(&["d:", "E:"]), s(&["C:"]));
        // input order does not matter: the lowest disk number wins
        let owned = owned_letters([(2, c.as_slice()), (1, b.as_slice()), (0, a.as_slice())]);
        assert_eq!(owned[&0], s(&["C:", "D:"]));
        assert_eq!(owned[&1], s(&["E:"]));
        assert_eq!(owned[&2], Vec::<String>::new());
        assert_eq!(owned.len(), 3);
        // no duplicates inside one disk either
        let dup = s(&["F:", "f:", "F:"]);
        assert_eq!(owned_letters([(0, dup.as_slice())])[&0], s(&["F:"]));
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

    #[test]
    fn logical_instances_keep_only_drive_letters() {
        assert_eq!(parse_logical_instance("C:"), Some("C:".into()));
        assert_eq!(parse_logical_instance("d:"), Some("D:".into()));
        assert_eq!(parse_logical_instance(" e: "), Some("E:".into()));
        assert_eq!(parse_logical_instance("_Total"), None);
        assert_eq!(parse_logical_instance("HarddiskVolume3"), None);
        assert_eq!(parse_logical_instance("C:\\mount"), None);
        assert_eq!(parse_logical_instance("C"), None);
        assert_eq!(parse_logical_instance("1:"), None);
        assert_eq!(parse_logical_instance(""), None);
        assert_eq!(parse_logical_instance("é:"), None);
    }

    #[test]
    fn megabytes_convert_with_range_checks() {
        assert_eq!(megabytes_to_bytes(0.0), Some(0));
        assert_eq!(megabytes_to_bytes(1.0), Some(1_048_576));
        assert_eq!(megabytes_to_bytes(0.5), Some(524_288));
        assert_eq!(megabytes_to_bytes(-1.0), None);
        assert_eq!(megabytes_to_bytes(f64::NAN), None);
        assert_eq!(megabytes_to_bytes(f64::INFINITY), None);
        assert_eq!(megabytes_to_bytes(1e30), None);
        // the largest whole megabyte count that still fits
        assert!(megabytes_to_bytes(17_592_186_044_415.0).is_some());
        assert_eq!(megabytes_to_bytes(17_592_186_044_416.0), None);
    }

    #[test]
    fn each_volume_counter_lands_in_its_own_field() {
        let mut v = VolumeSample::new("C:".into());
        assert_eq!((v.queue_length, v.sec_per_transfer), (None, None));
        assert_eq!((v.free_bytes, v.free_percent), (None, None));
        v.set(VCOUNTER_READ, 1.0);
        v.set(VCOUNTER_WRITE, 2.0);
        v.set(VCOUNTER_QUEUE, 3.0);
        v.set(VCOUNTER_LATENCY, 0.004);
        v.set(VCOUNTER_FREE_MB, 2.0);
        v.set(VCOUNTER_FREE_PCT, 42.5);
        assert_eq!((v.read_bytes_per_sec, v.write_bytes_per_sec), (1.0, 2.0));
        assert_eq!(v.queue_length, Some(3.0));
        assert_eq!(v.sec_per_transfer, Some(0.004));
        assert_eq!(v.free_bytes, Some(2_097_152));
        assert_eq!(v.free_percent, Some(42.5));
        v.set(77, 9.0); // unknown counter: nothing changes
        assert_eq!(v.read_bytes_per_sec, 1.0);
        assert_eq!(v.volume, "C:");
    }

    #[test]
    fn junk_rates_become_zero_and_junk_queue_and_latency_become_none() {
        let mut v = VolumeSample::new("C:".into());
        for junk in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -1.0] {
            v.set(VCOUNTER_READ, 5.0);
            v.set(VCOUNTER_WRITE, 6.0);
            v.set(VCOUNTER_QUEUE, 1.0);
            v.set(VCOUNTER_LATENCY, 0.1);
            v.set(VCOUNTER_READ, junk);
            v.set(VCOUNTER_WRITE, junk);
            v.set(VCOUNTER_QUEUE, junk);
            v.set(VCOUNTER_LATENCY, junk);
            assert_eq!((v.read_bytes_per_sec, v.write_bytes_per_sec), (0.0, 0.0));
            assert_eq!((v.queue_length, v.sec_per_transfer), (None, None));
        }
        v.set(VCOUNTER_READ, 0.0);
        v.set(VCOUNTER_QUEUE, 0.0);
        assert_eq!((v.read_bytes_per_sec, v.queue_length), (0.0, Some(0.0)));
    }

    #[test]
    fn free_percent_is_clamped_and_junk_is_dropped() {
        let mut v = VolumeSample::new("D:".into());
        v.set(VCOUNTER_FREE_PCT, 104.0);
        assert_eq!(v.free_percent, Some(100.0));
        v.set(VCOUNTER_FREE_PCT, -3.0);
        assert_eq!(v.free_percent, Some(0.0));
        v.set(VCOUNTER_FREE_PCT, f64::NAN);
        assert_eq!(v.free_percent, None);
        v.set(VCOUNTER_FREE_MB, f64::NAN);
        assert_eq!(v.free_bytes, None);
    }
}
