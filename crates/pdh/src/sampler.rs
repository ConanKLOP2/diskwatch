//! Thin `unsafe` wrapper over the PDH API.

use crate::{split_instance, DiskSample};
use std::collections::BTreeMap;
use windows::core::{w, PCWSTR};
use windows::Win32::System::Performance::{
    PdhAddEnglishCounterW, PdhCloseQuery, PdhCollectQueryData, PdhGetFormattedCounterArrayW,
    PdhOpenQueryW, PDH_FMT_COUNTERVALUE_ITEM_W, PDH_FMT_DOUBLE, PDH_HCOUNTER, PDH_HQUERY,
};

const PDH_MORE_DATA: u32 = 0x800007D2;
/// No valid value yet (first collection of a rate counter) or no instances.
const PDH_INVALID_DATA: u32 = 0xC0000BBA;
const PDH_NO_DATA: u32 = 0x800007D5;
const PDH_CSTATUS_VALID_DATA: u32 = 0;
const PDH_CSTATUS_NEW_DATA: u32 = 1;
/// Upper bound on a PDH buffer we are willing to allocate (untrusted size from the API).
const MAX_BUFFER_BYTES: usize = 4 * 1024 * 1024;

/// A PDH call failed with this status code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PdhError(pub u32);

impl std::fmt::Display for PdhError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PDH error 0x{:08X}", self.0)
    }
}
impl std::error::Error for PdhError {}

pub(crate) fn check(status: u32) -> Result<(), PdhError> {
    if status == 0 {
        Ok(())
    } else {
        Err(PdhError(status))
    }
}

/// Samples all physical disks. Rate counters need two collections, so the first
/// `sample()` returns an empty list.
pub struct Sampler {
    query: PDH_HQUERY,
    read: PDH_HCOUNTER,
    write: PDH_HCOUNTER,
    queue: PDH_HCOUNTER,
    latency: PDH_HCOUNTER,
    idle: PDH_HCOUNTER,
}

impl Sampler {
    pub fn new() -> Result<Self, PdhError> {
        let mut query = PDH_HQUERY::default();
        // SAFETY: `query` is a valid out-pointer; a null data source means the local machine.
        check(unsafe { PdhOpenQueryW(PCWSTR::null(), 0, &mut query) })?;
        // Build the value first so that `Drop` closes the query if a later step fails.
        let mut s = Sampler {
            query,
            read: PDH_HCOUNTER::default(),
            write: PDH_HCOUNTER::default(),
            queue: PDH_HCOUNTER::default(),
            latency: PDH_HCOUNTER::default(),
            idle: PDH_HCOUNTER::default(),
        };
        s.read = add(query, w!("\\PhysicalDisk(*)\\Disk Read Bytes/sec"))?;
        s.write = add(query, w!("\\PhysicalDisk(*)\\Disk Write Bytes/sec"))?;
        s.queue = add(query, w!("\\PhysicalDisk(*)\\Avg. Disk Queue Length"))?;
        s.latency = add(query, w!("\\PhysicalDisk(*)\\Avg. Disk sec/Transfer"))?;
        s.idle = add(query, w!("\\PhysicalDisk(*)\\% Idle Time"))?;
        Ok(s)
    }

    /// Collect now and return one sample per physical disk (sorted by disk number).
    pub fn sample(&mut self) -> Result<Vec<DiskSample>, PdhError> {
        // SAFETY: `self.query` is a live query handle owned by `self`.
        check(unsafe { PdhCollectQueryData(self.query) })?;
        let mut rows: BTreeMap<u32, DiskSample> = BTreeMap::new();
        for (counter, which) in [
            (self.read, crate::COUNTER_READ),
            (self.write, crate::COUNTER_WRITE),
            (self.queue, crate::COUNTER_QUEUE),
            (self.latency, crate::COUNTER_LATENCY),
            (self.idle, crate::COUNTER_IDLE),
        ] {
            for (name, value) in read_array(counter)? {
                let Some((disk, letters)) = split_instance(&name) else {
                    continue;
                };
                // The letters are copied for a new row only, not for every counter.
                rows.entry(disk)
                    .or_insert_with(|| DiskSample::new(disk, letters.map(str::to_owned).collect()))
                    .set(which, value);
            }
        }
        Ok(rows.into_values().collect())
    }
}

impl Drop for Sampler {
    fn drop(&mut self) {
        // SAFETY: the handle was opened by `PdhOpenQueryW` and is closed exactly once here.
        unsafe {
            PdhCloseQuery(self.query);
        }
    }
}

pub(crate) fn add(query: PDH_HQUERY, path: PCWSTR) -> Result<PDH_HCOUNTER, PdhError> {
    let mut counter = PDH_HCOUNTER::default();
    // SAFETY: `path` is a valid NUL-terminated wide string literal, `counter` a valid out-pointer.
    check(unsafe { PdhAddEnglishCounterW(query, path, 0, &mut counter) })?;
    Ok(counter)
}

/// What the size query's status means: `Ok(true)` there is data to read, `Ok(false)` there is
/// none (no instances, or the first collection of a rate counter), `Err` a real failure.
/// PDH reports "no data" through error statuses, which are not failures here.
fn has_data(status: u32) -> Result<bool, PdhError> {
    match status {
        PDH_MORE_DATA => Ok(true),
        0 | PDH_INVALID_DATA | PDH_NO_DATA => Ok(false),
        other => Err(PdhError(other)),
    }
}

/// The buffer size PDH asked for, if it is one we are willing to allocate.
fn buffer_len(bytes: u32) -> Option<usize> {
    usize::try_from(bytes)
        .ok()
        .filter(|len| (1..=MAX_BUFFER_BYTES).contains(len))
}

/// Whether `count` items of the array lie inside a buffer of `len` bytes.
fn items_fit(count: usize, len: usize) -> bool {
    count
        .checked_mul(std::mem::size_of::<PDH_FMT_COUNTERVALUE_ITEM_W>())
        .is_some_and(|n| n <= len)
}

/// Whether an item with this `CStatus` carries a value.
fn is_valid_item(status: u32) -> bool {
    matches!(status, PDH_CSTATUS_VALID_DATA | PDH_CSTATUS_NEW_DATA)
}

/// A value as we report it: never negative, 0 for NaN and infinities.
fn sane_value(value: f64) -> f64 {
    if value.is_finite() {
        value.max(0.0)
    } else {
        0.0
    }
}

/// Read every instance of a wildcard counter as `(instance name, value)`.
/// Instances whose status is not valid (e.g. the first sample of a rate) are skipped.
pub(crate) fn read_array(counter: PDH_HCOUNTER) -> Result<Vec<(String, f64)>, PdhError> {
    let mut bytes: u32 = 0;
    let mut count: u32 = 0;
    // SAFETY: a null buffer with size 0 asks PDH for the required size; out-pointers are valid.
    let st = unsafe {
        PdhGetFormattedCounterArrayW(counter, PDH_FMT_DOUBLE, &mut bytes, &mut count, None)
    };
    if !has_data(st)? {
        return Ok(Vec::new());
    }
    let len = buffer_len(bytes).ok_or(PdhError(st))?;
    // u64 elements give the 8-byte alignment the item structs need.
    let words = len.div_ceil(8);
    let mut buf = vec![0u64; words];
    // SAFETY: `buf` is at least `bytes` long and 8-byte aligned; PDH fills it with `count`
    // items followed by their name strings, all inside the buffer.
    let st = unsafe {
        PdhGetFormattedCounterArrayW(
            counter,
            PDH_FMT_DOUBLE,
            &mut bytes,
            &mut count,
            Some(buf.as_mut_ptr().cast::<PDH_FMT_COUNTERVALUE_ITEM_W>()),
        )
    };
    if st == PDH_INVALID_DATA || st == PDH_NO_DATA {
        return Ok(Vec::new());
    }
    check(st)?;
    let count = usize::try_from(count).map_err(|_| PdhError(st))?;
    if !items_fit(count, len) {
        return Err(PdhError(st));
    }
    let base = buf.as_ptr().cast::<PDH_FMT_COUNTERVALUE_ITEM_W>();
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        // SAFETY: `i < count` and `items_fit(count, len)`, so the item lies inside `buf`.
        let item = unsafe { &*base.add(i) };
        if !is_valid_item(item.FmtValue.CStatus) {
            continue;
        }
        // SAFETY: PDH wrote a NUL-terminated name inside `buf` for each item.
        let name = unsafe { item.szName.to_string() }.unwrap_or_default();
        // SAFETY: the format was PDH_FMT_DOUBLE, so `doubleValue` is the active union field.
        let value = unsafe { item.FmtValue.Anonymous.doubleValue };
        out.push((name, sane_value(value)));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Live smoke test: PDH needs no admin and every Windows machine has a disk.
    /// Throttle-free: the second collection follows the first immediately, values may be 0.
    #[test]
    fn live_sample_returns_disks_with_sane_values() {
        let mut s = Sampler::new().expect("open PDH");
        s.sample().expect("first sample");
        std::thread::sleep(std::time::Duration::from_millis(1000));
        let disks = s.sample().expect("second sample");
        assert!(!disks.is_empty(), "no physical disks reported");
        for d in &disks {
            assert!(d.read_bytes_per_sec >= 0.0 && d.write_bytes_per_sec >= 0.0);
            assert!(d.queue_length >= 0.0 && d.sec_per_transfer >= 0.0);
            if let Some(a) = d.active_percent {
                assert!((0.0..=100.0).contains(&a), "active {a}");
            }
        }
    }

    #[test]
    fn a_failed_status_is_an_error_that_names_its_code() {
        assert_eq!(check(0), Ok(()));
        assert_eq!(check(5), Err(PdhError(5)));
        // The code is what a user can look up.
        assert_eq!(PdhError(0xC000_0BBC).to_string(), "PDH error 0xC0000BBC");
        assert_eq!(PdhError(5).to_string(), "PDH error 0x00000005");
    }

    #[test]
    fn the_size_query_status_tells_data_from_no_data_from_failure() {
        assert_eq!(has_data(PDH_MORE_DATA), Ok(true));
        for empty in [0, PDH_INVALID_DATA, PDH_NO_DATA] {
            assert_eq!(has_data(empty), Ok(false), "{empty:#X}");
        }
        assert_eq!(has_data(0xC000_0BBC), Err(PdhError(0xC000_0BBC)));
    }

    #[test]
    fn a_counter_that_does_not_exist_is_an_error_not_an_empty_list() {
        assert!(read_array(PDH_HCOUNTER::default()).is_err());
    }

    #[test]
    fn only_a_non_empty_buffer_of_at_most_four_mebibytes_is_allocated() {
        const FOUR_MIB: u32 = 4_194_304;
        assert_eq!(buffer_len(0), None);
        assert_eq!(buffer_len(1), Some(1));
        assert_eq!(buffer_len(FOUR_MIB), Some(4_194_304));
        assert_eq!(buffer_len(FOUR_MIB + 1), None);
        assert_eq!(buffer_len(u32::MAX), None);
    }

    #[test]
    fn an_item_count_must_fit_the_buffer() {
        let item = std::mem::size_of::<PDH_FMT_COUNTERVALUE_ITEM_W>();
        assert!(items_fit(0, 0));
        assert!(items_fit(3, 3 * item), "exactly full");
        assert!(!items_fit(3, 3 * item - 1));
        assert!(!items_fit(usize::MAX, usize::MAX), "the size overflows");
    }

    #[test]
    fn only_valid_and_new_items_carry_a_value() {
        assert!(is_valid_item(PDH_CSTATUS_VALID_DATA));
        assert!(is_valid_item(PDH_CSTATUS_NEW_DATA));
        for bad in [2, PDH_INVALID_DATA, PDH_NO_DATA] {
            assert!(!is_valid_item(bad), "{bad:#X}");
        }
    }

    #[test]
    fn values_are_never_negative_or_non_finite() {
        assert_eq!(sane_value(12.5), 12.5);
        assert_eq!(sane_value(-1.0), 0.0);
        assert_eq!(sane_value(f64::NAN), 0.0);
        assert_eq!(sane_value(f64::INFINITY), 0.0);
    }

    /// Private memory of this process, in bytes.
    fn private_bytes() -> usize {
        use windows::Win32::System::ProcessStatus::{
            GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS, PROCESS_MEMORY_COUNTERS_EX,
        };
        use windows::Win32::System::Threading::GetCurrentProcess;
        let mut c = PROCESS_MEMORY_COUNTERS_EX::default();
        // SAFETY: `c` is a writable `PROCESS_MEMORY_COUNTERS_EX` and its size is passed, which is
        // how the API tells the extended record apart; the pseudo handle needs no closing.
        unsafe {
            GetProcessMemoryInfo(
                GetCurrentProcess(),
                std::ptr::from_mut(&mut c).cast::<PROCESS_MEMORY_COUNTERS>(),
                std::mem::size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32,
            )
        }
        .expect("process memory");
        c.PrivateUsage
    }

    /// A PDH query owns no kernel handle, so only memory shows whether `Drop` closed it: an open
    /// query with its five counters, collected once, holds over 20 KiB. Measured in a child run
    /// of the test binary, where no other test allocates at the same time.
    #[test]
    fn dropping_a_sampler_closes_its_query() {
        const CHILD: &str = "DW_PDH_DROP_CHILD";
        const NAME: &str = "sampler::tests::dropping_a_sampler_closes_its_query";
        if std::env::var_os(CHILD).is_none() {
            let out = std::process::Command::new(std::env::current_exe().expect("test binary"))
                .args([NAME, "--exact", "--test-threads=1", "--nocapture"])
                .env(CHILD, "1")
                .output()
                .expect("run the child");
            let text = String::from_utf8_lossy(&out.stdout);
            assert!(
                out.status.success() && text.contains("1 passed"),
                "{text}{}",
                String::from_utf8_lossy(&out.stderr)
            );
            return;
        }
        let cycle = || {
            let mut s = Sampler::new().expect("open PDH");
            s.sample().expect("collect");
        };
        // Let PDH load its tables and the heap settle first.
        (0..50).for_each(|_| cycle());
        let before = private_bytes();
        (0..600).for_each(|_| cycle());
        let grown = private_bytes().saturating_sub(before);
        // Leaked queries would hold over 12 MiB.
        assert!(grown < 6 * 1024 * 1024, "grew by {grown} bytes");
    }
}
