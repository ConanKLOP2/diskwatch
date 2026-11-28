//! Thin `unsafe` wrapper over the PDH API.

use crate::{parse_instance, DiskSample};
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

fn check(status: u32) -> Result<(), PdhError> {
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
        };
        s.read = add(query, w!("\\PhysicalDisk(*)\\Disk Read Bytes/sec"))?;
        s.write = add(query, w!("\\PhysicalDisk(*)\\Disk Write Bytes/sec"))?;
        s.queue = add(query, w!("\\PhysicalDisk(*)\\Avg. Disk Queue Length"))?;
        s.latency = add(query, w!("\\PhysicalDisk(*)\\Avg. Disk sec/Transfer"))?;
        Ok(s)
    }

    /// Collect now and return one sample per physical disk (sorted by disk number).
    pub fn sample(&mut self) -> Result<Vec<DiskSample>, PdhError> {
        // SAFETY: `self.query` is a live query handle owned by `self`.
        check(unsafe { PdhCollectQueryData(self.query) })?;
        let mut rows: BTreeMap<u32, DiskSample> = BTreeMap::new();
        for (counter, which) in [
            (self.read, 0u8),
            (self.write, 1),
            (self.queue, 2),
            (self.latency, 3),
        ] {
            for (name, value) in read_array(counter)? {
                let Some((disk, volumes)) = parse_instance(&name) else {
                    continue;
                };
                let row = rows.entry(disk).or_insert_with(|| DiskSample {
                    disk,
                    volumes,
                    read_bytes_per_sec: 0.0,
                    write_bytes_per_sec: 0.0,
                    queue_length: 0.0,
                    sec_per_transfer: 0.0,
                });
                match which {
                    0 => row.read_bytes_per_sec = value,
                    1 => row.write_bytes_per_sec = value,
                    2 => row.queue_length = value,
                    _ => row.sec_per_transfer = value,
                }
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

fn add(query: PDH_HQUERY, path: PCWSTR) -> Result<PDH_HCOUNTER, PdhError> {
    let mut counter = PDH_HCOUNTER::default();
    // SAFETY: `path` is a valid NUL-terminated wide string literal, `counter` a valid out-pointer.
    check(unsafe { PdhAddEnglishCounterW(query, path, 0, &mut counter) })?;
    Ok(counter)
}

/// Read every instance of a wildcard counter as `(instance name, value)`.
/// Instances whose status is not valid (e.g. the first sample of a rate) are skipped.
fn read_array(counter: PDH_HCOUNTER) -> Result<Vec<(String, f64)>, PdhError> {
    let mut bytes: u32 = 0;
    let mut count: u32 = 0;
    // SAFETY: a null buffer with size 0 asks PDH for the required size; out-pointers are valid.
    let st = unsafe {
        PdhGetFormattedCounterArrayW(counter, PDH_FMT_DOUBLE, &mut bytes, &mut count, None)
    };
    if st != PDH_MORE_DATA {
        // No data yet (first sample) is reported as an error status: treat as empty.
        return if st == 0 || st == PDH_INVALID_DATA || st == PDH_NO_DATA {
            Ok(Vec::new())
        } else {
            Err(PdhError(st))
        };
    }
    let len = usize::try_from(bytes).map_err(|_| PdhError(st))?;
    if len == 0 || len > MAX_BUFFER_BYTES {
        return Err(PdhError(st));
    }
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
    let item_size = std::mem::size_of::<PDH_FMT_COUNTERVALUE_ITEM_W>();
    if count.checked_mul(item_size).is_none_or(|n| n > len) {
        return Err(PdhError(st));
    }
    let base = buf.as_ptr().cast::<PDH_FMT_COUNTERVALUE_ITEM_W>();
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        // SAFETY: `i < count` and `count * item_size <= len`, so the item lies inside `buf`.
        let item = unsafe { &*base.add(i) };
        let status = item.FmtValue.CStatus;
        if status != PDH_CSTATUS_VALID_DATA && status != PDH_CSTATUS_NEW_DATA {
            continue;
        }
        // SAFETY: PDH wrote a NUL-terminated name inside `buf` for each item.
        let name = unsafe { item.szName.to_string() }.unwrap_or_default();
        // SAFETY: the format was PDH_FMT_DOUBLE, so `doubleValue` is the active union field.
        let value = unsafe { item.FmtValue.Anonymous.doubleValue };
        out.push((
            name,
            if value.is_finite() {
                value.max(0.0)
            } else {
                0.0
            },
        ));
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
        }
    }
}
