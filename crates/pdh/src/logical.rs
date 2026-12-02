//! `LogicalDisk(*)` counters per drive letter: rates, queue, response time and free space.
//! Same API, same errors and same no-administrator promise as the `PhysicalDisk` sampler.

use crate::sampler::{add, check, read_array};
use crate::{
    parse_logical_instance, PdhError, VolumeSample, VCOUNTER_FREE_MB, VCOUNTER_FREE_PCT,
    VCOUNTER_LATENCY, VCOUNTER_QUEUE, VCOUNTER_READ, VCOUNTER_WRITE,
};
use std::collections::BTreeMap;
use windows::core::{w, PCWSTR};
use windows::Win32::System::Performance::{
    PdhCloseQuery, PdhCollectQueryData, PdhOpenQueryW, PDH_HCOUNTER, PDH_HQUERY,
};

/// Samples every drive letter. Rate counters need two collections, so the first `sample()`
/// returns an empty list. Read and write rates are required; queue, response time and free
/// space are optional and stay `None` when the machine does not offer them.
pub struct VolumeSampler {
    query: PDH_HQUERY,
    /// `(counter handle, which field)`, in the order they are read.
    counters: Vec<(PDH_HCOUNTER, u8)>,
}

impl VolumeSampler {
    pub fn new() -> Result<Self, PdhError> {
        let mut query = PDH_HQUERY::default();
        // SAFETY: `query` is a valid out-pointer; a null data source means the local machine.
        check(unsafe { PdhOpenQueryW(PCWSTR::null(), 0, &mut query) })?;
        // Build the value first so that `Drop` closes the query if a later step fails.
        let mut s = VolumeSampler {
            query,
            counters: Vec::new(),
        };
        s.counters.push((
            add(query, w!("\\LogicalDisk(*)\\Disk Read Bytes/sec"))?,
            VCOUNTER_READ,
        ));
        s.counters.push((
            add(query, w!("\\LogicalDisk(*)\\Disk Write Bytes/sec"))?,
            VCOUNTER_WRITE,
        ));
        for (path, which) in [
            (
                w!("\\LogicalDisk(*)\\Avg. Disk Queue Length"),
                VCOUNTER_QUEUE,
            ),
            (
                w!("\\LogicalDisk(*)\\Avg. Disk sec/Transfer"),
                VCOUNTER_LATENCY,
            ),
            (w!("\\LogicalDisk(*)\\Free Megabytes"), VCOUNTER_FREE_MB),
            (w!("\\LogicalDisk(*)\\% Free Space"), VCOUNTER_FREE_PCT),
        ] {
            // Optional counters: a machine without one still gets rates.
            if let Ok(c) = add(query, path) {
                s.counters.push((c, which));
            }
        }
        Ok(s)
    }

    /// Collect now and return one sample per drive letter (sorted by letter).
    pub fn sample(&mut self) -> Result<Vec<VolumeSample>, PdhError> {
        // SAFETY: `self.query` is a live query handle owned by `self`.
        check(unsafe { PdhCollectQueryData(self.query) })?;
        let mut rows: BTreeMap<String, VolumeSample> = BTreeMap::new();
        for (counter, which) in &self.counters {
            for (name, value) in read_array(*counter)? {
                let Some(volume) = parse_logical_instance(&name) else {
                    continue;
                };
                rows.entry(volume.clone())
                    .or_insert_with(|| VolumeSample::new(volume))
                    .set(*which, value);
            }
        }
        Ok(rows.into_values().collect())
    }
}

impl Drop for VolumeSampler {
    fn drop(&mut self) {
        // SAFETY: the handle was opened by `PdhOpenQueryW` and is closed exactly once here.
        unsafe {
            PdhCloseQuery(self.query);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Live smoke test: `LogicalDisk` needs no admin and every Windows machine has a drive letter.
    #[test]
    fn live_sample_returns_drive_letters_with_sane_values() {
        let mut s = VolumeSampler::new().expect("open PDH");
        s.sample().expect("first sample");
        // Rate counters need a second collection: poll until they report, within a bound.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let vols = loop {
            let vols = s.sample().expect("next sample");
            if !vols.is_empty() || std::time::Instant::now() >= deadline {
                break vols;
            }
            std::thread::yield_now();
            std::thread::sleep(std::time::Duration::from_millis(50));
        };
        assert!(!vols.is_empty(), "no drive letters reported");
        for v in &vols {
            assert!(parse_logical_instance(&v.volume).is_some(), "{}", v.volume);
            assert!(v.read_bytes_per_sec >= 0.0 && v.write_bytes_per_sec >= 0.0);
            if let Some(p) = v.free_percent {
                assert!((0.0..=100.0).contains(&p), "free {p}");
            }
        }
    }
}
