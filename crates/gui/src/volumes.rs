//! Per-volume (drive letter) rows of the Storage table: the data type and the pure code that
//! builds it from PDH `LogicalDisk` samples (real mode) or from the aggregator (demo).

use diskwatch_core::Aggregator;
use diskwatch_pdh::VolumeSample;
use std::collections::BTreeMap;

/// One drive letter of a disk.
#[derive(Clone, Debug, PartialEq)]
pub struct VolumeInfo {
    /// Canonical drive letter, e.g. `C:`.
    pub letter: String,
    pub read_bps: f64,
    pub write_bps: f64,
    /// `None` when the counter is not available.
    pub queue: Option<f64>,
    pub latency_ms: Option<f64>,
    /// Free and total bytes; `None` when the drive cannot be read.
    pub space: Option<(u64, u64)>,
}

/// The volume rows of one disk: its drive letters (as PDH lists them) in the same order, each
/// with the matching `LogicalDisk` sample and the free/total space when known. A letter without
/// a sample still gets a row with zero rates, so the list never loses a drive.
pub fn infos(
    letters: &[String],
    samples: &[VolumeSample],
    space: &BTreeMap<String, Option<(u64, u64)>>,
) -> Vec<VolumeInfo> {
    letters
        .iter()
        .filter_map(|l| diskwatch_core::parse_volume_arg(l))
        .map(|letter| {
            let s = samples
                .iter()
                .find(|s| s.volume.eq_ignore_ascii_case(&letter));
            VolumeInfo {
                read_bps: s.map_or(0.0, |s| s.read_bytes_per_sec),
                write_bps: s.map_or(0.0, |s| s.write_bytes_per_sec),
                queue: s.and_then(|s| s.queue_length),
                latency_ms: s.and_then(|s| s.sec_per_transfer).map(|x| x * 1000.0),
                space: space.get(&letter).copied().flatten(),
                letter,
            }
        })
        .collect()
}

/// Volume rows of a disk from what the aggregator saw in the last second (demo mode, where there
/// is no PDH). No queue or response time: those exist only in the performance counters.
pub fn from_aggregator(agg: &Aggregator, disk: u32, now_ms: u64) -> Vec<VolumeInfo> {
    agg.volumes_of_disk(disk)
        .iter()
        .map(|v| {
            let last = agg
                .volume_history(v, now_ms, 1)
                .last()
                .map(|(_, c)| (c.read_bytes, c.write_bytes))
                .unwrap_or((0, 0));
            VolumeInfo {
                letter: v.to_string(),
                // Precision loss above 2^53 is irrelevant for a displayed rate.
                read_bps: last.0 as f64,
                write_bps: last.1 as f64,
                queue: None,
                latency_ms: None,
                space: None,
            }
        })
        .collect()
}

/// The Storage table lists a disk's volumes under it only when there is more than one: with a
/// single drive letter the disk row already is that volume.
pub fn show_rows(volumes: &[VolumeInfo]) -> bool {
    volumes.len() > 1
}

#[cfg(test)]
mod tests {
    use super::*;
    use diskwatch_core::{Config, IoEvent, IoKind};
    use std::sync::Arc;

    fn sample(letter: &str, read: f64) -> VolumeSample {
        let mut s = VolumeSample::new(letter.into());
        s.read_bytes_per_sec = read;
        s.write_bytes_per_sec = read * 2.0;
        s
    }

    fn letters(l: &[&str]) -> Vec<String> {
        l.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn rows_follow_the_letters_of_the_disk_and_take_their_own_numbers() {
        let mut a = sample("D:", 10.0);
        a.queue_length = Some(1.5);
        a.sec_per_transfer = Some(0.004);
        let space = BTreeMap::from([("D:".to_string(), Some((5u64, 50u64)))]);
        let rows = infos(
            &letters(&["C:", "D:"]),
            &[a, sample("C:", 1.0), sample("Z:", 99.0)],
            &space,
        );
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].letter, "C:");
        assert_eq!((rows[0].read_bps, rows[0].write_bps), (1.0, 2.0));
        assert_eq!(rows[0].space, None);
        assert_eq!(rows[1].letter, "D:");
        assert_eq!(rows[1].queue, Some(1.5));
        assert_eq!(rows[1].latency_ms, Some(4.0));
        assert_eq!(rows[1].space, Some((5, 50)));
    }

    #[test]
    fn a_letter_without_a_sample_keeps_a_zero_row_and_junk_letters_are_dropped() {
        let rows = infos(&letters(&["e:", "", "C:\\x", "cd"]), &[], &BTreeMap::new());
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].letter, "E:");
        assert_eq!((rows[0].read_bps, rows[0].write_bps), (0.0, 0.0));
        assert_eq!((rows[0].queue, rows[0].latency_ms), (None, None));
        assert!(infos(&[], &[sample("C:", 1.0)], &BTreeMap::new()).is_empty());
    }

    #[test]
    fn samples_match_letters_in_any_case() {
        let rows = infos(
            &letters(&["c:"]),
            &[sample("C:", 7.0)],
            &BTreeMap::from([("C:".to_string(), Some((1u64, 2u64)))]),
        );
        assert_eq!(rows[0].read_bps, 7.0);
        assert_eq!(rows[0].space, Some((1, 2)));
    }

    #[test]
    fn only_disks_with_several_volumes_show_rows() {
        let v = |l: &str| VolumeInfo {
            letter: l.into(),
            read_bps: 0.0,
            write_bps: 0.0,
            queue: None,
            latency_ms: None,
            space: None,
        };
        assert!(!show_rows(&[]));
        assert!(!show_rows(&[v("C:")]));
        assert!(show_rows(&[v("C:"), v("D:")]));
    }

    #[test]
    fn demo_rows_come_from_the_last_second_of_each_volume() {
        let mut agg = Aggregator::new(Config::default());
        let mut rec = |ms: u64, vol: &str, bytes: u64, kind: IoKind| {
            agg.record(&IoEvent {
                ts_ms: ms,
                disk: 1,
                pid: 1,
                process: Arc::from("p"),
                file: None,
                kind,
                bytes,
                latency_us: None,
                volume: Some(Arc::from(vol)),
            });
        };
        rec(5_100, "D:", 100, IoKind::Read);
        rec(5_200, "E:", 300, IoKind::Write);
        rec(4_100, "E:", 999, IoKind::Write); // an older second: not counted
        let rows = from_aggregator(&agg, 1, 5_500);
        assert_eq!(rows.len(), 2);
        assert_eq!((rows[0].letter.as_str(), rows[0].read_bps), ("D:", 100.0));
        assert_eq!((rows[1].letter.as_str(), rows[1].write_bps), ("E:", 300.0));
        assert!(rows.iter().all(|r| r.queue.is_none() && r.space.is_none()));
        assert!(from_aggregator(&agg, 9, 5_500).is_empty());
    }
}
