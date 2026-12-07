//! Per-volume (drive letter) rows of the Storage table: the data type and the pure code that
//! builds it from PDH `LogicalDisk` samples (real mode) or from the aggregator (demo).

use crate::i18n::{t, Lang, Text};
use crate::states::fill;
use diskwatch_core::fmt::human_bytes;
use diskwatch_core::{Aggregator, KindTally, VolumeKind, VolumeNote, VolumeNotes};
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
    /// Kind and span from the volume map (D70); the default when it could not say.
    pub note: VolumeNote,
    /// `(older, history)` rates of this volume for the graph of its own panel (D103).
    pub graph: (crate::source::Rates, crate::source::Rates),
}

/// The volume rows of one disk: its drive letters (as PDH lists them) in the same order, each
/// with the matching `LogicalDisk` sample and the free/total space when known. A letter without
/// a sample still gets a row with zero rates, so the list never loses a drive.
/// `notes` gives each letter its kind and span.
pub fn infos(
    letters: &[String],
    samples: &[VolumeSample],
    space: &BTreeMap<String, Option<(u64, u64)>>,
    notes: &VolumeNotes,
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
                note: notes.get(&letter).copied().unwrap_or_default(),
                graph: Default::default(),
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
                note: VolumeNote::default(),
                graph: (
                    Vec::new(),
                    agg.volume_history(v, now_ms, crate::source::HISTORY_SECS as u64)
                        .iter()
                        .map(|(_, c)| (c.read_bytes as f64, c.write_bytes as f64))
                        .collect(),
                ),
            }
        })
        .collect()
}

/// The word for a kind, in the language of the UI.
pub fn kind_word(lang: Lang, kind: VolumeKind) -> &'static str {
    t(
        lang,
        match kind {
            VolumeKind::Local => Text::KindLocal,
            VolumeKind::Network => Text::KindNetwork,
            VolumeKind::Virtual => Text::KindVirtual,
            VolumeKind::Removable => Text::KindRemovable,
            VolumeKind::Unknown => Text::KindUnknown,
        },
    )
}

/// The small tag next to a drive letter: `removable`, or `local, spans 3 disks` for a volume on
/// several disks (its I/O is attributed to the first one). `None` when the volume map said
/// nothing about the letter (the default note), so no tag is better than a guess.
pub fn tag(lang: Lang, note: &VolumeNote) -> Option<String> {
    if *note == VolumeNote::default() {
        return None;
    }
    let kind = kind_word(lang, note.kind);
    Some(match note.spans_disks() {
        Some(n) => format!(
            "{kind}, {}",
            fill(t(lang, Text::SpansDisks), &[&n.to_string()])
        ),
        None => kind.to_string(),
    })
}

/// The tag of a disk row that has a single volume (its volume rows are hidden): only when it
/// tells something, i.e. the volume is not plain local or it spans several disks.
pub fn disk_row_tag(lang: Lang, volumes: &[VolumeInfo]) -> Option<String> {
    match volumes {
        [only] if only.note.kind != VolumeKind::Local || only.note.spans_disks().is_some() => {
            tag(lang, &only.note)
        }
        _ => None,
    }
}

/// The one notice of the Storage table (D70): I/O that went to network, virtual or unidentified
/// targets is in no disk's numbers. `None` when nothing was counted.
pub fn not_attributable_notice(lang: Lang, counted: &KindTally) -> Option<String> {
    let total = counted.total();
    if total.events == 0 {
        return None;
    }
    let parts: Vec<String> = VolumeKind::ALL
        .iter()
        .filter(|k| counted.get(**k).events > 0)
        .map(|k| format!("{} {}", kind_word(lang, *k), counted.get(*k).events))
        .collect();
    // Precision loss above 2^53 is irrelevant for a displayed size.
    let size = human_bytes(total.bytes as f64);
    Some(fill(
        t(lang, Text::NotAttributableNotice),
        &[&total.events.to_string(), &size, &parts.join(", ")],
    ))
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
            &VolumeNotes::new(),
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
        let rows = infos(
            &letters(&["e:", "", "C:\\x", "cd"]),
            &[],
            &BTreeMap::new(),
            &VolumeNotes::new(),
        );
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].letter, "E:");
        assert_eq!((rows[0].read_bps, rows[0].write_bps), (0.0, 0.0));
        assert_eq!((rows[0].queue, rows[0].latency_ms), (None, None));
        assert!(infos(
            &[],
            &[sample("C:", 1.0)],
            &BTreeMap::new(),
            &VolumeNotes::new()
        )
        .is_empty());
    }

    #[test]
    fn samples_match_letters_in_any_case() {
        let rows = infos(
            &letters(&["c:"]),
            &[sample("C:", 7.0)],
            &BTreeMap::from([("C:".to_string(), Some((1u64, 2u64)))]),
            &VolumeNotes::new(),
        );
        assert_eq!(rows[0].read_bps, 7.0);
        assert_eq!(rows[0].space, Some((1, 2)));
    }

    fn note(kind: VolumeKind, spans: u32) -> VolumeNote {
        VolumeNote { kind, spans }
    }

    #[test]
    fn a_letter_takes_the_note_of_the_map_and_defaults_without_one() {
        let notes: VolumeNotes = [("D:".to_string(), note(VolumeKind::Removable, 1))].into();
        let rows = infos(&letters(&["c:", "D:"]), &[], &BTreeMap::new(), &notes);
        assert_eq!(rows[0].note, VolumeNote::default());
        assert_eq!(rows[1].note, note(VolumeKind::Removable, 1));
    }

    #[test]
    fn the_tag_names_the_kind_and_flags_a_spanned_volume_in_every_language() {
        for (lang, local, spans) in [
            (Lang::En, "local", "local, spans 3 disks"),
            (Lang::Vi, "cục bộ", "cục bộ, trải trên 3 ổ"),
            (Lang::Zh, "本地", "本地, 跨 3 个磁盘"),
            (Lang::Ja, "ローカル", "ローカル, 3 台にまたがる"),
        ] {
            assert_eq!(
                tag(lang, &note(VolumeKind::Local, 1)).as_deref(),
                Some(local)
            );
            assert_eq!(
                tag(lang, &note(VolumeKind::Local, 3)).as_deref(),
                Some(spans)
            );
        }
        assert_eq!(
            tag(Lang::En, &note(VolumeKind::Network, 0)).as_deref(),
            Some("network")
        );
        assert_eq!(
            tag(Lang::En, &note(VolumeKind::Virtual, 2)).as_deref(),
            Some("virtual, spans 2 disks")
        );
        assert_eq!(
            tag(Lang::En, &note(VolumeKind::Removable, 1)).as_deref(),
            Some("removable")
        );
        assert_eq!(
            tag(Lang::En, &note(VolumeKind::Unknown, 1)).as_deref(),
            Some("unknown")
        );
        // nothing known about the letter: no tag rather than a guess
        assert_eq!(tag(Lang::En, &VolumeNote::default()), None);
    }

    #[test]
    fn a_single_volume_disk_row_is_tagged_only_when_the_tag_tells_something() {
        let v = |n: VolumeNote| VolumeInfo {
            letter: "D:".into(),
            read_bps: 0.0,
            write_bps: 0.0,
            queue: None,
            latency_ms: None,
            space: None,
            note: n,
            graph: Default::default(),
        };
        let tagged = |vols: &[VolumeInfo]| disk_row_tag(Lang::En, vols);
        assert_eq!(tagged(&[]), None);
        assert_eq!(tagged(&[v(note(VolumeKind::Local, 1))]), None);
        assert_eq!(tagged(&[v(VolumeNote::default())]), None);
        assert_eq!(
            tagged(&[v(note(VolumeKind::Removable, 1))]).as_deref(),
            Some("removable")
        );
        assert_eq!(
            tagged(&[v(note(VolumeKind::Local, 2))]).as_deref(),
            Some("local, spans 2 disks")
        );
        // several volumes: their own rows carry the tags, not the disk row
        assert_eq!(
            tagged(&[
                v(note(VolumeKind::Removable, 1)),
                v(note(VolumeKind::Removable, 1))
            ]),
            None
        );
    }

    #[test]
    fn the_notice_appears_only_with_counted_events_and_names_each_kind() {
        let mut t = KindTally::default();
        assert_eq!(not_attributable_notice(Lang::En, &t), None);
        t.add(VolumeKind::Network, 2048);
        t.add(VolumeKind::Network, 1024);
        t.add(VolumeKind::Virtual, 0);
        assert_eq!(
            not_attributable_notice(Lang::En, &t).as_deref(),
            Some(
                "3 events (3.0 KB) went to network, virtual or unidentified targets and are not \
                 counted in any physical disk's numbers (network 2, virtual 1)."
            )
        );
        for lang in Lang::ALL {
            let s = not_attributable_notice(lang, &t).unwrap();
            assert!(!s.contains("{}"), "{lang:?}: {s}");
            assert!(s.contains("3.0 KB") && s.contains('3'), "{lang:?}: {s}");
        }
        assert!(not_attributable_notice(Lang::Vi, &t)
            .unwrap()
            .contains("mạng 2, ảo 1"));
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
            note: VolumeNote::default(),
            graph: Default::default(),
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
