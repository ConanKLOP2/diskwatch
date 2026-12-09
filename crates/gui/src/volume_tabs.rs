//! A panel for each drive letter of a disk that holds several (D103): C: and D: side by side
//! though they are one physical disk.
//!
//! A panel is named by one number. A physical disk uses its own number; a volume uses a number
//! with the top bit set, made of the disk number and the letter, so that panels, their state and
//! their windows need no second key.

use std::collections::HashMap;
use std::sync::Arc;

use crate::source::{DiskInfo, DiskTables, Snapshot};

const VOLUME: u32 = 1 << 31;

/// The panel number of the volume `letter` (`C:`) of `disk`.
pub fn id(disk: u32, letter: &str) -> Option<u32> {
    let l = letter.bytes().next().filter(u8::is_ascii_alphabetic)?;
    (disk < (1 << 23)).then(|| VOLUME | (disk << 8) | u32::from(l.to_ascii_uppercase()))
}

/// `(disk, letter)` of a volume panel number; `None` for a physical disk.
pub fn parts(id: u32) -> Option<(u32, char)> {
    (id & VOLUME != 0).then(|| ((id & !VOLUME) >> 8, char::from((id & 0xff) as u8)))
}

/// The panels of a layout: each drive letter of a disk with several, else the disk itself.
pub fn panel_ids(disks: &[DiskInfo]) -> Vec<u32> {
    let mut out = Vec::new();
    for d in disks {
        let volumes: Vec<u32> = d
            .volumes
            .iter()
            .filter_map(|v| id(d.disk, &v.letter))
            .collect();
        if volumes.len() > 1 {
            out.extend(volumes);
        } else {
            out.push(d.disk);
        }
    }
    out
}

/// The rows of the volume `panel` inside the tables of its disk, which `split` copies from.
pub fn rows_mut(tables: &mut HashMap<u32, DiskTables>, panel: u32) -> Option<&mut DiskTables> {
    let (disk, letter) = parts(panel)?;
    let name = format!("{letter}:");
    tables
        .get_mut(&disk)?
        .volumes
        .iter_mut()
        .find(|(n, _)| n.eq_ignore_ascii_case(&name))
        .map(|(_, rows)| Arc::make_mut(rows))
}

/// What a volume panel shows: the numbers of each volume as if it were a disk, and its rows put
/// into `snap.tables` under the panel number. Reports and the Storage table keep reading
/// `snap.disks`, so nothing is counted twice.
pub fn split(snap: &mut Snapshot) -> Vec<DiskInfo> {
    let mut units = Vec::new();
    for d in &snap.disks {
        if d.volumes.len() < 2 {
            continue;
        }
        for v in &d.volumes {
            let Some(unit) = id(d.disk, &v.letter) else {
                continue;
            };
            units.push(DiskInfo {
                disk: unit,
                label: v.letter.clone(),
                read_bps: v.read_bps,
                write_bps: v.write_bps,
                queue: v.queue.unwrap_or(0.0),
                latency_ms: v.latency_ms.unwrap_or(0.0),
                active_percent: None,
                space: v.space,
                history: v.graph.1.clone(),
                older: v.graph.0.clone(),
                volumes: Vec::new(),
                gap: None,
            });
            let Some(whole) = snap.tables.get(&d.disk) else {
                continue;
            };
            let rows = whole
                .volumes
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case(&v.letter))
                .map_or_else(
                    || Arc::new(DiskTables::default()),
                    |(_, rows)| Arc::clone(rows),
                );
            snap.tables.insert(unit, (*rows).clone());
        }
    }
    units
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::volumes::VolumeInfo;

    #[test]
    fn the_rows_of_a_volume_are_found_inside_the_tables_of_its_disk() {
        let named = |n: &str| (Arc::<str>::from(n), Arc::new(DiskTables::default()));
        let mut tables = HashMap::from([(
            0,
            DiskTables {
                volumes: vec![named("C:"), named("D:")],
                ..DiskTables::default()
            },
        )]);
        let d = id(0, "D:").unwrap();
        rows_mut(&mut tables, d).expect("D:").totals = Some(Default::default());
        assert!(tables[&0].volumes[0].1.totals.is_none());
        assert!(tables[&0].volumes[1].1.totals.is_some());
        assert!(tables[&0].totals.is_none());
        // a disk number, a letter the disk has not, and a disk that is not there
        assert!(rows_mut(&mut tables, 0).is_none());
        assert!(rows_mut(&mut tables, id(0, "E:").unwrap()).is_none());
        assert!(rows_mut(&mut tables, id(1, "C:").unwrap()).is_none());
    }

    #[test]
    fn a_volume_number_gives_back_its_disk_and_letter() {
        let c = id(0, "C:").unwrap();
        let d = id(3, "d:").unwrap();
        assert_eq!(parts(c), Some((0, 'C')));
        assert_eq!(parts(d), Some((3, 'D')));
        assert_eq!(parts(7), None);
        assert_eq!(id(0, ""), None);
        assert_eq!(id(0, "1:"), None);
        assert_eq!(id(1 << 23, "C:"), None);
    }

    fn volume(letter: &str, read: f64) -> VolumeInfo {
        VolumeInfo {
            letter: letter.into(),
            read_bps: read,
            write_bps: 1.0,
            queue: None,
            latency_ms: None,
            space: None,
            note: Default::default(),
            graph: (vec![(1.0, 0.0)], vec![(read, 0.0)]),
        }
    }

    fn disk(number: u32, volumes: Vec<VolumeInfo>) -> DiskInfo {
        DiskInfo {
            disk: number,
            label: "x".into(),
            read_bps: 99.0,
            write_bps: 99.0,
            queue: 0.0,
            latency_ms: 0.0,
            active_percent: Some(5.0),
            space: None,
            history: Vec::new(),
            older: Vec::new(),
            volumes,
            gap: None,
        }
    }

    #[test]
    fn each_letter_of_a_shared_disk_is_a_panel_with_its_own_numbers_and_rows() {
        let disks = vec![
            disk(0, vec![volume("C:", 10.0), volume("D:", 20.0)]),
            disk(1, vec![volume("E:", 30.0)]),
        ];
        let (c, d) = (id(0, "C:").unwrap(), id(0, "D:").unwrap());
        assert_eq!(panel_ids(&disks), vec![c, d, 1]);

        let mut c_rows = DiskTables::default();
        let marker = std::sync::Arc::new(crate::cumulative::TotalRows::default());
        c_rows.totals = Some(marker);
        let whole = DiskTables {
            volumes: vec![("C:".into(), Arc::new(c_rows))],
            ..DiskTables::default()
        };
        let mut snap = crate::source::empty(crate::source::EtwState::Demo);
        snap.disks = disks;
        snap.tables.insert(0, whole);

        let units = split(&mut snap);
        assert_eq!(units.iter().map(|u| u.disk).collect::<Vec<_>>(), vec![c, d]);
        assert_eq!((units[0].read_bps, units[1].read_bps), (10.0, 20.0));
        assert_eq!(units[1].history, vec![(20.0, 0.0)]);
        assert_eq!(units[1].older, vec![(1.0, 0.0)]);
        assert_eq!(units[0].active_percent, None);
        // C: has the rows of C:, D: (nothing seen) is empty, the disks are untouched
        assert!(snap.tables[&c].totals.is_some());
        assert!(snap.tables[&d].totals.is_none());
        assert_eq!(snap.disks.len(), 2);
    }
}
