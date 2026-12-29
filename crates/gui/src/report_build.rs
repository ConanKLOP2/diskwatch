//! Converts the GUI snapshot into the shared `Report` used by the local anomaly rules, the
//! preview and the AI analysis. Pure: no I/O, no clock.

use crate::source::{DiskInfo, DiskTables, EtwState, Snapshot};
use diskwatch::live::Link;
use diskwatch_core::report::{fold_processes, DiskReport, Report, VolumeReport};

/// Rows kept per disk, for processes and for files.
pub const TOP_ROWS: usize = 20;

/// True when process and file rows are real data.
pub fn etw_available(state: &EtwState) -> bool {
    matches!(
        state,
        EtwState::Running | EtwState::Demo | EtwState::Helper(Link::Connected)
    )
}

/// The report of a snapshot. Process and file rows stay byte COUNTS over `window_secs` (the
/// report documents the window), biggest total first, at most `TOP_ROWS` each; the processes that
/// do not fit are summed into an `<other>` row. Read and write rates are averages over the window
/// as far as the per-second history reaches.
pub fn build_report(snap: &Snapshot, window_secs: u64) -> Report {
    let etw = etw_available(&snap.etw);
    Report {
        window_secs,
        disks: snap
            .disks
            .iter()
            .map(|d| disk_report(d, snap.tables.get(&d.disk).filter(|_| etw), window_secs))
            .collect(),
        etw_available: etw,
        lost_events: snap.lost_events,
        unnamed_events: snap.unnamed_events,
        unmapped_events: snap.unmapped_events,
    }
}

/// Mean read and write rate of the last `secs` one-second samples of `older` then `history`;
/// `latest` when there are none.
fn mean_rates(
    older: &[(f64, f64)],
    history: &[(f64, f64)],
    secs: u64,
    latest: (f64, f64),
) -> (f64, f64) {
    let take = usize::try_from(secs).unwrap_or(usize::MAX);
    let (mut read, mut write, mut n) = (0.0, 0.0, 0u32);
    for (r, w) in history.iter().rev().chain(older.iter().rev()).take(take) {
        read += r;
        write += w;
        n = n.saturating_add(1);
    }
    if n == 0 {
        latest
    } else {
        (read / f64::from(n), write / f64::from(n))
    }
}

fn disk_report(d: &DiskInfo, tables: Option<&DiskTables>, window_secs: u64) -> DiskReport {
    let (read_bps, write_bps) =
        mean_rates(&d.older, &d.history, window_secs, (d.read_bps, d.write_bps));
    // all process rows are copied: the folded row is the sum of those that are cut
    let mut procs: Vec<_> = tables.into_iter().flat_map(|t| &t.procs).cloned().collect();
    procs.sort_by(|a, b| {
        b.counters
            .bytes()
            .cmp(&a.counters.bytes())
            .then_with(|| a.pid.cmp(&b.pid))
    });
    let mut files: Vec<_> = tables.into_iter().flat_map(|t| &t.files).collect();
    files.sort_by(|a, b| {
        b.counters
            .bytes()
            .cmp(&a.counters.bytes())
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.pid.cmp(&b.pid))
    });
    DiskReport {
        reconcile: d.gap,
        volumes: d
            .volumes
            .iter()
            .map(|v| volume_report(v, window_secs))
            .collect(),
        disk: d.disk,
        label: d.label.clone(),
        read_bps,
        write_bps,
        queue: d.queue,
        latency_ms: d.latency_ms,
        active_percent: d.active_percent,
        free_bytes: d.space.map(|(free, _)| free),
        total_bytes: d.space.map(|(_, total)| total),
        history: d.history.clone(),
        top_processes: fold_processes(procs, TOP_ROWS),
        top_files: files.into_iter().take(TOP_ROWS).cloned().collect(),
    }
}

/// A volume's rates and space; the process and file tables stay empty (the GUI keeps those
/// per disk).
fn volume_report(v: &crate::volumes::VolumeInfo, window_secs: u64) -> VolumeReport {
    let (older, history) = &v.graph;
    let (read_bps, write_bps) = mean_rates(older, history, window_secs, (v.read_bps, v.write_bps));
    VolumeReport {
        volume: v.letter.clone(),
        read_bps,
        write_bps,
        queue: v.queue,
        latency_ms: v.latency_ms,
        free_bytes: v.space.map(|(free, _)| free),
        total_bytes: v.space.map(|(_, total)| total),
        top_processes: Vec::new(),
        top_files: Vec::new(),
        note: v.note,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::findings::basis_for;
    use crate::i18n::Lang;
    use diskwatch_core::aggregate::{FileRow, ProcessRow};
    use diskwatch_core::Counters;
    use std::collections::HashMap;
    use std::sync::Arc;

    fn disk(n: u32) -> DiskInfo {
        DiskInfo {
            gap: None,
            volumes: Vec::new(),
            disk: n,
            label: format!("{}:", (b'C' + n as u8) as char),
            read_bps: 1.5,
            write_bps: 2.5,
            queue: 3.5,
            latency_ms: 4.5,
            active_percent: Some(55.5),
            space: Some((100, 400)),
            older: Vec::new(),
            history: vec![(1.0, 2.0), (3.0, 4.0)],
        }
    }

    #[test]
    fn the_gap_goes_into_the_report_as_it_is() {
        use diskwatch_core::reconcile::{DiskGap, Gap, PhysicalSource};
        let gap = DiskGap {
            window_secs: 5,
            source: PhysicalSource::Pdh,
            read: Gap::new(10, 4),
            write: Gap::new(0, 1),
            no_file_bytes: None,
        };
        let mut d = disk(0);
        assert_eq!(disk_report(&d, None, 5).reconcile, None);
        d.gap = Some(gap);
        assert_eq!(disk_report(&d, None, 5).reconcile, Some(gap));
    }

    fn proc_row(pid: u32, bytes: u64) -> ProcessRow {
        ProcessRow {
            pid,
            process: Arc::from(format!("p{pid}.exe")),
            counters: Counters {
                read_bytes: bytes,
                ..Counters::default()
            },
        }
    }

    fn file_row(path: &str, pid: u32, bytes: u64) -> FileRow {
        FileRow {
            path: Arc::from(path),
            pid,
            process: Arc::from("x.exe"),
            counters: Counters {
                write_bytes: bytes,
                ..Counters::default()
            },
        }
    }

    fn snap(etw: EtwState, tables: HashMap<u32, DiskTables>) -> Snapshot {
        Snapshot {
            disks: vec![disk(0), disk(1)],
            tables,
            etw,
            stats: None,
            lost_events: 7,
            unnamed_events: 8,
            unmapped_events: 9,
            not_attributable: diskwatch_core::KindTally::default(),
            name_diag: None,
            unnamed_processes: Vec::new(),
            helper_late: 0,
            alerts: Vec::new(),
            new_alerts: Vec::new(),
        }
    }

    #[test]
    fn converts_every_field() {
        let mut tables = HashMap::new();
        tables.insert(
            0,
            DiskTables {
                procs: vec![proc_row(5, 10)],
                files: vec![file_row("C:\\a", 5, 10)],
                ..Default::default()
            },
        );
        let r = build_report(&snap(EtwState::Running, tables), 30);
        assert_eq!(r.window_secs, 30);
        assert!(r.etw_available);
        assert_eq!(
            (r.lost_events, r.unnamed_events, r.unmapped_events),
            (7, 8, 9)
        );
        assert_eq!(r.disks.len(), 2);
        let d = &r.disks[0];
        assert_eq!(d.disk, 0);
        assert_eq!(d.label, "C:");
        // the mean of the two seconds of history, not the latest sample
        assert_eq!((d.read_bps, d.write_bps), (2.0, 3.0));
        assert_eq!((d.queue, d.latency_ms), (3.5, 4.5));
        assert_eq!(d.active_percent, Some(55.5));
        assert_eq!((d.free_bytes, d.total_bytes), (Some(100), Some(400)));
        assert_eq!(d.history, vec![(1.0, 2.0), (3.0, 4.0)]);
        assert_eq!(d.top_processes.len(), 1);
        assert_eq!(d.top_processes[0].counters.read_bytes, 10);
        assert_eq!(d.top_files.len(), 1);
        // a disk without tables has empty rows
        assert!(r.disks[1].top_processes.is_empty());
        assert!(r.disks[1].top_files.is_empty());
    }

    #[test]
    fn keeps_twenty_biggest_rows_in_order() {
        let procs: Vec<ProcessRow> = (0..30).map(|i| proc_row(i, u64::from(i) * 10)).collect();
        let files: Vec<FileRow> = (0..30)
            .map(|i| file_row(&format!("C:\\f{i:02}"), i, u64::from(i)))
            .collect();
        let mut tables = HashMap::new();
        tables.insert(
            0,
            DiskTables {
                procs,
                files,
                ..Default::default()
            },
        );
        let r = build_report(&snap(EtwState::Demo, tables), 5);
        let d = &r.disks[0];
        assert_eq!(d.top_processes.len(), TOP_ROWS);
        assert_eq!(d.top_files.len(), TOP_ROWS);
        assert_eq!(d.top_processes[0].pid, 29);
        assert_eq!(d.top_processes[TOP_ROWS - 2].pid, 11);
        // the eleven that do not fit keep their bytes in the last row
        let rest = &d.top_processes[TOP_ROWS - 1];
        assert_eq!(&*rest.process, diskwatch_core::aggregate::OTHER);
        assert_eq!(rest.counters.bytes(), (0..=10).map(|i| i * 10).sum::<u64>());
        assert_eq!(d.top_files[0].pid, 29);
        assert!(d
            .top_files
            .windows(2)
            .all(|w| w[0].counters.bytes() >= w[1].counters.bytes()));
    }

    #[test]
    fn ties_are_ordered_deterministically() {
        let mut tables = HashMap::new();
        tables.insert(
            0,
            DiskTables {
                procs: vec![proc_row(9, 5), proc_row(2, 5)],
                files: vec![file_row("C:\\b", 1, 5), file_row("C:\\a", 1, 5)],
                ..Default::default()
            },
        );
        let r = build_report(&snap(EtwState::Running, tables), 5);
        assert_eq!(r.disks[0].top_processes[0].pid, 2);
        assert_eq!(&*r.disks[0].top_files[0].path, "C:\\a");
    }

    #[test]
    fn without_etw_rows_are_empty_even_if_tables_exist() {
        for state in [EtwState::NeedsAdmin, EtwState::Failed("boom".to_string())] {
            let mut tables = HashMap::new();
            tables.insert(
                0,
                DiskTables {
                    procs: vec![proc_row(1, 1)],
                    files: vec![file_row("C:\\a", 1, 1)],
                    ..Default::default()
                },
            );
            let r = build_report(&snap(state, tables), 5);
            assert!(!r.etw_available);
            assert!(r.disks[0].top_processes.is_empty());
            assert!(r.disks[0].top_files.is_empty());
        }
    }

    #[test]
    fn etw_available_for_running_and_demo_only() {
        assert!(etw_available(&EtwState::Running));
        assert!(etw_available(&EtwState::Demo));
        assert!(!etw_available(&EtwState::NeedsAdmin));
        assert!(!etw_available(&EtwState::Failed(String::new())));
        assert!(etw_available(&EtwState::Helper(Link::Connected)));
        assert!(!etw_available(&EtwState::Helper(Link::Connecting)));
        let lost = Link::Lost(diskwatch_ipc::collector::proto::Fault::Gone);
        assert!(!etw_available(&EtwState::Helper(lost)));
    }

    #[test]
    fn odd_values_pass_through_and_empty_snapshot_is_fine() {
        let mut s = snap(EtwState::Running, HashMap::new());
        s.disks[0].space = None;
        s.disks[0].active_percent = None;
        s.disks[0].history.clear();
        // without history the latest sample is all there is
        s.disks[0].read_bps = f64::NAN;
        s.disks[0].label.clear();
        let r = build_report(&s, 0);
        assert_eq!(r.window_secs, 0);
        let d = &r.disks[0];
        assert_eq!((d.free_bytes, d.total_bytes), (None, None));
        assert_eq!(d.active_percent, None);
        assert!(d.history.is_empty());
        assert!(d.read_bps.is_nan());
        let e = build_report(
            &Snapshot {
                disks: Vec::new(),
                ..snap(EtwState::Demo, HashMap::new())
            },
            5,
        );
        assert!(e.disks.is_empty());
        assert!(e.etw_available);
    }

    #[test]
    fn huge_counters_sort_without_overflow() {
        let mut a = proc_row(1, u64::MAX);
        a.counters.write_bytes = u64::MAX;
        let mut tables = HashMap::new();
        tables.insert(
            0,
            DiskTables {
                procs: vec![proc_row(2, 5), a],
                files: Vec::new(),
                ..Default::default()
            },
        );
        let r = build_report(&snap(EtwState::Running, tables), 5);
        assert_eq!(r.disks[0].top_processes[0].pid, 1);
    }

    #[test]
    fn volumes_become_volume_reports_with_rates_and_space_only() {
        let mut d = disk(0);
        d.volumes = vec![
            crate::volumes::VolumeInfo {
                letter: "C:".into(),
                read_bps: 1.0,
                write_bps: 2.0,
                queue: Some(0.5),
                latency_ms: None,
                space: Some((10, 40)),
                note: diskwatch_core::VolumeNote {
                    kind: diskwatch_core::VolumeKind::Removable,
                    spans: 2,
                },
                graph: Default::default(),
            },
            crate::volumes::VolumeInfo {
                letter: "D:".into(),
                read_bps: 0.0,
                write_bps: 0.0,
                queue: None,
                latency_ms: Some(3.0),
                space: None,
                note: diskwatch_core::VolumeNote::default(),
                graph: Default::default(),
            },
        ];
        let mut snap = snap(EtwState::Running, HashMap::new());
        snap.disks = vec![d];
        let r = build_report(&snap, 5);
        let v = &r.disks[0].volumes;
        assert_eq!(v.len(), 2);
        assert_eq!(
            (v[0].volume.as_str(), v[0].read_bps, v[0].write_bps),
            ("C:", 1.0, 2.0)
        );
        assert_eq!((v[0].free_bytes, v[0].total_bytes), (Some(10), Some(40)));
        // the kind and span reach the report (and so MCP and the bridge)
        assert_eq!(v[0].note.kind, diskwatch_core::VolumeKind::Removable);
        assert_eq!(v[0].note.spans, 2);
        assert_eq!(v[1].note, diskwatch_core::VolumeNote::default());
        assert_eq!(v[0].queue, Some(0.5));
        assert_eq!((v[1].free_bytes, v[1].latency_ms), (None, Some(3.0)));
        assert!(v
            .iter()
            .all(|x| x.top_files.is_empty() && x.top_processes.is_empty()));
    }

    #[test]
    fn name_diagnostics_reach_the_copied_report_only_when_events_were_unnamed() {
        let diag = diskwatch_etw::session::NameDiag {
            unnamed_bytes: 2048,
            unnamed_after_clear: 3,
            table_clears: 4,
            startup_names: 5,
            rundown: 6,
            system: diskwatch_etw::rundown::SystemRundown::Done(7),
            rundown_lists: 8,
            rundown_names_added: 9,
        };
        let mut s = snap(EtwState::Running, HashMap::new());
        assert!(!basis_for(Lang::En, 5, &s).text.contains("Names:"));
        s.name_diag = Some(diag);
        let text = basis_for(Lang::En, 5, &s).text;
        assert!(
            text.ends_with(&crate::i18n::name_diag_line(Lang::En, &diag)),
            "{text}"
        );
        assert!(text.contains("name table drops: 4"), "{text}");
        assert!(!text.contains("by process"), "{text}");
        s.unnamed_processes = vec![diskwatch_etw::decode::UnnamedProcess {
            process: "a.exe".into(),
            events: 3,
            bytes: 2048,
            kinds: diskwatch_etw::decode::UnnamedKinds {
                paging: 1024,
                ..Default::default()
            },
        }];
        let text = basis_for(Lang::En, 5, &s).text;
        assert!(
            text.contains(
                "\nUnnamed by process:\na.exe 2.0 KB (3 events; writes 0 B, paging 1.0 KB,"
            ),
            "{text}"
        );
        s.unnamed_events = 0;
        assert!(!basis_for(Lang::En, 5, &s).text.contains("Names:"));
    }
}
