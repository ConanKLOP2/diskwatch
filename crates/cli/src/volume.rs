//! Per-volume (drive letter) text for `diskwatch disks` and `diskwatch top`, and the `--volume`
//! argument parser. Pure functions, so every line is testable without a collector.

use crate::render::{file_table, human_bytes, process_table};
use diskwatch_core::aggregate::{FileRow, ProcessRow};
use diskwatch_core::report::VolumeReport;
use diskwatch_core::{
    canonical_volume, parse_volume_arg, Aggregator, Filter, KindTally, SortBy, VolumeNote,
    VolumeNotes,
};
use diskwatch_pdh::{DiskSample, VolumeSample};
use std::collections::{BTreeMap, HashMap};

/// Parse `--volume`: a drive letter with or without the colon (`c`, `C:`), never a path.
/// Returns the canonical `C:` form.
pub fn parse_volume(s: &str) -> Result<String, String> {
    parse_volume_arg(s)
        .ok_or_else(|| format!("invalid volume `{s}`: use a drive letter such as C or C:"))
}

fn rate(bytes: u64, secs: u64) -> f64 {
    if secs == 0 {
        0.0
    } else {
        // Precision loss above 2^53 is irrelevant for a display rate.
        bytes as f64 / secs as f64
    }
}

/// `   C:  read 1.0 KB/s write 2.0 KB/s 3 IOPS` for every volume of `disk`, one per line.
/// Empty when the disk has no volume with a known drive letter.
pub fn volume_lines(agg: &Aggregator, disk: u32, now_ms: u64, window: u64) -> String {
    let mut out = String::new();
    for v in agg.volumes_of_disk(disk) {
        let t = agg.volume_totals(&v, now_ms, window);
        out.push_str(&format!(
            "   {v}  read {}/s write {}/s {:.0} IOPS\n",
            human_bytes(rate(t.counters.read_bytes, window)),
            human_bytes(rate(t.counters.write_bytes, window)),
            t.iops()
        ));
    }
    out
}

/// Header of the `top --volume` block: `== Volume C: (disk 0) read ... (last 5s)`.
/// `None` when the volume has not been seen (or lives on another disk than `only_disk`).
pub fn volume_header(
    agg: &Aggregator,
    volume: &str,
    only_disk: Option<u32>,
    now_ms: u64,
    window: u64,
) -> Option<String> {
    let disk = agg.volume_disk(volume)?;
    if only_disk.is_some_and(|d| d != disk) {
        return None;
    }
    let t = agg.volume_totals(volume, now_ms, window);
    Some(format!(
        "== Volume {} (disk {disk}) read {}/s write {}/s {:.0} IOPS (last {window}s)\n",
        canonical_volume(volume),
        human_bytes(rate(t.counters.read_bytes, window)),
        human_bytes(rate(t.counters.write_bytes, window)),
        t.iops()
    ))
}

/// What `diskwatch top` shows in one refresh.
pub struct TopView<'a> {
    pub disk: Option<u32>,
    /// Only this volume (canonical `C:`): one block for the volume instead of one per disk.
    pub volume: Option<&'a str>,
    pub by_file: bool,
    pub sort: SortBy,
    pub window: u64,
    pub count: usize,
    pub filter: &'a Filter,
    /// The disk's file-level versus physical comparison (`--reconcile`, D67): one extra line
    /// under each disk header when it returns `Some`. Not used by the single-volume view.
    pub gap: Option<&'a dyn Fn(u32) -> Option<diskwatch_core::reconcile::DiskGap>>,
}

/// The text of one `top` refresh: a block per disk (with a line per volume under its header),
/// or a single block for `--volume`. `labels` are the drive letters PDH shows per disk.
pub fn top_text(
    agg: &Aggregator,
    now_ms: u64,
    v: &TopView<'_>,
    labels: &HashMap<u32, String>,
) -> String {
    let w = v.window;
    let mut out = String::new();
    if let Some(vol) = v.volume {
        match volume_header(agg, vol, v.disk, now_ms, w) {
            Some(h) => {
                out.push_str(&h);
                if v.by_file {
                    let rows = agg.top_files_volume(vol, now_ms, w, v.sort, v.count, v.filter);
                    out.push_str(&file_table(&rows, w, 50));
                } else {
                    let rows = agg.top_processes_volume(vol, now_ms, w, v.sort, v.count, v.filter);
                    out.push_str(&process_table(&rows, w));
                }
                out.push('\n');
            }
            None => out.push_str(&format!(
                "== Volume {} no activity seen yet\n\n",
                canonical_volume(vol)
            )),
        }
        return out;
    }
    for d in agg.disks() {
        if v.disk.is_some_and(|x| x != d) {
            continue;
        }
        let t = agg.disk_totals(d, now_ms, w);
        out.push_str(&format!(
            "== Disk {d} ({}) read {}/s write {}/s {:.0} IOPS (last {w}s)\n",
            labels.get(&d).map(String::as_str).unwrap_or("?"),
            human_bytes(rate(t.counters.read_bytes, w)),
            human_bytes(rate(t.counters.write_bytes, w)),
            t.iops()
        ));
        if let Some(g) = v.gap.and_then(|f| f(d)) {
            out.push_str(&format!(
                "   {}
",
                crate::render::reconcile_line(&g)
            ));
        }
        out.push_str(&volume_lines(agg, d, now_ms, w));
        if v.by_file {
            let rows = agg.top_files(d, now_ms, w, v.sort, v.count, v.filter);
            out.push_str(&file_table(&rows, w, 50));
        } else {
            let rows = agg.top_processes(d, now_ms, w, v.sort, v.count, v.filter);
            out.push_str(&process_table(&rows, w));
        }
        out.push('\n');
    }
    out
}

/// The report rows of one disk's drive letters (as PDH lists them): rates, queue, response time
/// from the `LogicalDisk` samples, free and total bytes from `space`, and the process and file
/// tables from `tables` (called with the canonical letter). A letter without a sample still has
/// a row with zero rates; names that are not a plain drive letter are dropped. `notes` gives
/// each letter its kind and span (the default when the letter is not in it).
pub fn volume_reports(
    letters: &[String],
    samples: &[VolumeSample],
    space: &BTreeMap<String, Option<(u64, u64)>>,
    notes: &VolumeNotes,
    tables: impl Fn(&str) -> (Vec<ProcessRow>, Vec<FileRow>),
) -> Vec<VolumeReport> {
    let mut seen: Vec<String> = Vec::new();
    let mut out = Vec::new();
    for letter in letters.iter().filter_map(|l| parse_volume_arg(l)) {
        if seen.contains(&letter) {
            continue;
        }
        seen.push(letter.clone());
        let s = samples
            .iter()
            .find(|s| s.volume.eq_ignore_ascii_case(&letter));
        let sp = space.get(&letter).copied().flatten();
        let (top_processes, top_files) = tables(&letter);
        out.push(VolumeReport {
            read_bps: s.map_or(0.0, |s| s.read_bytes_per_sec),
            write_bps: s.map_or(0.0, |s| s.write_bytes_per_sec),
            queue: s.and_then(|s| s.queue_length),
            latency_ms: s.and_then(|s| s.sec_per_transfer).map(|x| x * 1000.0),
            free_bytes: sp.map(|(free, _)| free),
            total_bytes: sp.map(|(_, total)| total),
            top_processes,
            top_files,
            note: notes.get(&letter).copied().unwrap_or_default(),
            volume: letter,
        });
    }
    out
}

fn free_text(v: &VolumeSample) -> String {
    match (v.free_bytes, v.free_percent) {
        (Some(b), Some(p)) => format!("{} ({p:.0}%)", human_bytes(b as f64)),
        (Some(b), None) => human_bytes(b as f64),
        (None, Some(p)) => format!("({p:.0}%)"),
        (None, None) => "-".to_string(),
    }
}

/// The `diskwatch disks` table: one row per disk, then one row per drive letter on it with its
/// own rates and, when `notes` knows it, its kind (`local`, `network`, `virtual`, `removable`,
/// `unknown`) and `spans N disks` for a volume on several disks (D70: its I/O is attributed to
/// the first disk only). Letters that PDH lists under no disk follow at the end under disk `?`.
pub fn disks_table(disks: &[DiskSample], volumes: &[VolumeSample], notes: &VolumeNotes) -> String {
    let mut out = format!(
        "{:>4}  {:<30} {:>12} {:>12} {:>8} {:>10}  {}\n",
        "DISK", "VOLUMES", "READ", "WRITE", "QUEUE", "LATENCY", "FREE"
    );
    let mut used = vec![false; volumes.len()];
    for d in disks {
        out.push_str(&format!(
            "{:>4}  {:<30} {:>12} {:>12} {:>8.2} {:>8.1} ms\n",
            d.disk,
            d.volumes.join(" "),
            format!("{}/s", human_bytes(d.read_bytes_per_sec)),
            format!("{}/s", human_bytes(d.write_bytes_per_sec)),
            d.queue_length,
            d.sec_per_transfer * 1000.0
        ));
        for (i, v) in volumes.iter().enumerate() {
            if !used[i] && d.volumes.iter().any(|l| l.eq_ignore_ascii_case(&v.volume)) {
                used[i] = true;
                out.push_str(&volume_row(v, notes));
            }
        }
    }
    let mut first = true;
    for (i, v) in volumes.iter().enumerate() {
        if used[i] {
            continue;
        }
        if first {
            out.push_str(&format!("{:>4}\n", "?"));
            first = false;
        }
        out.push_str(&volume_row(v, notes));
    }
    out
}

/// The one-line note about I/O that cannot be put on a physical disk (D70):
/// `[not attributable: network 12 events (3.0 KB), virtual 2 events (1.0 KB)]` and a newline,
/// or an empty string when nothing was counted. These bytes are in no disk's numbers.
pub fn not_attributable_line(t: &KindTally) -> String {
    t.note().map(|n| format!("[{n}]\n")).unwrap_or_default()
}

/// `  D: removable` for a letter the map knows, `  D:` for one it does not.
fn volume_label(letter: &str, notes: &VolumeNotes) -> String {
    match parse_volume_arg(letter).and_then(|l| notes.get(&l)) {
        Some(n) => format!("  {letter} {}", VolumeNote::label(n)),
        None => format!("  {letter}"),
    }
}

fn volume_row(v: &VolumeSample, notes: &VolumeNotes) -> String {
    format!(
        "{:>4}  {:<30} {:>12} {:>12} {:>8} {:>10}  {}\n",
        "",
        volume_label(&v.volume, notes),
        format!("{}/s", human_bytes(v.read_bytes_per_sec)),
        format!("{}/s", human_bytes(v.write_bytes_per_sec)),
        v.queue_length
            .map_or("-".to_string(), |q| format!("{q:.2}")),
        v.sec_per_transfer
            .map_or("-".to_string(), |s| format!("{:.1} ms", s * 1000.0)),
        free_text(v)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use diskwatch_core::{Config, IoEvent, IoKind};
    use std::sync::Arc;

    #[test]
    fn volume_argument_accepts_letters_and_rejects_everything_else() {
        assert_eq!(parse_volume("c").as_deref(), Ok("C:"));
        assert_eq!(parse_volume("D:").as_deref(), Ok("D:"));
        assert_eq!(parse_volume("e:\\").as_deref(), Ok("E:"));
        for bad in ["", "cd", "1", "C:\\Users", "\\\\srv\\share", "%", "C::"] {
            let e = parse_volume(bad).unwrap_err();
            assert!(e.contains("invalid volume") && e.contains(bad), "{e}");
        }
    }

    fn disk(n: u32, vols: &[&str]) -> DiskSample {
        let mut d = DiskSample::new(n, vols.iter().map(|s| s.to_string()).collect());
        d.read_bytes_per_sec = 2048.0;
        d
    }

    fn vol(letter: &str, read: f64) -> VolumeSample {
        let mut v = VolumeSample::new(letter.to_string());
        v.read_bytes_per_sec = read;
        v
    }

    #[test]
    fn volume_rows_sit_under_their_disk_with_their_own_rates() {
        let mut c = vol("C:", 1024.0);
        c.queue_length = Some(0.5);
        c.sec_per_transfer = Some(0.004);
        c.free_bytes = Some(1_073_741_824);
        c.free_percent = Some(25.0);
        let t = disks_table(
            &[disk(0, &["C:", "D:"]), disk(1, &["E:"])],
            &[vol("E:", 4096.0), c, vol("D:", 0.0)],
            &VolumeNotes::new(),
        );
        let lines: Vec<&str> = t.lines().collect();
        assert!(lines[0].contains("FREE"));
        assert!(lines[1].trim_start().starts_with("0  C: D:"));
        // volumes follow the disk order of PDH, not the sampler order
        assert!(
            lines[2].contains("C:") && lines[2].contains("1.0 KB/s"),
            "{t}"
        );
        assert!(
            lines[2].contains("0.50") && lines[2].contains("4.0 ms"),
            "{t}"
        );
        assert!(lines[2].contains("1.0 GB (25%)"), "{t}");
        assert!(lines[3].contains("D:"));
        assert!(lines[4].trim_start().starts_with("1  E:"));
        assert!(lines[5].contains("E:") && lines[5].contains("4.0 KB/s"));
        assert_eq!(lines.len(), 6);
    }

    #[test]
    fn kind_labels_follow_the_letters_and_flag_a_spanned_volume() {
        use diskwatch_core::VolumeKind;
        let notes: VolumeNotes = [
            (
                "C:".to_string(),
                VolumeNote {
                    kind: VolumeKind::Local,
                    spans: 1,
                },
            ),
            (
                "D:".to_string(),
                VolumeNote {
                    kind: VolumeKind::Virtual,
                    spans: 3,
                },
            ),
        ]
        .into();
        let t = disks_table(
            &[disk(0, &["C:", "D:", "E:"])],
            &[
                vol("C:", 0.0),
                vol("d:", 0.0),
                vol("E:", 0.0),
                vol("Z:", 0.0),
            ],
            &notes,
        );
        let lines: Vec<&str> = t.lines().collect();
        assert!(
            lines[2].contains("C: local") && !lines[2].contains("spans"),
            "{t}"
        );
        assert!(lines[3].contains("d: virtual, spans 3 disks"), "{t}");
        // a letter the map does not know has no label, and neither has an unlisted one
        assert!(
            lines[4].contains("E:") && !lines[4].contains("local"),
            "{t}"
        );
        assert!(!lines[4].contains("unknown"), "{t}");
        assert!(
            lines[6].contains("Z:") && !lines[6].contains("local"),
            "{t}"
        );
        // the label does not push the numbers out of their columns
        let col = |l: &str| l.find("0 B/s").unwrap();
        assert_eq!(col(lines[2]), col(lines[3]), "{t}");
    }

    #[test]
    fn volume_reports_carry_the_note_of_their_letter() {
        use diskwatch_core::VolumeKind;
        let notes: VolumeNotes = [(
            "D:".to_string(),
            VolumeNote {
                kind: VolumeKind::Removable,
                spans: 1,
            },
        )]
        .into();
        let r = volume_reports(
            &["c:".to_string(), "D:".to_string()],
            &[],
            &BTreeMap::new(),
            &notes,
            |_| (Vec::new(), Vec::new()),
        );
        assert_eq!(r[0].note, VolumeNote::default());
        assert_eq!(r[1].note.kind, VolumeKind::Removable);
    }

    #[test]
    fn the_not_attributable_line_is_empty_until_something_was_counted() {
        use diskwatch_core::VolumeKind;
        let mut t = KindTally::default();
        assert_eq!(not_attributable_line(&t), "");
        t.add(VolumeKind::Network, 2048);
        t.add(VolumeKind::Virtual, 1);
        assert_eq!(
            not_attributable_line(&t),
            "[not attributable: network 1 event (2.0 KB), virtual 1 event (1 B)]\n"
        );
    }

    #[test]
    fn missing_counters_print_a_dash_not_zero() {
        let t = disks_table(&[disk(0, &["C:"])], &[vol("C:", 0.0)], &VolumeNotes::new());
        let row = t.lines().nth(2).unwrap();
        assert!(row.contains(" - "), "{row}");
        assert!(row.trim_end().ends_with('-'));
    }

    #[test]
    fn a_letter_pdh_lists_under_no_disk_goes_last_under_a_question_mark() {
        let t = disks_table(
            &[disk(0, &["C:"])],
            &[vol("C:", 0.0), vol("Z:", 0.0)],
            &VolumeNotes::new(),
        );
        let lines: Vec<&str> = t.lines().collect();
        assert_eq!(lines.len(), 5);
        assert_eq!(lines[3].trim(), "?");
        assert!(lines[4].contains("Z:"));
    }

    #[test]
    fn letters_match_case_insensitively_and_no_volumes_means_just_disks() {
        let t = disks_table(&[disk(0, &["c:"])], &[vol("C:", 0.0)], &VolumeNotes::new());
        assert_eq!(t.lines().count(), 3);
        assert!(!t.contains('?'));
        let only = disks_table(&[disk(0, &["C:"])], &[], &VolumeNotes::new());
        assert_eq!(only.lines().count(), 2);
        assert_eq!(
            disks_table(&[], &[], &VolumeNotes::new()).lines().count(),
            1
        );
    }

    #[test]
    fn free_text_covers_every_combination() {
        let mut v = vol("C:", 0.0);
        assert_eq!(free_text(&v), "-");
        v.free_percent = Some(40.4);
        assert_eq!(free_text(&v), "(40%)");
        v.free_bytes = Some(2048);
        assert_eq!(free_text(&v), "2.0 KB (40%)");
        v.free_percent = None;
        assert_eq!(free_text(&v), "2.0 KB");
    }

    fn agg() -> Aggregator {
        let mut a = Aggregator::new(Config::default());
        for (vol, bytes) in [("C:", 4000u64), ("D:", 8000)] {
            a.record(&IoEvent {
                ts_ms: 1000,
                disk: 0,
                pid: 1,
                process: Arc::from("p"),
                file: None,
                kind: IoKind::Read,
                bytes,
                latency_us: None,
                volume: Some(Arc::from(vol)),
            });
        }
        a
    }

    #[test]
    fn top_lines_show_each_volume_of_the_disk() {
        let a = agg();
        let s = volume_lines(&a, 0, 1500, 4);
        let lines: Vec<&str> = s.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(
            lines[0].contains("C:") && lines[0].contains("read 1000 B/s"),
            "{s}"
        );
        assert!(
            lines[1].contains("D:") && lines[1].contains("read 2.0 KB/s"),
            "{s}"
        );
        assert_eq!(volume_lines(&a, 9, 1500, 4), "");
        // a zero window never divides by zero
        assert!(volume_lines(&a, 0, 1500, 0).contains("read 0 B/s"));
    }

    #[test]
    fn volume_header_names_the_disk_and_honours_the_disk_filter() {
        let a = agg();
        let h = volume_header(&a, "d:", None, 1500, 4).unwrap();
        assert!(h.starts_with("== Volume D: (disk 0) read 2.0 KB/s"), "{h}");
        assert!(h.ends_with("(last 4s)\n"));
        assert!(volume_header(&a, "D:", Some(0), 1500, 4).is_some());
        assert!(volume_header(&a, "D:", Some(1), 1500, 4).is_none());
        assert!(volume_header(&a, "Z:", None, 1500, 4).is_none());
    }

    fn view<'a>(f: &'a Filter, vol: Option<&'a str>, disk: Option<u32>) -> TopView<'a> {
        TopView {
            disk,
            volume: vol,
            by_file: true,
            sort: SortBy::Bytes,
            window: 4,
            count: 5,
            filter: f,
            gap: None,
        }
    }

    fn a_gap() -> diskwatch_core::reconcile::DiskGap {
        use diskwatch_core::reconcile::{DiskGap, Gap, PhysicalSource};
        DiskGap {
            window_secs: 4,
            source: PhysicalSource::Pdh,
            read: Gap::new(1_000, 400),
            write: Gap::new(0, 0),
            no_file_bytes: None,
        }
    }

    #[test]
    fn top_text_shows_the_reconcile_line_only_when_asked_and_known() {
        let f = Filter::default();
        let labels = HashMap::from([(0u32, "C: D:".to_string())]);
        let plain = top_text(&agg(), 1500, &view(&f, None, None), &labels);
        assert!(!plain.contains("reconcile"), "{plain}");
        let some = |_: u32| Some(a_gap());
        let mut v = view(&f, None, None);
        v.gap = Some(&some);
        let t = top_text(&agg(), 1500, &v, &labels);
        let lines: Vec<&str> = t.lines().collect();
        assert!(lines[0].starts_with("== Disk 0"), "{t}");
        assert!(
            lines[1].trim_start().starts_with("reconcile (last 4s"),
            "{t}"
        );
        assert!(
            lines[2].contains("C:"),
            "volumes follow the reconcile line: {t}"
        );
        // no data for the disk: no line at all
        let none = |_: u32| None;
        v.gap = Some(&none);
        assert_eq!(top_text(&agg(), 1500, &v, &labels), plain);
        // the single-volume view never prints it
        let mut vv = view(&f, Some("D:"), None);
        vv.gap = Some(&some);
        assert!(!top_text(&agg(), 1500, &vv, &labels).contains("reconcile"));
    }

    #[test]
    fn top_text_lists_volumes_under_the_disk_header() {
        let f = Filter::default();
        let labels = HashMap::from([(0u32, "C: D:".to_string())]);
        let t = top_text(&agg(), 1500, &view(&f, None, None), &labels);
        let lines: Vec<&str> = t.lines().collect();
        assert!(
            lines[0].starts_with("== Disk 0 (C: D:) read 2.9 KB/s"),
            "{t}"
        );
        assert!(lines[1].contains("C:") && lines[2].contains("D:"), "{t}");
        assert!(lines[3].starts_with("PATH"), "{t}");
        // an unknown disk filter prints nothing, as before
        assert_eq!(
            top_text(&agg(), 1500, &view(&f, None, Some(5)), &labels),
            ""
        );
    }

    #[test]
    fn top_text_for_one_volume_shows_only_that_volume() {
        let f = Filter::default();
        let labels = HashMap::new();
        let t = top_text(&agg(), 1500, &view(&f, Some("D:"), None), &labels);
        assert!(t.starts_with("== Volume D: (disk 0)"), "{t}");
        assert!(!t.contains("== Disk"), "{t}");
        // a process view uses the process table
        let mut v = view(&f, Some("C:"), None);
        v.by_file = false;
        let t = top_text(&agg(), 1500, &v, &labels);
        assert!(t.contains("PROCESS") && t.contains("1000 B/s"), "{t}");
        // a volume nobody wrote to yet, and one on another disk than the filter
        let none = top_text(&agg(), 1500, &view(&f, Some("Z:"), None), &labels);
        assert_eq!(none, "== Volume Z: no activity seen yet\n\n");
        let other = top_text(&agg(), 1500, &view(&f, Some("D:"), Some(3)), &labels);
        assert_eq!(other, "== Volume D: no activity seen yet\n\n");
    }

    #[test]
    fn volume_reports_combine_samples_space_and_tables() {
        let mut c = VolumeSample::new("C:".into());
        c.read_bytes_per_sec = 5.0;
        c.write_bytes_per_sec = 6.0;
        c.queue_length = Some(0.5);
        c.sec_per_transfer = Some(0.002);
        let space = BTreeMap::from([("C:".to_string(), Some((10u64, 100u64)))]);
        let asked = std::cell::RefCell::new(Vec::new());
        let rows = volume_reports(
            &[
                "c:".to_string(),
                "D:".to_string(),
                "C:".to_string(),
                "\\x".to_string(),
            ],
            &[c, VolumeSample::new("Z:".into())],
            &space,
            &VolumeNotes::new(),
            |l| {
                asked.borrow_mut().push(l.to_string());
                (Vec::new(), Vec::new())
            },
        );
        // C: once (the duplicate is dropped), D: without a sample, the junk name gone
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].volume, "C:");
        assert_eq!((rows[0].read_bps, rows[0].write_bps), (5.0, 6.0));
        assert_eq!(rows[0].queue, Some(0.5));
        assert_eq!(rows[0].latency_ms, Some(2.0));
        assert_eq!(
            (rows[0].free_bytes, rows[0].total_bytes),
            (Some(10), Some(100))
        );
        assert_eq!(rows[1].volume, "D:");
        assert_eq!(
            (rows[1].read_bps, rows[1].queue, rows[1].free_bytes),
            (0.0, None, None)
        );
        // the tables are asked once per letter, with the canonical name
        assert_eq!(*asked.borrow(), vec!["C:".to_string(), "D:".to_string()]);
        assert!(
            volume_reports(&[], &[], &space, &VolumeNotes::new(), |_| (vec![], vec![])).is_empty()
        );
    }
}
