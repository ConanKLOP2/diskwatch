//! Plain-text tables for the terminal.

use diskwatch_core::aggregate::{FileRow, ProcessRow};
use diskwatch_core::report::Severity;
use diskwatch_core::watch::Alert;
use diskwatch_core::{pid_text, Counters};

pub use diskwatch_core::fmt::human_bytes;
use diskwatch_core::fmt::signed_bytes;

/// Keep the tail of a long path (the file name matters most): `…dir\file.ext`.
pub fn shorten_path(path: &str, max: usize) -> String {
    let n = path.chars().count();
    if n <= max || max < 2 {
        return path.to_string();
    }
    let keep = max - 1;
    let tail: String = path.chars().skip(n - keep).collect();
    format!("…{tail}")
}

pub(crate) fn per_sec(v: u64, secs: u64) -> f64 {
    if secs == 0 {
        0.0
    } else {
        // Precision loss above 2^53 is irrelevant for a display rate.
        v as f64 / secs as f64
    }
}

/// Average response time, or `-` when no operation was measured.
pub fn latency_text(c: &Counters) -> String {
    c.avg_latency_ms()
        .map_or_else(|| "-".to_string(), |ms| format!("{ms:.1} ms"))
}

fn rates(c: &Counters, secs: u64) -> (String, String, String) {
    (
        format!("{}/s", human_bytes(per_sec(c.read_bytes, secs))),
        format!("{}/s", human_bytes(per_sec(c.write_bytes, secs))),
        format!("{:.1}", per_sec(c.ops(), secs)),
    )
}

pub fn process_table(rows: &[ProcessRow], secs: u64) -> String {
    let mut out = format!(
        "{:>7}  {:<28} {:>12} {:>12} {:>9} {:>7}\n",
        "PID", "PROCESS", "READ", "WRITE", "RESPONSE", "IOPS"
    );
    for r in rows {
        let (rd, wr, ops) = rates(&r.counters, secs);
        out.push_str(&format!(
            "{:>7}  {:<28} {:>12} {:>12} {:>9} {:>7}\n",
            pid_text(r.pid),
            shorten_path(&printable(&r.process, false), 28),
            rd,
            wr,
            latency_text(&r.counters),
            ops
        ));
    }
    out
}

pub fn file_table(rows: &[FileRow], secs: u64, path_width: usize) -> String {
    let mut out = format!(
        "{:<w$}  {:<20} {:>12} {:>12} {:>9} {:>7}\n",
        "PATH",
        "PROCESS",
        "READ",
        "WRITE",
        "RESPONSE",
        "IOPS",
        w = path_width
    );
    for r in rows {
        let (rd, wr, ops) = rates(&r.counters, secs);
        out.push_str(&format!(
            "{:<w$}  {:<20} {:>12} {:>12} {:>9} {:>7}\n",
            shorten_path(&printable(&r.path, false), path_width),
            shorten_path(&printable(&r.process, false), 20),
            rd,
            wr,
            latency_text(&r.counters),
            ops,
            w = path_width
        ));
    }
    out
}

fn totals_cells(c: &Counters) -> (String, String, String) {
    (
        human_bytes(c.read_bytes as f64),
        human_bytes(c.write_bytes as f64),
        c.ops().to_string(),
    )
}

/// `process_table` for totals since a start (D72): bytes and operation counts, no rates.
pub fn process_totals_table(rows: &[ProcessRow]) -> String {
    let mut out = format!(
        "{:>7}  {:<28} {:>12} {:>12} {:>9} {:>9}\n",
        "PID", "PROCESS", "READ", "WRITE", "RESPONSE", "OPS"
    );
    for r in rows {
        let (rd, wr, ops) = totals_cells(&r.counters);
        out.push_str(&format!(
            "{:>7}  {:<28} {:>12} {:>12} {:>9} {:>9}\n",
            pid_text(r.pid),
            shorten_path(&printable(&r.process, false), 28),
            rd,
            wr,
            latency_text(&r.counters),
            ops
        ));
    }
    out
}

/// `file_table` for totals since a start (D72).
pub fn file_totals_table(rows: &[FileRow], path_width: usize) -> String {
    let mut out = format!(
        "{:<w$}  {:<20} {:>12} {:>12} {:>9} {:>9}\n",
        "PATH",
        "PROCESS",
        "READ",
        "WRITE",
        "RESPONSE",
        "OPS",
        w = path_width
    );
    for r in rows {
        let (rd, wr, ops) = totals_cells(&r.counters);
        out.push_str(&format!(
            "{:<w$}  {:<20} {:>12} {:>12} {:>9} {:>9}\n",
            shorten_path(&printable(&r.path, false), path_width),
            shorten_path(&printable(&r.process, false), 20),
            rd,
            wr,
            latency_text(&r.counters),
            ops,
            w = path_width
        ));
    }
    out
}

/// Upper-case tag of a severity as printed by `diskwatch watch`.
pub fn severity_tag(s: Severity) -> &'static str {
    match s {
        Severity::Info => "INFO",
        Severity::Warning => "WARNING",
        Severity::Critical => "CRITICAL",
    }
}

/// `HH:MM:SS UTC` of a Unix time in milliseconds.
pub fn clock_utc(ms: u64) -> String {
    let secs = ms / 1000 % 86_400;
    format!(
        "{:02}:{:02}:{:02} UTC",
        secs / 3600,
        secs / 60 % 60,
        secs % 60
    )
}

/// Process names and paths come from the system: show control characters (escape sequences...)
/// as `?` so they cannot drive the terminal. Newlines survive only when `keep_newlines`.
pub(crate) fn printable(text: &str, keep_newlines: bool) -> String {
    text.chars()
        .map(|c| {
            if c == '\n' && keep_newlines {
                c
            } else if c.is_control() {
                '?'
            } else {
                c
            }
        })
        .collect()
}

/// The cache flag as one plain line (D49): numbers only.
pub fn cache_line(c: &diskwatch_core::cache::CacheEvidence) -> String {
    use diskwatch_core::cache::CacheClass;
    let (file, disk) = (
        human_bytes(c.file_read_bytes as f64),
        human_bytes(c.disk_read_bytes as f64),
    );
    match c.class {
        CacheClass::MostlyCache => format!(
            "mostly served from the OS cache: the disk itself read only {disk} of {file} in that time"
        ),
        CacheClass::DiskBacked => {
            format!("may have been read from the disk: the disk read {disk} while the file reads were {file}")
        }
    }
}

/// The reconciliation of one disk as one plain line (D67): numbers and where they came from.
/// `file` is what the file system was asked to move (ETW), `disk` what the physical disk moved;
/// a negative gap means fewer bytes reached the disk (the OS cache answered, or the windows do
/// not line up), a positive one means the disk did more than any file event explains.
pub fn reconcile_line(g: &diskwatch_core::reconcile::DiskGap) -> String {
    use diskwatch_core::reconcile::PhysicalSource;
    let t = g.total();
    let source = match g.source {
        PhysicalSource::DiskIo => "measured: disk events",
        PhysicalSource::Pdh => "sampled: PDH counters, once a second",
    };
    let percent = t.gap_percent.map_or_else(
        || "no file-level bytes".to_string(),
        |p| format!("{p:+.0}%"),
    );
    let mut s = format!(
        "reconcile (last {}s, disk bytes {source}): files {}, disk {}, gap {} ({percent}), System / not attributable {}",
        g.window_secs,
        human_bytes(t.file_bytes as f64),
        human_bytes(t.physical_bytes as f64),
        signed_bytes(t.gap_bytes),
        human_bytes(t.unattributed_bytes as f64),
    );
    if let Some(n) = g.no_file_bytes {
        s.push_str(&format!(
            ", disk transfers without a file {}",
            human_bytes(n as f64)
        ));
    }
    s
}

/// `disks --reconcile`: one line per disk, `Disk 1  reconcile (...)`, or a short note when there
/// was nothing to compare for it.
pub fn reconcile_block(rows: &[(u32, Option<diskwatch_core::reconcile::DiskGap>)]) -> String {
    let mut out = String::new();
    for (disk, gap) in rows {
        match gap {
            Some(g) => out.push_str(&format!("Disk {disk}  {}\n", reconcile_line(g))),
            None => out.push_str(&format!(
                "Disk {disk}  reconcile: no file-level or disk bytes in that time\n"
            )),
        }
    }
    out
}

/// One alert as a readable block that ends with a newline: a header line with the timestamp,
/// the severity tag and the title, then process, file, detail and suggestion lines indented.
/// `ts_text` is the already formatted timestamp. Nothing is cut: long texts stay whole.
pub fn alert_text(a: &Alert, ts_text: &str) -> String {
    let mut out = format!(
        "[{}] {:<8} {}\n",
        printable(ts_text, false),
        severity_tag(a.severity),
        printable(&a.title, false)
    );
    let process = printable(&a.process, false);
    let who = match &a.label {
        Some(l) => format!("{process} ({})", printable(l, false)),
        None => process,
    };
    if a.process.is_empty() {
        // A disk or volume rule (watch presets, D72): there is no process to name.
        out.push_str(&format!("    Disk:    {}\n", a.disk));
    } else {
        out.push_str(&format!(
            "    Process: {who}, pid {}, disk {}\n",
            pid_text(a.pid),
            a.disk
        ));
    }
    if let Some(f) = &a.file {
        out.push_str(&format!("    File:    {}\n", printable(f, false)));
    }
    for line in printable(&a.detail, true).lines() {
        out.push_str(&format!("    {line}\n"));
    }
    if let Some(c) = &a.cache_served {
        out.push_str(&format!("    Cache:   {}\n", cache_line(c)));
    }
    if let Some(s) = &a.suggestion {
        let text = printable(s, true).replace('\n', "\n                ");
        out.push_str(&format!("    Suggestion: {text}\n"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn alert(sev: Severity) -> Alert {
        Alert {
            key: "k".into(),
            severity: sev,
            code: "repeated_read",
            disk: 2,
            process: "svchost.exe".into(),
            pid: 1234,
            label: Some("camsvc".into()),
            file: Some("C:\\Program Files\\X\\x.exe".into()),
            title: "svchost.exe keeps reading x.exe".into(),
            detail: "Read 640 MB in 5 minutes".into(),
            suggestion: Some("Restart the service".into()),
            first_seen_ms: 0,
            last_seen_ms: 1000,
            cache_served: None,
            params: None,
            top_files: Vec::new(),
            top_files_secs: 0,
        }
    }

    #[test]
    fn rate_tables_hide_control_characters() {
        let name: Arc<str> = Arc::from("a\u{1b}[2J.exe");
        let procs = process_table(
            &[ProcessRow {
                pid: 1,
                process: name.clone(),
                counters: Counters::default(),
            }],
            1,
        );
        let files = file_table(
            &[FileRow {
                path: Arc::from("C:\\x\u{7}\ny"),
                pid: 1,
                process: name,
                counters: Counters::default(),
            }],
            1,
            30,
        );
        for text in [procs, files] {
            assert!(text.contains("a?[2J.exe"), "{text:?}");
            assert!(
                !text.chars().any(|c| c.is_control() && c != '\n'),
                "{text:?}"
            );
            assert_eq!(text.lines().count(), 2, "{text:?}");
        }
    }

    #[test]
    fn clock_is_utc_time_of_day() {
        assert_eq!(clock_utc(0), "00:00:00 UTC");
        assert_eq!(clock_utc(86_399_999), "23:59:59 UTC");
        assert_eq!(clock_utc(86_400_000 + 3_723_000), "01:02:03 UTC");
    }

    #[test]
    fn alert_text_shows_the_cache_flag_only_when_known() {
        use diskwatch_core::cache::{CacheClass, CacheEvidence};
        let mut a = alert(Severity::Warning);
        assert!(!alert_text(&a, "12:00:00").contains("Cache:"));
        a.cache_served = Some(CacheEvidence {
            class: CacheClass::MostlyCache,
            file_read_bytes: 1024 * 1024 * 1024,
            disk_read_bytes: 100 * 1024 * 1024,
        });
        let t = alert_text(&a, "12:00:00");
        assert!(
            t.contains(
                "    Cache:   mostly served from the OS cache: the disk itself read only 100.0 MB of 1.0 GB in that time
"
            ),
            "{t}"
        );
        // The header line (timestamp, severity tag, title) is the same as without the flag.
        assert_eq!(
            t.lines().next(),
            alert_text(&alert(Severity::Warning), "12:00:00")
                .lines()
                .next()
        );
        a.cache_served = Some(CacheEvidence {
            class: CacheClass::DiskBacked,
            file_read_bytes: 10,
            disk_read_bytes: 10,
        });
        assert!(alert_text(&a, "t").contains("Cache:   may have been read from the disk"));
    }

    #[test]
    fn alert_text_shows_every_severity() {
        for (sev, tag) in [
            (Severity::Info, "INFO"),
            (Severity::Warning, "WARNING"),
            (Severity::Critical, "CRITICAL"),
        ] {
            let t = alert_text(&alert(sev), "12:34:56");
            let first = t.lines().next().unwrap();
            assert!(first.starts_with(&format!("[12:34:56] {tag}")), "{first}");
            assert!(
                first.ends_with("svchost.exe keeps reading x.exe"),
                "{first}"
            );
            assert!(t.ends_with('\n'));
        }
        assert_ne!(
            severity_tag(Severity::Info),
            severity_tag(Severity::Warning)
        );
        assert_ne!(
            severity_tag(Severity::Warning),
            severity_tag(Severity::Critical)
        );
    }

    #[test]
    fn alert_text_full_block() {
        let t = alert_text(&alert(Severity::Warning), "t");
        let expected = [
            "[t] WARNING  svchost.exe keeps reading x.exe",
            "    Process: svchost.exe (camsvc), pid 1234, disk 2",
            "    File:    C:\\Program Files\\X\\x.exe",
            "    Read 640 MB in 5 minutes",
            "    Suggestion: Restart the service",
            "",
        ]
        .join("\n");
        assert_eq!(t, expected);
    }

    #[test]
    fn alert_text_without_optional_parts() {
        let mut a = alert(Severity::Info);
        a.label = None;
        a.file = None;
        a.suggestion = None;
        let t = alert_text(&a, "t");
        assert!(t.contains("Process: svchost.exe, pid 1234"), "{t}");
        assert!(!t.contains("(camsvc)") && !t.contains("File:") && !t.contains("Suggestion"));
        assert_eq!(t.lines().count(), 3);
    }

    #[test]
    fn alert_text_keeps_long_and_multiline_text() {
        let mut a = alert(Severity::Critical);
        a.title = "T".repeat(500);
        a.detail = format!("line one\nline two\n{}", "d".repeat(400));
        a.suggestion = Some("step 1\nstep 2".into());
        let t = alert_text(&a, "t");
        assert!(t.contains(&"T".repeat(500)));
        assert!(t.contains(&"d".repeat(400)));
        assert!(t.contains("\n    line one\n    line two\n    d"), "{t}");
        assert!(t.contains("Suggestion: step 1\n"), "{t}");
        assert!(t.contains("\n                step 2\n"), "{t}");
    }

    #[test]
    fn alert_text_neutralises_control_characters() {
        let mut a = alert(Severity::Warning);
        a.process = "evil\x1b[2Jname.exe".into();
        a.title = "t\x1b[31m".into();
        a.detail = "d\x07".into();
        let t = alert_text(&a, "t");
        assert!(!t.contains('\x1b') && !t.contains('\x07'), "{t:?}");
    }

    #[test]
    fn shortens_keeping_the_tail() {
        assert_eq!(shorten_path("abc", 10), "abc");
        assert_eq!(
            shorten_path("C:\\very\\long\\dir\\file.txt", 12),
            "…ir\\file.txt"
        );
        assert_eq!(shorten_path("ééééé", 3), "…éé");
        assert_eq!(shorten_path("abcdef", 1), "abcdef");
    }

    #[test]
    fn unit_and_length_boundaries() {
        assert_eq!(shorten_path("abc", 3), "abc");
        assert_eq!(shorten_path("abcd", 3), "…cd");
        assert_eq!(shorten_path("abc", 2), "…c");
    }

    #[test]
    fn tables_show_rates_per_second() {
        let rows = vec![FileRow {
            path: Arc::from("C:\\a.bin"),
            pid: 1,
            process: Arc::from("p.exe"),
            counters: Counters {
                read_bytes: 2048,
                write_bytes: 0,
                read_ops: 2,
                write_ops: 0,
                ..Counters::default()
            },
        }];
        let t = file_table(&rows, 2, 20);
        assert!(t.contains("1.0 KB/s"), "{t}");
        assert!(t.contains("C:\\a.bin"));
        assert!(t.contains("1.0"), "iops: {t}");
        assert!(
            t.contains("RESPONSE") && t.contains(" -"),
            "no latency shows a dash: {t}"
        );
        let p = process_table(
            &[ProcessRow {
                pid: 9,
                process: Arc::from("q.exe"),
                counters: Counters::default(),
            }],
            0,
        );
        assert!(p.contains("q.exe") && p.contains("0 B/s"));
    }

    #[test]
    fn response_time_is_shown_when_measured() {
        let mut c = Counters::default();
        c.add_latency(2_500);
        assert_eq!(latency_text(&c), "2.5 ms");
        assert_eq!(latency_text(&Counters::default()), "-");
    }

    #[test]
    fn tables_print_the_measured_response_after_write() {
        let mut counters = Counters {
            read_bytes: 1,
            write_bytes: 1,
            read_ops: 1,
            ..Counters::default()
        };
        counters.add_latency(2_500);
        let f = file_table(
            &[FileRow {
                path: Arc::from("C:\\a"),
                pid: 1,
                process: Arc::from("p.exe"),
                counters,
            }],
            1,
            10,
        );
        let line = f.lines().nth(1).unwrap();
        let (w, r) = (line.find("B/s").unwrap(), line.find("2.5 ms").unwrap());
        assert!(r > w, "response comes after the write column: {line}");
        let p = process_table(
            &[ProcessRow {
                pid: 2,
                process: Arc::from("q.exe"),
                counters,
            }],
            1,
        );
        assert!(p.contains("2.5 ms"), "{p}");
    }

    fn gap(
        source: diskwatch_core::reconcile::PhysicalSource,
        file: u64,
        phys: u64,
    ) -> diskwatch_core::reconcile::DiskGap {
        use diskwatch_core::reconcile::{DiskGap, Gap};
        DiskGap {
            window_secs: 60,
            source,
            read: Gap::new(file, phys),
            write: Gap::new(0, 0),
            no_file_bytes: None,
        }
    }

    #[test]
    fn reconcile_line_names_the_source_and_the_numbers() {
        use diskwatch_core::reconcile::PhysicalSource;
        let l = reconcile_line(&gap(PhysicalSource::Pdh, 1_048_576, 262_144));
        assert_eq!(
            l,
            "reconcile (last 60s, disk bytes sampled: PDH counters, once a second): files 1.0 MB, disk 256.0 KB, gap -768.0 KB (-75%), System / not attributable 0 B"
        );
        let l = reconcile_line(&gap(PhysicalSource::DiskIo, 1_000, 4_000));
        assert!(l.contains("measured: disk events"), "{l}");
        assert!(l.contains("gap +2.9 KB (+300%)"), "{l}");
        assert!(l.contains("System / not attributable 2.9 KB"), "{l}");
        assert!(!l.contains("without a file"), "{l}");
    }

    #[test]
    fn reconcile_line_handles_zero_file_bytes_zero_gap_and_unfiled_transfers() {
        use diskwatch_core::reconcile::PhysicalSource;
        let l = reconcile_line(&gap(PhysicalSource::Pdh, 0, 2048));
        assert!(l.contains("gap +2.0 KB (no file-level bytes)"), "{l}");
        let l = reconcile_line(&gap(PhysicalSource::Pdh, 512, 512));
        assert!(l.contains("gap 0 B (+0%)"), "{l}");
        let mut g = gap(PhysicalSource::DiskIo, 100, 100);
        g.no_file_bytes = Some(2048);
        assert!(reconcile_line(&g).ends_with(", disk transfers without a file 2.0 KB"));
    }

    #[test]
    fn reconcile_block_has_a_line_per_disk_with_or_without_data() {
        use diskwatch_core::reconcile::PhysicalSource;
        let b = reconcile_block(&[(0, Some(gap(PhysicalSource::Pdh, 100, 100))), (3, None)]);
        let lines: Vec<&str> = b.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].starts_with("Disk 0  reconcile (last 60s"), "{b}");
        assert_eq!(
            lines[1],
            "Disk 3  reconcile: no file-level or disk bytes in that time"
        );
        assert_eq!(reconcile_block(&[]), "");
    }

    #[test]
    fn totals_tables_show_amounts_and_operations() {
        let mut counters = Counters::default();
        counters.add(diskwatch_core::IoKind::Read, 2048);
        counters.add(diskwatch_core::IoKind::Write, 1_048_576);
        counters.add(diskwatch_core::IoKind::Write, 0);
        let cells = |t: String| {
            let row = t.lines().nth(1).expect("a row").to_string();
            row.split_whitespace().collect::<Vec<_>>().join(" ")
        };
        let p = process_totals_table(&[ProcessRow {
            pid: 7,
            process: "a.exe".into(),
            counters,
        }]);
        assert_eq!(cells(p), "7 a.exe 2.0 KB 1.0 MB - 3");
        let f = file_totals_table(
            &[FileRow {
                path: "f".into(),
                pid: 7,
                process: "a.exe".into(),
                counters,
            }],
            10,
        );
        assert_eq!(cells(f), "f a.exe 2.0 KB 1.0 MB - 3");
    }

    #[test]
    fn an_unknown_process_has_a_dash_for_its_pid() {
        use diskwatch_core::NO_PID;
        let row = ProcessRow {
            pid: NO_PID,
            process: Arc::from("<unknown>"),
            counters: Counters::default(),
        };
        let mut a = alert(Severity::Warning);
        a.pid = NO_PID;
        for text in [
            process_table(std::slice::from_ref(&row), 1),
            process_totals_table(std::slice::from_ref(&row)),
        ] {
            let line = text.lines().nth(1).unwrap();
            assert!(line.starts_with("      -  <unknown>"), "{line}");
        }
        let text = alert_text(&a, "now");
        assert!(text.contains("pid -, disk 2"), "{text}");
    }
}
