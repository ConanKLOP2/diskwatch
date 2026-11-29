//! Plain-text tables for the terminal.

use diskwatch_core::aggregate::{FileRow, ProcessRow};
use diskwatch_core::Counters;

/// `1536` -> `1.5 KiB`.
pub fn human_bytes(v: f64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut x = if v.is_finite() && v > 0.0 { v } else { 0.0 };
    let mut i = 0;
    while x >= 1024.0 && i < UNITS.len() - 1 {
        x /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{x:.0} B")
    } else {
        format!("{x:.1} {}", UNITS[i])
    }
}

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

fn per_sec(v: u64, secs: u64) -> f64 {
    if secs == 0 {
        0.0
    } else {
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
            r.pid,
            shorten_path(&r.process, 28),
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
            shorten_path(&r.path, path_width),
            shorten_path(&r.process, 20),
            rd,
            wr,
            latency_text(&r.counters),
            ops,
            w = path_width
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn formats_bytes() {
        assert_eq!(human_bytes(0.0), "0 B");
        assert_eq!(human_bytes(1023.0), "1023 B");
        assert_eq!(human_bytes(1536.0), "1.5 KiB");
        assert_eq!(human_bytes(5.0 * 1024.0 * 1024.0 * 1024.0), "5.0 GiB");
        assert_eq!(human_bytes(f64::NAN), "0 B");
        assert_eq!(human_bytes(-3.0), "0 B");
        assert_eq!(human_bytes(1e30), "909494701772928256.0 TiB");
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
        assert_eq!(human_bytes(1024.0), "1.0 KiB");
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
        assert!(t.contains("1.0 KiB/s"), "{t}");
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
}
