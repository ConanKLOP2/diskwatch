//! Pure GUI model: sort state, row sorting and graph scaling (unit-tested, no egui).

use diskwatch_core::aggregate::{FileRow, ProcessRow};
use diskwatch_core::Filter;

/// Sort state of a table: the column and the direction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sort<C: Copy + PartialEq> {
    pub col: C,
    pub desc: bool,
}

impl<C: Copy + PartialEq> Sort<C> {
    /// Clicking the active column flips the direction; a new column starts descending
    /// (biggest first), except for text columns which start ascending.
    pub fn click(&mut self, col: C, text_column: bool) {
        if self.col == col {
            self.desc = !self.desc;
        } else {
            self.col = col;
            self.desc = !text_column;
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProcCol {
    Image,
    Pid,
    Read,
    Write,
    Total,
    Response,
    Iops,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileCol {
    File,
    Process,
    Pid,
    Read,
    Write,
    Total,
    Response,
    Iops,
}

/// Sort key of the average response time; rows without a measurement sort lowest.
fn latency_key(c: &diskwatch_core::Counters) -> Option<u64> {
    c.latency_us_sum.checked_div(c.latency_ops)
}

pub fn sort_processes(rows: &mut [ProcessRow], s: Sort<ProcCol>) {
    rows.sort_by(|a, b| {
        let o = match s.col {
            ProcCol::Image => a.process.to_lowercase().cmp(&b.process.to_lowercase()),
            ProcCol::Pid => a.pid.cmp(&b.pid),
            ProcCol::Read => a.counters.read_bytes.cmp(&b.counters.read_bytes),
            ProcCol::Write => a.counters.write_bytes.cmp(&b.counters.write_bytes),
            ProcCol::Total => a.counters.bytes().cmp(&b.counters.bytes()),
            ProcCol::Response => latency_key(&a.counters).cmp(&latency_key(&b.counters)),
            ProcCol::Iops => a.counters.ops().cmp(&b.counters.ops()),
        };
        let o = if s.desc { o.reverse() } else { o };
        o.then_with(|| a.pid.cmp(&b.pid))
    });
}

pub fn sort_files(rows: &mut [FileRow], s: Sort<FileCol>) {
    rows.sort_by(|a, b| {
        let o = match s.col {
            FileCol::File => a.path.to_lowercase().cmp(&b.path.to_lowercase()),
            FileCol::Process => a.process.to_lowercase().cmp(&b.process.to_lowercase()),
            FileCol::Pid => a.pid.cmp(&b.pid),
            FileCol::Read => a.counters.read_bytes.cmp(&b.counters.read_bytes),
            FileCol::Write => a.counters.write_bytes.cmp(&b.counters.write_bytes),
            FileCol::Total => a.counters.bytes().cmp(&b.counters.bytes()),
            FileCol::Response => latency_key(&a.counters).cmp(&latency_key(&b.counters)),
            FileCol::Iops => a.counters.ops().cmp(&b.counters.ops()),
        };
        let o = if s.desc { o.reverse() } else { o };
        o.then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.pid.cmp(&b.pid))
    });
}

/// The filter box text as a filter (D69: the language of `diskwatch_core::filter`). A text that
/// does not parse filters nothing; `filter_error` says why.
pub fn parse_or_all(text: &str) -> Filter {
    Filter::parse(text).unwrap_or_default()
}

/// Why the filter box text is not applied, `None` when it is fine (or empty).
pub fn filter_error(text: &str) -> Option<String> {
    Filter::parse(text).err().map(|e| e.to_string())
}

/// Process rows the filter text keeps (a bare word looks at the process name only here, and
/// `path` terms do not apply to a table without paths).
pub fn filter_processes(rows: &[ProcessRow], text: &str) -> Vec<ProcessRow> {
    let f = parse_or_all(text);
    rows.iter()
        .filter(|r| f.matches_process(r.pid, &r.process))
        .cloned()
        .collect()
}

/// Files match on their path, their pid and their process name (a bare word: path or process).
pub fn filter_files(rows: &[FileRow], text: &str) -> Vec<FileRow> {
    let f = parse_or_all(text);
    rows.iter()
        .filter(|r| f.matches_file(&r.path, r.pid, &r.process))
        .cloned()
        .collect()
}

/// A "nice" graph ceiling (1, 2, 5 x 10^k) at or above the data maximum, never below `floor`.
pub fn nice_max(data_max: f64, floor: f64) -> f64 {
    let m = if data_max.is_finite() {
        data_max.max(floor)
    } else {
        floor
    };
    if m <= 0.0 {
        return 1.0;
    }
    let exp = m.log10().floor();
    let base = 10f64.powf(exp);
    for k in [1.0, 2.0, 5.0, 10.0] {
        if m <= k * base {
            return k * base;
        }
    }
    10.0 * base
}

/// Map `values` (oldest first) to `(x, y)` fractions in `0..=1` for a graph `slots` wide.
/// The newest value sits at the right edge; missing history leaves the left side empty.
pub fn graph_points(values: &[f64], slots: usize, max: f64) -> Vec<(f32, f32)> {
    if slots < 2 || max <= 0.0 {
        return Vec::new();
    }
    let n = values.len().min(slots);
    let tail = &values[values.len() - n..];
    let denom = (slots - 1) as f32;
    tail.iter()
        .enumerate()
        .map(|(i, v)| {
            let x = (slots - n + i) as f32 / denom;
            let y = (v / max).clamp(0.0, 1.0) as f32;
            (x, y)
        })
        .collect()
}

/// Pause the live view: while `paused` the shown snapshot is kept (a fresh one is only taken
/// when nothing has been shown yet). Returns the snapshot to show.
pub fn next_snapshot<T>(paused: bool, current: Option<T>, fresh: T) -> T {
    match current {
        Some(c) if paused => c,
        _ => fresh,
    }
}

/// Most rows one "Copy table" puts on the clipboard.
pub const MAX_COPY_ROWS: usize = 500;

/// One TSV cell: tabs and line breaks become spaces (they would split cells or rows) and a
/// leading `=`, `+`, `-`, `@` or `"` gets a `'` so a spreadsheet does not run it as a formula.
pub fn tsv_field(s: &str) -> String {
    let flat: String = s
        .chars()
        .map(|c| {
            if matches!(c, '\t' | '\r' | '\n') {
                ' '
            } else {
                c
            }
        })
        .collect();
    // A leading `"` would start a quoted field and swallow the following tabs and newlines.
    if flat.starts_with(['=', '+', '-', '@', '"']) {
        format!("'{flat}")
    } else {
        flat
    }
}

fn latency_cell(c: &diskwatch_core::Counters) -> String {
    latency_key(c).map(|v| v.to_string()).unwrap_or_default()
}

const PROC_HEADER: &str = "process\tpid\tread_bytes\twrite_bytes\ttotal_bytes\tavg_latency_us\tops";
const FILE_HEADER: &str =
    "file\tprocess\tpid\tread_bytes\twrite_bytes\ttotal_bytes\tavg_latency_us\tops";

/// One process row as a TSV line (raw values, no header, no trailing newline).
pub fn process_row_tsv(r: &ProcessRow) -> String {
    format!(
        "{}\t{}\t{}\t{}\t{}\t{}\t{}",
        tsv_field(&r.process),
        r.pid,
        r.counters.read_bytes,
        r.counters.write_bytes,
        r.counters.bytes(),
        latency_cell(&r.counters),
        r.counters.ops()
    )
}

/// One file row as a TSV line (raw values, no header, no trailing newline).
pub fn file_row_tsv(r: &FileRow) -> String {
    format!(
        "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
        tsv_field(&r.path),
        tsv_field(&r.process),
        r.pid,
        r.counters.read_bytes,
        r.counters.write_bytes,
        r.counters.bytes(),
        latency_cell(&r.counters),
        r.counters.ops()
    )
}

fn table_tsv<R>(header: &str, rows: &[R], line: impl Fn(&R) -> String) -> String {
    let mut out = String::from(header);
    for r in rows.iter().take(MAX_COPY_ROWS) {
        out.push('\n');
        out.push_str(&line(r));
    }
    out
}

/// The process table (as sorted and filtered on screen) as TSV with a header line, at most
/// [`MAX_COPY_ROWS`] rows.
pub fn process_table_tsv(rows: &[ProcessRow]) -> String {
    table_tsv(PROC_HEADER, rows, process_row_tsv)
}

/// The file table as TSV with a header line, at most [`MAX_COPY_ROWS`] rows.
pub fn file_table_tsv(rows: &[FileRow]) -> String {
    table_tsv(FILE_HEADER, rows, file_row_tsv)
}

#[cfg(test)]
mod tests {
    use super::*;
    use diskwatch_core::Counters;
    use std::sync::Arc;

    fn p(pid: u32, name: &str, read: u64, write: u64) -> ProcessRow {
        ProcessRow {
            pid,
            process: Arc::from(name),
            counters: Counters {
                read_bytes: read,
                write_bytes: write,
                read_ops: 1,
                write_ops: 1,
                ..Counters::default()
            },
        }
    }

    #[test]
    fn click_toggles_or_switches_column() {
        let mut s = Sort {
            col: ProcCol::Total,
            desc: true,
        };
        s.click(ProcCol::Total, false);
        assert!(!s.desc);
        s.click(ProcCol::Read, false);
        assert_eq!((s.col, s.desc), (ProcCol::Read, true));
        s.click(ProcCol::Image, true);
        assert_eq!((s.col, s.desc), (ProcCol::Image, false));
    }

    #[test]
    fn sorts_processes_both_directions_with_stable_ties() {
        let mut rows = vec![
            p(3, "b.exe", 10, 0),
            p(1, "A.exe", 10, 5),
            p(2, "c.exe", 1, 0),
        ];
        sort_processes(
            &mut rows,
            Sort {
                col: ProcCol::Total,
                desc: true,
            },
        );
        assert_eq!(
            rows.iter().map(|r| r.pid).collect::<Vec<_>>(),
            vec![1, 3, 2]
        );
        sort_processes(
            &mut rows,
            Sort {
                col: ProcCol::Total,
                desc: false,
            },
        );
        assert_eq!(
            rows.iter().map(|r| r.pid).collect::<Vec<_>>(),
            vec![2, 3, 1]
        );
        sort_processes(
            &mut rows,
            Sort {
                col: ProcCol::Image,
                desc: false,
            },
        );
        assert_eq!(
            rows.iter().map(|r| r.pid).collect::<Vec<_>>(),
            vec![1, 3, 2]
        ); // a, b, c
        sort_processes(
            &mut rows,
            Sort {
                col: ProcCol::Pid,
                desc: true,
            },
        );
        assert_eq!(rows[0].pid, 3);
        sort_processes(
            &mut rows,
            Sort {
                col: ProcCol::Write,
                desc: true,
            },
        );
        assert_eq!(rows[0].pid, 1);
        sort_processes(
            &mut rows,
            Sort {
                col: ProcCol::Read,
                desc: true,
            },
        );
        assert_eq!(rows[2].pid, 2);
    }

    #[test]
    fn sorts_files_by_path_case_insensitive() {
        let f = |path: &str, pid: u32, bytes: u64| FileRow {
            path: Arc::from(path),
            pid,
            process: Arc::from("x"),
            counters: Counters {
                read_bytes: bytes,
                ..Counters::default()
            },
        };
        let mut rows = vec![f("C:/b", 1, 5), f("C:/A", 2, 9), f("C:/c", 3, 1)];
        sort_files(
            &mut rows,
            Sort {
                col: FileCol::File,
                desc: false,
            },
        );
        assert_eq!(rows[0].pid, 2);
        sort_files(
            &mut rows,
            Sort {
                col: FileCol::Total,
                desc: true,
            },
        );
        assert_eq!(rows[0].pid, 2);
        assert_eq!(rows[2].pid, 3);
        sort_files(
            &mut rows,
            Sort {
                col: FileCol::Pid,
                desc: false,
            },
        );
        assert_eq!(rows[0].pid, 1);
    }

    #[test]
    fn nice_max_rounds_up_to_1_2_5() {
        assert_eq!(nice_max(0.0, 1000.0), 1000.0);
        assert_eq!(nice_max(1500.0, 0.0), 2000.0);
        assert_eq!(nice_max(2000.0, 0.0), 2000.0);
        assert_eq!(nice_max(2001.0, 0.0), 5000.0);
        assert_eq!(nice_max(5001.0, 0.0), 10000.0);
        assert_eq!(nice_max(f64::NAN, 100.0), 100.0);
        assert_eq!(nice_max(0.0, 0.0), 1.0);
    }

    #[test]
    fn graph_points_right_align_and_clamp() {
        assert!(graph_points(&[1.0], 1, 1.0).is_empty());
        assert!(graph_points(&[1.0], 5, 0.0).is_empty());
        let pts = graph_points(&[0.0, 5.0, 20.0], 5, 10.0);
        assert_eq!(pts.len(), 3);
        assert_eq!(pts[0], (0.5, 0.0));
        assert_eq!(pts[1], (0.75, 0.5));
        assert_eq!(pts[2], (1.0, 1.0)); // clamped
        let many = graph_points(&[1.0; 10], 4, 1.0);
        assert_eq!(many.len(), 4);
        assert_eq!(many[0].0, 0.0);
    }

    #[test]
    fn filters_are_case_insensitive_and_empty_keeps_all() {
        let rows = vec![p(1, "Chrome.exe", 1, 1), p(2, "svc.exe", 1, 1)];
        assert_eq!(filter_processes(&rows, "").len(), 2);
        assert_eq!(filter_processes(&rows, "CHROME").len(), 1);
        assert!(filter_processes(&rows, "zzz").is_empty());
        let f = |path: &str, proc_: &str| FileRow {
            path: Arc::from(path),
            pid: 1,
            process: Arc::from(proc_),
            counters: Counters::default(),
        };
        let files = vec![f("C:/Cache/a", "chrome.exe"), f("D:/x", "game.exe")];
        assert_eq!(filter_files(&files, "cache").len(), 1);
        assert_eq!(filter_files(&files, "GAME").len(), 1);
        assert_eq!(filter_files(&files, "").len(), 2);
    }

    #[test]
    fn filters_use_the_unified_language() {
        let rows = vec![
            p(10, "Chrome.exe", 1, 1),
            p(11, "chrome.exe", 1, 1),
            p(12, "svc.exe", 1, 1),
        ];
        let pids = |text: &str| -> Vec<u32> {
            filter_processes(&rows, text)
                .iter()
                .map(|r| r.pid)
                .collect()
        };
        assert_eq!(pids("pid=11"), vec![11]);
        assert_eq!(pids("pid=10 pid=12"), vec![10, 12]);
        assert_eq!(pids("pname=CHROME.EXE"), vec![10, 11]);
        assert_eq!(pids("pname=chrome"), Vec::<u32>::new());
        assert_eq!(pids("pname~chrom pid=10"), vec![10]);
        // a path term does not apply to a table without paths
        assert_eq!(pids("path~zzz"), vec![10, 11, 12]);
        // a malformed text filters nothing
        assert_eq!(pids("pid=abc"), vec![10, 11, 12]);
        assert_eq!(pids("size~1"), vec![10, 11, 12]);
        let f = |path: &str, pid: u32, proc_: &str| FileRow {
            path: Arc::from(path),
            pid,
            process: Arc::from(proc_),
            counters: Counters::default(),
        };
        let files = vec![
            f("C:/Cache/a", 1, "chrome.exe"),
            f("D:/x y/b", 2, "game.exe"),
        ];
        let n = |text: &str| filter_files(&files, text).len();
        assert_eq!(n("pid=2"), 1);
        assert_eq!(n("path~cache"), 1);
        assert_eq!(n("path~cache pname=game.exe"), 0);
        assert_eq!(n("\"x y\""), 1);
        // two bare words are two conditions, both must be found (any order)
        assert_eq!(n("y x"), 1);
        assert_eq!(n("x zz"), 0);
        assert_eq!(n("bad=1"), 2);
    }

    #[test]
    fn filter_error_is_none_for_good_text_and_names_the_term_otherwise() {
        assert_eq!(filter_error(""), None);
        assert_eq!(filter_error("pid=1 pname~a"), None);
        let e = filter_error("pid=1 size~5").unwrap();
        assert!(e.contains("term 2") && e.contains("size"), "{e}");
        assert!(parse_or_all("size~5").is_empty());
        assert!(!parse_or_all("a").is_empty());
    }

    #[test]
    fn sorts_by_average_response_time_with_unmeasured_last_when_descending() {
        let with = |pid: u32, us: &[u64]| {
            let mut r = p(pid, "x", 1, 1);
            for u in us {
                r.counters.add_latency(*u);
            }
            r
        };
        // averages: pid1 = 2000, pid2 = 500, pid3 = none
        let mut rows = vec![with(1, &[1_000, 3_000]), with(2, &[500]), with(3, &[])];
        sort_processes(
            &mut rows,
            Sort {
                col: ProcCol::Response,
                desc: true,
            },
        );
        assert_eq!(
            rows.iter().map(|r| r.pid).collect::<Vec<_>>(),
            vec![1, 2, 3]
        );
        sort_processes(
            &mut rows,
            Sort {
                col: ProcCol::Response,
                desc: false,
            },
        );
        assert_eq!(
            rows.iter().map(|r| r.pid).collect::<Vec<_>>(),
            vec![3, 2, 1]
        );
    }

    #[test]
    fn response_sort_uses_the_average_over_measured_operations() {
        // pid1: many fast operations (big sum, low average); pid2: one slow operation
        let mut fast = p(1, "x", 1, 1);
        for _ in 0..100 {
            fast.counters.add_latency(100);
        }
        let mut slow = p(2, "x", 1, 1);
        slow.counters.add_latency(5_000);
        // pid3: measured operations are fewer than its total operations
        let mut few = p(3, "x", 1, 1);
        few.counters.read_ops = 1_000;
        few.counters.add_latency(2_000);
        let mut rows = vec![fast, slow, few];
        sort_processes(
            &mut rows,
            Sort {
                col: ProcCol::Response,
                desc: true,
            },
        );
        assert_eq!(
            rows.iter().map(|r| r.pid).collect::<Vec<_>>(),
            vec![2, 3, 1]
        );
    }

    #[test]
    fn next_snapshot_keeps_the_shown_one_only_while_paused() {
        assert_eq!(next_snapshot(true, Some(1), 2), 1);
        assert_eq!(next_snapshot(false, Some(1), 2), 2);
        // paused before anything was shown: take the fresh one
        assert_eq!(next_snapshot(true, None, 2), 2);
        assert_eq!(next_snapshot(false, None, 2), 2);
    }

    fn f(path: &str, proc_: &str, pid: u32, read: u64, write: u64) -> FileRow {
        FileRow {
            path: Arc::from(path),
            pid,
            process: Arc::from(proc_),
            counters: Counters {
                read_bytes: read,
                write_bytes: write,
                read_ops: 2,
                write_ops: 1,
                ..Counters::default()
            },
        }
    }

    #[test]
    fn tsv_field_neutralises_separators_and_formulas() {
        assert_eq!(tsv_field("a\tb\r\nc"), "a b  c");
        for lead in ["=1+1", "+1", "-1", "@SUM(A1)"] {
            assert_eq!(tsv_field(lead), format!("'{lead}"));
        }
        // a leading quote would open a quoted field in a spreadsheet
        assert_eq!(tsv_field("\"x	y"), "'\"x y");
        assert_eq!(tsv_field("plain.exe"), "plain.exe");
        assert_eq!(tsv_field(""), "");
        // a formula hidden behind a leading line break is not run either (it starts with a space)
        assert_eq!(tsv_field("\n=1"), " =1");
    }

    #[test]
    fn process_row_is_raw_numbers_and_one_line() {
        let mut r = p(7, "=evil\t.exe", 1500, 500);
        r.counters.add_latency(300);
        let line = process_row_tsv(&r);
        assert_eq!(line, "'=evil .exe\t7\t1500\t500\t2000\t300\t2");
        assert!(!line.contains('\n'));
        // no latency measurement: empty cell, not "0"
        let q = process_row_tsv(&p(1, "a", 0, 0));
        assert_eq!(q.split('\t').nth(5), Some(""));
    }

    #[test]
    fn file_row_has_path_and_process_columns() {
        let r = f("C:/a\tb\n.txt", "x.exe", 3, 10, 20);
        let line = file_row_tsv(&r);
        assert_eq!(line.split('\t').count(), 8);
        assert!(line.starts_with("C:/a b .txt\tx.exe\t3\t10\t20\t30\t"));
    }

    #[test]
    fn table_tsv_has_a_header_and_is_capped() {
        let rows: Vec<ProcessRow> = (0..(MAX_COPY_ROWS as u32 + 50))
            .map(|i| p(i, "a", 1, 1))
            .collect();
        let out = process_table_tsv(&rows);
        let lines: Vec<&str> = out.split('\n').collect();
        assert_eq!(lines.len(), MAX_COPY_ROWS + 1);
        assert!(lines[0].starts_with("process\tpid\t"));
        assert!(lines[1].starts_with("a\t0\t"));
        assert!(lines.iter().all(|l| l.split('\t').count() == 7));
        let files: Vec<FileRow> = (0..(MAX_COPY_ROWS as u32 + 1))
            .map(|i| f("p", "q", i, 1, 1))
            .collect();
        assert_eq!(
            file_table_tsv(&files).split('\n').count(),
            MAX_COPY_ROWS + 1
        );
        // empty table: header only
        assert_eq!(process_table_tsv(&[]).split('\n').count(), 1);
    }
}
