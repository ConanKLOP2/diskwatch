//! Pure GUI model: sort state, row sorting and graph scaling (unit-tested, no egui).

use diskwatch_core::aggregate::{FileRow, ProcessRow};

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

/// Case-insensitive substring match; an empty needle matches everything.
pub fn matches(hay: &str, needle: &str) -> bool {
    needle.is_empty() || hay.to_lowercase().contains(&needle.to_lowercase())
}

pub fn filter_processes(rows: &[ProcessRow], needle: &str) -> Vec<ProcessRow> {
    rows.iter()
        .filter(|r| matches(&r.process, needle))
        .cloned()
        .collect()
}

/// Files match when the path or the process name contains the text.
pub fn filter_files(rows: &[FileRow], needle: &str) -> Vec<FileRow> {
    rows.iter()
        .filter(|r| matches(&r.path, needle) || matches(&r.process, needle))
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
}
