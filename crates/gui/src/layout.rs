//! Pure layout helpers of the window (D50): middle-ellipsis of paths, how many table columns fit,
//! the graph scale, the tab title with the alert count, the toolbar row plan and the number of
//! columns of the per-disk summary grid. No UI here, so each one is tested without a window.

use crate::model::nice_max;

/// Graph ceiling floor in bytes per second: a quiet disk still gets a readable scale.
pub const GRAPH_FLOOR: f64 = 1_000_000.0;

/// Shorten `s` to at most `max_chars` characters by replacing the MIDDLE with `…`, so the start
/// of a path and, above all, the file name and extension stay visible. A text that already fits is
/// returned as it is. Works on characters, never splits one.
pub fn ellipsize_middle(s: &str, max_chars: usize) -> String {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= max_chars {
        return s.to_string();
    }
    match max_chars {
        0 => return String::new(),
        1 => return "…".to_string(),
        _ => {}
    }
    let keep = max_chars - 1; // one place for the ellipsis
    let last_sep = chars.iter().rposition(|c| *c == '\\' || *c == '/');
    // The tail: the separator plus the file name when that leaves at least 3 characters of the
    // beginning; otherwise 60% of what can be kept.
    let name_tail = last_sep.map(|i| chars.len() - i);
    let tail = match name_tail {
        Some(n) if n + 3 <= keep => n,
        _ => (keep * 3).div_ceil(5).min(keep),
    };
    let head = keep - tail;
    let mut out: String = chars[..head].iter().collect();
    out.push('…');
    out.extend(chars[chars.len() - tail..].iter());
    out
}

/// The longest middle-ellipsized form of `s` whose width (`measure`, in pixels) is at most
/// `avail`. `measure` is the real text width in the UI and a fake one in tests.
pub fn fit_middle(s: &str, avail: f32, measure: &dyn Fn(&str) -> f32) -> String {
    if !avail.is_finite() || measure(s) <= avail {
        return s.to_string();
    }
    let (mut lo, mut hi) = (1usize, s.chars().count().saturating_sub(1));
    let mut best = "…".to_string();
    while lo <= hi {
        let mid = lo + (hi - lo) / 2;
        let cand = ellipsize_middle(s, mid);
        if measure(&cand) <= avail {
            best = cand;
            lo = mid + 1;
        } else if mid == 0 {
            break;
        } else {
            hi = mid - 1;
        }
    }
    best
}

/// Which columns a table shows for the width it has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Density {
    /// Everything: PID, Read, Write, Total, Response, IOPS.
    Full,
    /// PID, Read and Write.
    Compact,
    /// Only the name and Read/Write; PID and the hidden numbers move to the row's tooltip.
    Minimal,
}

/// The name (or path) column should keep at least this much before columns are dropped.
pub const NAME_MIN: f32 = 120.0;
/// Hard floor of the name column in a very narrow panel.
pub const NAME_FLOOR: f32 = 40.0;
pub const GAP: f32 = 8.0;
/// Width of the response time column.
pub const RESP_W: f32 = 72.0;

/// Widths of the fixed columns (with the gaps) of a table in each density.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Fixed {
    pub full: f32,
    pub compact: f32,
    pub minimal: f32,
}

/// Process table: Full = PID, Read, Write, Total, Response, IOPS.
pub const PROC_FIXED: Fixed = Fixed {
    full: 46.0 * 2.0 + 80.0 * 3.0 + RESP_W + GAP * 6.0,
    compact: 42.0 + 76.0 * 2.0 + GAP * 3.0,
    minimal: 76.0 * 2.0 + GAP * 2.0,
};
/// File table (it also has a process column, which Minimal moves to the tooltip).
pub const FILE_FIXED: Fixed = Fixed {
    full: 46.0 * 2.0 + 80.0 * 3.0 + RESP_W + GAP * 7.0 + 100.0,
    compact: 42.0 + 76.0 * 2.0 + GAP * 4.0 + 84.0,
    minimal: 76.0 * 2.0 + GAP * 2.0,
};

#[derive(Debug, PartialEq)]
pub struct TableLayout {
    pub density: Density,
    pub name_w: f32,
}

/// Columns and name width for an available width: the richest density that still leaves the
/// name column at least `NAME_MIN`; the name takes the rest (never below `NAME_FLOOR`).
pub fn table_layout(avail: f32, fixed: Fixed) -> TableLayout {
    let avail = if avail.is_finite() {
        avail.max(0.0)
    } else {
        0.0
    };
    let (density, used) = if avail - fixed.full >= NAME_MIN {
        (Density::Full, fixed.full)
    } else if avail - fixed.compact >= NAME_MIN {
        (Density::Compact, fixed.compact)
    } else {
        (Density::Minimal, fixed.minimal)
    };
    TableLayout {
        density,
        name_w: (avail - used).max(NAME_FLOOR),
    }
}

/// The ceiling of a graph. Own scale (default): the nice maximum of this disk's data. Shared:
/// the nice maximum over every disk, so graphs of different disks can be compared by eye.
pub fn graph_scale(own_max: f64, all_max: &[f64], same_for_all: bool) -> f64 {
    let m = if same_for_all {
        all_max.iter().copied().fold(own_max, f64::max)
    } else {
        own_max
    };
    nice_max(m, GRAPH_FLOOR)
}

/// Title of the alerts tab: the name, plus the number of active alerts when there are any.
pub fn findings_tab_title(base: &str, active_alerts: usize) -> String {
    if active_alerts == 0 {
        base.to_string()
    } else {
        format!("{base} ({active_alerts})")
    }
}

/// How many groups of the toolbar go on each row: greedy, a group is never split, every row has
/// at least one group. `widths` are the measured widths of the groups, `gap` the space and
/// separator between two of them.
pub fn toolbar_rows(widths: &[f32], avail: f32, gap: f32) -> Vec<usize> {
    let mut rows = Vec::new();
    let (mut count, mut used) = (0usize, 0.0f32);
    for w in widths {
        let w = if w.is_finite() { w.max(0.0) } else { 0.0 };
        let need = if count == 0 { w } else { used + gap + w };
        if count > 0 && need > avail {
            rows.push(count);
            count = 0;
            used = 0.0;
        }
        used = if count == 0 { w } else { used + gap + w };
        count += 1;
    }
    if count > 0 {
        rows.push(count);
    }
    rows
}

/// Columns of the summary grid: the most (up to `max_cols`) whose widest cells per column, in
/// row-major order, fit `avail`. At least 1.
pub fn grid_columns(widths: &[f32], avail: f32, gap: f32, max_cols: usize) -> usize {
    for cols in (2..=max_cols.max(1)).rev() {
        let mut col_w = vec![0.0f32; cols];
        for (i, w) in widths.iter().enumerate() {
            let c = i % cols;
            col_w[c] = col_w[c].max(*w);
        }
        let total = col_w.iter().sum::<f32>() + gap * (cols - 1) as f32;
        if total <= avail {
            return cols;
        }
    }
    1
}

/// Whether a button with the full label (`text_w` wide, `padding` extra) does not fit `avail`,
/// so the short form is shown instead.
pub fn needs_short_label(avail: f32, text_w: f32, padding: f32) -> bool {
    !avail.is_finite() || text_w + padding > avail
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn middle_ellipsis_keeps_the_start_and_the_file_name() {
        let p = r"C:\Users\someone\AppData\Local\Temp\very-long-directory-name\report-final.xlsx";
        let s = ellipsize_middle(p, 40);
        assert_eq!(s.chars().count(), 40);
        assert!(s.starts_with("C:\\"), "{s}");
        assert!(s.ends_with(r"\report-final.xlsx"), "{s}");
        assert!(s.contains('…'));
        // A short enough text is untouched.
        assert_eq!(ellipsize_middle("a.txt", 5), "a.txt");
        assert_eq!(ellipsize_middle("a.txt", 50), "a.txt");
    }

    #[test]
    fn middle_ellipsis_keeps_the_extension_when_the_name_alone_is_too_long() {
        let p = r"C:\dir\an-extremely-long-file-name-that-does-not-fit.sqlite";
        let s = ellipsize_middle(p, 20);
        assert_eq!(s.chars().count(), 20);
        assert!(s.ends_with(".sqlite"), "{s}");
        assert!(s.starts_with("C:"), "{s}");
    }

    #[test]
    fn middle_ellipsis_handles_tiny_and_odd_inputs() {
        assert_eq!(ellipsize_middle("abcdef", 0), "");
        assert_eq!(ellipsize_middle("abcdef", 1), "…");
        assert_eq!(ellipsize_middle("abcdef", 2).chars().count(), 2);
        assert_eq!(ellipsize_middle("", 0), "");
        // Multi-byte characters are cut on character boundaries, forward slashes count too.
        let s = ellipsize_middle("D:/数据/备份/非常长的文件名称.日本語", 12);
        assert_eq!(s.chars().count(), 12);
        assert!(s.contains('…'));
        for n in 0..30 {
            let out = ellipsize_middle(r"C:\a\b\c\d\e\f\g.txt", n);
            assert!(out.chars().count() <= n, "{n}: {out}");
        }
    }

    #[test]
    fn fit_middle_uses_the_measured_width() {
        let measure = |s: &str| s.chars().count() as f32 * 7.0;
        let p = r"C:\Windows\System32\drivers\etc\some-long-name.dat";
        // Fits: untouched.
        assert_eq!(fit_middle(p, 10_000.0, &measure), p);
        // 140 px at 7 px per character is 20 characters, as many as fit.
        let s = fit_middle(p, 140.0, &measure);
        assert_eq!(s.chars().count(), 20, "{s}");
        assert!(s.ends_with(".dat"));
        // Not even the ellipsis fits: still the ellipsis, never an empty cell or a panic.
        assert_eq!(fit_middle(p, 1.0, &measure), "…");
        assert_eq!(fit_middle(p, f32::NAN, &measure), p);
    }

    #[test]
    fn table_layout_gives_the_name_column_the_rest_and_never_overflows() {
        for fixed in [PROC_FIXED, FILE_FIXED] {
            let wide = table_layout(fixed.full + NAME_MIN, fixed);
            assert_eq!(wide.density, Density::Full);
            assert_eq!(wide.name_w, NAME_MIN);
            let narrow = table_layout(fixed.full + NAME_MIN - 1.0, fixed);
            assert_eq!(narrow.density, Density::Compact);
            let tight = table_layout(fixed.compact + NAME_MIN - 1.0, fixed);
            assert_eq!(tight.density, Density::Minimal);
            assert_eq!(tight.name_w, fixed.compact + NAME_MIN - 1.0 - fixed.minimal);
            // Whenever the minimal columns fit, the table fits the panel.
            for avail in [fixed.minimal + NAME_FLOOR, 250.0, 300.0, 450.0, 560.0] {
                let l = table_layout(avail, fixed);
                let used = l.name_w
                    + match l.density {
                        Density::Full => fixed.full,
                        Density::Compact => fixed.compact,
                        Density::Minimal => fixed.minimal,
                    };
                assert!(used <= avail + 0.001, "{avail}: {l:?}");
            }
            for avail in [0.0, -50.0, f32::NAN, f32::NEG_INFINITY, f32::INFINITY] {
                assert_eq!(
                    table_layout(avail, fixed),
                    TableLayout {
                        density: Density::Minimal,
                        name_w: NAME_FLOOR
                    }
                );
            }
        }
    }

    #[test]
    fn a_third_of_a_760_px_window_keeps_name_read_and_write() {
        // Three disk panels side by side in a 760 px window: about 240 px each.
        for fixed in [PROC_FIXED, FILE_FIXED] {
            let l = table_layout(240.0, fixed);
            assert_eq!(l.density, Density::Minimal);
            assert!(l.name_w >= 60.0, "{l:?}");
        }
        // The file table drops columns before the process table (extra process column).
        let avail = PROC_FIXED.full + NAME_MIN;
        assert_eq!(table_layout(avail, PROC_FIXED).density, Density::Full);
        assert_ne!(table_layout(avail, FILE_FIXED).density, Density::Full);
    }

    #[test]
    fn graph_scale_is_per_disk_unless_the_user_asks_for_one_for_all() {
        let all = [3.0e6, 80.0e6, 0.5e6];
        assert_eq!(graph_scale(3.0e6, &all, false), 5.0e6);
        assert_eq!(graph_scale(80.0e6, &all, false), 100.0e6);
        assert_eq!(graph_scale(0.5e6, &all, false), GRAPH_FLOOR);
        for own in all {
            assert_eq!(graph_scale(own, &all, true), 100.0e6);
        }
        // Odd numbers never give a zero, negative or NaN ceiling.
        assert_eq!(graph_scale(f64::NAN, &[], true), GRAPH_FLOOR);
        assert_eq!(graph_scale(-5.0, &[f64::NAN], true), GRAPH_FLOOR);
    }

    #[test]
    fn tab_title_shows_the_alert_count_only_when_there_are_alerts() {
        assert_eq!(
            findings_tab_title("Alerts & findings", 0),
            "Alerts & findings"
        );
        assert_eq!(
            findings_tab_title("Alerts & findings", 3),
            "Alerts & findings (3)"
        );
    }

    #[test]
    fn toolbar_groups_are_never_split_and_wrap_greedily() {
        let w = [100.0, 100.0, 100.0];
        assert_eq!(toolbar_rows(&w, 1000.0, 10.0), vec![3]);
        // 100 + 10 + 100 = 210 fits, a third would need 320.
        assert_eq!(toolbar_rows(&w, 250.0, 10.0), vec![2, 1]);
        assert_eq!(toolbar_rows(&w, 210.0, 10.0), vec![2, 1]);
        assert_eq!(toolbar_rows(&w, 209.0, 10.0), vec![1, 1, 1]);
        // A group wider than the window still gets a row of its own.
        assert_eq!(toolbar_rows(&[500.0, 50.0], 300.0, 10.0), vec![1, 1]);
        assert_eq!(toolbar_rows(&[], 300.0, 10.0), Vec::<usize>::new());
        // Every group is placed exactly once.
        let many = [80.0; 9];
        for avail in [50.0, 200.0, 400.0, 760.0, 5000.0] {
            assert_eq!(toolbar_rows(&many, avail, 20.0).iter().sum::<usize>(), 9);
        }
    }

    #[test]
    fn summary_grid_uses_as_many_columns_as_fit() {
        let cells = [100.0, 100.0, 170.0, 90.0, 110.0];
        assert_eq!(grid_columns(&cells, 700.0, 8.0, 3), 3);
        // 3 columns need 170 + 100 + 100 + 16 = 386 at least; 2 columns need 170+100+8.
        assert_eq!(grid_columns(&cells, 300.0, 8.0, 3), 2);
        assert_eq!(grid_columns(&cells, 200.0, 8.0, 3), 1);
        assert_eq!(grid_columns(&cells, 0.0, 8.0, 3), 1);
        assert_eq!(grid_columns(&[], 100.0, 8.0, 3), 3);
    }

    #[test]
    fn short_button_label_only_when_the_full_one_does_not_fit() {
        assert!(!needs_short_label(130.0, 100.0, 16.0));
        assert!(needs_short_label(110.0, 100.0, 16.0));
        assert!(needs_short_label(f32::NAN, 100.0, 16.0));
    }
}
