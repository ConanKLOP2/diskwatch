//! Where the unit of the byte columns of the process and file tables is written (D82): in every
//! cell (the default), or once in the column header, as a fixed MB or one picked per column.

use diskwatch::render::human_bytes;

/// The user's choice.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ByteUnits {
    /// Every cell carries its own unit (`1.5 GB`).
    #[default]
    Cell,
    /// MB in the header, plain numbers in the cells.
    Mb,
    /// One unit per column, picked from its largest value, in the header.
    Column,
}

impl ByteUnits {
    pub const ALL: [ByteUnits; 3] = [ByteUnits::Cell, ByteUnits::Mb, ByteUnits::Column];

    pub fn code(self) -> &'static str {
        match self {
            ByteUnits::Cell => "cell",
            ByteUnits::Mb => "mb",
            ByteUnits::Column => "column",
        }
    }

    pub fn parse(s: &str) -> Option<ByteUnits> {
        Self::ALL.into_iter().find(|u| u.code() == s)
    }
}

const NAMES: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
const MB: usize = 2;

/// What a cell shows: bytes per second over `Some(window)`, or the byte count.
fn value(bytes: u64, window: Option<f64>) -> f64 {
    bytes as f64 / window.unwrap_or(1.0)
}

/// How one byte column is written.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ByteColumn {
    /// Index into `NAMES` of the unit in the header; `None` = each cell has its own.
    unit: Option<usize>,
    window: Option<f64>,
}

impl ByteColumn {
    /// `values`: the byte counts of the rows of this column.
    pub fn new(mode: ByteUnits, window: Option<f64>, values: impl Iterator<Item = u64>) -> Self {
        let unit = match mode {
            ByteUnits::Cell => None,
            ByteUnits::Mb => Some(MB),
            ByteUnits::Column => {
                let mut x = value(values.max().unwrap_or(0), window);
                let mut i = 0;
                while x >= 1024.0 && i < NAMES.len() - 1 {
                    x /= 1024.0;
                    i += 1;
                }
                Some(i)
            }
        };
        Self { unit, window }
    }

    /// The header text: `label`, with the unit on a second line when the header carries it.
    pub fn header(&self, label: &str) -> String {
        match self.unit {
            None => label.to_string(),
            Some(i) => {
                let per = if self.window.is_some() { "/s" } else { "" };
                format!("{label}\n{}{per}", NAMES[i])
            }
        }
    }

    pub fn cell(&self, bytes: u64) -> String {
        let v = value(bytes, self.window);
        let Some(i) = self.unit else {
            let per = if self.window.is_some() { "/s" } else { "" };
            return format!("{}{per}", human_bytes(v));
        };
        let x = v / 1024f64.powi(i as i32);
        if bytes == 0 {
            "0".to_string()
        } else if i == 0 || x >= 100.0 {
            format!("{x:.0}")
        } else if x < 0.1 {
            "<0.1".to_string()
        } else {
            format!("{x:.1}")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const M: u64 = 1024 * 1024;

    fn column(mode: ByteUnits, window: Option<f64>, values: &[u64]) -> ByteColumn {
        ByteColumn::new(mode, window, values.iter().copied())
    }

    #[test]
    fn units_in_cells_keep_the_header_plain() {
        let c = column(ByteUnits::Cell, Some(2.0), &[4096]);
        assert_eq!(c.header("Read"), "Read");
        assert_eq!(c.cell(4096), "2.0 KB/s");
        assert_eq!(column(ByteUnits::Cell, None, &[]).cell(4096), "4.0 KB");
    }

    #[test]
    fn fixed_mb_moves_the_unit_to_the_header() {
        let c = column(ByteUnits::Mb, None, &[7000 * M]);
        assert_eq!(c.header("Read"), "Read\nMB");
        assert_eq!(c.cell(7000 * M), "7000");
        assert_eq!(c.cell(M + M / 2), "1.5");
        assert_eq!(c.cell(4096), "<0.1");
        assert_eq!(c.cell(0), "0");
        let rate = column(ByteUnits::Mb, Some(5.0), &[10 * M]);
        assert_eq!(rate.header("Read"), "Read\nMB/s");
        assert_eq!(rate.cell(10 * M), "2.0");
    }

    #[test]
    fn a_column_unit_follows_the_largest_value_shown() {
        let c = column(ByteUnits::Column, None, &[4096, 3 * 1024 * M]);
        assert_eq!(c.header("Total"), "Total\nGB");
        assert_eq!(c.cell(3 * 1024 * M), "3.0");
        assert_eq!(c.cell(4096), "<0.1");
        // the rate, not the byte count, picks the unit
        let r = column(ByteUnits::Column, Some(1024.0), &[3 * 1024 * M]);
        assert_eq!(r.header("Total"), "Total\nMB/s");
        // bytes stay whole numbers, and an empty column has a unit too
        let b = column(ByteUnits::Column, None, &[512]);
        assert_eq!((b.header("W"), b.cell(512)), ("W\nB".into(), "512".into()));
        assert_eq!(column(ByteUnits::Column, None, &[]).header("W"), "W\nB");
    }

    #[test]
    fn codes_round_trip() {
        for u in ByteUnits::ALL {
            assert_eq!(ByteUnits::parse(u.code()), Some(u));
        }
        assert_eq!(ByteUnits::parse("gb"), None);
        assert_eq!(ByteUnits::default(), ByteUnits::Cell);
    }
}
