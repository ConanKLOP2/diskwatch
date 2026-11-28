//! PDH per-disk counters (M2): cheap, no administrator rights.
//!
//! `PhysicalDisk(*)` read/write bytes per second, average queue length and
//! seconds per transfer. Used for per-disk totals and as a cross-check of ETW.

/// One physical disk at one sampling instant.
#[derive(Debug, Clone, PartialEq)]
pub struct DiskSample {
    pub disk: u32,
    /// Drive letters on this disk as PDH reports them, e.g. `["C:", "D:"]`.
    pub volumes: Vec<String>,
    pub read_bytes_per_sec: f64,
    pub write_bytes_per_sec: f64,
    pub queue_length: f64,
    pub sec_per_transfer: f64,
}

/// Parse a `PhysicalDisk` instance name such as `0 C:` or `1 D: E:`.
/// Returns `None` for `_Total` and anything that does not start with a disk number.
pub fn parse_instance(name: &str) -> Option<(u32, Vec<String>)> {
    let mut parts = name.split_whitespace();
    let disk: u32 = parts.next()?.parse().ok()?;
    let volumes = parts.map(str::to_owned).collect();
    Some((disk, volumes))
}

#[cfg(windows)]
mod sampler;
#[cfg(windows)]
pub use sampler::{PdhError, Sampler};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_instances() {
        assert_eq!(parse_instance("0 C:"), Some((0, vec!["C:".into()])));
        assert_eq!(
            parse_instance("1 D: E:"),
            Some((1, vec!["D:".into(), "E:".into()]))
        );
        assert_eq!(parse_instance("2"), Some((2, vec![])));
        assert_eq!(parse_instance("_Total"), None);
        assert_eq!(parse_instance(""), None);
        assert_eq!(parse_instance("99999999999 C:"), None);
    }
}
