//! Parse intervals such as `1s`, `500ms`, `2m`.

use std::time::Duration;

/// Longest accepted interval (one day): bigger values are almost certainly typos.
const MAX_SECS: u64 = 86_400;

pub fn parse_interval(s: &str) -> Result<Duration, String> {
    let s = s.trim();
    let (num, unit) = match s.find(|c: char| !c.is_ascii_digit()) {
        Some(i) => s.split_at(i),
        None => (s, "s"),
    };
    let n: u64 = num
        .parse()
        .map_err(|_| format!("invalid interval '{s}' (examples: 500ms, 1s, 2m)"))?;
    let ms = match unit {
        "ms" => Some(n),
        "s" => n.checked_mul(1000),
        "m" => n.checked_mul(60_000),
        _ => return Err(format!("unknown unit '{unit}' in '{s}' (use ms, s or m)")),
    }
    .ok_or_else(|| format!("interval '{s}' is too large"))?;
    if ms == 0 {
        return Err("interval must be greater than zero".into());
    }
    if ms > MAX_SECS * 1000 {
        return Err(format!("interval '{s}' is longer than one day"));
    }
    Ok(Duration::from_millis(ms))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_units() {
        assert_eq!(parse_interval("500ms"), Ok(Duration::from_millis(500)));
        assert_eq!(parse_interval("1s"), Ok(Duration::from_secs(1)));
        assert_eq!(parse_interval("2m"), Ok(Duration::from_secs(120)));
        assert_eq!(parse_interval("3"), Ok(Duration::from_secs(3)));
    }

    #[test]
    fn one_day_is_the_upper_bound() {
        assert_eq!(parse_interval("1440m"), Ok(Duration::from_secs(86_400)));
        assert_eq!(parse_interval("86400s"), Ok(Duration::from_secs(86_400)));
        assert!(parse_interval("1441m").is_err());
        assert!(parse_interval("86401s").is_err());
        assert!(parse_interval("86400001ms").is_err());
    }

    #[test]
    fn rejects_bad_input() {
        for bad in [
            "",
            "s",
            "0s",
            "-1s",
            "1h",
            "1.5s",
            "99999999999999999999s",
            "2d",
        ] {
            assert!(parse_interval(bad).is_err(), "{bad} should fail");
        }
        assert!(parse_interval(&format!("{}m", u64::MAX)).is_err());
    }
}
