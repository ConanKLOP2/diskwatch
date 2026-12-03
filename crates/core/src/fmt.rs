//! Shared text formatting.

/// `1536` -> `1.5 KB`. Non-finite and non-positive values give `0 B`.
pub fn human_bytes(v: f64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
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

/// `+1.5 KB`, `-2.0 MB`, `0 B`: a byte difference with its sign (the unit text of `human_bytes`).
pub fn signed_bytes(v: i64) -> String {
    let b = human_bytes(v.unsigned_abs() as f64);
    match v.cmp(&0) {
        std::cmp::Ordering::Less => format!("-{b}"),
        std::cmp::Ordering::Equal => b,
        std::cmp::Ordering::Greater => format!("+{b}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signed_bytes_carries_the_sign_and_survives_the_extremes() {
        assert_eq!(signed_bytes(0), "0 B");
        assert_eq!(signed_bytes(1536), "+1.5 KB");
        assert_eq!(signed_bytes(-1536), "-1.5 KB");
        assert_eq!(signed_bytes(1), "+1 B");
        assert_eq!(signed_bytes(-1), "-1 B");
        assert!(signed_bytes(i64::MIN).starts_with('-'));
        assert!(signed_bytes(i64::MAX).starts_with('+'));
    }

    #[test]
    fn exact_text() {
        assert_eq!(human_bytes(0.0), "0 B");
        assert_eq!(human_bytes(-0.0), "0 B");
        assert_eq!(human_bytes(1.0), "1 B");
        assert_eq!(human_bytes(1536.0), "1.5 KB");
        assert_eq!(human_bytes(1024.0 * 1024.0), "1.0 MB");
        assert_eq!(human_bytes(5.0 * 1024.0 * 1024.0 * 1024.0), "5.0 GB");
        assert_eq!(human_bytes(1024.0_f64.powi(4)), "1.0 TB");
        assert_eq!(human_bytes(1024.0_f64.powi(6)), "1048576.0 TB");
        assert_eq!(human_bytes(1e30), "909494701772928256.0 TB");
    }

    #[test]
    fn unit_boundaries() {
        assert_eq!(human_bytes(1023.0), "1023 B");
        assert_eq!(human_bytes(1024.0), "1.0 KB");
    }

    #[test]
    fn invalid_values_are_zero() {
        assert_eq!(human_bytes(f64::NAN), "0 B");
        assert_eq!(human_bytes(-3.0), "0 B");
        assert_eq!(human_bytes(f64::INFINITY), "0 B");
        assert_eq!(human_bytes(f64::NEG_INFINITY), "0 B");
    }

    #[test]
    fn max_does_not_panic() {
        assert!(human_bytes(f64::MAX).ends_with(" TB"));
    }

    #[test]
    fn never_emits_an_i_unit() {
        // D57: labels are B/KB/MB/GB/TB (1024-based), never KiB/MiB/GiB/TiB.
        for e in 0..=7 {
            let text = human_bytes(1024.0_f64.powi(e) * 3.0);
            assert!(!text.contains('i'), "{text}");
        }
        assert!(!human_bytes(f64::MAX).contains('i'));
    }
}
