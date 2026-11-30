//! Validation of the optional `diskwatch watch` threshold flags. Pure, so it is unit-tested
//! without starting ETW. With no flag the result is exactly `WatchConfig::default()`.

use diskwatch_core::watch::WatchConfig;

const MIB: u64 = 1024 * 1024;

fn rate_bps(name: &str, mib_s: f64) -> Result<f64, String> {
    if !mib_s.is_finite() || mib_s <= 0.0 {
        return Err(format!("{name} must be a finite number greater than zero"));
    }
    let bps = mib_s * MIB as f64;
    if !bps.is_finite() {
        return Err(format!("{name} is too large"));
    }
    Ok(bps)
}

/// Build the watchdog thresholds from the optional flags (`None` keeps the default).
/// A Critical threshold below the Warning one is rejected, also against the default of the
/// flag that was not given.
pub fn watch_config(
    warn_mib_s: Option<f64>,
    crit_mib_s: Option<f64>,
    repeat_read_mib: Option<u64>,
) -> Result<WatchConfig, String> {
    let mut cfg = WatchConfig::default();
    if let Some(w) = warn_mib_s {
        cfg.sustained_warn_bps = rate_bps("--warn-mib-s", w)?;
    }
    if let Some(c) = crit_mib_s {
        cfg.sustained_crit_bps = rate_bps("--crit-mib-s", c)?;
    }
    if cfg.sustained_crit_bps < cfg.sustained_warn_bps {
        return Err("--crit-mib-s must not be below --warn-mib-s".to_string());
    }
    if let Some(m) = repeat_read_mib {
        if m == 0 {
            return Err("--repeat-read-mib must be greater than zero".to_string());
        }
        cfg.repeat_read_bytes = m
            .checked_mul(MIB)
            .ok_or_else(|| "--repeat-read-mib is too large".to_string())?;
    }
    Ok(cfg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_flags_is_the_default_config() {
        let c = watch_config(None, None, None).unwrap();
        let d = WatchConfig::default();
        assert_eq!(c.sustained_warn_bps, d.sustained_warn_bps);
        assert_eq!(c.sustained_crit_bps, d.sustained_crit_bps);
        assert_eq!(c.repeat_read_bytes, d.repeat_read_bytes);
    }

    #[test]
    fn values_are_converted_to_bytes() {
        let c = watch_config(Some(1.0), Some(8.0), Some(100)).unwrap();
        assert_eq!(c.sustained_warn_bps, 1_048_576.0);
        assert_eq!(c.sustained_crit_bps, 8.0 * 1_048_576.0);
        assert_eq!(c.repeat_read_bytes, 100 * 1_048_576);
    }

    #[test]
    fn rejects_non_finite_and_non_positive_rates() {
        for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, 0.0, -1.0] {
            assert!(watch_config(Some(bad), None, None).is_err(), "warn {bad}");
            assert!(watch_config(None, Some(bad), None).is_err(), "crit {bad}");
        }
    }

    #[test]
    fn rejects_critical_below_warning_even_against_the_default() {
        assert!(watch_config(Some(10.0), Some(5.0), None).is_err());
        // default crit is 20 MiB/s
        assert!(watch_config(Some(30.0), None, None).is_err());
        // default warn is 2 MiB/s
        assert!(watch_config(None, Some(1.0), None).is_err());
        // equal is allowed
        assert!(watch_config(Some(5.0), Some(5.0), None).is_ok());
    }

    #[test]
    fn rejects_overflow() {
        assert!(watch_config(Some(f64::MAX), Some(f64::MAX), None).is_err());
        assert!(watch_config(None, None, Some(u64::MAX)).is_err());
        assert!(watch_config(None, None, Some(0)).is_err());
        assert!(watch_config(None, None, Some(u64::MAX / MIB)).is_ok());
    }
}
