//! Validation of the optional `diskwatch watch` threshold flags. Pure, so it is unit-tested
//! without starting ETW. With no flag and `Profile::Standard` the result is exactly
//! `WatchConfig::default()`.

use diskwatch_core::profile::{Profile, ProfileChoice};
use diskwatch_core::watch::WatchConfig;

/// clap value parser for `--profile`: `auto`, `standard` or `nvme`.
pub fn parse_profile_choice(s: &str) -> Result<ProfileChoice, String> {
    ProfileChoice::parse(s)
        .ok_or_else(|| format!("unknown profile '{s}' (use auto, standard or nvme)"))
}

/// Resolve the user's choice once at start-up. `detect` maps physical disk numbers to
/// "is NVMe" (`None` = unknown); it is only called for `auto`, so a fixed profile never
/// touches the storage stack.
pub fn resolve_profile(
    choice: ProfileChoice,
    disks: &[u32],
    detect: impl FnOnce(&[u32]) -> Vec<Option<bool>>,
) -> Profile {
    match choice {
        ProfileChoice::Auto => choice.resolve(&detect(disks)),
        ProfileChoice::Fixed(p) => p,
    }
}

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

/// Build the watchdog thresholds from the profile and the optional flags (`None` keeps the
/// profile's value). A Critical threshold below the Warning one is rejected, also against the
/// profile's value of the flag that was not given.
pub fn watch_config(
    profile: Profile,
    warn_mib_s: Option<f64>,
    crit_mib_s: Option<f64>,
    repeat_read_mib: Option<u64>,
) -> Result<WatchConfig, String> {
    let mut cfg = profile.watch_config();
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

    const S: Profile = Profile::Standard;

    #[test]
    fn no_flags_is_the_default_config() {
        let c = watch_config(S, None, None, None).unwrap();
        let d = WatchConfig::default();
        assert_eq!(c.sustained_warn_bps, d.sustained_warn_bps);
        assert_eq!(c.sustained_crit_bps, d.sustained_crit_bps);
        assert_eq!(c.repeat_read_bytes, d.repeat_read_bytes);
    }

    #[test]
    fn values_are_converted_to_bytes() {
        let c = watch_config(S, Some(1.0), Some(8.0), Some(100)).unwrap();
        assert_eq!(c.sustained_warn_bps, 1_048_576.0);
        assert_eq!(c.sustained_crit_bps, 8.0 * 1_048_576.0);
        assert_eq!(c.repeat_read_bytes, 100 * 1_048_576);
    }

    #[test]
    fn rejects_non_finite_and_non_positive_rates() {
        for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, 0.0, -1.0] {
            assert!(
                watch_config(S, Some(bad), None, None).is_err(),
                "warn {bad}"
            );
            assert!(
                watch_config(S, None, Some(bad), None).is_err(),
                "crit {bad}"
            );
        }
    }

    #[test]
    fn rejects_critical_below_warning_even_against_the_default() {
        assert!(watch_config(S, Some(10.0), Some(5.0), None).is_err());
        // default crit is 20 MiB/s
        assert!(watch_config(S, Some(30.0), None, None).is_err());
        // default warn is 2 MiB/s
        assert!(watch_config(S, None, Some(1.0), None).is_err());
        // equal is allowed
        assert!(watch_config(S, Some(5.0), Some(5.0), None).is_ok());
    }

    #[test]
    fn rejects_overflow() {
        assert!(watch_config(S, Some(f64::MAX), Some(f64::MAX), None).is_err());
        assert!(watch_config(S, None, None, Some(u64::MAX)).is_err());
        assert!(watch_config(S, None, None, Some(0)).is_err());
        assert!(watch_config(S, None, None, Some(u64::MAX / MIB)).is_ok());
    }

    const N: Profile = Profile::Nvme;

    #[test]
    fn standard_without_flags_equals_the_default_exactly() {
        let c = watch_config(S, None, None, None).unwrap();
        let d = WatchConfig::default();
        assert_eq!(format!("{c:?}"), format!("{d:?}"));
    }

    #[test]
    fn nvme_without_flags_is_the_nvme_profile() {
        let c = watch_config(N, None, None, None).unwrap();
        assert_eq!(c.sustained_warn_bps, 20.0 * 1_048_576.0);
        assert_eq!(c.sustained_crit_bps, 100.0 * 1_048_576.0);
        assert_eq!(
            c.repeat_read_bytes,
            WatchConfig::default().repeat_read_bytes
        );
    }

    #[test]
    fn flags_override_the_profile_value() {
        let c = watch_config(N, Some(30.0), None, Some(512)).unwrap();
        assert_eq!(c.sustained_warn_bps, 30.0 * 1_048_576.0);
        assert_eq!(c.sustained_crit_bps, 100.0 * 1_048_576.0);
        assert_eq!(c.repeat_read_bytes, 512 * 1_048_576);
        let c = watch_config(N, None, Some(200.0), None).unwrap();
        assert_eq!(c.sustained_warn_bps, 20.0 * 1_048_576.0);
        assert_eq!(c.sustained_crit_bps, 200.0 * 1_048_576.0);
    }

    #[test]
    fn a_lone_flag_is_checked_against_the_profile_other_level() {
        // nvme critical is 100: a warning above it is rejected, below is fine.
        assert!(watch_config(N, Some(150.0), None, None).is_err());
        assert!(watch_config(N, Some(90.0), None, None).is_ok());
        // nvme warning is 20: a critical below it is rejected even though the standard
        // default warning (2) would have accepted it.
        assert!(watch_config(N, None, Some(10.0), None).is_err());
        assert!(watch_config(S, None, Some(10.0), None).is_ok());
        // standard: 30 is above the default critical (20).
        assert!(watch_config(S, Some(30.0), None, None).is_err());
        assert!(watch_config(N, Some(30.0), None, None).is_ok());
    }

    #[test]
    fn parse_profile_choice_accepts_the_three_names_and_rejects_the_rest() {
        assert_eq!(parse_profile_choice("auto"), Ok(ProfileChoice::Auto));
        assert_eq!(
            parse_profile_choice("Standard"),
            Ok(ProfileChoice::Fixed(S))
        );
        assert_eq!(parse_profile_choice("nvme"), Ok(ProfileChoice::Fixed(N)));
        let e = parse_profile_choice("bogus").unwrap_err();
        assert!(e.contains("bogus") && e.contains("nvme"), "{e}");
        assert!(parse_profile_choice("").is_err());
    }

    #[test]
    fn auto_uses_detection_and_a_fixed_choice_never_detects() {
        let nvme = |_: &[u32]| vec![Some(true), Some(true)];
        assert_eq!(resolve_profile(ProfileChoice::Auto, &[0, 1], nvme), N);
        let mixed = |_: &[u32]| vec![Some(true), Some(false)];
        assert_eq!(resolve_profile(ProfileChoice::Auto, &[0, 1], mixed), S);
        let unknown = |_: &[u32]| vec![None];
        assert_eq!(resolve_profile(ProfileChoice::Auto, &[0], unknown), S);
        // A fixed profile ignores detection entirely (and does not call it).
        let boom = |_: &[u32]| -> Vec<Option<bool>> { panic!("must not detect") };
        assert_eq!(resolve_profile(ProfileChoice::Fixed(S), &[0], boom), S);
        assert_eq!(resolve_profile(ProfileChoice::Fixed(N), &[0], boom), N);
    }
}
