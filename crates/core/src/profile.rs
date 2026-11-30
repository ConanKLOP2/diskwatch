//! Threshold profiles. The product defaults suit rotating disks and SATA SSDs; an NVMe drive
//! answers in well under a millisecond and keeps dozens of commands in flight, so the same
//! numbers would flag normal work (a compile, an installer) and miss real stalls. A profile
//! picks matching numbers for both the local rules (`Thresholds`) and the watchdog
//! (`WatchConfig`). Pure: detecting the disk type is the Windows layer's job.

use crate::report::Thresholds;
use crate::watch::WatchConfig;

const MIB: f64 = 1024.0 * 1024.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Profile {
    /// The product defaults (rotating disks, SATA SSDs, anything unknown).
    #[default]
    Standard,
    /// NVMe drives.
    Nvme,
}

/// What the user asked for: a fixed profile, or "decide from the disks that are present".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ProfileChoice {
    #[default]
    Auto,
    Fixed(Profile),
}

impl Profile {
    pub const ALL: [Profile; 2] = [Profile::Standard, Profile::Nvme];

    pub fn name(self) -> &'static str {
        match self {
            Profile::Standard => "standard",
            Profile::Nvme => "nvme",
        }
    }

    /// Thresholds for the local rules.
    pub fn thresholds(self) -> Thresholds {
        match self {
            Profile::Standard => Thresholds::default(),
            Profile::Nvme => Thresholds {
                queue_warn: 8.0,
                queue_crit: 32.0,
                latency_warn_ms: 30.0,
                latency_crit_ms: 100.0,
                spike_min_bps: 50.0 * MIB,
                ..Thresholds::default()
            },
        }
    }

    /// Watchdog thresholds: only the sustained-rate levels differ (a build writing 15 MiB/s to
    /// an NVMe drive is not an incident); the repeated-read rule keeps its meaning.
    pub fn watch_config(self) -> WatchConfig {
        match self {
            Profile::Standard => WatchConfig::default(),
            Profile::Nvme => WatchConfig {
                sustained_warn_bps: 20.0 * MIB,
                sustained_crit_bps: 100.0 * MIB,
                ..WatchConfig::default()
            },
        }
    }

    /// `standard` or `nvme` (case-insensitive); anything else is `None`.
    pub fn parse(s: &str) -> Option<Profile> {
        match s.trim().to_ascii_lowercase().as_str() {
            "standard" => Some(Profile::Standard),
            "nvme" => Some(Profile::Nvme),
            _ => None,
        }
    }

    /// One profile for the whole machine from what was detected per physical disk
    /// (`Some(true)` = NVMe, `Some(false)` = something else, `None` = unknown): NVMe only when
    /// there is at least one disk and every one of them is known to be NVMe. A mixed or unknown
    /// machine keeps the conservative defaults.
    pub fn auto(nvme_per_disk: &[Option<bool>]) -> Profile {
        if !nvme_per_disk.is_empty() && nvme_per_disk.iter().all(|d| *d == Some(true)) {
            Profile::Nvme
        } else {
            Profile::Standard
        }
    }
}

impl ProfileChoice {
    /// `auto`, `standard` or `nvme`.
    pub fn parse(s: &str) -> Option<ProfileChoice> {
        if s.trim().eq_ignore_ascii_case("auto") {
            Some(ProfileChoice::Auto)
        } else {
            Profile::parse(s).map(ProfileChoice::Fixed)
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            ProfileChoice::Auto => "auto",
            ProfileChoice::Fixed(p) => p.name(),
        }
    }

    /// The profile in force given the detection result.
    pub fn resolve(self, nvme_per_disk: &[Option<bool>]) -> Profile {
        match self {
            ProfileChoice::Auto => Profile::auto(nvme_per_disk),
            ProfileChoice::Fixed(p) => p,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standard_is_exactly_the_product_defaults() {
        assert_eq!(Profile::Standard.thresholds(), Thresholds::default());
        let w = Profile::Standard.watch_config();
        let d = WatchConfig::default();
        assert_eq!(
            (
                w.sustained_warn_bps,
                w.sustained_crit_bps,
                w.repeat_read_bytes
            ),
            (
                d.sustained_warn_bps,
                d.sustained_crit_bps,
                d.repeat_read_bytes
            )
        );
    }

    #[test]
    fn nvme_numbers_are_the_measured_ones_and_stay_ordered() {
        let t = Profile::Nvme.thresholds();
        assert_eq!((t.queue_warn, t.queue_crit), (8.0, 32.0));
        assert_eq!((t.latency_warn_ms, t.latency_crit_ms), (30.0, 100.0));
        assert_eq!(t.spike_min_bps, 50.0 * MIB);
        // everything else is untouched
        let d = Thresholds::default();
        assert_eq!(
            (t.active_warn_percent, t.free_warn_percent, t.spike_factor),
            (d.active_warn_percent, d.free_warn_percent, d.spike_factor)
        );
        // already sane: sanitizing changes nothing
        assert_eq!(t.sanitized(), t);
        let w = Profile::Nvme.watch_config();
        assert_eq!(
            (w.sustained_warn_bps, w.sustained_crit_bps),
            (20.0 * MIB, 100.0 * MIB)
        );
        assert!(w.sustained_warn_bps < w.sustained_crit_bps);
    }

    #[test]
    fn auto_picks_nvme_only_when_every_disk_is_known_nvme() {
        assert_eq!(Profile::auto(&[]), Profile::Standard);
        assert_eq!(Profile::auto(&[Some(true)]), Profile::Nvme);
        assert_eq!(Profile::auto(&[Some(true), Some(true)]), Profile::Nvme);
        assert_eq!(Profile::auto(&[Some(true), Some(false)]), Profile::Standard);
        assert_eq!(Profile::auto(&[Some(true), None]), Profile::Standard);
        assert_eq!(Profile::auto(&[None]), Profile::Standard);
    }

    #[test]
    fn parse_and_resolve() {
        assert_eq!(Profile::parse(" NVMe "), Some(Profile::Nvme));
        assert_eq!(Profile::parse("auto"), None);
        assert_eq!(Profile::parse("ssd"), None);
        assert_eq!(ProfileChoice::parse("AUTO"), Some(ProfileChoice::Auto));
        assert_eq!(
            ProfileChoice::parse("standard"),
            Some(ProfileChoice::Fixed(Profile::Standard))
        );
        assert_eq!(ProfileChoice::parse(""), None);
        // a fixed choice ignores detection, auto follows it
        let det = [Some(false)];
        assert_eq!(
            ProfileChoice::Fixed(Profile::Nvme).resolve(&det),
            Profile::Nvme
        );
        assert_eq!(ProfileChoice::Auto.resolve(&det), Profile::Standard);
        assert_eq!(ProfileChoice::Auto.resolve(&[Some(true)]), Profile::Nvme);
        for p in Profile::ALL {
            assert_eq!(Profile::parse(p.name()), Some(p));
        }
        assert_eq!(ProfileChoice::Auto.name(), "auto");
    }
}
