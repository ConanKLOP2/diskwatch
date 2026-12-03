//! CLI side of the watch alert presets (D72): the `--preset` parser, the `--list-presets` text
//! and the conversion of performance-counter samples into the core rules' readings. Pure.

use diskwatch_core::profile::Profile;
use diskwatch_core::watch_presets::{
    DiskReading, Preset, Reading, VolumeReading, DEFAULT_SUSTAIN_SECS,
};
use diskwatch_pdh::{owned_letters, DiskSample, VolumeSample};

/// clap value parser for `--preset`.
pub fn parse_preset(s: &str) -> Result<Preset, String> {
    Preset::parse(s).ok_or_else(|| {
        let names: Vec<&str> = Preset::ALL.iter().map(|p| p.name()).collect();
        format!("unknown preset '{s}' (use {})", names.join(", "))
    })
}

/// `diskwatch watch --list-presets`.
pub fn list_presets() -> String {
    let mut out = String::from(
        "Alert presets (off unless named; repeat --preset or separate with commas):\n",
    );
    for p in Preset::ALL {
        out.push_str(&format!("\n  {}  (change with {})\n", p.name(), p.flag()));
        for profile in Profile::ALL {
            out.push_str(&format!(
                "    {:<9} {}\n",
                format!("{}:", profile.name()),
                p.describe(profile)
            ));
        }
    }
    out.push_str(&format!(
        "\nlong-queue and busy-disk need the limit in 80% of the last {DEFAULT_SUSTAIN_SECS} seconds (--sustain-secs).\n\
         The numbers come from performance counters; the profile is chosen by --profile.\n"
    ));
    out
}

/// One reading from the `PhysicalDisk` and `LogicalDisk` samples. A volume is listed under the
/// disk PDH lists it on (the lowest one when several do); a letter under no disk is left out.
pub fn reading(disks: &[DiskSample], volumes: &[VolumeSample]) -> Reading {
    let owned = owned_letters(disks.iter().map(|d| (d.disk, d.volumes.as_slice())));
    let disk_of = |letter: &str| {
        owned
            .iter()
            .find(|(_, l)| l.iter().any(|x| x.trim().eq_ignore_ascii_case(letter)))
            .map(|(d, _)| *d)
    };
    Reading {
        disks: disks
            .iter()
            .map(|d| DiskReading {
                disk: d.disk,
                queue: Some(d.queue_length),
                busy_percent: d.active_percent,
            })
            .collect(),
        volumes: volumes
            .iter()
            .filter_map(|v| {
                Some(VolumeReading {
                    volume: v.volume.clone(),
                    disk: disk_of(&v.volume)?,
                    free_percent: v.free_percent,
                    free_bytes: v.free_bytes,
                })
            })
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preset_names_parse_and_errors_list_the_choices() {
        assert_eq!(parse_preset("low-free-space"), Ok(Preset::LowFreeSpace));
        let e = parse_preset("nope").unwrap_err();
        for p in Preset::ALL {
            assert!(e.contains(p.name()), "{e}");
        }
    }

    #[test]
    fn the_list_names_every_preset_with_both_profiles_and_its_flag() {
        let t = list_presets();
        for p in Preset::ALL {
            assert!(t.contains(p.name()) && t.contains(p.flag()), "{t}");
            assert!(t.contains(&p.describe(Profile::Nvme)), "{t}");
            assert!(t.contains(&p.describe(Profile::Standard)), "{t}");
        }
    }

    #[test]
    fn readings_put_each_letter_on_its_disk() {
        let mut d0 = DiskSample::new(0, vec!["C:".into()]);
        d0.queue_length = 2.5;
        d0.active_percent = Some(40.0);
        let d1 = DiskSample::new(1, vec!["d:".into(), "C:".into()]);
        let vol = |l: &str| {
            let mut v = VolumeSample::new(l.into());
            v.free_percent = Some(12.0);
            v.free_bytes = Some(99);
            v
        };
        let r = reading(&[d1, d0], &[vol("C:"), vol("D:"), vol("Z:")]);
        assert_eq!(r.disks.len(), 2);
        let zero = r.disks.iter().find(|d| d.disk == 0).unwrap();
        assert_eq!((zero.queue, zero.busy_percent), (Some(2.5), Some(40.0)));
        let got: Vec<(&str, u32)> = r
            .volumes
            .iter()
            .map(|v| (v.volume.as_str(), v.disk))
            .collect();
        assert_eq!(got, vec![("C:", 0), ("D:", 1)]);
        assert_eq!(
            (r.volumes[0].free_percent, r.volumes[0].free_bytes),
            (Some(12.0), Some(99))
        );
    }
}
