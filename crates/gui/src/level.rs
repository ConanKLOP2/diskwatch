//! What the tables count (D100): every file operation, or only what reaches the physical disk.
//! One choice for all disks, in Settings; the physical disk is the default.

use diskwatch_etw::session::DiskUnavailable;

/// The measurement level of the process and file tables.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Level {
    /// I/O that reaches the physical disk (the kernel's disk events, D109): no reads the cache
    /// answered. By process, and by file where the name is known.
    #[default]
    Disk,
    /// Every file operation (the Kernel-File provider), cache hits included, with file names.
    File,
}

impl Level {
    pub const ALL: [Level; 2] = [Level::Disk, Level::File];

    pub fn code(self) -> &'static str {
        match self {
            Level::Disk => "disk",
            Level::File => "file",
        }
    }

    pub fn parse(s: &str) -> Option<Level> {
        Self::ALL.into_iter().find(|l| l.code() == s)
    }
}

/// Where the level stands, for the UI.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LevelStatus {
    /// What the user chose.
    pub wanted: Level,
    /// What the tables show now. Differs from `wanted` while the collector restarts, and when it
    /// could not be started.
    pub active: Level,
    /// The collector is being restarted for `wanted`.
    pub restarting: bool,
    /// The last restart failed; `active` is still what it was.
    pub failed: bool,
    /// There is a collector of this process to restart (not the demo-less no-admin case, and not
    /// data from the elevated helper).
    pub available: bool,
}

/// Why the tables do not show what the disk level promises (D109): said above them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiskNotice {
    /// The disk level is on and the disks are busy, but no disk event arrives.
    Silent,
    /// The disk level was asked for; Windows had no free system logger.
    NoFreeLogger,
    /// The disk level was asked for; its trace could not be started.
    Failed,
}

/// The notice to show, if any. `unavailable` is why the last start of the disk trace failed,
/// `events_missing` the verdict of `core::reconcile::disk_events_missing` for the running one.
pub fn disk_notice(
    status: LevelStatus,
    unavailable: Option<DiskUnavailable>,
    events_missing: bool,
) -> Option<DiskNotice> {
    // a change of level is under way: nothing known about the next trace yet
    if status.restarting || status.wanted != Level::Disk {
        return None;
    }
    match (unavailable, status.active) {
        (Some(DiskUnavailable::NoFreeLogger), _) => Some(DiskNotice::NoFreeLogger),
        (Some(DiskUnavailable::Failed), _) => Some(DiskNotice::Failed),
        (None, Level::Disk) if events_missing => Some(DiskNotice::Silent),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_notice_is_only_for_a_disk_level_that_is_asked_for_and_not_delivered() {
        let at = |wanted, active, restarting| LevelStatus {
            wanted,
            active,
            restarting,
            ..LevelStatus::default()
        };
        let on = at(Level::Disk, Level::Disk, false);
        assert_eq!(disk_notice(on, None, true), Some(DiskNotice::Silent));
        assert_eq!(disk_notice(on, None, false), None);
        // the file level, and a change of level under way, say nothing
        for quiet in [
            at(Level::File, Level::File, false),
            at(Level::File, Level::Disk, false),
            at(Level::Disk, Level::Disk, true),
            at(Level::Disk, Level::File, true),
        ] {
            assert_eq!(disk_notice(quiet, None, true), None, "{quiet:?}");
        }
        // no trace of this process (no admin, helper): silence is not claimed
        assert_eq!(
            disk_notice(at(Level::Disk, Level::File, false), None, true),
            None
        );
        let file = at(Level::Disk, Level::File, false);
        assert_eq!(
            disk_notice(file, Some(DiskUnavailable::NoFreeLogger), false),
            Some(DiskNotice::NoFreeLogger)
        );
        assert_eq!(
            disk_notice(file, Some(DiskUnavailable::Failed), false),
            Some(DiskNotice::Failed)
        );
    }

    #[test]
    fn the_disk_is_the_default_and_the_codes_round_trip() {
        assert_eq!(Level::default(), Level::Disk);
        for l in Level::ALL {
            assert_eq!(Level::parse(l.code()), Some(l));
        }
        assert_eq!(Level::parse("cache"), None);
        assert_eq!(Level::parse(""), None);
    }
}
