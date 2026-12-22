//! What the tables count (D100): every file operation, or only what reaches the physical disk.
//! One choice for all disks, in Settings; the physical disk is the default.

use diskwatch_etw::session::{DiskStatus, DiskUnavailable};

/// The measurement level of the process and file tables.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Level {
    /// I/O that reaches the physical disk (the kernel's disk events, D112): no reads the cache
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
    /// There is a collector of this process to restart (the demo counts as one). False without
    /// one: no Administrator rights, or the data comes from the elevated helper.
    pub available: bool,
}

/// Why the tables do not show what the disk level promises (D112): said above them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiskNotice {
    /// The disk level is on and the disks are busy, but no disk event arrives.
    Silent,
    /// The disk level was asked for; Windows had no free system logger.
    NoFreeLogger,
    /// The disk level was asked for; its trace could not be started.
    Failed,
    /// The disk level is on and its trace ended.
    Stopped,
    /// `--disk-io` at the file level and no disk events: the disk bytes are only sampled.
    Sampled,
}

/// The notice to show, if any. `unavailable` is why the last start of the disk trace failed,
/// `disk` where the running one stands, and `events_missing` judges the silence of a trace that
/// has been quiet since the time given (`core::reconcile::DiskTraffic`).
pub fn disk_notice(
    status: LevelStatus,
    unavailable: Option<DiskUnavailable>,
    disk: DiskStatus,
    disk_io: bool,
    events_missing: impl FnOnce(u64) -> bool,
) -> Option<DiskNotice> {
    // a change of level is under way: nothing known about the next trace yet
    if status.restarting {
        return None;
    }
    if status.wanted != Level::Disk {
        let gone = matches!(disk, DiskStatus::Unavailable(_));
        return (disk_io && gone).then_some(DiskNotice::Sampled);
    }
    let why = unavailable.or(match disk {
        DiskStatus::Unavailable(why) => Some(why),
        _ => None,
    });
    match (why, disk) {
        (Some(DiskUnavailable::NoFreeLogger), _) => Some(DiskNotice::NoFreeLogger),
        (Some(DiskUnavailable::Failed), _) => Some(DiskNotice::Failed),
        (Some(DiskUnavailable::Stopped), _) => Some(DiskNotice::Stopped),
        (None, DiskStatus::Running(a)) if status.active == Level::Disk => {
            events_missing(a.quiet_since_ms()).then_some(DiskNotice::Silent)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use diskwatch_etw::session::DiskActivity;

    fn at(wanted: Level, active: Level, restarting: bool) -> LevelStatus {
        LevelStatus {
            wanted,
            active,
            restarting,
            ..LevelStatus::default()
        }
    }

    fn running() -> DiskStatus {
        DiskStatus::Running(DiskActivity {
            started_ms: 7,
            last_event_ms: None,
            events: 0,
        })
    }

    #[test]
    fn a_silent_trace_is_told_only_at_a_disk_level_that_runs() {
        let on = at(Level::Disk, Level::Disk, false);
        let silent = |since| since == 7;
        assert_eq!(
            disk_notice(on, None, running(), false, silent),
            Some(DiskNotice::Silent)
        );
        assert_eq!(disk_notice(on, None, running(), false, |_| false), None);
        // the file level, and a change of level under way, say nothing
        for quiet in [
            at(Level::File, Level::File, false),
            at(Level::File, Level::Disk, false),
            at(Level::Disk, Level::Disk, true),
            at(Level::Disk, Level::File, true),
        ] {
            let got = disk_notice(quiet, None, running(), true, |_| true);
            assert_eq!(got, None, "{quiet:?}");
        }
        // no trace of this process (no admin, helper): silence is not claimed
        let file = at(Level::Disk, Level::File, false);
        assert_eq!(
            disk_notice(file, None, DiskStatus::Off, false, silent),
            None
        );
        assert_eq!(disk_notice(file, None, running(), false, silent), None);
    }

    #[test]
    fn a_disk_trace_that_is_not_there_is_told_with_its_reason() {
        let file = at(Level::Disk, Level::File, false);
        let on = at(Level::Disk, Level::Disk, false);
        for (why, notice) in [
            (DiskUnavailable::NoFreeLogger, DiskNotice::NoFreeLogger),
            (DiskUnavailable::Failed, DiskNotice::Failed),
            (DiskUnavailable::Stopped, DiskNotice::Stopped),
        ] {
            let off = DiskStatus::Off;
            // the reason of a start that failed, and the one of the running trace
            let got = disk_notice(file, Some(why), off, false, |_| false);
            assert_eq!(got, Some(notice));
            let gone = DiskStatus::Unavailable(why);
            let got = disk_notice(on, None, gone, false, |_| false);
            assert_eq!(got, Some(notice));
            // at the file level it matters only to --disk-io
            let chosen = at(Level::File, Level::File, false);
            assert_eq!(disk_notice(chosen, None, gone, false, |_| false), None);
            assert_eq!(
                disk_notice(chosen, None, gone, true, |_| false),
                Some(DiskNotice::Sampled)
            );
        }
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
