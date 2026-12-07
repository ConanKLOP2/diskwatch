//! What the tables count (D100): every file operation, or only what reaches the physical disk.
//! One choice for all disks, in Settings; the physical disk is the default.

/// The measurement level of the process and file tables.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Level {
    /// I/O that reaches the physical disk (the Kernel-Disk provider): no reads the cache
    /// answered. By process; a file only when it was opened while diskwatch ran.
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

#[cfg(test)]
mod tests {
    use super::*;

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
