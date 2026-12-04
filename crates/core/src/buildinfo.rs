//! Which build is running: version, git commit and build time (D48).
//!
//! The build time is the modification time of the running executable, not a `build.rs`
//! timestamp: a build script goes stale when only a dependency crate changes, the file time of
//! the binary never does. The git commit comes from the `diskwatch` / `diskwatch-gui` build
//! script and is handed over with [`init`]; a process that never calls it reports `unknown`.
//! Nothing here contains a user name or a path. Formatting is pure: the local UTC offset and
//! "now" are injected, so the tests need no clock and no time zone.

use std::sync::OnceLock;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

/// What the git commit is when the build could not tell (no `.git`, no git executable).
pub const UNKNOWN_GIT: &str = "unknown";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildInfo {
    /// Crate version (`0.2.0`).
    pub version: &'static str,
    /// Short commit, `-dirty` appended when the tree had changes at build time, or `unknown`.
    pub git: &'static str,
    /// Modification time of the executable; `None` when it could not be read.
    pub built: Option<SystemTime>,
}

static GIT: OnceLock<&'static str> = OnceLock::new();
static STARTED: OnceLock<(SystemTime, Instant)> = OnceLock::new();

/// Call once at the start of a binary with its `env!("DW_GIT")` (also fixes the process start
/// time). A second call is ignored.
pub fn init(git: &'static str) {
    let _ = GIT.set(git);
    let _ = STARTED.set((SystemTime::now(), Instant::now()));
}

/// The info of the running binary (reads the executable's file time).
pub fn current() -> BuildInfo {
    BuildInfo {
        version: env!("CARGO_PKG_VERSION"),
        git: GIT.get().copied().unwrap_or(UNKNOWN_GIT),
        built: exe_mtime(),
    }
}

/// Process start as Unix ms; captured at [`init`] (or at the first call when `init` was not
/// called), `None` only if the clock is before 1970.
pub fn started_ms() -> Option<u64> {
    let (t, _) = STARTED.get_or_init(|| (SystemTime::now(), Instant::now()));
    unix_ms(*t)
}

fn exe_mtime() -> Option<SystemTime> {
    std::fs::metadata(std::env::current_exe().ok()?)
        .ok()?
        .modified()
        .ok()
}

/// Unix ms of a `SystemTime` (`None` before 1970 or beyond `u64`).
pub fn unix_ms(t: SystemTime) -> Option<u64> {
    u64::try_from(t.duration_since(UNIX_EPOCH).ok()?.as_millis()).ok()
}

impl BuildInfo {
    pub fn built_ms(&self) -> Option<u64> {
        self.built.and_then(unix_ms)
    }

    /// Build time as `2026-12-01 07:49` in the zone `offset` (seconds east of UTC at that
    /// instant) describes, UTC when the zone is unknown; `None` when the time is unknown.
    pub fn built_text(&self, offset: impl Fn(u64) -> Option<i64>) -> Option<String> {
        let ms = self.built_ms()?;
        Some(format_minute(ms, offset(ms).unwrap_or(0)))
    }

    /// One line for the command line: `0.2.0 (7f63581, built 2026-12-01 07:49)`.
    pub fn cli_line(&self, built: Option<&str>) -> String {
        format!(
            "{} ({}, built {})",
            self.version,
            self.git,
            built.unwrap_or("time unknown")
        )
    }
}

const SECS_PER_DAY: i64 = 86_400;

/// `(year, month, day, hour, minute)` of a Unix ms time shifted by `offset_secs`.
fn civil(unix_ms: u64, offset_secs: i64) -> (i64, u32, u32, u32, u32) {
    let secs = i64::try_from(unix_ms / 1000)
        .unwrap_or(i64::MAX)
        .saturating_add(offset_secs);
    let days = secs.div_euclid(SECS_PER_DAY);
    let rem = secs.rem_euclid(SECS_PER_DAY);
    // Howard Hinnant's days-to-civil. `days` is bounded by u64 ms / 86.4e6 (about 2.1e11) plus
    // an offset, so the plain arithmetic below stays far from overflow except at the
    // saturated extremes, which are only reached by absurd inputs and then give a wrong date.
    let z = days.saturating_add(719_468);
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = u32::try_from(doy - (153 * mp + 2) / 5 + 1).unwrap_or(1);
    let m = u32::try_from(if mp < 10 { mp + 3 } else { mp - 9 }).unwrap_or(1);
    let y = yoe
        .saturating_add(era.saturating_mul(400))
        .saturating_add(i64::from(m <= 2));
    let h = u32::try_from(rem / 3600).unwrap_or(0);
    let mi = u32::try_from(rem % 3600 / 60).unwrap_or(0);
    (y, m, d, h, mi)
}

/// Seconds since 1970 of calendar fields read as UTC; used to derive the zone offset from the
/// OS conversion (`offset = civil_to_secs(local fields) - utc seconds`). Fields come from the
/// OS and are small, so plain arithmetic is safe.
pub fn civil_to_secs(y: i64, mo: u32, d: u32, h: u32, mi: u32, s: u32) -> i64 {
    let y = y.saturating_sub(i64::from(mo <= 2));
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = i64::from(if mo > 2 { mo - 3 } else { mo + 9 });
    let doy = (153 * mp + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era
        .saturating_mul(146_097)
        .saturating_add(doe)
        .saturating_sub(719_468);
    days.saturating_mul(SECS_PER_DAY)
        .saturating_add(i64::from(h) * 3600 + i64::from(mi) * 60 + i64::from(s))
}

/// `2026-12-01 07:49`.
pub fn format_minute(unix_ms: u64, offset_secs: i64) -> String {
    let (y, mo, d, h, mi) = civil(unix_ms, offset_secs);
    format!("{y:04}-{mo:02}-{d:02} {h:02}:{mi:02}")
}

/// When the process started: `00:31` when that was the same local day as `now_ms`, otherwise
/// with the date (`2026-11-29 00:31`): an old window left open for days is the case this shows.
pub fn format_started(started_ms: u64, now_ms: u64, offset_secs: i64) -> String {
    let full = format_minute(started_ms, offset_secs);
    let (a, b) = (civil(started_ms, offset_secs), civil(now_ms, offset_secs));
    if (a.0, a.1, a.2) == (b.0, b.1, b.2) {
        match full.split_once(' ') {
            Some((_, time)) => time.to_string(),
            None => full,
        }
    } else {
        full
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    const T: u64 = 1_796_111_340_000; // 2026-12-01 07:49:00 UTC

    #[test]
    fn formats_with_the_injected_offset() {
        assert_eq!(format_minute(T, 0), "2026-12-01 07:49");
        assert_eq!(format_minute(T, 7 * 3600), "2026-12-01 14:49");
        // crossing midnight both ways
        assert_eq!(format_minute(T, 17 * 3600), "2026-12-02 00:49");
        assert_eq!(format_minute(T, -8 * 3600), "2026-11-30 23:49");
        // half-hour zone
        assert_eq!(format_minute(T, 19_800), "2026-12-01 13:19");
    }

    #[test]
    fn calendar_edges() {
        assert_eq!(format_minute(0, 0), "1970-01-01 00:00");
        // 2024-02-29 12:00 UTC, a leap day
        assert_eq!(format_minute(1_709_208_000_000, 0), "2024-02-29 12:00");
        assert_eq!(format_minute(4_102_444_799_000, 0), "2099-12-31 23:59");
        // absurd inputs do not panic
        assert!(format_minute(u64::MAX, i64::MAX).len() > 8);
        assert!(format_minute(0, i64::MIN).len() > 8);
    }

    #[test]
    fn civil_to_secs_inverts_civil() {
        assert_eq!(civil_to_secs(2026, 12, 1, 7, 49, 0), 1_796_111_340);
        assert_eq!(civil_to_secs(1970, 1, 1, 0, 0, 0), 0);
        assert_eq!(civil_to_secs(2024, 2, 29, 12, 0, 0), 1_709_208_000);
    }

    #[test]
    fn started_shows_only_the_time_on_the_same_day() {
        let now = T + 3 * 3_600_000;
        assert_eq!(format_started(T, now, 0), "07:49");
        let two_days = T + 2 * 86_400_000;
        assert_eq!(format_started(T, two_days, 0), "2026-12-01 07:49");
        // same UTC day but different local day because of the offset
        assert_eq!(
            format_started(T - 3_600_000, T, 17 * 3600),
            "2026-12-01 23:49"
        );
        assert_eq!(format_started(T, T + 3_600_000, 17 * 3600), "00:49");
    }

    fn info(built: Option<SystemTime>) -> BuildInfo {
        BuildInfo {
            version: "0.2.0",
            git: "7f63581-dirty",
            built,
        }
    }

    #[test]
    fn built_text_and_line() {
        let b = info(Some(UNIX_EPOCH + Duration::from_millis(T)));
        assert_eq!(b.built_ms(), Some(T));
        let text = b.built_text(|_| Some(3600));
        assert_eq!(text.as_deref(), Some("2026-12-01 08:49"));
        assert_eq!(
            b.cli_line(text.as_deref()),
            "0.2.0 (7f63581-dirty, built 2026-12-01 08:49)"
        );
        // an unknown zone falls back to UTC
        assert_eq!(b.built_text(|_| None).as_deref(), Some("2026-12-01 07:49"));
    }

    #[test]
    fn unknown_build_time_is_said_so() {
        let b = info(None);
        assert_eq!(b.built_ms(), None);
        assert_eq!(b.built_text(|_| Some(0)), None);
        assert_eq!(
            b.cli_line(None),
            "0.2.0 (7f63581-dirty, built time unknown)"
        );
    }

    #[test]
    fn current_reads_the_test_executable() {
        let c = current();
        assert_eq!(c.version, env!("CARGO_PKG_VERSION"));
        assert!(!c.git.is_empty());
        let t = c.built_ms().expect("the test binary has a file time");
        assert!(t > 1_600_000_000_000);
        assert!(started_ms().is_some());
    }

    #[test]
    fn no_path_or_user_in_the_info() {
        let c = current();
        let line = c.cli_line(c.built_text(|_| Some(0)).as_deref());
        assert!(!line.contains('\\') && !line.contains('/'), "{line}");
    }

    #[test]
    fn leap_day_of_a_four_hundred_year_cycle() {
        // 2000-02-29 is the last day of a 146_097-day era, the one case its last term handles.
        assert_eq!(format_minute(951_825_600_000, 0), "2000-02-29 12:00");
        assert_eq!(format_minute(951_912_000_000, 0), "2000-03-01 12:00");
    }

    #[test]
    fn every_day_over_five_centuries_follows_the_calendar() {
        let leap = |y: i64| y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
        let (mut y, mut m, mut d) = (1970i64, 1u32, 1u32);
        for day in 0..500u64 * 366 {
            let ms = day * 86_400_000;
            assert_eq!(civil(ms, 0), (y, m, d, 0, 0), "day {day}");
            let len = match m {
                2 => 28 + u32::from(leap(y)),
                4 | 6 | 9 | 11 => 30,
                _ => 31,
            };
            d += 1;
            if d > len {
                (d, m) = (1, m + 1);
            }
            if m > 12 {
                (m, y) = (1, y + 1);
            }
        }
    }

    #[test]
    fn civil_to_secs_counts_the_seconds() {
        assert_eq!(civil_to_secs(1970, 1, 1, 0, 1, 30), 90);
        assert_eq!(civil_to_secs(2026, 12, 1, 7, 49, 59), 1_796_111_399);
    }

    #[test]
    fn started_is_a_fixed_time_in_the_past() {
        let first = started_ms().unwrap();
        assert!(first > 1_600_000_000_000, "{first}");
        assert!(first <= unix_ms(SystemTime::now()).unwrap());
        assert_eq!(started_ms(), Some(first));
    }

    /// Runs only in the child of `init_fixes_the_commit_and_the_start`: `init` is process-wide.
    #[test]
    fn child_init() {
        if std::env::var_os(crate::test_child::SCENARIO).is_none() {
            return;
        }
        let now = || unix_ms(SystemTime::now()).unwrap();
        assert_eq!(current().git, UNKNOWN_GIT);
        let before = now();
        init("abc1234");
        let after = now();
        init("ignored");
        assert_eq!(current().git, "abc1234");
        // The start was taken by `init`, not by this first question about it.
        let waiting = Instant::now();
        while now() <= after {
            assert!(waiting.elapsed().as_secs() < 5, "the clock does not move");
            std::thread::yield_now();
        }
        let started = started_ms().unwrap();
        assert!(before <= started && started <= after, "{started}");
    }

    #[test]
    fn init_fixes_the_commit_and_the_start() {
        crate::test_child::run("buildinfo::tests::child_init", "init", &[]);
    }
}
