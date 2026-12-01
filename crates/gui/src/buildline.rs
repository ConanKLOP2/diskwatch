//! The "which build is this" line of the status bar (D48): version, git commit, build time
//! (file time of the running executable) and when this process started. Pure: the build info,
//! the clock and the zone offset are passed in, so the tests need no time zone.

use crate::i18n::{t, Lang, Text};
use diskwatch_core::buildinfo::{format_minute, format_started, BuildInfo};

/// The short line and the multi-line text a click copies and the hover shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildLine {
    pub short: String,
    /// Only version and commit: what the status bar shows when there is no room for `short`.
    pub compact: String,
    pub full: String,
}

fn capitalize(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_uppercase().chain(c).collect(),
        None => String::new(),
    }
}

/// `v0.2.0 · 7f63581 · built 2026-12-01 07:49 · running since 00:31` in the chosen language.
/// `offset(ms)` is the local UTC offset in seconds at that instant (`None` = unknown, UTC is
/// used); `started_ms` is the process start.
pub fn build_line(
    lang: Lang,
    info: &BuildInfo,
    started_ms: Option<u64>,
    now_ms: u64,
    offset: impl Fn(u64) -> Option<i64>,
) -> BuildLine {
    let built = info
        .built_ms()
        .map(|ms| format_minute(ms, offset(ms).unwrap_or(0)));
    let started = started_ms.map(|ms| format_started(ms, now_ms, offset(ms).unwrap_or(0)));
    let mut parts = vec![format!("v{}", info.version), info.git.to_string()];
    parts.push(match &built {
        Some(b) => format!("{} {b}", t(lang, Text::BuildBuilt)),
        None => t(lang, Text::BuildUnknown).to_string(),
    });
    if let Some(s) = &started {
        parts.push(format!("{} {s}", t(lang, Text::BuildRunning)));
    }
    let mut lines = vec![
        format!(
            "{}: {}",
            capitalize(t(lang, Text::BuildVersion)),
            info.version
        ),
        format!("{}: {}", capitalize(t(lang, Text::BuildCommit)), info.git),
        match &built {
            Some(b) => format!("{}: {b}", capitalize(t(lang, Text::BuildBuilt))),
            None => capitalize(t(lang, Text::BuildUnknown)),
        },
    ];
    if let Some(s) = &started {
        lines.push(format!("{}: {s}", capitalize(t(lang, Text::BuildRunning))));
    }
    BuildLine {
        compact: parts[..2].join(" \u{b7} "),
        short: parts.join(" \u{b7} "),
        full: lines.join("\n"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, UNIX_EPOCH};

    const T: u64 = 1_796_111_340_000; // 2026-12-01 07:49:00 UTC

    fn info(git: &'static str, built: bool) -> BuildInfo {
        BuildInfo {
            version: "0.2.0",
            git,
            built: built.then(|| UNIX_EPOCH + Duration::from_millis(T)),
        }
    }

    #[test]
    fn english_line_with_a_fixed_time_and_offset() {
        let l = build_line(
            Lang::En,
            &info("7f63581", true),
            Some(T + 60_000),
            T + 3_600_000,
            |_| Some(7 * 3600),
        );
        assert_eq!(
            l.short,
            "v0.2.0 \u{b7} 7f63581 \u{b7} built 2026-12-01 14:49 \u{b7} running since 14:50"
        );
        assert_eq!(l.compact, "v0.2.0 \u{b7} 7f63581");
        assert_eq!(
            l.full,
            "Version: 0.2.0\nCommit: 7f63581\nBuilt: 2026-12-01 14:49\nRunning since: 14:50"
        );
    }

    #[test]
    fn dirty_flag_and_unknown_commit_are_shown_as_given() {
        let d = build_line(Lang::En, &info("7f63581-dirty", true), None, T, |_| None);
        assert!(d.short.contains("7f63581-dirty"), "{}", d.short);
        let u = build_line(Lang::En, &info("unknown", true), None, T, |_| None);
        assert!(u.short.contains("unknown"), "{}", u.short);
        // no start time: the "running since" part is left out, not faked
        assert!(!u.short.contains("running"), "{}", u.short);
        assert_eq!(u.full.lines().count(), 3);
    }

    #[test]
    fn unknown_build_time_is_said_in_every_language() {
        for lang in Lang::ALL {
            let l = build_line(lang, &info("abc1234", false), Some(T), T, |_| Some(0));
            assert!(l.short.contains(t(lang, Text::BuildUnknown)), "{lang:?}");
            assert!(!l.short.contains("2026-12-01 07:49 "), "{lang:?}");
            // only the start time carries a date-like time
            assert!(l.full.contains("07:49"), "{lang:?} {}", l.full);
        }
    }

    #[test]
    fn every_language_has_its_own_words_and_the_same_numbers() {
        let line = |lang| build_line(lang, &info("7f63581", true), Some(T), T, |_| Some(0));
        let en = line(Lang::En);
        for lang in [Lang::Vi, Lang::Zh, Lang::Ja] {
            let l = line(lang);
            assert_ne!(l.short, en.short, "{lang:?}");
            assert!(l.short.contains("2026-12-01 07:49"), "{lang:?}");
            assert!(l.short.contains(t(lang, Text::BuildBuilt)), "{lang:?}");
            assert!(l.short.contains(t(lang, Text::BuildRunning)), "{lang:?}");
        }
    }

    #[test]
    fn a_window_left_open_for_days_shows_the_date() {
        let l = build_line(
            Lang::En,
            &info("7f63581", true),
            Some(T),
            T + 3 * 86_400_000,
            |_| Some(0),
        );
        assert!(
            l.short.ends_with("running since 2026-12-01 07:49"),
            "{}",
            l.short
        );
    }
}
