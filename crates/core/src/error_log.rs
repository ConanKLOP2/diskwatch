//! Log of application problems (panics and failures of the collectors), kept apart from the
//! alert log: alerts say "the DISK is busy", this says "diskwatch itself broke". A GUI release
//! build has no console, so without this file such a failure would leave no trace.
//!
//! JSON Lines in `<log_dir>\errors.jsonl`, rotated like the alert log. Best effort: logging
//! never fails the caller. A message identical to the previous one (same level, component and
//! text) within `DEDUP_MS` is not written again (a collector that fails every second must not
//! fill the file). Messages are truncated and control characters are escaped. Callers must pass
//! only text that is already safe to show (never an API key); file names the OS puts in its own
//! error text are not filtered.

use crate::alert_log::{append_rotating, log_dir, push_json_str};
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

/// Size cap of the live file in bytes (one rotated generation is kept: about 1 MB in total).
pub const MAX_BYTES: u64 = 512 * 1024;
/// Longest message stored, in characters.
pub const MAX_MESSAGE_CHARS: usize = 1000;
/// A record identical to the previous one (level, component, message) within this many
/// milliseconds is not written again.
pub const DEDUP_MS: u64 = 60_000;

/// Where `errors.jsonl` lives by default.
pub fn default_path() -> Option<PathBuf> {
    Some(log_dir()?.join("errors.jsonl"))
}

/// One JSON line (with the trailing newline).
pub fn format_line(ts_ms: u64, level: &str, component: &str, message: &str) -> String {
    let message: String = message.chars().take(MAX_MESSAGE_CHARS).collect();
    let mut s = String::with_capacity(message.len() + 96);
    s.push_str("{\"ts_ms\":");
    s.push_str(&ts_ms.to_string());
    s.push_str(",\"level\":");
    push_json_str(&mut s, level);
    s.push_str(",\"component\":");
    push_json_str(&mut s, component);
    s.push_str(",\"version\":");
    push_json_str(&mut s, env!("CARGO_PKG_VERSION"));
    s.push_str(",\"message\":");
    push_json_str(&mut s, &message);
    s.push_str("}\n");
    s
}

type DedupKey = (String, String, String);

/// Writer with the de-duplication state. Cheap: nothing is opened until something is logged.
#[derive(Debug)]
pub struct ErrorLog {
    path: PathBuf,
    max_bytes: u64,
    last: Mutex<Option<(DedupKey, u64)>>,
}

impl ErrorLog {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            max_bytes: MAX_BYTES,
            last: Mutex::new(None),
        }
    }

    /// Override the size cap (at least 1 KB).
    pub fn with_max_bytes(mut self, max_bytes: u64) -> Self {
        self.max_bytes = max_bytes.max(1024);
        self
    }

    #[cfg(test)]
    fn path(&self) -> &std::path::Path {
        &self.path
    }

    /// Write one record with an injected clock. Returns whether a line was written.
    pub fn record_at(&self, now_ms: u64, level: &str, component: &str, message: &str) -> bool {
        let id: DedupKey = (
            level.to_string(),
            component.to_string(),
            message.to_string(),
        );
        // A poisoned lock (a panic while logging) is recovered: losing de-duplication is fine.
        let mut last = self.last.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((prev, at)) = last.as_ref() {
            if *prev == id && now_ms.saturating_sub(*at) < DEDUP_MS {
                return false;
            }
        }
        *last = Some((id, now_ms));
        drop(last);
        let line = format_line(now_ms, level, component, message);
        append_rotating(&self.path, self.max_bytes, &line).is_ok()
    }

    /// Write one record stamped with the current time.
    pub fn record(&self, level: &str, component: &str, message: &str) -> bool {
        self.record_at(now_ms(), level, component, message)
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

static GLOBAL: OnceLock<ErrorLog> = OnceLock::new();

/// Turn the process-wide error log on (call once at start-up; later calls are ignored) and
/// install a panic hook that records every panic before the previous hook runs. Does nothing
/// when `path` is `None` (no known folder) so the caller can pass `default_path()` directly.
pub fn init(path: Option<PathBuf>, component: &'static str) {
    let Some(path) = path else { return };
    if GLOBAL.set(ErrorLog::new(path)).is_err() {
        return;
    }
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let place = info
            .location()
            .map(|l| format!(" at {}:{}", l.file(), l.line()))
            .unwrap_or_default();
        let text = if let Some(s) = info.payload().downcast_ref::<&str>() {
            (*s).to_string()
        } else if let Some(s) = info.payload().downcast_ref::<String>() {
            s.clone()
        } else {
            "panic".to_string()
        };
        log("panic", component, &format!("{text}{place}"));
        previous(info);
    }));
}

/// Record an error in the process-wide log; a no-op until `init` ran.
pub fn log_error(component: &str, message: &str) {
    log("error", component, message);
}

fn log(level: &str, component: &str, message: &str) {
    if let Some(l) = GLOBAL.get() {
        l.record(level, component, message);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn temp_dir(name: &str) -> PathBuf {
        let d =
            std::env::temp_dir().join(format!("diskwatch-errlog-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn line_has_the_fields_and_is_single_line() {
        let l = format_line(7, "error", "gui", "boom \"x\"\nsecond\u{1b}[2J");
        assert_eq!(l.matches('\n').count(), 1, "{l:?}");
        assert!(!l.contains('\u{1b}'));
        assert!(l.starts_with("{\"ts_ms\":7,\"level\":\"error\",\"component\":\"gui\""));
        assert!(l.contains("\"version\":\""));
        assert!(l.contains("boom \\\"x\\\"\\nsecond\\u001b[2J"));
    }

    #[test]
    fn long_messages_are_cut_on_a_character_boundary() {
        let long = "é".repeat(MAX_MESSAGE_CHARS * 3);
        let l = format_line(0, "error", "c", &long);
        assert_eq!(l.matches('é').count(), MAX_MESSAGE_CHARS);
    }

    #[test]
    fn identical_messages_are_written_once_per_minute() {
        let dir = temp_dir("dedup");
        let log = ErrorLog::new(dir.join("errors.jsonl"));
        assert!(log.record_at(1_000, "error", "pdh", "counter gone"));
        assert!(!log.record_at(2_000, "error", "pdh", "counter gone"));
        assert!(log.record_at(3_000, "error", "pdh", "other"));
        assert!(
            log.record_at(4_000, "error", "pdh", "counter gone"),
            "differs from the last one"
        );
        assert!(!log.record_at(4_500, "error", "pdh", "counter gone"));
        assert!(log.record_at(4_000 + DEDUP_MS, "error", "pdh", "counter gone"));
        let text = fs::read_to_string(log.path()).unwrap();
        assert_eq!(text.lines().count(), 4);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn level_and_component_are_part_of_the_dedup_key() {
        let dir = temp_dir("dedupkey");
        let log = ErrorLog::new(dir.join("errors.jsonl"));
        assert!(log.record_at(1_000, "error", "pdh", "m"));
        assert!(log.record_at(1_001, "panic", "pdh", "m"), "other level");
        assert!(log.record_at(1_002, "panic", "gui", "m"), "other component");
        assert!(!log.record_at(1_003, "panic", "gui", "m"));
        // Separator characters inside a field must not make two keys collide.
        assert!(log.record_at(1_004, "a", "b\u{0}c", "m"));
        assert!(log.record_at(1_005, "a\u{0}b", "c", "m"));
        assert_eq!(fs::read_to_string(log.path()).unwrap().lines().count(), 5);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_file_is_capped() {
        let dir = temp_dir("cap");
        let log = ErrorLog::new(dir.join("errors.jsonl")).with_max_bytes(1024);
        for i in 0..100 {
            log.record_at(
                i,
                "error",
                "c",
                &format!("message number {i} {}", "x".repeat(80)),
            );
        }
        let live = fs::metadata(log.path()).unwrap().len();
        assert!(live <= 1024, "{live}");
        assert!(dir.join("errors.jsonl.1").exists());
        assert!(!dir.join("errors.jsonl.2").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_unwritable_path_does_not_panic() {
        let dir = temp_dir("bad");
        fs::create_dir_all(&dir).unwrap();
        // The log path is an existing DIRECTORY: opening it for append fails.
        let log = ErrorLog::new(dir.clone());
        assert!(!log.record_at(1, "error", "c", "x"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn log_error_before_init_is_a_no_op() {
        // `init` is never called in unit tests, so this must neither panic nor write.
        log_error("c", "x");
    }

    #[test]
    fn the_default_cap_is_half_a_mebibyte() {
        let dir = temp_dir("defcap");
        fs::create_dir_all(&dir).unwrap();
        let log = ErrorLog::new(dir.join("errors.jsonl"));
        let line = format_line(0, "error", "c", "m");
        fs::write(log.path(), "x".repeat(524_288 - line.len())).unwrap();
        assert!(log.record_at(0, "error", "c", "m"));
        assert!(!dir.join("errors.jsonl.1").exists(), "an exact fit stays");
        assert!(log.record_at(0, "error", "c", "n"));
        let old = fs::metadata(dir.join("errors.jsonl.1")).unwrap().len();
        assert_eq!(old, 524_288);
        let _ = fs::remove_dir_all(&dir);
    }

    fn unix_now_ms() -> u64 {
        crate::buildinfo::unix_ms(SystemTime::now()).unwrap()
    }

    /// The `ts_ms` of a line written by `format_line`.
    fn stamp(line: &str) -> u64 {
        let rest = line.strip_prefix("{\"ts_ms\":").unwrap();
        rest.split(',').next().unwrap().parse().unwrap()
    }

    #[test]
    fn record_stamps_the_current_time_and_says_whether_it_wrote() {
        let dir = temp_dir("now");
        let log = ErrorLog::new(dir.join("errors.jsonl"));
        let before = unix_now_ms();
        assert!(log.record("error", "c", "m"));
        let after = unix_now_ms();
        assert!(!log.record("error", "c", "m"), "a repeat is not written");
        let text = fs::read_to_string(log.path()).unwrap();
        assert_eq!(text.lines().count(), 1);
        let at = stamp(&text);
        assert!(before <= at && at <= after, "{before} {at} {after}");
        let _ = fs::remove_dir_all(&dir);
    }

    /// Runs only in a child of the tests below: `init` is process-wide.
    #[test]
    fn child_error_log() {
        let Ok(scenario) = std::env::var(crate::test_child::SCENARIO) else {
            return;
        };
        let dir = PathBuf::from(std::env::var_os("DISKWATCH_LOG_DIR").unwrap());
        if scenario == "default path" {
            assert_eq!(default_path(), Some(dir.join("errors.jsonl")));
            return;
        }
        init(None, "nowhere");
        init(default_path(), "probe");
        init(Some(dir.join("second.jsonl")), "ignored");
        log_error("collector", "it broke");
        assert!(std::panic::catch_unwind(|| panic!("static text")).is_err());
        let n = 7;
        assert!(std::panic::catch_unwind(|| panic!("formatted {n}")).is_err());
        assert!(std::panic::catch_unwind(|| std::panic::panic_any(5u8)).is_err());
        let text = fs::read_to_string(dir.join("errors.jsonl")).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 4, "{text}");
        assert!(
            lines[0].contains("\"level\":\"error\",\"component\":\"collector\""),
            "{text}"
        );
        assert!(lines[0].ends_with("\"message\":\"it broke\"}"), "{text}");
        for (line, what) in lines[1..]
            .iter()
            .zip(["static text", "formatted 7", "panic"])
        {
            assert!(
                line.contains("\"level\":\"panic\",\"component\":\"probe\""),
                "{line}"
            );
            assert!(
                line.contains(&format!("\"message\":\"{what} at ")),
                "{line}"
            );
            assert!(line.contains("error_log.rs:"), "{line}");
        }
        assert!(!dir.join("second.jsonl").exists());
    }

    fn run_child(scenario: &str) {
        let dir = temp_dir(&format!("child-{}", scenario.replace(' ', "-")));
        crate::test_child::run(
            "error_log::tests::child_error_log",
            scenario,
            &[("DISKWATCH_LOG_DIR", dir.to_str().unwrap())],
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_default_file_is_in_the_log_folder() {
        run_child("default path");
    }

    #[test]
    fn after_init_errors_and_panics_are_written() {
        run_child("init");
    }
}
