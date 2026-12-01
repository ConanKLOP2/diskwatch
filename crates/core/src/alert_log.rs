//! Append-only log of watchdog alerts, so a problem that appeared while nobody was looking is
//! still on record afterwards. One JSON object per line (JSON Lines), size-capped with one
//! rotated generation. The records are privacy-reduced by default: file names are left out
//! (`repeated_read` keeps only the process, disk and timing) unless the caller opts in.

use crate::watch::Alert;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

/// Default size cap of the live file in bytes; when it would be exceeded the file is rotated.
pub const DEFAULT_MAX_BYTES: u64 = 1024 * 1024;

/// Writes alerts to a JSON Lines file. Nothing is kept in memory besides the settings.
#[derive(Debug, Clone)]
pub struct AlertLog {
    path: PathBuf,
    max_bytes: u64,
    include_files: bool,
}

impl AlertLog {
    /// `include_files`: also record file paths and the texts that mention them.
    pub fn new(path: PathBuf, include_files: bool) -> Self {
        Self {
            path,
            max_bytes: DEFAULT_MAX_BYTES,
            include_files,
        }
    }

    /// Override the size cap (at least 1 KiB).
    pub fn with_max_bytes(mut self, max_bytes: u64) -> Self {
        self.max_bytes = max_bytes.max(1024);
        self
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The previous generation: `alerts.jsonl` -> `alerts.jsonl.1`.
    pub fn rotated_path(&self) -> PathBuf {
        let mut name = self.path.clone().into_os_string();
        name.push(".1");
        PathBuf::from(name)
    }

    /// Append one line per alert. Creates the parent folder when missing.
    pub fn record(&self, alerts: &[Alert]) -> io::Result<()> {
        if alerts.is_empty() {
            return Ok(());
        }
        for a in alerts {
            let line = format_line(a, self.include_files);
            append_rotating(&self.path, self.max_bytes, &line)?;
        }
        Ok(())
    }
}

/// Append `line` to `path`, creating the folder, and first rotate the file to `<path>.1`
/// (replacing the previous generation) when the line would push it over `max_bytes`.
/// Shared by the alert log and the error log.
pub fn append_rotating(path: &Path, max_bytes: u64, line: &str) -> io::Result<()> {
    append_rotating_with(path, max_bytes, line, &rotate_files)
}

/// Move the live file to `<path>.1`, replacing the previous generation.
fn rotate_files(path: &Path, old: &Path) -> io::Result<()> {
    match fs::remove_file(old) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    fs::rename(path, old)
}

/// A live file that cannot be rotated (for example a sharing violation on Windows) may grow to
/// this many times `max_bytes` before it is truncated, so an alert is never dropped for it.
const HARD_CAP_FACTOR: u64 = 4;

/// Size of the live file (0 when missing). A symlink, reparse point, directory or other
/// non-regular file is an error: the log must never be written through it.
fn live_size(path: &Path) -> io::Result<u64> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_file() => Ok(m.len()),
        Ok(_) => Err(io::Error::other("log path is not a regular file")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(0),
        Err(e) => Err(e),
    }
}

fn append_rotating_with(
    path: &Path,
    max_bytes: u64,
    line: &str,
    rotate: &dyn Fn(&Path, &Path) -> io::Result<()>,
) -> io::Result<()> {
    if let Some(dir) = path.parent() {
        if !dir.as_os_str().is_empty() {
            fs::create_dir_all(dir)?;
        }
    }
    // Never follow a symlink / reparse point and never write through a non-regular file.
    let size = live_size(path)?;
    let incoming = u64::try_from(line.len()).unwrap_or(u64::MAX);
    let hard = max_bytes.saturating_mul(HARD_CAP_FACTOR);
    let mut truncate = false;
    if size > 0 && size.saturating_add(incoming) > max_bytes {
        let mut old = path.to_path_buf().into_os_string();
        old.push(".1");
        let old = PathBuf::from(old);
        if rotate(path, &old).is_err() {
            // Rotation failed: keep appending to the live file up to a hard cap, then start
            // it over, rather than failing every later write and losing alerts. Look at the
            // file again first: another process may have rotated or truncated it just now.
            let now_size = live_size(path)?;
            truncate = now_size.saturating_add(incoming) > hard;
        }
    }
    let mut opts = OpenOptions::new();
    opts.create(true);
    if truncate {
        opts.write(true).truncate(true);
    } else {
        opts.append(true);
    }
    let mut f = opts.open(path)?;
    // The path could have been swapped for a link after the check: the opened handle must be
    // a regular file too (truncate has already happened for that rare race, but nothing is
    // written through it).
    if !f.metadata()?.is_file() {
        return Err(io::Error::other("log path is not a regular file"));
    }
    f.write_all(line.as_bytes())
}

/// Folder of the logs: `%LOCALAPPDATA%\diskwatch` (per user, not roaming), or the folder in
/// `DISKWATCH_LOG_DIR` when set (tests use it so they never touch the real machine). `None`
/// when neither is available: then nothing is logged rather than guessing a location.
pub fn log_dir() -> Option<PathBuf> {
    if let Some(d) = std::env::var_os("DISKWATCH_LOG_DIR").filter(|d| !d.is_empty()) {
        return Some(PathBuf::from(d));
    }
    let base = std::env::var_os("LOCALAPPDATA").filter(|b| !b.is_empty())?;
    Some(PathBuf::from(base).join("diskwatch"))
}

/// `<log_dir>\alerts.jsonl`.
pub fn default_path() -> Option<PathBuf> {
    Some(log_dir()?.join("alerts.jsonl"))
}

/// One JSON line (with the trailing newline) for an alert.
pub fn format_line(a: &Alert, include_files: bool) -> String {
    let mut s = String::with_capacity(256);
    s.push_str("{\"ts_ms\":");
    s.push_str(&a.first_seen_ms.to_string());
    s.push_str(",\"severity\":");
    push_json_str(&mut s, &format!("{:?}", a.severity).to_lowercase());
    s.push_str(",\"code\":");
    push_json_str(&mut s, a.code);
    s.push_str(",\"disk\":");
    s.push_str(&a.disk.to_string());
    s.push_str(",\"process\":");
    push_json_str(&mut s, &a.process);
    s.push_str(",\"pid\":");
    s.push_str(&a.pid.to_string());
    if let Some(l) = &a.label {
        s.push_str(",\"label\":");
        push_json_str(&mut s, l);
    }
    // Only a `repeated_read` text names a file; `sustained_io` texts are safe to keep.
    if include_files || a.file.is_none() {
        s.push_str(",\"title\":");
        push_json_str(&mut s, &a.title);
        s.push_str(",\"detail\":");
        push_json_str(&mut s, &a.detail);
    }
    if include_files {
        if let Some(f) = &a.file {
            s.push_str(",\"file\":");
            push_json_str(&mut s, f);
        }
    }
    // Extra information only (D49): numbers and a fixed word, nothing that names a file.
    if let Some(c) = &a.cache_served {
        s.push_str(",\"cache\":");
        push_json_str(&mut s, c.class.as_str());
        s.push_str(",\"file_read_bytes\":");
        s.push_str(&c.file_read_bytes.to_string());
        s.push_str(",\"disk_read_bytes\":");
        s.push_str(&c.disk_read_bytes.to_string());
    }
    s.push_str("}\n");
    s
}

pub fn push_json_str(out: &mut String, text: &str) {
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if u32::from(c) < 0x20 || c == '\u{7f}' => {
                out.push_str(&format!("\\u{:04x}", u32::from(c)));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::Severity;

    fn alert(code: &'static str, file: Option<&str>) -> Alert {
        Alert {
            key: format!("{code}:0:a.exe"),
            severity: Severity::Warning,
            code,
            disk: 0,
            process: "a.exe".into(),
            pid: 42,
            label: Some("camsvc".into()),
            file: file.map(String::from),
            title: "a.exe keeps re-reading secret.docx".into(),
            detail: "a.exe read C:\\Users\\me\\secret.docx 300 MiB".into(),
            suggestion: None,
            first_seen_ms: 1_700_000_000_000,
            last_seen_ms: 1_700_000_000_000,
            cache_served: None,
            params: None,
        }
    }

    fn temp_dir(name: &str) -> PathBuf {
        let d =
            std::env::temp_dir().join(format!("diskwatch-alertlog-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn default_line_never_names_a_file() {
        let line = format_line(
            &alert("repeated_read", Some("C:\\Users\\me\\secret.docx")),
            false,
        );
        assert!(!line.contains("secret"), "{line}");
        assert!(!line.contains("Users"), "{line}");
        assert!(line.contains("\"process\":\"a.exe\""));
        assert!(line.contains("\"code\":\"repeated_read\""));
        assert!(line.contains("\"severity\":\"warning\""));
        assert!(line.ends_with("}\n"));
    }

    #[test]
    fn opt_in_line_has_the_file() {
        let line = format_line(
            &alert("repeated_read", Some("C:\\Users\\me\\secret.docx")),
            true,
        );
        assert!(line.contains("secret.docx"));
        assert!(line.contains("\"file\":\"C:\\\\Users\\\\me\\\\secret.docx\""));
    }

    #[test]
    fn sustained_line_keeps_its_text() {
        let line = format_line(&alert("sustained_io", None), false);
        assert!(line.contains("\"title\""));
        assert!(line.contains("\"detail\""));
    }

    #[test]
    fn control_characters_are_escaped_and_the_line_is_single() {
        let mut a = alert("sustained_io", None);
        a.process = "evil\"\n\u{1b}[2J.exe".into();
        let line = format_line(&a, false);
        assert_eq!(line.matches('\n').count(), 1, "{line:?}");
        assert!(!line.contains('\u{1b}'));
        assert!(line.contains("evil\\\"\\n\\u001b[2J.exe"));
    }

    #[test]
    fn record_appends_and_creates_the_folder() {
        let dir = temp_dir("append");
        let log = AlertLog::new(dir.join("sub").join("alerts.jsonl"), false);
        log.record(&[alert("sustained_io", None)]).unwrap();
        log.record(&[
            alert("sustained_io", None),
            alert("repeated_read", Some("C:\\f")),
        ])
        .unwrap();
        let text = fs::read_to_string(log.path()).unwrap();
        assert_eq!(text.lines().count(), 3);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cache_flag_is_an_extra_field_with_numbers_only() {
        use crate::cache::{CacheClass, CacheEvidence};
        let mut a = alert("repeated_read", Some(r"C:\Users\me\secret.docx"));
        let plain = format_line(&a, false);
        assert!(!plain.contains("cache"), "{plain}");
        a.cache_served = Some(CacheEvidence {
            class: CacheClass::MostlyCache,
            file_read_bytes: 1000,
            disk_read_bytes: 7,
        });
        let line = format_line(&a, false);
        assert!(
            line.starts_with(plain.trim_end().trim_end_matches('}')),
            "{line}"
        );
        assert!(line.ends_with(
            ",\"cache\":\"mostly_cache\",\"file_read_bytes\":1000,\"disk_read_bytes\":7}\n"
        ));
        assert!(!line.contains("secret"));
    }

    #[test]
    fn no_alerts_writes_nothing() {
        let dir = temp_dir("empty");
        let log = AlertLog::new(dir.join("alerts.jsonl"), false);
        log.record(&[]).unwrap();
        assert!(!dir.exists());
    }

    #[test]
    fn rotation_caps_the_size_and_keeps_one_generation() {
        let dir = temp_dir("rotate");
        let log = AlertLog::new(dir.join("alerts.jsonl"), false).with_max_bytes(1024);
        let one = format_line(&alert("sustained_io", None), false).len() as u64;
        let n = 1024 / one + 3;
        for _ in 0..n * 3 {
            log.record(&[alert("sustained_io", None)]).unwrap();
        }
        let live = fs::metadata(log.path()).unwrap().len();
        let old = fs::metadata(log.rotated_path()).unwrap().len();
        assert!(live <= 1024 && old <= 1024, "{live} {old}");
        assert!(live > 0 && old > 0);
        assert!(!dir.join("alerts.jsonl.2").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    fn full_alert() -> Alert {
        let mut a = alert("repeated_read", Some("C:\\f.txt"));
        a.title = "T".into();
        a.detail = "D".into();
        a
    }

    #[test]
    fn format_line_exact_output_without_files() {
        // repeated_read names a file: title/detail/file are all left out.
        let line = format_line(&full_alert(), false);
        assert_eq!(
            line,
            "{\"ts_ms\":1700000000000,\"severity\":\"warning\",\"code\":\"repeated_read\",\"disk\":0,\"process\":\"a.exe\",\"pid\":42,\"label\":\"camsvc\"}\n"
        );
    }

    #[test]
    fn format_line_exact_output_with_files() {
        let line = format_line(&full_alert(), true);
        assert_eq!(
            line,
            "{\"ts_ms\":1700000000000,\"severity\":\"warning\",\"code\":\"repeated_read\",\"disk\":0,\"process\":\"a.exe\",\"pid\":42,\"label\":\"camsvc\",\"title\":\"T\",\"detail\":\"D\",\"file\":\"C:\\\\f.txt\"}\n"
        );
    }

    #[test]
    fn format_line_exact_output_without_file_or_label_and_other_fields() {
        let mut a = alert("sustained_io", None);
        a.label = None;
        a.severity = Severity::Critical;
        a.disk = 3;
        a.pid = 7;
        a.first_seen_ms = 5;
        a.title = "T".into();
        a.detail = "D".into();
        assert_eq!(
            format_line(&a, false),
            "{\"ts_ms\":5,\"severity\":\"critical\",\"code\":\"sustained_io\",\"disk\":3,\"process\":\"a.exe\",\"pid\":7,\"title\":\"T\",\"detail\":\"D\"}\n"
        );
    }

    #[test]
    fn push_json_str_escapes_each_character_class() {
        let cases: [(&str, &str); 9] = [
            ("\"", "\"\\\"\""),
            ("\\", "\"\\\\\""),
            ("\n", "\"\\n\""),
            ("\r", "\"\\r\""),
            ("\t", "\"\\t\""),
            ("\u{1}", "\"\\u0001\""),
            ("\u{1f}", "\"\\u001f\""),
            ("\u{7f}", "\"\\u007f\""),
            ("é ", "\"é \""),
        ];
        for (input, want) in cases {
            let mut out = String::new();
            push_json_str(&mut out, input);
            assert_eq!(out, want, "input {input:?}");
        }
    }

    fn failing_rotate(_: &Path, _: &Path) -> io::Result<()> {
        Err(io::Error::new(io::ErrorKind::PermissionDenied, "locked"))
    }

    #[test]
    fn failed_rotation_keeps_appending_up_to_the_hard_cap_then_truncates() {
        let dir = temp_dir("rotfail");
        let path = dir.join("alerts.jsonl");
        let line = "x".repeat(99) + "\n"; // 100 bytes
        for _ in 0..60 {
            append_rotating_with(&path, 1024, &line, &failing_rotate).unwrap();
        }
        // Past max_bytes (1024) the alerts are still written, never dropped...
        let len = fs::metadata(&path).unwrap().len();
        assert!(len > 1024, "{len}");
        // ...but the file never passes the hard cap.
        assert!(len <= 1024 * HARD_CAP_FACTOR, "{len}");
        // The newest line is always on record.
        assert!(fs::read_to_string(&path).unwrap().ends_with(&line));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn failed_rotation_below_the_cap_loses_nothing() {
        let dir = temp_dir("rotfail2");
        let path = dir.join("alerts.jsonl");
        for i in 0..15 {
            let line = format!("{i:0>99}\n");
            append_rotating_with(&path, 1024, &line, &failing_rotate).unwrap();
        }
        assert_eq!(fs::read_to_string(&path).unwrap().lines().count(), 15);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn truncation_uses_the_size_seen_right_before_it() {
        let dir = temp_dir("restat");
        let path = dir.join("alerts.jsonl");
        fs::create_dir_all(&dir).unwrap();
        fs::write(&path, "y".repeat(5000)).unwrap(); // above the hard cap of 4096
                                                     // Another process truncates the file while our rotation fails.
        let p2 = path.clone();
        let shrink = move |_: &Path, _: &Path| -> io::Result<()> {
            fs::write(
                &p2, "keep
",
            )?;
            Err(io::Error::new(io::ErrorKind::PermissionDenied, "locked"))
        };
        let line = "z".repeat(99)
            + "
";
        append_rotating_with(&path, 1024, &line, &shrink).unwrap();
        let text = fs::read_to_string(&path).unwrap();
        assert_eq!(
            text,
            format!(
                "keep
{line}"
            ),
            "must not truncate on a stale size"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_symlinked_log_is_refused_and_its_target_untouched() {
        let dir = temp_dir("symlink");
        fs::create_dir_all(&dir).unwrap();
        let target = dir.join("target.txt");
        fs::write(&target, "x".repeat(5000)).unwrap();
        let link = dir.join("alerts.jsonl");
        #[cfg(windows)]
        let made = std::os::windows::fs::symlink_file(&target, &link).is_ok();
        #[cfg(unix)]
        let made = std::os::unix::fs::symlink(&target, &link).is_ok();
        if !made {
            // Creating symlinks needs a privilege on Windows: nothing to check here.
            let _ = fs::remove_dir_all(&dir);
            return;
        }
        let line = "z".repeat(99)
            + "
";
        assert!(append_rotating_with(&link, 1024, &line, &failing_rotate).is_err());
        assert!(append_rotating(&link, 1024, &line).is_err());
        assert_eq!(fs::read_to_string(&target).unwrap(), "x".repeat(5000));
        let _ = fs::remove_dir_all(&dir);
    }
}
