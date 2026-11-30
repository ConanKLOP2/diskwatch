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
    if let Some(dir) = path.parent() {
        if !dir.as_os_str().is_empty() {
            fs::create_dir_all(dir)?;
        }
    }
    let size = match fs::metadata(path) {
        Ok(m) => m.len(),
        Err(e) if e.kind() == io::ErrorKind::NotFound => 0,
        Err(e) => return Err(e),
    };
    let incoming = u64::try_from(line.len()).unwrap_or(u64::MAX);
    if size > 0 && size.saturating_add(incoming) > max_bytes {
        let mut old = path.to_path_buf().into_os_string();
        old.push(".1");
        let old = PathBuf::from(old);
        match fs::remove_file(&old) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        fs::rename(path, &old)?;
    }
    let mut f = OpenOptions::new().create(true).append(true).open(path)?;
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
}
