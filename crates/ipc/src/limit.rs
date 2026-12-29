//! Applying the user's ceiling to alerts. Reports go through `diskwatch_core::report::redact`;
//! alerts need their own pass because they embed names and paths in free text.

use crate::BridgeLimits;
use diskwatch_core::aggregate::{OTHER, UNKNOWN_FILE};
use diskwatch_core::report::{extension_path, PathDetail, Severity};
use diskwatch_core::watch::{Alert, AlertFile, AlertParams};
use std::collections::HashMap;

/// The files taken with an alert under the path ceiling, with their window: nothing at all
/// when file names are withheld. The fixed words for unnamed or folded bytes name no file.
fn limit_files(a: &Alert, paths: PathDetail) -> (Vec<AlertFile>, u64) {
    match paths {
        PathDetail::None => (Vec::new(), 0),
        PathDetail::Extension => {
            let files = a
                .top_files
                .iter()
                .map(|f| AlertFile {
                    path: if f.path == UNKNOWN_FILE || f.path == OTHER {
                        f.path.clone()
                    } else {
                        extension_path(&f.path)
                    },
                    ..f.clone()
                })
                .collect();
            (files, a.top_files_secs)
        }
        PathDetail::Full => (a.top_files.clone(), a.top_files_secs),
    }
}

fn duration_text(first_ms: u64, last_ms: u64) -> String {
    let secs = last_ms.saturating_sub(first_ms) / 1000;
    if secs < 60 {
        format!("{secs} seconds")
    } else if secs < 3600 {
        format!("{} minutes", secs / 60)
    } else {
        format!("{} hours", secs / 3600)
    }
}

fn severity_word(s: Severity) -> &'static str {
    match s {
        Severity::Info => "Info",
        Severity::Warning => "Warning",
        Severity::Critical => "Critical",
    }
}

/// The most process names that get a number of their own.
pub(crate) const MAX_NUMBERED: usize = 4096;

/// The `process-N` numbers standing in for hidden process names, by first appearance. A server
/// keeps one: the active and the cleared alerts are two requests, and a number has to mean the
/// same process in both.
#[derive(Default)]
pub(crate) struct ProcessNumbers(HashMap<String, usize>);

impl ProcessNumbers {
    pub(crate) fn label(&mut self, name: &str) -> String {
        // `<unknown>` and `<other>` are no process: there is nothing to hide or to number.
        if name == UNKNOWN_FILE || name == OTHER {
            return name.to_string();
        }
        if let Some(n) = self.0.get(name) {
            return format!("process-{n}");
        }
        if self.0.len() >= MAX_NUMBERED {
            return "process-other".to_string();
        }
        let n = self.0.len().saturating_add(1);
        self.0.insert(name.to_string(), n);
        format!("process-{n}")
    }
}

/// Apply the ceiling to an alert list: file paths and process names beyond `limits` are removed
/// or generalised. The free text (title, detail, suggestion) embeds names and paths and cannot be
/// scrubbed safely, so it is rebuilt from the structured fields.
pub fn limit_alerts(alerts: &[Alert], limits: BridgeLimits) -> Vec<Alert> {
    limit_alerts_numbered(alerts, limits, &mut ProcessNumbers::default())
}

/// `limit_alerts` with the numbers of hidden names shared with other lists.
pub(crate) fn limit_alerts_numbered(
    alerts: &[Alert],
    limits: BridgeLimits,
    numbers: &mut ProcessNumbers,
) -> Vec<Alert> {
    if limits.paths == PathDetail::Full && limits.process_names {
        return alerts.to_vec();
    }
    let mut out = Vec::with_capacity(alerts.len());
    for (index, a) in alerts.iter().enumerate() {
        let (process, label, pid, subject) = if limits.process_names {
            (a.process.clone(), a.label.clone(), a.pid, a.process.clone())
        } else {
            let alias = numbers.label(&a.process);
            (alias, None, 0, "A process".to_string())
        };
        let file = match (limits.paths, a.file.as_deref()) {
            (PathDetail::None, _) | (_, None) => None,
            (PathDetail::Extension, Some(f)) => Some(extension_path(f)),
            (PathDetail::Full, Some(f)) => Some(f.to_string()),
        };
        let disk = a.disk;
        let title = match a.code {
            "repeated_read" => {
                let what = match (limits.paths, file.as_deref()) {
                    (PathDetail::Extension, Some(p)) if p != "*" => format!("a file ({p})"),
                    _ => "a file".to_string(),
                };
                format!("{subject} keeps reading {what} on Disk {disk}")
            }
            "sustained_io" => format!("{subject} keeps using Disk {disk}"),
            _ => format!("{subject} is active on Disk {disk}"),
        };
        let duration = duration_text(a.first_seen_ms, a.last_seen_ms);
        let sev = severity_word(a.severity);
        let detail = match a.code {
            "repeated_read" => format!(
                "{sev} severity: the same file has been read repeatedly on Disk {disk} for about {duration}."
            ),
            "sustained_io" => format!(
                "{sev} severity: sustained disk activity on Disk {disk} for about {duration}."
            ),
            _ => format!("{sev} severity: unusual disk activity on Disk {disk} for about {duration}."),
        };
        let mut key = format!("{}:{}:{}", a.code, disk, process);
        if let Some(f) = &file {
            key.push(':');
            key.push_str(f);
        }
        key.push('#');
        key.push_str(&index.to_string());
        let (top_files, top_files_secs) = limit_files(a, limits.paths);
        out.push(Alert {
            key,
            severity: a.severity,
            code: a.code,
            disk,
            process,
            pid,
            label,
            file,
            title,
            detail,
            suggestion: None,
            first_seen_ms: a.first_seen_ms,
            last_seen_ms: a.last_seen_ms,
            // Numbers only: nothing in it names a process or a file.
            cache_served: a.cache_served,
            // D56 rule: the same hiding as the text above. Names, the file size and the advice
            // go; the numbers the redacted detail would not have shown stay as numbers only.
            params: a.params.as_ref().map(AlertParams::numbers_only),
            top_files,
            top_files_secs,
        });
    }
    out
}
