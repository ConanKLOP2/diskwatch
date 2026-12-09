//! "Keep log" in the Findings pane (D79): findings are recomputed from the current window and
//! vanish with their cause, so while the switch is on every episode stays listed here and is
//! written to `findings.jsonl`. The list on screen keeps the full text; the file only gets the
//! REDACTED findings (no file names). Off by default; never writes in demo mode.

use crate::alert_history::local_time;
use crate::findings::{disk_name, severity_color, severity_text};
use crate::i18n::{t, Lang, Text};
use crate::source::DiskInfo;
use crate::theme::secondary;
use diskwatch_core::finding_log::{record, Change, FindingEntry, FindingHistory};
use diskwatch_core::report::Finding;
use eframe::egui::{self, Color32, RichText, Ui};
use std::path::PathBuf;

/// How often the findings are sampled while the switch is on.
const SAMPLE_MS: u64 = 1_000;

#[derive(Debug, Default)]
pub struct KeepLog {
    on: bool,
    shown: FindingHistory,
    /// The same episodes from redacted findings: the only thing that reaches the disk.
    filed: FindingHistory,
    path: Option<PathBuf>,
    sampled_ms: u64,
}

impl KeepLog {
    /// `path = None`: keep in memory only (demo mode, or no known log folder).
    pub fn new(path: Option<PathBuf>) -> Self {
        Self {
            path,
            on: false,
            shown: FindingHistory::default(),
            filed: FindingHistory::default(),
            sampled_ms: 0,
        }
    }

    /// Whether findings would be written to a file (test aid: the demo must have no path).
    #[cfg(test)]
    pub(crate) fn has_path(&self) -> bool {
        self.path.is_some()
    }

    pub fn is_on(&self) -> bool {
        self.on
    }

    /// Switching off ends the open episodes; the list stays until it is cleared.
    pub fn set(&mut self, on: bool) {
        if self.on && !on {
            self.close();
        }
        self.on = on;
        self.sampled_ms = 0;
    }

    /// Whether `sample` is due (so the caller only runs the rules when needed).
    pub fn due(&self, now_ms: u64) -> bool {
        self.on && now_ms.saturating_sub(self.sampled_ms) >= SAMPLE_MS
    }

    pub fn sample(&mut self, full: &[Finding], redacted: &[Finding], now_ms: u64) {
        if !self.on {
            return;
        }
        self.sampled_ms = now_ms;
        self.shown.update(full, now_ms);
        let changes = self.filed.update(redacted, now_ms);
        self.write(&changes);
    }

    pub fn entries(&self) -> &[FindingEntry] {
        self.shown.entries()
    }

    pub fn clear_ended(&mut self) {
        self.shown.clear_ended();
    }

    fn close(&mut self) {
        self.shown.close_all();
        let changes = self.filed.close_all();
        self.write(&changes);
    }

    fn write(&self, changes: &[Change]) {
        let Some(path) = &self.path else { return };
        if let Err(e) = record(path, changes) {
            diskwatch_core::error_log::log_error(
                "gui",
                &format!("cannot write the findings log: {e}"),
            );
        }
    }

    /// The kept list, newest first. Draws nothing while there is nothing to show.
    pub fn ui(&mut self, ui: &mut Ui, lang: Lang, disks: &[DiskInfo]) {
        if !self.on && self.entries().is_empty() {
            return;
        }
        ui.add_space(8.0);
        let mut clear = false;
        ui.horizontal_wrapped(|ui| {
            ui.heading(t(lang, Text::FindingsLog));
            ui.label(secondary(ui, self.entries().len().to_string()));
            clear = ui.small_button(t(lang, Text::ClearHistory)).clicked();
        });
        if let Some(p) = self.path.as_ref().filter(|_| self.on) {
            ui.add(egui::Label::new(secondary(ui, p.to_string_lossy().as_ref()).size(12.0)).wrap());
        }
        if self.entries().is_empty() {
            ui.label(secondary(ui, t(lang, Text::FindingsLogEmpty)));
        }
        for (i, e) in self.entries().iter().enumerate().rev() {
            ui.push_id(("kept", i), |ui| {
                crate::alerts::card(ui, e.peak, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            RichText::new(t(lang, severity_text(e.peak)))
                                .color(Color32::BLACK)
                                .background_color(severity_color(e.peak))
                                .strong(),
                        );
                        ui.label(
                            RichText::new(crate::finding_text::title(lang, &e.finding, disks))
                                .strong(),
                        );
                    });
                    let end = match e.ended_ms {
                        Some(t) => local_time(t),
                        None => t(lang, Text::FindingsLogOngoing).to_string(),
                    };
                    ui.label(secondary(
                        ui,
                        format!(
                            "{} – {end}  ·  {}",
                            local_time(e.started_ms),
                            disk_name(lang, e.finding.disk, disks)
                        ),
                    ));
                    ui.add(egui::Label::new(crate::finding_text::detail(lang, &e.finding)).wrap());
                });
            });
        }
        if clear {
            self.clear_ended();
        }
    }
}

impl Drop for KeepLog {
    /// Closing the window ends the open episodes in the file too.
    fn drop(&mut self) {
        self.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use diskwatch_core::report::Severity;

    fn finding(title: &str) -> Finding {
        Finding {
            severity: Severity::Warning,
            disk: Some(0),
            code: "x",
            title: title.into(),
            detail: String::new(),
            params: None,
        }
    }

    #[test]
    fn off_by_default_and_records_nothing() {
        let mut k = KeepLog::new(None);
        assert!(!k.is_on() && !k.due(10_000));
        k.sample(&[finding("a")], &[finding("a")], 10_000);
        assert!(k.entries().is_empty());
    }

    #[test]
    fn only_the_redacted_text_reaches_the_file() {
        let dir = std::env::temp_dir().join(format!("diskwatch-keep-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("findings.jsonl");
        {
            let mut k = KeepLog::new(Some(path.clone()));
            k.set(true);
            assert!(k.due(5_000));
            k.sample(
                &[finding("reads secret.docx")],
                &[finding("reads C:\\*.docx")],
                5_000,
            );
            assert!(!k.due(5_500));
            assert_eq!(k.entries()[0].finding.title, "reads secret.docx");
        } // dropped: the open episode is ended in the file
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!text.contains("secret"), "{text}");
        assert_eq!(text.lines().count(), 2);
        assert!(text.contains("\"event\":\"end\""));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn switching_off_keeps_the_list_but_ends_it() {
        let mut k = KeepLog::new(None);
        k.set(true);
        k.sample(&[finding("a")], &[], 5_000);
        k.set(false);
        assert_eq!(k.entries().len(), 1);
        assert_eq!(k.entries()[0].ended_ms, Some(5_000));
        k.clear_ended();
        assert!(k.entries().is_empty());
    }
}
