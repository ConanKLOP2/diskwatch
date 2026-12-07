//! Pure pieces of the alert experience (D51): what a button press just did (the undo strip),
//! what "Freeze display" froze, the copy variants with their header, and the redaction of an
//! alert list for a copy that is safe to paste. Presentation only: nothing here changes what
//! the watchdog finds or what is logged.

use crate::alert_history::{local_time, HistoryEntry};
use crate::alerts::{copy_all_text, fill, more_text, recovery_btn, who, AlertAction};
use crate::i18n::{t, Lang, Text};
use crate::source::DiskInfo;
use diskwatch_core::report::Finding;
use diskwatch_core::watch::Alert;
use diskwatch_ipc::{limit_alerts, BridgeLimits};
use eframe::egui::{self, RichText, Ui};

/// How long the undo strip stays after a Dismiss or Ignore.
pub const UNDO_MS: u64 = 8_000;
/// How long "Copied" stays next to the copy buttons.
pub const COPIED_MS: u64 = 2_500;

/// `1 h`, `90 min`, `15 min`: a snooze time in words (a whole number of hours as hours).
pub fn duration_words(lang: Lang, secs: u64) -> String {
    if secs >= 3600 && secs % 3600 == 0 {
        fill(t(lang, Text::DurHours), &[&(secs / 3600).to_string()])
    } else {
        let mins = secs.div_ceil(60).max(1);
        fill(t(lang, Text::DurMinutes), &[&mins.to_string()])
    }
}

/// What the user just did, so the strip can say it and undo it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UndoKind {
    /// These alerts were hidden for `secs`; `items` name what was hidden (a process, a file or a
    /// group of files), D61.
    Hidden {
        keys: Vec<String>,
        secs: u64,
        items: Vec<HiddenItem>,
    },
    /// This process image is ignored; `alerts` active alerts disappeared with it.
    Ignored { process: String, alerts: usize },
}

/// One thing the Hide button hid, named for the strip.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HiddenItem {
    /// `svchost.exe (camsvc)`, or the alert key when the alert is no longer in view.
    pub subject: String,
    /// More than one file of this process (a grouped card): how many; 0 or 1 otherwise.
    pub files: usize,
    /// The file name, for one re-read file.
    pub file: Option<String>,
}

impl HiddenItem {
    /// `svchost.exe: warp-svc.exe` / `svchost.exe (3 files)` / `backup.exe`.
    pub fn text(&self, lang: Lang) -> String {
        if self.files > 1 {
            format!(
                "{} ({})",
                self.subject,
                fill(t(lang, Text::AlFilesCount), &[&self.files.to_string()])
            )
        } else if let Some(f) = &self.file {
            format!("{}: {f}", self.subject)
        } else {
            self.subject.clone()
        }
    }
}

/// At most this many names are listed in the strip; the rest is "+N more".
const UNDO_NAMES: usize = 3;

/// What `keys` stand for among the alerts on screen: re-read files of one process are one item.
fn hidden_items(keys: &[String], active: &[Alert]) -> Vec<HiddenItem> {
    let mut items: Vec<HiddenItem> = Vec::new();
    let mut seen_groups: Vec<(&str, u32, u32)> = Vec::new();
    for k in keys {
        let Some(a) = active.iter().find(|a| &a.key == k) else {
            items.push(HiddenItem {
                subject: k.clone(),
                files: 0,
                file: None,
            });
            continue;
        };
        if a.code == "repeated_read" {
            let group = (a.process.as_str(), a.pid, a.disk);
            if seen_groups.contains(&group) {
                continue;
            }
            seen_groups.push(group);
            let n = keys
                .iter()
                .filter_map(|k| active.iter().find(|b| &b.key == k))
                .filter(|b| {
                    b.code == "repeated_read" && (b.process.as_str(), b.pid, b.disk) == group
                })
                .count();
            items.push(HiddenItem {
                subject: who(a),
                files: n,
                file: a
                    .file
                    .as_deref()
                    .and_then(|f| f.rsplit(['\\', '/']).next())
                    .map(str::to_string),
            });
        } else {
            items.push(HiddenItem {
                subject: who(a),
                files: 0,
                file: None,
            });
        }
    }
    items
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Undo {
    pub kind: UndoKind,
    /// The strip goes away at this time (Unix ms).
    pub until_ms: u64,
}

impl Undo {
    pub fn expired(&self, now_ms: u64) -> bool {
        now_ms >= self.until_ms
    }

    /// `Hidden for 1 h: 3 alert(s).` / `Ignoring svchost.exe: 2 active alert(s) hidden. ...`
    pub fn text(&self, lang: Lang) -> String {
        match &self.kind {
            UndoKind::Hidden { secs, items, .. } => {
                let names: Vec<String> = items
                    .iter()
                    .take(UNDO_NAMES)
                    .map(|i| i.text(lang))
                    .collect();
                let rest = items.len().saturating_sub(UNDO_NAMES);
                let mut list = names.join(", ");
                if rest > 0 {
                    list.push(' ');
                    list.push_str(&more_text(lang, rest));
                }
                fill(
                    t(lang, Text::UndoHidden),
                    &[&duration_words(lang, *secs), &list],
                )
            }
            UndoKind::Ignored { process, alerts } => {
                fill(t(lang, Text::UndoIgnored), &[process, &alerts.to_string()])
            }
        }
    }

    /// What pressing "Undo" asks the watchdog for.
    pub fn undo_actions(&self) -> Vec<AlertAction> {
        match &self.kind {
            UndoKind::Hidden { keys, .. } => {
                keys.iter().cloned().map(AlertAction::Undismiss).collect()
            }
            UndoKind::Ignored { process, .. } => vec![AlertAction::Unignore(process.clone())],
        }
    }
}

/// The strip for the actions of this frame: an ignore wins over dismissals (it is the bigger
/// step), otherwise every dismissed key together. `active` are the alerts that were on screen
/// (to count what an ignore hides). `None` when nothing was hidden.
pub fn undo_for(
    actions: &[AlertAction],
    active: &[Alert],
    snooze_secs: u64,
    now_ms: u64,
) -> Option<Undo> {
    let until_ms = now_ms.saturating_add(UNDO_MS);
    let ignored = actions.iter().rev().find_map(|a| match a {
        AlertAction::Ignore(p) => Some(p.clone()),
        _ => None,
    });
    if let Some(process) = ignored {
        let alerts = active
            .iter()
            .filter(|a| a.process.eq_ignore_ascii_case(&process))
            .count();
        return Some(Undo {
            kind: UndoKind::Ignored { process, alerts },
            until_ms,
        });
    }
    let mut keys: Vec<String> = Vec::new();
    for a in actions {
        if let AlertAction::Dismiss(k) = a {
            if !keys.contains(k) {
                keys.push(k.clone());
            }
        }
    }
    (!keys.is_empty()).then(|| Undo {
        kind: UndoKind::Hidden {
            items: hidden_items(&keys, active),
            keys,
            secs: snooze_secs,
        },
        until_ms,
    })
}

/// The strip itself; true when "Undo" was pressed.
pub fn undo_strip_ui(ui: &mut Ui, lang: Lang, u: &Undo) -> bool {
    let mut pressed = false;
    egui::Frame::new()
        .fill(ui.visuals().faint_bg_color)
        .inner_margin(egui::Margin::symmetric(8, 3))
        .show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new(u.text(lang)));
                let mut b = recovery_btn(ui, t(lang, Text::UndoButton));
                if matches!(u.kind, UndoKind::Ignored { .. }) {
                    b = b.on_hover_text(t(lang, Text::UndoIgnoredNote));
                }
                pressed = b.clicked();
            });
        });
    pressed
}

/// A frozen display: when it froze and how many new alerts arrived since.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Freeze {
    pub since_ms: u64,
    pub new_alerts: usize,
}

impl Freeze {
    pub fn new(since_ms: u64) -> Self {
        Self {
            since_ms,
            new_alerts: 0,
        }
    }

    pub fn note_new(&mut self, n: usize) {
        self.new_alerts = self.new_alerts.saturating_add(n);
    }

    /// `Frozen at 10:23:05 · 2 new alert(s) since`.
    pub fn text(&self, lang: Lang) -> String {
        fill(
            t(lang, Text::FrozenInfo),
            &[&clock(self.since_ms), &self.new_alerts.to_string()],
        )
    }
}

/// The time of day (`10:23:05`) of a Unix ms timestamp, local time.
pub fn clock(unix_ms: u64) -> String {
    let full = local_time(unix_ms);
    match full.get(11..) {
        Some(c) if full.len() == 19 => c.to_string(),
        _ => full,
    }
}

/// Whether "Copied" is still shown.
pub fn copied_visible(until_ms: Option<u64>, now_ms: u64) -> bool {
    until_ms.is_some_and(|u| now_ms < u)
}

/// What the header of a copy says about where it came from.
pub struct CopyHeader<'a> {
    /// The multi-line build text of the status bar (`buildline::build_line(..).full`).
    pub build_full: &'a str,
    /// The threshold profile line of the Findings pane.
    pub profile_line: &'a str,
    /// When the shown data was taken (Unix ms).
    pub captured_ms: u64,
    /// What "no anomalies" is based on (window, disks, completeness); empty to leave it out.
    pub findings_basis: &'a str,
}

fn header_text(lang: Lang, h: &CopyHeader, redacted: bool) -> String {
    let mut s = String::from("diskwatch\n");
    for line in h.build_full.lines().filter(|l| !l.trim().is_empty()) {
        s.push_str(line.trim());
        s.push('\n');
    }
    s.push_str(h.profile_line.trim());
    s.push('\n');
    s.push_str(&format!(
        "{}: {}\n",
        t(lang, Text::CopyCaptured),
        local_time(h.captured_ms)
    ));
    if !h.findings_basis.trim().is_empty() {
        s.push_str(h.findings_basis.trim());
        s.push('\n');
    }
    if redacted {
        s.push_str(t(lang, Text::CopyPathsRemoved));
        s.push('\n');
    }
    s.push('\n');
    s
}

/// "Copy all": the header, then every alert and finding in full.
pub fn copy_full(
    lang: Lang,
    h: &CopyHeader,
    alerts: &[Alert],
    ended: &[&HistoryEntry],
    findings: &[Finding],
    disks: &[DiskInfo],
) -> String {
    header_text(lang, h, false) + &copy_all_text(lang, alerts, ended, findings, disks)
}

/// The alerts under the default redaction of `diskwatch_ipc::limit_alerts` (the model of the
/// MCP bridge): no file paths, process names kept; the texts are rebuilt from the structured
/// fields because the free text embeds paths.
pub fn redacted_alerts(alerts: &[Alert]) -> Vec<Alert> {
    limit_alerts(alerts, BridgeLimits::default())
}

/// The finished alerts under the same redaction (each with its peak severity, times and reason).
pub fn redacted_history(ended: &[&HistoryEntry]) -> Vec<HistoryEntry> {
    let alerts: Vec<Alert> = ended
        .iter()
        .map(|e| {
            let mut a = e.alert.clone();
            a.severity = e.peak;
            a
        })
        .collect();
    limit_alerts(&alerts, BridgeLimits::default())
        .into_iter()
        .zip(ended)
        .map(|(alert, e)| HistoryEntry {
            alert,
            ..(*e).clone()
        })
        .collect()
}

/// "Copy without file paths": the same text with the alerts, the finished alerts and the
/// findings redacted. `redacted_findings` comes from `analyze_redacted_with` (no files kept).
pub fn copy_redacted(
    lang: Lang,
    h: &CopyHeader,
    alerts: &[Alert],
    ended: &[&HistoryEntry],
    redacted_findings: &[Finding],
    disks: &[DiskInfo],
) -> String {
    let alerts = redacted_alerts(alerts);
    let history = redacted_history(ended);
    let refs: Vec<&HistoryEntry> = history.iter().collect();
    header_text(lang, h, true) + &copy_all_text(lang, &alerts, &refs, redacted_findings, disks)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alert_history::EndReason;
    use diskwatch_core::report::Severity;

    fn alert(key: &str, process: &str) -> Alert {
        Alert {
            key: key.to_string(),
            severity: Severity::Warning,
            code: "repeated_read",
            disk: 1,
            process: process.to_string(),
            pid: 7,
            label: None,
            file: Some(r"C:\Users\bob\Secret Plans.docx".to_string()),
            title: r"p.exe keeps re-reading C:\Users\bob\Secret Plans.docx".to_string(),
            detail: r"read C:\Users\bob\Secret Plans.docx 256.0 MB in the last minute".to_string(),
            suggestion: Some(r"exclude C:\Users\bob in your scanner".to_string()),
            first_seen_ms: 0,
            last_seen_ms: 60_000,
            cache_served: None,
            params: None,
            top_files: Vec::new(),
            top_files_secs: 0,
        }
    }

    #[test]
    fn snooze_time_is_said_in_hours_or_minutes() {
        assert_eq!(duration_words(Lang::En, 3600), "1 h");
        assert_eq!(duration_words(Lang::En, 7200), "2 h");
        assert_eq!(duration_words(Lang::En, 5400), "90 min");
        assert_eq!(duration_words(Lang::En, 100), "2 min");
        assert_eq!(duration_words(Lang::En, 0), "1 min");
        assert_eq!(duration_words(Lang::Vi, 3600), "1 giờ");
        assert_eq!(duration_words(Lang::Zh, 600), "10 分钟");
    }

    #[test]
    fn undo_strip_expires_exactly_when_its_time_is_up() {
        let u = undo_for(&[AlertAction::Dismiss("a".into())], &[], 3600, 1_000).unwrap();
        assert_eq!(u.until_ms, 1_000 + UNDO_MS);
        assert!(!u.expired(1_000));
        assert!(!u.expired(1_000 + UNDO_MS - 1));
        assert!(u.expired(1_000 + UNDO_MS));
        // a clock at the end of time never panics
        let late = undo_for(&[AlertAction::Dismiss("a".into())], &[], 3600, u64::MAX).unwrap();
        assert_eq!(late.until_ms, u64::MAX);
    }

    #[test]
    fn dismissals_of_one_frame_form_one_strip_that_counts_them() {
        let acts = [
            AlertAction::Dismiss("a".into()),
            AlertAction::ShowDetails,
            AlertAction::Dismiss("b".into()),
            AlertAction::Dismiss("a".into()),
        ];
        let u = undo_for(&acts, &[], 3600, 0).unwrap();
        assert!(matches!(
            &u.kind,
            UndoKind::Hidden { keys, secs: 3600, .. } if keys == &["a", "b"]
        ));
        // alerts no longer in view are named by their key
        assert_eq!(u.text(Lang::En), "Hidden for 1 h: a, b.");
        assert_eq!(
            u.undo_actions(),
            [
                AlertAction::Undismiss("a".into()),
                AlertAction::Undismiss("b".into())
            ]
        );
        assert!(undo_for(&[AlertAction::ShowDetails], &[], 3600, 0).is_none());
        assert!(undo_for(&[], &[], 3600, 0).is_none());
    }

    #[test]
    fn the_strip_uses_the_real_snooze_time() {
        let u = undo_for(&[AlertAction::Dismiss("a".into())], &[], 900, 0).unwrap();
        assert!(u.text(Lang::En).contains("15 min"), "{}", u.text(Lang::En));
    }

    #[test]
    fn an_ignore_counts_the_active_alerts_of_that_process_and_undoes_to_unignore() {
        let active = [
            alert("1", "P.exe"),
            alert("2", "p.EXE"),
            alert("3", "q.exe"),
        ];
        let acts = [
            AlertAction::Dismiss("1".into()),
            AlertAction::Ignore("p.exe".into()),
        ];
        let u = undo_for(&acts, &active, 3600, 0).unwrap();
        assert_eq!(
            u.kind,
            UndoKind::Ignored {
                process: "p.exe".into(),
                alerts: 2
            }
        );
        assert!(u.text(Lang::En).starts_with("Ignoring p.exe: 2 active"));
        assert_eq!(u.undo_actions(), [AlertAction::Unignore("p.exe".into())]);
    }

    #[test]
    fn freeze_counts_new_alerts_and_names_the_time() {
        let mut f = Freeze::new(1_764_500_000_000);
        assert_eq!(f.new_alerts, 0);
        f.note_new(2);
        f.note_new(0);
        f.note_new(1);
        assert_eq!(f.new_alerts, 3);
        let text = f.text(Lang::En);
        assert!(text.starts_with("Frozen at "), "{text}");
        assert!(text.ends_with("· 3 new alert(s) since"), "{text}");
        // a time of day, not a date
        let c = clock(1_764_500_000_000);
        assert_eq!(c.len(), 8, "{c}");
        assert!(c.contains(':') && !c.contains('-'), "{c}");
        f.note_new(usize::MAX);
        assert_eq!(f.new_alerts, usize::MAX, "saturates");
    }

    #[test]
    fn copied_shows_only_until_its_time() {
        assert!(!copied_visible(None, 0));
        assert!(copied_visible(Some(100), 99));
        assert!(!copied_visible(Some(100), 100));
    }

    fn header() -> CopyHeader<'static> {
        CopyHeader {
            build_full: "Version: 0.2.0\nCommit: abc1234\n",
            profile_line: "Threshold profile: Standard",
            captured_ms: 1_764_500_000_000,
            findings_basis:
                "No anomalies detected, based on the last 5 seconds of data from 1 disk(s).",
        }
    }

    fn ended_entry() -> HistoryEntry {
        let a = alert("old", "p.exe");
        HistoryEntry {
            peak: Severity::Critical,
            alert: a,
            started_ms: 1_000,
            ended_ms: Some(2_000),
            reason: Some(EndReason::Dismissed),
            pending: None,
        }
    }

    #[test]
    fn both_copies_carry_build_profile_and_capture_time() {
        let alerts = [alert("k", "p.exe")];
        let e = ended_entry();
        for text in [
            copy_full(Lang::En, &header(), &alerts, &[&e], &[], &[]),
            copy_redacted(Lang::En, &header(), &alerts, &[&e], &[], &[]),
        ] {
            assert!(
                text.starts_with("diskwatch\nVersion: 0.2.0\nCommit: abc1234\n"),
                "{text}"
            );
            assert!(text.contains("Threshold profile: Standard"), "{text}");
            assert!(
                text.contains(&format!("Captured: {}", local_time(1_764_500_000_000))),
                "{text}"
            );
            assert!(
                text.contains("based on the last 5 seconds of data from 1 disk(s)"),
                "the copy states what the findings are based on: {text}"
            );
        }
    }

    #[test]
    fn the_full_copy_keeps_paths_the_redacted_copy_has_none() {
        let alerts = [alert("k", "p.exe")];
        let e = ended_entry();
        let full = copy_full(Lang::En, &header(), &alerts, &[&e], &[], &[]);
        assert!(full.contains("Secret Plans.docx"), "{full}");
        assert!(!full.contains("File paths removed"), "{full}");
        let safe = copy_redacted(Lang::En, &header(), &alerts, &[&e], &[], &[]);
        for leak in ["Secret Plans", "bob", r"C:\Users", ".docx"] {
            assert!(!safe.contains(leak), "{leak:?} leaked:\n{safe}");
        }
        assert!(safe.contains("File paths removed"), "{safe}");
        // what stays: the process, the disk, the severity, the reason of the ended alert
        assert!(safe.contains("p.exe"), "{safe}");
        assert!(safe.contains("Warning"), "{safe}");
        assert!(safe.contains("hidden"), "{safe}");
        // the sections are still there
        assert!(safe.contains("== Alerts (1) =="), "{safe}");
    }

    #[test]
    fn redacting_never_touches_the_input_and_keeps_counts() {
        let alerts = vec![alert("a", "p.exe"), alert("b", "q.exe")];
        let before = alerts.clone();
        let safe = redacted_alerts(&alerts);
        assert_eq!(alerts, before);
        assert_eq!(safe.len(), 2);
        assert!(safe
            .iter()
            .all(|a| a.file.is_none() && a.suggestion.is_none()));
        let e = ended_entry();
        let h = redacted_history(&[&e]);
        assert_eq!(h.len(), 1);
        assert_eq!(h[0].reason, Some(EndReason::Dismissed));
        assert_eq!((h[0].started_ms, h[0].ended_ms), (1_000, Some(2_000)));
        assert_eq!(h[0].peak, Severity::Critical);
        assert!(h[0].alert.file.is_none());
    }

    #[test]
    fn every_new_text_has_the_same_placeholders_in_every_language() {
        let keys = [
            (Text::AlertDismiss, 1),
            (Text::AlertDismissHint, 1),
            (Text::AlertIgnore, 1),
            (Text::AlertIgnoreHint, 1),
            (Text::AlertAffects, 1),
            (Text::DurMinutes, 1),
            (Text::DurHours, 1),
            (Text::UndoHidden, 2),
            (Text::UndoIgnored, 2),
            (Text::AlertsLogAt, 1),
            (Text::ShowOnDiskHint, 1),
            (Text::FrozenInfo, 2),
            (Text::CacheBadgeMostly, 0),
            (Text::CopyNoPaths, 0),
            (Text::Copied, 0),
        ];
        for lang in Lang::ALL {
            for (k, n) in keys {
                assert_eq!(t(lang, k).matches("{}").count(), n, "{lang:?} {k:?}");
            }
        }
    }

    fn named(key: &str, code: &'static str, process: &str, file: Option<&str>) -> Alert {
        let mut a = crate::alert_text::tests::sustained(None, None);
        a.key = key.into();
        a.code = code;
        a.process = process.into();
        a.label = None;
        a.file = file.map(str::to_string);
        a
    }

    #[test]
    fn the_hide_strip_names_the_process_the_file_or_the_group() {
        let active = [
            named("s1", "sustained_io", "backup.exe", None),
            named("r1", "repeated_read", "svchost.exe", Some(r"C:\x\one.dat")),
            named("r2", "repeated_read", "camsvc.exe", Some(r"C:\x\a.dat")),
            named("r3", "repeated_read", "camsvc.exe", Some(r"C:\x\b.dat")),
            named("r4", "repeated_read", "camsvc.exe", Some(r"C:\x\c.dat")),
        ];
        let one = |k: &str| [AlertAction::Dismiss(k.into())];
        let strip = |acts: &[AlertAction], lang| {
            undo_for(acts, &active, 3600, 0)
                .expect("a strip")
                .text(lang)
        };
        assert_eq!(strip(&one("s1"), Lang::En), "Hidden for 1 h: backup.exe.");
        assert_eq!(
            strip(&one("r1"), Lang::En),
            "Hidden for 1 h: svchost.exe: one.dat."
        );
        // the three files of one process are one named group
        let group: Vec<AlertAction> = ["r2", "r3", "r4"]
            .iter()
            .map(|k| AlertAction::Dismiss((*k).into()))
            .collect();
        assert_eq!(
            strip(&group, Lang::En),
            "Hidden for 1 h: camsvc.exe (3 files)."
        );
        // many things: the first three by name, the rest counted
        let many: Vec<AlertAction> = ["s1", "r1", "r2", "r3", "r4"]
            .iter()
            .map(|k| AlertAction::Dismiss((*k).into()))
            .collect();
        let s = strip(&many, Lang::En);
        assert!(
            s.contains("backup.exe") && s.contains("svchost.exe: one.dat"),
            "{s}"
        );
        assert!(
            s.contains("camsvc.exe (3 files)") && !s.contains("more"),
            "{s}"
        );
        for lang in Lang::ALL {
            let s = strip(&group, lang);
            assert!(
                s.contains("camsvc.exe") && s.contains('3') && !s.contains('{'),
                "{lang:?} {s}"
            );
        }
        // Undo still takes every key back
        let u = undo_for(&group, &active, 3600, 0).expect("a strip");
        assert_eq!(u.undo_actions().len(), 3);
    }

    #[test]
    fn a_long_hide_list_is_cut_to_three_names_and_a_count() {
        let active: Vec<Alert> = (0..5)
            .map(|i| named(&format!("k{i}"), "sustained_io", &format!("p{i}.exe"), None))
            .collect();
        let acts: Vec<AlertAction> = (0..5)
            .map(|i| AlertAction::Dismiss(format!("k{i}")))
            .collect();
        let s = undo_for(&acts, &active, 3600, 0)
            .expect("a strip")
            .text(Lang::En);
        assert_eq!(s, "Hidden for 1 h: p0.exe, p1.exe, p2.exe +2 more.");
    }
}
