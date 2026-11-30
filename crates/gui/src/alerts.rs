//! Watchdog alerts in the GUI: the banner under the top bar and the "Alerts" section of the
//! Findings pane. Alert titles and details come from `diskwatch_core::watch` in English only;
//! the surrounding UI text is translated. Suggestions are shown as text and never executed.

use crate::alert_history::{local_time, HistoryEntry};
use crate::findings::{disk_name, severity_color, severity_text};
use crate::i18n::{t, Lang, Text};
use crate::source::DiskInfo;
use diskwatch_core::report::{Finding, Severity};
use diskwatch_core::watch::Alert;
use eframe::egui::{self, Color32, RichText, Ui};

/// What a button in the banner or the pane asked for. Applied by the app after the frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AlertAction {
    /// Add or focus the Findings pane.
    ShowDetails,
    /// Hide the alert with this key for a while (`Watchdog::dismiss`).
    Dismiss(String),
    /// Never alert about this process image again (`Watchdog::ignore_process`).
    Ignore(String),
    /// Watch this process image again (`Watchdog::unignore_process`).
    Unignore(String),
}

/// Most severe first, then the one that has lasted longest, then by key (stable order).
pub fn sort_alerts(alerts: &mut [Alert]) {
    alerts.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then(a.first_seen_ms.cmp(&b.first_seen_ms))
            .then_with(|| a.key.cmp(&b.key))
    });
}

/// The alerts the user may see: none at all when the global "Alerts" switch is off.
pub fn visible_alerts(enabled: bool, alerts: &[Alert]) -> Vec<Alert> {
    if !enabled {
        return Vec::new();
    }
    let mut v = alerts.to_vec();
    sort_alerts(&mut v);
    v
}

/// Whether to ask the operating system for the user's attention: only for NEW alerts, only
/// when alerts are on and the user left "Flash the taskbar" on.
pub fn flash_wanted(enabled: bool, flash: bool, new_alerts: &[Alert]) -> bool {
    enabled && flash && !new_alerts.is_empty()
}

/// What one frame shows and does about alerts.
#[derive(Debug, Clone, PartialEq)]
pub struct AlertView {
    /// The alerts the user may see, most severe first (empty when the switch is off).
    pub visible: Vec<Alert>,
    /// Ask the operating system to flash the taskbar this frame.
    pub flash: bool,
}

/// The single place `App::update` decides what alert state to draw and whether to flash.
pub fn alert_view(enabled: bool, flash: bool, alerts: &[Alert], new_alerts: &[Alert]) -> AlertView {
    AlertView {
        visible: visible_alerts(enabled, alerts),
        flash: flash_wanted(enabled, flash, new_alerts),
    }
}

/// Carry out what the user pressed: `Dismiss` calls `dismiss(key)`, `Ignore` calls
/// `ignore(image)`, `Unignore` calls `unignore(image)`. Returns true when the Findings pane
/// should be shown.
pub fn apply_alert_actions(
    actions: Vec<AlertAction>,
    dismiss: &mut dyn FnMut(&str),
    ignore: &mut dyn FnMut(&str),
    unignore: &mut dyn FnMut(&str),
) -> bool {
    let mut details = false;
    for a in actions {
        match a {
            AlertAction::ShowDetails => details = true,
            AlertAction::Dismiss(key) => dismiss(&key),
            AlertAction::Ignore(image) => ignore(&image),
            AlertAction::Unignore(image) => unignore(&image),
        }
    }
    details
}

/// `svchost.exe (camsvc)` when the labeler knew the hosted services, else the image name.
pub fn who(a: &Alert) -> String {
    match a.label.as_deref().filter(|l| !l.is_empty()) {
        Some(l) => format!("{} ({l})", a.process),
        None => a.process.clone(),
    }
}

/// What the banner shows: the most severe alert and how many others are active.
#[derive(Debug, Clone, PartialEq)]
pub struct Banner {
    pub severity: Severity,
    pub key: String,
    pub process: String,
    pub title: String,
    /// One line: who and the first line of the detail.
    pub summary: String,
    /// Number of further active alerts.
    pub more: usize,
}

/// `None` when there is nothing to show.
pub fn banner_model(alerts: &[Alert]) -> Option<Banner> {
    let mut v = alerts.to_vec();
    sort_alerts(&mut v);
    let top = v.first()?;
    let first_line = top.detail.lines().next().unwrap_or("").trim();
    Some(Banner {
        severity: top.severity,
        key: top.key.clone(),
        process: top.process.clone(),
        title: top.title.clone(),
        summary: format!("{}: {first_line}", who(top)),
        more: v.len().saturating_sub(1),
    })
}

/// `+2 more` in the chosen language.
pub fn more_text(lang: Lang, n: usize) -> String {
    t(lang, Text::AlertMore).replace("{}", &n.to_string())
}

/// `for 7 min` (at least 1 minute) from the alert's first and last sighting.
pub fn duration_text(lang: Lang, a: &Alert) -> String {
    let mins = (a.last_seen_ms.saturating_sub(a.first_seen_ms) / 60_000).max(1);
    t(lang, Text::AlertDuration).replace("{}", &mins.to_string())
}

fn tag(ui: &mut Ui, lang: Lang, s: Severity) {
    ui.label(
        RichText::new(t(lang, severity_text(s)))
            .color(Color32::BLACK)
            .background_color(severity_color(s))
            .strong(),
    );
}

/// The banner. Returns what the user pressed.
pub fn banner_ui(ui: &mut Ui, lang: Lang, b: &Banner) -> Vec<AlertAction> {
    let mut out = Vec::new();
    egui::Frame::new()
        .fill(severity_color(b.severity).gamma_multiply(0.22))
        .inner_margin(egui::Margin::symmetric(8, 4))
        .show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                tag(ui, lang, b.severity);
                ui.label(RichText::new(&b.title).strong());
                ui.label(&b.summary);
                if b.more > 0 {
                    ui.weak(more_text(lang, b.more));
                }
                if ui.button(t(lang, Text::AlertDetails)).clicked() {
                    out.push(AlertAction::ShowDetails);
                }
                if ui.button(t(lang, Text::AlertDismiss)).clicked() {
                    out.push(AlertAction::Dismiss(b.key.clone()));
                }
                if ui
                    .button(t(lang, Text::AlertIgnore))
                    .on_hover_text(t(lang, Text::AlertIgnoreHint))
                    .clicked()
                {
                    out.push(AlertAction::Ignore(b.process.clone()));
                }
            });
        });
    out
}

/// One alert as plain text for the clipboard: everything the card shows, in reading order.
pub fn alert_text(lang: Lang, a: &Alert, disks: &[DiskInfo]) -> String {
    let mut s = format!(
        "[{}] {} ({})\n",
        t(lang, severity_text(a.severity)),
        a.title,
        duration_text(lang, a)
    );
    s.push_str(&format!(
        "  {}: {} (PID {})\n",
        t(lang, Text::ColProcess),
        who(a),
        a.pid
    ));
    s.push_str(&format!(
        "  {}: {}\n",
        t(lang, Text::ColDisk),
        disk_name(lang, Some(a.disk), disks)
    ));
    for line in a.detail.lines().filter(|l| !l.trim().is_empty()) {
        s.push_str(&format!("  {}\n", line.trim()));
    }
    if let Some(sug) = &a.suggestion {
        s.push_str(&format!(
            "  {}: {}\n",
            t(lang, Text::AlertTryShort),
            sug.trim()
        ));
    }
    s
}

/// Everything in the Findings pane as one text: the alerts, then the local findings. This is
/// what "Copy all" puts on the clipboard (nothing is written to disk or sent anywhere).
pub fn copy_all_text(
    lang: Lang,
    alerts: &[Alert],
    ended: &[&HistoryEntry],
    findings: &[Finding],
    disks: &[DiskInfo],
) -> String {
    let mut s = String::new();
    if !alerts.is_empty() {
        s.push_str(&format!(
            "== {} ({}) ==\n",
            t(lang, Text::AlertsSection),
            alerts.len()
        ));
        for a in alerts {
            s.push_str(&alert_text(lang, a, disks));
            s.push('\n');
        }
    }
    if !ended.is_empty() {
        s.push_str(&format!(
            "== {} ({}) ==\n",
            t(lang, Text::AlertsEarlier),
            ended.len()
        ));
        for e in ended {
            s.push_str(&history_text(lang, e, disks));
            s.push('\n');
        }
    }
    s.push_str(&format!(
        "== {} ({}) ==\n",
        t(lang, Text::PaneFindings),
        findings.len()
    ));
    if findings.is_empty() {
        s.push_str(t(lang, Text::NoFindings));
        s.push('\n');
    }
    for f in findings {
        s.push_str(&format!(
            "[{}] {} — {}\n",
            t(lang, severity_text(f.severity)),
            disk_name(lang, f.disk, disks),
            f.title
        ));
        for line in f.detail.lines().filter(|l| !l.trim().is_empty()) {
            s.push_str(&format!("  {}\n", line.trim()));
        }
        s.push('\n');
    }
    s.trim_end().to_string() + "\n"
}

/// A finished alert as text: the alert itself plus when it started and ended.
pub fn history_text(lang: Lang, e: &HistoryEntry, disks: &[DiskInfo]) -> String {
    let mut a = e.alert.clone();
    a.severity = e.peak;
    let mut s = alert_text(lang, &a, disks);
    s.push_str(&format!(
        "  {}: {}\n  {}: {}\n",
        t(lang, Text::AlertStarted),
        local_time(e.started_ms),
        t(lang, Text::AlertEnded),
        e.ended_ms.map(local_time).unwrap_or_default()
    ));
    s
}

/// "Earlier alerts": the finished ones, most recent first, folded by default to their header.
/// Returns true when "Clear history" was pressed.
pub fn history_section_ui(
    ui: &mut Ui,
    lang: Lang,
    ended: &[&HistoryEntry],
    disks: &[DiskInfo],
) -> bool {
    if ended.is_empty() {
        return false;
    }
    let mut clear = false;
    ui.horizontal(|ui| {
        ui.heading(t(lang, Text::AlertsEarlier));
        ui.label(RichText::new(ended.len().to_string()).weak().heading());
        if ui.small_button(t(lang, Text::ClearHistory)).clicked() {
            clear = true;
        }
    });
    ui.add_space(4.0);
    for (i, e) in ended.iter().enumerate() {
        ui.push_id(("earlier", i, &e.alert.key, e.started_ms), |ui| {
            card(ui, e.peak, |ui| {
                let id = ui.make_persistent_id("open");
                egui::collapsing_header::CollapsingState::load_with_default_open(
                    ui.ctx(),
                    id,
                    false,
                )
                .show_header(ui, |ui| {
                    tag(ui, lang, e.peak);
                    ui.label(RichText::new(&e.alert.title).strong());
                    ui.weak(format!(
                        "{} → {}",
                        local_time(e.started_ms),
                        e.ended_ms.map(local_time).unwrap_or_default()
                    ));
                })
                .body(|ui| {
                    let a = &e.alert;
                    field(
                        ui,
                        t(lang, Text::ColProcess),
                        RichText::new(format!("{}  ·  PID {}", who(a), a.pid)).strong(),
                    );
                    field(
                        ui,
                        t(lang, Text::ColDisk),
                        disk_name(lang, Some(a.disk), disks),
                    );
                    ui.add_space(4.0);
                    ui.add(egui::Label::new(RichText::new(&a.detail).size(14.0)).wrap());
                    ui.add_space(6.0);
                    if ui.button(t(lang, Text::AlertCopy)).clicked() {
                        ui.ctx().copy_text(history_text(lang, e, disks));
                    }
                });
            });
        });
    }
    ui.add_space(8.0);
    clear
}

/// "Ignored processes": each ignored image with a button that watches it again. Draws nothing
/// when the list is empty.
pub fn ignored_section_ui(ui: &mut Ui, lang: Lang, ignored: &[String], out: &mut Vec<AlertAction>) {
    if ignored.is_empty() {
        return;
    }
    ui.horizontal(|ui| {
        ui.heading(t(lang, Text::IgnoredSection));
        ui.label(RichText::new(ignored.len().to_string()).weak().heading());
    });
    ui.label(RichText::new(t(lang, Text::IgnoredHint)).weak());
    ui.add_space(4.0);
    for image in ignored {
        ui.push_id(("ignored", image), |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new(image).strong());
                if ui.small_button(t(lang, Text::Unignore)).clicked() {
                    out.push(AlertAction::Unignore(image.clone()));
                }
            });
        });
    }
    ui.add_space(8.0);
}

/// The frame every alert and finding is drawn in: a card with a severity-coloured edge.
pub fn card(ui: &mut Ui, sev: Severity, add: impl FnOnce(&mut Ui)) {
    let accent = severity_color(sev);
    egui::Frame::new()
        .fill(ui.visuals().faint_bg_color)
        .stroke(egui::Stroke::new(1.0_f32, accent.gamma_multiply(0.7)))
        .corner_radius(6)
        .inner_margin(egui::Margin::symmetric(12, 8))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add(ui);
        });
    ui.add_space(6.0);
}

/// A `label: value` row in a card body.
fn field(ui: &mut Ui, label: &str, value: impl Into<egui::WidgetText>) {
    ui.horizontal_wrapped(|ui| {
        ui.label(RichText::new(format!("{label}:")).weak());
        ui.label(value);
    });
}

/// The "Alerts" section of the Findings pane: one collapsible card per alert, no height limit
/// (the pane scrolls). Draws nothing when `alerts` is empty.
pub fn alerts_section_ui(
    ui: &mut Ui,
    lang: Lang,
    alerts: &[Alert],
    disks: &[DiskInfo],
    out: &mut Vec<AlertAction>,
) {
    if alerts.is_empty() {
        return;
    }
    ui.horizontal(|ui| {
        ui.heading(t(lang, Text::AlertsSection));
        ui.label(RichText::new(alerts.len().to_string()).weak().heading());
    });
    ui.add_space(4.0);
    for a in alerts {
        ui.push_id(("alert", &a.key), |ui| {
            card(ui, a.severity, |ui| {
                let id = ui.make_persistent_id("open");
                egui::collapsing_header::CollapsingState::load_with_default_open(
                    ui.ctx(),
                    id,
                    true,
                )
                .show_header(ui, |ui| {
                    tag(ui, lang, a.severity);
                    ui.label(RichText::new(&a.title).strong().size(15.0));
                    ui.weak(duration_text(lang, a));
                })
                .body(|ui| {
                    field(
                        ui,
                        t(lang, Text::ColProcess),
                        RichText::new(format!("{}  ·  PID {}", who(a), a.pid)).strong(),
                    );
                    field(
                        ui,
                        t(lang, Text::ColDisk),
                        disk_name(lang, Some(a.disk), disks),
                    );
                    ui.add_space(4.0);
                    ui.add(egui::Label::new(RichText::new(&a.detail).size(14.0)).wrap());
                    if let Some(s) = &a.suggestion {
                        ui.add_space(6.0);
                        ui.label(RichText::new(t(lang, Text::AlertTry)).weak().small());
                        egui::Frame::new()
                            .fill(ui.visuals().extreme_bg_color)
                            .corner_radius(4)
                            .inner_margin(egui::Margin::same(6))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.add(egui::Label::new(RichText::new(s).monospace()).wrap());
                            });
                    }
                    ui.add_space(6.0);
                    ui.horizontal_wrapped(|ui| {
                        if ui.button(t(lang, Text::AlertCopy)).clicked() {
                            ui.ctx().copy_text(alert_text(lang, a, disks));
                        }
                        if ui.button(t(lang, Text::AlertDismiss)).clicked() {
                            out.push(AlertAction::Dismiss(a.key.clone()));
                        }
                        if ui
                            .button(t(lang, Text::AlertIgnore))
                            .on_hover_text(t(lang, Text::AlertIgnoreHint))
                            .clicked()
                        {
                            out.push(AlertAction::Ignore(a.process.clone()));
                        }
                    });
                });
            });
        });
    }
    ui.add_space(8.0);
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) fn alert(key: &str, sev: Severity, first: u64, last: u64) -> Alert {
        Alert {
            key: key.to_string(),
            severity: sev,
            code: "sustained_io",
            disk: 0,
            process: "svchost.exe".to_string(),
            pid: 4360,
            label: Some("camsvc".to_string()),
            file: None,
            title: format!("title {key}"),
            detail: "reads 5 MiB/s\nsecond line".to_string(),
            suggestion: Some("sc stop camsvc".to_string()),
            first_seen_ms: first,
            last_seen_ms: last,
        }
    }

    #[test]
    fn ordering_is_severity_then_longest_then_key() {
        let mut v = vec![
            alert("w-new", Severity::Warning, 500, 900),
            alert("c", Severity::Critical, 900, 900),
            alert("w-old", Severity::Warning, 100, 900),
            alert("a-w-old", Severity::Warning, 100, 900),
            alert("i", Severity::Info, 0, 900),
        ];
        sort_alerts(&mut v);
        let keys: Vec<&str> = v.iter().map(|a| a.key.as_str()).collect();
        assert_eq!(keys, ["c", "a-w-old", "w-old", "w-new", "i"]);
    }

    #[test]
    fn banner_picks_the_most_severe_and_counts_the_rest() {
        let v = vec![
            alert("w", Severity::Warning, 0, 10),
            alert("c", Severity::Critical, 5, 10),
            alert("w2", Severity::Warning, 1, 10),
        ];
        let b = banner_model(&v).expect("banner");
        assert_eq!(b.severity, Severity::Critical);
        assert_eq!(b.key, "c");
        assert_eq!(b.title, "title c");
        assert_eq!(b.more, 2);
        assert_eq!(b.process, "svchost.exe");
        // one line: the first line of the detail, with the hosted service
        assert_eq!(b.summary, "svchost.exe (camsvc): reads 5 MiB/s");
        assert!(!b.summary.contains('\n'));
    }

    #[test]
    fn banner_of_a_single_alert_has_no_more_and_none_without_alerts() {
        let b = banner_model(&[alert("w", Severity::Warning, 0, 1)]).expect("banner");
        assert_eq!(b.more, 0);
        assert_eq!(banner_model(&[]), None);
    }

    #[test]
    fn who_falls_back_to_the_image_name() {
        let mut a = alert("k", Severity::Warning, 0, 0);
        assert_eq!(who(&a), "svchost.exe (camsvc)");
        a.label = None;
        assert_eq!(who(&a), "svchost.exe");
        a.label = Some(String::new());
        assert_eq!(who(&a), "svchost.exe");
    }

    #[test]
    fn more_and_duration_texts_follow_the_language() {
        assert_eq!(more_text(Lang::En, 3), "+3 more");
        assert_ne!(more_text(Lang::Zh, 3), more_text(Lang::En, 3));
        assert!(more_text(Lang::Ja, 3).contains('3'));
        let a = alert("k", Severity::Warning, 0, 7 * 60_000 + 5_000);
        assert_eq!(duration_text(Lang::En, &a), "for 7 min");
        assert!(duration_text(Lang::Vi, &a).contains('7'));
        // never "0 min", and a clock that went backwards does not underflow
        let young = alert("k", Severity::Warning, 1_000, 2_000);
        assert_eq!(duration_text(Lang::En, &young), "for 1 min");
        let odd = alert("k", Severity::Warning, 9_000, 1_000);
        assert_eq!(duration_text(Lang::En, &odd), "for 1 min");
    }

    #[test]
    fn severity_tags_and_colours() {
        assert_eq!(t(Lang::En, severity_text(Severity::Critical)), "Critical");
        assert_eq!(t(Lang::En, severity_text(Severity::Warning)), "Warning");
        let c = severity_color(Severity::Critical);
        let w = severity_color(Severity::Warning);
        assert!(c.r() > c.g() && c != w);
        assert!(w.g() > w.b());
    }

    #[test]
    fn alerts_off_hides_everything_and_never_flashes() {
        let v = vec![alert("c", Severity::Critical, 0, 1)];
        assert!(visible_alerts(false, &v).is_empty());
        assert_eq!(visible_alerts(true, &v).len(), 1);
        assert_eq!(banner_model(&visible_alerts(false, &v)), None);
        assert!(!flash_wanted(false, true, &v));
        assert!(!flash_wanted(true, false, &v));
        assert!(!flash_wanted(true, true, &[]));
        assert!(flash_wanted(true, true, &v));
    }

    #[test]
    fn visible_alerts_come_sorted() {
        let v = vec![
            alert("w", Severity::Warning, 0, 1),
            alert("c", Severity::Critical, 0, 1),
        ];
        assert_eq!(visible_alerts(true, &v)[0].key, "c");
    }

    #[test]
    fn every_alert_text_exists_in_every_language() {
        for lang in Lang::ALL {
            for k in [
                Text::AlertsSwitch,
                Text::FlashTaskbar,
                Text::AlertsSection,
                Text::AlertDetails,
                Text::AlertDismiss,
                Text::AlertIgnore,
                Text::AlertMore,
                Text::AlertDuration,
                Text::AlertTry,
                Text::AlertCopy,
            ] {
                assert!(!t(lang, k).is_empty());
            }
            assert!(t(lang, Text::AlertMore).contains("{}"));
            assert!(t(lang, Text::AlertDuration).contains("{}"));
        }
    }

    #[test]
    fn alert_text_has_every_field_in_reading_order() {
        let a = alert("k", Severity::Warning, 0, 3 * 60_000);
        let s = alert_text(Lang::En, &a, &[]);
        let want = [
            "[Warning] title k (for 3 min)",
            "  Process: svchost.exe (camsvc) (PID 4360)",
            "  Disk: Disk 0",
            "  reads 5 MiB/s",
            "  second line",
            "  Try: sc stop camsvc",
        ];
        assert_eq!(s.lines().collect::<Vec<_>>(), want, "{s}");
        // no suggestion, no "Try" line
        let mut b = a.clone();
        b.suggestion = None;
        assert!(!alert_text(Lang::En, &b, &[]).contains("Try:"));
        // translated labels
        assert!(alert_text(Lang::Vi, &a, &[]).contains("Có thể thử: sc stop camsvc"));
    }

    #[test]
    fn copy_all_lists_alerts_then_findings_with_counts() {
        let alerts = visible_alerts(true, &two_alerts());
        let f = Finding {
            severity: Severity::Info,
            disk: None,
            code: "lost_events",
            title: "Some events could not be used".into(),
            detail: "73287 events were lost".into(),
        };
        let s = copy_all_text(Lang::En, &alerts, &[], std::slice::from_ref(&f), &[]);
        let a = s.find("== Alerts (2) ==").expect("alerts header");
        let pa = s.find("proc-a.exe").expect("first alert");
        let pb = s.find("proc-b.exe").expect("second alert");
        let fh = s.find("== Findings (1) ==").expect("findings header");
        let fi = s
            .find("[Info] Machine — Some events could not be used")
            .expect("finding");
        assert!(a < pa && pa < pb && pb < fh && fh < fi, "{s}");
        assert!(s.contains("  73287 events were lost"));
        assert!(s.ends_with('\n') && !s.ends_with("\n\n"));
        // no alerts: no alert header; no findings: says so
        let only = copy_all_text(Lang::En, &[], &[], &[], &[]);
        assert!(!only.contains("Alerts"));
        assert!(only.contains("== Findings (0) ==") && only.contains("No anomalies detected"));
    }

    #[test]
    fn new_copy_texts_exist_in_every_language() {
        for lang in Lang::ALL {
            for k in [Text::CopyAll, Text::CopyAllHint, Text::AlertTryShort] {
                assert!(!t(lang, k).is_empty());
            }
        }
    }

    // ---- headless egui: real clicks on the real buttons ----

    use eframe::egui::{Event, PointerButton, Pos2, RawInput, Rect, Shape, Vec2};

    /// Text of every text shape with its centre, from one frame.
    fn texts(out: &egui::FullOutput) -> Vec<(String, Pos2)> {
        fn walk(s: &Shape, v: &mut Vec<(String, Pos2)>) {
            match s {
                Shape::Text(t) => {
                    v.push((t.galley.text().to_string(), t.pos + t.galley.size() * 0.5))
                }
                Shape::Vec(inner) => inner.iter().for_each(|x| walk(x, v)),
                _ => {}
            }
        }
        let mut v = Vec::new();
        out.shapes.iter().for_each(|c| walk(&c.shape, &mut v));
        v
    }

    /// Run `draw` for a layout frame, then move the pointer onto the `nth` text equal to
    /// `label`, press and release; return every action the frames reported.
    fn click_nth<F: FnMut(&egui::Context) -> Vec<AlertAction>>(
        label: &str,
        nth: usize,
        mut draw: F,
    ) -> Vec<AlertAction> {
        let ctx = egui::Context::default();
        let screen = Rect::from_min_size(Pos2::ZERO, Vec2::new(900.0, 700.0));
        let mut time = 0.0;
        let mut frame = |events: Vec<Event>, draw: &mut F| {
            time += 0.1;
            let input = RawInput {
                screen_rect: Some(screen),
                time: Some(time),
                events,
                ..Default::default()
            };
            let mut acts = Vec::new();
            let out = ctx.run(input, |c| acts = draw(c));
            (out, acts)
        };
        let (layout, _) = frame(vec![], &mut draw);
        let pos = texts(&layout)
            .into_iter()
            .filter(|(t, _)| t == label)
            .nth(nth)
            .unwrap_or_else(|| panic!("no text {label:?} #{nth}"))
            .1;
        let mut all = Vec::new();
        for ev in [
            vec![Event::PointerMoved(pos)],
            vec![Event::PointerButton {
                pos,
                button: PointerButton::Primary,
                pressed: true,
                modifiers: Default::default(),
            }],
            vec![Event::PointerButton {
                pos,
                button: PointerButton::Primary,
                pressed: false,
                modifiers: Default::default(),
            }],
            vec![],
        ] {
            all.extend(frame(ev, &mut draw).1);
        }
        all
    }

    fn two_alerts() -> Vec<Alert> {
        let mut a = alert("key-a", Severity::Critical, 0, 10);
        a.process = "proc-a.exe".to_string();
        let mut b = alert("key-b", Severity::Warning, 0, 10);
        b.process = "proc-b.exe".to_string();
        vec![a, b]
    }

    #[test]
    fn banner_buttons_return_the_right_actions_for_the_top_alert() {
        let b = banner_model(&two_alerts()).unwrap();
        let draw = |c: &egui::Context| {
            let mut out = Vec::new();
            egui::CentralPanel::default().show(c, |ui| out = banner_ui(ui, Lang::En, &b));
            out
        };
        assert_eq!(
            click_nth("Dismiss", 0, draw),
            [AlertAction::Dismiss("key-a".to_string())]
        );
        assert_eq!(
            click_nth("Ignore process", 0, draw),
            [AlertAction::Ignore("proc-a.exe".to_string())]
        );
        assert_eq!(click_nth("Details", 0, draw), [AlertAction::ShowDetails]);
    }

    #[test]
    fn section_buttons_belong_to_their_own_alert() {
        // sorted: key-a (critical) first, key-b second
        let alerts = visible_alerts(true, &two_alerts());
        let draw = |c: &egui::Context| {
            let mut out = Vec::new();
            egui::CentralPanel::default().show(c, |ui| {
                alerts_section_ui(ui, Lang::En, &alerts, &[], &mut out);
            });
            out
        };
        assert_eq!(
            click_nth("Dismiss", 1, draw),
            [AlertAction::Dismiss("key-b".to_string())]
        );
        assert_eq!(
            click_nth("Ignore process", 1, draw),
            [AlertAction::Ignore("proc-b.exe".to_string())]
        );
        assert_eq!(
            click_nth("Dismiss", 0, draw),
            [AlertAction::Dismiss("key-a".to_string())]
        );
        assert_eq!(
            click_nth("Ignore process", 0, draw),
            [AlertAction::Ignore("proc-a.exe".to_string())]
        );
    }

    #[test]
    fn banner_shows_the_severity_tag_and_the_more_counter_only_when_there_are_more() {
        let drawn = |alerts: &[Alert]| {
            let b = banner_model(alerts).unwrap();
            let ctx = egui::Context::default();
            let screen = Rect::from_min_size(Pos2::ZERO, Vec2::new(900.0, 700.0));
            let out = ctx.run(
                RawInput {
                    screen_rect: Some(screen),
                    ..Default::default()
                },
                |c| {
                    egui::CentralPanel::default().show(c, |ui| banner_ui(ui, Lang::En, &b));
                },
            );
            texts(&out)
                .into_iter()
                .map(|(t, _)| t)
                .collect::<Vec<String>>()
        };
        let one = drawn(&[alert("c", Severity::Critical, 0, 10)]);
        assert!(one.iter().any(|t| t == "Critical"), "{one:?}");
        assert!(!one.iter().any(|t| t.contains("more")), "{one:?}");
        let two = drawn(&two_alerts());
        assert!(two.iter().any(|t| t == "Critical"), "{two:?}");
        assert!(two.iter().any(|t| t == "+1 more"), "{two:?}");
        let three = drawn(&[
            alert("a", Severity::Critical, 0, 10),
            alert("b", Severity::Warning, 0, 10),
            alert("c", Severity::Warning, 1, 10),
        ]);
        assert!(three.iter().any(|t| t == "+2 more"), "{three:?}");
    }

    #[test]
    fn section_tags_each_alert_with_its_severity() {
        let alerts = visible_alerts(true, &two_alerts());
        let ctx = egui::Context::default();
        let mut out = None;
        for i in 0..4 {
            out = Some(ctx.run(
                RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(900.0, 700.0))),
                    time: Some(0.1 * f64::from(i + 1)),
                    ..Default::default()
                },
                |c| {
                    egui::CentralPanel::default().show(c, |ui| {
                        alerts_section_ui(ui, Lang::En, &alerts, &[], &mut Vec::new());
                    });
                },
            ));
        }
        let out = out.expect("frames ran");
        let all: Vec<String> = texts(&out).into_iter().map(|(t, _)| t).collect();
        assert!(all.iter().any(|t| t == "Critical"), "{all:?}");
        assert!(all.iter().any(|t| t == "Warning"), "{all:?}");
    }

    #[test]
    fn no_click_means_no_action() {
        let b = banner_model(&two_alerts()).unwrap();
        let ctx = egui::Context::default();
        let mut acts = Vec::new();
        let _ = ctx.run(RawInput::default(), |c| {
            egui::CentralPanel::default().show(c, |ui| acts = banner_ui(ui, Lang::En, &b));
        });
        assert!(acts.is_empty());
    }

    #[test]
    fn apply_routes_each_action_to_its_own_callback() {
        let (mut dis, mut ign) = (Vec::new(), Vec::new());
        let details = apply_alert_actions(
            vec![
                AlertAction::Dismiss("k1".into()),
                AlertAction::Ignore("p.exe".into()),
                AlertAction::Dismiss("k2".into()),
            ],
            &mut |k| dis.push(k.to_string()),
            &mut |i| ign.push(i.to_string()),
            &mut |_| {},
        );
        assert!(!details);
        assert_eq!(dis, ["k1", "k2"]);
        assert_eq!(ign, ["p.exe"]);
        let details = apply_alert_actions(
            vec![AlertAction::ShowDetails],
            &mut |_| {},
            &mut |_| {},
            &mut |_| {},
        );
        assert!(details);
        assert!(!apply_alert_actions(
            vec![],
            &mut |_| {},
            &mut |_| {},
            &mut |_| {}
        ));
        let mut un = Vec::new();
        apply_alert_actions(
            vec![AlertAction::Unignore("b.exe".into())],
            &mut |_| {},
            &mut |_| {},
            &mut |i| un.push(i.to_string()),
        );
        assert_eq!(un, ["b.exe"]);
    }

    #[test]
    fn alert_view_uses_the_active_list_for_the_view_and_the_new_list_for_the_flash() {
        let active = two_alerts();
        let new = vec![alert("fresh", Severity::Warning, 0, 1)];
        let v = alert_view(true, true, &active, &[]);
        assert_eq!(v.visible.len(), 2);
        assert_eq!(v.visible[0].key, "key-a", "sorted");
        assert!(!v.flash, "no new alert, no flash");
        assert!(alert_view(true, true, &[], &new).visible.is_empty());
        assert!(alert_view(true, true, &[], &new).flash);
        // switch off: nothing visible and no flash even with new alerts
        let off = alert_view(false, true, &active, &new);
        assert!(off.visible.is_empty() && !off.flash);
        // flash option off
        assert!(!alert_view(true, false, &active, &new).flash);
    }
}
