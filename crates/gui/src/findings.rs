//! The "Findings" pane: the local anomaly rules of `diskwatch_core::report::analyze`, shown as a
//! list. Local only; nothing is sent anywhere.

use crate::i18n::{disk_title, t, Lang, Text};
use crate::report_build::etw_available;
use crate::source::{DiskInfo, Snapshot};
use crate::states::fill;
use crate::theme::secondary;
use diskwatch_core::report::{Finding, Severity};
use eframe::egui::{self, Color32, RichText, Ui};

/// Tag colour: Critical red, Warning amber, Info grey.
pub fn severity_color(s: Severity) -> Color32 {
    match s {
        Severity::Critical => Color32::from_rgb(235, 80, 80),
        Severity::Warning => Color32::from_rgb(230, 160, 40),
        Severity::Info => Color32::from_gray(150),
    }
}

/// The severity colour for TEXT and dots on the panel background: the tag colour on a dark
/// theme, a darker shade of it on a light one (the tag colours are too pale there).
pub fn severity_text_color(ui: &Ui, s: Severity) -> Color32 {
    if ui.visuals().dark_mode {
        return severity_color(s);
    }
    match s {
        Severity::Critical => Color32::from_rgb(190, 30, 30),
        Severity::Warning => Color32::from_rgb(150, 85, 0),
        Severity::Info => Color32::from_gray(95),
    }
}

/// Tag text key.
pub fn severity_text(s: Severity) -> Text {
    match s {
        Severity::Critical => Text::SevCritical,
        Severity::Warning => Text::SevWarning,
        Severity::Info => Text::SevInfo,
    }
}

/// `Disk 1  D: E:`, or the machine-wide label when the finding names no disk.
pub fn disk_name(lang: Lang, disk: Option<u32>, disks: &[DiskInfo]) -> String {
    match disk {
        None => t(lang, Text::MachineWide).to_string(),
        Some(n) => {
            let label = disks
                .iter()
                .find(|d| d.disk == n)
                .map(|d| d.label.as_str())
                .unwrap_or("");
            disk_title(lang, n, label)
        }
    }
}

/// How far an empty findings list can be trusted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BasisKind {
    /// Data from at least one disk and nothing lost or missing.
    Clean,
    /// No disk is known yet: nothing was checked.
    NoData,
    /// Events were lost or unnamed, or there is no process and file data.
    Incomplete,
}

/// What "no anomalies" is based on; shown instead of a bare "all clear".
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Basis {
    pub kind: BasisKind,
    pub text: String,
}

/// The basis text: the window, the number of disks, and whether the data was complete. It only
/// reads as clean when there is data and nothing was lost, unnamed, unmapped or missing.
pub fn basis_text(
    lang: Lang,
    window_secs: u64,
    disks: usize,
    etw_ok: bool,
    lost_or_unnamed: u64,
) -> Basis {
    let (secs, n) = (window_secs.to_string(), disks.to_string());
    let (kind, key) = if disks == 0 {
        (BasisKind::NoData, Text::FindingsBasisNoData)
    } else if !etw_ok || lost_or_unnamed > 0 {
        (BasisKind::Incomplete, Text::FindingsBasisIncomplete)
    } else {
        (BasisKind::Clean, Text::FindingsBasisClean)
    };
    Basis {
        kind,
        text: fill(t(lang, key), &[&secs, &n]),
    }
}

/// The basis of the current snapshot.
pub fn basis_for(lang: Lang, window_secs: u64, snap: &Snapshot) -> Basis {
    let bad = snap
        .lost_events
        .saturating_add(snap.unnamed_events)
        .saturating_add(snap.unmapped_events);
    let mut basis = basis_text(
        lang,
        window_secs,
        snap.disks.len(),
        etw_available(&snap.etw),
        bad,
    );
    if let Some(d) = snap.name_diag.as_ref().filter(|_| snap.unnamed_events > 0) {
        basis.text.push('\n');
        basis.text.push_str(&crate::i18n::name_diag_line(lang, d));
        if !snap.unnamed_processes.is_empty() {
            basis.text.push('\n');
            basis.text.push_str(&crate::i18n::unnamed_processes_line(
                lang,
                &snap.unnamed_processes,
            ));
        }
    }
    basis
}

/// The list, in the order given (`analyze` already sorts: critical first). With no findings it
/// shows `basis`: green only when the result is clean, amber otherwise.
pub fn findings_ui(
    ui: &mut Ui,
    lang: Lang,
    findings: &[Finding],
    disks: &[DiskInfo],
    basis: &Basis,
) {
    if findings.is_empty() {
        ui.add_space(6.0);
        let color = match basis.kind {
            BasisKind::Clean => crate::theme::pal(ui).ok,
            BasisKind::NoData | BasisKind::Incomplete => crate::theme::pal(ui).warn,
        };
        ui.add(egui::Label::new(RichText::new(&basis.text).color(color)).wrap());
        return;
    }
    // No scroll area of its own: the pane scrolls, so the list is never cut to a fixed height.
    for (i, f) in findings.iter().enumerate() {
        ui.push_id(i, |ui| {
            crate::alerts::card(ui, f.severity, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new(t(lang, severity_text(f.severity)))
                            .color(Color32::BLACK)
                            .background_color(severity_color(f.severity))
                            .strong(),
                    );
                    let title = crate::finding_text::title(lang, f, disks);
                    ui.label(RichText::new(&title).strong().size(15.0));
                    // the title names the disk already; the label only stays for a finding
                    // whose title does not (machine-wide, or the core text of an old peer)
                    let named = f.disk.is_some_and(|n| {
                        // an old peer's title is the core English one in every language
                        [lang, Lang::En]
                            .iter()
                            .any(|l| title.contains(&format!("{} {n}", t(*l, Text::ColDisk))))
                    });
                    if !named {
                        ui.label(secondary(ui, disk_name(lang, f.disk, disks)));
                    }
                });
                ui.add_space(2.0);
                ui.add(
                    egui::Label::new(
                        RichText::new(crate::finding_text::detail(lang, f)).size(14.0),
                    )
                    .wrap(),
                );
            });
        });
    }
    // the unit of the numbers, once for the whole list (rate over the window, not a total)
    ui.add_space(4.0);
    ui.add(egui::Label::new(secondary(ui, t(lang, Text::FindingsUnitNote)).size(12.0)).wrap());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn disk(n: u32, label: &str) -> DiskInfo {
        DiskInfo {
            gap: None,
            volumes: Vec::new(),
            disk: n,
            label: label.to_string(),
            read_bps: 0.0,
            write_bps: 0.0,
            queue: 0.0,
            latency_ms: 0.0,
            active_percent: None,
            space: None,
            older: Vec::new(),
            history: Vec::new(),
        }
    }

    #[test]
    fn colours_are_distinct_per_severity() {
        let c = [Severity::Critical, Severity::Warning, Severity::Info].map(severity_color);
        assert!(
            c[0].r() > c[0].g() && c[0].r() > c[0].b(),
            "critical is red"
        );
        assert!(
            c[1].r() > c[1].b() && c[1].g() > c[1].b(),
            "warning is amber"
        );
        assert_eq!(c[2].r(), c[2].g()); // info is grey
        assert_eq!(c[2].g(), c[2].b());
        assert!(c[0] != c[1] && c[1] != c[2] && c[0] != c[2]);
    }

    #[test]
    fn severity_labels_map_to_their_texts() {
        assert_eq!(severity_text(Severity::Critical), Text::SevCritical);
        assert_eq!(severity_text(Severity::Warning), Text::SevWarning);
        assert_eq!(severity_text(Severity::Info), Text::SevInfo);
        assert_eq!(t(Lang::En, Text::SevCritical), "Critical");
    }

    /// Every text one headless frame of `findings_ui` draws.
    fn drawn(findings: &[Finding], disks: &[DiskInfo], basis: &Basis) -> Vec<String> {
        drawn_in(Lang::En, findings, disks, basis)
    }

    fn drawn_in(
        lang: Lang,
        findings: &[Finding],
        disks: &[DiskInfo],
        basis: &Basis,
    ) -> Vec<String> {
        use eframe::egui::{Pos2, RawInput, Rect, Shape, Vec2};
        fn walk(s: &Shape, v: &mut Vec<String>) {
            match s {
                Shape::Text(t) => v.push(t.galley.text().to_string()),
                Shape::Vec(inner) => inner.iter().for_each(|x| walk(x, v)),
                _ => {}
            }
        }
        let ctx = egui::Context::default();
        // A few frames: the first one of a fresh context may be a sizing pass that draws nothing.
        let mut out = None;
        for i in 0..4 {
            let input = RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(900.0, 700.0))),
                time: Some(0.1 * f64::from(i + 1)),
                ..Default::default()
            };
            out = Some(ctx.run(input, |c| {
                egui::CentralPanel::default()
                    .show(c, |ui| findings_ui(ui, lang, findings, disks, basis));
            }));
        }
        let out = out.expect("frames ran");
        let mut v = Vec::new();
        out.shapes.iter().for_each(|c| walk(&c.shape, &mut v));
        v
    }

    fn finding(sev: Severity, disk: Option<u32>, title: &str, detail: &str) -> Finding {
        Finding {
            severity: sev,
            disk,
            code: "test",
            title: title.to_string(),
            detail: detail.to_string(),
            params: None,
        }
    }

    #[test]
    fn the_disk_is_named_once_when_the_title_has_it_and_the_unit_line_follows_the_list() {
        use diskwatch_core::report::FindingParams;
        let disks = [disk(1, "D: E:")];
        let basis = basis_text(Lang::En, 30, 1, true, 0);
        let p = FindingParams::HighQueue {
            queue: 3.0,
            warn: 2.0,
            crit: 8.0,
        };
        let f = Finding {
            severity: Severity::Warning,
            disk: Some(1),
            code: p.code(),
            title: p.title("Disk 1 (D: E:)"),
            detail: p.detail(),
            params: Some(p),
        };
        let v = drawn(&[f], &disks, &basis);
        let named = v.iter().filter(|x| x.contains("Disk 1")).count();
        assert_eq!(named, 1, "the disk is named once: {v:?}");
        assert!(!v.iter().any(|x| x == "Disk 1  D: E:"), "{v:?}");
        assert!(
            v.iter().any(|x| x == t(Lang::En, Text::FindingsUnitNote)),
            "{v:?}"
        );
    }

    #[test]
    fn an_old_peer_finding_without_params_names_its_disk_once_in_vi() {
        let disks = [disk(1, "D:")];
        let basis = basis_text(Lang::Vi, 30, 1, true, 0);
        let f = finding(Severity::Warning, Some(1), "Disk 1 (D:) is busy", "Detail");
        let v = drawn_in(Lang::Vi, &[f], &disks, &basis);
        let named = v.iter().filter(|x| x.contains("Disk 1")).count();
        assert_eq!(named, 1, "{v:?}");
    }

    #[test]
    fn the_list_draws_every_finding_and_the_empty_state_says_so() {
        let disks = [disk(1, "D:")];
        let basis = basis_text(Lang::En, 30, 1, true, 0);
        let none = drawn(&[], &disks, &basis);
        assert!(none.contains(&basis.text));
        let list = [
            finding(Severity::Critical, Some(1), "Title one", "Detail one"),
            finding(Severity::Info, None, "Title two", "Detail two"),
        ];
        let v = drawn(&list, &disks, &basis);
        for want in [
            "Title one",
            "Detail one",
            "Title two",
            "Detail two",
            "Critical",
            "Info",
            "Disk 1  D:",
            "Machine",
        ] {
            assert!(v.iter().any(|x| x == want), "{want:?} missing in {v:?}");
        }
        assert!(!v.contains(&basis.text));
    }

    #[test]
    fn disk_names() {
        let disks = [disk(1, "D: E:"), disk(2, "")];
        assert_eq!(disk_name(Lang::En, Some(1), &disks), "Disk 1  D: E:");
        assert_eq!(disk_name(Lang::En, Some(2), &disks), "Disk 2");
        assert_eq!(disk_name(Lang::En, Some(9), &disks), "Disk 9");
        assert_eq!(disk_name(Lang::En, None, &disks), "Machine");
        assert_eq!(disk_name(Lang::Vi, None, &disks), "Toàn máy");
        assert_eq!(disk_name(Lang::Vi, Some(1), &disks), "Ổ đĩa 1  D: E:");
        assert_eq!(disk_name(Lang::Zh, Some(2), &disks), "磁盘 2");
        assert_eq!(disk_name(Lang::Ja, Some(1), &disks), "ディスク 1  D: E:");
    }

    #[test]
    fn basis_names_the_window_and_the_disks_when_the_data_is_complete() {
        let b = basis_text(Lang::En, 30, 3, true, 0);
        assert_eq!(b.kind, BasisKind::Clean);
        assert_eq!(
            b.text,
            "No anomalies detected, based on the last 30 seconds of data from 3 disk(s)."
        );
    }

    #[test]
    fn no_disks_means_no_data_never_a_clean_result() {
        let b = basis_text(Lang::En, 30, 0, true, 0);
        assert_eq!(b.kind, BasisKind::NoData);
        assert!(b.text.starts_with("No data yet"));
        assert!(!b.text.contains("No anomalies detected"));
    }

    #[test]
    fn lost_unnamed_or_missing_data_is_never_called_clean() {
        for (etw_ok, bad) in [(false, 0), (true, 1), (false, 5)] {
            let b = basis_text(Lang::En, 10, 2, etw_ok, bad);
            assert_eq!(b.kind, BasisKind::Incomplete, "etw_ok={etw_ok} bad={bad}");
            assert!(b.text.contains("not a clean result"), "{}", b.text);
            assert!(b.text.contains("10 seconds") && b.text.contains("2 disk"));
        }
    }

    #[test]
    fn basis_is_filled_in_every_language() {
        for lang in Lang::ALL {
            for (disks, etw_ok, bad) in [(2, true, 0), (0, true, 0), (2, false, 0)] {
                let b = basis_text(lang, 30, disks, etw_ok, bad);
                assert!(!b.text.contains("{}"), "{lang:?}: {}", b.text);
            }
            let clean = basis_text(lang, 30, 2, true, 0).text;
            assert!(clean.contains("30") && clean.contains('2'), "{clean}");
        }
    }
}
