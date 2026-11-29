//! The "Findings" pane: the local anomaly rules of `diskwatch_core::report::analyze`, shown as a
//! list. Local only; nothing is sent anywhere.

use crate::i18n::{t, Lang, Text};
use crate::source::DiskInfo;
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
            format!("Disk {n}  {label}").trim_end().to_string()
        }
    }
}

/// The list, in the order given (`analyze` already sorts: critical first).
pub fn findings_ui(ui: &mut Ui, lang: Lang, findings: &[Finding], disks: &[DiskInfo]) {
    if findings.is_empty() {
        ui.add_space(6.0);
        ui.colored_label(Color32::from_rgb(60, 200, 90), t(lang, Text::NoFindings));
        return;
    }
    egui::ScrollArea::vertical()
        .auto_shrink([false, false])
        .show(ui, |ui| {
            for (i, f) in findings.iter().enumerate() {
                ui.push_id(i, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            RichText::new(t(lang, severity_text(f.severity)))
                                .color(Color32::BLACK)
                                .background_color(severity_color(f.severity))
                                .strong(),
                        );
                        ui.label(RichText::new(disk_name(lang, f.disk, disks)).weak());
                        ui.label(RichText::new(&f.title).strong());
                    });
                    ui.add(egui::Label::new(&f.detail).wrap());
                });
                ui.separator();
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn disk(n: u32, label: &str) -> DiskInfo {
        DiskInfo {
            disk: n,
            label: label.to_string(),
            read_bps: 0.0,
            write_bps: 0.0,
            queue: 0.0,
            latency_ms: 0.0,
            active_percent: None,
            space: None,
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

    #[test]
    fn disk_names() {
        let disks = [disk(1, "D: E:"), disk(2, "")];
        assert_eq!(disk_name(Lang::En, Some(1), &disks), "Disk 1  D: E:");
        assert_eq!(disk_name(Lang::En, Some(2), &disks), "Disk 2");
        assert_eq!(disk_name(Lang::En, Some(9), &disks), "Disk 9");
        assert_eq!(disk_name(Lang::En, None, &disks), "Machine");
        assert_eq!(disk_name(Lang::Vi, None, &disks), "Toàn máy");
    }
}
