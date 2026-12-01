//! The threshold profile in the window: which profile is in force (the user's choice resolved
//! against the detected disk types), the small selector of the top bar and its texts. Chosen at
//! start-up (`--profile`, default Auto), never remembered, nothing written to disk.

use crate::i18n::{disk_title, t, Lang, Text};
use crate::states::fill;
use diskwatch_core::profile::{Profile, ProfileChoice};
use diskwatch_core::report::Thresholds;
use eframe::egui::{self, Ui};

const MIB: f64 = 1024.0 * 1024.0;

/// Width of the closed selector: wide enough for `Auto (Standard)`, narrow for the crowded bar.
const SELECTOR_WIDTH: f32 = 150.0;

/// The choice, the detection result and the profile the watchdog was last given.
pub struct ProfileState {
    pub choice: ProfileChoice,
    /// Demo disks are fake: nothing is detected, every disk is unknown.
    demo: bool,
    /// Detection result per disk number in `detected_for` (same order).
    detected: Vec<Option<bool>>,
    /// The sorted disk numbers detection last ran for (`None` before the first run).
    detected_for: Option<Vec<u32>>,
    /// What the watchdog runs with now. It starts as `Standard`: the default `WatchConfig`.
    applied: Profile,
}

impl ProfileState {
    pub fn new(choice: ProfileChoice, demo: bool) -> Self {
        Self {
            choice,
            demo,
            detected: Vec::new(),
            detected_for: None,
            applied: Profile::Standard,
        }
    }

    /// Detect the disk types when the set of disk numbers is new (first call, or a disk came or
    /// went). `detect` is only called then, never once per frame, and never in demo mode.
    /// Returns true when the detection result was refreshed.
    pub fn refresh(&mut self, disks: &[u32], detect: &dyn Fn(&[u32]) -> Vec<Option<bool>>) -> bool {
        let mut key = disks.to_vec();
        key.sort_unstable();
        key.dedup();
        if self.detected_for.as_ref() == Some(&key) {
            return false;
        }
        let mut found = if self.demo { Vec::new() } else { detect(&key) };
        // A short answer means "unknown" for the rest, never a shifted mapping.
        found.resize(key.len(), None);
        self.detected = found;
        self.detected_for = Some(key);
        true
    }

    /// What detection found, for the explanation: nothing is claimed that was not detected.
    pub fn detection(&self) -> Detection {
        Detection {
            demo: self.demo,
            disks: self.detected_for.as_ref().map_or_else(Vec::new, |d| {
                d.iter()
                    .copied()
                    .zip(self.detected.iter().copied())
                    .collect()
            }),
        }
    }

    /// The profile in force.
    pub fn resolved(&self) -> Profile {
        self.choice.resolve(&self.detected)
    }

    pub fn thresholds(&self) -> Thresholds {
        self.resolved().thresholds()
    }

    /// `Some(profile)` once when the profile in force differs from what the watchdog was last
    /// given (the caller then applies it); `None` while nothing changed.
    pub fn take_change(&mut self) -> Option<Profile> {
        let now = self.resolved();
        if now == self.applied {
            None
        } else {
            self.applied = now;
            Some(now)
        }
    }
}

/// The result of the disk-type detection: per disk number, `Some(true)` NVMe, `Some(false)`
/// something else, `None` unknown or detection failed. Empty before the first run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Detection {
    pub demo: bool,
    pub disks: Vec<(u32, Option<bool>)>,
}

/// Why the profile is what it is, and what changing it does. The detected disks are listed as
/// found; unknown ones are called unknown, and Auto's verdict says so instead of guessing.
pub fn explanation(lang: Lang, c: ProfileChoice, det: &Detection) -> String {
    let mut s = t(lang, Text::ProfileTipAuto).to_string();
    s.push_str("\n\n");
    let verdict = if det.demo {
        s.push_str(t(lang, Text::ProfDetDemo));
        None
    } else if det.disks.is_empty() {
        s.push_str(t(lang, Text::ProfDetNone));
        None
    } else {
        let list: Vec<String> = det
            .disks
            .iter()
            .map(|(n, d)| {
                let kind = match d {
                    Some(true) => Text::ProfDiskNvme,
                    Some(false) => Text::ProfDiskOther,
                    None => Text::ProfDiskUnknown,
                };
                format!("{}: {}", disk_title(lang, *n, ""), t(lang, kind))
            })
            .collect();
        s.push_str(&fill(t(lang, Text::ProfDetList), &[&list.join(", ")]));
        let flags: Vec<Option<bool>> = det.disks.iter().map(|(_, d)| *d).collect();
        Some(if Profile::auto(&flags) == Profile::Nvme {
            Text::ProfWhyNvme
        } else if flags.iter().any(Option::is_none) {
            Text::ProfWhyUnknown
        } else {
            Text::ProfWhyStd
        })
    };
    if let Some(v) = verdict {
        s.push('\n');
        s.push_str(t(lang, v));
    }
    if let ProfileChoice::Fixed(p) = c {
        let auto = if det.demo {
            Profile::Standard
        } else {
            let flags: Vec<Option<bool>> = det.disks.iter().map(|(_, d)| *d).collect();
            Profile::auto(&flags)
        };
        s.push('\n');
        s.push_str(&fill(
            t(lang, Text::ProfChosen),
            &[profile_name(lang, p), profile_name(lang, auto)],
        ));
    }
    s.push_str("\n\n");
    s.push_str(t(lang, Text::ProfEffect));
    for p in Profile::ALL {
        s.push('\n');
        s.push_str(&numbers_text(lang, p));
    }
    s
}

/// The profile's own name in the user's language.
pub fn profile_name(lang: Lang, p: Profile) -> &'static str {
    t(
        lang,
        match p {
            Profile::Standard => Text::ProfileStandard,
            Profile::Nvme => Text::ProfileNvme,
        },
    )
}

/// What the choice is called in the list: `Auto`, `Standard` or `NVMe`.
pub fn choice_name(lang: Lang, c: ProfileChoice) -> &'static str {
    match c {
        ProfileChoice::Auto => t(lang, Text::ProfileAuto),
        ProfileChoice::Fixed(p) => profile_name(lang, p),
    }
}

/// The text on the closed selector: `Auto (NVMe)` while automatic, else the fixed name.
pub fn selected_text(lang: Lang, c: ProfileChoice, resolved: Profile) -> String {
    match c {
        ProfileChoice::Auto => format!(
            "{} ({})",
            choice_name(lang, c),
            profile_name(lang, resolved)
        ),
        ProfileChoice::Fixed(p) => profile_name(lang, p).to_string(),
    }
}

/// `Standard: queue 4/16, latency 50/200 ms, sustained 2/20 MiB/s (warning/critical)`.
pub fn numbers_text(lang: Lang, p: Profile) -> String {
    let th = p.thresholds();
    let w = p.watch_config();
    let pair = |a: f64, b: f64| format!("{a}/{b}");
    let mut s = t(lang, Text::ProfileTipNumbers).to_string();
    for value in [
        profile_name(lang, p).to_string(),
        pair(th.queue_warn, th.queue_crit),
        pair(th.latency_warn_ms, th.latency_crit_ms),
        pair(w.sustained_warn_bps / MIB, w.sustained_crit_bps / MIB),
    ] {
        s = s.replacen("{}", &value, 1);
    }
    s
}

/// The tooltip of the selector.
pub fn tooltip_text(lang: Lang) -> String {
    let mut s = t(lang, Text::ProfileTipAuto).to_string();
    for p in Profile::ALL {
        s.push('\n');
        s.push_str(&numbers_text(lang, p));
    }
    s
}

/// The profile line of the Findings pane: `Threshold profile: Auto (NVMe)`.
pub fn findings_line(lang: Lang, c: ProfileChoice, resolved: Profile) -> String {
    t(lang, Text::FindingsProfile).replacen("{}", &selected_text(lang, c, resolved), 1)
}

/// `Profile [Auto (NVMe) v]`, narrow. Returns true when the user picked another choice.
pub fn selector_ui(ui: &mut Ui, lang: Lang, state: &mut ProfileState) -> bool {
    let before = state.choice;
    let shown = selected_text(lang, state.choice, state.resolved());
    ui.label(t(lang, Text::ProfileLabel));
    egui::ComboBox::from_id_salt("profile")
        .selected_text(shown)
        .width(SELECTOR_WIDTH)
        .show_ui(ui, |ui| {
            for c in [
                ProfileChoice::Auto,
                ProfileChoice::Fixed(Profile::Standard),
                ProfileChoice::Fixed(Profile::Nvme),
            ] {
                ui.selectable_value(&mut state.choice, c, choice_name(lang, c));
            }
        })
        .response
        .on_hover_text(tooltip_text(lang));
    info_button(
        ui,
        lang,
        &explanation(lang, state.choice, &state.detection()),
    );
    state.choice != before
}

/// A small `?` that is always reachable (click, not only hover) and opens the explanation of
/// the profile in force.
pub fn info_button(ui: &mut Ui, lang: Lang, text: &str) {
    ui.menu_button("?", |ui| {
        ui.set_max_width(380.0);
        ui.add(egui::Label::new(text).wrap());
    })
    .response
    .on_hover_text(t(lang, Text::ProfileInfoTip));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    const NVME: ProfileChoice = ProfileChoice::Fixed(Profile::Nvme);
    const STD: ProfileChoice = ProfileChoice::Fixed(Profile::Standard);

    fn all_nvme(disks: &[u32]) -> Vec<Option<bool>> {
        disks.iter().map(|_| Some(true)).collect()
    }

    #[test]
    fn auto_resolves_from_detection_and_a_fixed_choice_ignores_it() {
        let mut s = ProfileState::new(ProfileChoice::Auto, false);
        assert_eq!(s.resolved(), Profile::Standard, "nothing detected yet");
        s.refresh(&[0], &all_nvme);
        assert_eq!(s.resolved(), Profile::Nvme);
        s.choice = STD;
        assert_eq!(s.resolved(), Profile::Standard);
        s.refresh(&[0, 1], &|d| {
            d.iter().map(|n| Some(*n == 0)).collect() // disk 1 is not NVMe
        });
        s.choice = ProfileChoice::Auto;
        assert_eq!(
            s.resolved(),
            Profile::Standard,
            "a mixed machine stays Standard"
        );
        s.choice = NVME;
        assert_eq!(s.resolved(), Profile::Nvme);
    }

    #[test]
    fn detection_runs_once_per_set_of_disks_not_per_frame() {
        let calls = Cell::new(0);
        let detect = |d: &[u32]| {
            calls.set(calls.get() + 1);
            all_nvme(d)
        };
        let mut s = ProfileState::new(ProfileChoice::Auto, false);
        assert!(s.refresh(&[0, 1], &detect));
        assert!(!s.refresh(&[0, 1], &detect));
        assert!(!s.refresh(&[1, 0], &detect), "order does not matter");
        assert!(!s.refresh(&[1, 0, 1], &detect), "duplicates do not matter");
        assert_eq!(calls.get(), 1);
        assert!(s.refresh(&[0, 1, 2], &detect), "a new disk is detected");
        assert!(
            s.refresh(&[0], &detect),
            "a vanished disk is detected again"
        );
        assert_eq!(calls.get(), 3);
    }

    #[test]
    fn detection_changing_the_profile_is_reported_once() {
        let mut s = ProfileState::new(ProfileChoice::Auto, false);
        s.refresh(&[], &all_nvme);
        assert_eq!(
            s.take_change(),
            None,
            "Standard is what the watchdog starts with"
        );
        s.refresh(&[0], &all_nvme);
        assert_eq!(s.take_change(), Some(Profile::Nvme));
        assert_eq!(s.take_change(), None);
        // the user picks Standard by hand
        s.choice = STD;
        assert_eq!(s.take_change(), Some(Profile::Standard));
        assert_eq!(s.take_change(), None);
        // a fixed profile survives a changed detection
        s.choice = NVME;
        assert_eq!(s.take_change(), Some(Profile::Nvme));
        s.refresh(&[0, 1], &|d| d.iter().map(|_| Some(false)).collect());
        assert_eq!(s.take_change(), None);
    }

    #[test]
    fn a_start_up_flag_is_applied_on_the_first_frame() {
        let mut s = ProfileState::new(NVME, false);
        s.refresh(&[], &all_nvme);
        assert_eq!(s.take_change(), Some(Profile::Nvme));
    }

    #[test]
    fn demo_never_detects_and_auto_is_standard_but_the_user_can_pick_nvme() {
        let called = Cell::new(false);
        let detect = |d: &[u32]| {
            called.set(true);
            all_nvme(d)
        };
        let mut s = ProfileState::new(ProfileChoice::Auto, true);
        assert!(s.refresh(&[0, 1, 2], &detect));
        assert!(!called.get(), "demo must not touch real drives");
        assert_eq!(s.resolved(), Profile::Standard);
        assert_eq!(s.take_change(), None);
        s.choice = NVME;
        assert_eq!(s.resolved(), Profile::Nvme);
        assert_eq!(s.thresholds(), Profile::Nvme.thresholds());
    }

    #[test]
    fn a_short_detection_answer_is_unknown_not_shifted() {
        let mut s = ProfileState::new(ProfileChoice::Auto, false);
        s.refresh(&[0, 1], &|_| vec![Some(true)]);
        assert_eq!(s.resolved(), Profile::Standard);
    }

    #[test]
    fn thresholds_follow_the_resolved_profile() {
        let mut s = ProfileState::new(STD, false);
        assert_eq!(s.thresholds(), Thresholds::default());
        s.choice = NVME;
        assert_eq!(s.thresholds().queue_warn, 8.0);
    }

    #[test]
    fn selector_label_shows_what_auto_resolved_to() {
        assert_eq!(
            selected_text(Lang::En, ProfileChoice::Auto, Profile::Nvme),
            "Auto (NVMe)"
        );
        assert_eq!(
            selected_text(Lang::En, ProfileChoice::Auto, Profile::Standard),
            "Auto (Standard)"
        );
        assert_eq!(selected_text(Lang::En, STD, Profile::Nvme), "Standard");
        assert_eq!(selected_text(Lang::En, NVME, Profile::Standard), "NVMe");
        assert_eq!(
            selected_text(Lang::Vi, ProfileChoice::Auto, Profile::Nvme),
            "Tự động (NVMe)"
        );
        assert_eq!(choice_name(Lang::En, ProfileChoice::Auto), "Auto");
    }

    #[test]
    fn tooltip_lists_the_real_numbers_of_every_profile() {
        assert_eq!(
            numbers_text(Lang::En, Profile::Standard),
            "Standard: queue 4/16, latency 50/200 ms, sustained 2/20 MiB/s (warning/critical)"
        );
        assert_eq!(
            numbers_text(Lang::En, Profile::Nvme),
            "NVMe: queue 8/32, latency 30/100 ms, sustained 20/100 MiB/s (warning/critical)"
        );
        let tip = tooltip_text(Lang::En);
        assert!(tip.contains("every detected disk"));
        assert!(tip.contains("queue 4/16") && tip.contains("queue 8/32"));
        for lang in Lang::ALL {
            let n = numbers_text(lang, Profile::Nvme);
            assert!(!n.contains("{}"), "{lang:?}: {n}");
            assert!(
                n.contains("8/32") && n.contains("30/100") && n.contains("20/100"),
                "{n}"
            );
            let line = findings_line(lang, ProfileChoice::Auto, Profile::Nvme);
            assert!(
                !line.contains("{}") && line.contains("NVMe"),
                "{lang:?}: {line}"
            );
        }
    }

    fn det(disks: &[(u32, Option<bool>)]) -> Detection {
        Detection {
            demo: false,
            disks: disks.to_vec(),
        }
    }

    #[test]
    fn auto_explanation_lists_what_was_detected_and_why_nvme() {
        let d = det(&[(0, Some(true)), (1, Some(true))]);
        let e = explanation(Lang::En, ProfileChoice::Auto, &d);
        assert!(
            e.contains("Disk 0: NVMe, Disk 1: NVMe"),
            "the detected disks are listed: {e}"
        );
        assert!(e.contains("Auto picked NVMe because every disk above is NVMe"));
        assert!(e.contains("nothing is saved") && e.contains("queue 8/32"));
    }

    #[test]
    fn auto_explanation_says_why_standard_for_a_mixed_machine() {
        let d = det(&[(0, Some(true)), (1, Some(false))]);
        let e = explanation(Lang::En, ProfileChoice::Auto, &d);
        assert!(e.contains("Disk 1: not NVMe"));
        assert!(e.contains("Auto picked Standard because at least one disk is not NVMe"));
        assert!(!e.contains("Auto picked NVMe"));
    }

    #[test]
    fn a_failed_detection_is_called_unknown_never_nvme_or_not_nvme() {
        let d = det(&[(0, None), (1, Some(true))]);
        let e = explanation(Lang::En, ProfileChoice::Auto, &d);
        assert!(e.contains("Disk 0: unknown (could not be detected)"));
        assert!(e.contains("type of at least one disk is unknown"));
        assert!(!e.contains("not NVMe"), "no false claim: {e}");
    }

    #[test]
    fn demo_and_not_yet_detected_claim_nothing_about_disks() {
        let demo = Detection {
            demo: true,
            disks: Vec::new(),
        };
        let e = explanation(Lang::En, ProfileChoice::Auto, &demo);
        assert!(e.contains("demo data has no real disks") && !e.contains("Disk 0"));
        let e = explanation(Lang::En, ProfileChoice::Auto, &det(&[]));
        assert!(e.contains("no disks yet") && !e.contains("Auto picked"));
    }

    #[test]
    fn a_fixed_choice_says_what_auto_would_have_picked() {
        let d = det(&[(0, Some(true))]);
        let e = explanation(Lang::En, STD, &d);
        assert!(e.contains("You chose Standard by hand; Auto would pick NVMe."));
        let e = explanation(Lang::En, NVME, &det(&[(0, Some(false))]));
        assert!(e.contains("You chose NVMe by hand; Auto would pick Standard."));
    }

    #[test]
    fn explanation_is_complete_in_every_language() {
        let d = det(&[(0, Some(true)), (1, None)]);
        for lang in Lang::ALL {
            for c in [ProfileChoice::Auto, STD, NVME] {
                let e = explanation(lang, c, &d);
                assert!(!e.contains("{}"), "{lang:?}: {e}");
                assert!(e.contains("8/32"), "{lang:?} has the numbers");
            }
        }
    }

    #[test]
    fn detection_reports_the_disks_it_ran_for() {
        let mut s = ProfileState::new(ProfileChoice::Auto, false);
        assert!(
            s.detection().disks.is_empty(),
            "nothing before the first run"
        );
        s.refresh(&[2, 1], &|d| d.iter().map(|n| Some(*n == 1)).collect());
        assert_eq!(
            s.detection().disks,
            vec![(1, Some(true)), (2, Some(false))],
            "sorted, each with its own result"
        );
    }

    #[test]
    fn findings_header_names_the_active_profile() {
        assert_eq!(
            findings_line(Lang::En, ProfileChoice::Auto, Profile::Nvme),
            "Threshold profile: Auto (NVMe)"
        );
        assert_eq!(
            findings_line(Lang::En, STD, Profile::Standard),
            "Threshold profile: Standard"
        );
    }

    /// Every text one headless frame of the selector draws.
    fn drawn(lang: Lang, s: &mut ProfileState) -> Vec<String> {
        use eframe::egui::{Pos2, RawInput, Rect, Shape, Vec2};
        fn walk(s: &Shape, v: &mut Vec<String>) {
            match s {
                Shape::Text(t) => v.push(t.galley.text().to_string()),
                Shape::Vec(inner) => inner.iter().for_each(|x| walk(x, v)),
                _ => {}
            }
        }
        let ctx = egui::Context::default();
        let mut out = None;
        for i in 0..4 {
            let input = RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(600.0, 200.0))),
                time: Some(0.1 * f64::from(i + 1)),
                ..Default::default()
            };
            out = Some(ctx.run(input, |c| {
                egui::CentralPanel::default().show(c, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        selector_ui(ui, lang, s);
                    });
                });
            }));
        }
        let mut v = Vec::new();
        out.expect("frames ran")
            .shapes
            .iter()
            .for_each(|c| walk(&c.shape, &mut v));
        v
    }

    #[test]
    fn the_selector_draws_its_label_and_the_resolved_choice() {
        let mut s = ProfileState::new(ProfileChoice::Auto, false);
        s.refresh(&[0], &all_nvme);
        let v = drawn(Lang::En, &mut s);
        assert!(v.iter().any(|x| x == "Alert thresholds"), "{v:?}");
        assert!(v.iter().any(|x| x == "Auto (NVMe)"), "{v:?}");
        s.choice = STD;
        let v = drawn(Lang::En, &mut s);
        assert!(v.iter().any(|x| x == "Standard"), "{v:?}");
        let v = drawn(Lang::Vi, &mut s);
        assert!(
            v.iter().any(|x| x == "Ngưỡng cảnh báo") && v.iter().any(|x| x == "Chuẩn"),
            "{v:?}"
        );
    }

    #[test]
    fn the_longest_label_fits_the_closed_selector() {
        use eframe::egui::{FontId, Pos2, RawInput, Rect, Vec2};
        let ctx = egui::Context::default();
        let _ = ctx.run(
            RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(600.0, 200.0))),
                ..Default::default()
            },
            |c| {
                let widest = |lang: Lang| {
                    [
                        selected_text(lang, ProfileChoice::Auto, Profile::Standard),
                        selected_text(lang, ProfileChoice::Auto, Profile::Nvme),
                    ]
                    .iter()
                    .map(|s| {
                        c.fonts(|f| {
                            f.layout_no_wrap(
                                s.clone(),
                                FontId::proportional(14.0),
                                egui::Color32::WHITE,
                            )
                            .size()
                            .x
                        })
                    })
                    .fold(0.0_f32, f32::max)
                };
                // Room taken by the drop-down arrow and the padding.
                for lang in [Lang::En, Lang::Vi] {
                    let w = widest(lang);
                    assert!(w + 28.0 <= SELECTOR_WIDTH, "{lang:?}: {w}");
                }
            },
        );
    }
}
