//! "Mark busy disks" (D134): the live Active time, queue length and response time of a disk are
//! compared with the thresholds the alert rules use (the profile in force), so a busy disk is
//! told by a colour AND a text mark (`!` warning, `!!` critical), never by colour alone. Pure
//! logic; the drawing is in `app.rs`.

use crate::source::DiskInfo;
use diskwatch_core::report::{Severity, Thresholds};
use eframe::egui;

/// The thresholds the panels compare with while "Mark busy disks" is on. The app sets them at
/// the start of every frame; a context that never set them (or with the option off) has none,
/// and nothing is marked.
fn id() -> egui::Id {
    egui::Id::new("busy-thresholds")
}

pub fn set(ctx: &egui::Context, thresholds: Option<Thresholds>) {
    ctx.data_mut(|d| match thresholds {
        Some(t) => d.insert_temp(id(), t),
        None => d.remove::<Thresholds>(id()),
    });
}

pub fn get(ctx: &egui::Context) -> Option<Thresholds> {
    ctx.data(|d| d.get_temp(id()))
}

/// The tier of `value`: the same inclusive comparison as the alert rules. NaN is no tier.
fn tier(value: f64, warn: f64, crit: f64) -> Option<Severity> {
    if value >= crit {
        Some(Severity::Critical)
    } else if value >= warn {
        Some(Severity::Warning)
    } else {
        None
    }
}

/// How busy one disk is, per number: `None` is "below the warning threshold".
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Busy {
    pub active: Option<Severity>,
    pub queue: Option<Severity>,
    pub response: Option<Severity>,
}

impl Busy {
    pub fn of(d: &DiskInfo, th: &Thresholds) -> Self {
        Self {
            active: d
                .active_percent
                .and_then(|p| tier(p, th.active_warn_percent, th.active_crit_percent)),
            queue: tier(d.queue, th.queue_warn, th.queue_crit),
            response: tier(d.latency_ms, th.latency_warn_ms, th.latency_crit_ms),
        }
    }

    /// The worst of the three numbers.
    pub fn worst(self) -> Option<Severity> {
        self.active.max(self.queue).max(self.response)
    }
}

/// The text mark of a tier: `!!`, `!` or nothing.
pub fn mark(sev: Option<Severity>) -> &'static str {
    match sev {
        Some(Severity::Critical) => "!!",
        Some(Severity::Warning) => "!",
        _ => "",
    }
}

/// `text` followed by the mark of `sev` (just `text` when there is none).
pub fn with_mark(text: &str, sev: Option<Severity>) -> String {
    match mark(sev) {
        "" => text.to_string(),
        m => format!("{text} {m}"),
    }
}

/// The start of a tab title for a disk that is busy or has an alert: `!! `, `! ` or nothing.
pub fn tab_prefix(sev: Option<Severity>) -> &'static str {
    match sev {
        Some(Severity::Critical) => "!! ",
        Some(Severity::Warning) => "! ",
        _ => "",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn disk(active: Option<f64>, queue: f64, latency_ms: f64) -> DiskInfo {
        DiskInfo {
            disk: 0,
            label: String::new(),
            read_bps: 0.0,
            write_bps: 0.0,
            queue,
            latency_ms,
            active_percent: active,
            space: None,
            history: Vec::new(),
            older: Vec::new(),
            volumes: Vec::new(),
            gap: None,
        }
    }

    #[test]
    fn the_tiers_use_the_inclusive_limits_of_the_alert_rules() {
        let th = Thresholds::default();
        let at = |a: f64, q: f64, l: f64| Busy::of(&disk(Some(a), q, l), &th);
        assert_eq!(at(0.0, 0.0, 0.0), Busy::default());
        let warn = at(th.active_warn_percent, th.queue_warn, th.latency_warn_ms);
        assert_eq!(warn.active, Some(Severity::Warning));
        assert_eq!(warn.queue, Some(Severity::Warning));
        assert_eq!(warn.response, Some(Severity::Warning));
        let below = at(th.active_warn_percent - 0.1, th.queue_warn - 0.01, 49.9);
        assert_eq!(below, Busy::default());
        let crit = at(th.active_crit_percent, th.queue_crit, th.latency_crit_ms);
        assert_eq!(crit.worst(), Some(Severity::Critical));
    }

    #[test]
    fn the_worst_number_wins_and_odd_values_are_no_tier() {
        let th = Thresholds::default();
        let b = Busy::of(&disk(Some(91.0), 20.0, 1.0), &th);
        assert_eq!(b.active, Some(Severity::Warning));
        assert_eq!(b.queue, Some(Severity::Critical));
        assert_eq!(b.worst(), Some(Severity::Critical));
        // no Active time (not measured) and NaN never count as busy
        let odd = Busy::of(&disk(None, f64::NAN, f64::NAN), &th);
        assert_eq!(odd, Busy::default());
        assert_eq!(odd.worst(), None);
    }

    #[test]
    fn marks_are_text_so_colour_is_never_the_only_sign() {
        assert_eq!(mark(None), "");
        assert_eq!(mark(Some(Severity::Info)), "");
        assert_eq!(mark(Some(Severity::Warning)), "!");
        assert_eq!(mark(Some(Severity::Critical)), "!!");
        assert_eq!(with_mark("93 %", Some(Severity::Warning)), "93 % !");
        assert_eq!(with_mark("93 %", None), "93 %");
        assert_eq!(tab_prefix(Some(Severity::Critical)), "!! ");
        assert_eq!(tab_prefix(Some(Severity::Warning)), "! ");
        assert_eq!(tab_prefix(None), "");
    }
}
