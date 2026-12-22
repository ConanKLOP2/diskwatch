//! Opt-in alert presets of the watchdog (`diskwatch watch --preset`, D72): rules about a disk or
//! a volume as a whole, next to the per-process rules of `watch`. They need no file or process
//! data, only the periodic per-disk and per-volume numbers the caller samples. Pure.
//!
//! Nothing here runs unless the user names a preset (or one of its threshold flags). The default
//! numbers are the local analysis thresholds of the profile (`Profile::thresholds`), so the
//! watchdog and `find_anomalies` agree on what "busy" means.

use crate::fmt::human_bytes;
use crate::profile::Profile;
use crate::report::Severity;
use crate::watch::{Alert, CLEAR_FRACTION, CLEAR_SECS};
use std::cmp::Ordering;
use std::collections::{BTreeMap, VecDeque};

/// Free space must be below the limit in this many consecutive samples.
pub const LOW_FREE_SAMPLES: u32 = 3;
/// Share of the samples of the window that must be over the limit (queue length, busy time).
/// The samples must also span this share of the window, and number at least half its seconds.
pub const HOT_FRACTION: f64 = 0.8;
/// Default length of the window of the queue and busy rules, in seconds.
pub const DEFAULT_SUSTAIN_SECS: u64 = 60;
/// Accepted range of that window.
pub const MIN_SUSTAIN_SECS: u64 = 10;
pub const MAX_SUSTAIN_SECS: u64 = 3600;
/// A cleared low-space alert needs this many percentage points above the limit.
const FREE_CLEAR_MARGIN: f64 = 1.0;
/// Disks and volumes followed at most.
const MAX_SERIES: usize = 256;
/// A disk or volume that stopped reporting is forgotten after this many seconds.
const FORGET_SECS: u64 = 600;

/// A named alert preset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Preset {
    LowFreeSpace,
    LongQueue,
    BusyDisk,
}

impl Preset {
    pub const ALL: [Preset; 3] = [Preset::LowFreeSpace, Preset::LongQueue, Preset::BusyDisk];

    pub fn name(self) -> &'static str {
        match self {
            Preset::LowFreeSpace => "low-free-space",
            Preset::LongQueue => "long-queue",
            Preset::BusyDisk => "busy-disk",
        }
    }

    pub fn parse(s: &str) -> Option<Preset> {
        Preset::ALL
            .into_iter()
            .find(|p| p.name().eq_ignore_ascii_case(s.trim()))
    }

    /// The flag that changes this preset's limit.
    pub fn flag(self) -> &'static str {
        match self {
            Preset::LowFreeSpace => "--min-free-percent",
            Preset::LongQueue => "--queue-length",
            Preset::BusyDisk => "--busy-percent",
        }
    }

    /// One line saying what the preset watches under `profile`.
    pub fn describe(self, profile: Profile) -> String {
        let t = profile.thresholds();
        match self {
            Preset::LowFreeSpace => format!(
                "a volume has less than {}% free space (critical below {}%)",
                t.free_warn_percent, t.free_crit_percent
            ),
            Preset::LongQueue => format!(
                "a disk's queue length stays at {} or more (critical at {})",
                t.queue_warn, t.queue_crit
            ),
            Preset::BusyDisk => format!(
                "a disk stays busy {}% of the time or more (critical at {}%)",
                t.active_warn_percent, t.active_crit_percent
            ),
        }
    }
}

/// A warning and a critical level.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Limit {
    pub warn: f64,
    pub crit: f64,
}

/// Which rules run and their numbers. `Default` runs nothing.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct PresetRules {
    /// Free space in percent: an alert BELOW `warn`.
    pub low_free: Option<Limit>,
    /// Average queue length: an alert at or above `warn`.
    pub queue: Option<Limit>,
    /// Busy time in percent: an alert at or above `warn`.
    pub busy: Option<Limit>,
    pub sustain_secs: u64,
}

/// The explicit threshold flags; each one wins over the preset's number and turns its rule on.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Overrides {
    pub min_free_percent: Option<f64>,
    pub queue_length: Option<f64>,
    pub busy_percent: Option<f64>,
    pub sustain_secs: Option<u64>,
}

fn percent(flag: &str, v: f64) -> Result<f64, String> {
    if v.is_finite() && v > 0.0 && v <= 100.0 {
        Ok(v)
    } else {
        Err(format!("{flag} must be above 0 and at most 100"))
    }
}

impl PresetRules {
    pub fn build(presets: &[Preset], profile: Profile, o: &Overrides) -> Result<Self, String> {
        let t = profile.thresholds();
        let has = |p| presets.contains(&p);
        let mut rules = PresetRules {
            sustain_secs: DEFAULT_SUSTAIN_SECS,
            ..PresetRules::default()
        };
        let free = o
            .min_free_percent
            .map(|v| percent("--min-free-percent", v))
            .transpose()?;
        if has(Preset::LowFreeSpace) || free.is_some() {
            // Free space percentages are small whole numbers: exact in an f64.
            let warn = free.unwrap_or(t.free_warn_percent as f64);
            rules.low_free = Some(Limit {
                warn,
                crit: (t.free_crit_percent as f64).min(warn),
            });
        }
        if let Some(q) = o.queue_length {
            if !(q.is_finite() && q > 0.0) {
                return Err("--queue-length must be a finite number greater than zero".into());
            }
        }
        if has(Preset::LongQueue) || o.queue_length.is_some() {
            let warn = o.queue_length.unwrap_or(t.queue_warn);
            rules.queue = Some(Limit {
                warn,
                crit: t.queue_crit.max(warn),
            });
        }
        let busy = o
            .busy_percent
            .map(|v| percent("--busy-percent", v))
            .transpose()?;
        if has(Preset::BusyDisk) || busy.is_some() {
            let warn = busy.unwrap_or(t.active_warn_percent);
            rules.busy = Some(Limit {
                warn,
                crit: t.active_crit_percent.max(warn),
            });
        }
        if let Some(s) = o.sustain_secs {
            if !(MIN_SUSTAIN_SECS..=MAX_SUSTAIN_SECS).contains(&s) {
                return Err(format!(
                    "--sustain-secs must be between {MIN_SUSTAIN_SECS} and {MAX_SUSTAIN_SECS}"
                ));
            }
            if rules.queue.is_none() && rules.busy.is_none() {
                return Err("--sustain-secs needs --preset long-queue or busy-disk".into());
            }
            rules.sustain_secs = s;
        }
        Ok(rules)
    }

    pub fn is_empty(&self) -> bool {
        self.low_free.is_none() && self.queue.is_none() && self.busy.is_none()
    }
}

/// One disk at one instant.
#[derive(Debug, Clone, PartialEq)]
pub struct DiskReading {
    pub disk: u32,
    pub queue: Option<f64>,
    pub busy_percent: Option<f64>,
}

/// One volume at one instant.
#[derive(Debug, Clone, PartialEq)]
pub struct VolumeReading {
    /// Drive letter, such as `C:`.
    pub volume: String,
    pub disk: u32,
    pub free_percent: Option<f64>,
    pub free_bytes: Option<u64>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Reading {
    pub disks: Vec<DiskReading>,
    pub volumes: Vec<VolumeReading>,
}

#[derive(Debug, Default)]
struct Series {
    /// (second, value), oldest first, within the window.
    samples: VecDeque<(u64, f64)>,
    last_sec: u64,
    /// Consecutive low-space samples.
    low: u32,
    /// Severity of the active alert.
    active: Option<Severity>,
    /// Consecutive samples well clear of the limit while an alert is active.
    calm: u32,
}

impl Series {
    /// Move the active state on: `now` is what this sample shows, `calm` whether it counts
    /// towards clearing. Returns the severity to announce (a new alert or an escalation).
    fn step(&mut self, now: Option<Severity>, calm: bool) -> Option<Severity> {
        if calm {
            self.calm = self.calm.saturating_add(1);
            if self.calm >= CLEAR_SECS {
                self.active = None;
                self.calm = 0;
                // A new alert needs a new window: the old one is still mostly hot when
                // it is much longer than the calm time.
                self.samples.clear();
            }
            return None;
        }
        self.calm = 0;
        let sev = now?;
        if self.active.is_some_and(|a| a >= sev) {
            return None;
        }
        self.active = Some(sev);
        Some(sev)
    }
}

/// Watches the readings over time. Feed it about once per second.
#[derive(Debug)]
pub struct PresetWatch {
    rules: PresetRules,
    last_sec: Option<u64>,
    /// Key: alert key, e.g. `long_queue:0` or `low_free_space:C:`.
    series: BTreeMap<String, Series>,
}

impl PresetWatch {
    pub fn new(rules: PresetRules) -> Self {
        Self {
            rules,
            last_sec: None,
            series: BTreeMap::new(),
        }
    }

    /// Number of alerts currently active.
    pub fn active(&self) -> usize {
        self.series.values().filter(|s| s.active.is_some()).count()
    }

    /// Take one reading; returns the alerts raised or escalated by it. Further readings in the
    /// same second are ignored; a clock that stepped back starts the windows over.
    pub fn observe(&mut self, now_ms: u64, reading: &Reading) -> Vec<Alert> {
        let sec = now_ms / 1000;
        match self.last_sec.map(|last| sec.cmp(&last)) {
            Some(Ordering::Equal) => return Vec::new(),
            Some(Ordering::Less) => {
                for s in self.series.values_mut() {
                    s.samples.clear();
                    s.low = 0;
                    s.last_sec = sec;
                }
            }
            Some(Ordering::Greater) | None => {}
        }
        self.last_sec = Some(sec);
        self.series
            .retain(|_, s| s.last_sec.saturating_add(FORGET_SECS) > sec);
        let mut out = Vec::new();
        if let Some(limit) = self.rules.low_free {
            for v in &reading.volumes {
                out.extend(self.free(sec, now_ms, v, limit));
            }
        }
        for d in &reading.disks {
            if let (Some(limit), Some(q)) = (self.rules.queue, d.queue) {
                out.extend(self.hot(sec, now_ms, Hot::Queue, d.disk, q, limit));
            }
            if let (Some(limit), Some(b)) = (self.rules.busy, d.busy_percent) {
                out.extend(self.hot(sec, now_ms, Hot::Busy, d.disk, b, limit));
            }
        }
        out
    }

    fn entry(&mut self, key: &str, sec: u64) -> Option<&mut Series> {
        if !self.series.contains_key(key) && self.series.len() >= MAX_SERIES {
            return None;
        }
        let s = self.series.entry(key.to_string()).or_default();
        s.last_sec = sec;
        Some(s)
    }

    fn free(&mut self, sec: u64, now_ms: u64, v: &VolumeReading, limit: Limit) -> Option<Alert> {
        let pct = v.free_percent.filter(|p| p.is_finite());
        let key = format!("low_free_space:{}", v.volume);
        let s = self.entry(&key, sec)?;
        let Some(pct) = pct else {
            // No number: neither towards raising nor towards clearing.
            s.low = 0;
            return None;
        };
        let low = pct < limit.warn;
        s.low = if low { s.low.saturating_add(1) } else { 0 };
        let now = if s.low < LOW_FREE_SAMPLES {
            None
        } else if pct < limit.crit {
            Some(Severity::Critical)
        } else {
            Some(Severity::Warning)
        };
        let calm = s.active.is_some() && pct >= (limit.warn + FREE_CLEAR_MARGIN).min(100.0);
        let severity = s.step(now, calm)?;
        let free = v
            .free_bytes
            .map(|b| format!(" ({})", human_bytes(b as f64)))
            .unwrap_or_default();
        Some(alert(
            key,
            severity,
            "low_free_space",
            v.disk,
            now_ms,
            format!("Volume {} is low on free space", v.volume),
            format!(
                "{pct:.1}% free{free} on volume {}; the limit is {}%.",
                v.volume, limit.warn
            ),
            "Free up space or move files to another volume.",
        ))
    }

    fn hot(
        &mut self,
        sec: u64,
        now_ms: u64,
        rule: Hot,
        disk: u32,
        value: f64,
        limit: Limit,
    ) -> Option<Alert> {
        if !value.is_finite() || value < 0.0 {
            return None;
        }
        let window = self.rules.sustain_secs.max(1);
        let key = format!("{}:{disk}", rule.code());
        let s = self.entry(&key, sec)?;
        s.samples.push_back((sec, value));
        while s
            .samples
            .front()
            .is_some_and(|(t, _)| t.saturating_add(window) <= sec)
        {
            s.samples.pop_front();
        }
        // Judge only a window that is really covered: the samples reach back over most of it
        // and are not too sparse. The caller's loop runs a little slower than once a second,
        // so a second without a sample must not count against the limit.
        let len = s.samples.len();
        let span = s
            .samples
            .front()
            .map_or(0, |(t, _)| sec.saturating_sub(*t).saturating_add(1));
        let covered =
            span as f64 >= HOT_FRACTION * window as f64 && len as u64 >= window.div_ceil(2);
        let share = |level: f64| {
            if covered {
                s.samples.iter().filter(|(_, v)| *v >= level).count() as f64 / len as f64
            } else {
                0.0
            }
        };
        let (warn_share, crit_share) = (share(limit.warn), share(limit.crit));
        let now = if crit_share >= HOT_FRACTION {
            Some(Severity::Critical)
        } else if warn_share >= HOT_FRACTION {
            Some(Severity::Warning)
        } else {
            None
        };
        let calm = s.active.is_some() && value < CLEAR_FRACTION * limit.warn;
        let severity = s.step(now, calm)?;
        // After `step`, which drops samples only when it returns `None`.
        let average = s.samples.iter().map(|(_, v)| v).sum::<f64>() / s.samples.len().max(1) as f64;
        let (title, detail, advice) = match rule {
            Hot::Queue => (
                format!("Disk {disk} has a long queue"),
                format!(
                    "Queue length {average:.1} on average over the last {window} seconds; at least {} most of that time.",
                    limit.warn
                ),
                "Requests are waiting for the disk: look at the top processes of this disk (diskwatch top).",
            ),
            Hot::Busy => (
                format!("Disk {disk} stays busy"),
                format!(
                    "Busy {average:.0}% on average over the last {window} seconds; at least {}% most of that time.",
                    limit.warn
                ),
                "Look at the top processes of this disk (diskwatch top).",
            ),
        };
        Some(alert(
            key,
            severity,
            rule.code(),
            disk,
            now_ms,
            title,
            detail,
            advice,
        ))
    }
}

#[derive(Debug, Clone, Copy)]
enum Hot {
    Queue,
    Busy,
}

impl Hot {
    fn code(self) -> &'static str {
        match self {
            Hot::Queue => "long_queue",
            Hot::Busy => "busy_disk",
        }
    }
}

/// A disk-level alert: no process, no file.
#[allow(clippy::too_many_arguments)]
fn alert(
    key: String,
    severity: Severity,
    code: &'static str,
    disk: u32,
    now_ms: u64,
    title: String,
    detail: String,
    suggestion: &str,
) -> Alert {
    Alert {
        key,
        severity,
        code,
        disk,
        process: String::new(),
        pid: 0,
        label: None,
        file: None,
        title,
        detail,
        suggestion: Some(suggestion.to_string()),
        first_seen_ms: now_ms,
        last_seen_ms: now_ms,
        cache_served: None,
        params: None,
        top_files: Vec::new(),
        top_files_secs: 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(presets: &[Preset], o: Overrides) -> PresetRules {
        PresetRules::build(presets, Profile::Standard, &o).unwrap()
    }

    fn disk(queue: f64, busy: f64) -> Reading {
        Reading {
            disks: vec![DiskReading {
                disk: 1,
                queue: Some(queue),
                busy_percent: Some(busy),
            }],
            volumes: Vec::new(),
        }
    }

    fn volume(pct: Option<f64>) -> Reading {
        Reading {
            disks: Vec::new(),
            volumes: vec![VolumeReading {
                volume: "C:".into(),
                disk: 0,
                free_percent: pct,
                free_bytes: Some(2048),
            }],
        }
    }

    /// Feed `reading` once a second for `secs`, from second `*at`; returns (second, alert).
    fn feed(w: &mut PresetWatch, at: &mut u64, secs: u64, r: &Reading) -> Vec<(u64, Alert)> {
        let mut out = Vec::new();
        for _ in 0..secs {
            *at += 1;
            out.extend(w.observe(*at * 1000, r).into_iter().map(|a| (*at, a)));
        }
        out
    }

    #[test]
    fn nothing_runs_without_a_preset_or_a_flag() {
        let r = rules(&[], Overrides::default());
        assert!(r.is_empty());
        let mut w = PresetWatch::new(r);
        let mut at = 0;
        assert!(feed(&mut w, &mut at, 200, &disk(100.0, 100.0)).is_empty());
        assert!(feed(&mut w, &mut at, 10, &volume(Some(0.0))).is_empty());
    }

    #[test]
    fn a_cleared_alert_does_not_come_back_from_its_old_window() {
        // the window is ten times the calm time: it is still mostly hot when the alert clears
        let o = Overrides {
            sustain_secs: Some(600),
            ..Overrides::default()
        };
        let mut w = PresetWatch::new(rules(&[Preset::LongQueue, Preset::BusyDisk], o));
        let mut at = 0;
        let hot = disk(100.0, 100.0);
        assert!(!feed(&mut w, &mut at, 600, &hot).is_empty());
        assert_eq!(w.active(), 2);
        let idle = feed(&mut w, &mut at, 200, &disk(0.0, 0.0));
        assert!(idle.is_empty(), "{idle:?}");
        assert_eq!(w.active(), 0);
        // a disk that gets hot again is judged on a new window, and does raise again
        let again = feed(&mut w, &mut at, 600, &hot);
        assert!(!again.is_empty());
        assert_eq!(w.active(), 2);
    }

    #[test]
    fn presets_use_the_profile_numbers() {
        let all = rules(&Preset::ALL, Overrides::default());
        assert_eq!(
            (all.low_free, all.queue, all.busy),
            (
                Some(Limit {
                    warn: 10.0,
                    crit: 5.0
                }),
                Some(Limit {
                    warn: 4.0,
                    crit: 16.0
                }),
                Some(Limit {
                    warn: 90.0,
                    crit: 98.0
                })
            )
        );
        assert_eq!(all.sustain_secs, DEFAULT_SUSTAIN_SECS);
        let nvme =
            PresetRules::build(&[Preset::LongQueue], Profile::Nvme, &Overrides::default()).unwrap();
        assert_eq!(
            nvme.queue,
            Some(Limit {
                warn: 8.0,
                crit: 32.0
            })
        );
        assert!(nvme.low_free.is_none() && nvme.busy.is_none());
    }

    #[test]
    fn explicit_flags_override_the_preset_and_turn_their_rule_on() {
        let r = rules(
            &[Preset::LowFreeSpace],
            Overrides {
                min_free_percent: Some(3.0),
                queue_length: Some(40.0),
                busy_percent: Some(99.0),
                sustain_secs: Some(10),
            },
        );
        // a warning below the profile's critical level pulls the critical level down with it
        assert_eq!(
            r.low_free,
            Some(Limit {
                warn: 3.0,
                crit: 3.0
            })
        );
        assert_eq!(
            r.queue,
            Some(Limit {
                warn: 40.0,
                crit: 40.0
            })
        );
        assert_eq!(
            r.busy,
            Some(Limit {
                warn: 99.0,
                crit: 99.0
            })
        );
        assert_eq!(r.sustain_secs, 10);
    }

    #[test]
    fn bad_numbers_are_rejected() {
        let build = |o| PresetRules::build(&Preset::ALL, Profile::Standard, &o);
        for bad in [0.0, -1.0, 101.0, f64::NAN, f64::INFINITY] {
            let free = Overrides {
                min_free_percent: Some(bad),
                ..Overrides::default()
            };
            assert!(
                build(free).unwrap_err().contains("--min-free-percent"),
                "{bad}"
            );
            let busy = Overrides {
                busy_percent: Some(bad),
                ..Overrides::default()
            };
            assert!(build(busy).unwrap_err().contains("--busy-percent"), "{bad}");
        }
        for bad in [0.0, -1.0, f64::NAN, f64::INFINITY] {
            let q = Overrides {
                queue_length: Some(bad),
                ..Overrides::default()
            };
            assert!(build(q).unwrap_err().contains("--queue-length"), "{bad}");
        }
        for bad in [0, 9, 3601, u64::MAX] {
            let s = Overrides {
                sustain_secs: Some(bad),
                ..Overrides::default()
            };
            assert!(build(s).unwrap_err().contains("--sustain-secs"), "{bad}");
        }
        let alone = Overrides {
            sustain_secs: Some(30),
            ..Overrides::default()
        };
        assert!(PresetRules::build(&[Preset::LowFreeSpace], Profile::Standard, &alone).is_err());
    }

    #[test]
    fn any_one_rule_makes_the_set_non_empty() {
        for p in Preset::ALL {
            assert!(!rules(&[p], Overrides::default()).is_empty(), "{p:?}");
        }
        assert!(PresetRules::default().is_empty());
    }

    #[test]
    fn the_exact_boundaries_of_critical_calm_and_forgetting() {
        // exactly the critical free space is not below it
        let mut w = PresetWatch::new(rules(&[Preset::LowFreeSpace], Overrides::default()));
        let mut at = 0;
        let got = feed(&mut w, &mut at, 3, &volume(Some(5.0)));
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].1.severity, Severity::Warning);
        // exactly the clearing level is not calm
        let o = Overrides {
            sustain_secs: Some(10),
            ..Overrides::default()
        };
        let mut w = PresetWatch::new(rules(&[Preset::BusyDisk], o));
        let mut at = 0;
        assert_eq!(feed(&mut w, &mut at, 10, &disk(0.0, 95.0)).len(), 1);
        let edge = disk(0.0, CLEAR_FRACTION * 90.0);
        feed(&mut w, &mut at, 2 * u64::from(CLEAR_SECS), &edge);
        assert_eq!(w.active(), 1);
        // a series is kept for less than FORGET_SECS without a report
        let mut w = PresetWatch::new(w.rules.clone());
        w.observe(1_000, &disk(1.0, 1.0));
        w.observe(FORGET_SECS * 1000, &Reading::default());
        assert_eq!(w.series.len(), 1);
        w.observe((1 + FORGET_SECS) * 1000, &Reading::default());
        assert!(w.series.is_empty());
    }

    #[test]
    fn names_round_trip() {
        for p in Preset::ALL {
            assert_eq!(Preset::parse(p.name()), Some(p));
            assert!(p.flag().starts_with("--"));
            assert!(!p.describe(Profile::Standard).is_empty());
        }
        assert_eq!(Preset::parse(" Busy-Disk "), Some(Preset::BusyDisk));
        assert_eq!(Preset::parse("busy"), None);
        assert!(Preset::LongQueue.describe(Profile::Nvme).contains('8'));
    }

    #[test]
    fn a_long_queue_needs_most_of_the_window_and_is_announced_once() {
        let mut w = PresetWatch::new(rules(&[Preset::LongQueue], Overrides::default()));
        let mut at = 100;
        // 47 of 60 seconds is below 80%, the 48th reaches it
        assert!(feed(&mut w, &mut at, 47, &disk(5.0, 0.0)).is_empty());
        let got = feed(&mut w, &mut at, 1, &disk(5.0, 0.0));
        assert_eq!(got.len(), 1);
        let a = &got[0].1;
        assert_eq!(
            (a.code, a.disk, a.severity),
            ("long_queue", 1, Severity::Warning)
        );
        assert_eq!(a.key, "long_queue:1");
        assert!(a.process.is_empty() && a.file.is_none());
        assert!(a.detail.contains("5.0"), "{}", a.detail);
        assert!(feed(&mut w, &mut at, 300, &disk(5.0, 0.0)).is_empty());
        assert_eq!(w.active(), 1);
        // escalation is announced once
        let up = feed(&mut w, &mut at, 100, &disk(20.0, 0.0));
        assert_eq!(up.len(), 1);
        assert_eq!(up[0].1.severity, Severity::Critical);
    }

    #[test]
    fn short_spikes_never_raise() {
        let mut w = PresetWatch::new(rules(&[Preset::LongQueue], Overrides::default()));
        let mut at = 0;
        for _ in 0..20 {
            assert!(feed(&mut w, &mut at, 5, &disk(500.0, 0.0)).is_empty());
            assert!(feed(&mut w, &mut at, 5, &disk(0.0, 0.0)).is_empty());
        }
    }

    #[test]
    fn sparse_samples_do_not_count_as_a_full_window() {
        let mut w = PresetWatch::new(rules(&[Preset::BusyDisk], Overrides::default()));
        // one sample every 5 seconds: 12 of 60 seconds seen
        for i in 1..200u64 {
            assert!(w.observe(i * 5_000, &disk(0.0, 100.0)).is_empty());
        }
    }

    #[test]
    fn a_loop_slightly_slower_than_a_second_still_raises() {
        let mut w = PresetWatch::new(rules(&[Preset::BusyDisk], Overrides::default()));
        // one sample every 1.4 seconds
        let got: Vec<Alert> = (1..60u64)
            .flat_map(|i| w.observe(i * 1_400, &disk(0.0, 100.0)))
            .collect();
        assert_eq!(got.len(), 1);
    }

    #[test]
    fn alerts_clear_only_after_a_calm_minute_and_can_return() {
        let o = Overrides {
            sustain_secs: Some(10),
            ..Overrides::default()
        };
        let mut w = PresetWatch::new(rules(&[Preset::BusyDisk], o));
        let mut at = 0;
        assert_eq!(feed(&mut w, &mut at, 10, &disk(0.0, 95.0)).len(), 1);
        // 70% of 90 is 63: 70% busy is not calm, so it never clears
        assert!(feed(&mut w, &mut at, 200, &disk(0.0, 70.0)).is_empty());
        assert_eq!(w.active(), 1);
        feed(&mut w, &mut at, u64::from(CLEAR_SECS) - 1, &disk(0.0, 10.0));
        assert_eq!(w.active(), 1);
        feed(&mut w, &mut at, 1, &disk(0.0, 10.0));
        assert_eq!(w.active(), 0);
        assert_eq!(feed(&mut w, &mut at, 10, &disk(0.0, 95.0)).len(), 1);
    }

    #[test]
    fn low_free_space_needs_three_samples_and_clears_above_the_limit() {
        let mut w = PresetWatch::new(rules(&[Preset::LowFreeSpace], Overrides::default()));
        let mut at = 0;
        assert!(feed(&mut w, &mut at, 2, &volume(Some(7.0))).is_empty());
        // a gap in the data starts the count again
        assert!(feed(&mut w, &mut at, 1, &volume(None)).is_empty());
        assert!(feed(&mut w, &mut at, 2, &volume(Some(7.0))).is_empty());
        let got = feed(&mut w, &mut at, 1, &volume(Some(7.0)));
        assert_eq!(got.len(), 1);
        let a = &got[0].1;
        assert_eq!((a.code, a.severity), ("low_free_space", Severity::Warning));
        assert_eq!(a.key, "low_free_space:C:");
        assert!(
            a.detail.contains("7.0% free (2.0 KB)") && a.detail.contains("10%"),
            "{}",
            a.detail
        );
        let crit = feed(&mut w, &mut at, 5, &volume(Some(1.0)));
        assert_eq!(crit.len(), 1);
        assert_eq!(crit[0].1.severity, Severity::Critical);
        // just above the limit is not enough to clear
        feed(&mut w, &mut at, 200, &volume(Some(10.5)));
        assert_eq!(w.active(), 1);
        feed(&mut w, &mut at, u64::from(CLEAR_SECS), &volume(Some(11.0)));
        assert_eq!(w.active(), 0);
        // exactly at the limit is not "below" it
        assert!(feed(&mut w, &mut at, 10, &volume(Some(10.0))).is_empty());
    }

    #[test]
    fn same_second_is_ignored_and_a_clock_step_back_starts_over() {
        let mut w = PresetWatch::new(rules(&[Preset::LowFreeSpace], Overrides::default()));
        for _ in 0..10 {
            assert!(w.observe(50_000, &volume(Some(1.0))).is_empty());
        }
        assert!(w.observe(51_000, &volume(Some(1.0))).is_empty());
        // the clock went back: the two samples so far are dropped
        assert!(w.observe(10_000, &volume(Some(1.0))).is_empty());
        assert!(w.observe(11_000, &volume(Some(1.0))).is_empty());
        assert_eq!(w.observe(12_000, &volume(Some(1.0))).len(), 1);
    }

    #[test]
    fn junk_numbers_and_endless_disks_stay_harmless() {
        let o = Overrides {
            sustain_secs: Some(10),
            ..Overrides::default()
        };
        let mut w = PresetWatch::new(rules(&[Preset::LongQueue], o));
        let mut at = 0;
        assert!(feed(&mut w, &mut at, 30, &disk(f64::NAN, 0.0)).is_empty());
        assert!(feed(&mut w, &mut at, 30, &disk(f64::INFINITY, 0.0)).is_empty());
        let many = Reading {
            disks: (0..10_000)
                .map(|d| DiskReading {
                    disk: d,
                    queue: Some(0.0),
                    busy_percent: None,
                })
                .collect(),
            volumes: Vec::new(),
        };
        w.observe(u64::MAX, &many);
        assert!(w.series.len() <= MAX_SERIES);
        // vanished disks are forgotten
        let mut w = PresetWatch::new(w.rules.clone());
        w.observe(1_000, &disk(1.0, 0.0));
        w.observe((2 + FORGET_SECS) * 1000, &Reading::default());
        assert!(w.series.is_empty());
    }
}
