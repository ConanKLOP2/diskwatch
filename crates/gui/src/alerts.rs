//! Watchdog alerts in the GUI: the banner under the top bar and the "Alerts" section of the
//! Findings pane. Titles, details and advice are phrased in the UI language from the structured
//! facts of core (`crate::alert_text`, D61); an alert without them keeps its English text.
//! Suggestions are shown as text and never executed.

use crate::alert_history::{local_time, AlertHistory, EndReason, HistoryEntry};
use crate::alert_text::{self, Advice};
use crate::alert_ux::duration_words;
use crate::findings::{disk_name, severity_color, severity_text};
use crate::i18n::{disk_title, t, Lang, Text};
use crate::source::DiskInfo;
use crate::theme::pal;
use diskwatch_core::cache::{CacheClass, CacheEvidence};
use diskwatch_core::fmt::human_bytes;
use diskwatch_core::pid_text;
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
    /// Take back a dismissal (`Watchdog::undismiss`); sent by the undo strip.
    Undismiss(String),
    /// Focus this disk's panel and filter its tables to the process name.
    ShowOnDisk { disk: u32, process: String },
}

/// Where the alert buttons send their effects: the watchdog, behind the app.
pub trait AlertSink {
    fn dismiss(&mut self, key: &str);
    fn undismiss(&mut self, key: &str);
    fn ignore(&mut self, image: &str);
    fn unignore(&mut self, image: &str);
}

/// What `apply_alert_actions` leaves for the app to do with the windows.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ActionEffects {
    /// Show the Findings pane.
    pub details: bool,
    /// Focus this disk and filter its tables to the process (the last request wins).
    pub show_on_disk: Option<(u32, String)>,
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

/// Carry out what the user pressed: dismissals and ignores go to the sink, window effects are
/// returned.
pub fn apply_alert_actions(actions: Vec<AlertAction>, sink: &mut dyn AlertSink) -> ActionEffects {
    let mut fx = ActionEffects::default();
    for a in actions {
        match a {
            AlertAction::ShowDetails => fx.details = true,
            AlertAction::Dismiss(key) => sink.dismiss(&key),
            AlertAction::Undismiss(key) => sink.undismiss(&key),
            AlertAction::Ignore(image) => sink.ignore(&image),
            AlertAction::Unignore(image) => sink.unignore(&image),
            AlertAction::ShowOnDisk { disk, process } => fx.show_on_disk = Some((disk, process)),
        }
    }
    fx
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
    /// The cache evidence of the top alert (D49), shown next to its title.
    pub cache: Option<CacheEvidence>,
    /// The alert itself: the drawing phrases it in the UI language.
    pub alert: Alert,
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
        // A detail that already starts with the process name is not prefixed a second time.
        summary: if first_line.starts_with(top.process.as_str()) {
            first_line.to_string()
        } else {
            format!("{}: {first_line}", who(top))
        },
        more: v.len().saturating_sub(1),
        cache: top.cache_served,
        alert: top.clone(),
    })
}

/// `+2 more` in the chosen language.
pub fn more_text(lang: Lang, n: usize) -> String {
    t(lang, Text::AlertMore).replace("{}", &n.to_string())
}

/// `for 7 min` (at least 1 minute) from the alert's first and last sighting.
pub fn duration_text(lang: Lang, a: &Alert) -> String {
    span_text(lang, a.first_seen_ms, a.last_seen_ms)
}

fn span_text(lang: Lang, first_ms: u64, last_ms: u64) -> String {
    let mins = (last_ms.saturating_sub(first_ms) / 60_000).max(1);
    t(lang, Text::AlertDuration).replace("{}", &mins.to_string())
}

/// `for 7 min` for a card of several alerts: from the earliest start to the latest sighting.
fn group_duration_text(lang: Lang, members: &[&Alert]) -> String {
    let first = members.iter().map(|a| a.first_seen_ms).min().unwrap_or(0);
    let last = members.iter().map(|a| a.last_seen_ms).max().unwrap_or(0);
    span_text(lang, first, last)
}

/// History entries of one process closer than this (by end time) share a card.
pub const HISTORY_GROUP_GAP_MS: u64 = 60_000;

/// `repeated_read` alerts of one process on one disk are shown as one card.
fn group_key(a: &Alert) -> Option<(&str, u32, u32)> {
    (a.code == "repeated_read").then_some((a.process.as_str(), a.pid, a.disk))
}

fn card_severity(members: &[&Alert]) -> Severity {
    members
        .iter()
        .map(|a| a.severity)
        .max()
        .unwrap_or(Severity::Info)
}

fn card_first_seen(members: &[&Alert]) -> u64 {
    members.iter().map(|a| a.first_seen_ms).min().unwrap_or(0)
}

/// Presentation only: the cards of the Alerts pane. `repeated_read` alerts that share
/// (process, pid, disk) form one card with all their alerts (two or more); every other alert is
/// a card of its own. Cards are ordered by highest severity, then earliest `first_seen_ms`,
/// then key; the members of a card by the same rule. The alerts themselves are not changed.
pub fn group_alerts(alerts: &[Alert]) -> Vec<Vec<&Alert>> {
    let mut cards: Vec<Vec<&Alert>> = Vec::new();
    for a in alerts {
        let slot = group_key(a).and_then(|k| cards.iter().position(|c| group_key(c[0]) == Some(k)));
        match slot {
            Some(i) => cards[i].push(a),
            None => cards.push(vec![a]),
        }
    }
    let order = |a: &&Alert, b: &&Alert| {
        b.severity
            .cmp(&a.severity)
            .then(a.first_seen_ms.cmp(&b.first_seen_ms))
            .then_with(|| a.key.cmp(&b.key))
    };
    for c in &mut cards {
        c.sort_by(order);
    }
    cards.sort_by(|a, b| {
        card_severity(b)
            .cmp(&card_severity(a))
            .then(card_first_seen(a).cmp(&card_first_seen(b)))
            .then_with(|| a[0].key.cmp(&b[0].key))
    });
    cards
}

/// Same grouping for finished alerts (given most recently ended first): entries of the same
/// process, pid and disk whose end times are within 60 s of the previous member join one card.
/// Cards keep the order in which their first entry appears.
pub fn group_history<'a>(ended: &[&'a HistoryEntry]) -> Vec<Vec<&'a HistoryEntry>> {
    let end = |e: &HistoryEntry| e.ended_ms.unwrap_or(e.started_ms);
    let mut cards: Vec<Vec<&'a HistoryEntry>> = Vec::new();
    for &e in ended {
        let slot = group_key(&e.alert).and_then(|k| {
            cards.iter().position(|c| {
                let last = c[c.len() - 1];
                group_key(&last.alert) == Some(k)
                    && end(last).abs_diff(end(e)) <= HISTORY_GROUP_GAP_MS
            })
        });
        match slot {
            Some(i) => cards[i].push(e),
            None => cards.push(vec![e]),
        }
    }
    cards
}

/// Fill the `{}` placeholders of `template` in order, in one pass (so a `{}` inside a value is
/// never replaced).
pub(crate) fn fill(template: &str, values: &[&str]) -> String {
    let mut parts = template.split("{}");
    let mut out = parts.next().unwrap_or("").to_string();
    for (i, rest) in parts.enumerate() {
        out.push_str(values.get(i).copied().unwrap_or(""));
        out.push_str(rest);
    }
    out
}

/// The cache evidence as one line (D49): where the reads probably came from, with the numbers.
pub fn evidence_text(lang: Lang, c: &CacheEvidence) -> String {
    match c.class {
        CacheClass::MostlyCache => fill(
            t(lang, Text::CacheMostly),
            &[
                &human_bytes(c.disk_read_bytes as f64),
                &human_bytes(c.file_read_bytes as f64),
            ],
        ),
        CacheClass::DiskBacked => t(lang, Text::CacheDisk).to_string(),
    }
}

/// The cache flag of an alert as one line. `None` when unknown. Extra information only;
/// nothing else depends on it.
pub fn cache_text(lang: Lang, a: &Alert) -> Option<String> {
    a.cache_served.as_ref().map(|c| evidence_text(lang, c))
}

/// The short form of the evidence for a header or the banner.
pub fn evidence_badge(lang: Lang, c: &CacheEvidence) -> &'static str {
    match c.class {
        CacheClass::MostlyCache => t(lang, Text::CacheBadgeMostly),
        CacheClass::DiskBacked => t(lang, Text::CacheBadgeDisk),
    }
}

/// The badge of a card of several alerts: "may have been read from the disk" as soon as one
/// member may have been (never softer than the worst member); "mostly served from the cache"
/// only when every member is known to be; nothing when that cannot be said for the whole card
/// (the lines under each file still say it per file).
pub fn group_cache_badge(lang: Lang, members: &[&Alert]) -> Option<(CacheClass, &'static str)> {
    let classes: Vec<Option<CacheClass>> = members
        .iter()
        .map(|a| a.cache_served.as_ref().map(|c| c.class))
        .collect();
    if classes.contains(&Some(CacheClass::DiskBacked)) {
        Some((CacheClass::DiskBacked, t(lang, Text::CacheBadgeDisk)))
    } else if !classes.is_empty() && classes.iter().all(|c| *c == Some(CacheClass::MostlyCache)) {
        Some((CacheClass::MostlyCache, t(lang, Text::CacheBadgeMostly)))
    } else {
        None
    }
}

/// The cache badge in a header: small, coloured by what it says, the full line on hover.
fn badge_ui(ui: &mut Ui, class: CacheClass, text: &str, full: &str) {
    let p = crate::theme::pal(ui);
    let color = match class {
        CacheClass::MostlyCache => p.cache,
        CacheClass::DiskBacked => p.warn,
    };
    ui.label(RichText::new(text).small().color(color))
        .on_hover_text(full);
}

/// `svchost.exe keeps re-reading 3 files`.
pub fn group_title(lang: Lang, members: &[&Alert]) -> String {
    let who_text = members.first().map(|a| who(a)).unwrap_or_default();
    // Fill the placeholders in one pass so a "{}" inside the process name is never replaced.
    let count = members.len().to_string();
    let mut parts = t(lang, Text::AlertGroupTitle).split("{}");
    let mut out = parts.next().unwrap_or("").to_string();
    for (i, rest) in parts.enumerate() {
        out.push_str(if i == 0 { &who_text } else { &count });
        out.push_str(rest);
    }
    out
}

/// One line per file of a group: `name: 256.0 MB read in the last minute (...)`. With params the
/// sentence is the localised detail; without, the part of core's English detail after the path.
pub fn file_line(lang: Lang, a: &Alert) -> String {
    let path = a.file.as_deref().unwrap_or("");
    let name = path.rsplit(['\\', '/']).next().unwrap_or(path);
    let rest = if a.params().is_some() {
        alert_text::detail(lang, a)
    } else {
        (!path.is_empty())
            .then(|| {
                let marker = format!("read {path} ");
                a.detail
                    .find(&marker)
                    .map(|i| a.detail[i + marker.len()..].trim().to_string())
            })
            .flatten()
            .unwrap_or_else(|| a.detail.lines().next().unwrap_or("").trim().to_string())
    };
    if name.is_empty() {
        rest
    } else {
        format!("{name}: {rest}")
    }
}

/// A card of several alerts as plain text; a card of one is `alert_text`.
pub fn alert_group_text(lang: Lang, members: &[&Alert], disks: &[DiskInfo]) -> String {
    let [first, rest @ ..] = members else {
        return String::new();
    };
    if rest.is_empty() {
        return alert_text(lang, first, disks);
    }
    let mut s = format!(
        "[{}] {} ({})\n",
        t(lang, severity_text(card_severity(members))),
        group_title(lang, members),
        group_duration_text(lang, members)
    );
    s.push_str(&format!(
        "  {}: {} (PID {})\n",
        t(lang, Text::ColProcess),
        who(first),
        pid_text(first.pid)
    ));
    s.push_str(&format!(
        "  {}: {}\n",
        t(lang, Text::ColDisk),
        disk_name(lang, Some(first.disk), disks)
    ));
    for a in members {
        s.push_str(&format!("  - {}\n", file_line(lang, a)));
        if let Some(c) = cache_text(lang, a) {
            s.push_str(&format!("    {c}\n"));
        }
    }
    for adv in alert_text::group_advice(lang, members) {
        s.push_str(&format!(
            "  {}: {}\n",
            t(lang, Text::AlertTryShort),
            adv.flat()
        ));
    }
    s
}

/// The text of the badge of a finished alert: `Was Critical`.
pub fn was_text(lang: Lang, s: Severity) -> String {
    fill(t(lang, Text::AlertWas), &[t(lang, severity_text(s))])
}

/// `Was Critical` for an alert that is over: no solid severity fill (that is for live alerts),
/// a neutral outline, the severity in the text.
fn was_badge(ui: &mut Ui, lang: Lang, s: Severity) {
    let color = crate::findings::severity_text_color(ui, s);
    egui::Frame::new()
        .stroke(ui.visuals().widgets.noninteractive.bg_stroke)
        .corner_radius(4)
        .inner_margin(egui::Margin::symmetric(5, 1))
        .show(ui, |ui| {
            ui.label(RichText::new(was_text(lang, s)).color(color).strong());
        });
}

fn tag(ui: &mut Ui, lang: Lang, s: Severity) {
    ui.label(
        RichText::new(t(lang, severity_text(s)))
            .color(Color32::BLACK)
            .background_color(severity_color(s))
            .strong(),
    );
}

/// `Hide for 1 h`: what Dismiss does, with the real snooze time.
pub fn dismiss_label(lang: Lang, snooze_secs: u64) -> String {
    fill(
        t(lang, Text::AlertDismiss),
        &[&duration_words(lang, snooze_secs)],
    )
}

/// The tooltip of the dismiss button: scope and duration, and how many alerts a card covers.
pub fn dismiss_hint(lang: Lang, snooze_secs: u64, count: usize) -> String {
    let mut s = fill(
        t(lang, Text::AlertDismissHint),
        &[&duration_words(lang, snooze_secs)],
    );
    if count > 1 {
        s.push('\n');
        s.push_str(&fill(t(lang, Text::AlertAffects), &[&count.to_string()]));
    }
    s
}

/// `svchost.exe` hosts many Windows services: ignoring it silences all of them (D61).
pub fn is_host_process(process: &str) -> bool {
    process.eq_ignore_ascii_case("svchost.exe")
}

/// `Ignore alerts for all svchost.exe (every disk)`: the real scope of the button. For the service host
/// it says so (`Ignore alerts for ALL services in svchost.exe (every disk)`).
pub fn ignore_label(lang: Lang, process: &str) -> String {
    let key = if is_host_process(process) {
        Text::AlertIgnoreHost
    } else {
        Text::AlertIgnore
    };
    fill(t(lang, key), &[process])
}

pub fn ignore_hint(lang: Lang, process: &str) -> String {
    let mut s = fill(t(lang, Text::AlertIgnoreHint), &[process]);
    if is_host_process(process) {
        s.push('\n');
        s.push_str(&fill(t(lang, Text::AlertIgnoreHostNote), &[process]));
    }
    s
}

/// The dismiss button of a banner or card; true when pressed. `count` is the number of alerts
/// it hides (more than one on a grouped card).
fn dismiss_button(ui: &mut Ui, lang: Lang, snooze_secs: u64, count: usize) -> bool {
    ui.button(dismiss_label(lang, snooze_secs))
        .on_hover_text(dismiss_hint(lang, snooze_secs, count))
        .clicked()
}

fn ignore_button(ui: &mut Ui, lang: Lang, process: &str) -> bool {
    ui.button(ignore_label(lang, process))
        .on_hover_text(ignore_hint(lang, process))
        .clicked()
}

/// `Show this process on Disk 1`: it says that it sets a filter and on which disk.
pub fn show_on_disk_label(lang: Lang, disk: u32) -> String {
    fill(t(lang, Text::ShowOnDisk), &[&disk_title(lang, disk, "")])
}

fn show_on_disk_button(ui: &mut Ui, lang: Lang, a: &Alert) -> bool {
    ui.button(show_on_disk_label(lang, a.disk))
        .on_hover_text(fill(t(lang, Text::ShowOnDiskHint), &[&a.process]))
        .clicked()
}

/// True in a window narrower than the Settings sheet's full-width limit: the group in focus then
/// gets most of the room.
pub fn is_narrow(ctx: &egui::Context) -> bool {
    ctx.screen_rect().width() < crate::settings_ui::FULL_WIDTH_BELOW
}

/// The banner keeps its description beside the other items while this much is left for it.
const SUMMARY_MIN: f32 = 150.0;
/// Width of the button of the banner's overflow menu.
const OVERFLOW_W: f32 = 28.0;

fn text_width(ui: &Ui, text: &str, style: egui::TextStyle) -> f32 {
    let font = style.resolve(ui.style());
    ui.fonts(|f| {
        f.layout_no_wrap(text.to_string(), font, Color32::WHITE)
            .size()
            .x
    })
}

/// The button of the overflow menu: three painted dots; `name` is its tooltip and accessible name.
fn overflow_button(ui: &mut Ui, name: &str) -> egui::Response {
    let size = egui::vec2(OVERFLOW_W, ui.spacing().interact_size.y);
    let (rect, r) = ui.allocate_exact_size(size, egui::Sense::click());
    r.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, true, name));
    let look = ui.style().interact(&r);
    let (fill, border, radius) = (look.weak_bg_fill, look.bg_stroke, look.corner_radius);
    let color = look.text_color();
    ui.painter()
        .rect(rect, radius, fill, border, egui::StrokeKind::Inside);
    for dx in [-5.0, 0.0, 5.0] {
        ui.painter()
            .circle_filled(rect.center() + egui::vec2(dx, 0.0), 1.7, color);
    }
    crate::settings_ui::focus_ring(ui, &pal(ui), &r, rect, 3.0);
    r.on_hover_text(name)
}

/// The description in the banner: one line, cut at the end; the whole text is its tooltip and
/// accessible name.
fn banner_summary(ui: &mut Ui, text: &str, cache: Option<&str>) {
    let line = text.split_whitespace().collect::<Vec<_>>().join(" ");
    let label = egui::Label::new(line)
        .truncate()
        .show_tooltip_when_elided(false);
    let r = ui.add(label);
    r.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Label, true, text));
    r.on_hover_text(match cache {
        Some(c) => format!("{text}\n\n{c}"),
        None => text.to_string(),
    });
}

/// The banner: one row when there is room (the description cut to what is left, D96), else the
/// buttons go on a row of their own and wrap there. "Ignore alerts" sits in the overflow menu
/// with its full wording. Returns what the user pressed.
pub fn banner_ui(ui: &mut Ui, lang: Lang, b: &Banner, snooze_secs: u64) -> Vec<AlertAction> {
    use egui::TextStyle::{Body, Button, Small};
    let mut out = Vec::new();
    let a = &b.alert;
    // With params: the localised sentences; without: core's English as it was.
    let (title, summary) = if a.params().is_some() {
        (alert_text::title(lang, a), alert_text::detail(lang, a))
    } else {
        (b.title.clone(), b.summary.clone())
    };
    let muted = pal(ui).muted;
    let cache = b
        .cache
        .map(|c| (c.class, evidence_badge(lang, &c), evidence_text(lang, &c)));
    let full_cache = cache.as_ref().map(|c| c.2.as_str());
    let more = (b.more > 0).then(|| more_text(lang, b.more));
    egui::Frame::new()
        .fill(severity_color(b.severity).gamma_multiply(0.22))
        .inner_margin(egui::Margin::symmetric(8, 4))
        .show(ui, |ui| {
            // the tint spans the window, whatever the rows hold
            ui.set_min_width(ui.available_width());
            let sp = ui.spacing().item_spacing.x;
            let button = |ui: &Ui, text: &str| {
                text_width(ui, text, Button) + ui.spacing().button_padding.x * 2.0 + sp
            };
            let avail = ui.available_width();
            let head = text_width(ui, t(lang, severity_text(b.severity)), Body)
                + text_width(ui, &title, Body)
                + sp * 2.0;
            let mut tail = button(ui, t(lang, Text::AlertDetails))
                + button(ui, &dismiss_label(lang, snooze_secs))
                + OVERFLOW_W
                + sp;
            if let Some((_, short, _)) = &cache {
                tail += text_width(ui, short, Small) + sp;
            }
            if let Some(m) = &more {
                tail += text_width(ui, m, Body) + sp;
            }
            // one spacing of slack: a row that fits by a hair must not push a button out
            let room = avail - head - tail - sp;

            let mut rest = |ui: &mut Ui| {
                if let Some((class, short, full)) = &cache {
                    badge_ui(ui, *class, short, full);
                }
                if let Some(m) = &more {
                    ui.label(RichText::new(m).color(muted));
                }
                if ui.button(t(lang, Text::AlertDetails)).clicked() {
                    out.push(AlertAction::ShowDetails);
                }
                if dismiss_button(ui, lang, snooze_secs, 1) {
                    out.push(AlertAction::Dismiss(b.key.clone()));
                }
                let menu = overflow_button(ui, t(lang, Text::MoreActions));
                // the menu belongs to the alert it was opened on: when another one takes the
                // banner it closes, so its entry never changes under the pointer
                let id = egui::Id::new(("banner-menu", &b.key));
                egui::Popup::menu(&menu).id(id).show(|ui| {
                    let widest = (ui.ctx().screen_rect().width() - 32.0).min(480.0);
                    ui.set_max_width(widest);
                    if ignore_button(ui, lang, &b.process) {
                        out.push(AlertAction::Ignore(b.process.clone()));
                        // a press from the keyboard or an assistive tool is no pointer
                        // click: the menu would stay open
                        ui.close();
                    }
                });
            };
            if room >= SUMMARY_MIN {
                ui.horizontal(|ui| {
                    tag(ui, lang, b.severity);
                    ui.label(RichText::new(&title).strong());
                    let size = egui::vec2(room, ui.spacing().interact_size.y);
                    let layout = egui::Layout::left_to_right(egui::Align::Center);
                    ui.allocate_ui_with_layout(size, layout, |ui| {
                        ui.set_max_width(room);
                        banner_summary(ui, &summary, full_cache);
                    });
                    rest(ui);
                });
            } else {
                if avail - head - sp >= SUMMARY_MIN {
                    // a row that does not wrap: the cut description takes what is left of it
                    ui.horizontal(|ui| {
                        tag(ui, lang, b.severity);
                        ui.label(RichText::new(&title).strong());
                        banner_summary(ui, &summary, full_cache);
                    });
                } else {
                    ui.horizontal_wrapped(|ui| {
                        tag(ui, lang, b.severity);
                        ui.add(egui::Label::new(RichText::new(&title).strong()).wrap());
                    });
                    banner_summary(ui, &summary, full_cache);
                }
                ui.horizontal_wrapped(rest);
            }
        });
    out
}

/// One alert as plain text for the clipboard: everything the card shows, in reading order.
pub fn alert_text(lang: Lang, a: &Alert, disks: &[DiskInfo]) -> String {
    let mut s = format!(
        "[{}] {} ({})\n",
        t(lang, severity_text(a.severity)),
        alert_text::title(lang, a),
        duration_text(lang, a)
    );
    s.push_str(&format!(
        "  {}: {} (PID {})\n",
        t(lang, Text::ColProcess),
        who(a),
        pid_text(a.pid)
    ));
    s.push_str(&format!(
        "  {}: {}\n",
        t(lang, Text::ColDisk),
        disk_name(lang, Some(a.disk), disks)
    ));
    // The localised sentences leave the path out: it is its own line (never in a redacted copy,
    // which has no file).
    if a.params().is_some() {
        if let Some(f) = a.file.as_deref() {
            s.push_str(&format!("  {}: {f}\n", t(lang, Text::ColFile)));
        }
    }
    for line in alert_text::detail(lang, a)
        .lines()
        .filter(|l| !l.trim().is_empty())
    {
        s.push_str(&format!("  {}\n", line.trim()));
    }
    if let Some(c) = cache_text(lang, a) {
        s.push_str(&format!("  {c}\n"));
    }
    if let Some(adv) = alert_text::advice(lang, a) {
        s.push_str(&format!(
            "  {}: {}\n",
            t(lang, Text::AlertTryShort),
            adv.flat().trim()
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
    let cards = group_alerts(alerts);
    if !cards.is_empty() {
        s.push_str(&format!(
            "== {} ({}) ==\n",
            t(lang, Text::AlertsSection),
            cards.len()
        ));
        for c in &cards {
            s.push_str(&alert_group_text(lang, c, disks));
            s.push('\n');
        }
    }
    let earlier = group_history(ended);
    if !earlier.is_empty() {
        s.push_str(&format!(
            "== {} ({}) ==\n",
            t(lang, Text::AlertsEarlier),
            earlier.len()
        ));
        for c in &earlier {
            s.push_str(&history_group_text(lang, c, disks));
            s.push('\n');
        }
    }
    s.push_str(&format!(
        "== {} ({}) ==\n",
        t(lang, Text::FindingsSection),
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
            crate::finding_text::title(lang, f, disks)
        ));
        for line in crate::finding_text::detail(lang, f)
            .lines()
            .filter(|l| !l.trim().is_empty())
        {
            s.push_str(&format!("  {}\n", line.trim()));
        }
        s.push('\n');
    }
    s.trim_end().to_string() + "\n"
}

fn end_reason_key(r: EndReason) -> Text {
    match r {
        EndReason::Cleared => Text::EndCleared,
        EndReason::Dismissed => Text::EndDismissed,
        EndReason::Ignored => Text::EndIgnored,
    }
}

/// Why a card of finished alerts ended: each distinct reason once, in member order
/// (`cleared by itself, dismissed`). An entry without a recorded reason counts as cleared.
pub fn reason_text(lang: Lang, members: &[&HistoryEntry]) -> String {
    let mut seen: Vec<EndReason> = Vec::new();
    for e in members {
        let r = e.reason.unwrap_or(EndReason::Cleared);
        if !seen.contains(&r) {
            seen.push(r);
        }
    }
    seen.iter()
        .map(|r| t(lang, end_reason_key(*r)))
        .collect::<Vec<_>>()
        .join(", ")
}

/// A finished alert as text: the alert itself plus when it started and ended and why.
pub fn history_text(lang: Lang, e: &HistoryEntry, disks: &[DiskInfo]) -> String {
    let mut a = e.alert.clone();
    a.severity = e.peak;
    let mut s = alert_text(lang, &a, disks);
    s.push_str(&format!(
        "  {}: {}\n  {}: {} ({})\n",
        t(lang, Text::AlertStarted),
        local_time(e.started_ms),
        t(lang, Text::AlertEnded),
        e.ended_ms.map(local_time).unwrap_or_default(),
        reason_text(lang, &[e])
    ));
    s
}

/// A card of finished alerts as text: one entry is `history_text`; several are the grouped
/// form with the earliest start and the latest end.
pub fn history_group_text(lang: Lang, members: &[&HistoryEntry], disks: &[DiskInfo]) -> String {
    let [first, rest @ ..] = members else {
        return String::new();
    };
    if rest.is_empty() {
        return history_text(lang, first, disks);
    }
    let alerts = history_alerts(members);
    let refs: Vec<&Alert> = alerts.iter().collect();
    let mut s = alert_group_text(lang, &refs, disks);
    s.push_str(&format!(
        "  {}: {}\n  {}: {} ({})\n",
        t(lang, Text::AlertStarted),
        local_time(history_start(members)),
        t(lang, Text::AlertEnded),
        local_time(history_end(members)),
        reason_text(lang, members)
    ));
    s
}

/// The alerts of finished entries, each carrying its peak severity.
fn history_alerts(members: &[&HistoryEntry]) -> Vec<Alert> {
    members
        .iter()
        .map(|e| {
            let mut a = e.alert.clone();
            a.severity = e.peak;
            a
        })
        .collect()
}

pub(crate) fn history_start(members: &[&HistoryEntry]) -> u64 {
    members.iter().map(|e| e.started_ms).min().unwrap_or(0)
}

pub(crate) fn history_end(members: &[&HistoryEntry]) -> u64 {
    members
        .iter()
        .map(|e| e.ended_ms.unwrap_or(e.started_ms))
        .max()
        .unwrap_or(0)
}

/// The text size of card bodies and of the secondary lines (D61: not tiny, not faint).
const BODY: f32 = 14.0;
const SECONDARY: f32 = 13.0;

/// Secondary text in the readable `muted` colour.
fn muted(color: Color32, text: impl Into<String>) -> RichText {
    RichText::new(text.into()).size(SECONDARY).color(color)
}

/// Height of the buttons that take something back (Undo, Watch again, Show again): a target
/// big enough to hit without care.
pub const RECOVERY_BTN_H: f32 = 26.0;

pub fn recovery_btn(ui: &mut Ui, text: &str) -> egui::Response {
    crate::app::tall_btn(ui, text, RECOVERY_BTN_H)
}

/// Compact (one line per card) or expanded cards, and the "all at once" request (D61). In
/// memory only. With nothing chosen a short list is shown expanded and a long one compact.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct CardView {
    /// `Some(true)` = compact, `Some(false)` = expanded, `None` = not chosen yet.
    compact: Option<bool>,
    /// Bumped by the toggle: every card applies the new mode once.
    epoch: u64,
}

/// More cards than this start compact when the user has not chosen.
const AUTO_COMPACT_ABOVE: usize = 2;

fn view_id() -> egui::Id {
    egui::Id::new("alert-card-view")
}

fn load_view(ctx: &egui::Context) -> CardView {
    ctx.data(|d| d.get_temp::<CardView>(view_id()))
        .unwrap_or_default()
}

/// Whether a card with no state of its own starts open.
fn open_by_default(v: CardView, cards: usize) -> bool {
    match v.compact {
        Some(compact) => !compact,
        None => cards <= AUTO_COMPACT_ABOVE,
    }
}

/// The collapsing state of a card: its own, unless the "all at once" button was pressed since
/// it last looked.
fn card_state(
    ctx: &egui::Context,
    id: egui::Id,
    v: CardView,
    default_open: bool,
) -> egui::collapsing_header::CollapsingState {
    let mut st =
        egui::collapsing_header::CollapsingState::load_with_default_open(ctx, id, default_open);
    let seen_id = id.with("seen-epoch");
    let seen: u64 = ctx.data(|d| d.get_temp(seen_id)).unwrap_or(0);
    if seen != v.epoch {
        if let Some(compact) = v.compact {
            st.set_open(!compact);
            st.store(ctx);
        }
        ctx.data_mut(|d| d.insert_temp(seen_id, v.epoch));
    }
    st
}

/// A click on the header text opens or closes the card (the arrow does too).
fn toggle_card(ui: &Ui, id: egui::Id, default_open: bool) {
    let mut st = egui::collapsing_header::CollapsingState::load_with_default_open(
        ui.ctx(),
        id,
        default_open,
    );
    st.toggle(ui);
    st.store(ui.ctx());
}

/// What the one-line form of a card shows.
struct Head {
    sev: Severity,
    subject: String,
    tip: String,
    disk: String,
    key: Option<String>,
    files: Option<usize>,
    span: String,
    /// A finished alert: "Was Critical" in a neutral frame instead of the live severity tag,
    /// and why it ended in the readable text colour (D62).
    ended: Option<String>,
}

/// The header row: severity, process, disk, key number, file count, how long, cache badge.
/// True when the header was clicked anywhere (it opens or closes the card).
fn header_ui(
    ui: &mut Ui,
    lang: Lang,
    h: &Head,
    badge: Option<(CacheClass, &'static str, String)>,
) -> bool {
    let m = pal(ui).muted;
    let mut clicked = false;
    let line = ui.horizontal_wrapped(|ui| {
        if h.ended.is_some() {
            was_badge(ui, lang, h.sev);
        } else {
            tag(ui, lang, h.sev);
        }
        let name = egui::Label::new(RichText::new(&h.subject).strong().size(15.0))
            .selectable(false)
            .sense(egui::Sense::click());
        clicked = ui
            .add(name)
            .on_hover_text(&h.tip)
            .on_hover_cursor(egui::CursorIcon::PointingHand)
            .clicked();
        ui.label(muted(m, &h.disk));
        if let Some(k) = &h.key {
            ui.label(RichText::new(k).strong().size(BODY));
        }
        if let Some(n) = h.files {
            ui.label(muted(
                m,
                fill(t(lang, Text::AlFilesCount), &[&n.to_string()]),
            ));
        }
        ui.label(muted(m, &h.span));
        if let Some(reason) = &h.ended {
            let body = pal(ui).body;
            ui.label(RichText::new(reason).size(SECONDARY).color(body));
        }
        if let Some((class, text, full)) = badge {
            badge_ui(ui, class, text, &full);
        }
    });
    // the whole header line opens or closes the card, not only the process name (the labels
    // and the badge keep their tooltips: they only sense hover)
    let whole = ui.interact(
        line.response.rect,
        ui.id().with("header-click"),
        egui::Sense::click(),
    );
    clicked || whole.clicked()
}

/// A body line of secondary information.
fn muted_wrapped(ui: &mut Ui, text: String) {
    let m = pal(ui).muted;
    ui.add(egui::Label::new(muted(m, text)).wrap());
}

/// What an alert says, once: the kind, the sentences with the numbers, who and where, the file.
fn alert_body_ui(ui: &mut Ui, lang: Lang, a: &Alert, disks: &[DiskInfo]) {
    if let Some(k) = alert_text::kind_line(lang, a) {
        ui.label(RichText::new(k).strong().size(BODY));
    }
    let body = pal(ui).body;
    ui.add(
        egui::Label::new(
            RichText::new(alert_text::detail(lang, a))
                .size(BODY)
                .color(body),
        )
        .wrap(),
    );
    muted_wrapped(
        ui,
        format!(
            "PID {}  ·  {}",
            pid_text(a.pid),
            disk_name(lang, Some(a.disk), disks)
        ),
    );
    if a.params().is_some() {
        if let Some(f) = a.file.as_deref() {
            muted_wrapped(ui, format!("{}: {f}", t(lang, Text::ColFile)));
        }
    }
    if let Some(c) = cache_text(lang, a) {
        cache_ui(ui, &c);
    }
}

/// "What you can try": the sentence in normal text, a command (if any) in monospace.
fn advice_ui(ui: &mut Ui, lang: Lang, advice: &[Advice]) {
    if advice.is_empty() {
        return;
    }
    let m = pal(ui).muted;
    ui.add_space(6.0);
    ui.label(muted(m, t(lang, Text::AlertTry)));
    let body = pal(ui).body;
    for adv in advice {
        ui.add(egui::Label::new(RichText::new(&adv.text).size(BODY).color(body)).wrap());
        if let Some(cmd) = &adv.command {
            egui::Frame::new()
                .fill(ui.visuals().extreme_bg_color)
                .corner_radius(4)
                .inner_margin(egui::Margin::same(6))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.add(egui::Label::new(RichText::new(cmd).monospace()).wrap());
                });
        }
    }
}

/// True while a hidden (dismissed) alert is still snoozed: "Show again" can bring it back.
pub fn still_snoozed(e: &HistoryEntry, snooze_secs: u64, now_ms: u64) -> bool {
    e.reason == Some(EndReason::Dismissed)
        && e.ended_ms
            .is_some_and(|t| now_ms < t.saturating_add(snooze_secs.saturating_mul(1000)))
}

/// "Ended alerts, this session": the finished ones, most recent first, folded by default to
/// their header, with why each ended. In memory only; `log_path` is where the alert log on
/// disk is while logging is on (`None` = nothing is written). A hidden alert that is still
/// snoozed has "Show again". Returns true when the clear button was pressed.
pub fn history_section_ui(
    ui: &mut Ui,
    lang: Lang,
    ended: &[&HistoryEntry],
    disks: &[DiskInfo],
    log_path: Option<&str>,
    snooze_secs: u64,
    out: &mut Vec<AlertAction>,
) -> bool {
    if ended.is_empty() {
        return false;
    }
    let m = pal(ui).muted;
    let now = crate::clock::now_ms();
    let mut clear = false;
    let cards = group_history(ended);
    ui.horizontal(|ui| {
        ui.heading(t(lang, Text::AlertsEarlier));
        ui.label(
            RichText::new(cards.len().to_string())
                .color(pal(ui).muted)
                .heading(),
        );
        if ui
            .small_button(t(lang, Text::ClearHistory))
            .on_hover_text(t(lang, Text::ClearHistoryHint))
            .clicked()
        {
            clear = true;
        }
    });
    ui.add(egui::Label::new(muted(m, t(lang, Text::AlertsMemoryHint))).wrap());
    ui.add(egui::Label::new(muted(m, log_line(lang, log_path))).wrap());
    ui.add_space(4.0);
    for (i, members) in cards.iter().enumerate() {
        let e = members[0];
        let alerts = history_alerts(members);
        let refs: Vec<&Alert> = alerts.iter().collect();
        let grouped = members.len() > 1;
        let peak = card_severity(&refs);
        let tip = if grouped {
            group_title(lang, &refs)
        } else {
            alert_text::title(lang, &e.alert)
        };
        let head = Head {
            sev: peak,
            subject: who(&e.alert),
            tip,
            disk: disk_title(lang, e.alert.disk, ""),
            key: alert_text::group_key_number(&refs),
            files: grouped.then_some(members.len()),
            span: format!(
                "{} → {}",
                local_time(history_start(members)),
                local_time(history_end(members)),
            ),
            ended: Some(reason_text(lang, members)),
        };
        let badge = group_cache_badge(lang, &refs).map(|(class, text)| {
            let full: Vec<String> = refs.iter().filter_map(|a| cache_text(lang, a)).collect();
            (class, text, full.join("\n"))
        });
        let again: Vec<String> = members
            .iter()
            .filter(|x| still_snoozed(x, snooze_secs, now))
            .map(|x| x.alert.key.clone())
            .collect();
        ui.push_id(("earlier", i, &e.alert.key, e.started_ms), |ui| {
            card_neutral(ui, |ui| {
                let id = ui.make_persistent_id("open");
                let mut clicked = false;
                egui::collapsing_header::CollapsingState::load_with_default_open(
                    ui.ctx(),
                    id,
                    false,
                )
                .show_header(ui, |ui| clicked = header_ui(ui, lang, &head, badge))
                .body(|ui| {
                    if grouped {
                        muted_wrapped(
                            ui,
                            format!(
                                "PID {}  ·  {}",
                                pid_text(e.alert.pid),
                                disk_name(lang, Some(e.alert.disk), disks)
                            ),
                        );
                        files_ui(ui, lang, &refs);
                    } else {
                        alert_body_ui(ui, lang, &e.alert, disks);
                    }
                    ui.add_space(6.0);
                    ui.horizontal_wrapped(|ui| {
                        if ui.button(t(lang, Text::AlertCopy)).clicked() {
                            ui.ctx().copy_text(history_group_text(lang, members, disks));
                        }
                        if !again.is_empty()
                            && recovery_btn(ui, t(lang, Text::AlShowAgain))
                                .on_hover_text(t(lang, Text::AlShowAgainHint))
                                .clicked()
                        {
                            out.extend(again.iter().cloned().map(AlertAction::Undismiss));
                        }
                    });
                });
                if clicked {
                    toggle_card(ui, id, false);
                }
            });
        });
    }
    ui.add_space(8.0);
    clear
}

/// Where the alert log is, or that there is none.
pub fn log_line(lang: Lang, log_path: Option<&str>) -> String {
    match log_path {
        Some(p) => fill(t(lang, Text::AlertsLogAt), &[p]),
        None => t(lang, Text::AlertsLogNone).to_string(),
    }
}

/// The finished alerts the user may see: none while the "Show alerts" switch is off (they are
/// still recorded, so switching it on shows them).
pub fn visible_history(enabled: bool, h: &AlertHistory) -> Vec<&HistoryEntry> {
    if enabled {
        h.ended()
    } else {
        Vec::new()
    }
}

/// "Ignored processes": each ignored image with a button that watches it again. Draws nothing
/// when the list is empty.
pub fn ignored_section_ui(ui: &mut Ui, lang: Lang, ignored: &[String], out: &mut Vec<AlertAction>) {
    if ignored.is_empty() {
        return;
    }
    let m = pal(ui).muted;
    ui.horizontal(|ui| {
        ui.heading(t(lang, Text::IgnoredSection));
        ui.label(
            RichText::new(ignored.len().to_string())
                .color(pal(ui).muted)
                .heading(),
        );
    });
    ui.add(egui::Label::new(muted(m, t(lang, Text::IgnoredHint))).wrap());
    ui.add_space(4.0);
    for image in ignored {
        ui.push_id(("ignored", image), |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new(image).strong());
                if recovery_btn(ui, t(lang, Text::Unignore)).clicked() {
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
    card_with(
        ui,
        egui::Stroke::new(1.0_f32, accent.gamma_multiply(0.7)),
        add,
    );
}

/// The card of a finished alert: a neutral border, so it cannot be mistaken for a live one.
fn card_neutral(ui: &mut Ui, add: impl FnOnce(&mut Ui)) {
    let stroke = ui.visuals().widgets.noninteractive.bg_stroke;
    card_with(ui, stroke, add);
}

fn card_with(ui: &mut Ui, stroke: egui::Stroke, add: impl FnOnce(&mut Ui)) {
    egui::Frame::new()
        .fill(ui.visuals().faint_bg_color)
        .stroke(stroke)
        .corner_radius(6)
        .inner_margin(egui::Margin::symmetric(12, 8))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add(ui);
        });
    ui.add_space(6.0);
}

/// The small cache-flag line of a card.
fn cache_ui(ui: &mut Ui, text: &str) {
    let m = pal(ui).muted;
    ui.add(egui::Label::new(muted(m, text)).wrap());
}

/// The files of a grouped card, one line each (the full path on hover).
fn files_ui(ui: &mut Ui, lang: Lang, members: &[&Alert]) {
    for a in members {
        let line = egui::Label::new(
            RichText::new(format!("•  {}", file_line(lang, a)))
                .size(BODY)
                .color(pal(ui).body),
        )
        .wrap();
        let r = ui.add(line);
        if a.params().is_some() {
            if let Some(f) = a.file.as_deref() {
                r.on_hover_text(f);
            }
        }
        if let Some(c) = cache_text(lang, a) {
            cache_ui(ui, &c);
        }
    }
}

/// One card for one alert or for several `repeated_read` alerts of one process. Its header is the
/// compact form; the body opens with the card. Dismiss applies to every alert in it, Ignore to
/// the process, "Show this process on Disk N" sets a filter there.
fn alert_card_ui(
    ui: &mut Ui,
    lang: Lang,
    members: &[&Alert],
    disks: &[DiskInfo],
    snooze_secs: u64,
    view: (CardView, bool),
    out: &mut Vec<AlertAction>,
) {
    let (view, default_open) = view;
    let first = members[0];
    let grouped = members.len() > 1;
    let sev = card_severity(members);
    let head = Head {
        sev,
        subject: who(first),
        tip: if grouped {
            group_title(lang, members)
        } else {
            alert_text::title(lang, first)
        },
        disk: disk_title(lang, first.disk, ""),
        key: alert_text::group_key_number(members),
        files: grouped.then_some(members.len()),
        span: group_duration_text(lang, members),
        ended: None,
    };
    let badge = group_cache_badge(lang, members).map(|(class, text)| {
        let full: Vec<String> = members.iter().filter_map(|a| cache_text(lang, a)).collect();
        (class, text, full.join("\n"))
    });
    ui.push_id(("alert", &first.key), |ui| {
        card(ui, sev, |ui| {
            let id = ui.make_persistent_id("open");
            let mut clicked = false;
            card_state(ui.ctx(), id, view, default_open)
                .show_header(ui, |ui| clicked = header_ui(ui, lang, &head, badge))
                .body(|ui| {
                    if grouped {
                        if let Some(k) = alert_text::kind_line(lang, first) {
                            ui.label(RichText::new(k).strong().size(BODY));
                        }
                        muted_wrapped(
                            ui,
                            format!(
                                "PID {}  ·  {}",
                                pid_text(first.pid),
                                disk_name(lang, Some(first.disk), disks)
                            ),
                        );
                        ui.add_space(2.0);
                        files_ui(ui, lang, members);
                    } else {
                        alert_body_ui(ui, lang, first, disks);
                    }
                    advice_ui(ui, lang, &alert_text::group_advice(lang, members));
                    ui.add_space(6.0);
                    ui.horizontal_wrapped(|ui| {
                        if ui.button(t(lang, Text::AlertCopy)).clicked() {
                            ui.ctx().copy_text(alert_group_text(lang, members, disks));
                        }
                        if show_on_disk_button(ui, lang, first) {
                            out.push(AlertAction::ShowOnDisk {
                                disk: first.disk,
                                process: first.process.clone(),
                            });
                        }
                        if dismiss_button(ui, lang, snooze_secs, members.len()) {
                            out.extend(members.iter().map(|a| AlertAction::Dismiss(a.key.clone())));
                        }
                        if ignore_button(ui, lang, &first.process) {
                            out.push(AlertAction::Ignore(first.process.clone()));
                        }
                    });
                });
            if clicked {
                toggle_card(ui, id, default_open);
            }
        });
    });
}

/// The "Alerts" section of the Findings pane: one collapsible card per alert, compact or
/// expanded (the button switches all of them at once), no height limit (the pane scrolls).
/// Draws nothing when `alerts` is empty.
pub fn alerts_section_ui(
    ui: &mut Ui,
    lang: Lang,
    alerts: &[Alert],
    disks: &[DiskInfo],
    snooze_secs: u64,
    out: &mut Vec<AlertAction>,
) {
    if alerts.is_empty() {
        return;
    }
    let cards = group_alerts(alerts);
    let mut view = load_view(ui.ctx());
    let default_open = open_by_default(view, cards.len());
    ui.horizontal_wrapped(|ui| {
        ui.heading(t(lang, Text::AlertsSection));
        ui.label(
            RichText::new(cards.len().to_string())
                .color(pal(ui).muted)
                .heading(),
        );
        // the button offers the other state: "Compact" while the cards open, else "Expand all"
        let label = if default_open {
            Text::AlCompact
        } else {
            Text::AlExpandAll
        };
        if recovery_btn(ui, t(lang, label))
            .on_hover_text(t(lang, Text::AlViewHint))
            .clicked()
        {
            view = CardView {
                compact: Some(default_open),
                epoch: view.epoch.wrapping_add(1),
            };
            ui.ctx().data_mut(|d| d.insert_temp(view_id(), view));
        }
    });
    ui.add_space(4.0);
    let default_open = open_by_default(view, cards.len());
    for members in &cards {
        alert_card_ui(
            ui,
            lang,
            members,
            disks,
            snooze_secs,
            (view, default_open),
            out,
        );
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
            detail: "reads 5 MB/s\nsecond line".to_string(),
            suggestion: Some("sc stop camsvc".to_string()),
            first_seen_ms: first,
            last_seen_ms: last,
            cache_served: None,
            params: None,
            top_files: Vec::new(),
            top_files_secs: 0,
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
        assert_eq!(b.summary, "svchost.exe (camsvc): reads 5 MB/s");
        assert!(!b.summary.contains('\n'));
    }

    #[test]
    fn banner_summary_does_not_repeat_the_process_name() {
        let mut a = alert("c", Severity::Critical, 0, 10);
        a.detail = "svchost.exe (camsvc, pid 4360) read a.bin 3 MB".into();
        let b = banner_model(&[a]).expect("banner");
        assert_eq!(b.summary, "svchost.exe (camsvc, pid 4360) read a.bin 3 MB");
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
            "  reads 5 MB/s",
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
            params: None,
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
        assert!(only.contains("== Findings (0) ==") && only.contains("No anomaly rule fired"));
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
            egui::CentralPanel::default().show(c, |ui| out = banner_ui(ui, Lang::En, &b, 3600));
            out
        };
        assert_eq!(
            click_nth("Hide for 1 h", 0, draw),
            [AlertAction::Dismiss("key-a".to_string())]
        );
        assert_eq!(click_nth("Details", 0, draw), [AlertAction::ShowDetails]);
    }

    #[test]
    fn the_banner_menu_closes_when_another_alert_takes_the_banner() {
        use egui_kittest::kittest::Queryable;
        let first = banner_model(&two_alerts()).unwrap();
        let shown = std::rc::Rc::new(std::cell::RefCell::new(first.clone()));
        let seen = shown.clone();
        let mut h = egui_kittest::Harness::builder()
            .with_size(Vec2::new(900.0, 300.0))
            .build_ui(move |ui| {
                banner_ui(ui, Lang::En, &seen.borrow(), 3600);
            });
        h.run_steps(3);
        h.get_by_label("More actions").click_accesskit();
        h.run_steps(3);
        let ignore = ignore_label(Lang::En, &first.process);
        assert!(h.query_by_label(&ignore).is_some(), "the menu is open");
        let other = Banner {
            key: "another".to_string(),
            process: "other.exe".to_string(),
            ..first
        };
        *shown.borrow_mut() = other;
        h.run_steps(3);
        let swapped = ignore_label(Lang::En, "other.exe");
        assert!(
            h.query_by_label(&swapped).is_none(),
            "no entry under the pointer"
        );
        assert!(h.query_by_label(&ignore).is_none());
    }

    #[test]
    fn the_banner_ignores_the_top_alert_only_through_its_overflow_menu() {
        use egui_kittest::kittest::Queryable;
        let b = banner_model(&two_alerts()).unwrap();
        let acts = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let seen = acts.clone();
        let mut h = egui_kittest::Harness::builder()
            .with_size(Vec2::new(900.0, 300.0))
            .build_ui(move |ui| {
                seen.borrow_mut().extend(banner_ui(ui, Lang::En, &b, 3600));
            });
        h.run_steps(3);
        let ignore = "Ignore alerts for all proc-a.exe (every disk)";
        assert!(
            h.query_by_label(ignore).is_none(),
            "closed menu: no long button in the banner"
        );
        h.get_by_label("More actions").click_accesskit();
        h.run_steps(3);
        assert!(acts.borrow().is_empty(), "opening the menu does nothing");
        h.get_by_label(ignore).click_accesskit();
        h.run_steps(3);
        assert_eq!(
            *acts.borrow(),
            [AlertAction::Ignore("proc-a.exe".to_string())]
        );
        assert!(h.query_by_label(ignore).is_none(), "the menu closed");
    }

    #[test]
    fn section_buttons_belong_to_their_own_alert() {
        // sorted: key-a (critical) first, key-b second
        let alerts = visible_alerts(true, &two_alerts());
        let draw = |c: &egui::Context| {
            let mut out = Vec::new();
            egui::CentralPanel::default().show(c, |ui| {
                alerts_section_ui(ui, Lang::En, &alerts, &[], 3600, &mut out);
            });
            out
        };
        assert_eq!(
            click_nth("Hide for 1 h", 1, draw),
            [AlertAction::Dismiss("key-b".to_string())]
        );
        assert_eq!(
            click_nth("Ignore alerts for all proc-b.exe (every disk)", 0, draw),
            [AlertAction::Ignore("proc-b.exe".to_string())]
        );
        assert_eq!(
            click_nth("Hide for 1 h", 0, draw),
            [AlertAction::Dismiss("key-a".to_string())]
        );
        assert_eq!(
            click_nth("Ignore alerts for all proc-a.exe (every disk)", 0, draw),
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
                    egui::CentralPanel::default().show(c, |ui| banner_ui(ui, Lang::En, &b, 3600));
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
                        alerts_section_ui(ui, Lang::En, &alerts, &[], 3600, &mut Vec::new());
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
            egui::CentralPanel::default().show(c, |ui| acts = banner_ui(ui, Lang::En, &b, 3600));
        });
        assert!(acts.is_empty());
    }

    fn rr(file: &str, pid: u32, sev: Severity, first: u64) -> Alert {
        let path = format!("C:\\Data\\{file}");
        let mut a = alert(
            &format!("repeated_read:0:p.exe:{path}"),
            sev,
            first,
            first + 5,
        );
        a.code = "repeated_read";
        a.process = "p.exe".to_string();
        a.pid = pid;
        a.label = None;
        a.detail = format!("p.exe (pid {pid}) read {path} 256.0 MB in the last minute.");
        a.file = Some(path);
        a
    }

    fn entry(a: Alert, started: u64, ended: u64) -> HistoryEntry {
        HistoryEntry {
            peak: a.severity,
            alert: a,
            started_ms: started,
            ended_ms: Some(ended),
            reason: Some(EndReason::Cleared),
            pending: None,
        }
    }

    #[test]
    fn repeated_reads_of_one_process_form_one_card_other_alerts_stay_alone() {
        let v = vec![
            rr("b.dat", 7, Severity::Warning, 200),
            alert("sus", Severity::Warning, 0, 5),
            rr("a.dat", 7, Severity::Critical, 300),
            rr("other.dat", 8, Severity::Warning, 100),
            rr("c.dat", 7, Severity::Warning, 100),
        ];
        let cards = group_alerts(&v);
        let shape: Vec<Vec<&str>> = cards
            .iter()
            .map(|c| {
                c.iter()
                    .map(|a| a.file.as_deref().unwrap_or(&a.key))
                    .collect()
            })
            .collect();
        // the group is Critical (highest member) so it comes first; members: severity desc,
        // then first_seen; then Warning cards by first_seen (sus 0, other 100)
        assert_eq!(
            shape,
            [
                vec!["C:\\Data\\a.dat", "C:\\Data\\c.dat", "C:\\Data\\b.dat"],
                vec!["sus"],
                vec!["C:\\Data\\other.dat"],
            ]
        );
        assert!(group_alerts(&[]).is_empty());
        // a lone repeated_read keeps its own card
        assert_eq!(group_alerts(&v[..1]).len(), 1);
        // same process and pid on another disk is another card
        let mut other_disk = rr("d.dat", 7, Severity::Warning, 1);
        other_disk.disk = 1;
        let two = [rr("e.dat", 7, Severity::Warning, 1), other_disk];
        assert_eq!(group_alerts(&two).len(), 2);
    }

    #[test]
    fn group_title_and_file_lines() {
        let v = vec![
            rr("a.dat", 7, Severity::Warning, 0),
            rr("b.dat", 7, Severity::Warning, 1),
        ];
        let cards = group_alerts(&v);
        assert_eq!(
            group_title(Lang::En, &cards[0]),
            "p.exe keeps re-reading 2 files"
        );
        for lang in Lang::ALL {
            let s = group_title(lang, &cards[0]);
            assert!(
                s.contains("p.exe") && s.contains('2') && !s.contains("{}"),
                "{s}"
            );
        }
        assert_eq!(
            file_line(Lang::En, &v[0]),
            "a.dat: 256.0 MB in the last minute."
        );
        let mut odd = v[0].clone();
        odd.file = None;
        odd.detail = "free text\nmore".to_string();
        assert_eq!(file_line(Lang::En, &odd), "free text");
    }

    #[test]
    fn copy_all_shows_a_group_as_one_block() {
        let v = vec![
            rr("a.dat", 7, Severity::Warning, 0),
            rr("b.dat", 7, Severity::Critical, 1),
        ];
        let s = copy_all_text(Lang::En, &v, &[], &[], &[]);
        assert!(s.contains("== Alerts (1) =="), "{s}");
        let want = [
            "[Critical] p.exe keeps re-reading 2 files (for 1 min)",
            "  Process: p.exe (PID 7)",
            "  Disk: Disk 0",
            "  - b.dat: 256.0 MB in the last minute.",
            "  - a.dat: 256.0 MB in the last minute.",
        ];
        let got: Vec<&str> = s.lines().skip(1).take(5).collect();
        assert_eq!(got, want, "{s}");
        // the (identical) advice is listed once, not once per file
        assert_eq!(s.matches("  Try: sc stop camsvc").count(), 1, "{s}");
        // one alert only: unchanged single form
        let one = copy_all_text(Lang::En, &v[..1], &[], &[], &[]);
        assert!(one.contains("[Warning] title "), "{one}");
    }

    #[test]
    fn history_groups_same_process_within_a_minute() {
        let e1 = entry(rr("a.dat", 7, Severity::Warning, 0), 0, 100_000);
        let e2 = entry(rr("b.dat", 7, Severity::Critical, 0), 0, 70_000);
        let e3 = entry(rr("c.dat", 7, Severity::Warning, 0), 0, 5_000);
        let e4 = entry(rr("z.dat", 9, Severity::Warning, 0), 0, 60_000);
        let mut e5 = entry(alert("sus", Severity::Warning, 0, 1), 0, 65_000);
        e5.alert.process = "p.exe".to_string();
        e5.alert.pid = 7;
        // most recently ended first
        let all = [&e1, &e5, &e2, &e4, &e3];
        let cards = group_history(&all);
        let keys: Vec<Vec<&str>> = cards
            .iter()
            .map(|c| c.iter().map(|e| e.alert.key.as_str()).collect())
            .collect();
        // e1+e2 (30 s apart) group; e5 is not a repeated_read; e4 is another pid;
        // e3 ended 65 s after e2: separate card
        assert_eq!(cards.len(), 4, "{keys:?}");
        assert_eq!(cards[0].len(), 2);
        assert!(cards[1..].iter().all(|c| c.len() == 1));

        let s = copy_all_text(Lang::En, &[], &[&e1, &e2], &[], &[]);
        assert!(s.contains("== Ended alerts · this session (1) =="), "{s}");
        assert!(
            s.contains("[Critical] p.exe keeps re-reading 2 files"),
            "{s}"
        );
        assert!(
            s.contains("  - a.dat: ") && s.contains("  - b.dat: "),
            "{s}"
        );
        assert!(s.contains("  Started: ") && s.contains("  Ended: "), "{s}");
        // a single entry keeps the old text
        let one = history_group_text(Lang::En, &[&e3], &[]);
        assert_eq!(one, history_text(Lang::En, &e3, &[]));
    }

    #[test]
    fn group_title_keeps_braces_in_a_process_name() {
        let mut a = rr("a.dat", 7, Severity::Warning, 0);
        a.process = "x{}y.exe".to_string();
        let b = a.clone();
        assert_eq!(
            group_title(Lang::En, &[&a, &b]),
            "x{}y.exe keeps re-reading 2 files"
        );
    }

    #[test]
    fn group_suggestions_are_distinct_and_in_order() {
        let mut a = rr("a.dat", 7, Severity::Warning, 0);
        let mut b = rr("b.dat", 7, Severity::Warning, 1);
        let mut c = rr("c.dat", 7, Severity::Warning, 2);
        a.suggestion = Some("one".into());
        b.suggestion = Some(" two ".into());
        c.suggestion = Some("one".into());
        let flat = |m: &[&Alert]| -> Vec<String> {
            alert_text::group_advice(Lang::En, m)
                .iter()
                .map(Advice::flat)
                .collect()
        };
        assert_eq!(flat(&[&a, &b, &c]), ["one", "two"]);
        c.suggestion = None;
        assert!(flat(&[&c]).is_empty());
    }

    #[test]
    fn group_buttons_dismiss_every_alert_and_ignore_the_process() {
        let v = vec![
            rr("a.dat", 7, Severity::Warning, 0),
            rr("b.dat", 7, Severity::Warning, 1),
        ];
        let draw = |c: &egui::Context| {
            let mut out = Vec::new();
            egui::CentralPanel::default().show(c, |ui| {
                alerts_section_ui(ui, Lang::En, &v, &[], 3600, &mut out);
            });
            out
        };
        let dismissed = click_nth("Hide for 1 h", 0, draw);
        assert_eq!(dismissed.len(), 2, "{dismissed:?}");
        assert!(dismissed.contains(&AlertAction::Dismiss(v[0].key.clone())));
        assert!(dismissed.contains(&AlertAction::Dismiss(v[1].key.clone())));
        assert_eq!(
            click_nth("Ignore alerts for all p.exe (every disk)", 0, draw),
            [AlertAction::Ignore("p.exe".to_string())]
        );
    }

    #[derive(Default)]
    struct Rec {
        dis: Vec<String>,
        undis: Vec<String>,
        ign: Vec<String>,
        unign: Vec<String>,
    }

    impl AlertSink for Rec {
        fn dismiss(&mut self, k: &str) {
            self.dis.push(k.to_string());
        }
        fn undismiss(&mut self, k: &str) {
            self.undis.push(k.to_string());
        }
        fn ignore(&mut self, i: &str) {
            self.ign.push(i.to_string());
        }
        fn unignore(&mut self, i: &str) {
            self.unign.push(i.to_string());
        }
    }

    #[test]
    fn apply_routes_each_action_to_its_own_callback() {
        let mut r = Rec::default();
        let fx = apply_alert_actions(
            vec![
                AlertAction::Dismiss("k1".into()),
                AlertAction::Ignore("p.exe".into()),
                AlertAction::Dismiss("k2".into()),
                AlertAction::Undismiss("k3".into()),
                AlertAction::Unignore("b.exe".into()),
            ],
            &mut r,
        );
        assert_eq!(fx, ActionEffects::default());
        assert_eq!(r.dis, ["k1", "k2"]);
        assert_eq!(r.ign, ["p.exe"]);
        assert_eq!(r.undis, ["k3"]);
        assert_eq!(r.unign, ["b.exe"]);
        let fx = apply_alert_actions(vec![AlertAction::ShowDetails], &mut Rec::default());
        assert!(fx.details && fx.show_on_disk.is_none());
        assert_eq!(
            apply_alert_actions(vec![], &mut Rec::default()),
            ActionEffects::default()
        );
    }

    #[test]
    fn show_on_disk_reaches_the_app_and_the_last_request_wins() {
        let mut r = Rec::default();
        let fx = apply_alert_actions(
            vec![
                AlertAction::ShowOnDisk {
                    disk: 0,
                    process: "a.exe".into(),
                },
                AlertAction::ShowOnDisk {
                    disk: 2,
                    process: "b.exe".into(),
                },
            ],
            &mut r,
        );
        assert_eq!(fx.show_on_disk, Some((2, "b.exe".to_string())));
        assert!(!fx.details);
        assert!(r.dis.is_empty() && r.ign.is_empty());
    }

    #[test]
    fn cards_offer_show_on_disk_for_their_own_disk_and_process() {
        let mut a = alert("k", Severity::Warning, 0, 10);
        a.disk = 3;
        a.process = "x.exe".into();
        let v = vec![a];
        let draw = |c: &egui::Context| {
            let mut out = Vec::new();
            egui::CentralPanel::default().show(c, |ui| {
                alerts_section_ui(ui, Lang::En, &v, &[], 3600, &mut out);
            });
            out
        };
        assert_eq!(
            click_nth("Show this process on Disk 3", 0, draw),
            [AlertAction::ShowOnDisk {
                disk: 3,
                process: "x.exe".into()
            }]
        );
        // grouped card
        let g = vec![
            rr("a.dat", 7, Severity::Warning, 0),
            rr("b.dat", 7, Severity::Warning, 1),
        ];
        let draw = |c: &egui::Context| {
            let mut out = Vec::new();
            egui::CentralPanel::default().show(c, |ui| {
                alerts_section_ui(ui, Lang::En, &g, &[], 3600, &mut out);
            });
            out
        };
        assert_eq!(
            click_nth(&show_on_disk_label(Lang::En, g[0].disk), 0, draw),
            [AlertAction::ShowOnDisk {
                disk: g[0].disk,
                process: "p.exe".into()
            }]
        );
    }

    #[test]
    fn button_wording_says_what_it_does_with_the_real_numbers() {
        assert_eq!(dismiss_label(Lang::En, 3600), "Hide for 1 h");
        assert_eq!(dismiss_label(Lang::En, 900), "Hide for 15 min");
        let h = dismiss_hint(Lang::En, 900, 1);
        assert!(h.contains("15 min") && h.contains("only this alert"), "{h}");
        assert!(!h.contains("covers"), "{h}");
        let g = dismiss_hint(Lang::En, 900, 4);
        assert!(g.contains("15 min") && g.contains("covers 4 alerts"), "{g}");
        // the label says the real scope: every disk, and for the service host every service
        assert_eq!(
            ignore_label(Lang::En, "svchost.exe"),
            "Ignore alerts for ALL services in svchost.exe (every disk)"
        );
        assert_eq!(
            ignore_label(Lang::En, "chrome.exe"),
            "Ignore alerts for all chrome.exe (every disk)"
        );
        let i = ignore_hint(Lang::En, "svchost.exe");
        assert!(
            i.contains("svchost.exe")
                && i.contains("Ignored processes")
                && i.contains("every disk"),
            "{i}"
        );
        // a name with braces is never treated as a placeholder
        assert_eq!(
            ignore_label(Lang::En, "a{}b.exe"),
            "Ignore alerts for all a{}b.exe (every disk)"
        );
        for lang in Lang::ALL {
            assert!(dismiss_label(lang, 3600).contains(&duration_words(lang, 3600)));
            assert!(dismiss_hint(lang, 3600, 2).contains(&duration_words(lang, 3600)));
            assert!(ignore_label(lang, "p.exe").contains("p.exe"));
        }
    }

    use super::cache_tests::{flagged, MIB};

    fn evidence(class: CacheClass) -> CacheEvidence {
        CacheEvidence {
            class,
            file_read_bytes: 1024 * MIB,
            disk_read_bytes: 100 * MIB,
        }
    }

    #[test]
    fn a_banner_with_cache_evidence_keeps_badge_and_buttons_inside() {
        use egui_kittest::kittest::{NodeT, Queryable};
        let mut a = alert("c", Severity::Critical, 0, 10);
        a.process = "svchost.exe".to_string();
        a.cache_served = Some(evidence(CacheClass::MostlyCache));
        let mut b = banner_model(&[a]).unwrap();
        b.more = 12;
        for lang in Lang::ALL {
            for width in [1296.0, 950.0, 760.0, 520.0, 360.0] {
                let drawn = b.clone();
                let mut h = egui_kittest::Harness::builder()
                    .with_size(Vec2::new(width, 300.0))
                    .build_ui(move |ui| {
                        banner_ui(ui, lang, &drawn, 3600);
                    });
                h.run_steps(3);
                let screen = h.ctx.screen_rect();
                let names = [
                    t(lang, Text::CacheBadgeMostly).to_string(),
                    t(lang, Text::AlertDetails).to_string(),
                    dismiss_label(lang, 3600),
                    t(lang, Text::MoreActions).to_string(),
                ];
                let rects = names.map(|name| {
                    let node = h.query_all_by_label(&name).next().expect("drawn");
                    let r = node.accesskit_node().bounding_box().expect("placed");
                    Rect::from_min_max(
                        Pos2::new(r.x0 as f32, r.y0 as f32),
                        Pos2::new(r.x1 as f32, r.y1 as f32),
                    )
                });
                for (i, r) in rects.iter().enumerate() {
                    assert!(screen.contains_rect(*r), "{lang:?} {width}: {r:?}");
                    for other in &rects[i + 1..] {
                        // rows may touch: only a real overlap counts
                        let inner = r.shrink(0.5);
                        assert!(
                            !inner.intersects(*other),
                            "{lang:?} {width}: {r:?} {other:?}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn banner_and_card_header_show_the_cache_evidence() {
        // banner
        let mut a = alert("c", Severity::Critical, 0, 10);
        a.cache_served = Some(evidence(CacheClass::MostlyCache));
        let b = banner_model(&[a.clone()]).unwrap();
        assert_eq!(b.cache, a.cache_served);
        let shown = |b: &Banner| {
            let ctx = egui::Context::default();
            let out = ctx.run(
                RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1400.0, 700.0))),
                    ..Default::default()
                },
                |c| {
                    egui::CentralPanel::default().show(c, |ui| banner_ui(ui, Lang::En, b, 3600));
                },
            );
            texts(&out).into_iter().map(|(t, _)| t).collect::<Vec<_>>()
        };
        let v = shown(&b);
        assert!(
            v.iter().any(|t| t == "Mostly served from the OS cache"),
            "{v:?}"
        );
        // disk-backed
        a.cache_served = Some(evidence(CacheClass::DiskBacked));
        let v = shown(&banner_model(&[a.clone()]).unwrap());
        assert!(
            v.iter().any(|t| t == "May have been read from the disk"),
            "{v:?}"
        );
        // unknown: no badge, nothing else changes
        a.cache_served = None;
        let b = banner_model(&[a]).unwrap();
        assert!(b.cache.is_none());
        let v = shown(&b);
        assert!(!v
            .iter()
            .any(|t| t.contains("OS cache") || t.contains("read from the disk")));
    }

    #[test]
    fn card_header_badge_is_never_softer_than_its_worst_member() {
        let m = flagged(CacheClass::MostlyCache, 1024 * MIB, 100 * MIB);
        let d = flagged(CacheClass::DiskBacked, MIB, 2 * MIB);
        let none = alert("n", Severity::Warning, 0, 1);
        assert_eq!(
            group_cache_badge(Lang::En, &[&m, &m]).map(|b| b.0),
            Some(CacheClass::MostlyCache)
        );
        assert_eq!(
            group_cache_badge(Lang::En, &[&m, &d]).map(|b| b.0),
            Some(CacheClass::DiskBacked)
        );
        assert_eq!(
            group_cache_badge(Lang::En, &[&d, &none]).map(|b| b.0),
            Some(CacheClass::DiskBacked)
        );
        // some unknown: cannot say "mostly cache" for the whole card
        assert_eq!(group_cache_badge(Lang::En, &[&m, &none]), None);
        assert_eq!(group_cache_badge(Lang::En, &[&none]), None);
        assert_eq!(group_cache_badge(Lang::En, &[]), None);
        assert_eq!(
            group_cache_badge(Lang::En, &[&m]).map(|b| b.0),
            Some(CacheClass::MostlyCache)
        );
    }

    #[test]
    fn card_headers_draw_the_badge_single_and_grouped() {
        let drawn = |alerts: &[Alert]| {
            let ctx = egui::Context::default();
            let mut out = None;
            for i in 0..4 {
                out = Some(ctx.run(
                    RawInput {
                        screen_rect: Some(Rect::from_min_size(
                            Pos2::ZERO,
                            Vec2::new(1400.0, 900.0),
                        )),
                        time: Some(0.1 * f64::from(i + 1)),
                        ..Default::default()
                    },
                    |c| {
                        egui::CentralPanel::default().show(c, |ui| {
                            alerts_section_ui(ui, Lang::En, alerts, &[], 3600, &mut Vec::new());
                        });
                    },
                ));
            }
            texts(&out.unwrap())
                .into_iter()
                .map(|(t, _)| t)
                .collect::<Vec<_>>()
        };
        let mut one = alert("k", Severity::Warning, 0, 10);
        one.cache_served = Some(evidence(CacheClass::DiskBacked));
        let v = drawn(&[one]);
        assert!(
            v.iter().any(|t| t == "May have been read from the disk"),
            "{v:?}"
        );
        let mut a = rr("a.dat", 7, Severity::Warning, 0);
        let mut b = rr("b.dat", 7, Severity::Warning, 1);
        a.cache_served = Some(evidence(CacheClass::MostlyCache));
        b.cache_served = Some(evidence(CacheClass::MostlyCache));
        let v = drawn(&[a, b]);
        assert!(
            v.iter().any(|t| t == "Mostly served from the OS cache"),
            "{v:?}"
        );
    }

    #[test]
    fn history_says_why_each_alert_ended() {
        let mut e1 = entry(alert("a", Severity::Warning, 0, 10), 0, 100);
        e1.reason = Some(EndReason::Dismissed);
        let mut e2 = entry(alert("b", Severity::Warning, 0, 10), 0, 200);
        e2.reason = Some(EndReason::Ignored);
        let e3 = entry(alert("c", Severity::Warning, 0, 10), 0, 300);
        assert_eq!(reason_text(Lang::En, &[&e1]), "hidden");
        assert_eq!(reason_text(Lang::En, &[&e2]), "process ignored");
        assert_eq!(reason_text(Lang::En, &[&e3]), "cleared by itself");
        assert_eq!(
            reason_text(Lang::En, &[&e1, &e3, &e1]),
            "hidden, cleared by itself"
        );
        assert!(history_text(Lang::En, &e1, &[]).contains("(hidden)"));
        let g = history_group_text(Lang::En, &[&e1, &e2], &[]);
        assert!(g.contains("(hidden, process ignored)"), "{g}");
        for lang in Lang::ALL {
            assert!(!reason_text(lang, &[&e1, &e2, &e3]).is_empty());
        }
    }

    #[test]
    fn history_section_is_labelled_memory_only_and_names_the_log() {
        let e = entry(alert("a", Severity::Warning, 0, 10), 0, 100);
        let drawn = |log: Option<&str>| {
            let ctx = egui::Context::default();
            let mut out = None;
            for i in 0..4 {
                out = Some(ctx.run(
                    RawInput {
                        screen_rect: Some(Rect::from_min_size(
                            Pos2::ZERO,
                            Vec2::new(1400.0, 900.0),
                        )),
                        time: Some(0.1 * f64::from(i + 1)),
                        ..Default::default()
                    },
                    |c| {
                        egui::CentralPanel::default().show(c, |ui| {
                            history_section_ui(
                                ui,
                                Lang::En,
                                &[&e],
                                &[],
                                log,
                                3600,
                                &mut Vec::new(),
                            );
                        });
                    },
                ));
            }
            texts(&out.unwrap())
                .into_iter()
                .map(|(t, _)| t)
                .collect::<Vec<_>>()
        };
        let v = drawn(Some(r"C:\logslerts.jsonl"));
        for want in [
            "Ended alerts · this session",
            "Kept in memory only: this list is lost when diskwatch closes.",
            r"On-disk alert log: C:\logslerts.jsonl",
            "Clear list in memory",
        ] {
            assert!(v.iter().any(|t| t == want), "{want:?} missing in {v:?}");
        }
        let v = drawn(None);
        assert!(
            v.iter()
                .any(|t| t == "The alert log is off, so nothing is kept on disk."),
            "{v:?}"
        );
        assert!(!v.iter().any(|t| t.contains("On-disk alert log")));
        // the clear button still reports the press
        let draw = |c: &egui::Context| {
            let mut cleared = false;
            egui::CentralPanel::default().show(c, |ui| {
                cleared = history_section_ui(ui, Lang::En, &[&e], &[], None, 3600, &mut Vec::new());
            });
            if cleared {
                vec![AlertAction::ShowDetails]
            } else {
                vec![]
            }
        };
        assert_eq!(click_nth("Clear list in memory", 0, draw).len(), 1);
    }

    #[test]
    fn alerts_off_hides_the_ended_list_but_the_history_kept_recording() {
        let mut h = AlertHistory::default();
        h.update(&[alert("a", Severity::Warning, 0, 10)], 5);
        h.update(&[], 6); // ended while "Show alerts" was off
        assert!(visible_history(false, &h).is_empty());
        assert_eq!(
            visible_history(true, &h).len(),
            1,
            "it is there once alerts are shown"
        );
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

    fn localised_group() -> Vec<Alert> {
        let mut a = crate::alert_text::tests::repeated(true, None);
        a.key = "k-a".into();
        a.file = Some(r"C:\d\a.bin".into());
        let mut b = a.clone();
        b.key = "k-b".into();
        b.file = Some(r"C:\d\b.bin".into());
        vec![a, b]
    }

    #[test]
    fn grouped_cards_and_their_copies_are_localised() {
        let v = localised_group();
        let refs: Vec<&Alert> = v.iter().collect();
        for lang in Lang::ALL {
            let line = file_line(lang, &v[0]);
            assert!(line.starts_with("a.bin: "), "{lang:?} {line}");
            assert!(line.contains("512.0 MB"), "{lang:?} {line}");
            assert!(
                !line.contains("camsvc"),
                "no process name in a file line: {line}"
            );
            let text = alert_group_text(lang, &refs, &[]);
            assert!(text.contains(&group_title(lang, &refs)), "{lang:?}");
            assert!(text.contains(&line), "{lang:?}");
            assert!(
                lang == Lang::En || !text.contains("keeps re-reading"),
                "{lang:?}: English left in {text}"
            );
            // one card, so the advice is not repeated per file
            assert!(alert_text::group_advice(lang, &refs).len() <= 1, "{lang:?}");
        }
        // the English file line is the sentence of core's detail without the process name
        assert_eq!(
            file_line(Lang::En, &v[0]),
            "a.bin: 512.0 MB read in the last 2 minutes (about 24 times the file size of 21.0 MB)."
        );
    }

    #[test]
    fn single_alert_and_history_copies_are_localised_and_keep_the_path_on_its_own_line() {
        let a = crate::alert_text::tests::repeated(true, None);
        for lang in Lang::ALL {
            let s = alert_text(lang, &a, &[]);
            assert!(s.contains(&alert_text::title(lang, &a)), "{lang:?}");
            assert!(s.contains(&alert_text::detail(lang, &a)), "{lang:?}");
            // the sentence has no path any more: it has a line of its own
            assert!(
                s.contains(&format!(
                    "{}: {}",
                    t(lang, Text::ColFile),
                    crate::alert_text::tests::PATH
                )),
                "{lang:?}: {s}"
            );
            let e = HistoryEntry {
                alert: a.clone(),
                peak: Severity::Critical,
                started_ms: 0,
                ended_ms: Some(60_000),
                reason: Some(EndReason::Cleared),
                pending: None,
            };
            let h = history_text(lang, &e, &[]);
            assert!(h.contains(&alert_text::detail(lang, &a)), "{lang:?}");
            assert!(h.contains(t(lang, Text::EndCleared)), "{lang:?}");
        }
        // a redacted alert has no file: no File line and no path
        let red = crate::alert_ux::redacted_alerts(std::slice::from_ref(&a));
        for lang in Lang::ALL {
            let s = alert_text(lang, &red[0], &[]);
            assert!(
                !s.contains("warp-svc") && !s.contains("Program Files"),
                "{lang:?}"
            );
            assert!(
                !s.contains(t(lang, Text::AlertTryShort)),
                "no advice when redacted"
            );
        }
    }

    #[test]
    fn ignore_says_every_disk_and_the_service_host_says_every_service() {
        for lang in Lang::ALL {
            let plain = ignore_label(lang, "chrome.exe");
            let host = ignore_label(lang, "SvcHost.exe");
            assert!(plain.contains("chrome.exe") && !plain.contains('{'));
            assert_ne!(
                plain.replace("chrome.exe", "X"),
                host.replace("SvcHost.exe", "X")
            );
            let hint = ignore_hint(lang, "svchost.exe");
            assert!(hint.contains(&fill(t(lang, Text::AlertIgnoreHostNote), &["svchost.exe"])));
            assert!(!ignore_hint(lang, "chrome.exe")
                .contains(&fill(t(lang, Text::AlertIgnoreHostNote), &["chrome.exe"])));
        }
    }

    #[test]
    fn a_copied_alert_of_an_unknown_process_shows_a_dash() {
        let mut a = rr("a.bin", diskwatch_core::NO_PID, Severity::Warning, 10);
        a.detail = String::new();
        let one = alert_text(Lang::En, &a, &[]);
        assert!(one.contains("p.exe (PID -)"), "{one}");
        let group = alert_group_text(Lang::En, &[&a, &a], &[]);
        assert!(group.contains("p.exe (PID -)"), "{group}");
    }
}

#[cfg(test)]
mod cache_tests {
    use super::tests::alert;
    use super::*;
    use diskwatch_core::cache::CacheEvidence;

    pub(super) const MIB: u64 = 1024 * 1024;

    pub(super) fn flagged(class: CacheClass, file: u64, disk: u64) -> Alert {
        let mut a = alert("k", Severity::Warning, 0, 5);
        a.cache_served = Some(CacheEvidence {
            class,
            file_read_bytes: file,
            disk_read_bytes: disk,
        });
        a
    }

    fn as_file(mut a: Alert, key: &str, name: &str) -> Alert {
        let path = format!("C:\\Data\\{name}");
        a.key = key.to_string();
        a.code = "repeated_read";
        a.process = "p.exe".to_string();
        a.file = Some(path.clone());
        a.detail = format!("p.exe (pid 4360) read {path} 5 MB in the last minute.");
        a
    }

    #[test]
    fn unknown_has_no_line_and_text_is_unchanged() {
        let a = alert("k", Severity::Warning, 0, 5);
        assert_eq!(cache_text(Lang::En, &a), None);
        assert!(!alert_text(Lang::En, &a, &[]).contains("cache"));
    }

    #[test]
    fn mostly_cache_line_has_both_numbers_in_every_language() {
        let a = flagged(CacheClass::MostlyCache, 1024 * MIB, 100 * MIB);
        assert_eq!(
            cache_text(Lang::En, &a).unwrap(),
            "Mostly served from the OS cache: the disk itself read only 100.0 MB of 1.0 GB in that time"
        );
        for lang in Lang::ALL {
            let s = cache_text(lang, &a).unwrap();
            assert!(
                s.contains("100.0 MB") && s.contains("1.0 GB"),
                "{lang:?} {s}"
            );
            assert!(!s.contains("{}"), "{lang:?} {s}");
        }
    }

    #[test]
    fn disk_backed_says_read_from_the_disk() {
        let a = flagged(CacheClass::DiskBacked, MIB, 2 * MIB);
        assert_eq!(
            cache_text(Lang::En, &a).unwrap(),
            "May have been read from the disk (the disk itself read at least half as much in that time)"
        );
        for lang in Lang::ALL {
            assert!(!cache_text(lang, &a).unwrap().trim().is_empty());
        }
    }

    #[test]
    fn copy_text_history_and_group_carry_the_line() {
        let a = flagged(CacheClass::MostlyCache, 1024 * MIB, 100 * MIB);
        let line = cache_text(Lang::En, &a).unwrap();
        assert!(alert_text(Lang::En, &a, &[]).contains(&format!("  {line}\n")));
        assert!(copy_all_text(Lang::En, std::slice::from_ref(&a), &[], &[], &[]).contains(&line));
        let e = HistoryEntry {
            peak: a.severity,
            alert: a.clone(),
            started_ms: 0,
            ended_ms: Some(1),
            reason: Some(EndReason::Cleared),
            pending: None,
        };
        assert!(history_text(Lang::En, &e, &[]).contains(&line));
        // grouped card: the line sits under its own file
        let first = as_file(a, "k1", "a.dat");
        let second = as_file(flagged(CacheClass::DiskBacked, MIB, 2 * MIB), "k2", "b.dat");
        let text = alert_group_text(Lang::En, &[&first, &second], &[]);
        let lines: Vec<&str> = text.lines().collect();
        let ia = lines
            .iter()
            .position(|l| l.starts_with("  - a.dat"))
            .unwrap();
        assert_eq!(lines[ia + 1].trim(), line, "{text}");
        let ib = lines
            .iter()
            .position(|l| l.starts_with("  - b.dat"))
            .unwrap();
        assert_eq!(
            lines[ib + 1].trim(),
            cache_text(Lang::En, &second).unwrap(),
            "{text}"
        );
    }
}
