//! The "AI analysis" pane: opt-in, private by design.
//!
//! Nothing is sent unless the user has typed or loaded a key AND ticked the consent box AND
//! pressed "Analyze now" (or switched on the automatic analysis, which is off by default). The
//! key lives in memory only: never written to disk, never in `Debug` output, never in the
//! preview. The request runs on a background thread; the UI thread only polls a channel.

use crate::i18n::{t, Lang, Text};
use diskwatch_ai::{ApiConfig, RateLimiter, Transport, UreqTransport, MAX_OUTPUT_TOKENS};
use diskwatch_core::report::{analyze_with, redact, PathDetail, Redaction, Report, Thresholds};
use eframe::egui::{self, Color32, RichText, Ui};
use std::sync::mpsc::{channel, Receiver, TryRecvError};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// Minimum time between two requests, manual or automatic.
pub const MIN_REQUEST_GAP: Duration = Duration::from_secs(30);
/// Automatic analysis never runs more often than this.
pub const MIN_AUTO_INTERVAL: Duration = Duration::from_secs(5 * 60);
/// Intervals offered for the automatic analysis, in minutes.
pub const AUTO_MINUTES: [u64; 4] = [5, 10, 30, 60];

/// Everything that can be sent from the GUI, as one shareable transport.
pub type SharedTransport = Arc<dyn Transport + Send + Sync>;

/// Why nothing can be sent right now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Block {
    NoKey,
    NoConsent,
}

/// What the status line shows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Status {
    Idle,
    Running,
    /// Blocked by the rate limit; seconds to wait.
    RateLimited(u64),
    Blocked(Block),
    /// An error text, already scrubbed of the key.
    Failed(String),
    /// Finished; the time is in `AiState::last_ok`.
    Done,
}

/// Sending needs a non-blank key and the consent box.
pub fn can_send(key: &str, consent: bool) -> bool {
    block_reason(key, consent).is_none()
}

/// Whether the "Analyze now" button is enabled: sending is allowed and no request is running.
pub fn analyze_enabled(key: &str, consent: bool, busy: bool) -> bool {
    can_send(key, consent) && !busy
}

/// Whether the answer box is shown: only once there is an answer.
pub fn show_answer(answer: &str) -> bool {
    !answer.is_empty()
}

/// The first missing condition, `None` when sending is allowed.
pub fn block_reason(key: &str, consent: bool) -> Option<Block> {
    if key.trim().is_empty() {
        Some(Block::NoKey)
    } else if !consent {
        Some(Block::NoConsent)
    } else {
        None
    }
}

/// True when the automatic analysis should start now. `now` and `last` come from one monotonic
/// clock. The interval is never shorter than `MIN_AUTO_INTERVAL`. A clock that went backwards
/// is never due. With no previous run it is due at once.
pub fn auto_due(
    now: Duration,
    last: Option<Duration>,
    interval: Duration,
    enabled: bool,
    busy: bool,
) -> bool {
    if !enabled || busy {
        return false;
    }
    let interval = interval.max(MIN_AUTO_INTERVAL);
    match last {
        None => true,
        Some(l) => now.checked_sub(l).is_some_and(|e| e >= interval),
    }
}

/// Seconds still to wait before the next request is allowed (0 when allowed now).
pub fn wait_secs(now: Duration, last: Option<Duration>, min_gap: Duration) -> u64 {
    match last {
        None => 0,
        Some(l) => match now.checked_sub(l) {
            // clock went backwards: wait the whole gap
            None => min_gap.as_secs().max(1),
            Some(e) => min_gap.saturating_sub(e).as_secs_f64().ceil() as u64,
        },
    }
}

/// Replace the key (raw and trimmed) by `<redacted>`; a blank key changes nothing.
pub fn scrub_key(text: &str, key: &str) -> String {
    let mut out = text.to_string();
    for k in [key, key.trim()] {
        if !k.is_empty() {
            out = out.replace(k, "<redacted>");
        }
    }
    out
}

/// `90` -> `1 min 30 s ago`.
pub fn ago_text(secs: u64) -> String {
    if secs < 60 {
        format!("{secs} s")
    } else {
        format!("{} min {} s", secs / 60, secs % 60)
    }
}

/// A request ready to run on a worker thread. Already redacted.
struct Job {
    cfg: ApiConfig,
    report: Report,
    lang: String,
    /// The thresholds in force when the request was started (the chosen profile).
    thresholds: Thresholds,
}

impl Job {
    /// The whole request path: findings on the redacted report, request, send, parse.
    fn run(
        &self,
        transport: &dyn Transport,
        on_text: &mut dyn FnMut(&str),
    ) -> Result<String, String> {
        // The report is already redacted, so the findings quote nothing that was removed.
        let findings = analyze_with(&self.report, &self.thresholds);
        diskwatch_ai::analyze_streaming(
            &self.cfg,
            transport,
            &self.report,
            &findings,
            &self.lang,
            on_text,
        )
        .map_err(|e| e.to_string())
    }
}

type Outcome = Result<String, String>;

/// The settings a preview was built under. A preview is only shown while these still match.
#[derive(Clone, Debug, PartialEq)]
struct PreviewKey {
    paths: PathDetail,
    process_names: bool,
    model: String,
    max_tokens: u32,
    lang: String,
    /// The findings in the preview depend on the thresholds.
    thresholds: Thresholds,
}

pub struct AiState {
    /// Typed or loaded from the environment; memory only.
    pub api_key: String,
    pub model: String,
    pub max_tokens: u32,
    pub paths: PathDetail,
    pub process_names: bool,
    pub consent: bool,
    /// Thresholds of the local rules whose findings go with the report (set by the app from the
    /// chosen profile; the product defaults until then).
    pub thresholds: Thresholds,
    pub auto: bool,
    pub auto_minutes: u64,
    pub status: Status,
    pub answer: String,
    pub preview: Option<String>,
    /// Height of the box with what will be sent, as dragged (D123; memory only).
    preview_h: f32,
    /// Height of the answer box once dragged; `None` = it fills the room left in the pane.
    answer_h: Option<f32>,
    /// Settings the stored preview was built under.
    preview_key: Option<PreviewKey>,
    /// Shown when "Use ANTHROPIC_API_KEY" finds nothing.
    pub env_missing: bool,
    /// When the last request finished OK, on the app clock.
    last_ok: Option<Duration>,
    /// When the last request started (rate limit and auto timer), on the app clock.
    last_start: Option<Duration>,
    /// When the last request really started: the rate limiter's own clock, for the wait text.
    last_sent: Option<Duration>,
    limiter: RateLimiter,
    epoch: Instant,
    transport: SharedTransport,
    rx: Option<Receiver<Outcome>>,
    /// The text of the running request as far as it has arrived.
    live: Arc<Mutex<String>>,
}

impl std::fmt::Debug for AiState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AiState")
            .field("api_key", &"<redacted>")
            .field("model", &self.model)
            .field("max_tokens", &self.max_tokens)
            .field("paths", &self.paths)
            .field("process_names", &self.process_names)
            .field("consent", &self.consent)
            .field("auto", &self.auto)
            .field("status", &self.status)
            .finish_non_exhaustive()
    }
}

impl Default for AiState {
    fn default() -> Self {
        Self::with_transport(Arc::new(UreqTransport), Instant::now())
    }
}

impl AiState {
    pub fn with_transport(transport: SharedTransport, epoch: Instant) -> Self {
        let defaults = ApiConfig::new(String::new());
        let redaction = Redaction::default();
        Self {
            api_key: String::new(),
            model: defaults.model,
            max_tokens: defaults.max_tokens,
            paths: redaction.paths,
            process_names: redaction.process_names,
            consent: false,
            thresholds: Thresholds::default(),
            auto: false,
            auto_minutes: AUTO_MINUTES[1],
            status: Status::Idle,
            answer: String::new(),
            preview: None,
            preview_h: PREVIEW_H,
            answer_h: None,
            preview_key: None,
            env_missing: false,
            last_ok: None,
            last_start: None,
            last_sent: None,
            limiter: RateLimiter::new(MIN_REQUEST_GAP),
            epoch,
            transport,
            rx: None,
            live: Arc::default(),
        }
    }

    pub fn busy(&self) -> bool {
        self.rx.is_some()
    }

    /// The redaction chosen in the privacy section.
    pub fn redaction(&self) -> Redaction {
        Redaction {
            paths: self.paths,
            process_names: self.process_names,
        }
    }

    fn config(&self) -> ApiConfig {
        let mut cfg = ApiConfig::new(self.api_key.trim().to_string());
        cfg.model = self.model.trim().to_string();
        cfg.max_tokens = self.max_tokens;
        cfg
    }

    fn since_epoch(&self, now: Instant) -> Duration {
        now.saturating_duration_since(self.epoch)
    }

    /// Forget the key (and everything derived from it that could still hold it).
    pub fn forget_key(&mut self) {
        self.api_key.clear();
        self.env_missing = false;
        self.auto = false;
        self.preview = None;
        self.preview_key = None;
    }

    fn key_for(&self, lang: &str) -> PreviewKey {
        PreviewKey {
            paths: self.paths,
            process_names: self.process_names,
            model: self.model.trim().to_string(),
            max_tokens: self.max_tokens,
            lang: lang.to_string(),
            thresholds: self.thresholds.clone(),
        }
    }

    /// Build and store the preview for `report` under the current settings.
    pub fn make_preview(&mut self, report: &Report, lang: &str) {
        self.preview = Some(self.preview_for(report, lang));
        self.preview_key = Some(self.key_for(lang));
    }

    /// The stored preview, only while the settings still match the ones it was built under.
    /// A stale preview is dropped so the box never shows something other than what is sent.
    pub fn current_preview(&mut self, lang: &str) -> Option<&str> {
        if self.preview_key.as_ref() != Some(&self.key_for(lang)) {
            self.preview = None;
            self.preview_key = None;
        }
        self.preview.as_deref()
    }

    /// Fill the key from `ANTHROPIC_API_KEY`.
    pub fn use_env_key(&mut self) {
        self.use_key_from(diskwatch_ai::api_key_from_env());
    }

    fn use_key_from(&mut self, key: Option<String>) {
        match key {
            Some(k) => {
                self.api_key = k;
                self.env_missing = false;
            }
            None => self.env_missing = true,
        }
    }

    /// The exact text that would be sent for `report`, under the current settings. Needs no key
    /// and no consent (nothing is sent) and never contains the key.
    pub fn preview_for(&self, report: &Report, lang: &str) -> String {
        let cfg = self.config();
        let red = redact(report, self.redaction());
        let findings = analyze_with(&red, &self.thresholds);
        let req = diskwatch_ai::build_request(&cfg, &red, &findings, lang);
        diskwatch_ai::preview_for(&cfg, &req)
    }

    /// Start a request on a background thread. Checks, in order: key and consent, a request
    /// already running, the rate limit. Returns false (and sets the status) when nothing started.
    pub fn start(&mut self, report: &Report, lang: &str, now: Instant) -> bool {
        if let Some(b) = block_reason(&self.api_key, self.consent) {
            self.status = Status::Blocked(b);
            return false;
        }
        if self.busy() {
            return false;
        }
        let at = self.since_epoch(now);
        if !self.limiter.allow(at) {
            self.status = Status::RateLimited(wait_secs(at, self.last_sent, MIN_REQUEST_GAP));
            return false;
        }
        self.last_start = Some(at);
        self.last_sent = Some(at);
        // The preview box now shows exactly what this request sends.
        self.make_preview(report, lang);
        let job = Job {
            cfg: self.config(),
            report: redact(report, self.redaction()),
            lang: lang.to_string(),
            thresholds: self.thresholds.clone(),
        };
        let transport = Arc::clone(&self.transport);
        let (tx, rx) = channel();
        self.rx = Some(rx);
        self.status = Status::Running;
        // A new one for each request: an old worker cannot write into this answer.
        self.live = Arc::default();
        let live = Arc::clone(&self.live);
        std::thread::spawn(move || {
            // The receiver may be gone (state dropped): nothing to do then.
            let out = job.run(transport.as_ref(), &mut |t| {
                live.lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push_str(t);
            });
            let _ = tx.send(out);
        });
        true
    }

    /// Show what has arrived and collect a finished request, without blocking.
    pub fn poll(&mut self, now: Instant) {
        let Some(rx) = &self.rx else {
            return;
        };
        let out = rx.try_recv();
        // After the receive, so that a finished request has all of its text here.
        self.show_live();
        let out = match out {
            Ok(r) => r,
            Err(TryRecvError::Empty) => return,
            Err(TryRecvError::Disconnected) => Err("the worker stopped unexpectedly".to_string()),
        };
        self.finish(out, now);
    }

    /// The answer box follows the running request. Until its first text arrives the previous
    /// answer stays; after a failure the part that arrived stays.
    fn show_live(&mut self) {
        let live = self.live.lock().unwrap_or_else(PoisonError::into_inner);
        if !live.is_empty() {
            self.answer = scrub_key(&live, &self.api_key);
        }
    }

    fn finish(&mut self, out: Outcome, now: Instant) {
        self.rx = None;
        match out {
            Ok(text) => {
                self.answer = scrub_key(&text, &self.api_key);
                self.last_ok = Some(self.since_epoch(now));
                self.status = Status::Done;
            }
            Err(e) => self.status = Status::Failed(scrub_key(&e, &self.api_key)),
        }
    }

    /// Per-frame housekeeping: collect results and start the automatic analysis when due.
    /// With the display `frozen` nothing is started: the same data would be sent (and paid for)
    /// at every interval.
    pub fn tick(
        &mut self,
        now: Instant,
        report: impl FnOnce() -> Report,
        lang: &str,
        frozen: bool,
    ) {
        self.poll(now);
        if frozen {
            return;
        }
        let due = auto_due(
            self.since_epoch(now),
            self.last_start,
            Duration::from_secs(self.auto_minutes.saturating_mul(60)),
            self.auto,
            self.busy(),
        );
        if due && can_send(&self.api_key, self.consent) {
            let report = report();
            self.start(&report, lang, now);
        }
    }

    /// Switching the automatic analysis on starts its timer now: the first run is one interval
    /// later, not at once.
    pub fn set_auto(&mut self, on: bool, now: Instant) {
        if on && !self.auto {
            self.last_start = Some(self.since_epoch(now));
        }
        self.auto = on;
    }

    fn status_text(&self, lang: Lang, now: Instant, dark: bool) -> (String, Color32) {
        let p = crate::theme::Palette::of(dark);
        match &self.status {
            Status::Idle => (t(lang, Text::AiIdle).to_string(), p.idle),
            Status::Running => (t(lang, Text::AiRunning).to_string(), p.notice),
            Status::RateLimited(s) => (format!("{} ({s} s)", t(lang, Text::AiRateLimited)), p.warn),
            Status::Blocked(Block::NoKey) => (t(lang, Text::AiNeedKey).to_string(), p.warn),
            Status::Blocked(Block::NoConsent) => (t(lang, Text::AiNeedConsent).to_string(), p.warn),
            Status::Failed(e) => (format!("{}: {e}", t(lang, Text::AiError)), p.err),
            Status::Done => {
                let ago = self
                    .last_ok
                    .map(|l| ago_text(self.since_epoch(now).saturating_sub(l).as_secs()))
                    .unwrap_or_default();
                (format!("{}: {ago}", t(lang, Text::AiLastRun)), p.ok)
            }
        }
    }

    /// Draw the pane. `report` builds the current report on demand (only when needed).
    pub fn ui(&mut self, ui: &mut Ui, lang: Lang, report: &dyn Fn() -> Report) {
        let now = Instant::now();
        let code = lang.code();
        // the height of the pane itself: what the answer box can fill
        let viewport = ui.available_height();
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                let content_top = ui.cursor().top();
                ui.horizontal_wrapped(|ui| {
                    ui.label(t(lang, Text::AiKey));
                    ui.add(
                        egui::TextEdit::singleline(&mut self.api_key)
                            .password(true)
                            .desired_width(240.0)
                            .hint_text(t(lang, Text::AiKeyHint)),
                    );
                    if ui.button(t(lang, Text::AiUseEnv)).clicked() {
                        self.use_env_key();
                    }
                    if ui.button(t(lang, Text::AiForget)).clicked() {
                        self.forget_key();
                    }
                });
                if self.env_missing {
                    ui.colored_label(crate::theme::pal(ui).err, t(lang, Text::AiEnvMissing));
                }
                ui.horizontal_wrapped(|ui| {
                    ui.label(t(lang, Text::AiModel));
                    ui.add(egui::TextEdit::singleline(&mut self.model).desired_width(170.0));
                    ui.label(t(lang, Text::AiMaxTokens));
                    ui.add(
                        egui::DragValue::new(&mut self.max_tokens)
                            .range(1..=MAX_OUTPUT_TOKENS)
                            .speed(256.0),
                    );
                });
                ui.separator();
                ui.label(RichText::new(t(lang, Text::AiPrivacy)).strong());
                ui.horizontal_wrapped(|ui| {
                    ui.radio_value(
                        &mut self.paths,
                        PathDetail::None,
                        t(lang, Text::AiPathsNone),
                    );
                    ui.radio_value(
                        &mut self.paths,
                        PathDetail::Extension,
                        t(lang, Text::AiPathsExt),
                    );
                    ui.radio_value(
                        &mut self.paths,
                        PathDetail::Full,
                        t(lang, Text::AiPathsFull),
                    );
                });
                ui.checkbox(&mut self.process_names, t(lang, Text::AiProcNames));
                ui.checkbox(&mut self.consent, t(lang, Text::AiConsent));
                ui.horizontal_wrapped(|ui| {
                    if ui.button(t(lang, Text::AiPreview)).clicked() {
                        self.make_preview(&report(), code);
                    }
                    let can = analyze_enabled(&self.api_key, self.consent, self.busy());
                    if ui
                        .add_enabled(can, egui::Button::new(t(lang, Text::AiAnalyze)))
                        .clicked()
                    {
                        let r = report();
                        self.start(&r, code, now);
                    }
                });
                ui.horizontal_wrapped(|ui| {
                    let mut auto = self.auto;
                    if ui.checkbox(&mut auto, t(lang, Text::AiAuto)).changed() {
                        self.set_auto(auto, now);
                    }
                    ui.label(t(lang, Text::AiEvery));
                    for m in AUTO_MINUTES {
                        ui.selectable_value(
                            &mut self.auto_minutes,
                            m,
                            format!("{m} {}", t(lang, Text::AiMinutes)),
                        );
                    }
                });
                let (text, color) = self.status_text(lang, now, ui.visuals().dark_mode);
                ui.colored_label(color, text);
                // drops a preview built under other settings, without copying the text
                self.current_preview(code);
                if let Some(p) = &self.preview {
                    ui.separator();
                    ui.label(RichText::new(t(lang, Text::AiPreviewTitle)).strong());
                    egui::ScrollArea::vertical()
                        .id_salt("ai-preview")
                        .max_height(self.preview_h)
                        .min_scrolled_height(self.preview_h)
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            ui.add(
                                egui::TextEdit::multiline(&mut p.as_str())
                                    .font(egui::TextStyle::Monospace)
                                    .desired_width(f32::INFINITY)
                                    // the frame is the box that is resized, also around short text
                                    .min_size(egui::vec2(0.0, self.preview_h)),
                            );
                        });
                    let drag = size_handle(ui, t(lang, Text::AiPreviewTitle));
                    self.preview_h = dragged(self.preview_h, drag).unwrap_or(PREVIEW_H);
                }
                if show_answer(&self.answer) {
                    ui.separator();
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(t(lang, Text::AiAnswer)).strong());
                        if ui.small_button(t(lang, Text::AiCopy)).clicked() {
                            ui.ctx().copy_text(self.answer.clone());
                        }
                    });
                    // measured from the top of the content, so scrolling does not change it
                    let used = ui.cursor().top() - content_top;
                    let height = answer_height(self.answer_h, viewport - used - HANDLE_H * 2.0);
                    egui::ScrollArea::vertical()
                        .id_salt("ai-answer")
                        .max_height(height)
                        .min_scrolled_height(height)
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            ui.add(
                                egui::TextEdit::multiline(&mut self.answer.as_str())
                                    .id(egui::Id::new(ANSWER_ID))
                                    .desired_width(f32::INFINITY)
                                    .min_size(egui::vec2(0.0, height)),
                            );
                        });
                    let drag = size_handle(ui, t(lang, Text::AiAnswer));
                    if drag != Drag::None {
                        self.answer_h = dragged(height, drag);
                    }
                }
            });
    }
}

/// Heights of the two text boxes (D123): the preview's start, the least and most either can be,
/// the least the answer gets when it fills the pane, and the strip that is dragged.
const PREVIEW_H: f32 = 150.0;
const BOX_MIN: f32 = 60.0;
const BOX_MAX: f32 = 2000.0;
const ANSWER_MIN: f32 = 240.0;
const HANDLE_H: f32 = 12.0;
const ANSWER_ID: &str = "ai-answer-text";

/// What happened to a box's handle.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Drag {
    None,
    By(f32),
    /// A double click: back to the automatic height.
    Reset,
}

/// The height after `drag`; `None` = back to the automatic one.
fn dragged(height: f32, drag: Drag) -> Option<f32> {
    match drag {
        Drag::None => Some(height),
        Drag::By(dy) => Some((height + dy).clamp(BOX_MIN, BOX_MAX)),
        Drag::Reset => None,
    }
}

/// The answer box: what the user dragged it to, else the room left in the pane (never less than
/// `ANSWER_MIN`: a short pane scrolls instead).
fn answer_height(over: Option<f32>, room: f32) -> f32 {
    match over {
        Some(h) => h.clamp(BOX_MIN, BOX_MAX),
        None if room.is_finite() => room.clamp(ANSWER_MIN, BOX_MAX),
        None => ANSWER_MIN,
    }
}

/// The strip under a box that is dragged to change its height. `name` says which box.
fn size_handle(ui: &mut Ui, name: &str) -> Drag {
    let width = ui.available_width().clamp(8.0, BOX_MAX);
    let (rect, resp) =
        ui.allocate_exact_size(egui::vec2(width, HANDLE_H), egui::Sense::click_and_drag());
    resp.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Other, true, name));
    let visuals = ui.style().interact(&resp);
    // a line across the pane with a grip on it: the dots alone were not seen
    ui.painter()
        .hline(rect.x_range(), rect.center().y, visuals.fg_stroke);
    ui.painter().rect_filled(
        egui::Rect::from_center_size(rect.center(), egui::vec2(48.0, 6.0)),
        3.0,
        visuals.fg_stroke.color,
    );
    if resp.dragged() && resp.drag_delta().y > 0.0 {
        // the pane follows, else the strip leaves the visible area as the box grows
        ui.scroll_to_rect(rect, None);
    }
    let resp = resp.on_hover_cursor(egui::CursorIcon::ResizeVertical);
    if resp.double_clicked() {
        Drag::Reset
    } else if resp.dragged() && resp.drag_delta().y != 0.0 {
        Drag::By(resp.drag_delta().y)
    } else {
        Drag::None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_answer_fills_the_pane_until_it_is_dragged() {
        assert_eq!(answer_height(None, 500.0), 500.0);
        assert_eq!(answer_height(None, 30.0), ANSWER_MIN);
        assert_eq!(answer_height(None, -100.0), ANSWER_MIN);
        assert_eq!(answer_height(None, f32::INFINITY), ANSWER_MIN);
        assert_eq!(answer_height(Some(80.0), 500.0), 80.0);
        assert_eq!(answer_height(Some(1.0), 500.0), BOX_MIN);
    }

    #[test]
    fn the_frame_around_a_short_answer_has_the_height_of_the_box() {
        let ctx = egui::Context::default();
        let mut s = AiState {
            answer: "ok".into(),
            answer_h: Some(400.0),
            ..AiState::default()
        };
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(900.0, 900.0),
            )),
            ..Default::default()
        };
        for _ in 0..2 {
            let _ = ctx.run(input.clone(), |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| s.ui(ui, Lang::En, &Report::default));
            });
        }
        let frame = ctx
            .read_response(egui::Id::new(ANSWER_ID))
            .expect("the answer box is drawn");
        assert!(frame.rect.height() >= 399.0, "{:?}", frame.rect);
    }

    #[test]
    fn a_drag_changes_the_height_within_bounds_and_a_double_click_resets() {
        assert_eq!(dragged(150.0, Drag::None), Some(150.0));
        assert_eq!(dragged(150.0, Drag::By(40.0)), Some(190.0));
        assert_eq!(dragged(150.0, Drag::By(-500.0)), Some(BOX_MIN));
        assert_eq!(dragged(1990.0, Drag::By(500.0)), Some(BOX_MAX));
        assert_eq!(dragged(150.0, Drag::Reset), None);
    }
    use diskwatch_core::aggregate::{FileRow, ProcessRow};
    use diskwatch_core::report::DiskReport;
    use diskwatch_core::Counters;
    use std::sync::Mutex;

    const KEY: &str = "sk-ant-FAKE-secret-123";

    /// `(url, headers, body)` of one recorded request.
    type Seen = (String, Vec<(String, String)>, String);

    /// Records every request and answers with canned JSON.
    struct Fake {
        seen: Mutex<Vec<Seen>>,
        reply: Result<(u16, String), String>,
    }

    impl Fake {
        fn ok(text: &str) -> Arc<Self> {
            let body = format!(
                r#"{{"content":[{{"type":"text","text":"{text}"}}],"stop_reason":"end_turn"}}"#
            );
            Arc::new(Self {
                seen: Mutex::new(Vec::new()),
                reply: Ok((200, body)),
            })
        }
        fn failing(msg: &str) -> Arc<Self> {
            Arc::new(Self {
                seen: Mutex::new(Vec::new()),
                reply: Err(msg.to_string()),
            })
        }
        fn calls(&self) -> usize {
            self.seen.lock().unwrap().len()
        }
    }

    impl Transport for Fake {
        fn post(
            &self,
            url: &str,
            headers: &[(String, String)],
            body: &str,
            _timeout: Duration,
        ) -> Result<(u16, String), String> {
            self.seen
                .lock()
                .unwrap()
                .push((url.to_string(), headers.to_vec(), body.to_string()));
            self.reply.clone()
        }
    }

    /// Streams one piece, then waits to be told to go on, then loses the connection.
    struct Halfway(Mutex<Receiver<()>>, std::sync::mpsc::Sender<()>);

    impl Transport for Halfway {
        fn post(
            &self,
            _url: &str,
            _headers: &[(String, String)],
            _body: &str,
            _timeout: Duration,
        ) -> Result<(u16, String), String> {
            Err("only streaming is used".to_string())
        }

        fn post_streaming(
            &self,
            _url: &str,
            _headers: &[(String, String)],
            _body: &str,
            _timeout: Duration,
            on_chunk: &mut dyn FnMut(&[u8]),
        ) -> Result<(u16, String), String> {
            on_chunk(
                b"data: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"half\"}}\n",
            );
            self.1.send(()).unwrap();
            self.0.lock().unwrap().recv().unwrap();
            Err("connection lost".to_string())
        }
    }

    #[test]
    fn the_answer_shows_while_it_arrives_and_stays_after_a_failure() {
        let (go, wait_go) = channel();
        let (sent, wait_sent) = channel();
        let t0 = Instant::now();
        let transport: SharedTransport = Arc::new(Halfway(Mutex::new(wait_go), sent));
        let mut s = AiState::with_transport(transport, t0);
        s.api_key = KEY.to_string();
        s.consent = true;
        s.answer = "previous".into();
        assert!(s.start(&report(), "en", t0));
        wait_sent.recv_timeout(Duration::from_secs(10)).unwrap();
        s.poll(t0);
        assert!(s.busy());
        assert_eq!(s.answer, "half");
        go.send(()).unwrap();
        wait(&mut s, t0);
        assert_eq!(s.answer, "half");
        assert!(matches!(s.status, Status::Failed(_)));
    }

    fn report() -> Report {
        Report {
            window_secs: 5,
            etw_available: true,
            disks: vec![DiskReport {
                reconcile: None,
                volumes: Vec::new(),
                disk: 0,
                label: "C:".into(),
                read_bps: 1.0,
                write_bps: 2.0,
                queue: 0.5,
                latency_ms: 3.0,
                active_percent: Some(10.0),
                free_bytes: Some(50),
                total_bytes: Some(100),
                history: vec![(1.0, 2.0)],
                top_processes: vec![ProcessRow {
                    pid: 7,
                    process: Arc::from("secretproc.exe"),
                    counters: Counters {
                        read_bytes: 10,
                        ..Counters::default()
                    },
                }],
                top_files: vec![FileRow {
                    path: Arc::from(r"C:\Users\someone\diary.txt"),
                    pid: 7,
                    process: Arc::from("secretproc.exe"),
                    counters: Counters {
                        read_bytes: 10,
                        ..Counters::default()
                    },
                }],
            }],
            ..Report::default()
        }
    }

    fn state(fake: &Arc<Fake>) -> (AiState, Instant) {
        let t0 = Instant::now();
        let transport: SharedTransport = fake.clone();
        let mut s = AiState::with_transport(transport, t0);
        s.api_key = KEY.to_string();
        s.consent = true;
        (s, t0)
    }

    /// Wait for the worker (blocking receive, no sleeping) and handle its result.
    fn wait(s: &mut AiState, now: Instant) {
        let rx = s.rx.take().expect("a request is running");
        let out = rx.recv().expect("worker answered");
        s.finish(out, now);
    }

    #[test]
    fn defaults_are_private() {
        let s = AiState::default();
        assert_eq!(s.paths, PathDetail::None);
        assert!(s.process_names);
        assert!(!s.consent);
        assert!(!s.auto);
        assert_eq!(s.model, "claude-sonnet-5-5");
        assert!(s.api_key.is_empty());
        assert_eq!(s.status, Status::Idle);
    }

    #[test]
    fn can_send_needs_key_and_consent() {
        assert!(can_send("k", true));
        assert!(!can_send("k", false));
        assert!(!can_send("", true));
        assert!(!can_send("   ", true));
        assert_eq!(block_reason("", false), Some(Block::NoKey));
        assert_eq!(block_reason("k", false), Some(Block::NoConsent));
        assert_eq!(block_reason("k", true), None);
    }

    #[test]
    fn auto_due_boundaries() {
        let s = Duration::from_secs;
        let ten = s(600);
        // disabled or busy: never
        assert!(!auto_due(s(10_000), None, ten, false, false));
        assert!(!auto_due(s(10_000), None, ten, true, true));
        // no previous run: due
        assert!(auto_due(s(0), None, ten, true, false));
        // exactly at the interval is due, one second before is not
        assert!(auto_due(s(1000 + 600), Some(s(1000)), ten, true, false));
        assert!(!auto_due(s(1000 + 599), Some(s(1000)), ten, true, false));
        // never faster than 5 minutes, whatever the interval says
        assert!(!auto_due(s(1000 + 299), Some(s(1000)), s(1), true, false));
        assert!(auto_due(s(1000 + 300), Some(s(1000)), s(1), true, false));
        assert!(!auto_due(
            s(1000 + 299),
            Some(s(1000)),
            Duration::ZERO,
            true,
            false
        ));
        // clock went backwards
        assert!(!auto_due(s(10), Some(s(1000)), ten, true, false));
    }

    #[test]
    fn wait_secs_counts_down() {
        let s = Duration::from_secs;
        assert_eq!(wait_secs(s(5), None, s(30)), 0);
        assert_eq!(wait_secs(s(10), Some(s(0)), s(30)), 20);
        assert_eq!(wait_secs(s(30), Some(s(0)), s(30)), 0);
        assert_eq!(wait_secs(s(0), Some(s(10)), s(30)), 30); // clock went backwards
        assert_eq!(
            wait_secs(Duration::from_millis(29_500), Some(s(0)), s(30)),
            1
        );
    }

    #[test]
    fn preview_is_dropped_when_a_setting_changes() {
        let fake = Fake::ok("x");
        let (mut s, _) = state(&fake);
        s.paths = PathDetail::Full;
        s.make_preview(&report(), "en");
        assert!(s.current_preview("en").is_some());
        s.paths = PathDetail::None;
        assert!(s.current_preview("en").is_none(), "stale after paths");
        for change in 0..4 {
            s.make_preview(&report(), "en");
            assert!(s.current_preview("en").is_some());
            match change {
                0 => s.process_names = !s.process_names,
                1 => s.model.push('x'),
                2 => s.max_tokens += 1,
                _ => {}
            }
            let lang = if change == 3 { "vi" } else { "en" };
            assert!(
                s.current_preview(lang).is_none(),
                "stale after change {change}"
            );
        }
    }

    #[test]
    fn a_request_replaces_the_preview_with_what_it_sent() {
        let fake = Fake::ok("x");
        let (mut s, t0) = state(&fake);
        s.api_key = KEY.to_string();
        s.consent = true;
        s.paths = PathDetail::Full;
        s.make_preview(&report(), "en");
        s.paths = PathDetail::None; // preview is now stale
        assert!(s.start(&report(), "en", t0));
        wait(&mut s, t0);
        let shown = s
            .current_preview("en")
            .expect("preview of the sent request")
            .to_string();
        let seen = fake.seen.lock().unwrap();
        assert!(!shown.contains("diary.txt"));
        assert!(!shown.contains(KEY));
        assert!(!seen[0].2.contains("diary.txt"));
    }

    #[test]
    fn rate_limit_wait_ignores_the_auto_timer() {
        let fake = Fake::ok("x");
        let (mut s, t0) = state(&fake);
        s.api_key = KEY.to_string();
        s.consent = true;
        assert!(s.start(&report(), "en", t0)); // real request at t=0
        wait(&mut s, t0);
        s.set_auto(true, t0 + Duration::from_secs(20)); // moves the auto timer only
        let t25 = t0 + Duration::from_secs(25);
        assert!(!s.start(&report(), "en", t25));
        assert_eq!(s.status, Status::RateLimited(5));
        let t31 = t0 + Duration::from_secs(31);
        assert!(s.start(&report(), "en", t31));
    }

    #[test]
    fn redaction_follows_the_settings() {
        let mut s = AiState::default();
        assert_eq!(s.redaction(), Redaction::default());
        s.paths = PathDetail::Extension;
        s.process_names = false;
        assert_eq!(
            s.redaction(),
            Redaction {
                paths: PathDetail::Extension,
                process_names: false
            }
        );
        s.paths = PathDetail::Full;
        assert_eq!(s.redaction().paths, PathDetail::Full);
    }

    #[test]
    fn debug_never_prints_the_key() {
        let s = AiState {
            api_key: KEY.to_string(),
            ..AiState::default()
        };
        let d = format!("{s:?}");
        assert!(!d.contains(KEY), "{d}");
        assert!(!d.contains("FAKE"), "{d}");
        assert!(d.contains("<redacted>"));
    }

    #[test]
    fn preview_never_contains_the_key_and_honours_privacy() {
        let fake = Fake::ok("x");
        let (mut s, _) = state(&fake);
        let p = s.preview_for(&report(), "en");
        assert!(!p.contains(KEY), "key leaked into the preview");
        assert!(!p.contains("secret-123"));
        assert!(p.contains("claude-sonnet-5-5"));
        // default: no file names, process names kept
        assert!(!p.contains("diary.txt"), "{p}");
        assert!(p.contains("secretproc.exe"));
        s.process_names = false;
        let p = s.preview_for(&report(), "vi");
        assert!(!p.contains("secretproc.exe"), "{p}");
        s.paths = PathDetail::Full;
        let p = s.preview_for(&report(), "en");
        assert!(p.contains("diary.txt"));
        assert!(!p.contains(KEY));
        // preview sends nothing
        assert_eq!(fake.calls(), 0);
    }

    fn queued_report() -> Report {
        let mut r = report();
        r.disks[0].queue = 7.0; // a Warning under Standard (4), nothing under NVMe (8)
        r
    }

    #[test]
    fn preview_and_request_use_the_chosen_thresholds() {
        use diskwatch_core::profile::Profile;
        let fake = Fake::ok("x");
        let (mut s, t0) = state(&fake);
        let standard = s.preview_for(&queued_report(), "en");
        assert!(standard.contains("long disk queue"), "{standard}");
        s.thresholds = Profile::Nvme.thresholds();
        let nvme = s.preview_for(&queued_report(), "en");
        assert!(!nvme.contains("long disk queue"), "{nvme}");
        // the request that is really sent carries the same findings as the preview
        assert!(s.start(&queued_report(), "en", t0));
        wait(&mut s, t0);
        let body = fake.seen.lock().unwrap()[0].2.clone();
        assert!(!body.contains("long disk queue"), "{body}");
        s.thresholds = Profile::Standard.thresholds();
        let later = t0 + Duration::from_secs(600);
        assert!(s.start(&queued_report(), "en", later));
        wait(&mut s, later);
        let body = fake.seen.lock().unwrap()[1].2.clone();
        assert!(body.contains("long disk queue"), "{body}");
    }

    #[test]
    fn a_stored_preview_is_dropped_when_the_thresholds_change() {
        use diskwatch_core::profile::Profile;
        let fake = Fake::ok("x");
        let (mut s, _) = state(&fake);
        s.make_preview(&queued_report(), "en");
        assert!(s.current_preview("en").is_some());
        s.thresholds = Profile::Nvme.thresholds();
        assert!(s.current_preview("en").is_none());
    }

    #[test]
    fn preview_works_without_key_or_consent() {
        let s = AiState::default();
        assert!(!s.consent && s.api_key.is_empty());
        let p = s.preview_for(&report(), "en");
        assert!(p.contains("Endpoint"));
    }

    #[test]
    fn nothing_is_sent_without_consent_or_key() {
        let fake = Fake::ok("x");
        let (mut s, t0) = state(&fake);
        s.consent = false;
        assert!(!s.start(&report(), "en", t0));
        assert_eq!(s.status, Status::Blocked(Block::NoConsent));
        s.consent = true;
        s.api_key = "  ".to_string();
        assert!(!s.start(&report(), "en", t0));
        assert_eq!(s.status, Status::Blocked(Block::NoKey));
        assert!(!s.busy());
        assert_eq!(fake.calls(), 0);
    }

    #[test]
    fn full_request_path_with_a_fake_transport() {
        let fake = Fake::ok("All good");
        let (mut s, t0) = state(&fake);
        s.paths = PathDetail::None;
        assert!(s.start(&report(), "ja", t0));
        assert_eq!(s.status, Status::Running);
        assert!(s.busy());
        wait(&mut s, t0 + Duration::from_secs(2));
        assert_eq!(s.status, Status::Done);
        assert_eq!(s.answer, "All good");
        assert!(!s.busy());
        let seen = fake.seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        let (url, headers, body) = &seen[0];
        assert_eq!(url, "https://api.anthropic.com/v1/messages");
        assert!(headers.iter().any(|(k, v)| k == "x-api-key" && v == KEY));
        // the body is redacted: no file name, and it asks for the UI language
        assert!(!body.contains("diary.txt"), "file name left the machine");
        assert!(!body.contains(KEY));
        assert!(body.contains(diskwatch_ai::language_name("ja")));
        assert!(body.contains("claude-sonnet-5-5"));
    }

    #[test]
    fn model_and_tokens_reach_the_request() {
        let fake = Fake::ok("x");
        let (mut s, t0) = state(&fake);
        s.model = "  my-model ".to_string();
        s.max_tokens = 77;
        assert!(s.start(&report(), "en", t0));
        wait(&mut s, t0);
        let seen = fake.seen.lock().unwrap();
        assert!(seen[0].2.contains(r#""model":"my-model""#), "{}", seen[0].2);
        assert!(seen[0].2.contains(r#""max_tokens":77"#));
    }

    #[test]
    fn rate_limit_blocks_the_second_request_and_reports_the_wait() {
        let fake = Fake::ok("x");
        let (mut s, t0) = state(&fake);
        assert!(s.start(&report(), "en", t0));
        wait(&mut s, t0);
        let t1 = t0 + Duration::from_secs(10);
        assert!(!s.start(&report(), "en", t1));
        assert_eq!(s.status, Status::RateLimited(20));
        assert_eq!(fake.calls(), 1);
        // after the gap it is allowed again
        let t2 = t0 + MIN_REQUEST_GAP;
        assert!(s.start(&report(), "en", t2));
        wait(&mut s, t2);
        assert_eq!(fake.calls(), 2);
    }

    #[test]
    fn a_running_request_is_not_doubled() {
        let fake = Fake::ok("x");
        let (mut s, t0) = state(&fake);
        assert!(s.start(&report(), "en", t0));
        assert!(!s.start(&report(), "en", t0 + Duration::from_secs(100)));
        wait(&mut s, t0);
        assert_eq!(fake.calls(), 1);
    }

    #[test]
    fn errors_are_scrubbed_of_the_key() {
        let fake = Fake::failing(&format!("connect failed for {KEY} at host"));
        let (mut s, t0) = state(&fake);
        assert!(s.start(&report(), "en", t0));
        wait(&mut s, t0);
        match &s.status {
            Status::Failed(m) => {
                assert!(!m.contains(KEY), "{m}");
                assert!(m.contains("<redacted>"));
            }
            other => panic!("{other:?}"),
        }
        // our own scrub also covers a failure that slipped through
        s.finish(Err(format!("boom {KEY}")), t0);
        assert_eq!(s.status, Status::Failed("boom <redacted>".to_string()));
        // and the answer
        s.finish(Ok(format!("echo {KEY}")), t0);
        assert_eq!(s.answer, "echo <redacted>");
    }

    #[test]
    fn scrub_key_handles_blank_and_padded_keys() {
        assert_eq!(scrub_key("abc", ""), "abc");
        assert_eq!(scrub_key("abc", "  "), "abc");
        // the raw (padded) key goes first, then the trimmed one
        assert_eq!(scrub_key("a KEY b", " KEY "), "a<redacted>b");
        assert_eq!(scrub_key("xKEYy", " KEY "), "x<redacted>y");
    }

    #[test]
    fn forget_key_clears_everything_sensitive() {
        let fake = Fake::ok("x");
        let (mut s, _) = state(&fake);
        s.auto = true;
        s.preview = Some("p".into());
        s.forget_key();
        assert!(s.api_key.is_empty());
        assert!(!s.auto);
        assert!(s.preview.is_none());
        assert!(!can_send(&s.api_key, s.consent));
    }

    #[test]
    fn env_key_is_loaded_or_flagged_missing() {
        let mut s = AiState::default();
        s.use_key_from(None);
        assert!(s.env_missing);
        assert!(s.api_key.is_empty());
        s.use_key_from(Some("abc".into()));
        assert!(!s.env_missing);
        assert_eq!(s.api_key, "abc");
    }

    #[test]
    fn auto_analysis_waits_one_interval_after_it_is_switched_on() {
        let fake = Fake::ok("auto");
        let (mut s, t0) = state(&fake);
        let at = t0 + Duration::from_secs(1000);
        s.set_auto(true, at);
        s.auto_minutes = 5;
        // too early: nothing happens and the report is not even built
        s.tick(
            at + Duration::from_secs(299),
            || panic!("built too early"),
            "en",
            false,
        );
        assert!(!s.busy());
        let due = at + Duration::from_secs(300);
        // due, but the display is frozen: nothing is built or sent
        s.tick(due, || panic!("frozen"), "en", true);
        assert!(!s.busy());
        s.tick(due, report, "en", false);
        assert!(s.busy());
        wait(&mut s, due);
        assert_eq!(s.answer, "auto");
        // the next one is due one interval later, not before
        s.tick(
            due + Duration::from_secs(299),
            || panic!("built too early"),
            "en",
            false,
        );
        assert_eq!(fake.calls(), 1);
        s.tick(due + Duration::from_secs(300), report, "en", false);
        wait(&mut s, due);
        assert_eq!(fake.calls(), 2);
    }

    #[test]
    fn auto_analysis_never_sends_without_consent() {
        let fake = Fake::ok("x");
        let (mut s, t0) = state(&fake);
        s.set_auto(true, t0);
        s.consent = false;
        s.tick(
            t0 + Duration::from_secs(10_000),
            || panic!("no report needed"),
            "en",
            false,
        );
        assert!(!s.busy());
        assert_eq!(fake.calls(), 0);
    }

    #[test]
    fn poll_survives_a_vanished_worker() {
        let fake = Fake::ok("x");
        let (mut s, t0) = state(&fake);
        let (tx, rx) = channel::<Outcome>();
        drop(tx);
        s.rx = Some(rx);
        s.poll(t0);
        assert!(!s.busy());
        assert!(matches!(s.status, Status::Failed(_)));
    }

    #[test]
    fn ago_text_formats() {
        assert_eq!(ago_text(5), "5 s");
        assert_eq!(ago_text(90), "1 min 30 s");
    }

    #[test]
    fn ago_text_switches_to_minutes_at_exactly_sixty_seconds() {
        assert_eq!(ago_text(0), "0 s");
        assert_eq!(ago_text(59), "59 s");
        assert_eq!(ago_text(60), "1 min 0 s");
        assert_eq!(ago_text(61), "1 min 1 s");
        assert_eq!(ago_text(3600), "60 min 0 s");
    }

    #[test]
    fn analyze_button_needs_key_consent_and_no_running_request() {
        for key in ["", "  ", "k"] {
            for consent in [false, true] {
                for busy in [false, true] {
                    let want = !key.trim().is_empty() && consent && !busy;
                    assert_eq!(
                        analyze_enabled(key, consent, busy),
                        want,
                        "key {key:?} consent {consent} busy {busy}"
                    );
                }
            }
        }
    }

    #[test]
    fn answer_box_is_shown_only_for_a_non_empty_answer() {
        assert!(!show_answer(""));
        assert!(show_answer("x"));
        assert!(show_answer(" "));
    }

    #[test]
    fn set_auto_starts_the_timer_only_when_switching_on() {
        let fake = Fake::ok("x");
        let (mut s, t0) = state(&fake);
        let at = t0 + Duration::from_secs(40);
        // off -> off: nothing moves
        s.set_auto(false, at);
        assert!(!s.auto);
        assert_eq!(s.last_start, None);
        // off -> on: timer starts now
        s.set_auto(true, at);
        assert!(s.auto);
        assert_eq!(s.last_start, Some(Duration::from_secs(40)));
        // on -> on: the timer is not restarted
        s.set_auto(true, t0 + Duration::from_secs(90));
        assert_eq!(s.last_start, Some(Duration::from_secs(40)));
        // on -> off: timer untouched, auto off
        s.set_auto(false, t0 + Duration::from_secs(95));
        assert!(!s.auto);
        assert_eq!(s.last_start, Some(Duration::from_secs(40)));
    }

    #[test]
    fn status_line_text_and_colour_per_state() {
        let fake = Fake::ok("x");
        let (mut s, t0) = state(&fake);
        let amber = Color32::from_rgb(230, 160, 40);
        let l = Lang::En;
        s.status = Status::Idle;
        assert_eq!(
            s.status_text(l, t0, true),
            (t(l, Text::AiIdle).to_string(), Color32::GRAY)
        );
        s.status = Status::Running;
        assert_eq!(
            s.status_text(l, t0, true),
            (t(l, Text::AiRunning).to_string(), Color32::YELLOW)
        );
        s.status = Status::RateLimited(7);
        assert_eq!(
            s.status_text(l, t0, true),
            (format!("{} (7 s)", t(l, Text::AiRateLimited)), amber)
        );
        s.status = Status::Blocked(Block::NoKey);
        assert_eq!(
            s.status_text(l, t0, true),
            (t(l, Text::AiNeedKey).to_string(), amber)
        );
        s.status = Status::Blocked(Block::NoConsent);
        assert_eq!(
            s.status_text(l, t0, true),
            (t(l, Text::AiNeedConsent).to_string(), amber)
        );
        s.status = Status::Failed("boom".into());
        assert_eq!(
            s.status_text(l, t0, true),
            (format!("{}: boom", t(l, Text::AiError)), Color32::LIGHT_RED)
        );
        let green = Color32::from_rgb(60, 200, 90);
        s.status = Status::Done;
        s.last_ok = Some(Duration::from_secs(10));
        assert_eq!(
            s.status_text(l, t0 + Duration::from_secs(100), true),
            (format!("{}: 1 min 30 s", t(l, Text::AiLastRun)), green)
        );
        // a clock before the finish time never underflows
        assert_eq!(
            s.status_text(l, t0, true).0,
            format!("{}: 0 s", t(l, Text::AiLastRun))
        );
        s.last_ok = None;
        assert_eq!(
            s.status_text(l, t0, true),
            (format!("{}: ", t(l, Text::AiLastRun)), green)
        );
        // the states are told apart
        let texts: Vec<String> = [
            Status::Idle,
            Status::Running,
            Status::Blocked(Block::NoKey),
            Status::Blocked(Block::NoConsent),
        ]
        .into_iter()
        .map(|st| {
            s.status = st;
            s.status_text(l, t0, true).0
        })
        .collect();
        for (i, a) in texts.iter().enumerate() {
            for b in &texts[i + 1..] {
                assert_ne!(a, b);
            }
        }
    }

    /// `use_env_key` reads the process environment: serialised, and restored afterwards.
    #[test]
    fn use_env_key_fills_the_key_from_the_environment() {
        static ENV: Mutex<()> = Mutex::new(());
        let _g = ENV.lock().unwrap_or_else(|p| p.into_inner());
        let old = std::env::var_os("ANTHROPIC_API_KEY");
        std::env::set_var("ANTHROPIC_API_KEY", "  sk-from-env  ");
        let mut s = AiState {
            env_missing: true,
            ..AiState::default()
        };
        s.use_env_key();
        assert_eq!(s.api_key, "sk-from-env");
        assert!(!s.env_missing);
        std::env::remove_var("ANTHROPIC_API_KEY");
        let mut s = AiState::default();
        s.use_env_key();
        assert!(s.api_key.is_empty());
        assert!(s.env_missing);
        if let Some(v) = old {
            std::env::set_var("ANTHROPIC_API_KEY", v);
        }
    }

    /// One headless frame of the real pane: the controls are really drawn.
    #[test]
    fn the_pane_draws_its_controls_and_status() {
        use eframe::egui::{RawInput, Rect, Shape};
        fn walk(s: &Shape, v: &mut Vec<String>) {
            match s {
                Shape::Text(t) => v.push(t.galley.text().to_string()),
                Shape::Vec(inner) => inner.iter().for_each(|x| walk(x, v)),
                _ => {}
            }
        }
        let fake = Fake::ok("x");
        let (mut s, _) = state(&fake);
        s.answer = "the answer".into();
        let ctx = egui::Context::default();
        // A few frames: the first one of a fresh context may be a sizing pass that draws nothing.
        let mut out = None;
        for i in 0..4 {
            let input = RawInput {
                screen_rect: Some(Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::Vec2::new(900.0, 900.0),
                )),
                time: Some(0.1 * f64::from(i + 1)),
                ..Default::default()
            };
            out = Some(ctx.run(input, |c| {
                egui::CentralPanel::default().show(c, |ui| s.ui(ui, Lang::En, &report));
            }));
        }
        let out = out.expect("frames ran");
        let mut texts = Vec::new();
        out.shapes.iter().for_each(|c| walk(&c.shape, &mut texts));
        for key in [Text::AiKey, Text::AiAnalyze, Text::AiPreview, Text::AiIdle] {
            assert!(
                texts.iter().any(|x| x == t(Lang::En, key)),
                "{key:?} not drawn: {texts:?}"
            );
        }
        assert!(texts.iter().any(|x| x == "the answer"));
        assert!(texts.iter().any(|x| x == t(Lang::En, Text::AiAnswer)));
    }
}
