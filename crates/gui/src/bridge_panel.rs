//! The MCP bridge section: lets an unprivileged `diskwatch mcp` (started by an AI agent) read the
//! data of this elevated app over a named pipe.
//!
//! It crosses a privilege boundary, so it is strictly opt-in: OFF at every start, nothing is
//! remembered or written to disk, and the user chooses the ceiling (path detail, process names).
//! The ceiling is enforced by the bridge server itself (`diskwatch_ipc`), whatever the client
//! asks for; this module only edits it live through the shared `BridgeLimits`.

use crate::i18n::{t, Lang, Text};
use crate::report_build::build_report;
use crate::source::HISTORY_SECS;
use crate::source::{EtwState, Snapshot, Source};
use crate::theme::secondary;
use diskwatch_core::report::{PathDetail, Report};
use diskwatch_core::watch::Alert;
use diskwatch_etw::session::NameDiag;
use diskwatch_ipc::{BridgeLimits, BridgeProvider, BridgeServer, PIPE_NAME};
use eframe::egui::{self, Ui};
use std::io;
use std::sync::{Arc, Mutex, TryLockError};
use std::time::{Duration, Instant};

/// How long a built report is served again to the pipe threads.
pub const CACHE_TTL: Duration = Duration::from_secs(1);

/// What the pipe threads may read from the app. READ-ONLY by construction: there is no way to
/// tick, dismiss or consume anything of the UI's watchdog through this trait.
pub trait BridgeSource: Send + Sync {
    fn snapshot_readonly(&self, window: u64) -> Snapshot;
    fn alerts_now(&self) -> Vec<Alert>;
    /// The alerts that cleared (fakes may leave it empty).
    fn ended_alerts(&self) -> Vec<Alert> {
        Vec::new()
    }
    /// The most seconds a window asked now can really cover, `None` when there is no own
    /// collector to ask (demo, no trace).
    fn collected_secs(&self) -> Option<u64> {
        None
    }
    fn etw_state(&self) -> EtwState;
    /// Counters about events without a file name, for a trace of this process.
    fn name_diag(&self) -> Option<NameDiag> {
        None
    }
}

impl BridgeSource for Source {
    fn snapshot_readonly(&self, window: u64) -> Snapshot {
        Source::snapshot_readonly(self, window)
    }
    fn alerts_now(&self) -> Vec<Alert> {
        Source::alerts_now(self)
    }
    fn ended_alerts(&self) -> Vec<Alert> {
        Source::ended_alerts(self)
    }
    fn collected_secs(&self) -> Option<u64> {
        Source::collected_secs(self)
    }
    fn etw_state(&self) -> EtwState {
        Source::etw_state(self)
    }
    fn name_diag(&self) -> Option<NameDiag> {
        Source::name_diag(self)
    }
}

/// Generic status text for the bridge: no paths, no error details, nothing about the user.
pub fn status_text(state: &EtwState) -> &'static str {
    match state {
        EtwState::Running => "diskwatch app: ETW running",
        EtwState::Demo => "demo data",
        EtwState::NeedsAdmin | EtwState::Failed(_) | EtwState::Helper(_) => {
            "per-disk totals only (no administrator rights)"
        }
    }
}

/// The name counters as one line of the status text: numbers only.
fn name_status(d: &NameDiag) -> String {
    format!(
        "name table drops: {}, unnamed events since the first: {}, unnamed bytes: {}, system rundown: {}",
        d.table_clears, d.unnamed_after_clear, d.unnamed_bytes, d.system
    )
}

struct Cached {
    at: Instant,
    window: u64,
    report: Report,
}

/// `BridgeProvider` over the app's data. Runs on pipe threads: reports are cached for
/// `CACHE_TTL`, only one thread builds at a time, and while one is building the others get the
/// last good report instead of piling up work.
pub struct AppProvider {
    source: Arc<dyn BridgeSource>,
    /// The update watch of the window (D115); `None` in tests and where there is none.
    update: Option<crate::updater::Handle>,
    clock: Box<dyn Fn() -> Instant + Send + Sync>,
    cache: Mutex<Option<Cached>>,
    building: Mutex<()>,
}

impl AppProvider {
    pub fn new(source: Arc<dyn BridgeSource>) -> Self {
        Self::with_clock(source, Box::new(Instant::now))
    }

    /// With an injected clock (tests).
    pub fn with_clock(
        source: Arc<dyn BridgeSource>,
        clock: Box<dyn Fn() -> Instant + Send + Sync>,
    ) -> Self {
        Self {
            source,
            update: None,
            clock,
            cache: Mutex::new(None),
            building: Mutex::new(()),
        }
    }

    /// Let an agent see and ask about the update of this window.
    pub fn with_update(mut self, update: crate::updater::Handle) -> Self {
        self.update = Some(update);
        self
    }

    fn fresh(&self, window: u64) -> Option<Report> {
        let now = (self.clock)();
        let cache = self.cache.lock().unwrap_or_else(|p| p.into_inner());
        cache
            .as_ref()
            .filter(|c| c.window == window && now.saturating_duration_since(c.at) < CACHE_TTL)
            .map(|c| c.report.clone())
    }

    /// The cached report, only when it was built for the same window: a report averaged over
    /// another window would be read by the client against the wrong one.
    fn last_good(&self, window: u64) -> Option<Report> {
        let cache = self.cache.lock().unwrap_or_else(|p| p.into_inner());
        cache
            .as_ref()
            .filter(|c| c.window == window)
            .map(|c| c.report.clone())
    }
}

impl BridgeProvider for AppProvider {
    fn update_info(&self) -> Option<diskwatch_core::update_info::UpdateInfo> {
        self.update.as_ref().map(crate::updater::Handle::info)
    }

    fn request_update(&self) -> diskwatch_core::update_info::UpdateAnswer {
        self.update.as_ref().map_or(
            diskwatch_core::update_info::UpdateAnswer::Off,
            crate::updater::Handle::ask,
        )
    }

    fn report(&self, window_secs: u64) -> Report {
        // The app keeps this many seconds of rows: dividing them by a longer window would
        // understate every rate. The report says the window it really covers.
        let mut window_secs = window_secs.clamp(1, HISTORY_SECS as u64);
        // Nor has it more than the time it has been collecting (D83).
        if let Some(collected) = self.source.collected_secs() {
            window_secs = window_secs.min(collected.max(1));
        }
        if let Some(r) = self.fresh(window_secs) {
            return r;
        }
        let _guard = match self.building.try_lock() {
            Ok(g) => g,
            Err(TryLockError::Poisoned(p)) => p.into_inner(),
            Err(TryLockError::WouldBlock) => {
                // Another pipe thread is building: serve the last good report of the SAME
                // window, wait when there is none (or it is for another window).
                if let Some(r) = self.last_good(window_secs) {
                    return r;
                }
                self.building.lock().unwrap_or_else(|p| p.into_inner())
            }
        };
        // Someone may have finished while this thread waited for the guard.
        if let Some(r) = self.fresh(window_secs) {
            return r;
        }
        let report = build_report(&self.source.snapshot_readonly(window_secs), window_secs);
        let at = (self.clock)();
        *self.cache.lock().unwrap_or_else(|p| p.into_inner()) = Some(Cached {
            at,
            window: window_secs,
            report: report.clone(),
        });
        report
    }

    fn alerts(&self) -> Vec<Alert> {
        self.source.alerts_now()
    }

    fn ended_alerts(&self) -> Vec<Alert> {
        self.source.ended_alerts()
    }

    fn status(&self) -> String {
        let state = status_text(&self.source.etw_state());
        match self.source.name_diag() {
            Some(d) => format!("{state}; {}", name_status(&d)),
            None => state.to_string(),
        }
    }
}

/// The path-detail choice shown as a radio group.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum PathChoice {
    /// No file names at all (default).
    #[default]
    None,
    Extension,
    Full,
}

impl From<PathChoice> for PathDetail {
    fn from(c: PathChoice) -> PathDetail {
        match c {
            PathChoice::None => PathDetail::None,
            PathChoice::Extension => PathDetail::Extension,
            PathChoice::Full => PathDetail::Full,
        }
    }
}

/// What the user chose for the ceiling.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BridgeSettings {
    pub paths: PathChoice,
    pub process_names: bool,
}

impl Default for BridgeSettings {
    /// The safe default: no file names, process names shared.
    fn default() -> Self {
        Self {
            paths: PathChoice::None,
            process_names: true,
        }
    }
}

impl BridgeSettings {
    pub fn limits(&self) -> BridgeLimits {
        BridgeLimits {
            paths: self.paths.into(),
            process_names: self.process_names,
        }
    }
}

/// A running server, as far as the state machine needs to know. Dropping it stops the server.
pub trait Running {
    fn connections(&self) -> usize;
}

impl Running for BridgeServer {
    fn connections(&self) -> usize {
        BridgeServer::connections(self)
    }
}

/// Starts a server. The product uses `real_start`; tests inject their own.
pub type StartFn =
    Box<dyn Fn(Arc<dyn BridgeProvider>, Arc<Mutex<BridgeLimits>>) -> io::Result<Box<dyn Running>>>;

/// Start a real bridge server on the named pipe `name` (`\\.\pipe\...`).
pub fn start_server(
    name: &str,
    provider: Arc<dyn BridgeProvider>,
    limits: Arc<Mutex<BridgeLimits>>,
) -> io::Result<BridgeServer> {
    BridgeServer::start_named(name, provider, limits)
}

/// The start function of the product (`PIPE_NAME`).
pub fn real_start() -> StartFn {
    real_start_named(PIPE_NAME.to_string())
}

/// Like `real_start` on another pipe name, so tests never touch the real one.
pub fn real_start_named(name: String) -> StartFn {
    Box::new(move |provider, limits| {
        start_server(&name, provider, limits).map(|s| Box::new(s) as Box<dyn Running>)
    })
}

/// What the status line shows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BridgeStatus {
    Off,
    Running(usize),
    Error(String),
}

/// The bridge state of the app: off at every start, nothing persisted.
pub struct BridgeState {
    pub settings: BridgeSettings,
    source: Arc<dyn BridgeSource>,
    start: StartFn,
    limits: Arc<Mutex<BridgeLimits>>,
    server: Option<Box<dyn Running>>,
    error: Option<String>,
    /// The data comes from the elevated helper (D75): nothing of it is passed on.
    blocked: bool,
    /// The update watch an agent may look at and ask about (D115).
    update: Option<crate::updater::Handle>,
}

impl BridgeState {
    /// Let a running bridge show the update status and pass on a request to the user.
    pub fn with_update(mut self, update: crate::updater::Handle) -> Self {
        self.update = Some(update);
        self
    }
}

impl BridgeState {
    pub fn new(source: Arc<dyn BridgeSource>, start: StartFn) -> Self {
        let settings = BridgeSettings::default();
        Self {
            settings,
            source,
            start,
            limits: Arc::new(Mutex::new(settings.limits())),
            server: None,
            error: None,
            blocked: false,
            update: None,
        }
    }

    /// Stop the bridge for the rest of this run: the app now shows what an elevated helper
    /// sends (D75).
    pub fn block(&mut self) {
        self.set_enabled(false);
        self.blocked = true;
    }

    pub fn blocked(&self) -> bool {
        self.blocked
    }

    /// True while a server runs. A failed start leaves this false.
    pub fn enabled(&self) -> bool {
        self.server.is_some()
    }

    /// Turn the bridge on or off. Turning on with the current ceiling; a start failure keeps the
    /// bridge off and shows the error. Turning off drops the server.
    pub fn set_enabled(&mut self, on: bool) {
        self.error = None;
        if !on {
            self.server = None;
            return;
        }
        if self.blocked || self.server.is_some() {
            return;
        }
        self.sync_limits();
        let provider: Arc<dyn BridgeProvider> = Arc::new(match &self.update {
            Some(u) => AppProvider::new(Arc::clone(&self.source)).with_update(u.clone()),
            None => AppProvider::new(Arc::clone(&self.source)),
        });
        match (self.start)(provider, Arc::clone(&self.limits)) {
            Ok(s) => self.server = Some(s),
            Err(e) => self.error = Some(e.to_string()),
        }
    }

    /// Push the settings to the live ceiling (applies to the next response).
    pub fn sync_limits(&self) {
        let wanted = self.settings.limits();
        let mut l = self.limits.lock().unwrap_or_else(|p| p.into_inner());
        if *l != wanted {
            *l = wanted;
        }
    }

    pub fn status(&self) -> BridgeStatus {
        if let Some(s) = &self.server {
            BridgeStatus::Running(s.connections())
        } else if let Some(e) = &self.error {
            BridgeStatus::Error(e.clone())
        } else {
            BridgeStatus::Off
        }
    }
}

/// How long a copy button says "Copied" (seconds of egui time).
const COPIED_SECS: f64 = 2.0;

/// One button that puts `text` on the clipboard and says so for a moment.
fn copy_button(ui: &mut Ui, lang: Lang, label: Text, text: &str) {
    let id = ui.id().with(("bridge-copied", label as usize));
    let now = ui.input(|i| i.time);
    let at: Option<f64> = ui.data(|d| d.get_temp(id));
    let recent = at.is_some_and(|t| now >= t && now - t < COPIED_SECS);
    let shown = if recent { Text::Copied } else { label };
    if ui.button(t(lang, shown)).clicked() {
        ui.ctx().copy_text(text.to_string());
        ui.data_mut(|d| d.insert_temp(id, now));
    }
    if recent {
        ui.ctx()
            .request_repaint_after(std::time::Duration::from_millis(250));
    }
}

/// The bridge pane.
pub fn bridge_ui(ui: &mut Ui, lang: Lang, st: &mut BridgeState) {
    let mut on = st.enabled();
    let allow = egui::Checkbox::new(&mut on, t(lang, Text::BridgeAllow));
    if ui.add_enabled(!st.blocked(), allow).changed() {
        st.set_enabled(on);
    }
    if st.blocked() {
        ui.colored_label(
            crate::theme::pal(ui).warn,
            t(lang, Text::BridgeBlockedByHelper),
        );
    }
    ui.colored_label(crate::theme::pal(ui).warn, t(lang, Text::BridgeWarning));
    ui.label(secondary(ui, t(lang, Text::BridgeNotSaved)));
    ui.separator();

    let mut changed = false;
    ui.label(t(lang, Text::BridgePaths));
    for (choice, text) in [
        (PathChoice::None, Text::BridgePathNone),
        (PathChoice::Extension, Text::BridgePathExt),
        (PathChoice::Full, Text::BridgePathFull),
    ] {
        changed |= ui
            .radio_value(&mut st.settings.paths, choice, t(lang, text))
            .changed();
    }
    if st.settings.paths == PathChoice::Full {
        ui.colored_label(crate::theme::pal(ui).err, t(lang, Text::BridgeFullCaution));
    }
    changed |= ui
        .checkbox(
            &mut st.settings.process_names,
            t(lang, Text::BridgeProcNames),
        )
        .changed();
    if changed {
        st.sync_limits();
    }
    ui.separator();

    match st.status() {
        BridgeStatus::Off => {
            ui.label(t(lang, Text::BridgeStatusOff));
        }
        BridgeStatus::Running(n) => {
            ui.colored_label(
                crate::theme::pal(ui).ok,
                format!(
                    "{} - {n} {}",
                    t(lang, Text::BridgeStatusRunning),
                    t(lang, Text::BridgeClients)
                ),
            );
        }
        BridgeStatus::Error(e) => {
            ui.colored_label(
                crate::theme::pal(ui).err,
                format!("{}: {e}", t(lang, Text::BridgeStatusError)),
            );
            ui.label(secondary(ui, t(lang, Text::BridgeErrorHint)));
        }
    }
    ui.separator();
    ui.label(t(lang, Text::BridgeSetup));
    let exe = crate::mcp_setup::server_exe();
    ui.horizontal_wrapped(|ui| {
        copy_button(
            ui,
            lang,
            Text::BridgeCopyCode,
            &crate::mcp_setup::claude_code_command(&exe),
        );
        copy_button(
            ui,
            lang,
            Text::BridgeCopyDesktop,
            &crate::mcp_setup::claude_desktop_config(&exe),
        );
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::{DiskInfo, DiskTables};
    use diskwatch_core::aggregate::{FileRow, ProcessRow};
    use diskwatch_core::report::Severity;
    use diskwatch_core::Counters;
    use diskwatch_ipc::BridgeClient;
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
    use std::sync::mpsc;

    fn alert(key: &str) -> Alert {
        Alert {
            key: key.into(),
            severity: Severity::Warning,
            code: "sustained_io",
            disk: 0,
            process: "svchost.exe".into(),
            pid: 4360,
            label: None,
            file: None,
            title: "t".into(),
            detail: "d".into(),
            suggestion: None,
            first_seen_ms: 0,
            last_seen_ms: 0,
            cache_served: None,
            params: None,
            top_files: Vec::new(),
            top_files_secs: 0,
        }
    }

    fn snapshot(etw: EtwState) -> Snapshot {
        let mut tables = HashMap::new();
        tables.insert(
            0,
            DiskTables {
                procs: vec![ProcessRow {
                    pid: 5,
                    process: Arc::from("p5.exe"),
                    counters: Counters {
                        read_bytes: 10,
                        ..Counters::default()
                    },
                }],
                files: vec![FileRow {
                    path: Arc::from(r"C:\secret\a.txt"),
                    pid: 5,
                    process: Arc::from("p5.exe"),
                    counters: Counters {
                        write_bytes: 10,
                        ..Counters::default()
                    },
                }],
                ..Default::default()
            },
        );
        Snapshot {
            disks: vec![DiskInfo {
                gap: None,
                volumes: Vec::new(),
                disk: 0,
                label: "C:".into(),
                read_bps: 1.0,
                write_bps: 2.0,
                queue: 0.0,
                latency_ms: 0.0,
                active_percent: None,
                space: None,
                older: Vec::new(),
                history: Vec::new(),
            }],
            tables,
            etw,
            stats: None,
            lost_events: 0,
            unnamed_events: 0,
            unmapped_events: 0,
            not_attributable: diskwatch_core::KindTally::default(),
            name_diag: None,
            unnamed_processes: Vec::new(),
            helper_late: 0,
            alerts: vec![alert("a")],
            new_alerts: vec![alert("new")],
        }
    }

    struct FakeSource {
        etw: EtwState,
        builds: AtomicUsize,
        windows: Mutex<Vec<u64>>,
        collected: Mutex<Option<u64>>,
        /// `(entered, release)`: the next build announces itself and waits.
        gate: Mutex<Option<(mpsc::Sender<()>, mpsc::Receiver<()>)>>,
    }

    impl FakeSource {
        fn new(etw: EtwState) -> Arc<FakeSource> {
            Arc::new(FakeSource {
                etw,
                builds: AtomicUsize::new(0),
                windows: Mutex::new(Vec::new()),
                collected: Mutex::new(None),
                gate: Mutex::new(None),
            })
        }
    }

    impl BridgeSource for FakeSource {
        fn snapshot_readonly(&self, window: u64) -> Snapshot {
            self.builds.fetch_add(1, Ordering::SeqCst);
            self.windows.lock().unwrap().push(window);
            let gate = self.gate.lock().unwrap().take();
            if let Some((entered, release)) = gate {
                entered.send(()).unwrap();
                release.recv().unwrap();
            }
            snapshot(self.etw.clone())
        }
        fn alerts_now(&self) -> Vec<Alert> {
            vec![alert("a")]
        }
        fn collected_secs(&self) -> Option<u64> {
            *self.collected.lock().unwrap()
        }
        fn etw_state(&self) -> EtwState {
            self.etw.clone()
        }
    }

    /// A clock the test moves by hand.
    fn manual_clock() -> (Arc<AtomicU64>, Box<dyn Fn() -> Instant + Send + Sync>) {
        let ms = Arc::new(AtomicU64::new(0));
        let base = Instant::now();
        let m = Arc::clone(&ms);
        (
            ms,
            Box::new(move || base + Duration::from_millis(m.load(Ordering::SeqCst))),
        )
    }

    /// A watchdog with one active alert and nothing else.
    struct OneAlert;

    impl crate::source::AlertEngine for OneAlert {
        fn observe(
            &mut self,
            _: u64,
            _: &diskwatch_core::Aggregator,
            _: &dyn diskwatch_core::watch::ProcessLabeler,
            _: &dyn Fn(&str) -> Option<u64>,
        ) {
        }
        fn alerts(&self) -> Vec<Alert> {
            vec![alert("live")]
        }
        fn take_new(&mut self) -> Vec<Alert> {
            Vec::new()
        }
        fn dismiss(&mut self, _: &str, _: u64) {}
        fn ignore_process(&mut self, _: &str) {}
    }

    #[test]
    fn the_bridge_reads_the_alerts_of_the_source() {
        let src = Source::demo(|_| Box::new(OneAlert));
        let alerts = BridgeSource::alerts_now(&src);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].key, "live");
    }

    #[test]
    fn a_report_covers_no_more_time_than_the_app_has_collected() {
        let fake = FakeSource::new(EtwState::Running);
        let p = AppProvider::new(fake.clone());
        *fake.collected.lock().unwrap() = Some(10);
        assert_eq!(p.report(300).window_secs, 10);
        assert_eq!(*fake.windows.lock().unwrap(), [10]);
        // a shorter window stays as asked, and more history than the app keeps changes nothing
        assert_eq!(p.report(5).window_secs, 5);
        *fake.collected.lock().unwrap() = Some(1_000);
        assert_eq!(p.report(300).window_secs, HISTORY_SECS as u64);
    }

    #[test]
    fn the_bridge_serves_the_cleared_alerts_of_the_apps_watchdog() {
        use diskwatch_core::watch::Watchdog;
        use diskwatch_core::{Aggregator, Config, IoEvent, IoKind};
        let src = Source::demo(|cfg| {
            // The app's own watchdog, shown a load that stops, on a clock of the test.
            let mut wd = Watchdog::new(cfg);
            let mut agg = Aggregator::new(Config::default());
            for sec in 1000..1600u64 {
                if sec < 1100 {
                    agg.record(&IoEvent {
                        ts_ms: sec * 1000,
                        disk: 0,
                        pid: 1,
                        process: "a.exe".into(),
                        file: Some(r"C:\a.bin".into()),
                        kind: IoKind::Write,
                        bytes: 64 * 1024 * 1024,
                        latency_us: None,
                        volume: None,
                    });
                }
                wd.observe((sec + 1) * 1000, &agg, &crate::source::DemoLabeler, &|_| {
                    None
                });
            }
            Box::new(wd)
        });
        let p = AppProvider::new(Arc::new(src));
        assert!(p.alerts().is_empty());
        let ended = p.ended_alerts();
        assert_eq!(ended.len(), 1, "{ended:?}");
        assert_eq!(ended[0].top_files[0].path, r"C:\a.bin");
    }

    // --- settings -> limits ---

    #[test]
    fn default_settings_hide_paths_and_share_process_names() {
        let s = BridgeSettings::default();
        assert_eq!(s.paths, PathChoice::None);
        assert!(s.process_names);
        assert_eq!(s.limits(), BridgeLimits::default());
        assert_eq!(s.limits().paths, PathDetail::None);
        assert!(s.limits().process_names);
    }

    #[test]
    fn every_settings_combination_maps_to_its_limits() {
        for (choice, detail) in [
            (PathChoice::None, PathDetail::None),
            (PathChoice::Extension, PathDetail::Extension),
            (PathChoice::Full, PathDetail::Full),
        ] {
            for names in [true, false] {
                let l = BridgeSettings {
                    paths: choice,
                    process_names: names,
                }
                .limits();
                assert_eq!(l.paths, detail);
                assert_eq!(l.process_names, names);
            }
        }
    }

    // --- state machine ---

    struct FakeRun {
        clients: Arc<AtomicUsize>,
        alive: Arc<AtomicBool>,
    }

    impl Running for FakeRun {
        fn connections(&self) -> usize {
            self.clients.load(Ordering::SeqCst)
        }
    }

    impl Drop for FakeRun {
        fn drop(&mut self) {
            self.alive.store(false, Ordering::SeqCst);
        }
    }

    struct Probe {
        clients: Arc<AtomicUsize>,
        alive: Arc<AtomicBool>,
        starts: Arc<AtomicUsize>,
        limits: Arc<Mutex<Option<Arc<Mutex<BridgeLimits>>>>>,
    }

    fn fake_state(fail: Option<io::ErrorKind>) -> (BridgeState, Probe) {
        let probe = Probe {
            clients: Arc::new(AtomicUsize::new(0)),
            alive: Arc::new(AtomicBool::new(false)),
            starts: Arc::new(AtomicUsize::new(0)),
            limits: Arc::new(Mutex::new(None)),
        };
        let (c, a, s, l) = (
            Arc::clone(&probe.clients),
            Arc::clone(&probe.alive),
            Arc::clone(&probe.starts),
            Arc::clone(&probe.limits),
        );
        let start: StartFn = Box::new(move |_provider, limits| {
            s.fetch_add(1, Ordering::SeqCst);
            if let Some(kind) = fail {
                return Err(io::Error::new(kind, "pipe name is in use"));
            }
            *l.lock().unwrap() = Some(limits);
            a.store(true, Ordering::SeqCst);
            Ok(Box::new(FakeRun {
                clients: Arc::clone(&c),
                alive: Arc::clone(&a),
            }))
        });
        let src: Arc<dyn BridgeSource> = FakeSource::new(EtwState::Demo);
        (BridgeState::new(src, start), probe)
    }

    #[test]
    fn nothing_starts_until_ticked_and_it_is_off_by_default() {
        let (st, p) = fake_state(None);
        assert_eq!(st.status(), BridgeStatus::Off);
        assert!(!st.enabled());
        assert_eq!(p.starts.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn off_start_running_stop() {
        let (mut st, p) = fake_state(None);
        st.set_enabled(true);
        assert_eq!(st.status(), BridgeStatus::Running(0));
        assert!(st.enabled());
        assert!(p.alive.load(Ordering::SeqCst));
        p.clients.store(3, Ordering::SeqCst);
        assert_eq!(
            st.status(),
            BridgeStatus::Running(3),
            "refreshed each frame"
        );
        // ticking again while running does not start a second server
        st.set_enabled(true);
        assert_eq!(p.starts.load(Ordering::SeqCst), 1);
        st.set_enabled(false);
        assert_eq!(st.status(), BridgeStatus::Off);
        assert!(!p.alive.load(Ordering::SeqCst), "the server was dropped");
    }

    #[test]
    fn blocking_stops_the_server_for_good() {
        let (mut st, p) = fake_state(None);
        assert!(!st.blocked());
        st.set_enabled(true);
        st.block();
        assert!(st.blocked());
        assert!(!p.alive.load(Ordering::SeqCst), "the server was dropped");
        assert_eq!(st.status(), BridgeStatus::Off);
        st.set_enabled(true);
        assert!(!st.enabled(), "it cannot be switched on again");
        assert_eq!(p.starts.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn dropping_the_state_stops_the_server() {
        let (mut st, p) = fake_state(None);
        st.set_enabled(true);
        assert!(p.alive.load(Ordering::SeqCst));
        drop(st);
        assert!(!p.alive.load(Ordering::SeqCst));
    }

    #[test]
    fn a_failed_start_is_shown_and_never_claims_running() {
        let (mut st, p) = fake_state(Some(io::ErrorKind::AddrInUse));
        st.set_enabled(true);
        assert!(!st.enabled(), "the checkbox must not claim Running");
        match st.status() {
            BridgeStatus::Error(e) => assert!(e.contains("pipe name is in use"), "{e}"),
            other => panic!("{other:?}"),
        }
        assert!(!p.alive.load(Ordering::SeqCst));
        // unticking clears the error
        st.set_enabled(false);
        assert_eq!(st.status(), BridgeStatus::Off);
    }

    #[test]
    fn settings_edit_the_live_limits_of_the_running_server() {
        let (mut st, p) = fake_state(None);
        st.settings.paths = PathChoice::Extension;
        st.set_enabled(true);
        let live = p.limits.lock().unwrap().clone().expect("started");
        assert_eq!(live.lock().unwrap().paths, PathDetail::Extension);
        st.settings.paths = PathChoice::Full;
        st.settings.process_names = false;
        st.sync_limits();
        assert_eq!(
            *live.lock().unwrap(),
            BridgeLimits {
                paths: PathDetail::Full,
                process_names: false
            }
        );
    }

    // --- provider ---

    #[test]
    fn provider_returns_the_report_alerts_and_status_of_the_source() {
        let src = FakeSource::new(EtwState::Running);
        let (_ms, clock) = manual_clock();
        let p = AppProvider::with_clock(Arc::clone(&src) as Arc<dyn BridgeSource>, clock);
        let expected = build_report(&snapshot(EtwState::Running), 30);
        assert_eq!(p.report(30), expected);
        assert_eq!(src.windows.lock().unwrap().as_slice(), [30]);
        assert_eq!(p.alerts(), vec![alert("a")]);
        assert_eq!(p.status(), "diskwatch app: ETW running");
    }

    #[test]
    fn a_window_longer_than_the_kept_history_is_cut_to_it() {
        let src = FakeSource::new(EtwState::Running);
        let (_ms, clock) = manual_clock();
        let p = AppProvider::with_clock(Arc::clone(&src) as Arc<dyn BridgeSource>, clock);
        assert_eq!(p.report(3600).window_secs, HISTORY_SECS as u64);
        assert_eq!(
            src.windows.lock().unwrap().as_slice(),
            [HISTORY_SECS as u64]
        );
    }

    #[test]
    fn the_status_line_carries_the_name_counters_as_numbers() {
        let line = name_status(&NameDiag {
            unnamed_bytes: 11,
            unnamed_after_clear: 22,
            table_clears: 33,
            startup_names: 0,
            rundown: 0,
            system: diskwatch_etw::rundown::SystemRundown::Done(44),
            rundown_lists: 8,
            rundown_names_added: 9,
        });
        assert_eq!(
            line,
            "name table drops: 33, unnamed events since the first: 22, unnamed bytes: 11, system rundown: 44 names"
        );
    }

    #[test]
    fn status_texts_are_generic() {
        assert_eq!(
            status_text(&EtwState::Running),
            "diskwatch app: ETW running"
        );
        assert_eq!(status_text(&EtwState::Demo), "demo data");
        let totals = "per-disk totals only (no administrator rights)";
        assert_eq!(status_text(&EtwState::NeedsAdmin), totals);
        // an error text (it may hold a path or a user name) never leaks into the status
        assert_eq!(
            status_text(&EtwState::Failed(r"C:\Users\bob".into())),
            totals
        );
    }

    #[test]
    fn reports_are_cached_for_one_second_per_window() {
        let src = FakeSource::new(EtwState::Demo);
        let (ms, clock) = manual_clock();
        let p = AppProvider::with_clock(Arc::clone(&src) as Arc<dyn BridgeSource>, clock);
        p.report(5);
        p.report(5);
        ms.store(999, Ordering::SeqCst);
        p.report(5);
        assert_eq!(
            src.builds.load(Ordering::SeqCst),
            1,
            "served from the cache"
        );
        // another window is another report
        p.report(10);
        assert_eq!(src.builds.load(Ordering::SeqCst), 2);
        ms.store(1999, Ordering::SeqCst);
        p.report(10);
        assert_eq!(src.builds.load(Ordering::SeqCst), 3, "expired after 1 s");
    }

    #[test]
    fn a_busy_source_gets_the_last_good_report_instead_of_more_work() {
        let src = FakeSource::new(EtwState::Demo);
        let (ms, clock) = manual_clock();
        let p = Arc::new(AppProvider::with_clock(
            Arc::clone(&src) as Arc<dyn BridgeSource>,
            clock,
        ));
        let good = p.report(5);
        ms.store(5000, Ordering::SeqCst); // stale now
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        *src.gate.lock().unwrap() = Some((entered_tx, release_rx));
        let p2 = Arc::clone(&p);
        let worker = std::thread::spawn(move || p2.report(5));
        entered_rx.recv().unwrap(); // the worker is inside the source, building
        let during = p.report(5);
        assert_eq!(during, good, "the last good report");
        assert_eq!(
            src.builds.load(Ordering::SeqCst),
            2,
            "no second build was started while one was running"
        );
        release_tx.send(()).unwrap();
        worker.join().unwrap();
    }

    #[test]
    fn a_busy_source_never_serves_a_report_of_another_window() {
        let src = FakeSource::new(EtwState::Demo);
        let (ms, clock) = manual_clock();
        let p = Arc::new(AppProvider::with_clock(
            Arc::clone(&src) as Arc<dyn BridgeSource>,
            clock,
        ));
        p.report(5);
        ms.store(5000, Ordering::SeqCst); // stale now
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        *src.gate.lock().unwrap() = Some((entered_tx, release_rx));
        let p2 = Arc::clone(&p);
        let worker = std::thread::spawn(move || p2.report(5));
        entered_rx.recv().unwrap(); // a window-5 build is in flight
        let (done_tx, done_rx) = mpsc::channel();
        let p3 = Arc::clone(&p);
        let other = std::thread::spawn(move || done_tx.send(p3.report(60)).unwrap());
        assert!(
            done_rx.recv_timeout(Duration::from_millis(300)).is_err(),
            "must wait, not return the window-5 report"
        );
        release_tx.send(()).unwrap();
        let got = done_rx.recv().unwrap();
        assert_eq!(got.window_secs, 60);
        worker.join().unwrap();
        other.join().unwrap();
    }

    #[test]
    fn first_report_waits_for_the_running_build_instead_of_returning_nothing() {
        let src = FakeSource::new(EtwState::Demo);
        let (_ms, clock) = manual_clock();
        let p = Arc::new(AppProvider::with_clock(
            Arc::clone(&src) as Arc<dyn BridgeSource>,
            clock,
        ));
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        *src.gate.lock().unwrap() = Some((entered_tx, release_rx));
        let p2 = Arc::clone(&p);
        let first = std::thread::spawn(move || p2.report(5));
        entered_rx.recv().unwrap();
        let p3 = Arc::clone(&p);
        let second = std::thread::spawn(move || p3.report(5));
        release_tx.send(()).unwrap();
        let a = first.join().unwrap();
        let b = second.join().unwrap();
        assert_eq!(a, b);
        assert_eq!(a.disks.len(), 1);
        assert_eq!(src.builds.load(Ordering::SeqCst), 1);
    }

    // --- integration: a real server on a unique pipe ---

    #[test]
    fn a_real_bridge_applies_the_ceiling_to_a_real_client() {
        let name = format!(
            r"\\.\pipe\diskwatch-gui-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        );
        assert_ne!(name, PIPE_NAME);
        let source: Arc<dyn BridgeSource> = Arc::new(Source::new(true));
        let mut st = BridgeState::new(source, real_start_named(name.clone()));
        st.set_enabled(true);
        assert_eq!(st.status(), BridgeStatus::Running(0), "{:?}", st.status());

        let mut client = BridgeClient::connect_named(&name, false).expect("connect");
        let r = client.report(5).expect("report");
        assert_eq!(r.disks.len(), 3, "the demo has three disks");
        assert!(r.etw_available);
        let procs: usize = r.disks.iter().map(|d| d.top_processes.len()).sum();
        let files: usize = r.disks.iter().map(|d| d.top_files.len()).sum();
        assert!(procs > 0, "process names are shared by default");
        assert_eq!(files, 0, "with the default ceiling the file rows are gone");
        assert_eq!(client.status().expect("status"), "demo data");

        // the user raises the ceiling while the client stays connected
        st.settings.paths = PathChoice::Full;
        st.sync_limits();
        let r = client.report(5).expect("report");
        let files: usize = r.disks.iter().map(|d| d.top_files.len()).sum();
        assert!(files > 0, "full paths are allowed now");

        drop(client);
        st.set_enabled(false);
        assert!(BridgeClient::connect_named(&name, false).is_none());
    }

    #[test]
    fn the_real_server_reports_its_connection_count_through_the_state() {
        let name = format!(r"\\.\pipe\diskwatch-gui-test-conn-{}", std::process::id());
        let source: Arc<dyn BridgeSource> = Arc::new(Source::new(true));
        let mut st = BridgeState::new(source, real_start_named(name.clone()));
        st.set_enabled(true);
        assert_eq!(st.status(), BridgeStatus::Running(0));
        let wait_for = |st: &BridgeState, want: usize| {
            let deadline = Instant::now() + Duration::from_secs(5);
            while st.status() != BridgeStatus::Running(want) {
                assert!(Instant::now() < deadline, "{:?}", st.status());
                std::thread::sleep(Duration::from_millis(5));
            }
        };
        let c1 = BridgeClient::connect_named(&name, false).expect("connect");
        wait_for(&st, 1);
        let c2 = BridgeClient::connect_named(&name, false).expect("connect");
        wait_for(&st, 2);
        drop(c1);
        drop(c2);
        wait_for(&st, 0);
    }

    // --- headless egui: the real pane, real clicks ---

    use eframe::egui::{self, Event, PointerButton, Pos2, RawInput, Rect, Shape, Vec2};

    fn frame_texts(out: &egui::FullOutput) -> Vec<(String, Pos2)> {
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

    fn run_frame<F: FnMut(&egui::Context)>(
        ctx: &egui::Context,
        time: f64,
        events: Vec<Event>,
        draw: &mut F,
    ) -> egui::FullOutput {
        let input = RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(900.0, 900.0))),
            time: Some(time),
            events,
            ..Default::default()
        };
        ctx.run(input, |c| draw(c))
    }

    /// Draw once and return every text of the frame.
    fn draw_texts<F: FnMut(&egui::Context)>(mut draw: F) -> Vec<String> {
        let ctx = egui::Context::default();
        let out = run_frame(&ctx, 0.1, vec![], &mut draw);
        frame_texts(&out).into_iter().map(|(t, _)| t).collect()
    }

    /// Press and release the pointer on the text `label`.
    fn click_text<F: FnMut(&egui::Context)>(label: &str, mut draw: F) {
        let ctx = egui::Context::default();
        let layout = run_frame(&ctx, 0.1, vec![], &mut draw);
        let pos = frame_texts(&layout)
            .into_iter()
            .find(|(t, _)| t == label)
            .unwrap_or_else(|| panic!("no text {label:?}"))
            .1;
        let button = |pressed| Event::PointerButton {
            pos,
            button: PointerButton::Primary,
            pressed,
            modifiers: Default::default(),
        };
        let mut time = 0.1;
        for ev in [
            vec![Event::PointerMoved(pos)],
            vec![button(true)],
            vec![button(false)],
            vec![],
        ] {
            time += 0.1;
            run_frame(&ctx, time, ev, &mut draw);
        }
    }

    fn pane<'a>(st: &'a mut BridgeState) -> impl FnMut(&egui::Context) + 'a {
        move |c| {
            egui::CentralPanel::default().show(c, |ui| bridge_ui(ui, Lang::En, st));
        }
    }

    fn live_limits(p: &Probe) -> BridgeLimits {
        *p.limits
            .lock()
            .unwrap()
            .clone()
            .expect("started")
            .lock()
            .unwrap()
    }

    #[test]
    fn the_checkbox_turns_the_bridge_on_and_off() {
        let (mut st, p) = fake_state(None);
        click_text(t(Lang::En, Text::BridgeAllow), pane(&mut st));
        assert!(st.enabled());
        assert_eq!(p.starts.load(Ordering::SeqCst), 1);
        click_text(t(Lang::En, Text::BridgeAllow), pane(&mut st));
        assert!(!st.enabled());
        assert!(!p.alive.load(Ordering::SeqCst));
    }

    #[test]
    fn clicking_a_path_choice_raises_the_live_ceiling() {
        let (mut st, p) = fake_state(None);
        st.set_enabled(true);
        assert_eq!(live_limits(&p).paths, PathDetail::None);
        click_text(t(Lang::En, Text::BridgePathFull), pane(&mut st));
        assert_eq!(st.settings.paths, PathChoice::Full);
        assert_eq!(live_limits(&p).paths, PathDetail::Full);
        click_text(t(Lang::En, Text::BridgePathExt), pane(&mut st));
        assert_eq!(live_limits(&p).paths, PathDetail::Extension);
        click_text(t(Lang::En, Text::BridgePathNone), pane(&mut st));
        assert_eq!(live_limits(&p).paths, PathDetail::None);
    }

    #[test]
    fn clicking_process_names_edits_the_live_ceiling() {
        let (mut st, p) = fake_state(None);
        st.set_enabled(true);
        assert!(live_limits(&p).process_names);
        click_text(t(Lang::En, Text::BridgeProcNames), pane(&mut st));
        assert!(!st.settings.process_names);
        assert!(!live_limits(&p).process_names);
        click_text(t(Lang::En, Text::BridgeProcNames), pane(&mut st));
        assert!(live_limits(&p).process_names);
    }

    #[test]
    fn the_full_path_caution_shows_only_for_full_paths() {
        let caution = t(Lang::En, Text::BridgeFullCaution);
        let (mut st, _) = fake_state(None);
        for (choice, shown) in [
            (PathChoice::None, false),
            (PathChoice::Extension, false),
            (PathChoice::Full, true),
        ] {
            st.settings.paths = choice;
            let texts = draw_texts(pane(&mut st));
            assert_eq!(texts.iter().any(|x| x == caution), shown, "{choice:?}");
        }
    }

    #[test]
    fn the_pane_shows_the_status_of_the_bridge() {
        let (mut st, p) = fake_state(None);
        let off = t(Lang::En, Text::BridgeStatusOff);
        assert!(draw_texts(pane(&mut st)).iter().any(|x| x == off));
        st.set_enabled(true);
        p.clients.store(2, Ordering::SeqCst);
        let want = format!(
            "{} - 2 {}",
            t(Lang::En, Text::BridgeStatusRunning),
            t(Lang::En, Text::BridgeClients)
        );
        let texts = draw_texts(pane(&mut st));
        assert!(texts.contains(&want), "{texts:?}");
        assert!(!texts.iter().any(|x| x == off));
    }

    #[test]
    fn a_second_server_on_the_same_name_is_an_error_not_running() {
        let name = format!(r"\\.\pipe\diskwatch-gui-test-dup-{}", std::process::id());
        let source: Arc<dyn BridgeSource> = Arc::new(Source::new(true));
        let mut a = BridgeState::new(Arc::clone(&source), real_start_named(name.clone()));
        let mut b = BridgeState::new(source, real_start_named(name));
        a.set_enabled(true);
        b.set_enabled(true);
        assert!(a.enabled());
        assert!(!b.enabled());
        assert!(matches!(b.status(), BridgeStatus::Error(_)));
    }
}
