//! Live collection: ETW collector feeding a shared `Aggregator`, either in this process or in the
//! elevated helper (D75), and PDH disk labels.

use crate::collector::collector_stats;
use crate::export::{self, ExportFormat, ExportOptions};
use diskwatch_core::delta::SETTLE_SECS;
use diskwatch_core::reconcile::{DiskGap, PhysicalHistory};
use diskwatch_core::{Aggregator, Config, DeltaRow, IoEvent, VolumeNotes};
use diskwatch_etw::channel::{event_channel, EventReceiver};
use diskwatch_etw::session::{Collector, CollectorOptions, CollectorStats, DiskStatus, Error};
use diskwatch_etw::volumes::build_volume_map;
use diskwatch_ipc::collector::proto::{Fault, LaunchArgs};
use diskwatch_ipc::collector::wire::{PollData, WireStats};
use diskwatch_ipc::collector::{
    elevated_launcher, new_launch_args, run_client, ClientEvent, ClientPolicy, ClientTiming,
    Launcher, StopSignal,
};
use diskwatch_pdh::Sampler;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, sync_channel, Receiver, RecvTimeoutError, TryRecvError};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

pub fn now_ms() -> u64 {
    diskwatch_core::clock::now_ms()
}

/// How often the volume map is rebuilt (USB drive plugged in, drive letter changed).
pub(crate) const VOLUME_REFRESH_MS: u64 = 30_000;
/// How long dropping a helper connection waits for its thread. It can be inside the Windows
/// prompt, which only the user ends; the thread is then left behind (its pipe is never opened).
const HELPER_STOP_WAIT: Duration = Duration::from_secs(5);

/// Events waiting for a consumer at most; beyond it they are dropped and counted.
pub(crate) const EVENT_QUEUE_CAP: usize = 200_000;

/// True when at least `interval_ms` passed since `last_ms` (a clock step back never fires).
fn refresh_due(last_ms: u64, now_ms: u64, interval_ms: u64) -> bool {
    now_ms.saturating_sub(last_ms) >= interval_ms
}

/// What a live session collects beyond the default (D67). Everything is off by default.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LiveOptions {
    /// Also trace the disk events (D112): the measured physical bytes for the reconcile view.
    pub disk_io: bool,
    /// Also keep what reaches the physical disk as events of its own, in a second aggregator
    /// (`Live::with_physical`, D100). Implies `disk_io`.
    pub physical_level: bool,
}

/// What the trace itself has to deliver: the disk events also when only the physical level was
/// asked for.
fn collector_options(options: LiveOptions) -> CollectorOptions {
    CollectorOptions {
        disk_io: options.disk_io || options.physical_level,
        ..CollectorOptions::default()
    }
}

/// A second consumer of the events, see `Live::start_observed`.
pub type Observer = Box<dyn FnMut(&IoEvent) + Send>;

/// A second consumer of the rows a helper sends, see `Live::connect`.
pub type RowObserver = Box<dyn FnMut(&DeltaRow) + Send>;

/// Where a connection to the elevated helper stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Link {
    /// Waiting for the Windows prompt and the helper.
    Connecting,
    Connected,
    /// No more data will come. The history keeps what was collected until it ages out; the
    /// window tables empty as their window passes.
    Lost(Fault),
}

/// What the views show about a helper connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HelperState {
    pub link: Link,
    /// Operations the helper folded into `<other>`, and dropped, to stay within its limits.
    pub folded: u64,
    pub dropped: u64,
    /// Rows left out here because their time is outside the history.
    pub skipped: u64,
    /// Operations that arrived more than `SETTLE_SECS` after their second (a backlog of the
    /// helper, or a wake from sleep): whoever had already read that second does not see them.
    pub late: u64,
}

/// How to get a helper: what starts it, what it must look like and how long to wait.
pub struct HelperPlan {
    pub args: LaunchArgs,
    pub launcher: Launcher,
    pub policy: ClientPolicy,
    pub timing: ClientTiming,
}

impl HelperPlan {
    /// The product plan: `diskwatch.exe` next to this program, started with the Windows
    /// administrator prompt. Making the plan does nothing; `Live::connect` raises the prompt.
    pub fn elevated() -> std::io::Result<Self> {
        let exe = std::env::current_exe()?;
        let dir = exe
            .parent()
            .ok_or_else(|| std::io::Error::other("no program folder"))?
            .to_path_buf();
        Ok(Self {
            args: new_launch_args()?,
            policy: ClientPolicy::strict(&dir),
            launcher: elevated_launcher(dir),
            timing: ClientTiming::default(),
        })
    }
}

struct HelperShared {
    state: HelperState,
    stats: Option<WireStats>,
    /// Kind and span of the volumes, read by this process.
    notes: VolumeNotes,
}

struct Helper {
    stop: StopSignal,
    shared: Arc<Mutex<HelperShared>>,
    /// Behind a mutex only to keep `Live` shareable between threads.
    done: Mutex<Receiver<()>>,
    worker: Option<JoinHandle<()>>,
}

impl Drop for Helper {
    fn drop(&mut self) {
        self.stop.set();
        let done = self.done.get_mut().unwrap_or_else(|e| e.into_inner());
        let waited = done.recv_timeout(HELPER_STOP_WAIT);
        if waited != Err(RecvTimeoutError::Timeout) {
            if let Some(w) = self.worker.take() {
                let _ = w.join();
            }
        }
    }
}

/// The line the error log gets for a lost helper: fixed text, nothing received from it. A
/// cancelled prompt is the user's choice, not an error.
fn fault_log(fault: Fault) -> Option<&'static str> {
    (fault != Fault::LaunchCancelled).then(|| fault.text())
}

/// Record one answer of the helper.
fn apply_poll(
    agg: &Mutex<Aggregator>,
    shared: &Mutex<HelperShared>,
    data: PollData,
    clock: impl Fn() -> u64,
    observer: &mut RowObserver,
) {
    let mut late = 0u64;
    if let Ok(mut g) = agg.lock() {
        // read under the lock: no view can look between this and the rows being recorded
        let now = clock() / 1000;
        for row in &data.rows {
            if now.saturating_sub(row.sec) >= SETTLE_SECS {
                late = late.saturating_add(row.counters.ops());
            }
            g.record_counters(row);
            observer(row);
        }
    }
    if let Ok(mut s) = shared.lock() {
        s.state.folded = data.stats.folded;
        s.state.dropped = data.stats.dropped;
        s.state.skipped = s.state.skipped.saturating_add(data.skipped);
        s.state.late = s.state.late.saturating_add(late);
        s.stats = Some(data.stats);
    }
}

fn set_link(shared: &Mutex<HelperShared>, link: Link) {
    if let Ok(mut s) = shared.lock() {
        s.state.link = link;
    }
}

enum Backend {
    Local {
        /// Boxed: much larger than the other variant.
        collector: Option<Box<Collector>>,
        stop: Arc<AtomicBool>,
        worker: Option<JoinHandle<()>>,
        /// The thread of the physical level (D100).
        phys_worker: Option<JoinHandle<()>>,
    },
    Helper(Helper),
}

/// A collector and the thread that moves its data into an aggregator (memory only).
pub struct Live {
    agg: Arc<Mutex<Aggregator>>,
    /// When collection started and how much the aggregator keeps (for the reconcile window).
    started_ms: u64,
    history_secs: u64,
    /// What reached the physical disk, by process and, where the name is known, by file; `Some`
    /// only with `LiveOptions::physical_level`.
    phys: Option<Arc<Mutex<Aggregator>>>,
    backend: Backend,
}

impl Live {
    /// Fails with `Error::NotElevated` when not run as administrator.
    pub fn start(cfg: Config) -> Result<Self, Error> {
        Self::start_with(cfg, LiveOptions::default())
    }

    /// `start` with options; the default options give exactly the plain session.
    pub fn start_with(cfg: Config, options: LiveOptions) -> Result<Self, Error> {
        Self::start_observed(cfg, options, Box::new(|_| {}))
    }

    /// `start_with`, plus `observer`: called once for every event of the level that is shown (the
    /// physical one when it is kept, else the file one), right after the aggregator
    /// recorded it and while it is still locked (so `with` and the observer's own data stay
    /// consistent). The observer must never call back into this `Live`.
    pub fn start_observed(
        cfg: Config,
        options: LiveOptions,
        mut observer: Observer,
    ) -> Result<Self, Error> {
        let (tx, EventReceiver { rx, backlog }) = event_channel(EVENT_QUEUE_CAP);
        let phys_channel = options
            .physical_level
            .then(|| event_channel(EVENT_QUEUE_CAP));
        let collector = Collector::start_split(
            build_volume_map(),
            tx,
            collector_options(options),
            phys_channel.as_ref().map(|(tx, _)| tx.clone()),
        )?;
        let history_secs = cfg.history_secs;
        // No disk trace, no physical level: the file level then runs as if it was not asked for.
        let phys_parts = physical_parts(phys_channel, collector.disk_status(), &cfg);
        let phys = phys_parts.as_ref().map(|(_, agg)| Arc::clone(agg));
        let agg = Arc::new(Mutex::new(Aggregator::new(cfg)));
        let stop = Arc::new(AtomicBool::new(false));
        let (a, s) = (Arc::clone(&agg), Arc::clone(&stop));
        // The observer follows the level that is shown, so totals and tables agree.
        let mut phys_observer: Observer = Box::new(|_| {});
        if phys.is_some() {
            std::mem::swap(&mut observer, &mut phys_observer);
        }
        let volumes = collector.volume_handle();
        let refresh: Arc<dyn Fn() -> _ + Send + Sync> = Arc::new(build_volume_map);
        let worker = std::thread::spawn(move || {
            drain_loop(
                &rx,
                &s,
                Refresh {
                    build: refresh,
                    every_ms: VOLUME_REFRESH_MS,
                    pending: None,
                },
                now_ms,
                |v| {
                    let _ = volumes.set_volumes(v);
                },
                |ev: IoEvent| {
                    backlog.took();
                    if let Ok(mut g) = a.lock() {
                        g.record(&ev);
                        observer(&ev);
                    }
                },
            );
        });
        // The physical level has its own worker: its events never wait for the file events.
        let phys_worker = phys_parts.map(|((tx, events), agg)| {
            drop(tx);
            let s = Arc::clone(&stop);
            std::thread::spawn(move || drain_physical(&events, &s, &agg, phys_observer))
        });
        Ok(Self {
            agg,
            started_ms: now_ms(),
            history_secs,
            phys,
            backend: Backend::Local {
                collector: Some(Box::new(collector)),
                stop,
                worker: Some(worker),
                phys_worker,
            },
        })
    }

    /// Get the data from an elevated helper (D75) instead of tracing here. Returns at once; the
    /// helper is started and verified on a thread, see `helper`. It is started exactly once:
    /// after a loss the caller makes a new `Live` (and the user sees a new prompt). `observer`
    /// is called like the one of `start_observed`.
    pub fn connect(
        cfg: Config,
        plan: HelperPlan,
        mut observer: RowObserver,
    ) -> std::io::Result<Self> {
        let history_secs = cfg.history_secs;
        let agg = Arc::new(Mutex::new(Aggregator::new(cfg)));
        let stop = StopSignal::new()?;
        let shared = Arc::new(Mutex::new(HelperShared {
            state: HelperState {
                link: Link::Connecting,
                folded: 0,
                dropped: 0,
                skipped: 0,
                late: 0,
            },
            stats: None,
            notes: VolumeNotes::new(),
        }));
        // Reading the volumes can block on a sick drive: never on the connection thread.
        let s = Arc::clone(&shared);
        std::thread::spawn(move || {
            let notes = build_volume_map().notes();
            if let Ok(mut s) = s.lock() {
                s.notes = notes;
            }
        });
        let (finished, done) = channel();
        let (a, s, st) = (Arc::clone(&agg), Arc::clone(&shared), stop.clone());
        let worker = std::thread::spawn(move || {
            let fault = run_client(
                &plan.args,
                plan.launcher,
                &plan.policy,
                history_secs,
                plan.timing,
                &st,
                &mut |event| match event {
                    ClientEvent::Connected => set_link(&s, Link::Connected),
                    ClientEvent::Data(data) => apply_poll(&a, &s, data, now_ms, &mut observer),
                },
            );
            if let Some(fault) = fault {
                set_link(&s, Link::Lost(fault));
                if let Some(line) = fault_log(fault) {
                    diskwatch_core::error_log::log_error("collector", line);
                }
            }
            let _ = finished.send(());
        });
        Ok(Self {
            agg,
            started_ms: now_ms(),
            history_secs,
            phys: None,
            backend: Backend::Helper(Helper {
                stop,
                shared,
                done: Mutex::new(done),
                worker: Some(worker),
            }),
        })
    }

    /// The state of the helper connection; `None` when this process traces itself.
    pub fn helper(&self) -> Option<HelperState> {
        match &self.backend {
            Backend::Local { .. } => None,
            Backend::Helper(h) => h.shared.lock().ok().map(|s| s.state),
        }
    }

    /// The most seconds a window asked at `now_ms` can really cover: the time since collection
    /// started, within the history, and at least one second.
    pub fn window_limit_secs(&self, now_ms: u64) -> u64 {
        crate::reconcile::covered_secs(self.started_ms, now_ms, self.history_secs).max(1)
    }

    /// The window `top` and `tui` sum, divide by and name when `requested` was asked: no longer
    /// than what was collected. One second more than `window_limit_secs`, for the running
    /// second: a window of the running second alone would be almost empty just after it began.
    pub fn shown_window_secs(&self, requested: u64, now_ms: u64) -> u64 {
        requested.min(self.window_limit_secs(now_ms).saturating_add(1))
    }

    /// Run `f` on the aggregator with the current time in milliseconds.
    pub fn with<R>(&self, f: impl FnOnce(&Aggregator, u64) -> R) -> Option<R> {
        let g = self.agg.lock().ok()?;
        Some(f(&g, now_ms()))
    }

    /// Run `f` on the aggregator of what reached the physical disk (D100) with the current time
    /// in milliseconds; `None` without `LiveOptions::physical_level`.
    pub fn with_physical<R>(&self, f: impl FnOnce(&Aggregator, u64) -> R) -> Option<R> {
        let g = self.phys.as_ref()?.lock().ok()?;
        Some(f(&g, now_ms()))
    }

    /// True when this collector keeps the physical level.
    pub fn has_physical(&self) -> bool {
        self.phys.is_some()
    }

    pub fn stats(&self) -> Option<CollectorStats> {
        match &self.backend {
            Backend::Local { collector, .. } => collector.as_deref().map(Collector::stats),
            Backend::Helper(h) => {
                let s = h.shared.lock().ok()?;
                let mut stats = collector_stats(s.stats.as_ref()?);
                stats.volume_notes = s.notes.clone();
                Some(stats)
            }
        }
    }

    /// The history as the text of an export (D68). `options` gets the current time; the events
    /// lost so far are filled in here, replacing what `options` set: those of the collector and,
    /// with a helper, the operations it dropped and the rows left out here.
    pub fn export(
        &self,
        format: ExportFormat,
        options: impl FnOnce(u64) -> ExportOptions,
    ) -> Option<String> {
        // Asked before the aggregator is locked.
        let collector = self.stats().map_or(0, |s| s.lost_events());
        let helper = self
            .helper()
            .map_or(0, |h| h.dropped.saturating_add(h.skipped));
        let lost_events = collector.saturating_add(helper);
        self.with(|agg, now| {
            let o = ExportOptions {
                lost_events,
                ..options(now)
            };
            export::render(agg, &o, format)
        })
    }

    /// Where the disk events of this process's trace stand; `Off` through a helper.
    pub fn disk_status(&self) -> DiskStatus {
        match &self.backend {
            Backend::Local { collector, .. } => collector
                .as_deref()
                .map_or(DiskStatus::Off, Collector::disk_status),
            Backend::Helper(_) => DiskStatus::Off,
        }
    }

    /// Events the kernel dropped in the disk session; asks ETW.
    pub fn disk_events_lost(&self) -> Option<u64> {
        match &self.backend {
            Backend::Local { collector, .. } => {
                collector.as_deref().and_then(Collector::disk_events_lost)
            }
            Backend::Helper(_) => None,
        }
    }

    /// The disk event history, when started with `LiveOptions::disk_io`.
    pub fn physical(&self) -> Option<Arc<Mutex<PhysicalHistory>>> {
        match &self.backend {
            Backend::Local { collector, .. } => collector.as_deref().and_then(Collector::physical),
            Backend::Helper(_) => None,
        }
    }

    /// File-level versus physical bytes of `disk` over the last `window_secs` seconds (D67).
    /// `pdh_history` is the disk's PDH `(read, write)` bytes-per-second history, one entry a
    /// second. `None` when there is nothing to compare yet.
    pub fn gap(&self, disk: u32, window_secs: u64, pdh_history: &[(f64, f64)]) -> Option<DiskGap> {
        self.with(|agg, now| self.gap_in(agg, now, disk, window_secs, pdh_history))
            .flatten()
    }

    /// `gap` for a caller that already holds the aggregator (inside `with`): taking the lock
    /// again would deadlock.
    pub fn gap_in(
        &self,
        agg: &Aggregator,
        now_ms: u64,
        disk: u32,
        window_secs: u64,
        pdh_history: &[(f64, f64)],
    ) -> Option<DiskGap> {
        let physical = self.physical();
        crate::reconcile::gap_at(
            agg,
            self.started_ms,
            self.history_secs,
            now_ms,
            disk,
            window_secs,
            pdh_history,
            physical.as_deref(),
        )
    }
}

impl Drop for Live {
    fn drop(&mut self) {
        // Stops and deletes the ETW session first (Collector::drop does the cleanup too);
        // the worker is joined last so a stuck worker can never keep the session alive.
        // A helper connection ends by its own `Drop`.
        if let Backend::Local {
            collector,
            stop,
            worker,
            phys_worker,
        } = &mut self.backend
        {
            let collector = collector.take();
            shutdown(stop, worker.take(), move || {
                if let Some(c) = collector {
                    let _ = (*c).stop();
                }
            });
            if let Some(w) = phys_worker.take() {
                let _ = w.join();
            }
        }
    }
}

/// The channel and the aggregator of the physical level: none when it was not asked for or the
/// disk events cannot be collected.
fn physical_parts<T>(
    channel: Option<T>,
    disk: DiskStatus,
    cfg: &Config,
) -> Option<(T, Arc<Mutex<Aggregator>>)> {
    let channel = channel.filter(|_| !matches!(disk, DiskStatus::Unavailable(_)))?;
    Some((channel, Arc::new(Mutex::new(Aggregator::new(cfg.clone())))))
}

/// Move the physical events into their aggregator until `stop` is set or nothing can arrive.
fn drain_physical(
    events: &EventReceiver,
    stop: &AtomicBool,
    agg: &Mutex<Aggregator>,
    mut observer: Observer,
) {
    while !stop.load(Ordering::Relaxed) {
        match events.rx.recv_timeout(Duration::from_millis(100)) {
            Ok(ev) => {
                events.backlog.took();
                if let Ok(mut g) = agg.lock() {
                    g.record(&ev);
                    observer(&ev);
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
    }
}

/// Set the stop flag, run `stop_collector`, and only then join the worker.
fn shutdown(stop: &AtomicBool, worker: Option<JoinHandle<()>>, stop_collector: impl FnOnce()) {
    stop.store(true, Ordering::Relaxed);
    stop_collector();
    if let Some(w) = worker {
        let _ = w.join();
    }
}

/// How `drain_loop` keeps a slowly built value fresh.
pub(crate) struct Refresh<V> {
    pub build: Arc<dyn Fn() -> V + Send + Sync>,
    pub every_ms: u64,
    /// A value that is still being built; it is applied when it arrives.
    pub pending: Option<Receiver<V>>,
}

/// Drain `rx` until `stop` is set or nothing can arrive any more. The volume refresh (blocking syscalls, no timeout) runs on
/// its own detached thread that is only polled here, so a hung refresh never stalls the drain
/// or the shutdown; a stuck refresh thread is leaked on purpose, never joined.
pub(crate) fn drain_loop<E, V: Send + 'static>(
    rx: &Receiver<E>,
    stop: &AtomicBool,
    refresh: Refresh<V>,
    clock: impl Fn() -> u64,
    mut apply: impl FnMut(V),
    mut record: impl FnMut(E),
) {
    let Refresh {
        build,
        every_ms,
        mut pending,
    } = refresh;
    let mut last_refresh = clock();
    while !stop.load(Ordering::Relaxed) {
        if let Some(r) = &pending {
            match r.try_recv() {
                Ok(v) => {
                    apply(v);
                    pending = None;
                }
                Err(TryRecvError::Disconnected) => pending = None,
                Err(TryRecvError::Empty) => {}
            }
        }
        let t = clock();
        if pending.is_none() && refresh_due(last_refresh, t, every_ms) {
            last_refresh = t;
            let (tx, r) = sync_channel(1);
            let f = Arc::clone(&build);
            std::thread::spawn(move || {
                let _ = tx.send(f());
            });
            pending = Some(r);
        }
        match rx.recv_timeout(Duration::from_millis(100)) {
            Ok(ev) => record(ev),
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
    }
}

/// `disk number -> "C: D:"` from PDH instance names (needs two samples, ~0.3 s).
pub fn disk_labels() -> HashMap<u32, String> {
    let mut out = HashMap::new();
    if let Ok(mut s) = Sampler::new() {
        let _ = s.sample();
        std::thread::sleep(Duration::from_millis(300));
        if let Ok(rows) = s.sample() {
            for r in rows {
                out.insert(r.disk, r.volumes.join(" "));
            }
        }
    }
    out
}

/// The drive letters of each disk, read again now and then on a thread of its own: a disk number
/// is given to the next disk that is plugged in.
pub struct LabelWatch {
    labels: Arc<Mutex<HashMap<u32, String>>>,
    /// Dropping it ends the thread, which is never waited for.
    _stop: std::sync::mpsc::Sender<()>,
}

impl LabelWatch {
    /// The first read happens here.
    pub fn start() -> Self {
        Self::start_with(disk_labels, Duration::from_secs(5))
    }

    fn start_with(
        read: impl Fn() -> HashMap<u32, String> + Send + 'static,
        every: Duration,
    ) -> Self {
        let labels = Arc::new(Mutex::new(read()));
        let (stop, stopped) = channel::<()>();
        let shared = Arc::clone(&labels);
        std::thread::spawn(move || {
            while stopped.recv_timeout(every) == Err(RecvTimeoutError::Timeout) {
                let new = read();
                // nothing at all is a failed read, not a machine without disks
                if new.is_empty() {
                    continue;
                }
                if let Ok(mut l) = shared.lock() {
                    *l = new;
                }
            }
        });
        Self {
            labels,
            _stop: stop,
        }
    }

    pub fn current(&self) -> HashMap<u32, String> {
        self.labels.lock().map(|l| l.clone()).unwrap_or_default()
    }
}

#[cfg(test)]
impl Live {
    /// Pretend that collection started `secs` seconds ago.
    pub(crate) fn started_ago(&mut self, secs: u64) {
        self.started_ms = now_ms().saturating_sub(secs.saturating_mul(1000));
    }

    /// A view that holds `events` and collects nothing: no trace, no thread. It counts as having
    /// collected for as long as its history, see `started_ago`.
    pub(crate) fn offline(events: Vec<IoEvent>) -> Self {
        let mut agg = Aggregator::new(Config::default());
        for ev in &events {
            agg.record(ev);
        }
        Self {
            agg: Arc::new(Mutex::new(agg)),
            started_ms: now_ms()
                .saturating_sub(Config::default().history_secs.saturating_mul(1000)),
            history_secs: Config::default().history_secs,
            phys: None,
            backend: Backend::Local {
                collector: None,
                stop: Arc::default(),
                worker: None,
                phys_worker: None,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use diskwatch_core::{Filter, IoKind, SortBy};

    #[test]
    fn the_shown_window_is_no_longer_than_what_was_collected() {
        let mut live = Live::offline(Vec::new());
        live.started_ago(2);
        let now = now_ms();
        // two whole seconds and the running one
        assert_eq!(live.shown_window_secs(60, now), 3);
        assert_eq!(live.shown_window_secs(1, now), 1);
        live.started_ago(100);
        assert_eq!(live.shown_window_secs(5, now_ms()), 5);
    }

    #[test]
    fn the_physical_level_needs_the_disk_events() {
        for (disk_io, physical_level, traced) in [
            (false, false, false),
            (true, false, true),
            (false, true, true),
            (true, true, true),
        ] {
            let o = LiveOptions {
                disk_io,
                physical_level,
            };
            assert_eq!(collector_options(o).disk_io, traced, "{o:?}");
        }
    }

    #[test]
    fn the_physical_rows_are_there_only_when_they_are_kept() {
        let mut live = Live::offline(Vec::new());
        assert!(!live.has_physical());
        assert_eq!(live.with_physical(|_, _| 1), None);
        live.phys = Some(Arc::new(Mutex::new(Aggregator::new(Config::default()))));
        assert!(live.has_physical());
        assert_eq!(live.with_physical(|_, _| 1), Some(1));
    }

    #[test]
    fn physical_events_are_recorded_and_shown_to_the_observer() {
        let (tx, rx) = sync_channel(8);
        for bytes in [10, 20] {
            tx.send(IoEvent {
                ts_ms: 5_000,
                disk: 0,
                pid: 1,
                process: Arc::from("p"),
                file: None,
                kind: IoKind::Read,
                bytes,
                latency_us: None,
                volume: None,
            })
            .unwrap();
        }
        drop(tx);
        let agg = Mutex::new(Aggregator::new(Config::default()));
        let (seen_tx, seen) = channel();
        let observer: Observer = Box::new(move |e| seen_tx.send(e.bytes).unwrap());
        // ends by itself: nothing can arrive any more
        drain_physical(&rx.into(), &AtomicBool::new(false), &agg, observer);
        assert_eq!(seen.iter().collect::<Vec<_>>(), [10, 20]);
        let rows =
            agg.lock()
                .unwrap()
                .top_processes(0, 5_000, 5, SortBy::Bytes, 9, &Filter::default());
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].counters.read_bytes, 30);
    }

    #[test]
    fn the_physical_level_is_dropped_when_there_are_no_disk_events() {
        use diskwatch_etw::session::DiskUnavailable;
        let cfg = Config::default();
        let gone = DiskStatus::Unavailable(DiskUnavailable::Failed);
        let runs = |c: Option<u8>, disk| physical_parts(c, disk, &cfg).map(|(c, _)| c);
        assert_eq!(runs(Some(1), gone), None);
        assert_eq!(runs(Some(1), DiskStatus::Off), Some(1));
        assert_eq!(runs(None, DiskStatus::Off), None);
    }

    #[test]
    fn a_refresh_that_is_not_due_is_never_started() {
        let (ev_tx, ev_rx) = channel::<u32>();
        for i in 0..3 {
            ev_tx.send(i).unwrap();
        }
        drop(ev_tx);
        let (built_tx, built) = channel();
        let build: Arc<dyn Fn() -> u32 + Send + Sync> = Arc::new(move || {
            built_tx.send(()).unwrap();
            0
        });
        let refresh = Refresh {
            build,
            every_ms: u64::MAX,
            pending: None,
        };
        let mut seen = Vec::new();
        let stop = AtomicBool::new(false);
        drain_loop(&ev_rx, &stop, refresh, || 0, |_| {}, |e| seen.push(e));
        assert_eq!(seen, [0, 1, 2]);
        // ends only when every thread that holds the builder is gone, so nothing is missed
        assert_eq!(built.iter().count(), 0);
    }

    #[test]
    fn disk_labels_name_the_drive_letters_of_every_disk() {
        // read-only performance counters, as `diskwatch disks` reads them
        let mut sampler = Sampler::new().unwrap();
        let _ = sampler.sample();
        std::thread::sleep(Duration::from_millis(300));
        let want: HashMap<u32, String> = sampler
            .sample()
            .unwrap()
            .into_iter()
            .map(|r| (r.disk, r.volumes.join(" ")))
            .collect();
        assert!(!want.is_empty());
        assert_eq!(disk_labels(), want);
    }

    #[test]
    fn the_drive_letters_follow_a_disk_that_was_swapped() {
        let reads = std::sync::atomic::AtomicU32::new(0);
        let watch = LabelWatch::start_with(
            move || match reads.fetch_add(1, Ordering::SeqCst) {
                0 => HashMap::from([(2, "E:".to_string())]),
                // a failed read keeps what was known
                1 => HashMap::new(),
                _ => HashMap::from([(2, "F:".to_string())]),
            },
            Duration::from_millis(5),
        );
        let begun = std::time::Instant::now();
        while watch.current()[&2] != "F:" {
            assert!(begun.elapsed() < Duration::from_secs(30), "never refreshed");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn refresh_due_fires_only_after_the_interval() {
        assert!(!refresh_due(
            1_000,
            1_000 + VOLUME_REFRESH_MS - 1,
            VOLUME_REFRESH_MS
        ));
        assert!(refresh_due(
            1_000,
            1_000 + VOLUME_REFRESH_MS,
            VOLUME_REFRESH_MS
        ));
        assert!(
            !refresh_due(5_000, 1_000, VOLUME_REFRESH_MS),
            "clock step back"
        );
    }

    #[test]
    fn a_cancelled_prompt_is_not_logged_and_everything_else_is_a_fixed_line() {
        assert_eq!(fault_log(Fault::LaunchCancelled), None);
        assert_eq!(
            fault_log(Fault::BadData),
            Some("the helper sent invalid data")
        );
        assert_eq!(fault_log(Fault::Gone), Some("the helper stopped"));
    }

    #[test]
    fn rows_older_than_the_settling_time_are_counted_as_late() {
        let agg = Mutex::new(Aggregator::new(Config::default()));
        let shared = Mutex::new(HelperShared {
            state: HelperState {
                link: Link::Connected,
                folded: 0,
                dropped: 0,
                skipped: 0,
                late: 0,
            },
            stats: None,
            notes: VolumeNotes::new(),
        });
        let row = |sec: u64, ops: u64| DeltaRow {
            sec,
            disk: 0,
            volume: None,
            pid: 1,
            process: Arc::from("a.exe"),
            file: None,
            counters: diskwatch_core::Counters {
                read_ops: ops,
                ..Default::default()
            },
        };
        let mut observer: RowObserver = Box::new(|_| {});
        let mut poll = |rows| {
            let data = PollData {
                rows,
                ..PollData::default()
            };
            apply_poll(&agg, &shared, data, || 1_000_999, &mut observer);
            shared.lock().unwrap().state.late
        };
        // second 1000 is running; 998 is within the settling time, 997 is not; a row of a
        // clock slightly ahead is never late
        assert_eq!(poll(vec![row(1000, 1), row(998, 2), row(1001, 4)]), 0);
        assert_eq!(poll(vec![row(997, 8), row(900, 16)]), 24);
        assert_eq!(poll(vec![row(997, 1)]), 25, "it adds up");
    }

    #[test]
    fn a_value_still_being_built_is_applied_when_it_arrives() {
        let stop = Arc::new(AtomicBool::new(false));
        let (ev_tx, ev_rx) = channel::<u32>();
        let (late_tx, late_rx) = sync_channel(1);
        let (applied_tx, applied) = channel();
        let s = Arc::clone(&stop);
        let worker = std::thread::spawn(move || {
            let refresh: Arc<dyn Fn() -> u32 + Send + Sync> = Arc::new(|| 0);
            drain_loop(
                &ev_rx,
                &s,
                Refresh {
                    build: refresh,
                    every_ms: u64::MAX,
                    pending: Some(late_rx),
                },
                || 0,
                |v| applied_tx.send(v).unwrap(),
                |_| {},
            );
        });
        late_tx.send(7u32).unwrap();
        assert_eq!(applied.recv_timeout(Duration::from_secs(10)), Ok(7));
        stop.store(true, Ordering::Relaxed);
        worker.join().unwrap();
        drop(ev_tx);
    }

    #[test]
    fn no_refresh_starts_while_a_value_is_still_pending() {
        let stop = Arc::new(AtomicBool::new(false));
        let (ev_tx, ev_rx) = channel::<u32>();
        let (late_tx, late_rx) = sync_channel::<u32>(1);
        let (seen_tx, seen) = channel();
        let builds = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let s = Arc::clone(&stop);
        let b = Arc::clone(&builds);
        let worker = std::thread::spawn(move || {
            let build: Arc<dyn Fn() -> u32 + Send + Sync> = Arc::new(move || {
                b.fetch_add(1, Ordering::SeqCst);
                0
            });
            let refresh = Refresh {
                build,
                every_ms: 0,
                pending: Some(late_rx),
            };
            drain_loop(
                &ev_rx,
                &s,
                refresh,
                || 0,
                |_| {},
                |e| seen_tx.send(e).unwrap(),
            );
        });
        // several turns of the loop, each of them due for a refresh
        for i in 0..3 {
            ev_tx.send(i).unwrap();
            assert_eq!(seen.recv_timeout(Duration::from_secs(10)), Ok(i));
        }
        assert_eq!(builds.load(Ordering::SeqCst), 0);
        stop.store(true, Ordering::Relaxed);
        worker.join().unwrap();
        drop(late_tx);
    }

    #[test]
    fn shutdown_stops_collector_before_joining_worker() {
        let stop = Arc::new(AtomicBool::new(false));
        let log = Arc::new(Mutex::new(Vec::new()));
        let (release_tx, release_rx) = channel::<()>();
        let (s, l) = (Arc::clone(&stop), Arc::clone(&log));
        let worker = std::thread::spawn(move || {
            while !s.load(Ordering::Relaxed) {
                std::thread::yield_now();
            }
            // Only the collector stop releases us; joining first would never get here in time.
            let got = release_rx.recv_timeout(Duration::from_secs(10)).is_ok();
            l.lock().unwrap().push(if got { "exit" } else { "timeout" });
        });
        let l2 = Arc::clone(&log);
        let s2 = Arc::clone(&stop);
        shutdown(&stop, Some(worker), move || {
            assert!(s2.load(Ordering::Relaxed), "flag set before stop");
            l2.lock().unwrap().push("stop");
            release_tx.send(()).unwrap();
        });
        assert_eq!(*log.lock().unwrap(), vec!["stop", "exit"]);
    }

    #[test]
    fn hung_refresh_does_not_block_drain_or_shutdown() {
        let stop = Arc::new(AtomicBool::new(false));
        let (ev_tx, ev_rx) = channel::<u32>();
        let (started_tx, started_rx) = channel::<()>();
        let (block_tx, block_rx) = channel::<()>();
        let block_rx = Mutex::new(block_rx);
        let started_tx = Mutex::new(started_tx);
        // Never returns until the test releases it at the very end.
        let refresh: Arc<dyn Fn() -> u32 + Send + Sync> = Arc::new(move || {
            let _ = started_tx.lock().unwrap().send(());
            let _ = block_rx.lock().unwrap().recv();
            1
        });
        let (rec_tx, rec_rx) = channel::<u32>();
        let (done_tx, done_rx) = channel::<()>();
        let s = Arc::clone(&stop);
        let worker = std::thread::spawn(move || {
            drain_loop(
                &ev_rx,
                &s,
                Refresh {
                    build: refresh,
                    every_ms: 0,
                    pending: None,
                },
                || 1_000,
                |_v: u32| {},
                |e| rec_tx.send(e).unwrap(),
            );
            done_tx.send(()).unwrap();
        });
        started_rx.recv_timeout(Duration::from_secs(10)).unwrap();
        // The drain keeps working while the refresh is stuck.
        ev_tx.send(7).unwrap();
        assert_eq!(rec_rx.recv_timeout(Duration::from_secs(10)).unwrap(), 7);
        stop.store(true, Ordering::Relaxed);
        done_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("worker exits although the refresh never returned");
        worker.join().unwrap();
        let _ = block_tx.send(());
    }
}
