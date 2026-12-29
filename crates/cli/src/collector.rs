//! `diskwatch collector` (D75): the elevated half of the split. It traces ETW and hands the rows
//! to the one program that started it, over the pipe of `diskwatch_ipc::collector`. It reads no
//! settings, writes no file and starts no process. What it decides is tested without ETW; `run`
//! itself needs an elevated process.

use crate::live::{drain_loop, now_ms, Refresh, EVENT_QUEUE_CAP, VOLUME_REFRESH_MS};
use diskwatch_core::delta::{DeltaBuffer, DeltaLimits};
#[cfg(test)]
use diskwatch_core::IoEvent;
use diskwatch_core::{DeltaRow, VolumeMap};
use diskwatch_etw::channel::{event_channel, EventReceiver};
use diskwatch_etw::decode::DecodeStats;
use diskwatch_etw::elevation::is_elevated;
use diskwatch_etw::session::{stop_own_sessions, Collector, CollectorOptions, CollectorStats};
use diskwatch_etw::volumes::build_volume_map;
use diskwatch_ipc::collector::machine::{Batch, Feed};
use diskwatch_ipc::collector::proto::{ExitReason, LaunchArgs};
use diskwatch_ipc::collector::wire::WireStats;
use diskwatch_ipc::collector::{serve, ServerPolicy, ServerStatus, ServerTiming, StopSignal};
use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, sync_channel, Receiver, RecvTimeoutError, SyncSender};
use std::sync::{Arc, Condvar, Mutex, OnceLock, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;
use windows::core::BOOL;
use windows::Win32::System::Console::SetConsoleCtrlHandler;
use windows::Win32::System::LibraryLoader::{
    SetDefaultDllDirectories, LOAD_LIBRARY_SEARCH_SYSTEM32,
};

/// How long a console event handler waits for the trace to be stopped. Windows ends the process
/// as soon as the handler of a closing console returns, and gives it about 5 s.
const CLOSE_WAIT: Duration = Duration::from_secs(4);
/// How long the first volume map is waited for. Well inside the client's wait for its `hello`.
const VOLUME_WAIT: Duration = Duration::from_secs(3);
/// How long the last lines may take to reach the console.
const PRINT_WAIT: Duration = Duration::from_secs(1);
/// Lines waiting for the console; more are thrown away.
const PRINT_QUEUE: usize = 16;

/// From now on DLLs that are loaded by name come from System32 only, never from the folder of the
/// executable (the static imports are covered by `/DEPENDENTLOADFLAG`, see `build.rs`).
pub fn harden_dll_search() -> bool {
    // SAFETY: a process-wide setting with a constant flag; no pointers are involved.
    unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) }.is_ok()
}

/// Console output from a thread of its own: a console that is not being drained (a text
/// selection in the window, a full pipe) must never stop the collector or keep a trace alive.
pub struct Printer {
    lines: SyncSender<String>,
    done: Receiver<()>,
}

impl Printer {
    pub fn new(mut out: impl Write + Send + 'static) -> Self {
        let (lines, queue) = sync_channel::<String>(PRINT_QUEUE);
        let (finished, done) = channel();
        std::thread::spawn(move || {
            for line in queue {
                let _ = writeln!(out, "{line}");
                let _ = out.flush();
            }
            let _ = finished.send(());
        });
        Self { lines, done }
    }

    /// Never blocks; false when the line was thrown away.
    pub fn say(&self, line: impl Into<String>) -> bool {
        self.lines.try_send(line.into()).is_ok()
    }

    /// Wait at most `wait` for the queued lines to be written; true when they were.
    pub fn finish(self, wait: Duration) -> bool {
        drop(self.lines);
        self.done.recv_timeout(wait).is_ok()
    }
}

#[derive(Default)]
struct Latch {
    set: Mutex<bool>,
    changed: Condvar,
}

impl Latch {
    fn set(&self) {
        *self.set.lock().unwrap_or_else(PoisonError::into_inner) = true;
        self.changed.notify_all();
    }

    fn wait(&self, d: Duration) -> bool {
        let set = self.set.lock().unwrap_or_else(PoisonError::into_inner);
        let (set, _) = self
            .changed
            .wait_timeout_while(set, d, |s| !*s)
            .unwrap_or_else(PoisonError::into_inner);
        *set
    }
}

/// The way out when the console is closed or Ctrl+C is pressed.
pub struct Shutdown {
    stop: StopSignal,
    cleaned: Latch,
    last_resort: Box<dyn Fn() + Send + Sync>,
}

impl Shutdown {
    /// `last_resort` stops the trace from outside when the server did not do it in time.
    pub fn new(stop: StopSignal, last_resort: Box<dyn Fn() + Send + Sync>) -> Self {
        Self {
            stop,
            cleaned: Latch::default(),
            last_resort,
        }
    }

    /// Ask the server to end and do not return before the data source is gone: after at most
    /// `wait` the last resort runs.
    pub fn request(&self, wait: Duration) {
        self.stop.set();
        if !self.cleaned.wait(wait) {
            (self.last_resort)();
        }
    }
}

/// Serve the one client, then report that the data source (and its trace) is gone.
pub fn serve_session<F: Feed>(
    args: &LaunchArgs,
    policy: &ServerPolicy,
    timing: ServerTiming,
    feed: F,
    shutdown: &Shutdown,
    status: &dyn Fn(ServerStatus),
) -> ExitReason {
    // `serve` owns the feed: it is dropped before this returns.
    let reason = serve(
        args,
        policy,
        timing,
        feed,
        env!("CARGO_PKG_VERSION"),
        &shutdown.stop,
        status,
    );
    shutdown.cleaned.set();
    reason
}

/// The thread that moves decoded events into the bounded buffer, whatever the server is doing.
pub struct Pump {
    buffer: Arc<Mutex<DeltaBuffer>>,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl Pump {
    /// `pending` is a value that is still being built; it is applied when it arrives.
    pub fn start<V: Send + 'static>(
        events: impl Into<EventReceiver>,
        pending: Option<Receiver<V>>,
        refresh: Arc<dyn Fn() -> V + Send + Sync>,
        interval_ms: u64,
        apply: impl FnMut(V) + Send + 'static,
    ) -> Self {
        let buffer = Arc::new(Mutex::new(DeltaBuffer::new(DeltaLimits::default())));
        let stop = Arc::new(AtomicBool::new(false));
        let (b, s) = (Arc::clone(&buffer), Arc::clone(&stop));
        let EventReceiver {
            rx: events,
            backlog,
        } = events.into();
        let worker = std::thread::spawn(move || {
            drain_loop(
                &events,
                &s,
                Refresh {
                    build: refresh,
                    every_ms: interval_ms,
                    pending,
                },
                now_ms,
                apply,
                |ev| {
                    backlog.took();
                    if let Ok(mut b) = b.lock() {
                        b.record(&ev);
                    }
                },
            );
        });
        Self {
            buffer,
            stop,
            worker: Some(worker),
        }
    }

    /// False once the thread ended or the buffer is unusable.
    pub fn healthy(&self) -> bool {
        self.worker.as_ref().is_some_and(|w| !w.is_finished()) && !self.buffer.is_poisoned()
    }

    /// Rows still inside the history at `now_ms`; of the statistics only the buffer's own.
    pub fn take(
        &self,
        now_ms: u64,
        max_rows: usize,
        fits: &mut dyn FnMut(&DeltaRow) -> bool,
    ) -> Option<Batch> {
        let mut buffer = self.buffer.lock().ok()?;
        buffer.expire(now_ms / 1000);
        let rows = buffer.take(max_rows, fits);
        Some(Batch {
            rows,
            more: !buffer.is_empty(),
            stats: WireStats {
                folded: buffer.folded(),
                dropped: buffer.dropped(),
                ..WireStats::default()
            },
        })
    }
}

impl Drop for Pump {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(w) = self.worker.take() {
            let _ = w.join();
        }
    }
}

/// Add the collector's counters to what goes over the wire.
pub fn wire_stats(from: &CollectorStats, into: &mut WireStats) {
    into.etw_lost = from.etw_lost;
    into.channel_drops = from.backpressure_drops;
    into.unnamed = from.decode.unnamed;
    into.unmapped = from.decode.unmapped;
    into.name_evictions = from.name_evictions;
    into.not_attributable = from.decode.not_attributable.clone();
}

/// The counters of a helper, as the views know them (the volume notes are not sent: the client
/// can read them itself).
pub fn collector_stats(from: &WireStats) -> CollectorStats {
    CollectorStats {
        decode: DecodeStats {
            unnamed: from.unnamed,
            unmapped: from.unmapped,
            not_attributable: from.not_attributable.clone(),
            ..DecodeStats::default()
        },
        name_evictions: from.name_evictions,
        backpressure_drops: from.channel_drops,
        etw_lost: from.etw_lost,
        ..CollectorStats::default()
    }
}

/// Build a value on a thread of its own and wait at most `wait` for it: the system calls behind
/// the volume map have no timeout, and a sick drive must not hold the server thread. Late or
/// failed, the default stands in; a late value still arrives on the returned channel. A call
/// that never returns leaves its thread behind.
fn build_within<V: Default + Send + 'static>(
    build: impl FnOnce() -> V + Send + 'static,
    wait: Duration,
) -> (V, Option<Receiver<V>>) {
    let (tx, rx) = sync_channel(1);
    std::thread::spawn(move || {
        let _ = tx.send(build());
    });
    match rx.recv_timeout(wait) {
        Ok(v) => (v, None),
        Err(RecvTimeoutError::Timeout) => (V::default(), Some(rx)),
        Err(RecvTimeoutError::Disconnected) => (V::default(), None),
    }
}

/// The real data source: one ETW session and its pump. Fields drop in this order: the trace is
/// stopped first.
struct EtwFeed {
    running: Option<(Collector, Pump)>,
    build: fn() -> VolumeMap,
    wait: Duration,
    /// The first volume map, from `prepare` until `start`.
    first: (VolumeMap, Option<Receiver<VolumeMap>>),
}

impl Default for EtwFeed {
    fn default() -> Self {
        Self::new(build_volume_map, VOLUME_WAIT)
    }
}

impl EtwFeed {
    fn new(build: fn() -> VolumeMap, wait: Duration) -> Self {
        Self {
            running: None,
            build,
            wait,
            first: Default::default(),
        }
    }
}

impl Feed for EtwFeed {
    fn prepare(&mut self) {
        self.first = build_within(self.build, self.wait);
    }

    fn start(&mut self) -> bool {
        let (tx, events) = event_channel(EVENT_QUEUE_CAP);
        let (map, late) = std::mem::take(&mut self.first);
        // `wire_stats` sends nothing about the threads of unnamed operations.
        let options = CollectorOptions {
            no_thread_owner: true,
            ..CollectorOptions::default()
        };
        let Ok(collector) = Collector::start_with(map, tx, options) else {
            return false;
        };
        let volumes = collector.volume_handle();
        let pump = Pump::start(
            events,
            late,
            Arc::new(self.build),
            VOLUME_REFRESH_MS,
            move |v| {
                let _ = volumes.set_volumes(v);
            },
        );
        self.running = Some((collector, pump));
        true
    }

    fn healthy(&mut self) -> bool {
        self.running
            .as_ref()
            .is_some_and(|(c, p)| c.is_alive() && p.healthy())
    }

    fn take(&mut self, max_rows: usize, fits: &mut dyn FnMut(&DeltaRow) -> bool) -> Option<Batch> {
        let (collector, pump) = self.running.as_ref()?;
        let mut batch = pump.take(now_ms(), max_rows, fits)?;
        wire_stats(&collector.stats(), &mut batch.stats);
        Some(batch)
    }
}

static CONSOLE: OnceLock<Arc<Shutdown>> = OnceLock::new();

unsafe extern "system" fn console_event(_kind: u32) -> BOOL {
    // Ctrl+C, Ctrl+Break, the window closing, logoff, shutdown: all end the collector.
    if let Some(s) = CONSOLE.get() {
        s.request(CLOSE_WAIT);
    }
    true.into()
}

/// Run the elevated collector for the client named by `args`; the exit code says why it ended.
pub fn run(args: &LaunchArgs) -> u32 {
    let printer = Printer::new(std::io::stdout());
    let end = |printer: Printer, reason: ExitReason| {
        printer.say(format!("diskwatch collector: {}", reason.message()));
        printer.finish(PRINT_WAIT);
        reason.code()
    };
    if !is_elevated() {
        return end(printer, ExitReason::NotElevated);
    }
    // The default hook writes to stderr before unwinding: a blocked console would then keep the
    // trace running. Unwinding drops it; the exit code (101) still tells.
    std::panic::set_hook(Box::new(|_| {}));
    let (Ok(stop), Ok(policy)) = (StopSignal::new(), ServerPolicy::strict()) else {
        return end(printer, ExitReason::Setup);
    };
    let shutdown = Arc::new(Shutdown::new(stop, Box::new(stop_own_sessions)));
    let _ = CONSOLE.set(Arc::clone(&shutdown));
    // SAFETY: the handler is a plain function that stays valid for the whole process.
    if unsafe { SetConsoleCtrlHandler(Some(console_event), true) }.is_err() {
        // Closing the window could then leave the trace running.
        return end(printer, ExitReason::Setup);
    }
    printer.say(format!(
        "diskwatch collector: administrator helper of diskwatch (process {}).\n\
         It gives the file activity of every user and program to that process.\n\
         Close this window to stop it.",
        args.client_pid
    ));
    let reason = serve_session(
        args,
        &policy,
        ServerTiming::default(),
        EtwFeed::default(),
        &shutdown,
        &|status| {
            printer.say(format!("diskwatch collector: {}", status.text()));
        },
    );
    end(printer, reason)
}

#[cfg(test)]
#[path = "collector_tests.rs"]
mod tests;
