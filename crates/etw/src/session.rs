//! ETW session for `Microsoft-Windows-Kernel-File` (administrator only).
//!
//! Each `Collector` owns a session named `diskwatch-kernel-file-<pid>-<n>-<created>` (see `sessions`), so
//! several collectors and processes coexist. With `disk_io` it also owns a system logger session
//! named the same way for the disk events (`disktrace`, D112). Stale sessions of dead owners
//! (left by a crash) are stopped before starting, and both are stopped when `Collector` is dropped.

use crate::channel::EventSink;
use crate::decode::{
    decode_hot, DecodeStats, Decoder, RawEvent, UnnamedProcess, EVENT_CREATE, EVENT_NAME_CREATE,
    EVENT_NAME_DELETE, EVENT_OP_END, EVENT_READ, EVENT_WRITE,
};
use crate::diskio::{
    decode_disk_io, record_disk_io, DiskIoEvent, OPCODE_DISK_READ, OPCODE_DISK_WRITE,
};
use crate::disktrace::{begin_kernel, DiskTrace, EndTrace, StopFn};
use crate::elevation::is_elevated;
use crate::lifetimes::{
    decode_thread, At, Lifetimes, OPCODE_END, OPCODE_RUNNING, OPCODE_START, PROCESS_CAP,
    PROCESS_GUID, THREAD_CAP, THREAD_GUID,
};
use crate::rundown::{Failure, SystemRundown};
use crate::sessions::{
    cleanup_stale_sessions, next_session_name, process_image, release_session_name,
    stop_owned_sessions, NAME_BYTES,
};
use diskwatch_core::reconcile::PhysicalHistory;
use diskwatch_core::{IoEvent, IoKind, VolumeMap, VolumeNotes, NO_PID};
use ferrisetw::parser::{Parser, Pointer};
use ferrisetw::provider::Provider;
use ferrisetw::schema_locator::SchemaLocator;
use ferrisetw::trace::{stop_trace_by_name, TraceProperties, TraceTrait, UserTrace};
use ferrisetw::{EventRecord, GUID};
use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{channel, RecvTimeoutError, Sender};
use std::sync::{Arc, LazyLock, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use windows::core::PCWSTR;
use windows::Win32::Foundation::CloseHandle;
use windows::Win32::System::Diagnostics::Etw::{
    ControlTraceW, EnableTraceEx2, CONTROLTRACE_HANDLE, EVENT_CONTROL_CODE_CAPTURE_STATE,
    EVENT_HEADER_FLAG_32_BIT_HEADER, EVENT_RECORD, EVENT_TRACE_CONTROL_QUERY,
    EVENT_TRACE_PROPERTIES, WNODE_FLAG_TRACED_GUID,
};
use windows::Win32::System::Performance::QueryPerformanceFrequency;
use windows::Win32::System::Threading::{
    GetProcessIdOfThread, OpenThread, THREAD_QUERY_LIMITED_INFORMATION,
};

const KERNEL_FILE_GUID: u128 = 0xedd08927_9cc4_4e65_b970_c2560fb5c289;
/// Keywords: OP_END 0x40 | CREATE 0x80 | READ 0x100 | WRITE 0x200.
/// OP_END gives the end of each operation, whose distance from the start is the response time.
/// FILENAME (0x10) is left out (D121): on Windows build 26300 the kernel wrote none of its
/// events and counted every one as lost, which was the whole lost-event figure.
const KEYWORDS: u64 = 0x40 | 0x80 | 0x100 | 0x200;
/// The Kernel-File keyword of `NameCreate` and `NameDelete`, left out of `KEYWORDS` (D121).
const KEYWORD_FILENAME: u64 = 0x10;
const NAME_TABLE_CAP: usize = 200_000;
const PROCESS_CACHE_CAP: usize = 8192;
/// A resolved name is trusted this long; a reused pid is corrected after at most this.
const PROCESS_NAME_TTL_MS: u64 = 30_000;
/// A fallback name (`pid N`, process not openable yet or gone) is retried after this.
const PROCESS_FALLBACK_TTL_MS: u64 = 2_000;
/// Processes listed in `CollectorStats::unnamed_processes`.
const UNNAMED_PROCESSES_SHOWN: usize = 5;
/// How long the kernel's lost-event figure is reused: the views ask for the stats on every frame,
/// and each answer costs a `ControlTraceW` query per session. Shorter than the views' own refresh.
const LOST_TTL: Duration = Duration::from_millis(400);
/// Room kept in the callback's buffer of finished events between two events.
const FINISHED_KEEP: usize = 64;
/// ETW buffer size in KB. ferrisetw's default (32 KB, system-chosen buffer counts) dropped
/// tens of thousands of events per minute under a busy disk (a test run, a build).
const BUFFER_KIB: u32 = 256;
/// Buffers kept allocated from the start (4 MB of non-paged pool). Doubling this did not reduce
/// the loss (D117), so the count stays small.
const MIN_BUFFERS: u32 = 16;
/// Upper bound the kernel may grow to under load (32 MB); it shrinks back when idle.
const MAX_BUFFERS: u32 = 128;

/// Session properties: larger buffers than the ferrisetw default, same logging mode and flush.
fn trace_properties() -> TraceProperties {
    TraceProperties {
        buffer_size: BUFFER_KIB,
        min_buffer: MIN_BUFFERS,
        max_buffer: MAX_BUFFERS,
        ..TraceProperties::default()
    }
}

#[derive(Debug)]
pub enum Error {
    /// The process is not elevated: ETW kernel providers need administrator rights.
    NotElevated,
    /// ETW refused to start or stop the session.
    Trace(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::NotElevated => write!(
                f,
                "administrator rights are required for ETW file tracing; run diskwatch from an elevated terminal (PDH totals work without admin)"
            ),
            Error::Trace(s) => write!(f, "ETW session error: {s}"),
        }
    }
}
impl std::error::Error for Error {}

struct Shared {
    decoder: Mutex<Decoder>,
    procs: Mutex<ProcCache>,
    tx: EventSink,
    /// Events dropped because the consumer was too slow (channel full).
    backpressure: AtomicU64,
    system_rundown: Mutex<SystemRundown>,
    /// Bytes per disk from the `DiskIo` events; `Some` only when the user opted in (D67).
    physical: Option<Arc<Mutex<PhysicalHistory>>>,
    /// Where the physical I/O goes as events, when the user asked for the disk level (D100).
    disk_tx: Option<EventSink>,
    /// Thread id to the pid that owns it, with the time it was asked (ms).
    threads: Mutex<HashMap<u32, (Option<u32>, u64)>>,
    /// Who had each thread and process id, from the events of the disk trace (D112).
    lives: Mutex<Lives>,
    /// Disk transfers waiting for their file's name (D112), oldest first.
    held: Mutex<VecDeque<Held>>,
    /// Disk transfers decoded so far, and when the last one arrived (ms, 0 = never).
    disk_events: AtomicU64,
    disk_last_ms: AtomicU64,
    /// When the kernel was last asked for its lost events, and the answer.
    lost: Mutex<Option<(Instant, Option<u64>)>>,
}

impl Shared {
    /// State for the file trace alone: no disk level, every counter and table empty.
    fn new(decoder: Decoder, tx: impl Into<EventSink>) -> Self {
        Self {
            decoder: Mutex::new(decoder),
            procs: Mutex::new(ProcCache::new(PROCESS_CACHE_CAP)),
            tx: tx.into(),
            backpressure: AtomicU64::new(0),
            system_rundown: Mutex::default(),
            physical: None,
            disk_tx: None,
            threads: Mutex::default(),
            lives: Mutex::default(),
            held: Mutex::default(),
            disk_events: AtomicU64::new(0),
            disk_last_ms: AtomicU64::new(0),
            lost: Mutex::default(),
        }
    }
}

/// What the collector traces beyond the default. Every field is off by default, so the default
/// session is exactly the Kernel-File one.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CollectorOptions {
    /// Also trace the kernel's disk events (a system logger session, D112) and count the bytes
    /// that reach each physical disk (`Collector::physical`). Administrator only, like the rest.
    /// When it cannot be started the file trace runs all the same, see `disk_status`.
    pub disk_io: bool,
    /// Do not ask Windows which process owns the thread of an unnamed operation: it only feeds
    /// `UnnamedKinds::other_thread` and `unknown_thread`, which then stay zero. For a caller
    /// that never shows `CollectorStats::unnamed_processes`, such as the elevated helper.
    pub no_thread_owner: bool,
}

/// Counters of what the collector could not use.
#[derive(Debug, Clone, Default)]
pub struct CollectorStats {
    pub decode: DecodeStats,
    /// The processes with the most unnamed bytes (D89); empty unless from a local trace.
    pub unnamed_processes: Vec<UnnamedProcess>,
    pub name_evictions: u64,
    pub backpressure_drops: u64,
    /// Events the kernel dropped because ETW buffers overflowed; `None` if unavailable.
    pub etw_lost: Option<u64>,
    /// Kind and span of every volume the decoder knows (D70); empty if the lock is poisoned.
    pub volume_notes: VolumeNotes,
    /// Win32 result of the rundown request (0 = accepted, `u32::MAX` = the session could not be
    /// queried); `None` when these counters are not from a local trace (demo, helper).
    pub rundown: Option<u32>,
    /// The system logger rundown that names already open files (D81).
    pub system_rundown: SystemRundown,
}

/// Why events have no file name (D80): numbers only, no names or paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NameDiag {
    pub unnamed_bytes: u64,
    pub unnamed_after_clear: u64,
    pub table_clears: u64,
    pub startup_names: u64,
    pub rundown: u32,
    pub system: SystemRundown,
    /// Lists the system rundown handed over so far, and names they really added.
    pub rundown_lists: u64,
    pub rundown_names_added: u64,
}

impl CollectorStats {
    /// `None` unless the counters come from a local trace.
    pub fn name_diag(&self) -> Option<NameDiag> {
        self.rundown.map(|rundown| NameDiag {
            unnamed_bytes: self.decode.unnamed_bytes,
            unnamed_after_clear: self.decode.unnamed_after_clear,
            table_clears: self.name_evictions,
            startup_names: self.decode.startup_names,
            rundown,
            system: self.system_rundown,
            rundown_lists: self.decode.rundown_lists,
            rundown_names_added: self.decode.rundown_names_added,
        })
    }

    /// Events that never reached the consumer: dropped by the kernel (when ETW can tell) or by
    /// the full channel. This is what the views and the reports call lost; an export taken
    /// through a helper adds what the helper connection left out.
    pub fn lost_events(&self) -> u64 {
        self.etw_lost
            .unwrap_or(0)
            .saturating_add(self.backpressure_drops)
    }
}

/// Why the disk events asked for are not collected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiskUnavailable {
    /// Windows runs only a few system loggers at once and all are taken.
    NoFreeLogger,
    /// The system logger session could not be started (see the error log).
    Failed,
    /// The disk trace ran and then ended: another tool stopped it, or reading it failed.
    Stopped,
}

impl std::fmt::Display for DiskUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            DiskUnavailable::NoFreeLogger => {
                "every Windows system logger is in use by other tracing tools"
            }
            DiskUnavailable::Failed => {
                "the system logger session could not be started (see the error log)"
            }
            DiskUnavailable::Stopped => {
                "the disk trace ended while diskwatch ran (another tool may have stopped it)"
            }
        })
    }
}

/// What the disk trace has delivered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiskActivity {
    pub started_ms: u64,
    pub last_event_ms: Option<u64>,
    /// Reads and writes decoded.
    pub events: u64,
}

impl DiskActivity {
    /// Since when no disk event has arrived: the last one, or the start.
    pub fn quiet_since_ms(&self) -> u64 {
        self.last_event_ms.unwrap_or(self.started_ms)
    }
}

/// Where the disk events of one collector stand.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum DiskStatus {
    /// Not asked for, or not a trace of this process.
    #[default]
    Off,
    Running(DiskActivity),
    Unavailable(DiskUnavailable),
}

pub struct Collector {
    trace: Option<EndTrace>,
    shared: Arc<Shared>,
    /// This collector's own session name; the only one it ever queries or stops.
    name: String,
    /// Stops a session by name (`stop_trace_by_name`; a fake in tests).
    stop_fn: StopFn,
    /// The thread inside `ProcessTrace`; it ends only when the trace does. Never joined.
    processing: Option<JoinHandle<()>>,
    /// Result of the rundown request (`CollectorStats::rundown`).
    rundown: u32,
    /// Collects and seeds the names of open files (D81); joined on stop, so its session never
    /// outlives the collector.
    seeder: Option<Worker>,
    /// The disk events' own session (D112); stopped on drop.
    disk: Option<DiskTrace>,
    /// Names the held disk transfers when their time has come; joined on stop.
    namer: Option<Worker>,
    disk_failure: Option<DiskUnavailable>,
    disk_started_ms: u64,
}

/// Lets another thread replace the collector's volume map while it runs.
#[derive(Clone)]
pub struct VolumeHandle(Arc<Shared>);

impl VolumeHandle {
    /// Swap the map; returns false if the decoder lock is poisoned. Earlier stats stay intact.
    pub fn set_volumes(&self, volumes: VolumeMap) -> bool {
        match self.0.decoder.lock() {
            Ok(mut d) => {
                d.set_volumes(volumes);
                true
            }
            Err(_) => false,
        }
    }
}

fn real_stop(name: &str) {
    let _ = stop_trace_by_name(name);
}

impl Collector {
    /// Start tracing; decoded events are sent to `tx` (non-blocking, drops are counted).
    pub fn start(volumes: VolumeMap, tx: impl Into<EventSink>) -> Result<Self, Error> {
        Self::start_with(volumes, tx, CollectorOptions::default())
    }

    /// `start` with options. With `disk_io` a system logger session for the disk events starts
    /// too (D112); it is stopped with the collector. Its failure does not fail the start.
    pub fn start_with(
        volumes: VolumeMap,
        tx: impl Into<EventSink>,
        options: CollectorOptions,
    ) -> Result<Self, Error> {
        Self::start_split(volumes, tx, options, None)
    }

    /// `start_with`, plus `disk_tx`: every I/O that reaches a physical disk is also sent there as
    /// an event of its own (D100). It needs `options.disk_io`, and is ignored without it.
    pub fn start_split(
        volumes: VolumeMap,
        tx: impl Into<EventSink>,
        options: CollectorOptions,
        disk_tx: Option<EventSink>,
    ) -> Result<Self, Error> {
        if !is_elevated() {
            return Err(Error::NotElevated);
        }
        // Clean sessions of dead diskwatch processes only; live ones keep tracing.
        cleanup_stale_sessions(&mut real_stop);
        let name = next_session_name();

        let shared = Arc::new(Shared {
            physical: options
                .disk_io
                .then(|| Arc::new(Mutex::new(PhysicalHistory::new(now_ms())))),
            disk_tx: disk_tx.filter(|_| options.disk_io),
            ..Shared::new(live_decoder(volumes, !options.no_thread_owner), tx)
        });
        let cb_shared = Arc::clone(&shared);
        let provider = Provider::by_guid(KERNEL_FILE_GUID)
            .any(KEYWORDS)
            .add_callback(move |rec: &EventRecord, loc: &SchemaLocator| {
                on_event(&cb_shared, rec, loc)
            })
            .build();
        let session = UserTrace::new()
            .named(name.clone())
            .set_trace_properties(trace_properties())
            .enable(provider);
        // What `start_and_process` does, but the thread is kept so `is_alive` can watch it.
        let (trace, handle) = session.start().map_err(|e| {
            // ferrisetw leaves the session running when a later step of the start failed.
            real_stop(&name);
            release_session_name(&name);
            Error::Trace(format!("{e:?}"))
        })?;
        let processing = std::thread::spawn(move || {
            let _ = UserTrace::process_from_handle(handle);
        });
        // Before the rundown, whose system logger lives half a second: the long-lived one gets
        // a free slot first.
        let disk_started_ms = now_ms();
        let (disk, disk_failure) = match shared.physical.as_ref().map(Arc::clone) {
            Some(history) => {
                let hz = qpc_frequency();
                let disk_shared = Arc::clone(&shared);
                let attribute = shared.disk_tx.is_some();
                disk_outcome(DiskTrace::start(
                    next_session_name(),
                    Box::new(real_stop),
                    move |session, ended| {
                        begin_kernel(session, ended, attribute, move |rec, loc| {
                            on_trace_record(&disk_shared, &history, rec, loc, hz)
                        })
                    },
                ))
            }
            None => (None, None),
        };
        let namer = (disk.is_some() && shared.disk_tx.is_some())
            .then(|| spawn_namer(Arc::clone(&shared), NAME_POLL));
        // Best effort (D15): ask the provider to replay the names of open files. It delivers very
        // few; the system logger rundown below (D81) is what names most of them.
        let rundown = request_rundown(&name, &query_session);
        let seeder = crate::rundown::enabled().then(|| {
            spawn_seeder(Arc::clone(&shared), Reseed::default(), || {
                crate::rundown::collect_file_names(crate::rundown::RUN)
            })
        });
        let end: EndTrace = Box::new(move || trace.stop().map_err(|e| format!("{e:?}")));
        Ok(Self {
            disk,
            namer,
            disk_failure,
            disk_started_ms,
            rundown,
            seeder,
            trace: Some(end),
            shared,
            name,
            stop_fn: Box::new(real_stop),
            processing: Some(processing),
        })
    }

    /// Call before collecting the names that `seed_names` will get.
    pub fn begin_rundown(&self) {
        begin_rundown(&self.shared);
    }

    /// Add names of already open files (see `rundown`, D81). False when none was added: more
    /// files were deleted since `begin_rundown` (or since the start) than can be remembered, so
    /// the list may be stale (D98).
    #[must_use]
    pub fn seed_names(&self, names: Vec<(u64, String)>) -> bool {
        seed(&self.shared, names)
    }

    fn join_seeder(&mut self) {
        if let Some(seeder) = self.seeder.take() {
            seeder.join();
        }
    }

    pub fn stats(&self) -> CollectorStats {
        let (decode, unnamed_processes, name_evictions, volume_notes) =
            match self.shared.decoder.lock() {
                Ok(d) => (
                    d.stats().clone(),
                    d.top_unnamed(UNNAMED_PROCESSES_SHOWN),
                    d.name_evictions(),
                    d.volume_notes(),
                ),
                Err(_) => (DecodeStats::default(), Vec::new(), 0, VolumeNotes::new()),
            };
        CollectorStats {
            decode,
            unnamed_processes,
            name_evictions,
            backpressure_drops: self.shared.backpressure.load(Ordering::Relaxed),
            etw_lost: self.recent_lost(Instant::now(), &query_session),
            volume_notes,
            rundown: Some(self.rundown),
            system_rundown: self
                .shared
                .system_rundown
                .lock()
                .map_or(SystemRundown::Failed, |s| *s),
        }
    }

    /// `lost_by_etw`, asked again only when the last answer is `LOST_TTL` old at `now`.
    fn recent_lost(&self, now: Instant, query: &dyn Fn(&str) -> Option<(u64, u64)>) -> Option<u64> {
        let Ok(mut last) = self.shared.lost.lock() else {
            return self.lost_by_etw(query);
        };
        if let Some((at, lost)) = *last {
            if now.saturating_duration_since(at) < LOST_TTL {
                return lost;
            }
        }
        let lost = self.lost_by_etw(query);
        *last = Some((now, lost));
        lost
    }

    /// What the kernel dropped in the file session and in the disk session together.
    fn lost_by_etw(&self, query: &dyn Fn(&str) -> Option<(u64, u64)>) -> Option<u64> {
        let file = query_events_lost(&self.name, query)?;
        let disk = self
            .disk
            .as_ref()
            .and_then(|d| query_events_lost(d.name(), query));
        Some(file.saturating_add(disk.unwrap_or(0)))
    }

    /// Whether the disk events are collected, and what has arrived.
    pub fn disk_status(&self) -> DiskStatus {
        if let Some(why) = self.disk_failure {
            return DiskStatus::Unavailable(why);
        }
        if self.shared.physical.is_none() {
            return DiskStatus::Off;
        }
        if self.disk.as_ref().is_some_and(DiskTrace::ended) {
            return DiskStatus::Unavailable(DiskUnavailable::Stopped);
        }
        let last = self.shared.disk_last_ms.load(Ordering::Relaxed);
        DiskStatus::Running(DiskActivity {
            started_ms: self.disk_started_ms,
            last_event_ms: (last != 0).then_some(last),
            events: self.shared.disk_events.load(Ordering::Relaxed),
        })
    }

    /// Events the kernel dropped in the disk session; `None` without one or when ETW does not
    /// say. Asks ETW, unlike `disk_status`, which a front end may call every frame.
    pub fn disk_events_lost(&self) -> Option<u64> {
        let disk = self.disk.as_ref()?;
        query_events_lost(disk.name(), &query_session)
    }

    /// False once no event can arrive any more: the thread processing the trace ended, or the
    /// session is gone (somebody stopped it).
    pub fn is_alive(&self) -> bool {
        self.alive(&query_session)
    }

    fn alive(&self, query: &dyn Fn(&str) -> Option<(u64, u64)>) -> bool {
        self.processing.as_ref().is_some_and(|t| !t.is_finished()) && query(&self.name).is_some()
    }

    /// The per-disk physical bytes, when started with `CollectorOptions::disk_io` and the disk
    /// trace runs.
    pub fn physical(&self) -> Option<Arc<Mutex<PhysicalHistory>>> {
        // A disk trace that is gone must not read as a disk that did nothing.
        if matches!(self.disk_status(), DiskStatus::Unavailable(_)) {
            return None;
        }
        self.shared.physical.as_ref().map(Arc::clone)
    }

    /// Handle to swap the volume map later (drive plugged in or re-lettered).
    pub fn volume_handle(&self) -> VolumeHandle {
        VolumeHandle(Arc::clone(&self.shared))
    }

    /// Stop the sessions now (also done on drop). Returns an error if ETW refuses to stop the
    /// file one.
    pub fn stop(mut self) -> Result<(), Error> {
        self.shutdown()
    }

    /// The whole stop sequence, for `stop` and `Drop`; a second run is harmless.
    fn shutdown(&mut self) -> Result<(), Error> {
        // First: joining the seeder can take seconds, and the disk session must not wait.
        self.disk = None;
        if let Some(namer) = self.namer.take() {
            namer.join();
        }
        self.join_seeder();
        // `UserTrace` also stops on drop; this makes it explicit and survives a double stop.
        let res = match self.trace.take() {
            Some(end) => end().map_err(Error::Trace),
            None => Ok(()),
        };
        // Belt and braces: make sure our own session stays dead (never another instance's).
        (self.stop_fn)(&self.name);
        release_session_name(&self.name);
        res
    }
}

impl Drop for Collector {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}

fn begin_rundown(shared: &Shared) {
    if let Ok(mut d) = shared.decoder.lock() {
        d.begin_rundown();
    }
}

/// False when the decoder refused the list as possibly stale (D98).
fn seed(shared: &Shared, names: Vec<(u64, String)>) -> bool {
    shared
        .decoder
        .lock()
        .map_or(true, |mut d| d.seed_names(names))
}

/// How often the seeder looks whether the name table dropped names, and the least time between
/// two rundowns (D87).
#[derive(Debug, Clone, Copy)]
struct Reseed {
    poll: Duration,
    gap: Duration,
}

impl Default for Reseed {
    fn default() -> Self {
        Self {
            poll: Duration::from_secs(5),
            gap: Duration::from_secs(60),
        }
    }
}

/// A thread of the collector (the seeder, the namer); dropping `stop` ends it.
struct Worker {
    stop: Sender<()>,
    thread: JoinHandle<()>,
}

impl Worker {
    fn join(self) {
        drop(self.stop);
        let _ = self.thread.join();
    }
}

/// Run `collect` on its own thread, so tracing starts at once, and seed what it brings. Run it
/// again after the name table had to drop names (files that stayed open meanwhile get theirs
/// back), when every system logger was taken (D89), and when the list was refused (D98).
fn spawn_seeder(
    shared: Arc<Shared>,
    timing: Reseed,
    mut collect: impl FnMut() -> Result<Vec<(u64, String)>, Failure> + Send + 'static,
) -> Worker {
    set_system_rundown(&shared, SystemRundown::Running);
    let (stop, stopped) = channel::<()>();
    let thread = std::thread::spawn(move || loop {
        // Read before collecting: names dropped while it runs ask for another one.
        let seen = name_evictions(&shared);
        begin_rundown(&shared);
        let again = run_seed(&shared, collect());
        let ran = Instant::now();
        loop {
            match stopped.recv_timeout(timing.poll) {
                Err(RecvTimeoutError::Timeout) => {}
                _ => return,
            }
            if (again || name_evictions(&shared) > seen) && ran.elapsed() >= timing.gap {
                break;
            }
        }
    });
    Worker { stop, thread }
}

fn name_evictions(shared: &Shared) -> u64 {
    shared.decoder.lock().map_or(0, |d| d.name_evictions())
}

/// True when another try may bring what this one could not: every system logger was taken, or the
/// list was refused as possibly stale (D98).
fn run_seed(shared: &Shared, names: Result<Vec<(u64, String)>, Failure>) -> bool {
    match names {
        Ok(names) => {
            let n = u64::try_from(names.len()).unwrap_or(u64::MAX);
            let taken = seed(shared, names);
            set_system_rundown(shared, SystemRundown::Done(if taken { n } else { 0 }));
            !taken
        }
        // Not an application error (D35): the diagnostics say it.
        Err(Failure::NoFreeLogger) => {
            set_system_rundown(shared, SystemRundown::NoFreeLogger);
            true
        }
        Err(e) => {
            diskwatch_core::error_log::log_error("etw-rundown", &e.to_string());
            set_system_rundown(shared, SystemRundown::Failed);
            false
        }
    }
}

fn set_system_rundown(shared: &Shared, state: SystemRundown) {
    if let Ok(mut s) = shared.system_rundown.lock() {
        *s = state;
    }
}

/// Unit of the event timestamps: ETW turns them into system time (100 ns) before handing them
/// over, whatever clock the session uses, since the trace is not opened for raw timestamps.
const TIMESTAMP_HZ: u64 = 10_000_000;

/// Ticks per second of the QPC clock: the unit of `HighResResponseTime` in disk events.
fn qpc_frequency() -> u64 {
    let mut freq = 0i64;
    // SAFETY: `freq` is a valid out-pointer; the call cannot fail on Windows XP and later.
    let ok = unsafe { QueryPerformanceFrequency(&mut freq) }.is_ok();
    frequency_or_default(ok, freq)
}

/// The queried frequency, or the usual 10 MHz when the query failed or answered nonsense.
fn frequency_or_default(ok: bool, freq: i64) -> u64 {
    u64::try_from(freq)
        .ok()
        .filter(|f| ok && *f > 0)
        .unwrap_or(10_000_000)
}

fn now_ms() -> u64 {
    diskwatch_core::clock::now_ms()
}

fn on_event(shared: &Shared, rec: &EventRecord, loc: &SchemaLocator) {
    let id = rec.event_id();
    if !matches!(
        id,
        EVENT_NAME_CREATE
            | EVENT_NAME_DELETE
            | EVENT_CREATE
            | EVENT_READ
            | EVENT_WRITE
            | EVENT_OP_END
    ) {
        return;
    }
    // the frequent events are read from the payload; the rest, and any layout not checked,
    // through the schema
    let (payload, ptr_size) = payload_of(rec);
    if let Some(raw) = decode_hot(id, rec.version(), ptr_size, payload, rec.process_id()) {
        return deliver(shared, rec, raw);
    }
    let Ok(schema) = loc.event_schema(rec) else {
        return;
    };
    let p = Parser::create(rec, &schema);
    let ptr = |n: &str| p.try_parse::<Pointer>(n).ok().map(|v| *v as u64);
    let raw = match id {
        EVENT_NAME_CREATE => match (ptr("FileKey"), p.try_parse::<String>("FileName")) {
            (Some(file_key), Ok(name)) => RawEvent::NameCreate { file_key, name },
            _ => return,
        },
        EVENT_NAME_DELETE => match ptr("FileKey") {
            // the name the file had when it went away (D122); the event may lack it
            Some(file_key) => RawEvent::NameDelete {
                file_key,
                name: p.try_parse::<String>("FileName").ok(),
            },
            None => return,
        },
        EVENT_CREATE => match (ptr("FileObject"), p.try_parse::<String>("FileName")) {
            (Some(file_object), Ok(name)) => RawEvent::Create {
                irp: ptr("Irp").unwrap_or(0),
                file_object,
                name,
            },
            _ => return,
        },
        EVENT_OP_END => match ptr("Irp") {
            Some(irp) => RawEvent::OpEnd {
                irp,
                extra: ptr("ExtraInformation"),
                status: p.try_parse::<u32>("Status").ok(),
            },
            None => return,
        },
        _ => {
            let (Some(file_object), Some(file_key), Ok(size)) = (
                ptr("FileObject"),
                ptr("FileKey"),
                p.try_parse::<u32>("IOSize"),
            ) else {
                return;
            };
            RawEvent::Io {
                kind: if id == EVENT_READ {
                    IoKind::Read
                } else {
                    IoKind::Write
                },
                pid: rec.process_id(),
                file_object,
                file_key,
                size,
                flags: p.try_parse::<u32>("IOFlags").ok(),
                thread: p.try_parse::<u32>("IssuingThreadId").ok(),
                irp: ptr("Irp").unwrap_or(0),
            }
        }
    };
    deliver(shared, rec, raw);
}

thread_local! {
    /// The callback's buffer of finished events, kept so that not every event allocates one.
    static FINISHED: RefCell<Vec<IoEvent>> = const { RefCell::new(Vec::new()) };
}

/// Hand one decoded event to the decoder and send what it finished.
fn deliver(shared: &Shared, rec: &EventRecord, raw: RawEvent) {
    let mut finished = FINISHED.take();
    {
        let Ok(mut dec) = shared.decoder.lock() else {
            return;
        };
        dec.feed(
            now_ms(),
            rec.raw_timestamp(),
            raw,
            |pid| process_name(shared, pid),
            &mut finished,
        );
    }
    for ev in finished.drain(..) {
        if !shared.tx.try_send(ev) {
            shared.backpressure.fetch_add(1, Ordering::Relaxed);
        }
    }
    finished.shrink_to(FINISHED_KEEP);
    FINISHED.set(finished);
}

/// `payload_of` casts a `&EventRecord` (a `#[repr(transparent)]` wrapper) to the Win32 record:
/// the sizes must match.
const _: () = assert!(std::mem::size_of::<EventRecord>() == std::mem::size_of::<EVENT_RECORD>());

/// The user data bytes of a record and the pointer size of the event.
fn payload_of(rec: &EventRecord) -> (&[u8], usize) {
    let ptr_size = if u32::from(rec.event_flags()) & EVENT_HEADER_FLAG_32_BIT_HEADER != 0 {
        4
    } else {
        8
    };
    // SAFETY: `EventRecord` is `#[repr(transparent)]` over the Win32 `EVENT_RECORD` it wraps (the
    // size is asserted equal above) and `rec` is a live reference, so reading the struct through
    // this pointer is valid; it is only read.
    let raw: &EVENT_RECORD = unsafe { &*(rec as *const EventRecord).cast::<EVENT_RECORD>() };
    let len = usize::from(raw.UserDataLength);
    if raw.UserData.is_null() || len == 0 {
        return (&[], ptr_size);
    }
    // SAFETY: ETW gives the callback `UserDataLength` readable bytes at `UserData`, valid for as
    // long as the record; the returned slice borrows `rec`, so it cannot outlive the callback.
    let bytes = unsafe { std::slice::from_raw_parts(raw.UserData.cast::<u8>(), len) };
    (bytes, ptr_size)
}

/// What `DiskTrace::start` gave, split into the trace and why there is none (logged).
fn disk_outcome(
    started: Result<DiskTrace, Failure>,
) -> (Option<DiskTrace>, Option<DiskUnavailable>) {
    match started {
        Ok(trace) => (Some(trace), None),
        Err(e) => {
            diskwatch_core::error_log::log_error("etw-disk", &e.to_string());
            let why = match e {
                Failure::NoFreeLogger => DiskUnavailable::NoFreeLogger,
                Failure::Error(_) => DiskUnavailable::Failed,
            };
            (None, Some(why))
        }
    }
}

/// Parsed once: the disk trace callback compares every record with these.
static THREAD_CLASS: LazyLock<GUID> = LazyLock::new(|| GUID::from(THREAD_GUID));
static PROCESS_CLASS: LazyLock<GUID> = LazyLock::new(|| GUID::from(PROCESS_GUID));

/// Callback of the disk trace: the record's class says what it is.
fn on_trace_record(
    shared: &Shared,
    history: &Mutex<PhysicalHistory>,
    rec: &EventRecord,
    loc: &SchemaLocator,
    ticks_per_sec: u64,
) {
    let class = rec.provider_id();
    if class == *THREAD_CLASS {
        on_thread_record(shared, rec);
    } else if class == *PROCESS_CLASS {
        on_process_record(shared, rec, loc);
    } else {
        on_disk_record(shared, history, rec, ticks_per_sec);
    }
}

/// Remember who has a thread id (D112). Frequent: no system call, no schema.
fn on_thread_record(shared: &Shared, rec: &EventRecord) {
    let opcode = rec.opcode();
    if !matches!(opcode, OPCODE_START | OPCODE_END | OPCODE_RUNNING) {
        return;
    }
    let (payload, _) = payload_of(rec);
    let Some((pid, tid)) = decode_thread(rec.version(), payload) else {
        return;
    };
    // Thread 0 is the idle thread of every processor: no I/O is attributed through it.
    if tid == 0 || pid == NO_PID {
        return;
    }
    if let Ok(mut lives) = shared.lives.lock() {
        note(&mut lives.threads, opcode, tid, rec.raw_timestamp(), pid);
    }
}

/// Remember the image name of a process while the kernel still tells it (D112). Only the process
/// id and the image file name are read: not the command line or the user that the event carries.
fn on_process_record(shared: &Shared, rec: &EventRecord, loc: &SchemaLocator) {
    let opcode = rec.opcode();
    if !matches!(opcode, OPCODE_START | OPCODE_END | OPCODE_RUNNING) {
        return;
    }
    let Ok(schema) = loc.event_schema(rec) else {
        return;
    };
    let p = Parser::create(rec, &schema);
    let Ok(pid) = p.try_parse::<u32>("ProcessId") else {
        return;
    };
    if pid == NO_PID {
        return;
    }
    // As bytes: the field is a narrow string that need not be UTF-8. Even without a name the
    // event is kept, or the one who had the pid before would go on answering for it.
    let image = p.try_parse::<Vec<u8>>("ImageFileName").unwrap_or_default();
    let name = traced_name(pid, &image);
    // A new holder of the pid: a name cached for the one before is not its name.
    if opcode == OPCODE_START {
        if let Ok(mut cache) = shared.procs.lock() {
            cache.map.remove(&pid);
        }
    }
    if let Ok(mut lives) = shared.lives.lock() {
        note(&mut lives.processes, opcode, pid, rec.raw_timestamp(), name);
    }
}

/// The file name in the `ImageFileName` bytes of a process event; bytes that are not UTF-8 show
/// as U+FFFD. Without any name, the `pid N` stand-in.
fn traced_name(pid: u32, image: &[u8]) -> Arc<str> {
    let text = image.split(|b| *b == 0).next().unwrap_or_default();
    let text = String::from_utf8_lossy(text);
    match text.rsplit('\\').next() {
        Some(name) if !name.is_empty() => Arc::from(name),
        _ => resolve_name(pid, |_| None).name,
    }
}

fn note<V: Clone + PartialEq>(lives: &mut Lifetimes<V>, opcode: u8, id: u32, at: i64, value: V) {
    match opcode {
        OPCODE_START => lives.start(id, at, value),
        OPCODE_END => lives.end(id, at, value),
        _ => lives.running(id, at, value),
    }
}

/// Callback of the disk trace: count a Read or Write, then pass it on as an event (D100).
fn on_disk_record(
    shared: &Shared,
    history: &Mutex<PhysicalHistory>,
    rec: &EventRecord,
    ticks_per_sec: u64,
) {
    if on_disk_event(history, rec, ticks_per_sec) {
        shared.disk_events.fetch_add(1, Ordering::Relaxed);
        shared.disk_last_ms.store(now_ms(), Ordering::Relaxed);
        on_physical_io(shared, rec, ticks_per_sec);
    }
}

/// Count a Read or Write in `history`; false for any other record.
fn on_disk_event(history: &Mutex<PhysicalHistory>, rec: &EventRecord, ticks_per_sec: u64) -> bool {
    // Classic events: the opcode names them, not the event id.
    let opcode = rec.opcode();
    if opcode != OPCODE_DISK_READ && opcode != OPCODE_DISK_WRITE {
        return false;
    }
    let (payload, ptr_size) = payload_of(rec);
    record_disk_io(history, opcode, ptr_size, payload, ticks_per_sec, now_ms())
}

/// How long the owner of a thread id is believed (ms): ids are reused.
const THREAD_OWNER_TTL_MS: u64 = 5_000;
/// Thread ids remembered; the table starts over when it is full.
const THREAD_OWNER_CAP: usize = 4096;

/// How long a disk transfer waits before its file is named (D112). The names come from the other
/// session, which is flushed on a timer of its own (1 s), so they may arrive after the transfer.
const NAME_HOLD_MS: u64 = 2_000;
/// The most a due transfer waits for the namer.
const NAME_POLL: Duration = Duration::from_millis(200);
/// Most transfers held; beyond it the oldest is named at once.
const HELD_CAP: usize = 100_000;

/// A disk transfer whose process and file are not settled yet.
struct Held {
    event: DiskIoEvent,
    /// The record's timestamp, on the clock the file, thread and process events carry too.
    ticks: i64,
    at_ms: u64,
    /// The process of the event header, often `NO_PID`.
    header_pid: u32,
    /// The best answer when it arrived, asked while its thread and process may still have run.
    asked: (u32, ResolvedName),
    /// Another process that owned the thread id on arrival although the thread events say its
    /// holder had ended before the transfer: the start of a new thread may have been lost.
    successor: Option<u32>,
}

/// Who had each id (D112), filled by the thread and process events of the disk trace.
struct Lives {
    threads: Lifetimes<u32>,
    processes: Lifetimes<Arc<str>>,
}

impl Default for Lives {
    fn default() -> Self {
        Self {
            threads: Lifetimes::new(THREAD_CAP),
            processes: Lifetimes::new(PROCESS_CAP),
        }
    }
}

/// What the thread events say about the thread that issued `e` at `ticks`.
fn issuer(shared: &Shared, e: &DiskIoEvent, ticks: i64) -> At<u32> {
    match (e.thread, shared.lives.lock()) {
        (Some(tid), Ok(lives)) => lives.threads.at(tid, ticks),
        _ => At::Unknown,
    }
}

/// Whether the issuing thread, as far as the thread events tell, had ended before `ticks`.
fn issuer_ended(shared: &Shared, e: &DiskIoEvent, ticks: i64) -> bool {
    match (e.thread, shared.lives.lock()) {
        (Some(tid), Ok(lives)) => lives.threads.ended_before(tid, ticks),
        _ => false,
    }
}

/// The process of a held transfer, decided when the events that followed it have arrived: the
/// thread events first; else what was asked on arrival (the thread's owner, or the header). When
/// the thread id is known to have been someone else's since, that owner is not believed. A holder
/// that had ended before the transfer gives way to the owner asked on arrival, unless the events
/// that came since show who took the id.
fn settle(shared: &Shared, h: &Held) -> (u32, Arc<str>) {
    let pid = match issuer(shared, &h.event, h.ticks) {
        At::Known { value, .. } => h
            .successor
            .filter(|_| issuer_ended(shared, &h.event, h.ticks))
            .unwrap_or(value),
        At::Reused => h.header_pid,
        At::Unknown => h.asked.0,
    };
    let (known, ended_before) = match shared.lives.lock() {
        Ok(lives) => (
            lives.processes.at(pid, h.ticks),
            lives.processes.ended_before(pid, h.ticks),
        ),
        Err(_) => (At::Unknown, false),
    };
    let asked = || {
        if h.asked.0 == pid {
            h.asked.1.clone()
        } else {
            resolved_process(shared, pid)
        }
    };
    let name = match known {
        // it ran then and is gone: the pid may name another process by now
        At::Known { value, ended: true } if !ended_before => value,
        // running, or ended before the transfer with no newer start seen (it may be lost): the
        // full image name Windows gives, as at the file level, if it gives one
        At::Known { value, .. } => {
            let r = asked();
            if r.fallback {
                value
            } else {
                r.name
            }
        }
        At::Reused => resolve_name(pid, |_| None).name,
        At::Unknown => asked().name,
    };
    (pid, name)
}

/// Name and send the transfers that have waited `NAME_HOLD_MS` at `now`. An event is stamped with
/// `now`, not with its arrival: rates are taken over a window that ends at the present, and its
/// last `NAME_HOLD_MS` would always be empty, showing about half the real rate over 5 s.
fn release_held(shared: &Shared, now: u64) {
    let Some(tx) = &shared.disk_tx else {
        return;
    };
    loop {
        let next = {
            let Ok(mut held) = shared.held.lock() else {
                return;
            };
            let due = held.len() > HELD_CAP
                || held
                    .front()
                    .is_some_and(|h| now.saturating_sub(h.at_ms) >= NAME_HOLD_MS);
            if !due {
                return;
            }
            held.pop_front()
        };
        let Some(h) = next else {
            return;
        };
        let (pid, process) = settle(shared, &h);
        let ev = match shared.decoder.lock() {
            Ok(mut d) => d.physical_event(now, h.ticks, &h.event, pid, process),
            Err(_) => return,
        };
        if !tx.try_send(ev) {
            shared.backpressure.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// How long the namer may sleep: until the oldest held transfer (held since `front_at`) is due,
/// but at least `poll`. With nothing held, a whole hold time: a transfer that arrives during that
/// sleep cannot be due before it ends.
fn namer_wait(front_at: Option<u64>, now: u64, poll: Duration) -> Duration {
    let hold = Duration::from_millis(NAME_HOLD_MS);
    let left = front_at.map_or(hold, |at| {
        Duration::from_millis(at.saturating_add(NAME_HOLD_MS).saturating_sub(now))
    });
    left.min(hold).max(poll)
}

/// Release the held transfers as they become due, at most `poll` late, until the worker is
/// stopped.
fn spawn_namer(shared: Arc<Shared>, poll: Duration) -> Worker {
    let (stop, stopped) = channel::<()>();
    let thread = std::thread::spawn(move || {
        let mut wait = poll;
        while let Err(RecvTimeoutError::Timeout) = stopped.recv_timeout(wait) {
            release_held(&shared, now_ms());
            let front = shared
                .held
                .lock()
                .ok()
                .and_then(|held| held.front().map(|h| h.at_ms));
            wait = namer_wait(front, now_ms(), poll);
        }
    });
    Worker { stop, thread }
}

/// Callback part of the physical level (D100): hold a Read or Write until it can be given to the
/// process that issued it. The thread that issued the I/O decides, since the process of the event
/// header is often the one that happened to be running (and a classic header may name none,
/// `NO_PID`, shown as `<unknown>`). Its name is asked at once, and so is the thread's owner unless
/// the thread events already tell a running one; `settle` decides when the later events have
/// arrived, and `release_held` names the file.
fn on_physical_io(shared: &Shared, rec: &EventRecord, ticks_per_sec: u64) {
    if shared.disk_tx.is_none() {
        return;
    }
    let (payload, ptr_size) = payload_of(rec);
    let Some(e) = decode_disk_io(rec.opcode(), ptr_size, payload, ticks_per_sec) else {
        return;
    };
    if e.bytes == 0 {
        return;
    }
    let ticks = rec.raw_timestamp();
    let ask = || {
        e.thread
            .and_then(|t| owner_of_thread(shared, t, now_ms(), thread_owner))
    };
    let mut successor = None;
    let owner = match issuer(shared, &e, ticks) {
        At::Known { value, .. } => {
            if issuer_ended(shared, &e, ticks) {
                successor = ask().filter(|pid| *pid != value);
            }
            Some(successor.unwrap_or(value))
        }
        At::Reused => None,
        At::Unknown => ask(),
    };
    let header_pid = rec.process_id();
    let pid = owner.unwrap_or(header_pid);
    let asked = (pid, resolved_process(shared, pid));
    let now = now_ms();
    if let Ok(mut held) = shared.held.lock() {
        held.push_back(Held {
            event: e,
            ticks,
            at_ms: now,
            header_pid,
            asked,
            successor,
        });
    }
    release_held(shared, now);
}

/// `owner(tid)`, remembered for `THREAD_OWNER_TTL_MS`.
fn owner_of_thread(
    shared: &Shared,
    tid: u32,
    now: u64,
    owner: impl FnOnce(u32) -> Option<u32>,
) -> Option<u32> {
    if let Ok(map) = shared.threads.lock() {
        if let Some((pid, at)) = map.get(&tid) {
            if now.saturating_sub(*at) < THREAD_OWNER_TTL_MS {
                return *pid;
            }
        }
    }
    let pid = owner(tid);
    if let Ok(mut map) = shared.threads.lock() {
        if map.len() >= THREAD_OWNER_CAP {
            map.clear();
        }
        map.insert(tid, (pid, now));
    }
    pid
}

/// The decoder of a real trace.
fn live_decoder(volumes: VolumeMap, ask_thread_owner: bool) -> Decoder {
    let mut decoder = Decoder::new(volumes, NAME_TABLE_CAP, TIMESTAMP_HZ);
    if ask_thread_owner {
        decoder.set_thread_owner(thread_owner);
    }
    // ids 10 and 11 come with the FILENAME keyword only (D121)
    decoder.set_name_events(KEYWORDS & KEYWORD_FILENAME != 0);
    decoder
}

/// The process that owns thread `tid`; `None` when the thread is gone or may not be opened.
fn thread_owner(tid: u32) -> Option<u32> {
    // SAFETY: only plain values are passed; a handle that is returned is closed below.
    let thread = unsafe { OpenThread(THREAD_QUERY_LIMITED_INFORMATION, false, tid) }.ok()?;
    // SAFETY: `thread` is a live handle with the right to query it.
    let pid = unsafe { GetProcessIdOfThread(thread) };
    // SAFETY: `thread` was opened above and is closed exactly once. A failure leaks nothing we
    // could still free.
    let _ = unsafe { CloseHandle(thread) };
    (pid != 0).then_some(pid)
}

fn process_name(shared: &Shared, pid: u32) -> Arc<str> {
    resolved_process(shared, pid).name
}

/// `process_name`, with whether it is only the `pid N` stand-in.
fn resolved_process(shared: &Shared, pid: u32) -> ResolvedName {
    let now = now_ms();
    if let Ok(cache) = shared.procs.lock() {
        if let Some(r) = cache.fresh(pid, now) {
            return r;
        }
    }
    let name = resolve_name(pid, image_name);
    if let Ok(mut cache) = shared.procs.lock() {
        cache.insert(pid, now, name.clone());
    }
    name
}

/// A resolved process name; `fallback` means the image name could not be read.
#[derive(Clone)]
struct ResolvedName {
    name: Arc<str>,
    fallback: bool,
}

fn resolve_name(pid: u32, resolver: impl FnOnce(u32) -> Option<String>) -> ResolvedName {
    match resolver(pid) {
        Some(n) => ResolvedName {
            name: Arc::from(n),
            fallback: false,
        },
        None => ResolvedName {
            name: Arc::from(format!("pid {pid}")),
            fallback: true,
        },
    }
}

/// Pid to name cache. The file session does not receive process start/stop events, so entries
/// expire by age: a fallback name quickly, a resolved name after `PROCESS_NAME_TTL_MS`. A process
/// start seen by the disk trace also removes the entry of its pid.
struct ProcCache {
    map: HashMap<u32, (ResolvedName, u64)>,
    cap: usize,
}

impl ProcCache {
    fn new(cap: usize) -> Self {
        Self {
            map: HashMap::new(),
            cap,
        }
    }

    /// The cached name if it is still fresh at `now` (ms).
    fn fresh(&self, pid: u32, now: u64) -> Option<ResolvedName> {
        let (r, at) = self.map.get(&pid)?;
        let ttl = if r.fallback {
            PROCESS_FALLBACK_TTL_MS
        } else {
            PROCESS_NAME_TTL_MS
        };
        (now.saturating_sub(*at) < ttl).then(|| r.clone())
    }

    fn insert(&mut self, pid: u32, now: u64, r: ResolvedName) {
        if self.map.len() >= self.cap && !self.map.contains_key(&pid) {
            self.map.clear();
        }
        self.map.insert(pid, (r, now));
    }
}

fn image_name(pid: u32) -> Option<String> {
    // Kernel pseudo processes cannot be opened.
    match pid {
        0 => return Some("Idle".into()),
        4 => return Some("System".into()),
        NO_PID => return Some("<unknown>".into()),
        _ => {}
    }
    process_image(pid).ok().flatten()
}

/// Last resort when this process is about to be ended without running destructors (its console
/// window is being closed, D75): stop every session this process still owns.
pub fn stop_own_sessions() {
    stop_owned_sessions(&mut real_stop);
}

/// Query the session called `session`; returns `(session handle, events lost)`.
fn query_session(session: &str) -> Option<(u64, u64)> {
    let header = std::mem::size_of::<EVENT_TRACE_PROPERTIES>();
    let total = header.checked_add(NAME_BYTES)?.checked_add(NAME_BYTES)?;
    // u64 elements give the alignment the properties struct needs.
    let mut buf = vec![0u64; total.div_ceil(8)];
    let props = buf.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>();
    // SAFETY: `buf` is zeroed, aligned and at least `total` bytes long; we only set plain fields.
    unsafe {
        (*props).Wnode.BufferSize = u32::try_from(total).ok()?;
        (*props).Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        (*props).LoggerNameOffset = u32::try_from(header).ok()?;
        (*props).LogFileNameOffset = u32::try_from(header.checked_add(NAME_BYTES)?).ok()?;
    }
    let mut name: Vec<u16> = session.encode_utf16().collect();
    name.push(0);
    // SAFETY: `props` points to a properly sized buffer; `name` is NUL-terminated; a zero handle
    // with a name queries that session.
    let status = unsafe {
        ControlTraceW(
            CONTROLTRACE_HANDLE { Value: 0 },
            PCWSTR(name.as_ptr()),
            props,
            EVENT_TRACE_CONTROL_QUERY,
        )
    };
    if status.0 != 0 {
        return None;
    }
    // SAFETY: the call succeeded, so the properties were filled in.
    let (handle, lost) = unsafe {
        (
            (*props).Wnode.Anonymous1.HistoricalContext,
            (*props).EventsLost,
        )
    };
    Some((handle, u64::from(lost)))
}

/// Ask ETW how many events the session lost (buffer overflow).
fn query_events_lost(session: &str, query: &dyn Fn(&str) -> Option<(u64, u64)>) -> Option<u64> {
    query(session).map(|(_, lost)| lost)
}

/// Ask the provider for a rundown (state capture) of our session. Best effort: a failure is
/// only reported. Returns the Win32 result, `u32::MAX` when the session cannot be queried.
fn request_rundown(session: &str, query: &dyn Fn(&str) -> Option<(u64, u64)>) -> u32 {
    let Some((handle, _)) = query(session) else {
        return u32::MAX;
    };
    let guid = windows::core::GUID::from_u128(KERNEL_FILE_GUID);
    // SAFETY: `handle` is the live session handle just queried, `guid` outlives the call, and no
    // enable parameters are passed. CAPTURE_STATE only asks the provider to emit rundown events.
    let status = unsafe {
        EnableTraceEx2(
            CONTROLTRACE_HANDLE { Value: handle },
            &guid,
            EVENT_CONTROL_CODE_CAPTURE_STATE.0,
            0,
            KEYWORDS,
            0,
            0,
            None,
        )
    };
    status.0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sessions::{list_session_names, parse_session_owner, SessionOwner};
    use std::sync::mpsc::sync_channel;

    #[test]
    fn the_namer_sleeps_until_the_oldest_transfer_is_due() {
        let poll = Duration::from_millis(200);
        let hold = Duration::from_millis(NAME_HOLD_MS);
        assert_eq!(namer_wait(None, 10_000, poll), hold);
        assert_eq!(
            namer_wait(Some(10_000), 10_500, poll),
            Duration::from_millis(NAME_HOLD_MS - 500)
        );
        // due or nearly so: the poll time; a clock that stepped back: never more than the hold
        assert_eq!(namer_wait(Some(10_000), 99_000, poll), poll);
        assert_eq!(
            namer_wait(Some(10_000), 10_000 + NAME_HOLD_MS - 1, poll),
            poll
        );
        assert_eq!(namer_wait(Some(10_000), 0, poll), hold);
    }

    #[test]
    fn the_kernel_is_asked_for_lost_events_again_only_after_a_while() {
        let c = fake_collector("diskwatch-test-lost", Arc::new(Mutex::new(Vec::new())));
        let asked = AtomicU64::new(0);
        let query = |_: &str| Some((0, asked.fetch_add(1, Ordering::Relaxed) + 7));
        let start = Instant::now();
        let first = c.recent_lost(start, &query);
        let calls = asked.load(Ordering::Relaxed);
        assert!(calls > 0);
        assert_eq!(c.recent_lost(start + LOST_TTL / 2, &query), first);
        assert_eq!(asked.load(Ordering::Relaxed), calls);
        assert_ne!(c.recent_lost(start + LOST_TTL, &query), first);
    }

    #[test]
    fn lost_events_are_those_of_etw_plus_those_of_the_full_channel() {
        let stats = |etw_lost, backpressure_drops| CollectorStats {
            etw_lost,
            backpressure_drops,
            ..CollectorStats::default()
        };
        assert_eq!(stats(Some(4), 3).lost_events(), 7);
        assert_eq!(stats(None, 3).lost_events(), 3);
        assert_eq!(stats(Some(u64::MAX), 3).lost_events(), u64::MAX);
    }

    fn fake_collector(name: &str, log: Arc<Mutex<Vec<String>>>) -> Collector {
        let (tx, _rx) = sync_channel(1);
        Collector {
            trace: None,
            shared: Arc::new(Shared::new(
                Decoder::new(VolumeMap::new(), 8, 10_000_000),
                tx,
            )),
            disk: None,
            namer: None,
            disk_failure: None,
            disk_started_ms: 0,
            name: name.to_string(),
            stop_fn: Box::new(move |n| log.lock().unwrap().push(n.to_string())),
            processing: None,
            rundown: 0,
            seeder: None,
        }
    }

    #[test]
    fn the_seeder_names_io_on_open_files_and_reports_how_it_went() {
        let mut c = fake_collector("diskwatch-test-seed", Arc::default());
        assert_eq!(c.stats().system_rundown, SystemRundown::Off);
        c.seeder = Some(spawn_seeder(
            Arc::clone(&c.shared),
            Reseed::default(),
            || Ok(vec![(7, r"\Device\Nowhere\f".to_string())]),
        ));
        c.join_seeder();
        assert_eq!(c.stats().system_rundown, SystemRundown::Done(1));
        let mut out = Vec::new();
        c.shared.decoder.lock().unwrap().feed(
            0,
            0,
            RawEvent::Io {
                kind: IoKind::Read,
                pid: 1,
                file_object: 99,
                file_key: 7,
                size: 4,
                flags: None,
                thread: None,
                irp: 0,
            },
            |_| Arc::from("p"),
            &mut out,
        );
        // Named now: it fails later, on the unknown volume.
        let s = c.stats().decode;
        assert_eq!((s.unnamed, s.unmapped), (0, 1));
        c.seeder = Some(spawn_seeder(
            Arc::clone(&c.shared),
            Reseed::default(),
            || Err(Failure::Error(Error::NotElevated)),
        ));
        c.join_seeder();
        assert_eq!(c.stats().system_rundown, SystemRundown::Failed);
        c.seeder = Some(spawn_seeder(
            Arc::clone(&c.shared),
            Reseed::default(),
            || Err(Failure::NoFreeLogger),
        ));
        c.join_seeder();
        assert_eq!(c.stats().system_rundown, SystemRundown::NoFreeLogger);
    }

    #[test]
    fn the_names_are_collected_again_after_the_table_dropped_some() {
        let mut c = fake_collector("diskwatch-test-reseed", Arc::default());
        let (ran_tx, ran) = std::sync::mpsc::channel();
        let timing = Reseed {
            poll: Duration::from_millis(5),
            gap: Duration::ZERO,
        };
        c.seeder = Some(spawn_seeder(Arc::clone(&c.shared), timing, move || {
            let _ = ran_tx.send(());
            Ok(vec![(7, r"\Device\Nowhere\f".to_string())])
        }));
        let wait = Duration::from_secs(10);
        ran.recv_timeout(wait).expect("the first rundown");
        assert!(
            ran.recv_timeout(Duration::from_millis(100)).is_err(),
            "nothing was dropped yet"
        );
        {
            let mut d = c.shared.decoder.lock().unwrap();
            let mut out = Vec::new();
            for key in 100..130 {
                d.feed(
                    0,
                    0,
                    RawEvent::NameCreate {
                        file_key: key,
                        name: "x".to_string(),
                    },
                    |_| Arc::from("p"),
                    &mut out,
                );
            }
            assert!(d.name_evictions() > 0);
        }
        ran.recv_timeout(wait).expect("a rundown after the loss");
        c.join_seeder();
    }

    #[test]
    fn a_rundown_without_a_free_logger_is_tried_again_after_the_gap() {
        let mut c = fake_collector("diskwatch-test-busy", Arc::default());
        let (ran_tx, ran) = std::sync::mpsc::channel();
        let timing = Reseed {
            poll: Duration::from_millis(5),
            gap: Duration::ZERO,
        };
        let mut calls = 0u32;
        c.seeder = Some(spawn_seeder(Arc::clone(&c.shared), timing, move || {
            calls += 1;
            let _ = ran_tx.send(());
            if calls == 1 {
                Err(Failure::NoFreeLogger)
            } else {
                Ok(vec![(7, r"\Device\Nowhere\f".to_string())])
            }
        }));
        let wait = Duration::from_secs(10);
        ran.recv_timeout(wait).expect("the first rundown");
        ran.recv_timeout(wait).expect("another try");
        assert!(
            ran.recv_timeout(Duration::from_millis(100)).is_err(),
            "it succeeded: no further try"
        );
        c.join_seeder();
        assert_eq!(c.stats().system_rundown, SystemRundown::Done(1));
    }

    /// More deletions than the decoder of `fake_collector` (cap 8) can remember.
    fn delete_many(shared: &Shared) {
        let mut d = shared.decoder.lock().unwrap();
        for file_key in 100..109 {
            d.feed(
                0,
                0,
                RawEvent::NameDelete {
                    file_key,
                    name: None,
                },
                |_| Arc::from("p"),
                &mut Vec::new(),
            );
        }
    }

    #[test]
    fn a_rundown_that_lost_deletions_is_not_applied_and_is_run_again() {
        let mut c = fake_collector("diskwatch-test-overflow", Arc::default());
        let (ran_tx, ran) = std::sync::mpsc::channel();
        let timing = Reseed {
            poll: Duration::from_millis(5),
            gap: Duration::ZERO,
        };
        let shared = Arc::clone(&c.shared);
        let mut calls = 0u32;
        c.seeder = Some(spawn_seeder(Arc::clone(&c.shared), timing, move || {
            calls += 1;
            // the state the rundown before this one left (this one has not reported yet)
            let state = *shared.system_rundown.lock().unwrap();
            let _ = ran_tx.send(state);
            if calls == 1 {
                delete_many(&shared);
                Ok(vec![(100, r"\Device\Nowhere\deleted".to_string())])
            } else {
                Ok(vec![(7, r"\Device\Nowhere\f".to_string())])
            }
        }));
        let wait = Duration::from_secs(10);
        ran.recv_timeout(wait).expect("the first rundown");
        let after_first = ran.recv_timeout(wait).expect("another rundown");
        assert_eq!(after_first, SystemRundown::Done(0), "nothing was applied");
        assert!(
            ran.recv_timeout(Duration::from_millis(100)).is_err(),
            "it was applied: no further try"
        );
        c.join_seeder();
        assert_eq!(c.stats().system_rundown, SystemRundown::Done(1));
        let mut d = c.shared.decoder.lock().unwrap();
        for file_key in [100, 7] {
            d.feed(
                0,
                0,
                RawEvent::Io {
                    kind: IoKind::Read,
                    pid: 1,
                    file_object: 99,
                    file_key,
                    size: 4,
                    flags: None,
                    thread: None,
                    irp: 0,
                },
                |_| Arc::from("p"),
                &mut Vec::new(),
            );
        }
        // only the name of the second list: the deleted one did not come back
        assert_eq!((d.stats().unnamed, d.stats().unmapped), (1, 1));
    }

    #[test]
    fn a_caller_of_seed_names_is_told_when_the_list_is_refused() {
        let c = fake_collector("diskwatch-test-refused", Arc::default());
        let list = || vec![(7, r"\Device\Nowhere\f".to_string())];
        assert!(c.seed_names(list()));
        delete_many(&c.shared);
        assert!(!c.seed_names(list()), "refused without a word");
        c.begin_rundown();
        assert!(c.seed_names(list()), "a new rundown starts afresh");
    }

    #[test]
    fn a_rundown_that_lost_deletions_waits_for_the_gap() {
        let mut c = fake_collector("diskwatch-test-overflow-gap", Arc::default());
        let (ran_tx, ran) = std::sync::mpsc::channel();
        let timing = Reseed {
            poll: Duration::from_millis(5),
            gap: Duration::from_secs(3600),
        };
        let shared = Arc::clone(&c.shared);
        c.seeder = Some(spawn_seeder(Arc::clone(&c.shared), timing, move || {
            delete_many(&shared);
            let _ = ran_tx.send(());
            Ok(Vec::new())
        }));
        ran.recv_timeout(Duration::from_secs(10))
            .expect("the first rundown");
        assert!(ran.recv_timeout(Duration::from_millis(100)).is_err());
        c.join_seeder();
    }

    #[test]
    fn a_rundown_is_not_retried_early_or_after_another_failure() {
        let quick = Duration::from_millis(5);
        let hour = Duration::from_secs(3600);
        for (gap, busy) in [(hour, true), (Duration::ZERO, false)] {
            let mut c = fake_collector("diskwatch-test-no-retry", Arc::default());
            let (ran_tx, ran) = std::sync::mpsc::channel();
            let timing = Reseed { poll: quick, gap };
            c.seeder = Some(spawn_seeder(Arc::clone(&c.shared), timing, move || {
                let _ = ran_tx.send(());
                Err(if busy {
                    Failure::NoFreeLogger
                } else {
                    Failure::Error(Error::NotElevated)
                })
            }));
            ran.recv_timeout(Duration::from_secs(10))
                .expect("the first rundown");
            assert!(
                ran.recv_timeout(Duration::from_millis(100)).is_err(),
                "busy {busy}, gap {gap:?}"
            );
            c.join_seeder();
        }
    }

    #[test]
    fn stats_list_the_processes_behind_unnamed_events() {
        let c = fake_collector("diskwatch-test-unnamed", Arc::default());
        assert!(c.stats().unnamed_processes.is_empty());
        let mut out = Vec::new();
        for pid in 0..7u32 {
            c.shared.decoder.lock().unwrap().feed(
                0,
                0,
                RawEvent::Io {
                    kind: IoKind::Read,
                    pid,
                    file_object: 1,
                    file_key: 1,
                    size: pid + 1,
                    flags: None,
                    thread: None,
                    irp: 0,
                },
                |p| Arc::from(format!("p{p}")),
                &mut out,
            );
        }
        let got = c.stats().unnamed_processes;
        assert_eq!(got.len(), UNNAMED_PROCESSES_SHOWN);
        assert_eq!((&*got[0].process, got[0].bytes), ("p6", 7));
    }

    #[test]
    fn name_diagnostics_exist_only_for_a_local_trace() {
        let mut s = CollectorStats {
            name_evictions: 3,
            ..CollectorStats::default()
        };
        assert_eq!(s.name_diag(), None);
        s.rundown = Some(5);
        s.decode.unnamed_bytes = 7;
        s.decode.unnamed_after_clear = 2;
        s.decode.startup_names = 9;
        s.system_rundown = SystemRundown::Done(11);
        s.decode.rundown_lists = 12;
        s.decode.rundown_names_added = 13;
        assert_eq!(
            s.name_diag(),
            Some(NameDiag {
                unnamed_bytes: 7,
                unnamed_after_clear: 2,
                table_clears: 3,
                startup_names: 9,
                rundown: 5,
                system: SystemRundown::Done(11),
                rundown_lists: 12,
                rundown_names_added: 13,
            })
        );
        let c = fake_collector("diskwatch-test-diag", Arc::default());
        assert_eq!(c.stats().rundown, Some(0));
    }

    #[test]
    fn alive_needs_a_running_processing_thread_and_an_existing_session() {
        let mut c = fake_collector("diskwatch-test-alive", Arc::default());
        let there = |n: &str| (n == "diskwatch-test-alive").then_some((1, 0));
        assert!(!c.alive(&there), "no processing thread");
        let (release, wait) = std::sync::mpsc::channel::<()>();
        c.processing = Some(std::thread::spawn(move || {
            let _ = wait.recv();
        }));
        assert!(c.alive(&there));
        assert!(!c.alive(&|_| None), "the session is gone");
        // the real query knows no session of this name
        assert!(!c.is_alive());
        drop(release);
        let end = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while c.processing.as_ref().is_some_and(|t| !t.is_finished()) {
            assert!(std::time::Instant::now() < end);
            std::thread::yield_now();
        }
        assert!(!c.alive(&there), "processing ended");
    }

    #[test]
    fn stats_carry_the_volume_notes_of_the_current_map() {
        // A fake collector: no trace is started; the loss query of an unknown name finds nothing.
        let log = Arc::new(Mutex::new(Vec::new()));
        let c = fake_collector("diskwatch-test-no-such-session", log);
        assert!(c.stats().volume_notes.is_empty());
        let mut map = VolumeMap::new();
        map.insert("C:", vec![0, 1]);
        assert!(c.volume_handle().set_volumes(map));
        let s = c.stats();
        assert_eq!(s.volume_notes["C:"].spans, 2);
        assert_eq!(s.decode, DecodeStats::default());
    }

    #[test]
    fn proc_cache_re_resolves_reused_pid_after_ttl() {
        let mut c = ProcCache::new(8);
        c.insert(7, 1_000, resolve_name(7, |_| Some("old.exe".into())));
        assert_eq!(
            &*c.fresh(7, 1_000 + PROCESS_NAME_TTL_MS - 1).unwrap().name,
            "old.exe"
        );
        assert!(c.fresh(7, 1_000 + PROCESS_NAME_TTL_MS).is_none());
        c.insert(7, 40_000, resolve_name(7, |_| Some("new.exe".into())));
        assert_eq!(&*c.fresh(7, 40_001).unwrap().name, "new.exe");
    }

    #[test]
    fn proc_cache_retries_fallback_quickly() {
        let mut c = ProcCache::new(8);
        let r = resolve_name(9, |_| None);
        assert!(r.fallback);
        c.insert(9, 5_000, r);
        assert_eq!(&*c.fresh(9, 5_000).unwrap().name, "pid 9");
        assert!(c.fresh(9, 5_000 + PROCESS_FALLBACK_TTL_MS).is_none());
        const { assert!(PROCESS_FALLBACK_TTL_MS < PROCESS_NAME_TTL_MS) };
    }

    #[test]
    fn proc_cache_clock_going_back_does_not_panic_and_stays_bounded() {
        let mut c = ProcCache::new(2);
        c.insert(1, 100, resolve_name(1, |_| Some("a".into())));
        assert!(c.fresh(1, 50).is_some());
        c.insert(2, 100, resolve_name(2, |_| Some("b".into())));
        c.insert(3, 100, resolve_name(3, |_| Some("c".into())));
        assert!(c.map.len() <= 2);
        assert!(c.fresh(3, 100).is_some());
    }

    #[test]
    fn drop_stops_only_the_instance_name() {
        let log = Arc::new(Mutex::new(Vec::new()));
        drop(fake_collector(
            "diskwatch-kernel-file-1-9",
            Arc::clone(&log),
        ));
        let got = log.lock().unwrap().clone();
        assert!(!got.is_empty());
        assert!(
            got.iter().all(|n| n == "diskwatch-kernel-file-1-9"),
            "{got:?}"
        );
    }

    #[test]
    fn stop_stops_only_the_instance_name() {
        let log = Arc::new(Mutex::new(Vec::new()));
        fake_collector("diskwatch-kernel-file-2-5", Arc::clone(&log))
            .stop()
            .unwrap();
        let got = log.lock().unwrap().clone();
        assert!(!got.is_empty());
        assert!(
            got.iter().all(|n| n == "diskwatch-kernel-file-2-5"),
            "{got:?}"
        );
    }

    #[test]
    fn trace_buffers_are_larger_than_the_default_and_bounded() {
        let p = trace_properties();
        let d = TraceProperties::default();
        assert_eq!((p.buffer_size, p.min_buffer, p.max_buffer), (256, 16, 128));
        assert!(p.buffer_size > d.buffer_size);
        // At most 32 MB of non-paged pool, and the kernel accepts min <= max.
        assert!(p.min_buffer <= p.max_buffer);
        assert!(u64::from(p.buffer_size) * u64::from(p.max_buffer) <= 32 * 1024);
        // Real-time mode and the flush interval are unchanged.
        assert_eq!(p.log_file_mode, d.log_file_mode);
        assert_eq!(p.flush_timer, d.flush_timer);
    }

    #[test]
    fn stats_and_rundown_query_the_instance_name() {
        let seen = Mutex::new(Vec::new());
        let q = |n: &str| {
            seen.lock().unwrap().push(n.to_string());
            None
        };
        assert_eq!(query_events_lost("diskwatch-kernel-file-3-4", &q), None);
        assert_eq!(request_rundown("diskwatch-kernel-file-3-5", &q), u32::MAX);
        assert_eq!(
            *seen.lock().unwrap(),
            vec!["diskwatch-kernel-file-3-4", "diskwatch-kernel-file-3-5"]
        );
        let q2 = |n: &str| Some((1, n.len() as u64));
        assert_eq!(query_events_lost("abc", &q2), Some(3));
    }

    /// A zeroed Win32 record with the given id, flags and user data.
    fn raw_record(id: u16, flags: u16, data: &[u8], len: u16) -> EVENT_RECORD {
        // SAFETY: `EVENT_RECORD` is plain C data; all zero bytes (null pointers, zero counts) is a
        // valid value for every field.
        let mut r: EVENT_RECORD = unsafe { std::mem::zeroed() };
        r.EventHeader.EventDescriptor.Id = id;
        r.EventHeader.Flags = flags;
        r.UserData = if data.is_empty() {
            std::ptr::null_mut()
        } else {
            data.as_ptr().cast_mut().cast()
        };
        r.UserDataLength = len;
        r
    }

    /// The ferrisetw view of a raw record (a test stand-in for what ETW hands the callback).
    fn as_event(r: &EVENT_RECORD) -> &EventRecord {
        // SAFETY: `EventRecord` is `#[repr(transparent)]` over the Win32 record (size asserted
        // equal at the top of this file) and `r` outlives the returned reference.
        unsafe { &*(r as *const EVENT_RECORD).cast::<EventRecord>() }
    }

    const FLAG_32: u16 = EVENT_HEADER_FLAG_32_BIT_HEADER as u16;

    #[test]
    fn payload_of_returns_the_user_data_and_the_pointer_size() {
        let data = [1u8, 2, 3, 4, 5];
        for (flags, ptr) in [
            (0u16, 8usize),
            (FLAG_32, 4),
            (0x0001, 8),
            (FLAG_32 | 0x0001, 4),
        ] {
            let r = raw_record(10, flags, &data, 5);
            let (bytes, p) = payload_of(as_event(&r));
            assert_eq!((bytes, p), (&data[..], ptr), "flags {flags:#x}");
        }
        // a shorter declared length cuts the slice
        let r = raw_record(10, 0, &data, 3);
        assert_eq!(payload_of(as_event(&r)).0, &data[..3]);
    }

    #[test]
    fn payload_of_is_empty_without_data_or_length() {
        let data = [9u8; 4];
        let no_len = raw_record(10, 0, &data, 0);
        assert!(payload_of(as_event(&no_len)).0.is_empty());
        let null = raw_record(10, 0, &[], 5);
        assert!(payload_of(as_event(&null)).0.is_empty());
        assert_eq!(payload_of(as_event(&null)).1, 8);
    }

    /// A classic record: the type is in the opcode, and the header names no process.
    fn disk_record(opcode: u8, data: &[u8]) -> EVENT_RECORD {
        let mut r = raw_record(0, 0, data, u16::try_from(data.len()).unwrap());
        r.EventHeader.EventDescriptor.Opcode = opcode;
        r.EventHeader.EventDescriptor.Version = 3;
        r.EventHeader.ProcessId = NO_PID;
        r
    }

    /// A Read/Write payload for disk `d` and `size` bytes with a file object.
    fn disk_payload(d: u32, size: u32) -> Vec<u8> {
        let mut p = vec![0u8; 24 + 16 + 4];
        p[0..4].copy_from_slice(&d.to_le_bytes());
        p[8..12].copy_from_slice(&size.to_le_bytes());
        p[24..32].copy_from_slice(&7u64.to_le_bytes());
        p
    }

    #[test]
    fn disk_events_are_told_apart_by_opcode_and_counted_by_disk_and_direction() {
        let h = Mutex::new(PhysicalHistory::new(0));
        let pl = disk_payload(3, 4096);
        let hz = 10_000_000;
        assert!(on_disk_event(&h, as_event(&disk_record(10, &pl)), hz));
        assert!(on_disk_event(&h, as_event(&disk_record(11, &pl)), hz));
        assert!(on_disk_event(&h, as_event(&disk_record(11, &pl)), hz));
        // flush and "init" events are not transfers
        for opcode in [0u8, 12, 13, 14, 15] {
            assert!(!on_disk_event(&h, as_event(&disk_record(opcode, &pl)), hz));
        }
        // an event id of 10 or 11 means nothing: only the opcode does
        for id in [10u16, 11] {
            let r = raw_record(id, 0, &pl, u16::try_from(pl.len()).unwrap());
            assert!(!on_disk_event(&h, as_event(&r), hz));
        }
        let w = h.lock().unwrap().window(3, now_ms(), 3).unwrap();
        assert_eq!((w.read, w.write, w.no_file), (4096, 8192, 0));
    }

    #[test]
    fn the_disk_status_follows_the_records_of_the_disk_trace() {
        let mut c = fake_collector("diskwatch-test-disk-status", Arc::default());
        assert_eq!(c.disk_status(), DiskStatus::Off);
        let history = Arc::new(Mutex::new(PhysicalHistory::new(0)));
        let (mut shared, _rx) = file_shared(1);
        shared.physical = Some(Arc::clone(&history));
        c.shared = Arc::new(shared);
        c.disk_started_ms = 5;
        let silent = DiskActivity {
            started_ms: 5,
            last_event_ms: None,
            events: 0,
        };
        assert_eq!(c.disk_status(), DiskStatus::Running(silent));
        assert_eq!(silent.quiet_since_ms(), 5);
        let pl = disk_payload(0, 512);
        // a flush is not a transfer: still silent
        on_disk_record(&c.shared, &history, as_event(&disk_record(14, &pl)), 1);
        assert_eq!(c.disk_status(), DiskStatus::Running(silent));
        let before = now_ms();
        on_disk_record(&c.shared, &history, as_event(&disk_record(10, &pl)), 1);
        let DiskStatus::Running(a) = c.disk_status() else {
            panic!("{:?}", c.disk_status());
        };
        assert_eq!(a.events, 1);
        assert!(a.last_event_ms.unwrap() >= before);
        assert_eq!(a.quiet_since_ms(), a.last_event_ms.unwrap());
    }

    #[test]
    fn a_disk_trace_that_did_not_start_leaves_no_disk_level_and_says_why() {
        for (failure, why) in [
            (Failure::NoFreeLogger, DiskUnavailable::NoFreeLogger),
            (Failure::Error(Error::NotElevated), DiskUnavailable::Failed),
        ] {
            let (trace, got) = disk_outcome(Err(failure));
            assert!(trace.is_none());
            assert_eq!(got, Some(why));
            let mut c = fake_collector("diskwatch-test-no-disk", Arc::default());
            let (mut shared, _rx) = file_shared(1);
            shared.physical = Some(Arc::new(Mutex::new(PhysicalHistory::new(0))));
            c.shared = Arc::new(shared);
            c.disk_failure = got;
            assert_eq!(c.disk_status(), DiskStatus::Unavailable(why));
            assert!(c.physical().is_none());
            assert!(!why.to_string().is_empty());
        }
    }

    #[test]
    fn stopping_or_dropping_a_collector_stops_its_disk_session() {
        for stop in [true, false] {
            let log: Arc<Mutex<Vec<String>>> = Arc::default();
            let mut c = fake_collector("diskwatch-test-both", Arc::clone(&log));
            let stops = Arc::clone(&log);
            c.disk = DiskTrace::start(
                "diskwatch-test-disk".to_string(),
                Box::new(move |n| stops.lock().unwrap().push(n.to_string())),
                |_, _| Ok(Box::new(|| Ok(()))),
            )
            .ok();
            // both sessions' losses are what the collector lost
            let lost = |n: &str| Some((1, if n == "diskwatch-test-disk" { 4 } else { 3 }));
            assert_eq!(c.lost_by_etw(&lost), Some(7));
            if stop {
                c.stop().unwrap();
            } else {
                drop(c);
            }
            let got = log.lock().unwrap().clone();
            assert!(got.contains(&"diskwatch-test-disk".to_string()), "{got:?}");
            assert!(got.contains(&"diskwatch-test-both".to_string()), "{got:?}");
        }
    }

    #[test]
    fn a_disk_transfer_takes_the_name_that_arrives_after_it() {
        let (mut shared, _file_rx) = file_shared(1);
        let (tx, rx) = sync_channel(4);
        shared.disk_tx = Some(tx.into());
        let mut pl = disk_payload(1, 4096);
        pl[24..32].copy_from_slice(&5u64.to_le_bytes()); // FileObject
        on_physical_io(&shared, as_event(&disk_record(11, &pl)), 10_000_000);
        // the other session delivers the name only now
        let name = r"\Device\HarddiskVolume3\late.bin".to_string();
        assert!(shared
            .decoder
            .lock()
            .unwrap()
            .seed_names(vec![(5, name.clone())]));
        let released = now_ms().saturating_add(NAME_HOLD_MS);
        release_held(&shared, released);
        let got = rx.try_recv().expect("released");
        assert_eq!(got.file.as_deref(), Some(name.as_str()));
        assert_eq!(got.ts_ms, released, "the time it is handed on");
    }

    /// The tables divide what a window ending now holds by its length: the hold before naming
    /// must not leave the end of that window empty.
    #[test]
    fn a_steady_flow_held_for_its_names_still_shows_its_real_rate() {
        let (mut shared, _file_rx) = file_shared(1);
        let (tx, rx) = sync_channel(256);
        shared.disk_tx = Some(tx.into());
        // 10 transfers of 512 bytes a second, for 10 seconds
        for step in 0..100u64 {
            let now = 100_000 + step * 100;
            shared.held.lock().unwrap().push_back(Held {
                event: decode_disk_io(10, 8, &disk_payload(0, 512), 1).unwrap(),
                ticks: 0,
                at_ms: now,
                header_pid: NO_PID,
                asked: (1, resolve_name(1, |_| Some("p.exe".into()))),
                successor: None,
            });
            release_held(&shared, now);
        }
        let mut agg = diskwatch_core::Aggregator::new(diskwatch_core::Config::default());
        for ev in rx.try_iter() {
            agg.record(&ev);
        }
        let total = agg.disk_totals(0, 109_999, 5);
        assert_eq!(total.counters.read_bytes, 5 * 10 * 512);
    }

    #[test]
    fn the_namer_releases_what_waited_and_ends_when_stopped() {
        let (mut shared, _file_rx) = file_shared(1);
        let (tx, rx) = sync_channel(4);
        shared.disk_tx = Some(tx.into());
        shared.held.lock().unwrap().push_back(Held {
            event: decode_disk_io(10, 8, &disk_payload(0, 512), 1).unwrap(),
            ticks: 0,
            at_ms: 0,
            header_pid: NO_PID,
            asked: (1, resolve_name(1, |_| Some("p.exe".into()))),
            successor: None,
        });
        let namer = spawn_namer(Arc::new(shared), Duration::from_millis(1));
        let got = rx.recv_timeout(Duration::from_secs(30)).expect("released");
        assert_eq!(got.bytes, 512);
        drop(namer.stop);
        namer.thread.join().unwrap();
    }

    #[test]
    fn a_disk_trace_that_ended_is_not_a_disk_that_did_nothing() {
        let mut c = fake_collector("diskwatch-test-ended", Arc::default());
        let (mut shared, _rx) = file_shared(1);
        shared.physical = Some(Arc::new(Mutex::new(PhysicalHistory::new(0))));
        c.shared = Arc::new(shared);
        use std::sync::atomic::AtomicBool;
        let flag: Arc<Mutex<Option<Arc<AtomicBool>>>> = Arc::default();
        let kept = Arc::clone(&flag);
        c.disk = DiskTrace::start(
            "diskwatch-test-ended-disk".to_string(),
            Box::new(|_| {}),
            move |_, ended| {
                *kept.lock().unwrap() = Some(ended);
                Ok(Box::new(|| Ok(())))
            },
        )
        .ok();
        assert!(matches!(c.disk_status(), DiskStatus::Running(_)));
        assert!(c.physical().is_some());
        let ended = flag.lock().unwrap().clone().unwrap();
        ended.store(true, Ordering::SeqCst);
        assert_eq!(
            c.disk_status(),
            DiskStatus::Unavailable(DiskUnavailable::Stopped)
        );
        assert!(c.physical().is_none());
        assert!(!DiskUnavailable::Stopped.to_string().is_empty());
    }

    #[test]
    fn a_thread_owner_is_asked_once_until_it_may_have_changed() {
        let (shared, _rx) = file_shared(1);
        let asked = std::cell::Cell::new(0);
        let owner = |pid: Option<u32>| {
            let asked = &asked;
            move |_: u32| {
                asked.set(asked.get() + 1);
                pid
            }
        };
        assert_eq!(owner_of_thread(&shared, 7, 1_000, owner(Some(4))), Some(4));
        assert_eq!(
            owner_of_thread(&shared, 7, 1_000 + THREAD_OWNER_TTL_MS - 1, owner(Some(9))),
            Some(4)
        );
        assert_eq!(asked.get(), 1);
        // later it is asked again, and a thread that is gone is remembered as unknown too
        let late = 1_000 + THREAD_OWNER_TTL_MS;
        assert_eq!(owner_of_thread(&shared, 7, late, owner(None)), None);
        assert_eq!(owner_of_thread(&shared, 7, late + 1, owner(Some(9))), None);
        assert_eq!(asked.get(), 2);
        // a full table starts over instead of growing
        for tid in 0..THREAD_OWNER_CAP as u32 + 10 {
            owner_of_thread(&shared, 1_000 + tid, late, owner(Some(1)));
        }
        assert!(shared.threads.lock().unwrap().len() <= THREAD_OWNER_CAP);
        // while there is room, what was learned stays learned
        let before = asked.get();
        for tid in [1, 2, 1, 2] {
            owner_of_thread(&shared, tid, late, owner(Some(1)));
        }
        assert_eq!(asked.get(), before + 2);
    }

    // ---- who issued a transfer (D112) ----

    /// A record of the classic class `guid` (64-bit) at time `at`.
    fn classic(guid: &str, opcode: u8, at: i64, data: &[u8]) -> EVENT_RECORD {
        const FLAG_64_CLASSIC: u16 = 0x40 | 0x100;
        let len = u16::try_from(data.len()).unwrap();
        let mut r = raw_record(0, FLAG_64_CLASSIC, data, len);
        let guid = GUID::from(guid);
        r.EventHeader.ProviderId =
            windows::core::GUID::from_values(guid.data1, guid.data2, guid.data3, guid.data4);
        r.EventHeader.EventDescriptor.Opcode = opcode;
        r.EventHeader.EventDescriptor.Version = 3;
        r.EventHeader.TimeStamp = at;
        r.EventHeader.ProcessId = NO_PID;
        r
    }

    /// Hand the disk trace a thread event: thread `tid` of process `pid`.
    fn thread_event(shared: &Shared, opcode: u8, at: i64, pid: u32, tid: u32) {
        let mut d = Vec::new();
        words(&mut d, &[pid, tid]);
        d.resize(48, 0);
        trace_record(shared, &classic(THREAD_GUID, opcode, at, &d));
    }

    /// Hand the disk trace a `Process_TypeGroup1` version 3 event without a user SID.
    fn process_event(shared: &Shared, opcode: u8, at: i64, pid: u32, image: &str) {
        process_event_bytes(shared, opcode, at, pid, image.as_bytes());
    }

    fn process_event_bytes(shared: &Shared, opcode: u8, at: i64, pid: u32, image: &[u8]) {
        let mut d = pointers(&[0xFFFF_8000_0000_2000]); // UniqueProcessKey
        words(&mut d, &[pid, 4, 1, 0]); // ProcessId, ParentId, SessionId, ExitStatus
        d.extend(pointers(&[0x1000])); // DirectoryTableBase
        words(&mut d, &[0]); // UserSID: none
        d.extend_from_slice(image);
        d.push(0);
        wide(&mut d, "command line that is not read");
        trace_record(shared, &classic(PROCESS_GUID, opcode, at, &d));
    }

    fn trace_record(shared: &Shared, r: &EVENT_RECORD) {
        let history = shared
            .physical
            .clone()
            .unwrap_or_else(|| Arc::new(Mutex::new(PhysicalHistory::new(0))));
        on_trace_record(
            shared,
            &history,
            as_event(r),
            &SchemaLocator::default(),
            10_000_000,
        );
    }

    /// A disk read at time `at` issued by thread `tid`.
    fn disk_read(shared: &Shared, at: i64, tid: u32) {
        let mut pl = disk_payload(0, 4096);
        pl.resize(52, 0); // response time, then IssuingThreadId
        pl[48..52].copy_from_slice(&tid.to_le_bytes());
        let mut r = disk_record(10, &pl);
        r.EventHeader.Flags = 0x40;
        r.EventHeader.TimeStamp = at;
        trace_record(shared, &r);
    }

    fn disk_shared() -> (Shared, std::sync::mpsc::Receiver<IoEvent>) {
        let (mut shared, _file_rx) = file_shared(1);
        let (tx, rx) = sync_channel(16);
        shared.disk_tx = Some(tx.into());
        (shared, rx)
    }

    /// Release everything held: `(pid, process)` of each.
    fn released(shared: &Shared, rx: &std::sync::mpsc::Receiver<IoEvent>) -> Vec<(u32, String)> {
        release_held(shared, now_ms().saturating_add(NAME_HOLD_MS));
        rx.try_iter()
            .map(|e| (e.pid, e.process.to_string()))
            .collect()
    }

    // Thread and process ids no Windows process has: nothing can be asked about them.
    const TID: u32 = u32::MAX - 11;
    const PID: u32 = u32::MAX - 21;
    const PID2: u32 = u32::MAX - 31;

    #[test]
    fn a_transfer_of_a_thread_that_is_gone_goes_to_its_process() {
        let (shared, rx) = disk_shared();
        process_event(&shared, OPCODE_START, 10, PID, "short.exe");
        thread_event(&shared, OPCODE_START, 11, PID, TID);
        thread_event(&shared, OPCODE_END, 20, PID, TID);
        process_event(&shared, OPCODE_END, 21, PID, "short.exe");
        disk_read(&shared, 15, TID);
        assert_eq!(released(&shared, &rx), [(PID, "short.exe".to_string())]);
        // thread and process events are no disk events
        assert_eq!(shared.disk_events.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn the_events_that_follow_a_transfer_still_attribute_it() {
        // a thread that ran before the trace and was never listed: only its end tells, and that
        // is delivered after the transfer
        let (shared, rx) = disk_shared();
        disk_read(&shared, 15, TID);
        thread_event(&shared, OPCODE_END, 20, PID, TID);
        process_event(&shared, OPCODE_END, 21, PID, "old.exe");
        assert_eq!(released(&shared, &rx), [(PID, "old.exe".to_string())]);
    }

    #[test]
    fn the_listing_at_the_start_attributes_threads_that_already_ran() {
        let (shared, rx) = disk_shared();
        process_event(&shared, OPCODE_RUNNING, 100, PID, "svc.exe");
        thread_event(&shared, OPCODE_RUNNING, 100, PID, TID);
        disk_read(&shared, 90, TID);
        assert_eq!(released(&shared, &rx), [(PID, "svc.exe".to_string())]);
    }

    #[test]
    fn a_reused_thread_id_gives_each_transfer_the_process_of_its_time() {
        let (shared, rx) = disk_shared();
        process_event(&shared, OPCODE_START, 1, PID, "a.exe");
        process_event(&shared, OPCODE_START, 2, PID2, "b.exe");
        thread_event(&shared, OPCODE_START, 10, PID, TID);
        thread_event(&shared, OPCODE_END, 20, PID, TID);
        thread_event(&shared, OPCODE_START, 30, PID2, TID);
        disk_read(&shared, 15, TID);
        disk_read(&shared, 35, TID);
        assert_eq!(
            released(&shared, &rx),
            [(PID, "a.exe".to_string()), (PID2, "b.exe".to_string())]
        );
    }

    #[test]
    fn an_owner_asked_before_the_id_changed_hands_is_not_believed() {
        let (shared, rx) = disk_shared();
        // what OpenThread would answer when the id already belongs to a newer thread
        shared
            .threads
            .lock()
            .unwrap()
            .insert(TID, (Some(PID2), now_ms()));
        disk_read(&shared, 15, TID);
        thread_event(&shared, OPCODE_START, 30, PID2, TID);
        assert_eq!(released(&shared, &rx), [(NO_PID, "<unknown>".to_string())]);
        // without any event about the thread the asked owner stands
        disk_read(&shared, 15, TID + 1);
        assert_eq!(released(&shared, &rx), [(NO_PID, "<unknown>".to_string())]);
        shared
            .threads
            .lock()
            .unwrap()
            .insert(TID + 1, (Some(PID), now_ms()));
        disk_read(&shared, 15, TID + 1);
        assert_eq!(released(&shared, &rx), [(PID, format!("pid {PID}"))]);
    }

    #[test]
    fn a_running_process_keeps_the_name_windows_gives_and_a_gone_one_its_traced_name() {
        let me = std::process::id();
        let own = image_name(me).unwrap();
        let (shared, rx) = disk_shared();
        thread_event(&shared, OPCODE_RUNNING, 1, me, TID);
        process_event(&shared, OPCODE_RUNNING, 1, me, "short");
        disk_read(&shared, 5, TID);
        assert_eq!(released(&shared, &rx), [(me, own)]);
        // the same pid once its process has ended: whatever has it now is not asked
        process_event(&shared, OPCODE_END, 9, me, "short");
        disk_read(&shared, 5, TID);
        assert_eq!(released(&shared, &rx), [(me, "short".to_string())]);
        // and before a process that started later, the pid was someone not known
        process_event(&shared, OPCODE_START, 50, PID, "later.exe");
        thread_event(&shared, OPCODE_RUNNING, 60, PID, TID + 1);
        disk_read(&shared, 40, TID + 1);
        assert_eq!(released(&shared, &rx), [(PID, format!("pid {PID}"))]);
    }

    #[test]
    fn a_process_start_drops_the_name_cached_for_the_pid() {
        let (shared, _rx) = disk_shared();
        let cached = || shared.procs.lock().unwrap().fresh(PID, now_ms());
        let put = || {
            shared.procs.lock().unwrap().insert(
                PID,
                now_ms(),
                resolve_name(PID, |_| Some("before.exe".into())),
            )
        };
        put();
        process_event(&shared, OPCODE_END, 5, PID, "before.exe");
        assert!(cached().is_some());
        process_event(&shared, OPCODE_START, 9, PID, "after.exe");
        assert!(cached().is_none());
    }

    #[test]
    fn a_name_that_is_not_utf8_still_takes_the_pid_from_the_one_before() {
        for (image, name) in [
            (&b"caf\xE9.exe"[..], "caf\u{FFFD}.exe".to_string()),
            (&b""[..], format!("pid {PID}")),
        ] {
            let (shared, rx) = disk_shared();
            process_event(&shared, OPCODE_START, 1, PID, "old.exe");
            process_event(&shared, OPCODE_END, 2, PID, "old.exe");
            shared.procs.lock().unwrap().insert(
                PID,
                now_ms(),
                resolve_name(PID, |_| Some("old.exe".into())),
            );
            process_event_bytes(&shared, OPCODE_START, 10, PID, image);
            assert!(shared.procs.lock().unwrap().fresh(PID, now_ms()).is_none());
            thread_event(&shared, OPCODE_START, 11, PID, TID);
            disk_read(&shared, 15, TID);
            assert_eq!(released(&shared, &rx), [(PID, name)]);
        }
    }

    #[test]
    fn a_thread_whose_start_was_lost_is_not_the_one_that_ended_before() {
        let (shared, rx) = disk_shared();
        thread_event(&shared, OPCODE_START, 10, PID, TID);
        thread_event(&shared, OPCODE_END, 20, PID, TID);
        // what OpenThread would answer: the id is another process's now, with no event of it
        shared
            .threads
            .lock()
            .unwrap()
            .insert(TID, (Some(PID2), now_ms()));
        disk_read(&shared, 15, TID); // made while the first one ran
        disk_read(&shared, 25, TID);
        assert_eq!(
            released(&shared, &rx),
            [(PID, format!("pid {PID}")), (PID2, format!("pid {PID2}"))]
        );
        // the start arrives after all, later than the transfer: the answer was about that one
        disk_read(&shared, 25, TID);
        thread_event(&shared, OPCODE_START, 30, PID2, TID);
        assert_eq!(released(&shared, &rx), [(PID, format!("pid {PID}"))]);
    }

    #[test]
    fn a_thread_id_that_changed_hands_unseen_names_nobody() {
        let (shared, rx) = disk_shared();
        thread_event(&shared, OPCODE_START, 10, PID, TID);
        disk_read(&shared, 40, TID);
        // the end of the first holder and the start of this one were lost
        thread_event(&shared, OPCODE_END, 50, PID2, TID);
        assert_eq!(released(&shared, &rx), [(NO_PID, "<unknown>".to_string())]);
    }

    #[test]
    fn a_process_whose_start_was_lost_is_not_named_after_the_one_before() {
        let me = std::process::id();
        let own = image_name(me).unwrap();
        let (shared, rx) = disk_shared();
        process_event(&shared, OPCODE_END, 9, me, "old.exe");
        thread_event(&shared, OPCODE_RUNNING, 10, me, TID);
        disk_read(&shared, 5, TID);
        disk_read(&shared, 15, TID);
        assert_eq!(
            released(&shared, &rx),
            [(me, "old.exe".to_string()), (me, own)]
        );
    }

    #[test]
    fn other_opcodes_and_the_idle_thread_leave_nothing() {
        let (shared, _rx) = disk_shared();
        thread_event(&shared, 4, 1, PID, TID); // DCEnd
        thread_event(&shared, 36, 1, PID, TID); // context switch
        thread_event(&shared, OPCODE_START, 1, 0, 0);
        process_event(&shared, 4, 1, PID, "x.exe");
        process_event(&shared, 39, 1, PID, "x.exe"); // Defunct
        let lives = shared.lives.lock().unwrap();
        assert!(lives.threads.is_empty() && lives.processes.is_empty());
    }

    #[test]
    fn physical_io_becomes_an_event_only_when_asked_for() {
        let pl = disk_payload(3, 4096);
        let (mut shared, _rx) = file_shared(1);
        // no channel: nothing is built
        on_physical_io(&shared, as_event(&disk_record(10, &pl)), 10_000_000);
        let (tx, rx) = sync_channel(4);
        shared.disk_tx = Some(tx.into());
        on_physical_io(&shared, as_event(&disk_record(10, &pl)), 10_000_000);
        on_physical_io(&shared, as_event(&disk_record(11, &pl)), 10_000_000);
        // other opcodes and empty transfers give nothing
        on_physical_io(&shared, as_event(&disk_record(12, &pl)), 10_000_000);
        let empty = disk_payload(3, 0);
        on_physical_io(&shared, as_event(&disk_record(10, &empty)), 10_000_000);
        // nothing leaves before its names had time to arrive
        assert_eq!(rx.try_iter().count(), 0);
        release_held(&shared, now_ms().saturating_add(NAME_HOLD_MS));
        let got: Vec<_> = rx.try_iter().collect();
        let seen: Vec<_> = got.iter().map(|e| (e.disk, e.bytes, e.kind)).collect();
        assert_eq!(seen, [(3, 4096, IoKind::Read), (3, 4096, IoKind::Write)]);
        // no thread to ask and a header that names no process: said so, not a made-up one
        assert_eq!((got[0].pid, &*got[0].process), (NO_PID, "<unknown>"));
        // a full channel is counted, not waited for
        let (tx, _rx) = sync_channel(1);
        shared.disk_tx = Some(tx.into());
        for _ in 0..3 {
            on_physical_io(&shared, as_event(&disk_record(10, &pl)), 10_000_000);
        }
        release_held(&shared, now_ms().saturating_add(NAME_HOLD_MS));
        assert_eq!(shared.backpressure.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn disk_io_is_off_by_default() {
        assert!(!CollectorOptions::default().disk_io);
        let c = fake_collector(
            "diskwatch-kernel-file-4-1",
            Arc::new(Mutex::new(Vec::new())),
        );
        assert!(c.physical().is_none());
    }

    #[test]
    fn physical_handle_is_the_one_the_callback_fills() {
        let h = Arc::new(Mutex::new(PhysicalHistory::new(0)));
        let mut c = fake_collector(
            "diskwatch-kernel-file-4-2",
            Arc::new(Mutex::new(Vec::new())),
        );
        let (mut shared, _rx) = file_shared(1);
        shared.physical = Some(Arc::clone(&h));
        c.shared = Arc::new(shared);
        assert!(Arc::ptr_eq(&c.physical().expect("handle"), &h));
    }

    /// Two collectors in one process coexist; stopping one leaves the other (needs admin).
    #[test]
    fn two_collectors_coexist() {
        if !is_elevated() {
            eprintln!("skipped: ETW needs administrator rights");
            return;
        }
        let (tx1, _rx1) = sync_channel(16);
        let (tx2, _rx2) = sync_channel(16);
        let a = Collector::start(VolumeMap::new(), tx1).expect("first collector");
        let b = Collector::start(VolumeMap::new(), tx2).expect("second collector");
        assert_ne!(a.name, b.name);
        let names = list_session_names();
        assert!(names.contains(&a.name) && names.contains(&b.name));
        assert!(matches!(
            parse_session_owner(&a.name),
            SessionOwner::Instance { .. }
        ));
        assert!(a.stats().etw_lost.is_some() && b.stats().etw_lost.is_some());
        let keep = b.name.clone();
        drop(a);
        assert!(
            list_session_names().contains(&keep),
            "dropping one collector stopped the other"
        );
        drop(b);
        assert!(!list_session_names().contains(&keep));
    }

    /// Without administrator rights, start must fail with a clear error and start nothing.
    /// On an elevated machine (e.g. CI) there is nothing to assert, so the test returns early.
    #[test]
    fn start_without_admin_reports_not_elevated() {
        if is_elevated() {
            return;
        }
        let (tx, _rx) = std::sync::mpsc::sync_channel(1);
        match Collector::start(VolumeMap::new(), tx) {
            Err(Error::NotElevated) => {}
            Err(e) => panic!("unexpected error: {e}"),
            Ok(_) => panic!("started without admin"),
        }
    }

    #[test]
    fn errors_say_what_went_wrong() {
        assert_eq!(
            Error::NotElevated.to_string(),
            "administrator rights are required for ETW file tracing; run diskwatch from an \
             elevated terminal (PDH totals work without admin)"
        );
        assert_eq!(
            Error::Trace("no buffers".into()).to_string(),
            "ETW session error: no buffers"
        );
    }

    #[test]
    fn keywords_are_the_four_of_the_events_we_decode_and_not_the_name_events() {
        // OP_END, CREATE, READ, WRITE of the provider manifest.
        assert_eq!(KEYWORDS, 0x3C0);
        // FILENAME only produced lost events (D121)
        assert_eq!(KEYWORDS & 0x10, 0);
    }

    #[test]
    fn stop_reports_what_etw_answered_and_still_stops_by_name() {
        for answer in [Ok(()), Err("refused".to_string())] {
            let log = Arc::new(Mutex::new(Vec::new()));
            let mut c = fake_collector("diskwatch-test-stop", Arc::clone(&log));
            let ended = Arc::new(AtomicU64::new(0));
            let count = Arc::clone(&ended);
            let reply = answer.clone();
            c.trace = Some(Box::new(move || {
                count.fetch_add(1, Ordering::Relaxed);
                reply
            }));
            match (c.stop(), answer) {
                (Ok(()), Ok(())) => {}
                (Err(Error::Trace(got)), Err(want)) => assert_eq!(got, want),
                (got, want) => panic!("{got:?} for {want:?}"),
            }
            assert_eq!(ended.load(Ordering::Relaxed), 1);
            assert!(log.lock().unwrap().contains(&"diskwatch-test-stop".into()));
        }
    }

    #[test]
    fn drop_ends_a_running_trace() {
        let mut c = fake_collector("diskwatch-test-drop", Arc::default());
        let ended = Arc::new(AtomicU64::new(0));
        let count = Arc::clone(&ended);
        c.trace = Some(Box::new(move || {
            count.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }));
        drop(c);
        assert_eq!(ended.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn a_failed_or_nonsense_frequency_query_falls_back_to_ten_megahertz() {
        assert_eq!(frequency_or_default(true, 24_000_000), 24_000_000);
        assert_eq!(frequency_or_default(true, 1), 1);
        assert_eq!(frequency_or_default(false, 24_000_000), 10_000_000);
        assert_eq!(frequency_or_default(true, 0), 10_000_000);
        assert_eq!(frequency_or_default(true, -5), 10_000_000);
    }

    #[test]
    fn qpc_frequency_is_the_one_windows_reports() {
        let mut want = 0i64;
        // SAFETY: `want` is a valid out-pointer.
        unsafe { QueryPerformanceFrequency(&mut want) }.unwrap();
        assert_eq!(qpc_frequency(), u64::try_from(want).unwrap());
    }

    #[test]
    fn proc_cache_is_cleared_only_when_a_new_pid_does_not_fit() {
        let name = |pid| resolve_name(pid, |_| None);
        let mut c = ProcCache::new(2);
        c.insert(1, 0, name(1));
        assert_eq!(c.map.len(), 1, "room left: nothing is cleared");
        c.insert(2, 0, name(2));
        assert_eq!(c.map.len(), 2, "room left: nothing is cleared");
        c.insert(2, 1, name(2));
        assert_eq!(c.map.len(), 2, "a known pid needs no room");
        c.insert(3, 1, name(3));
        assert_eq!(c.map.len(), 1);
        assert!(c.fresh(3, 1).is_some());
    }

    #[test]
    fn image_names_of_pseudo_own_and_missing_processes() {
        assert_eq!(image_name(0).as_deref(), Some("Idle"));
        assert_eq!(image_name(4).as_deref(), Some("System"));
        let exe = std::env::current_exe().unwrap();
        let file = exe.file_name().unwrap().to_str().unwrap();
        assert_eq!(image_name(std::process::id()).as_deref(), Some(file));
        assert_eq!(image_name(u32::MAX - 1), None);
    }

    // ---- on_event on hand-built Kernel-File records (decoded with the installed manifest) ----

    const DEVICE: &str = r"\Device\HarddiskVolume3";

    fn file_shared(room: usize) -> (Shared, std::sync::mpsc::Receiver<IoEvent>) {
        let mut volumes = VolumeMap::new();
        volumes.insert(DEVICE, vec![1]);
        let (tx, rx) = sync_channel(room);
        let shared = Shared::new(Decoder::new(volumes, 64, 10_000_000), tx);
        (shared, rx)
    }

    /// Hand `on_event` a 64-bit Kernel-File record of process 4 with this payload.
    fn deliver(shared: &Shared, id: u16, version: u8, data: &[u8]) {
        const FLAG_64: u16 = 0x40;
        let len = u16::try_from(data.len()).unwrap();
        let mut r = raw_record(id, FLAG_64, data, len);
        r.EventHeader.ProviderId = windows::core::GUID::from_u128(KERNEL_FILE_GUID);
        r.EventHeader.EventDescriptor.Version = version;
        r.EventHeader.ProcessId = 4;
        on_event(shared, as_event(&r), &SchemaLocator::default());
    }

    fn pointers(values: &[u64]) -> Vec<u8> {
        values.iter().flat_map(|v| v.to_le_bytes()).collect()
    }

    fn words(data: &mut Vec<u8>, values: &[u32]) {
        data.extend(values.iter().flat_map(|v| v.to_le_bytes()));
    }

    fn wide(data: &mut Vec<u8>, text: &str) {
        data.extend(
            text.encode_utf16()
                .chain(std::iter::once(0))
                .flat_map(u16::to_le_bytes),
        );
    }

    fn name_create(shared: &Shared, key: u64, path: &str) {
        let mut d = pointers(&[key]); // FileKey
        wide(&mut d, path);
        deliver(shared, EVENT_NAME_CREATE, 0, &d);
    }

    fn create(shared: &Shared, object: u64, path: &str) {
        let mut d = pointers(&[0x1111, object]); // Irp, FileObject
        words(&mut d, &[1, 0, 0, 0]); // thread, options, attributes, share access
        wide(&mut d, path);
        deliver(shared, EVENT_CREATE, 1, &d);
    }

    fn transfer(shared: &Shared, id: u16, irp: u64, object: u64, key: u64, size: u32) {
        transfer_flagged(shared, id, irp, object, key, size, 0);
    }

    fn transfer_flagged(
        shared: &Shared,
        id: u16,
        irp: u64,
        object: u64,
        key: u64,
        size: u32,
        flags: u32,
    ) {
        let mut d = pointers(&[0, irp, object, key]); // ByteOffset, Irp, FileObject, FileKey
        words(&mut d, &[1, size, flags, 0]); // thread, IOSize, IOFlags, ExtraFlags
        deliver(shared, id, 1, &d);
    }

    fn op_end(shared: &Shared, irp: u64, transferred: u64, status: u32) {
        let mut d = pointers(&[irp, transferred]); // Irp, ExtraInformation
        words(&mut d, &[status]);
        deliver(shared, EVENT_OP_END, 0, &d);
    }

    #[test]
    fn reads_and_writes_are_named_by_file_key_and_sent_with_their_direction() {
        let (shared, rx) = file_shared(8);
        name_create(&shared, 0xBEEF, &format!(r"{DEVICE}\data\a.bin"));
        for (id, kind, size) in [
            (EVENT_READ, IoKind::Read, 4096u32),
            (EVENT_WRITE, IoKind::Write, 512),
        ] {
            transfer(&shared, id, 0, 7, 0xBEEF, size);
            let ev = rx.try_recv().expect("an event without Irp is sent at once");
            assert_eq!(
                (ev.kind, ev.bytes, ev.disk, ev.pid),
                (kind, u64::from(size), 1, 4)
            );
            assert_eq!(&*ev.process, "System");
            assert!(ev.file.as_deref().unwrap().ends_with(r"data\a.bin"));
        }
        assert!(rx.try_recv().is_err());
        assert_eq!(shared.backpressure.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn the_io_flags_of_an_event_reach_the_unnamed_counters() {
        let (shared, _rx) = file_shared(8);
        transfer_flagged(&shared, EVENT_WRITE, 0, 7, 0xBEEF, 100, 0x43);
        transfer(&shared, EVENT_WRITE, 0, 7, 0xBEEF, 20);
        let kinds = shared.decoder.lock().unwrap().top_unnamed(1)[0].kinds;
        assert_eq!((kinds.writes, kinds.paging, kinds.no_flags), (120, 100, 0));
    }

    #[test]
    fn a_name_delete_event_takes_the_name_away() {
        let (shared, rx) = file_shared(8);
        name_create(&shared, 0xBEEF, &format!(r"{DEVICE}\data\a.bin"));
        let mut d = pointers(&[0xBEEF]); // FileKey
        wide(&mut d, &format!(r"{DEVICE}\data\a.bin"));
        deliver(&shared, EVENT_NAME_DELETE, 0, &d);
        transfer(&shared, EVENT_WRITE, 0, 7, 0xBEEF, 100);
        assert!(rx.try_recv().is_err());
        let kinds = shared.decoder.lock().unwrap().top_unnamed(1)[0].kinds;
        assert_eq!(kinds.key_deleted, 100);
    }

    #[test]
    fn a_rundown_names_a_key_that_was_deleted_before_it_began() {
        let (shared, rx) = file_shared(8);
        let shared = Arc::new(shared);
        shared.decoder.lock().unwrap().feed(
            0,
            0,
            RawEvent::NameDelete {
                file_key: 7,
                name: None,
            },
            |_| Arc::from("p"),
            &mut Vec::new(),
        );
        let mut seeder = Some(spawn_seeder(Arc::clone(&shared), Reseed::default(), || {
            Ok(vec![(7, format!(r"{DEVICE}\data\open.bin"))])
        }));
        let seeder = seeder.take().unwrap();
        drop(seeder.stop);
        seeder.thread.join().unwrap();
        transfer(&shared, EVENT_WRITE, 0, 1, 7, 10);
        assert!(rx.try_recv().is_ok(), "named by the rundown");
    }

    #[test]
    fn a_deletion_while_the_rundown_collects_is_not_undone_by_its_list() {
        let (shared, rx) = file_shared(8);
        let shared = Arc::new(shared);
        name_create(&shared, 7, &format!(r"{DEVICE}\data\open.bin"));
        let during = Arc::clone(&shared);
        let seeder = spawn_seeder(Arc::clone(&shared), Reseed::default(), move || {
            deliver(&during, EVENT_NAME_DELETE, 0, &pointers(&[7]));
            Ok(vec![(7, format!(r"{DEVICE}\data\open.bin"))])
        });
        drop(seeder.stop);
        seeder.thread.join().unwrap();
        transfer(&shared, EVENT_WRITE, 0, 1, 7, 10);
        assert!(rx.try_recv().is_err());
        let kinds = shared.decoder.lock().unwrap().top_unnamed(1)[0].kinds;
        assert_eq!(kinds.key_deleted, 10);
    }

    #[test]
    fn the_issuing_thread_of_an_event_reaches_the_unnamed_counters() {
        let (shared, _rx) = file_shared(8);
        // `transfer` puts thread 1 in the payload of an event of process 4
        shared
            .decoder
            .lock()
            .unwrap()
            .set_thread_owner(|t| (t == 1).then_some(99));
        transfer(&shared, EVENT_WRITE, 0, 7, 0xBEEF, 100);
        let kinds = shared.decoder.lock().unwrap().top_unnamed(1)[0].kinds;
        assert_eq!((kinds.other_thread, kinds.unknown_thread), (100, 0));
    }

    #[test]
    fn a_thread_is_traced_back_to_its_process() {
        // SAFETY: no arguments, no preconditions.
        let me = unsafe { windows::Win32::System::Threading::GetCurrentThreadId() };
        assert_eq!(thread_owner(me), Some(std::process::id()));
        assert_eq!(thread_owner(0), None);
    }

    /// The live timestamps are in 100 ns whatever the QPC frequency of the machine is.
    #[test]
    fn the_live_decoder_reads_timestamps_as_100_ns() {
        let mut volumes = VolumeMap::new();
        volumes.insert("C:", vec![0]);
        let mut decoder = live_decoder(volumes, true);
        let mut out = Vec::new();
        let create = RawEvent::Create {
            irp: 0,
            file_object: 1,
            name: r"C:\a".to_string(),
        };
        let read = RawEvent::Io {
            kind: IoKind::Read,
            pid: 4,
            file_object: 1,
            file_key: 0,
            size: 8,
            flags: None,
            thread: None,
            irp: 5,
        };
        let end = RawEvent::OpEnd {
            irp: 5,
            extra: None,
            status: None,
        };
        for (ticks, raw) in [(0, create), (0, read), (25_000, end)] {
            decoder.feed(0, ticks, raw, |_| Arc::from("p"), &mut out);
        }
        assert_eq!(out[0].latency_us, Some(2_500));
    }

    #[test]
    fn a_create_event_names_the_file_object() {
        let (shared, rx) = file_shared(8);
        create(&shared, 0xF00D, &format!(r"{DEVICE}\opened.txt"));
        transfer(&shared, EVENT_READ, 0, 0xF00D, 0, 10);
        let ev = rx.try_recv().expect("named through the file object");
        assert!(ev.file.as_deref().unwrap().ends_with("opened.txt"));
    }

    #[test]
    fn an_operation_with_an_irp_waits_for_its_end_event() {
        let (shared, rx) = file_shared(8);
        name_create(&shared, 5, &format!(r"{DEVICE}\f"));
        transfer(&shared, EVENT_WRITE, 0xAA, 1, 5, 4096);
        assert!(rx.try_recv().is_err());
        op_end(&shared, 0xAA, 100, 0);
        let ev = rx.try_recv().expect("finished");
        assert_eq!((ev.bytes, ev.latency_us), (100, Some(0)));
        // a failed operation is not sent
        transfer(&shared, EVENT_WRITE, 0xBB, 1, 5, 4096);
        op_end(&shared, 0xBB, 0, 0xC000_0001);
        assert!(rx.try_recv().is_err());
        assert_eq!(shared.decoder.lock().unwrap().stats().failed, 1);
    }

    #[test]
    fn events_that_do_not_fit_the_channel_are_counted() {
        let (shared, rx) = file_shared(1);
        name_create(&shared, 5, &format!(r"{DEVICE}\f"));
        for _ in 0..3 {
            transfer(&shared, EVENT_READ, 0, 1, 5, 1);
        }
        assert_eq!(shared.backpressure.load(Ordering::Relaxed), 2);
        assert!(rx.try_recv().is_ok());
    }

    #[test]
    fn other_events_and_truncated_payloads_are_ignored() {
        let (shared, rx) = file_shared(8);
        name_create(&shared, 5, &format!(r"{DEVICE}\f"));
        // The name itself is counted (D80); nothing after it may change a counter.
        let named = shared.decoder.lock().unwrap().stats().clone();
        deliver(&shared, 11, 0, &pointers(&[5, 5]));
        deliver(&shared, EVENT_READ, 1, &pointers(&[0]));
        deliver(&shared, EVENT_OP_END, 0, &[0; 3]);
        assert!(rx.try_recv().is_err());
        assert_eq!(*shared.decoder.lock().unwrap().stats(), named);
    }
}
