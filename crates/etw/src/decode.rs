//! Pure conversion of decoded Kernel-File events into core `IoEvent`s.
//!
//! A read or write is held as *pending* until its `OperationEnd` event (same `Irp`) arrives;
//! the time between the two is the response time of the operation. Operations that never end
//! (lost event) are flushed without a latency after a few seconds, so their bytes still count.

use crate::diskio::DiskIoEvent;
use crate::names::NameTable;
use diskwatch_core::{IoEvent, IoKind, KindTally, VolumeMap, VolumeNotes};
use std::collections::HashMap;
use std::sync::Arc;

/// `Microsoft-Windows-Kernel-File` event ids (checked against the provider manifest).
pub const EVENT_NAME_CREATE: u16 = 10;
pub const EVENT_NAME_DELETE: u16 = 11;
pub const EVENT_CREATE: u16 = 12;
pub const EVENT_READ: u16 = 15;
pub const EVENT_WRITE: u16 = 16;
pub const EVENT_OP_END: u16 = 24;

/// Read, Write, OperationEnd and Create taken straight from the event payload (D109). The first
/// three are nearly all of the events (Create comes once per file open), and asking ETW for the schema and looking each field up by name
/// cost so much that a busy machine lost events. `None` for any other event, a version that was
/// not checked, or a short payload: the caller then reads it through the schema as before.
///
/// Layouts, `P` = the pointer size of the event:
/// - Read/Write version 1: ByteOffset u64, Irp P, FileObject P, FileKey P, IssuingThreadId u32,
///   IOSize u32, IOFlags u32, ...
/// - OperationEnd version 0 and 1: Irp P, ExtraInformation P, Status u32
/// - Create version 1: Irp P, FileObject P, IssuingThreadId u32, CreateOptions u32,
///   CreateAttributes u32, ShareAccess u32, FileName (NUL-terminated UTF-16)
pub fn decode_hot(
    id: u16,
    version: u8,
    ptr_size: usize,
    data: &[u8],
    pid: u32,
) -> Option<RawEvent> {
    let u32_at = |at: usize| crate::diskio::u32_at(data, at);
    let ptr_at = |at: usize| crate::diskio::uint_at(data, at, ptr_size);
    match id {
        EVENT_OP_END if version <= 1 => Some(RawEvent::OpEnd {
            irp: ptr_at(0)?,
            extra: Some(ptr_at(ptr_size)?),
            status: Some(u32_at(ptr_size.checked_mul(2)?)?),
        }),
        EVENT_READ | EVENT_WRITE if version == 1 => {
            let irp_at = 8usize;
            let object_at = irp_at.checked_add(ptr_size)?;
            let key_at = object_at.checked_add(ptr_size)?;
            let thread_at = key_at.checked_add(ptr_size)?;
            let size_at = thread_at.checked_add(4)?;
            let flags_at = size_at.checked_add(4)?;
            Some(RawEvent::Io {
                kind: if id == EVENT_READ {
                    IoKind::Read
                } else {
                    IoKind::Write
                },
                pid,
                file_object: ptr_at(object_at)?,
                file_key: ptr_at(key_at)?,
                size: u32_at(size_at)?,
                flags: Some(u32_at(flags_at)?),
                thread: Some(u32_at(thread_at)?),
                irp: ptr_at(irp_at)?,
            })
        }
        EVENT_CREATE if version == 1 => {
            let name_at = ptr_size.checked_mul(2)?.checked_add(16)?;
            Some(RawEvent::Create {
                irp: ptr_at(0)?,
                file_object: ptr_at(ptr_size)?,
                name: wide_at(data, name_at)?,
            })
        }
        _ => None,
    }
}

/// The NUL-terminated UTF-16 string at `at`; `None` without a terminator.
fn wide_at(data: &[u8], at: usize) -> Option<String> {
    let units = || {
        let bytes = data.get(at..).unwrap_or_default();
        bytes
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
    };
    let len = units().position(|u| u == 0)?;
    Some(
        char::decode_utf16(units().take(len))
            .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
            .collect(),
    )
}

/// Pending operations kept at most; beyond this everything pending is flushed without latency.
const PENDING_CAP: usize = 100_000;
/// An operation without an end event is flushed after this many seconds.
const PENDING_MAX_AGE_SECS: u64 = 5;
/// Window after the first event in which `DecodeStats::startup_names` counts (D80).
const STARTUP_MS: u64 = 5_000;
/// Process names kept for the unnamed-traffic count (D89); the rest is counted together.
const UNNAMED_PROCESS_CAP: usize = 256;
/// `IOFlags` bits of paging I/O: `IRP_PAGING_IO` and `IRP_SYNCHRONOUS_PAGING_IO`.
const PAGING_FLAGS: u32 = 0x02 | 0x40;
/// One turn of the wait for a late name (D91): an unnamed operation is remembered for one to two
/// turns of processing time.
const LATE_TURN_MS: u64 = 1_000;
/// File keys waited for in one turn.
const WAIT_KEY_CAP: usize = 4096;
/// Processes remembered for one waited-for key.
const WAIT_PROCESS_CAP: usize = 4;
/// How long the decoder believes the owner of a thread id (ms): ids are reused.
const OWNER_TTL_MS: u64 = 5_000;
/// Thread ids whose owner is remembered; the table starts over when it is full.
const OWNER_CAP: usize = 4096;
/// Look for stale pending operations every this many events.
const SWEEP_EVERY: u32 = 2048;

/// Fields already extracted from an ETW record by the Windows glue.
#[derive(Debug, Clone)]
pub enum RawEvent {
    NameCreate {
        file_key: u64,
        name: String,
    },
    NameDelete {
        file_key: u64,
        /// The name the file had when it was deleted, when the event carries it (D122).
        name: Option<String>,
    },
    Create {
        /// I/O request packet of the open; 0 when the event does not tell it.
        irp: u64,
        file_object: u64,
        name: String,
    },
    Io {
        kind: IoKind,
        pid: u32,
        file_object: u64,
        file_key: u64,
        size: u32,
        /// `IOFlags` of the request, when the event carries them.
        flags: Option<u32>,
        /// `IssuingThreadId`, when the event carries it.
        thread: Option<u32>,
        /// I/O request packet; 0 for fast I/O (no end event to wait for).
        irp: u64,
    },
    OpEnd {
        irp: u64,
        /// `ExtraInformation`: bytes actually transferred, when the operation succeeded.
        extra: Option<u64>,
        /// `Status` (NTSTATUS) of the operation.
        status: Option<u32>,
    },
}

/// Counters of events that could not be attributed (shown to the user, never hidden).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct DecodeStats {
    /// I/O whose file name is unknown (handle opened before the trace started).
    pub unnamed: u64,
    /// Requested bytes of the `unnamed` events: how much traffic is missing from every view.
    pub unnamed_bytes: u64,
    /// The `unnamed` events seen after a name table first dropped old names for being full
    /// (D80, D87).
    pub unnamed_after_clear: u64,
    /// Unnamed bytes later given to the file whose `NameDelete` carried the name (D122).
    pub credited_by_delete: u64,
    /// File-key names received in the first `STARTUP_MS` of the trace: close to zero means the
    /// Kernel-File rundown (D15) of already open files delivered nothing (D80).
    pub startup_names: u64,
    /// Lists of open files handed over by the system rundown (D81), refused ones included.
    pub rundown_lists: u64,
    /// Names those lists really added to the name table (not the number they listed).
    pub rundown_names_added: u64,
    /// I/O whose path does not belong to a known volume (network, unmounted, relative).
    /// Always equals `not_attributable.total().events`.
    pub unmapped: u64,
    /// I/O of zero bytes.
    pub empty: u64,
    /// I/O counted without a response time because its end event never arrived.
    pub no_latency: u64,
    /// Operations that ended with an error status or transferred nothing (not counted).
    pub failed: u64,
    /// Named I/O that was attributed to a disk, by the kind of its volume (D70). Requested
    /// sizes, counted when the request is seen (before its end event).
    pub attributed: KindTally,
    /// Named I/O that cannot be attributed to a physical disk (the `unmapped` ones), by kind:
    /// network, virtual, removable or unknown. Never added to any disk.
    pub not_attributable: KindTally,
}

/// Unnamed I/O of one process (D89): its image name and numbers, never a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnnamedProcess {
    pub process: Arc<str>,
    pub events: u64,
    /// Requested bytes.
    pub bytes: u64,
    pub kinds: UnnamedKinds,
}

/// What the unnamed I/O of a process looks like (D91), to find out why it has no name. Each field
/// is a part of its requested bytes; the parts overlap.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UnnamedKinds {
    /// Writes (the rest are reads).
    pub writes: u64,
    /// Paging I/O: the cache manager, mapped files and the page file.
    pub paging: u64,
    /// Events without `IOFlags`: it is unknown whether they are paging I/O.
    pub no_flags: u64,
    /// Events without a file key.
    pub no_key: u64,
    /// An earlier operation with the same file key was named through its file object.
    pub key_named_before: u64,
    /// A name for the file key arrived within about two seconds. An upper bound: a key can be
    /// reused for another file.
    pub key_named_after: u64,
    /// The name of the file key was deleted and no new one had arrived (D93).
    pub key_deleted: u64,
    /// A `NameDelete` for the file key arrived later, with no new name for the key in between.
    /// Measurement only: nothing is named from it. It can be too high (a key can be reused
    /// unseen) and leaves out `key_delete_unwatched`.
    pub key_named_by_delete: u64,
    /// Bytes no longer waited for because of the memory limits (too many keys, or too many
    /// processes on one key): whether a `NameDelete` followed is unknown. Lost events aside,
    /// a name learnt at deletion could have recovered at most this plus `key_named_by_delete`.
    pub key_delete_unwatched: u64,
    /// The issuing thread belongs to another process than the one the event is counted for.
    pub other_thread: u64,
    /// The process of the issuing thread could not be told (no id, or the thread is gone).
    pub unknown_thread: u64,
}

/// The process that owns a thread, `None` when it cannot be told.
pub type ThreadOwner = fn(u32) -> Option<u32>;

#[derive(Debug, Default, Clone, Copy)]
struct UnnamedTally {
    events: u64,
    bytes: u64,
    kinds: UnnamedKinds,
}

/// Unnamed operations by file key: key -> (process, bytes).
type Waiting = HashMap<u64, Vec<(Arc<str>, u64)>>;

/// Unnamed bytes of one process and kind that wait for the name of a file key.
struct Waited {
    pid: u32,
    process: Arc<str>,
    kind: IoKind,
    /// When the first of these bytes moved.
    ts_ms: u64,
    bytes: u64,
}

/// Unnamed operations whose file key may still get a `NameDelete`. No time limit; at most two
/// halves of `WAIT_KEY_CAP` keys, the older half being forgotten when the younger one is full.
#[derive(Default)]
struct DeleteWaits {
    young: HashMap<u64, Vec<Waited>>,
    old: HashMap<u64, Vec<Waited>>,
}

impl DeleteWaits {
    /// Gives back what is not waited for because of the limits.
    fn wait(&mut self, key: u64, w: Waited) -> Vec<Waited> {
        let mut forgotten = Vec::new();
        if self.young.len() >= WAIT_KEY_CAP && !self.young.contains_key(&key) {
            let old = std::mem::replace(&mut self.old, std::mem::take(&mut self.young));
            forgotten.extend(old.into_values().flatten());
        }
        let waiting = self.young.entry(key).or_default();
        if let Some(same) = waiting
            .iter_mut()
            .find(|x| x.pid == w.pid && x.kind == w.kind && x.process == w.process)
        {
            same.bytes = same.bytes.saturating_add(w.bytes);
        } else if waiting.len() < WAIT_PROCESS_CAP {
            waiting.push(w);
        } else {
            forgotten.push(w);
        }
        forgotten
    }

    /// Everything waiting for `key`, which is waited for no longer.
    fn take(&mut self, key: u64) -> impl Iterator<Item = Waited> {
        let young = self.young.remove(&key).unwrap_or_default();
        let old = self.old.remove(&key).unwrap_or_default();
        young.into_iter().chain(old)
    }
}

/// Unnamed operations whose file key may still get a name.
#[derive(Default)]
struct LateNames {
    current: Waiting,
    previous: Waiting,
    turned_ms: u64,
}

impl LateNames {
    fn turn(&mut self, ts_ms: u64) {
        let age = ts_ms.saturating_sub(self.turned_ms);
        if age < LATE_TURN_MS {
            return;
        }
        self.previous = std::mem::take(&mut self.current);
        if age >= LATE_TURN_MS.saturating_mul(2) {
            self.previous.clear();
        }
        self.turned_ms = ts_ms;
    }

    fn wait(&mut self, ts_ms: u64, key: u64, process: Arc<str>, bytes: u64) {
        self.turn(ts_ms);
        if self.current.len() >= WAIT_KEY_CAP && !self.current.contains_key(&key) {
            return;
        }
        let waiting = self.current.entry(key).or_default();
        if let Some((_, sum)) = waiting.iter_mut().find(|(p, _)| *p == process) {
            *sum = sum.saturating_add(bytes);
        } else if waiting.len() < WAIT_PROCESS_CAP {
            // processes over the limit are left out of this count (D91)
            waiting.push((process, bytes));
        }
    }

    /// The key no longer stands for the file that was waited for.
    fn forget(&mut self, key: u64) {
        self.current.remove(&key);
        self.previous.remove(&key);
    }

    /// Everything waiting for `key`, which is waited for no longer.
    fn named(&mut self, ts_ms: u64, key: u64) -> impl Iterator<Item = (Arc<str>, u64)> {
        self.turn(ts_ms);
        let current = self.current.remove(&key).unwrap_or_default();
        let previous = self.previous.remove(&key).unwrap_or_default();
        current.into_iter().chain(previous)
    }
}

struct Pending {
    event: IoEvent,
    start_ticks: i64,
}

pub struct Decoder {
    names: NameTable,
    volumes: VolumeMap,
    stats: DecodeStats,
    pending: HashMap<u64, Pending>,
    ticks_per_sec: u64,
    since_sweep: u32,
    /// Timestamp of the first event fed.
    first_ms: Option<u64>,
    /// Events and bytes without a file name, by process name (D89).
    unnamed_by: HashMap<Arc<str>, UnnamedTally>,
    late: LateNames,
    delete_waits: DeleteWaits,
    /// Asked for unnamed events only (D93); without it nothing is counted about threads.
    thread_owner: Option<ThreadOwner>,
    /// Thread id -> (answer of `thread_owner`, when it was asked).
    owners: HashMap<u32, (Option<u32>, u64)>,
    /// Whether `NameCreate` / `NameDelete` can arrive, so unnamed I/O is worth holding for them.
    name_events: bool,
}

impl Decoder {
    /// `ticks_per_sec` is the unit of the event timestamps given to `feed`.
    pub fn new(volumes: VolumeMap, name_cap: usize, ticks_per_sec: u64) -> Self {
        Self {
            names: NameTable::new(name_cap),
            volumes,
            stats: DecodeStats::default(),
            pending: HashMap::new(),
            ticks_per_sec: ticks_per_sec.max(1),
            since_sweep: 0,
            first_ms: None,
            unnamed_by: HashMap::new(),
            late: LateNames::default(),
            delete_waits: DeleteWaits::default(),
            thread_owner: None,
            owners: HashMap::new(),
            name_events: true,
        }
    }

    pub fn set_thread_owner(&mut self, owner: ThreadOwner) {
        self.thread_owner = Some(owner);
        self.owners.clear();
    }

    /// Say whether the session delivers `NameCreate` and `NameDelete` (it does unless told
    /// otherwise). Without them no unnamed I/O is queued to wait for one.
    pub fn set_name_events(&mut self, expected: bool) {
        self.name_events = expected;
    }

    /// `owner(tid)`, remembered for `OWNER_TTL_MS`: the system call is too dear for every event.
    fn owner_of(&mut self, owner: ThreadOwner, tid: u32, ts_ms: u64) -> Option<u32> {
        if let Some((pid, at)) = self.owners.get(&tid) {
            if ts_ms.saturating_sub(*at) < OWNER_TTL_MS {
                return *pid;
            }
        }
        let pid = owner(tid);
        if self.owners.len() >= OWNER_CAP {
            self.owners.clear();
        }
        self.owners.insert(tid, (pid, ts_ms));
        pid
    }

    pub fn stats(&self) -> &DecodeStats {
        &self.stats
    }

    /// The `max` processes with the most unnamed bytes (then events, then name). Processes beyond
    /// `UNNAMED_PROCESS_CAP` distinct names are only in the totals of `DecodeStats`.
    pub fn top_unnamed(&self, max: usize) -> Vec<UnnamedProcess> {
        let mut all: Vec<UnnamedProcess> = self
            .unnamed_by
            .iter()
            .map(|(process, t)| UnnamedProcess {
                process: Arc::clone(process),
                events: t.events,
                bytes: t.bytes,
                kinds: t.kinds,
            })
            .collect();
        all.sort_by(|a, b| {
            (b.bytes, b.events)
                .cmp(&(a.bytes, a.events))
                .then_with(|| a.process.cmp(&b.process))
        });
        all.truncate(max);
        all
    }

    #[allow(clippy::too_many_arguments)] // the fields of one event
    fn count_unnamed(
        &mut self,
        ts_ms: u64,
        process: Arc<str>,
        kind: IoKind,
        file_key: u64,
        bytes: u64,
        flags: Option<u32>,
        (pid, thread): (u32, Option<u32>),
    ) {
        if self.unnamed_by.len() >= UNNAMED_PROCESS_CAP && !self.unnamed_by.contains_key(&process) {
            return;
        }
        let before = file_key != 0 && self.names.key_named_by_object(file_key);
        let deleted = file_key != 0 && self.names.key_deleted(file_key);
        // `Some(None)`: asked, but no answer
        let owner = self
            .thread_owner
            .map(|owner| thread.and_then(|tid| self.owner_of(owner, tid, ts_ms)));
        let t = self.unnamed_by.entry(Arc::clone(&process)).or_default();
        t.events = t.events.saturating_add(1);
        t.bytes = t.bytes.saturating_add(bytes);
        let k = &mut t.kinds;
        for (part, applies) in [
            (&mut k.writes, matches!(kind, IoKind::Write)),
            (&mut k.paging, flags.is_some_and(|f| f & PAGING_FLAGS != 0)),
            (&mut k.no_flags, flags.is_none()),
            (&mut k.no_key, file_key == 0),
            (&mut k.key_named_before, before),
            (&mut k.key_deleted, deleted),
            (
                &mut k.other_thread,
                matches!(owner, Some(Some(p)) if p != pid),
            ),
            (&mut k.unknown_thread, owner == Some(None)),
        ] {
            if applies {
                *part = part.saturating_add(bytes);
            }
        }
        if file_key != 0 && self.name_events {
            let waited = Waited {
                pid,
                process: Arc::clone(&process),
                kind,
                ts_ms,
                bytes,
            };
            for lost in self.delete_waits.wait(file_key, waited) {
                if let Some(t) = self.unnamed_by.get_mut(&lost.process) {
                    t.kinds.key_delete_unwatched =
                        t.kinds.key_delete_unwatched.saturating_add(lost.bytes);
                }
            }
            self.late.wait(ts_ms, file_key, process, bytes);
        }
    }

    /// A name for `file_key` arrived: credit the unnamed operations that were just before it.
    fn count_late_names(&mut self, ts_ms: u64, file_key: u64) {
        for (process, bytes) in self.late.named(ts_ms, file_key) {
            if let Some(t) = self.unnamed_by.get_mut(&process) {
                t.kinds.key_named_after = t.kinds.key_named_after.saturating_add(bytes);
            }
        }
    }

    /// The name of `file_key` was deleted: count the unnamed operations that were waiting and,
    /// when the event carries the name, give them to that file (D122).
    fn count_deleted_names(&mut self, file_key: u64, name: Option<&str>, out: &mut Vec<IoEvent>) {
        for w in self.delete_waits.take(file_key) {
            if let Some(t) = self.unnamed_by.get_mut(&w.process) {
                t.kinds.key_named_by_delete = t.kinds.key_named_by_delete.saturating_add(w.bytes);
            }
            let Some(name) = name else { continue };
            let Some(disk) = self.volumes.disk_for_path(name) else {
                continue;
            };
            self.stats.credited_by_delete = self.stats.credited_by_delete.saturating_add(w.bytes);
            out.push(IoEvent {
                ts_ms: w.ts_ms,
                disk,
                pid: w.pid,
                process: w.process,
                file: Some(Arc::from(self.volumes.friendly_path(name))),
                kind: w.kind,
                bytes: w.bytes,
                latency_us: None,
                volume: self.volumes.volume_for_path(name),
            });
        }
    }

    /// Replace the volume map (a drive plugged in or re-lettered after start). Names, pending
    /// operations and stats are kept; only later events use the new map.
    pub fn set_volumes(&mut self, volumes: VolumeMap) {
        self.volumes = volumes;
    }

    /// Kind and span of every known volume (D70), for the surfaces.
    pub fn volume_notes(&self) -> VolumeNotes {
        self.volumes.notes()
    }

    pub fn name_evictions(&self) -> u64 {
        self.names.evictions()
    }

    /// Call before collecting the names that `seed_names` will get.
    pub fn begin_rundown(&mut self) {
        self.names.begin_rundown();
    }

    /// Add names of already open files (D81); a name the trace itself reported wins. False when
    /// none was added because too many names were deleted since `begin_rundown` to tell which
    /// entries of the list are stale (D98).
    pub fn seed_names(&mut self, names: Vec<(u64, String)>) -> bool {
        self.stats.rundown_lists = self.stats.rundown_lists.saturating_add(1);
        if self.names.rundown_overflowed() {
            return false;
        }
        for (key, name) in names {
            if self.names.seed_key(key, Arc::from(name)) {
                self.stats.rundown_names_added = self.stats.rundown_names_added.saturating_add(1);
                // named from now on: a later deletion says nothing about the earlier I/O
                let _ = self.delete_waits.take(key);
            }
        }
        true
    }

    /// An I/O that reached the physical disk (D100) as an event of the aggregator. The disk, the
    /// size and the service time are the provider's own; the process is whoever issued it; the
    /// file is named through the file key (what the rundown of open files lists, and what the
    /// provider's `FileObject` field holds), else through a file object opened in the trace.
    /// `ticks` is the time of the transfer on the clock of `feed`: a file deleted since then
    /// still gives its name.
    pub fn physical_event(
        &mut self,
        ts_ms: u64,
        ticks: i64,
        e: &DiskIoEvent,
        pid: u32,
        process: Arc<str>,
    ) -> IoEvent {
        // A name of a file on another disk or partition is a stale or reused key, not this
        // transfer's file (D141).
        let here = |p: &Arc<str>| self.volumes.path_may_be_at(p, e.disk, e.offset);
        let path = (e.file_object != 0)
            .then(|| {
                // the field matches the file key (what operations carry and the rundown
                // lists); a file object is tried second
                self.names
                    .deleted_after(e.file_object, ticks)
                    .filter(here)
                    .or_else(|| self.names.name_of_key(e.file_object).filter(here))
                    .or_else(|| self.names.lookup(e.file_object, 0).filter(here))
            })
            .flatten();
        IoEvent {
            ts_ms,
            disk: e.disk,
            pid,
            process,
            file: path
                .as_deref()
                .map(|p| Arc::from(self.volumes.friendly_path(p))),
            kind: e.kind,
            bytes: e.bytes,
            latency_us: e.service_us,
            // a named file knows its volume; any other I/O is placed by where on the disk it went
            volume: path
                .as_deref()
                .and_then(|p| self.volumes.volume_for_path(p))
                .or_else(|| self.volumes.volume_at(e.disk, e.offset)),
        }
    }

    /// Feed one event; finished operations are appended to `out`.
    /// `ticks` is the event timestamp in session clock ticks. `process` is only called for
    /// events that are kept and for those counted as unnamed.
    pub fn feed(
        &mut self,
        ts_ms: u64,
        ticks: i64,
        raw: RawEvent,
        process: impl FnOnce(u32) -> Arc<str>,
        out: &mut Vec<IoEvent>,
    ) {
        // Count every event (also the ones dropped below), so overdue operations are found
        // even while most traffic is unattributable.
        self.since_sweep += 1;
        if self.since_sweep >= SWEEP_EVERY {
            self.since_sweep = 0;
            self.sweep(ts_ms, ticks, out);
        }
        let first = *self.first_ms.get_or_insert(ts_ms);
        match raw {
            RawEvent::NameCreate { file_key, name } => {
                if ts_ms.saturating_sub(first) <= STARTUP_MS {
                    self.stats.startup_names = self.stats.startup_names.saturating_add(1);
                }
                self.names.set_key(file_key, Arc::from(name));
                self.count_late_names(ts_ms, file_key);
                // the key may stand for another file now: its deletion counts nothing earlier
                let _ = self.delete_waits.take(file_key);
            }
            RawEvent::NameDelete { file_key, name } => {
                self.names.delete_key_at(file_key, ticks);
                self.late.forget(file_key);
                self.count_deleted_names(file_key, name.as_deref(), out);
            }
            RawEvent::Create {
                irp,
                file_object,
                name,
            } => {
                self.names.set_object(file_object, Arc::from(name));
                // The Irp of a pending operation serves an open now: that operation's end event
                // was lost, and the open's own end must not give it its bytes.
                if let Some(mut old) = self.pending.remove(&irp) {
                    self.stats.no_latency = self.stats.no_latency.saturating_add(1);
                    old.event.ts_ms = ts_ms;
                    out.push(old.event);
                }
            }
            RawEvent::Io {
                kind,
                pid,
                file_object,
                file_key,
                size,
                flags,
                thread,
                irp,
            } => {
                if size == 0 {
                    self.stats.empty = self.stats.empty.saturating_add(1);
                    return;
                }
                let Some(path) = self.names.lookup(file_object, file_key) else {
                    self.stats.unnamed = self.stats.unnamed.saturating_add(1);
                    self.stats.unnamed_bytes =
                        self.stats.unnamed_bytes.saturating_add(u64::from(size));
                    if self.names.evictions() > 0 {
                        self.stats.unnamed_after_clear =
                            self.stats.unnamed_after_clear.saturating_add(1);
                    }
                    let (process, bytes) = (process(pid), u64::from(size));
                    let issuer = (pid, thread);
                    self.count_unnamed(ts_ms, process, kind, file_key, bytes, flags, issuer);
                    return;
                };
                let resolved = self.volumes.resolve(&path);
                let kind_of_target = resolved.target.kind;
                let Some(disk) = resolved.disk else {
                    self.stats.unmapped = self.stats.unmapped.saturating_add(1);
                    self.stats
                        .not_attributable
                        .add(kind_of_target, u64::from(size));
                    return;
                };
                self.stats.attributed.add(kind_of_target, u64::from(size));
                let file = resolved.friendly().map_or_else(|| path.clone(), Arc::from);
                let event = IoEvent {
                    ts_ms,
                    disk,
                    pid,
                    process: process(pid),
                    file: Some(file),
                    kind,
                    bytes: u64::from(size),
                    latency_us: None,
                    volume: resolved.volume,
                };
                if irp == 0 {
                    out.push(event);
                } else {
                    if self.pending.len() >= PENDING_CAP {
                        self.flush_all(ts_ms, out);
                    }
                    let old = self.pending.insert(
                        irp,
                        Pending {
                            event,
                            start_ticks: ticks,
                        },
                    );
                    // The same Irp started again: the earlier operation lost its end event.
                    if let Some(mut old) = old {
                        self.stats.no_latency = self.stats.no_latency.saturating_add(1);
                        old.event.ts_ms = ts_ms;
                        out.push(old.event);
                    }
                }
            }
            RawEvent::OpEnd { irp, extra, status } => {
                if let Some(p) = self.pending.remove(&irp) {
                    let mut event = p.event;
                    // Stamp with the completion time: the aggregator only accepts events of
                    // seconds it still has (or can open), and a late start second may be gone.
                    event.ts_ms = ts_ms;
                    event.latency_us = self.latency_us(p.start_ticks, ticks);
                    match actual_bytes(event.bytes, extra, status) {
                        Some(bytes) => {
                            event.bytes = bytes;
                            out.push(event);
                        }
                        None => self.stats.failed = self.stats.failed.saturating_add(1),
                    }
                }
            }
        }
    }

    /// Microseconds between two tick values; `None` if the clock went backwards or overflows.
    fn latency_us(&self, start: i64, end: i64) -> Option<u64> {
        let dt = u64::try_from(end.checked_sub(start)?).ok()?;
        crate::diskio::ticks_to_us(dt, self.ticks_per_sec)
    }

    /// Flush operations whose end event is overdue, without a latency.
    fn sweep(&mut self, ts_ms: u64, now_ticks: i64, out: &mut Vec<IoEvent>) {
        let max_age = i64::try_from(self.ticks_per_sec.saturating_mul(PENDING_MAX_AGE_SECS))
            .unwrap_or(i64::MAX);
        let stale: Vec<u64> = self
            .pending
            .iter()
            .filter(|(_, p)| now_ticks.saturating_sub(p.start_ticks) > max_age)
            .map(|(k, _)| *k)
            .collect();
        for k in stale {
            if let Some(mut p) = self.pending.remove(&k) {
                self.stats.no_latency = self.stats.no_latency.saturating_add(1);
                p.event.ts_ms = ts_ms;
                out.push(p.event);
            }
        }
    }

    fn flush_all(&mut self, ts_ms: u64, out: &mut Vec<IoEvent>) {
        for (_, mut p) in self.pending.drain() {
            self.stats.no_latency = self.stats.no_latency.saturating_add(1);
            p.event.ts_ms = ts_ms;
            out.push(p.event);
        }
    }
}

/// Bytes really transferred, from the end event. `None` when the operation failed or moved
/// nothing. Without a status the requested size is kept (the end event may lack the fields).
fn actual_bytes(requested: u64, extra: Option<u64>, status: Option<u32>) -> Option<u64> {
    match status {
        // NTSTATUS: the high bit marks an error (e.g. STATUS_END_OF_FILE 0xC0000011).
        Some(st) if st & 0x8000_0000 != 0 => None,
        Some(_) => match extra {
            Some(0) => None,
            Some(x) if x < requested => Some(x),
            _ => Some(requested),
        },
        None => Some(requested),
    }
}

#[cfg(test)]
mod tests {
    fn payload(ptr: usize, ptrs: &[u64], head: &[u8], tail: &[u32]) -> Vec<u8> {
        let mut out = head.to_vec();
        for p in ptrs {
            out.extend_from_slice(&p.to_le_bytes()[..ptr]);
        }
        for v in tail {
            out.extend_from_slice(&v.to_le_bytes());
        }
        out
    }

    #[test]
    fn read_and_write_are_taken_from_the_payload_at_both_pointer_sizes() {
        for ptr in [8usize, 4] {
            let data = payload(ptr, &[11, 22, 33], &[0; 8], &[44, 4096, 0x43, 0]);
            for (id, want) in [(super::EVENT_READ, "Read"), (super::EVENT_WRITE, "Write")] {
                let got = super::decode_hot(id, 1, ptr, &data, 7).expect("decoded");
                let super::RawEvent::Io {
                    kind,
                    pid,
                    file_object,
                    file_key,
                    size,
                    flags,
                    thread,
                    irp,
                } = got
                else {
                    panic!("not an I/O: {got:?}");
                };
                assert_eq!(format!("{kind:?}"), want);
                assert_eq!((pid, irp, file_object, file_key), (7, 11, 22, 33));
                assert_eq!((thread, size, flags), (Some(44), 4096, Some(0x43)));
            }
        }
    }

    #[test]
    fn the_end_of_an_operation_is_taken_from_the_payload() {
        for ptr in [8usize, 4] {
            let data = payload(ptr, &[11, 512], &[], &[0xC000_0001]);
            for version in [0, 1] {
                let got = super::decode_hot(super::EVENT_OP_END, version, ptr, &data, 7);
                assert!(
                    matches!(
                        got,
                        Some(super::RawEvent::OpEnd {
                            irp: 11,
                            extra: Some(512),
                            status: Some(0xC000_0001),
                        })
                    ),
                    "{ptr} {version}: {got:?}"
                );
            }
        }
    }

    #[test]
    fn what_was_not_checked_is_left_to_the_schema() {
        let data = [0u8; 64];
        let hot = |id, version, ptr, len: usize| {
            super::decode_hot(id, version, ptr, &data[..len], 1).is_some()
        };
        assert!(hot(super::EVENT_READ, 1, 8, 44));
        assert!(!hot(super::EVENT_READ, 1, 8, 43), "short");
        assert!(!hot(super::EVENT_READ, 0, 8, 64), "old version");
        assert!(!hot(super::EVENT_WRITE, 2, 8, 64), "new version");
        assert!(!hot(super::EVENT_OP_END, 1, 8, 19), "short");
        assert!(!hot(super::EVENT_OP_END, 2, 8, 64), "new version");
        assert!(!hot(super::EVENT_READ, 1, 2, 64), "pointer size");
        assert!(!hot(super::EVENT_NAME_CREATE, 0, 8, 64), "another event");
        assert!(!hot(super::EVENT_CREATE, 0, 8, 64), "old version");
        assert!(!hot(super::EVENT_CREATE, 2, 8, 64), "new version");
        assert!(!hot(super::EVENT_CREATE, 1, 8, 33), "no terminator");
    }

    #[test]
    fn a_create_is_taken_from_the_payload_at_both_pointer_sizes() {
        for ptr in [8usize, 4] {
            let mut data = payload(ptr, &[11, 22], &[], &[1, 2, 3, 4]);
            let wide = "C:\\t\u{e9}p\0junk".encode_utf16();
            data.extend(wide.flat_map(u16::to_le_bytes));
            let got = super::decode_hot(super::EVENT_CREATE, 1, ptr, &data, 7);
            assert!(
                matches!(
                    &got,
                    Some(super::RawEvent::Create { irp: 11, file_object: 22, name })
                        if name == "C:\\t\u{e9}p"
                ),
                "{ptr}: {got:?}"
            );
        }
    }

    use super::*;
    use diskwatch_core::{Tally, VolumeKind};

    /// 1 tick = 1 microsecond keeps the arithmetic obvious.
    const HZ: u64 = 1_000_000;

    fn dec() -> Decoder {
        let mut v = VolumeMap::new();
        v.insert("\\Device\\HarddiskVolume3", vec![1]);
        v.insert("C:", vec![1]);
        Decoder::new(v, 100, HZ)
    }

    fn io(kind: IoKind, obj: u64, key: u64, size: u32, irp: u64) -> RawEvent {
        RawEvent::Io {
            kind,
            pid: 42,
            file_object: obj,
            file_key: key,
            size,
            flags: Some(0),
            thread: None,
            irp,
        }
    }

    fn who(_: u32) -> Arc<str> {
        Arc::from("x.exe")
    }

    fn end(irp: u64) -> RawEvent {
        RawEvent::OpEnd {
            irp,
            extra: None,
            status: None,
        }
    }

    fn name(d: &mut Decoder, key: u64, path: &str) {
        let mut out = Vec::new();
        d.feed(
            0,
            0,
            RawEvent::NameCreate {
                file_key: key,
                name: path.into(),
            },
            who,
            &mut out,
        );
        assert!(out.is_empty());
    }

    fn feed(d: &mut Decoder, ticks: i64, raw: RawEvent) -> Vec<IoEvent> {
        let mut out = Vec::new();
        d.feed(ticks as u64 / 1000, ticks, raw, who, &mut out);
        out
    }

    fn disk_event(file_object: u64) -> DiskIoEvent {
        DiskIoEvent {
            disk: 1,
            kind: IoKind::Write,
            bytes: 8192,
            service_us: Some(300),
            has_file: file_object != 0,
            file_object,
            thread: Some(9),
            offset: 500,
        }
    }

    #[test]
    fn a_physical_event_is_named_by_file_key_or_by_an_object_opened_in_the_trace() {
        let mut d = dec();
        let mut out = Vec::new();
        let create = RawEvent::Create {
            irp: 0,
            file_object: 77,
            name: r"\Device\HarddiskVolume3\a.txt".into(),
        };
        d.feed(0, 0, create, who, &mut out);
        let e = d.physical_event(5_000, 0, &disk_event(77), 42, Arc::from("p.exe"));
        assert_eq!(
            (e.ts_ms, e.disk, e.pid, e.bytes, e.kind, e.latency_us),
            (5_000, 1, 42, 8192, IoKind::Write, Some(300))
        );
        assert_eq!(&*e.process, "p.exe");
        assert_eq!(e.file.as_deref(), Some(r"\Device\HarddiskVolume3\a.txt"));
        assert!(e.volume.is_some());
        // an unknown object, and no object at all, give an event without a name; the offset
        // still says which volume it was
        for object in [78, 0] {
            let e = d.physical_event(5_000, 0, &disk_event(object), 42, Arc::from("p.exe"));
            assert_eq!((e.file, e.volume, e.bytes), (None, None, 8192));
        }
        let mut v = VolumeMap::new();
        v.insert(r"DeviceHarddiskVolume3", vec![1]);
        v.insert_letter(r"DeviceHarddiskVolume3", "D:");
        v.insert_spans(r"DeviceHarddiskVolume3", &[(1, 100, 1_000)]);
        let mut placed = Decoder::new(v, 100, HZ);
        let e = placed.physical_event(5_000, 0, &disk_event(0), 42, Arc::from("p.exe"));
        assert_eq!(e.volume.as_deref(), Some("D:"));
        // a name listed by file key (a rundown, a file opened before the trace) is used
        name(&mut d, 5, r"\Device\HarddiskVolume3\b.txt");
        let e = d.physical_event(5_000, 0, &disk_event(5), 42, Arc::from("p.exe"));
        assert_eq!(e.file.as_deref(), Some(r"\Device\HarddiskVolume3\b.txt"));
    }

    /// A file opened during the trace has a name for its file object only, unless Windows also
    /// sends a name for its key. Its reads and writes carry both, and the disk event only the key.
    #[test]
    fn a_physical_event_ignores_the_name_of_a_file_on_another_disk() {
        let mut v = VolumeMap::new();
        for (device, letter, disk) in [("3", "C:", 0), ("4", "D:", 1)] {
            let key = format!(r"\Device\HarddiskVolume{device}");
            v.insert(&key, vec![disk]);
            v.insert_letter(&key, letter);
            v.insert_spans(&key, &[(disk, 100, 1_000)]);
        }
        let mut d = Decoder::new(v, 100, HZ);
        name(&mut d, 5, r"\Device\HarddiskVolume3\stale.cat");
        // the transfer is on disk 1: the offset says D:, the reused key says C:
        let e = d.physical_event(5_000, 0, &disk_event(5), 42, Arc::from("p.exe"));
        assert_eq!((e.disk, e.file, e.volume.as_deref()), (1, None, Some("D:")));
    }

    #[test]
    fn a_physical_event_ignores_the_name_of_a_file_on_another_partition_of_its_disk() {
        let mut v = VolumeMap::new();
        for (device, letter, start) in [("3", "C:", 100), ("4", "D:", 1_000)] {
            let key = format!(r"\Device\HarddiskVolume{device}");
            v.insert(&key, vec![1]);
            v.insert_letter(&key, letter);
            v.insert_spans(&key, &[(1, start, 900)]);
        }
        let mut d = Decoder::new(v, 100, HZ);
        name(&mut d, 5, r"\Device\HarddiskVolume3\stale.cat");
        let mut transfer = disk_event(5);
        transfer.offset = 1_500;
        let e = d.physical_event(5_000, 0, &transfer, 42, Arc::from("p.exe"));
        assert_eq!((e.file, e.volume.as_deref()), (None, Some("D:")));
    }

    #[test]
    fn a_physical_event_is_named_after_the_operations_that_carried_its_key() {
        let mut d = dec();
        let open = |d: &mut Decoder, file_object, file: &str| {
            let name = format!(r"\Device\HarddiskVolume3\{file}");
            feed(
                d,
                0,
                RawEvent::Create {
                    irp: 0,
                    file_object,
                    name,
                },
            );
        };
        let named = |d: &mut Decoder, ticks, key| {
            let e = d.physical_event(5_000, ticks, &disk_event(key), 42, Arc::from("p.exe"));
            e.file.map(|f| f.rsplit('\\').next().unwrap().to_owned())
        };
        open(&mut d, 77, "new.bin");
        assert_eq!(named(&mut d, 0, 500), None, "nothing links the key yet");
        feed(&mut d, 100, io(IoKind::Write, 77, 500, 4096, 0));
        assert_eq!(named(&mut d, 100, 500).as_deref(), Some("new.bin"));
        // the key is reused and no deletion was reported: the latest operation wins
        open(&mut d, 80, "next.bin");
        feed(&mut d, 200, io(IoKind::Write, 80, 500, 4096, 0));
        assert_eq!(named(&mut d, 200, 500).as_deref(), Some("next.bin"));
        // the same over a name listed for the key before
        name(&mut d, 600, r"\Device\HarddiskVolume3\listed.bin");
        feed(&mut d, 300, io(IoKind::Write, 80, 600, 4096, 0));
        assert_eq!(named(&mut d, 300, 600).as_deref(), Some("next.bin"));
        // and a name Windows sends for the key afterwards wins over the operations
        name(&mut d, 600, r"\Device\HarddiskVolume3\renamed.bin");
        assert_eq!(named(&mut d, 400, 600).as_deref(), Some("renamed.bin"));
        // a deleted key keeps the linked name for the transfers made before
        feed(
            &mut d,
            900,
            RawEvent::NameDelete {
                file_key: 500,
                name: None,
            },
        );
        assert_eq!(named(&mut d, 800, 500).as_deref(), Some("next.bin"));
        assert_eq!(named(&mut d, 901, 500), None);
    }

    #[test]
    fn a_disk_transfer_made_before_its_file_was_deleted_keeps_the_name() {
        let mut d = dec();
        let mut out = Vec::new();
        name(&mut d, 5, r"\Device\HarddiskVolume3\temp.bin");
        d.feed(
            0,
            1_000,
            RawEvent::NameDelete {
                file_key: 5,
                name: None,
            },
            who,
            &mut out,
        );
        // the transfer was made at 900 and is named only now
        let e = d.physical_event(5_000, 900, &disk_event(5), 42, Arc::from("p.exe"));
        assert_eq!(e.file.as_deref(), Some(r"\Device\HarddiskVolume3\temp.bin"));
        // one made after the deletion is not that file any more
        let e = d.physical_event(5_000, 1_001, &disk_event(5), 42, Arc::from("p.exe"));
        assert_eq!(e.file, None);
    }

    #[test]
    fn io_is_held_until_its_end_event_and_gets_the_latency() {
        let mut d = dec();
        name(&mut d, 7, "\\Device\\HarddiskVolume3\\a.txt");
        assert!(feed(&mut d, 1_000, io(IoKind::Write, 1, 7, 4096, 0xAA)).is_empty());
        let out = feed(&mut d, 3_500, end(0xAA));
        assert_eq!(out.len(), 1);
        let e = &out[0];
        assert_eq!(e.latency_us, Some(2_500));
        assert_eq!(
            (e.disk, e.bytes, e.kind, e.pid),
            (1, 4096, IoKind::Write, 42)
        );
        assert_eq!(e.file.as_deref(), Some("\\Device\\HarddiskVolume3\\a.txt"));
        assert_eq!(&*e.process, "x.exe");
        // the end event of an unknown or finished Irp does nothing
        assert!(feed(&mut d, 4_000, end(0xAA)).is_empty());
        assert!(feed(&mut d, 4_000, end(0xBB)).is_empty());
    }

    #[test]
    fn latency_uses_the_clock_frequency() {
        let mut v = VolumeMap::new();
        v.insert("C:", vec![0]);
        let mut d = Decoder::new(v, 10, 10_000_000); // 100 ns ticks
        name(&mut d, 1, "C:\\f");
        feed(&mut d, 0, io(IoKind::Read, 0, 1, 10, 5));
        let out = feed(&mut d, 25_000, end(5)); // 2.5 ms
        assert_eq!(out[0].latency_us, Some(2_500));
    }

    #[test]
    fn fast_io_without_irp_is_emitted_at_once_without_latency() {
        let mut d = dec();
        name(&mut d, 7, "C:\\a");
        let out = feed(&mut d, 10, io(IoKind::Read, 0, 7, 8, 0));
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].latency_us, None);
    }

    #[test]
    fn backwards_clock_gives_no_latency_but_keeps_the_bytes() {
        let mut d = dec();
        name(&mut d, 7, "C:\\a");
        feed(&mut d, 5_000, io(IoKind::Read, 0, 7, 8, 1));
        let out = feed(&mut d, 4_000, end(1));
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].latency_us, None);
        assert_eq!(out[0].bytes, 8);
    }

    #[test]
    fn reused_irp_flushes_the_earlier_operation_without_latency() {
        let mut d = dec();
        name(&mut d, 7, "C:\\a");
        feed(&mut d, 0, io(IoKind::Read, 0, 7, 8, 9));
        let out = feed(&mut d, 10, io(IoKind::Write, 0, 7, 16, 9));
        assert_eq!(out.len(), 1);
        assert_eq!((out[0].bytes, out[0].latency_us), (8, None));
        assert_eq!(d.stats().no_latency, 1);
        let out = feed(&mut d, 30, end(9));
        assert_eq!((out[0].bytes, out[0].latency_us), (16, Some(20)));
    }

    /// A lost end event, and the Irp then serves an open: the end of the open (`FILE_OPENED`, or
    /// an error) is not the end of the read.
    #[test]
    fn an_open_on_the_irp_of_a_lost_end_does_not_give_its_result_to_the_read() {
        for (extra, status) in [(1, 0), (0, 0xC000_0034)] {
            let mut d = dec();
            name(&mut d, 7, "C:\\a");
            feed(&mut d, 0, io(IoKind::Read, 0, 7, 65_536, 9));
            let open = RawEvent::Create {
                irp: 9,
                file_object: 3,
                name: "C:\\b".into(),
            };
            let out = feed(&mut d, 10, open);
            assert_eq!(out.len(), 1);
            assert_eq!((out[0].bytes, out[0].latency_us), (65_536, None));
            let end = RawEvent::OpEnd {
                irp: 9,
                extra: Some(extra),
                status: Some(status),
            };
            assert!(feed(&mut d, 20, end).is_empty());
            assert_eq!((d.stats().no_latency, d.stats().failed), (1, 0));
        }
    }

    #[test]
    fn operations_whose_end_never_arrives_are_swept_after_a_few_seconds() {
        let mut d = dec();
        name(&mut d, 7, "C:\\a");
        feed(&mut d, 0, io(IoKind::Read, 0, 7, 8, 1));
        // many unrelated events, far in the future, trigger the sweep
        let late = (PENDING_MAX_AGE_SECS as i64 + 1) * HZ as i64;
        let mut flushed = Vec::new();
        for _ in 0..SWEEP_EVERY {
            flushed.extend(feed(&mut d, late, io(IoKind::Read, 0, 7, 0, 0))); // size 0: ignored
        }
        assert_eq!(flushed.len(), 1);
        assert_eq!((flushed[0].bytes, flushed[0].latency_us), (8, None));
        assert_eq!(d.stats().no_latency, 1);
    }

    #[test]
    fn recent_operations_are_not_swept() {
        let mut d = dec();
        name(&mut d, 7, "C:\\a");
        feed(&mut d, 0, io(IoKind::Read, 0, 7, 8, 1));
        let mut flushed = Vec::new();
        for _ in 0..SWEEP_EVERY {
            flushed.extend(feed(&mut d, HZ as i64, io(IoKind::Read, 0, 7, 0, 0)));
        }
        assert!(flushed.is_empty());
        assert_eq!(feed(&mut d, HZ as i64, end(1)).len(), 1);
    }

    /// Checked before the tests that fill the pending table: a sweep on every event would make
    /// them take hours instead of failing.
    fn swept_periodically(d: &Decoder) {
        assert_eq!(d.since_sweep, 1, "one event fed, no sweep yet");
    }

    #[test]
    fn overdue_operations_are_looked_for_only_every_few_thousand_events() {
        let mut d = dec();
        name(&mut d, 7, "C:\\a");
        feed(&mut d, 0, io(IoKind::Read, 0, 7, 8, 1));
        let late = (PENDING_MAX_AGE_SECS as i64 + 1) * HZ as i64;
        // two events fed so far; all up to the SWEEP_EVERY-th leave the overdue one alone
        for n in 3..SWEEP_EVERY {
            let out = feed(&mut d, late, io(IoKind::Read, 0, 7, 0, 0));
            assert!(out.is_empty(), "event {n}");
        }
        assert_eq!(feed(&mut d, late, io(IoKind::Read, 0, 7, 0, 0)).len(), 1);
    }

    #[test]
    fn pending_table_is_bounded() {
        let mut d = dec();
        name(&mut d, 7, "C:\\a");
        swept_periodically(&d);
        let mut flushed = 0;
        for irp in 1..=(PENDING_CAP as u64 + 10) {
            flushed += feed(&mut d, 0, io(IoKind::Read, 0, 7, 1, irp)).len();
        }
        assert_eq!(flushed, PENDING_CAP);
        assert!(d.pending.len() <= 10);
    }

    #[test]
    fn event_path_uses_the_drive_letter() {
        let mut v = VolumeMap::new();
        v.insert(r"\Device\HarddiskVolume3", vec![1]);
        v.insert_letter(r"\Device\HarddiskVolume3", "C:");
        let mut d = Decoder::new(v, 10, HZ);
        name(&mut d, 1, r"\Device\HarddiskVolume3\dir\g.bin");
        feed(&mut d, 0, io(IoKind::Read, 0, 1, 8, 3));
        let out = feed(&mut d, 5, end(3));
        assert_eq!(out[0].file.as_deref(), Some(r"C:\dir\g.bin"));
        assert_eq!(out[0].disk, 1);
    }

    #[test]
    fn create_by_object_names_the_io() {
        let mut d = dec();
        let mut out = Vec::new();
        d.feed(
            0,
            0,
            RawEvent::Create {
                irp: 0,
                file_object: 5,
                name: "C:\\b.bin".into(),
            },
            who,
            &mut out,
        );
        let out = feed(&mut d, 0, io(IoKind::Read, 5, 99, 10, 0));
        assert_eq!((out[0].disk, out[0].kind), (1, IoKind::Read));
    }

    fn network_tally(events: u64, bytes: u64) -> KindTally {
        KindTally {
            network: Tally { events, bytes },
            ..KindTally::default()
        }
    }

    #[test]
    fn unattributable_events_are_counted_not_dropped_silently() {
        let mut d = dec();
        assert!(feed(&mut d, 0, io(IoKind::Read, 1, 1, 10, 0)).is_empty());
        let mut out = Vec::new();
        d.feed(
            0,
            0,
            RawEvent::Create {
                irp: 0,
                file_object: 2,
                name: "\\\\server\\share\\f".into(),
            },
            who,
            &mut out,
        );
        assert!(feed(&mut d, 0, io(IoKind::Read, 2, 2, 10, 0)).is_empty());
        assert!(feed(&mut d, 0, io(IoKind::Read, 2, 2, 0, 0)).is_empty());
        assert_eq!(
            d.stats(),
            &DecodeStats {
                unnamed: 1,
                unnamed_bytes: 10,
                unnamed_after_clear: 0,
                credited_by_delete: 0,
                startup_names: 0,
                rundown_lists: 0,
                rundown_names_added: 0,
                unmapped: 1,
                empty: 1,
                no_latency: 0,
                failed: 0,
                attributed: KindTally::default(),
                not_attributable: network_tally(1, 10),
            }
        );
    }

    #[test]
    fn process_lookup_only_for_returned_and_unnamed_events() {
        let mut d = dec();
        name(&mut d, 7, "\\\\server\\share\\f");
        let mut out = Vec::new();
        for raw in [io(IoKind::Read, 0, 7, 10, 0), io(IoKind::Read, 1, 1, 0, 0)] {
            d.feed(
                0,
                0,
                raw,
                |_| panic!("process must not be resolved for unmapped or empty events"),
                &mut out,
            );
        }
        assert!(out.is_empty());
        assert!(d.top_unnamed(5).is_empty());
    }

    fn unnamed(d: &mut Decoder, process: &str, size: u32) {
        let mut out = Vec::new();
        d.feed(
            0,
            0,
            io(IoKind::Write, 900, 900, size, 0),
            |_| Arc::from(process),
            &mut out,
        );
        assert!(out.is_empty());
    }

    /// `unnamed` writes with an unnamed key and ordinary flags.
    fn row(process: &str, events: u64, bytes: u64) -> UnnamedProcess {
        UnnamedProcess {
            process: Arc::from(process),
            events,
            bytes,
            kinds: UnnamedKinds {
                writes: bytes,
                ..UnnamedKinds::default()
            },
        }
    }

    fn io_flags(kind: IoKind, obj: u64, key: u64, size: u32, flags: Option<u32>) -> RawEvent {
        RawEvent::Io {
            kind,
            pid: 42,
            file_object: obj,
            file_key: key,
            size,
            flags,
            thread: None,
            irp: 0,
        }
    }

    fn kinds_of(d: &Decoder) -> UnnamedKinds {
        d.top_unnamed(1)[0].kinds
    }

    #[test]
    fn unnamed_bytes_are_split_by_direction_paging_and_file_key() {
        let mut d = dec();
        // sizes are powers of two, so every sum tells which events are in it
        feed(&mut d, 0, io_flags(IoKind::Read, 0, 50, 1, Some(0x02)));
        feed(&mut d, 0, io_flags(IoKind::Write, 0, 50, 2, Some(0x43)));
        feed(&mut d, 0, io_flags(IoKind::Write, 0, 50, 4, Some(0x40)));
        feed(&mut d, 0, io_flags(IoKind::Read, 0, 0, 8, Some(0x01)));
        feed(&mut d, 0, io_flags(IoKind::Read, 0, 50, 16, None));
        assert_eq!(
            kinds_of(&d),
            UnnamedKinds {
                writes: 6,
                paging: 7,
                no_flags: 16,
                no_key: 8,
                ..UnnamedKinds::default()
            }
        );
    }

    #[test]
    fn a_key_that_was_named_through_its_file_object_is_told_apart() {
        let mut d = dec();
        feed(
            &mut d,
            0,
            RawEvent::Create {
                irp: 0,
                file_object: 1,
                name: "C:\\a".into(),
            },
        );
        assert_eq!(feed(&mut d, 0, io(IoKind::Write, 1, 70, 1, 0)).len(), 1);
        // another file object, same key: still unnamed, only counted
        assert!(feed(&mut d, 0, io(IoKind::Write, 2, 70, 2, 0)).is_empty());
        assert!(feed(&mut d, 0, io(IoKind::Write, 2, 71, 4, 0)).is_empty());
        assert_eq!(kinds_of(&d).key_named_before, 2);
    }

    #[test]
    fn a_name_that_arrives_just_after_is_credited_once_and_a_much_later_one_is_not() {
        let mut d = dec();
        let at = |d: &mut Decoder, ms: u64, raw: RawEvent| {
            let mut out = Vec::new();
            d.feed(ms, 0, raw, who, &mut out);
        };
        let late = |key| RawEvent::NameCreate {
            file_key: key,
            name: "C:\\late".into(),
        };
        at(&mut d, 10_000, io(IoKind::Read, 0, 80, 1, 0));
        at(&mut d, 10_000, io(IoKind::Read, 0, 81, 2, 0));
        at(&mut d, 11_500, io(IoKind::Read, 0, 80, 4, 0));
        at(&mut d, 11_600, late(80));
        assert_eq!(kinds_of(&d).key_named_after, 5);
        at(&mut d, 11_700, late(80));
        assert_eq!(kinds_of(&d).key_named_after, 5);
        at(&mut d, 20_000, late(81));
        assert_eq!(kinds_of(&d).key_named_after, 5);
    }

    fn delete_named(key: u64, name: &str) -> RawEvent {
        RawEvent::NameDelete {
            file_key: key,
            name: Some(name.into()),
        }
    }

    #[test]
    fn a_deletion_names_the_unnamed_bytes_that_waited_for_the_key() {
        let mut d = dec();
        assert!(feed(&mut d, 0, io(IoKind::Read, 0, 7, 100, 0)).is_empty());
        assert!(feed(&mut d, 0, io(IoKind::Read, 0, 7, 200, 0)).is_empty());
        assert!(feed(&mut d, 0, io(IoKind::Write, 0, 7, 50, 0)).is_empty());
        let mut out = feed(&mut d, 0, delete_named(7, "C:\\gone\\f.tmp"));
        out.sort_by_key(|e| e.bytes);
        let seen: Vec<_> = out
            .iter()
            .map(|e| (e.file.as_deref(), e.kind, e.bytes, e.pid, e.disk))
            .collect();
        assert_eq!(
            seen,
            vec![
                (Some("C:\\gone\\f.tmp"), IoKind::Write, 50, 42, 1),
                (Some("C:\\gone\\f.tmp"), IoKind::Read, 300, 42, 1),
            ]
        );
        assert_eq!(d.stats().credited_by_delete, 350);
        // measured as before, and nothing is credited twice
        assert_eq!(kinds_of(&d).key_named_by_delete, 350);
        assert!(feed(&mut d, 0, delete_named(7, "C:\\gone\\f.tmp")).is_empty());
    }

    #[test]
    fn a_deletion_without_a_name_or_on_an_unknown_volume_credits_nothing() {
        let mut d = dec();
        assert!(feed(&mut d, 0, io(IoKind::Read, 0, 7, 100, 0)).is_empty());
        assert!(feed(&mut d, 0, io(IoKind::Read, 0, 8, 100, 0)).is_empty());
        let none = RawEvent::NameDelete {
            file_key: 7,
            name: None,
        };
        assert!(feed(&mut d, 0, none).is_empty());
        assert!(feed(&mut d, 0, delete_named(8, "Z:\\elsewhere")).is_empty());
        assert_eq!(d.stats().credited_by_delete, 0);
        assert_eq!(kinds_of(&d).key_named_by_delete, 200);
    }

    #[test]
    fn a_key_named_again_before_its_deletion_credits_nothing_to_the_old_bytes() {
        let mut d = dec();
        assert!(feed(&mut d, 0, io(IoKind::Read, 0, 7, 100, 0)).is_empty());
        name(&mut d, 7, "C:\\next");
        assert!(feed(&mut d, 0, delete_named(7, "C:\\next")).is_empty());
        assert_eq!(d.stats().credited_by_delete, 0);
    }

    #[test]
    fn a_name_delete_takes_the_name_away_and_is_counted() {
        let mut d = dec();
        name(&mut d, 7, "C:\\a");
        assert_eq!(feed(&mut d, 0, io(IoKind::Write, 0, 7, 1, 0)).len(), 1);
        feed(
            &mut d,
            0,
            RawEvent::NameDelete {
                file_key: 7,
                name: None,
            },
        );
        assert!(feed(&mut d, 0, io(IoKind::Write, 0, 7, 2, 0)).is_empty());
        assert!(feed(&mut d, 0, io(IoKind::Write, 0, 8, 4, 0)).is_empty());
        assert_eq!(kinds_of(&d).key_deleted, 2);
        name(&mut d, 7, "C:\\b");
        let out = feed(&mut d, 0, io(IoKind::Write, 0, 7, 8, 0));
        assert_eq!(out[0].file.as_deref(), Some("C:\\b"));
    }

    #[test]
    fn a_name_that_follows_a_deletion_is_not_credited_to_what_came_before_it() {
        let mut d = dec();
        let at = |d: &mut Decoder, ms: u64, raw: RawEvent| {
            d.feed(ms, 0, raw, who, &mut Vec::new());
        };
        // key 90 ends up waiting in the previous turn, key 91 in the current one
        at(&mut d, 10_000, io(IoKind::Read, 0, 90, 1, 0));
        at(&mut d, 11_100, io(IoKind::Read, 0, 91, 2, 0));
        for key in [90, 91] {
            at(
                &mut d,
                11_200,
                RawEvent::NameDelete {
                    file_key: key,
                    name: None,
                },
            );
            let next = RawEvent::NameCreate {
                file_key: key,
                name: "C:\next".into(),
            };
            at(&mut d, 11_300, next);
        }
        assert_eq!(kinds_of(&d).key_named_after, 0);
    }

    #[test]
    fn a_later_name_delete_counts_the_unnamed_bytes_of_its_key_once() {
        let mut d = dec();
        // sizes are powers of two, so every sum tells which events are in it
        let at = |d: &mut Decoder, ms: u64, raw: RawEvent| {
            let mut out = Vec::new();
            d.feed(ms, 0, raw, who, &mut out);
            out.len()
        };
        assert_eq!(at(&mut d, 0, io(IoKind::Read, 0, 60, 1, 0)), 0);
        assert_eq!(at(&mut d, 100, io(IoKind::Write, 0, 60, 2, 0)), 0);
        assert_eq!(at(&mut d, 100, io(IoKind::Read, 0, 61, 4, 0)), 0);
        // no key: nothing to wait for
        assert_eq!(at(&mut d, 100, io(IoKind::Read, 0, 0, 8, 0)), 0);
        at(
            &mut d,
            100,
            RawEvent::NameDelete {
                file_key: 62,
                name: None,
            },
        );
        at(
            &mut d,
            100,
            RawEvent::NameDelete {
                file_key: 0,
                name: None,
            },
        );
        assert_eq!(kinds_of(&d).key_named_by_delete, 0, "other keys");
        // long after: there is no time limit
        at(
            &mut d,
            3_600_000,
            RawEvent::NameDelete {
                file_key: 60,
                name: None,
            },
        );
        assert_eq!(kinds_of(&d).key_named_by_delete, 3);
        at(
            &mut d,
            3_600_001,
            RawEvent::NameDelete {
                file_key: 60,
                name: None,
            },
        );
        assert_eq!(kinds_of(&d).key_named_by_delete, 3, "once");
        // counting names nothing: the key is as unnamed as before
        assert_eq!(at(&mut d, 3_600_002, io(IoKind::Read, 0, 60, 16, 0)), 0);
        assert_eq!(d.stats().unnamed, 5);
        assert_eq!(d.stats().unnamed_bytes, 31);
    }

    #[test]
    fn a_new_name_in_between_keeps_a_later_delete_from_counting() {
        let mut d = dec();
        feed(&mut d, 0, io(IoKind::Read, 0, 63, 1, 0));
        feed(&mut d, 0, io(IoKind::Read, 0, 64, 2, 0));
        feed(&mut d, 0, io(IoKind::Read, 0, 65, 4, 0));
        name(&mut d, 63, "C:\\created");
        d.begin_rundown();
        assert!(d.seed_names(vec![(64, "C:\\seeded".into())]));
        for file_key in [63, 64, 65] {
            feed(
                &mut d,
                0,
                RawEvent::NameDelete {
                    file_key,
                    name: None,
                },
            );
        }
        assert_eq!(kinds_of(&d).key_named_by_delete, 4);
    }

    #[test]
    fn the_keys_waiting_for_a_delete_are_bounded_and_the_oldest_go_first() {
        let mut d = dec();
        let cap = u64::try_from(WAIT_KEY_CAP).unwrap();
        // three halves: the first one is forgotten
        for key in 1..=2 * cap + 1 {
            feed(&mut d, 0, io(IoKind::Read, 0, key, 1, 0));
        }
        assert_eq!(d.delete_waits.old.len(), WAIT_KEY_CAP);
        assert_eq!(d.delete_waits.young.len(), 1);
        assert_eq!(kinds_of(&d).key_delete_unwatched, cap, "the forgotten half");
        for file_key in [1, cap, cap + 1, 2 * cap + 1] {
            feed(
                &mut d,
                0,
                RawEvent::NameDelete {
                    file_key,
                    name: None,
                },
            );
        }
        assert_eq!(kinds_of(&d).key_named_by_delete, 2);
    }

    #[test]
    fn a_key_waiting_in_both_halves_is_counted_for_both() {
        let mut d = dec();
        let cap = u64::try_from(WAIT_KEY_CAP).unwrap();
        for key in 1..=cap {
            feed(&mut d, 0, io(IoKind::Read, 0, key, 1, 0));
        }
        feed(&mut d, 0, io(IoKind::Read, 0, cap + 1, 1, 0));
        feed(&mut d, 0, io(IoKind::Read, 0, 1, 2, 0));
        feed(
            &mut d,
            0,
            RawEvent::NameDelete {
                file_key: 1,
                name: None,
            },
        );
        assert_eq!(kinds_of(&d).key_named_by_delete, 3);
    }

    #[test]
    fn bytes_of_a_process_over_the_limit_of_a_key_are_counted_as_unwatched() {
        let mut d = dec();
        // one process more than a key remembers, each with its own power of two
        for i in 0..=WAIT_PROCESS_CAP {
            let mut out = Vec::new();
            let process = format!("p{i}.exe");
            d.feed(
                0,
                0,
                io(IoKind::Read, 0, 90, 1 << i, 0),
                |_| Arc::from(process.as_str()),
                &mut out,
            );
        }
        feed(
            &mut d,
            0,
            RawEvent::NameDelete {
                file_key: 90,
                name: None,
            },
        );
        let all = d.top_unnamed(WAIT_PROCESS_CAP + 1);
        assert_eq!(all.len(), WAIT_PROCESS_CAP + 1);
        for row in all {
            let watched = *row.process != *format!("p{WAIT_PROCESS_CAP}.exe");
            let expected = if watched {
                (row.bytes, 0)
            } else {
                (0, row.bytes)
            };
            let k = row.kinds;
            assert_eq!(
                (k.key_named_by_delete, k.key_delete_unwatched),
                expected,
                "{}",
                row.process
            );
        }
    }

    #[test]
    fn the_rundown_lists_and_the_names_they_added_are_counted() {
        let mut d = dec();
        name(&mut d, 1, "C:\\a");
        d.begin_rundown();
        let list = vec![(1, "C:\\old".into()), (2, "C:\\b".into()), (3, "c".into())];
        assert!(d.seed_names(list.clone()));
        assert_eq!(
            (d.stats().rundown_lists, d.stats().rundown_names_added),
            (1, 2)
        );
        d.begin_rundown();
        assert!(d.seed_names(list.clone()));
        assert_eq!(
            (d.stats().rundown_lists, d.stats().rundown_names_added),
            (2, 2)
        );
        // a refused list (D98) arrived, and added nothing
        d.begin_rundown();
        for file_key in 100..250 {
            feed(
                &mut d,
                0,
                RawEvent::NameDelete {
                    file_key,
                    name: None,
                },
            );
        }
        assert!(!d.seed_names(list));
        assert_eq!(
            (d.stats().rundown_lists, d.stats().rundown_names_added),
            (3, 2)
        );
    }

    #[test]
    fn the_issuing_thread_of_unnamed_events_is_compared_with_their_process() {
        let by_thread = |thread: Option<u32>, size| RawEvent::Io {
            kind: IoKind::Read,
            pid: 42,
            file_object: 0,
            file_key: 90,
            size,
            flags: Some(0),
            thread,
            irp: 0,
        };
        let mut d = dec();
        // nobody to ask: nothing is claimed about threads
        feed(&mut d, 0, by_thread(Some(1), 64));
        // thread 1 is of the same process, thread 2 of another, thread 3 is gone
        d.set_thread_owner(|t| match t {
            1 => Some(42),
            2 => Some(4),
            _ => None,
        });
        for (thread, size) in [(Some(1), 1), (Some(2), 2), (Some(3), 4), (None, 8)] {
            feed(&mut d, 0, by_thread(thread, size));
        }
        let k = kinds_of(&d);
        assert_eq!((k.other_thread, k.unknown_thread), (2, 12));
    }

    #[test]
    fn the_owner_of_a_thread_is_asked_once_until_it_expires() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static ASKED: AtomicUsize = AtomicUsize::new(0);
        let mut d = dec();
        d.set_thread_owner(|_| {
            ASKED.fetch_add(1, Ordering::Relaxed);
            Some(4)
        });
        let raw = RawEvent::Io {
            kind: IoKind::Read,
            pid: 42,
            file_object: 0,
            file_key: 90,
            size: 1,
            flags: Some(0),
            thread: Some(9),
            irp: 0,
        };
        for (ts, asked) in [(0, 1), (OWNER_TTL_MS - 1, 1), (OWNER_TTL_MS, 2)] {
            d.feed(ts, 0, raw.clone(), who, &mut Vec::new());
            assert_eq!(ASKED.load(Ordering::Relaxed), asked, "at {ts}");
        }
        assert_eq!(kinds_of(&d).other_thread, 3);
    }

    #[test]
    fn without_name_events_nothing_waits_for_a_name() {
        let mut d = dec();
        d.set_name_events(false);
        assert!(feed(&mut d, 0, io(IoKind::Read, 0, 7, 100, 0)).is_empty());
        assert!(d.delete_waits.young.is_empty() && d.late.current.is_empty());
        // still counted
        assert_eq!((d.stats().unnamed, kinds_of(&d).writes), (1, 0));
    }

    #[test]
    fn the_keys_waited_for_are_bounded() {
        let mut late = LateNames::default();
        for key in 0..=WAIT_KEY_CAP as u64 {
            late.wait(0, key, Arc::from("a"), 1);
        }
        assert_eq!(late.current.len(), WAIT_KEY_CAP);
        for p in 0..=WAIT_PROCESS_CAP {
            late.wait(0, 0, Arc::from(format!("p{p}")), 1);
        }
        assert_eq!(late.named(0, 0).count(), WAIT_PROCESS_CAP);
    }

    #[test]
    fn unnamed_traffic_is_counted_by_process_largest_first() {
        let mut d = dec();
        unnamed(&mut d, "small.exe", 1);
        unnamed(&mut d, "big.exe", 100);
        unnamed(&mut d, "many.exe", 5);
        unnamed(&mut d, "many.exe", 5);
        unnamed(&mut d, "one.exe", 10);
        assert_eq!(
            d.top_unnamed(3),
            [
                row("big.exe", 1, 100),
                row("many.exe", 2, 10),
                row("one.exe", 1, 10)
            ]
        );
        assert_eq!(d.stats().unnamed, 5);
    }

    #[test]
    fn the_unnamed_process_names_are_bounded() {
        let mut d = dec();
        for i in 0..UNNAMED_PROCESS_CAP {
            unnamed(&mut d, &format!("p{i}.exe"), 1);
        }
        unnamed(&mut d, "late.exe", 1000);
        unnamed(&mut d, "p0.exe", 50);
        let all = d.top_unnamed(usize::MAX);
        assert_eq!(all.len(), UNNAMED_PROCESS_CAP);
        assert_eq!(all[0], row("p0.exe", 2, 51));
        // the totals still hold what no name was kept for
        assert_eq!(d.stats().unnamed_bytes, UNNAMED_PROCESS_CAP as u64 + 1050);
    }

    #[test]
    fn unnamed_traffic_is_sized_and_split_by_whether_a_table_was_cleared() {
        let mut d = Decoder::new(VolumeMap::new(), 1, HZ);
        feed(&mut d, 0, io(IoKind::Read, 5, 5, 100, 0));
        assert_eq!(
            (d.stats().unnamed_bytes, d.stats().unnamed_after_clear),
            (100, 0)
        );
        name(&mut d, 1, "a");
        name(&mut d, 2, "b");
        name(&mut d, 3, "c"); // both halves are full: the oldest name is dropped
        feed(&mut d, 0, io(IoKind::Write, 5, 5, 20, 0));
        let s = d.stats();
        assert_eq!(
            (s.unnamed, s.unnamed_bytes, s.unnamed_after_clear),
            (2, 120, 1)
        );
    }

    #[test]
    fn only_names_of_the_first_seconds_count_as_startup_names() {
        let mut d = dec();
        let mut out = Vec::new();
        for (ts, key) in [(1_000, 1), (1_000 + STARTUP_MS, 2), (1_001 + STARTUP_MS, 3)] {
            d.feed(
                ts,
                0,
                RawEvent::NameCreate {
                    file_key: key,
                    name: r"C:\a".into(),
                },
                who,
                &mut out,
            );
        }
        assert_eq!(d.stats().startup_names, 2);
    }

    #[test]
    fn name_table_evictions_are_reported() {
        let mut d = Decoder::new(VolumeMap::new(), 1, HZ);
        assert_eq!(d.name_evictions(), 0);
        for k in 0..4 {
            name(&mut d, k, "x");
        }
        assert_eq!(d.name_evictions(), 2);
    }

    #[test]
    fn emitted_events_carry_the_completion_time() {
        let mut d = dec();
        name(&mut d, 7, "C:\\a");
        let mut out = Vec::new();
        d.feed(
            1_000,
            1_000_000,
            io(IoKind::Read, 0, 7, 8, 1),
            who,
            &mut out,
        );
        d.feed(4_000, 4_000_000, end(1), who, &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].ts_ms, 4_000, "must not keep the start second");
        assert_eq!(out[0].latency_us, Some(3_000_000));
    }

    #[test]
    fn failed_or_empty_operations_are_not_counted_and_partial_ones_use_the_real_size() {
        let end_with = |extra: Option<u64>, status: Option<u32>| RawEvent::OpEnd {
            irp: 1,
            extra,
            status,
        };
        let mut d = dec();
        name(&mut d, 7, "C:\\a");
        // error status (end of file): nothing transferred
        feed(&mut d, 0, io(IoKind::Read, 0, 7, 1_048_576, 1));
        assert!(feed(&mut d, 10, end_with(Some(0), Some(0xC000_0011))).is_empty());
        // success but zero bytes
        feed(&mut d, 0, io(IoKind::Read, 0, 7, 100, 1));
        assert!(feed(&mut d, 10, end_with(Some(0), Some(0))).is_empty());
        // error status with a non-zero byte count (e.g. a failed write that reports partial data)
        feed(&mut d, 0, io(IoKind::Write, 0, 7, 100, 1));
        assert!(feed(&mut d, 10, end_with(Some(40), Some(0xC000_0022))).is_empty());
        assert_eq!(d.stats().failed, 3);
        // partial transfer
        feed(&mut d, 0, io(IoKind::Read, 0, 7, 100, 1));
        assert_eq!(feed(&mut d, 10, end_with(Some(40), Some(0)))[0].bytes, 40);
        // extra larger than requested keeps the requested size
        feed(&mut d, 0, io(IoKind::Read, 0, 7, 100, 1));
        assert_eq!(feed(&mut d, 10, end_with(Some(500), Some(0)))[0].bytes, 100);
        // no status: requested size
        feed(&mut d, 0, io(IoKind::Read, 0, 7, 100, 1));
        assert_eq!(feed(&mut d, 10, end_with(Some(7), None))[0].bytes, 100);
        // STATUS_PENDING-like success codes are not errors
        feed(&mut d, 0, io(IoKind::Read, 0, 7, 100, 1));
        assert_eq!(
            feed(&mut d, 10, end_with(Some(100), Some(0x103)))[0].bytes,
            100
        );
    }

    #[test]
    fn sweep_boundary_is_exclusive_and_swept_operations_do_not_come_back() {
        let hz = HZ as i64;
        let age = PENDING_MAX_AGE_SECS as i64;
        for (now, swept) in [(age * hz, false), (age * hz + 1, true)] {
            let mut d = dec();
            name(&mut d, 7, "C:\\a");
            feed(&mut d, 0, io(IoKind::Read, 0, 7, 8, 1));
            let mut out = Vec::new();
            for _ in 0..SWEEP_EVERY {
                d.feed(
                    now as u64 / 1000,
                    now,
                    io(IoKind::Read, 0, 7, 0, 0),
                    who,
                    &mut out,
                );
            }
            assert_eq!(!out.is_empty(), swept, "now = {now}");
            if swept {
                assert!(d.pending.is_empty());
                assert_eq!(
                    out[0].ts_ms,
                    now as u64 / 1000,
                    "stamped with the sweep time"
                );
                // a late end event for the swept operation must not count it twice
                assert!(feed(&mut d, now + 10, end(1)).is_empty());
            }
        }
    }

    #[test]
    fn cap_overflow_flushes_with_stats_and_no_latency() {
        let mut d = dec();
        name(&mut d, 7, "C:\\a");
        swept_periodically(&d);
        let mut out = Vec::new();
        for irp in 1..=(PENDING_CAP as u64 + 1) {
            d.feed(5, 0, io(IoKind::Read, 0, 7, 1, irp), who, &mut out);
        }
        assert_eq!(out.len(), PENDING_CAP);
        assert!(out.iter().all(|e| e.latency_us.is_none() && e.ts_ms == 5));
        assert_eq!(d.stats().no_latency, PENDING_CAP as u64);
    }

    #[test]
    fn huge_tick_distance_does_not_overflow_and_zero_frequency_does_not_panic() {
        let mut d = dec();
        name(&mut d, 7, "C:\\a");
        feed(&mut d, 0, io(IoKind::Read, 0, 7, 8, 1));
        let out = feed(&mut d, i64::MAX, end(1));
        assert_eq!(out[0].latency_us, Some(i64::MAX as u64)); // 1 tick = 1 us here
                                                              // a zero frequency is treated as 1 tick per second instead of dividing by zero
        let mut v = VolumeMap::new();
        v.insert("C:", vec![0]);
        let mut z = Decoder::new(v, 10, 0);
        name(&mut z, 1, "C:\\f");
        feed(&mut z, 0, io(IoKind::Read, 0, 1, 8, 2));
        assert_eq!(feed(&mut z, 2, end(2))[0].latency_us, Some(2_000_000));
    }

    #[test]
    fn latency_truncates_to_whole_microseconds() {
        let mut v = VolumeMap::new();
        v.insert("C:", vec![0]);
        let mut d = Decoder::new(v, 10, 3_000_000); // 3 ticks per microsecond
        name(&mut d, 1, "C:\\f");
        feed(&mut d, 0, io(IoKind::Read, 0, 1, 8, 1));
        assert_eq!(feed(&mut d, 5, end(1))[0].latency_us, Some(1)); // 5/3 us
    }

    #[test]
    fn set_volumes_maps_new_device_and_keeps_old_stats() {
        let mut d = dec();
        let mut out = Vec::new();
        let new_dev = r"\Device\HarddiskVolume9\usb.bin";
        name(&mut d, 9, new_dev);
        d.feed(1, 1, io(IoKind::Read, 0, 9, 4096, 0), who, &mut out);
        assert!(out.is_empty());
        assert_eq!(d.stats().unmapped, 1);
        let before = d.stats().clone();

        let mut v = VolumeMap::new();
        v.insert(r"\Device\HarddiskVolume9", vec![7]);
        v.insert_letter(r"\Device\HarddiskVolume9", "E:");
        d.set_volumes(v);
        assert_eq!(*d.stats(), before, "swap must not touch earlier stats");

        d.feed(2, 2, io(IoKind::Read, 0, 9, 4096, 0), who, &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].disk, 7);
        assert_eq!(out[0].file.as_deref(), Some(r"E:\usb.bin"));
        assert_eq!(d.stats().unmapped, 1, "no new unmapped after the swap");
    }

    #[test]
    fn events_carry_the_volume_of_their_path() {
        let mut v = VolumeMap::new();
        v.insert("C:", vec![0]);
        v.insert(r"\Device\HarddiskVolume3", vec![0]);
        v.insert_letter(r"\Device\HarddiskVolume3", "c:");
        v.insert(r"\Device\HarddiskVolume8", vec![1]);
        let mut d = Decoder::new(v, 100, HZ);
        name(&mut d, 1, r"\Device\HarddiskVolume3\a.txt");
        name(&mut d, 2, r"c:\b.txt");
        name(&mut d, 3, r"\Device\HarddiskVolume8\c.txt");
        name(&mut d, 4, r"\srv\share\d.txt");
        name(&mut d, 5, r"\Device\HarddiskVolume99\e.txt");
        let vol = |d: &mut Decoder, key: u64| {
            feed(d, 10, io(IoKind::Read, 0, key, 8, 0))
                .first()
                .map(|e| e.volume.as_deref().map(str::to_string))
        };
        assert_eq!(vol(&mut d, 1), Some(Some("C:".to_string())));
        assert_eq!(vol(&mut d, 2), Some(Some("C:".to_string())));
        assert_eq!(
            vol(&mut d, 3),
            Some(Some(r"\device\harddiskvolume8".to_string()))
        );
        // UNC and unmapped devices produce no event at all (counted as unmapped)
        assert_eq!(vol(&mut d, 4), None);
        assert_eq!(vol(&mut d, 5), None);
        assert_eq!(d.stats().unmapped, 2);
    }

    #[test]
    fn volume_survives_the_pending_irp_path() {
        let mut d = dec();
        name(&mut d, 7, r"\Device\HarddiskVolume3\a.txt");
        assert!(feed(&mut d, 1_000, io(IoKind::Write, 1, 7, 10, 0xAA)).is_empty());
        let out = feed(&mut d, 2_000, end(0xAA));
        // `dec()` has no letter for the device, so the device key is the volume
        assert_eq!(out[0].volume.as_deref(), Some(r"\device\harddiskvolume3"));
    }

    /// C: local (disk 0), E: removable (disk 2), D: local spanning disks 1 and 3; Z: a mapped
    /// network drive and R: a RAM disk, neither with a disk behind it.
    fn kinds_decoder() -> Decoder {
        let mut v = VolumeMap::new();
        v.insert_with_kind("C:", vec![0], VolumeKind::Local);
        v.insert_with_kind("E:", vec![2], VolumeKind::Removable);
        v.insert_with_kind("D:", vec![1, 3], VolumeKind::Local);
        v.mark_unattributed("Z:", VolumeKind::Network);
        v.mark_unattributed("R:", VolumeKind::Virtual);
        Decoder::new(v, 100, HZ)
    }

    #[test]
    fn every_target_is_counted_under_its_kind_and_only_mapped_ones_reach_a_disk() {
        let mut d = kinds_decoder();
        let targets = [
            (1, r"C:\a", 10),
            (2, r"E:\b", 20),
            (3, r"D:\c", 5),
            (4, r"Z:\share\d", 7),
            (5, r"R:\e", 3),
            (6, r"\\srv\share\f", 100),
            (7, r"\Device\Mup\srv\share\g", 200),
            (8, r"\Device\VhdHardDisk{1}\h", 1),
            (9, r"\Device\HarddiskVolume99\i", 50),
            (10, r"\\?\UNC\srv\share\j", u32::MAX),
        ];
        let mut disks = Vec::new();
        for (key, path, size) in targets {
            name(&mut d, key, path);
            for e in feed(&mut d, 1, io(IoKind::Read, 0, key, size, 0)) {
                disks.push(e.disk);
            }
        }
        // only C:, E: and D: (first extent) produce events; nothing is attributed to a disk
        // for network, virtual or unknown targets
        assert_eq!(disks, vec![0, 2, 1]);
        let s = d.stats();
        let tally = |events, bytes| Tally { events, bytes };
        assert_eq!(s.attributed.get(VolumeKind::Local), tally(2, 15));
        assert_eq!(s.attributed.get(VolumeKind::Removable), tally(1, 20));
        assert_eq!(s.attributed.total(), tally(3, 35));
        assert_eq!(
            s.not_attributable.get(VolumeKind::Network),
            tally(4, 7 + 100 + 200 + u64::from(u32::MAX))
        );
        assert_eq!(s.not_attributable.get(VolumeKind::Virtual), tally(2, 4));
        assert_eq!(s.not_attributable.get(VolumeKind::Unknown), tally(1, 50));
        assert_eq!(s.not_attributable.get(VolumeKind::Local), Tally::default());
        // `unmapped` is exactly the size of the not-attributable bucket
        assert_eq!(s.unmapped, 7);
        assert_eq!(s.not_attributable.total().events, s.unmapped);
    }

    #[test]
    fn zero_size_and_unnamed_events_are_not_counted_under_any_kind() {
        let mut d = kinds_decoder();
        name(&mut d, 1, r"Z:\f");
        assert!(feed(&mut d, 1, io(IoKind::Read, 0, 1, 0, 0)).is_empty()); // empty
        assert!(feed(&mut d, 1, io(IoKind::Read, 0, 99, 8, 0)).is_empty()); // unnamed
        let s = d.stats();
        assert_eq!((s.empty, s.unnamed, s.unmapped), (1, 1, 0));
        assert_eq!(s.attributed, KindTally::default());
        assert_eq!(s.not_attributable, KindTally::default());
    }

    #[test]
    fn a_new_volume_map_changes_the_kind_of_later_events_only() {
        let mut d = kinds_decoder();
        name(&mut d, 1, r"Z:\f");
        feed(&mut d, 1, io(IoKind::Write, 0, 1, 9, 0));
        let mut v = VolumeMap::new();
        v.insert_with_kind("Z:", vec![4], VolumeKind::Removable);
        d.set_volumes(v);
        let out = feed(&mut d, 2, io(IoKind::Write, 0, 1, 6, 0));
        assert_eq!(out[0].disk, 4);
        let s = d.stats();
        assert_eq!(s.not_attributable.get(VolumeKind::Network).bytes, 9);
        assert_eq!(s.attributed.get(VolumeKind::Removable).bytes, 6);
    }

    #[test]
    fn volume_notes_come_from_the_current_map() {
        let mut d = kinds_decoder();
        let n = d.volume_notes();
        assert_eq!(n["D:"].spans, 2);
        assert_eq!(n["E:"].kind, VolumeKind::Removable);
        assert_eq!(n["Z:"].kind, VolumeKind::Network);
        d.set_volumes(VolumeMap::new());
        assert!(d.volume_notes().is_empty());
    }
}
