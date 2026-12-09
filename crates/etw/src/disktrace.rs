//! The long-lived kernel system logger session that delivers the `DiskIo` events (D111), and for
//! the disk level the `Thread` and `Process` events that say who issued them.
//!
//! It is a second trace session next to the Kernel-File one, named like it (D105), so the clean-up
//! of dead owners and `stop_own_sessions` cover it without knowing about it. Windows runs at most
//! eight system loggers at once; a start that finds them all taken is told apart from other errors.
//! The name rundown (D81) uses a system logger of its own, under another name, for half a second.

use crate::diskio::{DISK_IO_GUID, EVENT_TRACE_FLAG_DISK_IO};
use crate::lifetimes::{
    EVENT_TRACE_FLAG_PROCESS, EVENT_TRACE_FLAG_THREAD, PROCESS_GUID, THREAD_GUID,
};
use crate::rundown::{start_failure, Failure};
use crate::sessions::release_session_name;
use ferrisetw::provider::kernel_providers::KernelProvider;
use ferrisetw::provider::Provider;
use ferrisetw::schema_locator::SchemaLocator;
use ferrisetw::trace::{KernelTrace, TraceError, TraceProperties, TraceTrait};
use ferrisetw::{EventRecord, GUID};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

/// Ends a running trace; the error is ETW's, as text.
pub(crate) type EndTrace = Box<dyn FnOnce() -> Result<(), String> + Send + Sync>;
/// Stops a session by name (`stop_trace_by_name`; a fake in tests).
pub(crate) type StopFn = Box<dyn Fn(&str) + Send + Sync>;

/// ETW buffer size in KB: a disk event is under 100 bytes, so one holds hundreds of them.
const BUFFER_KIB: u32 = 64;
/// Buffers kept allocated from the start (0.5 MB of non-paged pool).
const MIN_BUFFERS: u32 = 8;
/// Upper bound under load (4 MB).
const MAX_BUFFERS: u32 = 64;

fn properties() -> TraceProperties {
    TraceProperties {
        buffer_size: BUFFER_KIB,
        min_buffer: MIN_BUFFERS,
        max_buffer: MAX_BUFFERS,
        ..TraceProperties::default()
    }
}

/// A running disk trace. Dropping it stops the session and forgets its name.
pub(crate) struct DiskTrace {
    name: String,
    end: Option<EndTrace>,
    stop_fn: StopFn,
    /// Set by the processing thread when no event can arrive any more.
    ended: Arc<AtomicBool>,
}

impl DiskTrace {
    /// Run `begin` for the session `name` (taken with `next_session_name`). When it fails the
    /// session is stopped by name all the same (ferrisetw leaves it running when only opening it
    /// for reading failed) and the name is released.
    pub(crate) fn start(
        name: String,
        stop_fn: StopFn,
        begin: impl FnOnce(&str, Arc<AtomicBool>) -> Result<EndTrace, TraceError>,
    ) -> Result<Self, Failure> {
        let ended = Arc::new(AtomicBool::new(false));
        match begin(&name, Arc::clone(&ended)) {
            Ok(end) => Ok(Self {
                name,
                end: Some(end),
                stop_fn,
                ended,
            }),
            Err(e) => {
                stop_fn(&name);
                release_session_name(&name);
                Err(start_failure(&e))
            }
        }
    }

    pub(crate) fn name(&self) -> &str {
        &self.name
    }

    /// Whether the trace stopped delivering on its own. Costs one atomic read.
    pub(crate) fn ended(&self) -> bool {
        self.ended.load(Ordering::SeqCst)
    }
}

impl Drop for DiskTrace {
    fn drop(&mut self) {
        if let Some(end) = self.end.take() {
            let _ = end();
        }
        // By name too: the stop by handle is skipped when closing the consumer failed.
        (self.stop_fn)(&self.name);
        release_session_name(&self.name);
    }
}

/// The event classes the session asks for, each with its enable flag. `attribute` (the disk
/// level) adds the thread and process events that say who issued a transfer; the reconciliation
/// alone only needs the transfers.
pub(crate) fn sources(attribute: bool) -> &'static [(&'static str, u32)] {
    const ALL: [(&str, u32); 3] = [
        (DISK_IO_GUID, EVENT_TRACE_FLAG_DISK_IO),
        (THREAD_GUID, EVENT_TRACE_FLAG_THREAD),
        (PROCESS_GUID, EVENT_TRACE_FLAG_PROCESS),
    ];
    if attribute {
        &ALL
    } else {
        &ALL[..1]
    }
}

/// Start the real system logger session `name` and process it on a thread of its own, handing
/// every record of `sources(attribute)` to `on_record`. `ended` is set when that thread is done:
/// ETW returns from it once the session is stopped, by anyone.
pub(crate) fn begin_kernel(
    name: &str,
    ended: Arc<AtomicBool>,
    attribute: bool,
    on_record: impl Fn(&EventRecord, &SchemaLocator) + Send + Sync + 'static,
) -> Result<EndTrace, TraceError> {
    let on_record = Arc::new(on_record);
    let mut builder = KernelTrace::new()
        .named(name.to_string())
        .set_trace_properties(properties());
    // ferrisetw hands a record to the provider whose GUID it carries: one for each class.
    for (guid, flag) in sources(attribute) {
        let kernel = KernelProvider::new(GUID::from(*guid), *flag);
        let on_record = Arc::clone(&on_record);
        let provider = Provider::kernel(&kernel)
            .add_callback(move |rec: &EventRecord, loc: &SchemaLocator| on_record(rec, loc))
            .build();
        builder = builder.enable(provider);
    }
    let (trace, handle) = builder.start()?;
    std::thread::spawn(move || {
        let _ = KernelTrace::process_from_handle(handle);
        ended.store(true, Ordering::SeqCst);
    });
    Ok(Box::new(move || trace.stop().map_err(|e| format!("{e:?}"))))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sessions::{is_owned_session, next_session_name};
    use ferrisetw::native::EvntraceNativeError;
    use std::sync::Mutex;

    type Log = Arc<Mutex<Vec<String>>>;

    fn stop_into(log: &Log) -> StopFn {
        let log = Arc::clone(log);
        Box::new(move |n| log.lock().unwrap().push(format!("stop {n}")))
    }

    #[test]
    fn dropping_a_disk_trace_ends_it_stops_its_name_and_releases_it() {
        let log = Log::default();
        let name = next_session_name();
        let ended = Arc::clone(&log);
        let Ok(trace) = DiskTrace::start(name.clone(), stop_into(&log), move |n, _| {
            let n = n.to_string();
            Ok(Box::new(move || {
                ended.lock().unwrap().push(format!("end {n}"));
                Err("refused".to_string())
            }))
        }) else {
            panic!("not started");
        };
        assert_eq!(trace.name(), name);
        assert!(is_owned_session(&name), "the clean-up leaves it alone");
        assert!(log.lock().unwrap().is_empty());
        drop(trace);
        assert_eq!(
            *log.lock().unwrap(),
            [format!("end {name}"), format!("stop {name}")]
        );
        assert!(!is_owned_session(&name));
    }

    #[test]
    fn a_failed_start_stops_the_name_releases_it_and_says_why() {
        for (code, busy) in [(1450, true), (5, false)] {
            let log = Log::default();
            let name = next_session_name();
            let got = DiskTrace::start(name.clone(), stop_into(&log), |_, _| {
                Err(TraceError::EtwNativeError(EvntraceNativeError::IoError(
                    std::io::Error::from_raw_os_error(code),
                )))
            });
            match got {
                Err(Failure::NoFreeLogger) => assert!(busy),
                Err(Failure::Error(_)) => assert!(!busy),
                Ok(_) => panic!("started"),
            }
            assert_eq!(*log.lock().unwrap(), [format!("stop {name}")]);
            assert!(!is_owned_session(&name));
        }
    }

    #[test]
    fn threads_and_processes_are_traced_only_to_attribute_transfers() {
        let flags = |on| sources(on).iter().fold(0, |all, (_, flag)| all | flag);
        assert_eq!(flags(false), 0x100, "disk transfers alone");
        assert_eq!(flags(true), 0x103, "plus process 0x1 and thread 0x2");
        assert_eq!(
            sources(true).iter().map(|(g, _)| *g).collect::<Vec<_>>(),
            [DISK_IO_GUID, THREAD_GUID, PROCESS_GUID]
        );
    }

    #[test]
    fn the_buffers_are_bounded_and_the_session_stays_real_time() {
        let (p, d) = (properties(), TraceProperties::default());
        assert_eq!((p.buffer_size, p.min_buffer, p.max_buffer), (64, 8, 64));
        assert_eq!(p.log_file_mode.bits(), d.log_file_mode.bits());
        assert_eq!(p.flush_timer, d.flush_timer);
    }
}
