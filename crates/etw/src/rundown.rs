//! Names of the files that were already open, taken from a short-lived system logger session
//! (D81). The Kernel-File rundown of D15 delivers next to nothing; the classic `FileIo` name
//! events, replayed when a session with `EVENT_TRACE_FLAG_DISK_FILE_IO` stops, list the file
//! control blocks that Kernel-File reports as `FileKey`.

use crate::session::Error;
use crate::sessions::{next_session_name, release_session_name};
use ferrisetw::parser::{Parser, Pointer};
use ferrisetw::provider::kernel_providers::KernelProvider;
use ferrisetw::provider::Provider;
use ferrisetw::schema_locator::SchemaLocator;
use ferrisetw::trace::{stop_trace_by_name, KernelTrace, TraceTrait};
use ferrisetw::{EventRecord, GUID};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::channel;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const FILE_IO_GUID: &str = "90cbdc39-4a3e-11d1-84f4-0000f80464e3";
const EVENT_TRACE_FLAG_DISK_FILE_IO: u32 = 0x0000_0200;
/// `FileIo_Name` event types: name, file create, rundown.
const OPCODES: [u8; 3] = [0, 32, 36];
/// Most names kept.
const MAX_NAMES: usize = 200_000;
/// Longest wait for the stopped session to deliver its buffers.
const DRAIN: Duration = Duration::from_secs(20);

/// How long the session runs before it is stopped (and replays the names).
pub const RUN: Duration = Duration::from_millis(500);

static ENABLED: AtomicBool = AtomicBool::new(true);

/// Process-wide switch (`--no-name-rundown`): on by default (D81). Read when a collector starts.
pub fn set_enabled(on: bool) {
    ENABLED.store(on, Ordering::SeqCst);
}

pub fn enabled() -> bool {
    ENABLED.load(Ordering::SeqCst)
}

/// Where the system rundown of one collector stands.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SystemRundown {
    /// Switched off, or these counters are not from a local trace.
    #[default]
    Off,
    Running,
    /// Names delivered.
    Done(u64),
    /// The system logger session could not be started or stopped (see the error log).
    Failed,
}

impl std::fmt::Display for SystemRundown {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SystemRundown::Off => f.write_str("off"),
            SystemRundown::Running => f.write_str("running"),
            SystemRundown::Done(n) => write!(f, "{n} names"),
            SystemRundown::Failed => f.write_str("failed"),
        }
    }
}

/// Start a system logger session, stop it after `run`, and return `(file key, NT path)` of
/// every name event it delivered. The session is stopped on every path.
pub fn collect_file_names(run: Duration) -> Result<Vec<(u64, String)>, Error> {
    if !crate::elevation::is_elevated() {
        return Err(Error::NotElevated);
    }
    let name = next_session_name();
    let found: Arc<Mutex<HashMap<u64, String>>> = Arc::default();
    let sink = Arc::clone(&found);
    let kernel = KernelProvider::new(GUID::from(FILE_IO_GUID), EVENT_TRACE_FLAG_DISK_FILE_IO);
    let provider = Provider::kernel(&kernel)
        .add_callback(move |rec: &EventRecord, loc: &SchemaLocator| on_name(&sink, rec, loc))
        .build();
    let started = KernelTrace::new()
        .named(name.clone())
        .enable(provider)
        .start();
    let (trace, handle) = match started {
        Ok(s) => s,
        Err(e) => {
            release_session_name(&name);
            return Err(Error::Trace(format!("{e:?}")));
        }
    };
    let (done_tx, done) = channel();
    std::thread::spawn(move || {
        let _ = KernelTrace::process_from_handle(handle);
        let _ = done_tx.send(());
    });
    std::thread::sleep(run);
    // Stop the session BEFORE closing the consumer: the rundown is written while it stops, and
    // processing ends once those buffers are delivered.
    let stopped = stop_trace_by_name(&name);
    let _ = done.recv_timeout(DRAIN);
    drop(trace);
    release_session_name(&name);
    stopped.map_err(|e| Error::Trace(format!("{e:?}")))?;
    let mut map = found.lock().unwrap_or_else(|e| e.into_inner());
    Ok(std::mem::take(&mut *map).into_iter().collect())
}

fn on_name(sink: &Mutex<HashMap<u64, String>>, rec: &EventRecord, loc: &SchemaLocator) {
    if !OPCODES.contains(&rec.opcode()) {
        return;
    }
    let Ok(schema) = loc.event_schema(rec) else {
        return;
    };
    let p = Parser::create(rec, &schema);
    let (Ok(key), Ok(name)) = (
        p.try_parse::<Pointer>("FileObject"),
        p.try_parse::<String>("FileName"),
    ) else {
        return;
    };
    if let Ok(mut m) = sink.lock() {
        if m.len() < MAX_NAMES {
            m.insert(*key as u64, name);
        }
    }
}
