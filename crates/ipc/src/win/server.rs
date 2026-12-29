//! The named-pipe server: one accept thread, one thread per connection, at most `MAX_CONNS`
//! connections at a time. The pipe allows one instance more than that: the spare one is always
//! listening, and a client that lands on it while all slots are taken gets a "too many
//! connections" error line.

use super::io::{
    connect, new_event, raw, set_event, wait_event, write_all, IoEnd, LineReader, ReadErr,
};
use super::sec::PipeSecurity;
use crate::limit::ProcessNumbers;
use crate::proto::{error_line, respond_numbered};
use crate::{BridgeLimits, BridgeProvider, ServerConfig};
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{FromRawHandle, OwnedHandle};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use windows::core::PCWSTR;
use windows::Win32::Storage::FileSystem::{
    FILE_FLAGS_AND_ATTRIBUTES, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED,
    PIPE_ACCESS_DUPLEX,
};
use windows::Win32::System::Pipes::{
    CreateNamedPipeW, DisconnectNamedPipe, NAMED_PIPE_MODE, PIPE_REJECT_REMOTE_CLIENTS,
};

/// Most simultaneous connections served.
pub(crate) const MAX_CONNS: usize = 4;
/// The error line a surplus client gets; the client tells "busy" from "no app" by it.
pub(crate) const TOO_MANY: &str = "too many connections";
/// `nMaxInstances` of the pipe: the connections plus the one listening instance that turns
/// surplus clients away with an error line (no thread, no buffer).
pub(crate) const MAX_INSTANCES: usize = MAX_CONNS + 1;
/// Pipe buffer size in each direction.
pub(crate) const BUFFER_BYTES: u32 = 64 * 1024;
/// A request line is at most this long.
const MAX_REQUEST_BYTES: usize = 64 * 1024;

/// Byte-mode pipe that refuses network clients. Byte type, byte read mode and blocking mode
/// (`PIPE_TYPE_BYTE`, `PIPE_READMODE_BYTE`, `PIPE_WAIT`) are all zero, so only the refusal has
/// a bit to set.
pub(crate) const PIPE_MODE: NAMED_PIPE_MODE = NAMED_PIPE_MODE(PIPE_REJECT_REMOTE_CLIENTS.0);

/// The mode `create_instance` passes to `CreateNamedPipeW`; tests record it through
/// `LAST_MODE`.
fn pipe_mode() -> NAMED_PIPE_MODE {
    #[cfg(test)]
    LAST_MODE.store(PIPE_MODE.0, Ordering::SeqCst);
    PIPE_MODE
}

/// The most recent mode handed to the OS (test builds only).
#[cfg(test)]
pub(crate) static LAST_MODE: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

pub(crate) fn wide(name: &str) -> io::Result<Vec<u16>> {
    if name.contains('\0') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "pipe name contains NUL",
        ));
    }
    Ok(std::ffi::OsStr::new(name)
        .encode_wide()
        .chain(Some(0))
        .collect())
}

/// One pipe instance. `first` claims the name: it fails when anybody already owns it.
pub(crate) fn create_instance(
    name: &[u16],
    first: bool,
    sec: &PipeSecurity,
) -> io::Result<OwnedHandle> {
    let mut open = FILE_FLAGS_AND_ATTRIBUTES(PIPE_ACCESS_DUPLEX.0 | FILE_FLAG_OVERLAPPED.0);
    if first {
        open = FILE_FLAGS_AND_ATTRIBUTES(open.0 | FILE_FLAG_FIRST_PIPE_INSTANCE.0);
    }
    let attrs = sec.attributes();
    // SAFETY: `name` is NUL-terminated and outlives the call; `attrs` and the descriptor it
    // points to (owned by `sec`) outlive the call.
    let h = unsafe {
        CreateNamedPipeW(
            PCWSTR(name.as_ptr()),
            open,
            pipe_mode(),
            u32::try_from(MAX_INSTANCES).unwrap_or(5),
            BUFFER_BYTES,
            BUFFER_BYTES,
            0,
            Some(&attrs),
        )
    };
    // `is_invalid` covers both `INVALID_HANDLE_VALUE` and null.
    if h.is_invalid() {
        let e = io::Error::last_os_error();
        return Err(if first {
            io::Error::new(
                e.kind(),
                format!("cannot create the bridge pipe (is another process using that name?): {e}"),
            )
        } else {
            e
        });
    }
    // SAFETY: `h` is a fresh pipe handle that nothing else owns.
    Ok(unsafe { OwnedHandle::from_raw_handle(h.0) })
}

struct Shared {
    stop: OwnedHandle,
    conns: AtomicUsize,
    provider: Arc<dyn BridgeProvider>,
    limits: Arc<Mutex<BridgeLimits>>,
    /// The stand-ins for hidden process names, the same for every connection.
    numbers: Mutex<ProcessNumbers>,
    cfg: ServerConfig,
    name: Vec<u16>,
    sec: PipeSecurity,
    /// Instances whose client left, reset and waiting to listen again. Keeping them (instead of
    /// closing and re-creating) means the pipe name is never without an instance while the
    /// server runs, so nobody can slip in and squat it.
    spare: Mutex<Vec<OwnedHandle>>,
}

/// Counts one live connection; dropping it (also while unwinding) releases the slot.
struct ConnSlot(Arc<Shared>);

impl Drop for ConnSlot {
    fn drop(&mut self) {
        self.0.conns.fetch_sub(1, Ordering::SeqCst);
    }
}

pub(crate) struct ServerInner {
    shared: Arc<Shared>,
    accept: Option<JoinHandle<()>>,
}

impl ServerInner {
    pub(crate) fn start(
        name: &str,
        provider: Arc<dyn BridgeProvider>,
        limits: Arc<Mutex<BridgeLimits>>,
        cfg: ServerConfig,
    ) -> io::Result<Self> {
        let name = wide(name)?;
        let sec = PipeSecurity::for_current_user()?;
        // Created here, not on the thread, so a name clash is reported to the caller.
        let first = create_instance(&name, true, &sec)?;
        let shared = Arc::new(Shared {
            stop: new_event()?,
            conns: AtomicUsize::new(0),
            provider,
            limits,
            numbers: Mutex::default(),
            cfg,
            name,
            sec,
            spare: Mutex::new(Vec::new()),
        });
        let sh = shared.clone();
        let accept = std::thread::Builder::new()
            .name("diskwatch-bridge-accept".into())
            .spawn(move || accept_loop(&sh, first))?;
        Ok(Self {
            shared,
            accept: Some(accept),
        })
    }

    pub(crate) fn connections(&self) -> usize {
        self.shared.conns.load(Ordering::SeqCst)
    }
}

impl Drop for ServerInner {
    fn drop(&mut self) {
        set_event(&self.shared.stop);
        if let Some(t) = self.accept.take() {
            // The accept thread joins the connection threads; every wait in them watches `stop`.
            let _ = t.join();
        }
    }
}

/// How long one wait for a client lasts. With connection threads around it ends now and then
/// to reap the finished ones; with none there is nothing to do until a client or `stop`.
fn accept_wait(no_handlers: bool) -> Duration {
    if no_handlers {
        Duration::from_secs(3600)
    } else {
        Duration::from_secs(1)
    }
}

fn accept_loop(sh: &Arc<Shared>, first: OwnedHandle) {
    let mut listener = Some(first);
    let mut handlers: Vec<JoinHandle<()>> = Vec::new();
    while !wait_event(&sh.stop, Duration::ZERO) {
        let (done, running): (Vec<_>, Vec<_>) = handlers.drain(..).partition(|h| h.is_finished());
        handlers = running;
        for h in done {
            let _ = h.join();
        }
        let pipe = match listener.take() {
            Some(p) => p,
            None => match take_spare(sh) {
                Some(p) => p,
                None => {
                    // Everything is in use (or creating failed): look again shortly.
                    wait_event(&sh.stop, Duration::from_millis(50));
                    continue;
                }
            },
        };
        // Only this thread adds handlers, so none can appear during the wait.
        let deadline = Instant::now() + accept_wait(handlers.is_empty());
        match connect(&pipe, &sh.stop, deadline) {
            Ok(IoEnd::Done(_)) => {
                if sh.conns.load(Ordering::SeqCst) >= MAX_CONNS {
                    // Every slot is taken: say so and close, then listen again.
                    refuse(sh, pipe);
                    listener = take_spare(sh);
                    continue;
                }
                sh.conns.fetch_add(1, Ordering::SeqCst);
                let slot = ConnSlot(sh.clone());
                // The next listening instance exists BEFORE this one is handed over.
                listener = take_spare(sh);
                let sh2 = sh.clone();
                if let Ok(h) = std::thread::Builder::new()
                    .name("diskwatch-bridge-conn".into())
                    .spawn(move || {
                        if let End::Reuse = serve(&sh2, &pipe) {
                            reuse(&sh2, pipe);
                        }
                        drop(slot);
                    })
                {
                    handlers.push(h);
                }
            }
            Ok(IoEnd::Timeout) => listener = Some(pipe),
            Ok(IoEnd::Stopped) => break,
            Ok(IoEnd::Eof) | Err(_) => {
                // The client came and went before we saw it: reset the same instance.
                // SAFETY: valid pipe handle owned here.
                let reset = unsafe { DisconnectNamedPipe(raw(&pipe)) }.is_ok();
                if reset {
                    listener = Some(pipe);
                }
                wait_event(&sh.stop, Duration::from_millis(20));
            }
        }
    }
    for h in handlers {
        let _ = h.join();
    }
}

/// Tell a surplus client why it is turned away.
fn refuse(sh: &Shared, pipe: OwnedHandle) {
    let deadline = Instant::now() + Duration::from_secs(1);
    let _ = write_all(&pipe, &error_line(TOO_MANY), Some(&sh.stop), deadline);
    // Closed (not reset) so the client can still read the line.
    drop(pipe);
}

/// The next instance to listen on: a recycled one, else a new one (`None` when it cannot be
/// created, e.g. all `MAX_INSTANCES` exist).
fn take_spare(sh: &Shared) -> Option<OwnedHandle> {
    if let Some(p) = sh.spare.lock().ok().and_then(|mut v| v.pop()) {
        return Some(p);
    }
    create_instance(&sh.name, false, &sh.sec).ok()
}

/// A connection ended: reset its instance and keep it for the next client.
fn reuse(sh: &Shared, pipe: OwnedHandle) {
    if wait_event(&sh.stop, Duration::ZERO) {
        return;
    }
    // SAFETY: valid pipe handle owned here, no I/O in flight.
    if unsafe { DisconnectNamedPipe(raw(&pipe)) }.is_ok() {
        if let Ok(mut v) = sh.spare.lock() {
            v.push(pipe);
        }
    }
}

/// How a connection ended.
enum End {
    /// The client left or went quiet; the instance can serve the next client.
    Reuse,
    /// We closed on purpose after sending a last message: the instance must be closed (not
    /// reset) so the client can still read it.
    Close,
}

fn serve(sh: &Shared, pipe: &OwnedHandle) -> End {
    let mut reader = LineReader::new();
    loop {
        match reader.read_line(pipe, MAX_REQUEST_BYTES, sh.cfg.idle_timeout, Some(&sh.stop)) {
            Ok(line) => {
                let resp = respond_numbered(&line, &*sh.provider, &sh.limits, &sh.numbers);
                let deadline = Instant::now() + sh.cfg.write_timeout;
                if write_all(pipe, &resp, Some(&sh.stop), deadline).is_err() {
                    return End::Reuse;
                }
            }
            Err(ReadErr::TooLong) => {
                // The stream cannot be resynchronised: say why, then close.
                let deadline = Instant::now() + sh.cfg.write_timeout;
                let _ = write_all(pipe, &error_line("line too long"), Some(&sh.stop), deadline);
                return End::Close;
            }
            Err(_) => return End::Reuse,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::wait_until;
    use crate::win::client::open_pipe;
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Foundation::{FILETIME, HANDLE};
    use windows::Win32::System::Threading::GetThreadTimes;

    struct Empty;

    impl BridgeProvider for Empty {
        fn report(&self, _: u64) -> diskwatch_core::report::Report {
            Default::default()
        }
        fn alerts(&self) -> Vec<diskwatch_core::watch::Alert> {
            Vec::new()
        }
        fn status(&self) -> String {
            String::new()
        }
    }

    fn server(test: &str) -> (String, ServerInner) {
        let name = format!(r"\\.\pipe\diskwatch-test-{test}-{}", std::process::id());
        let server = ServerInner::start(
            &name,
            Arc::new(Empty),
            Arc::new(Mutex::new(BridgeLimits::default())),
            ServerConfig::default(),
        )
        .expect("start server");
        (name, server)
    }

    #[test]
    fn the_stop_event_is_seen_and_cuts_a_nap_short() {
        let (_, server) = server("napping");
        let stop = &server.shared.stop;
        assert!(!wait_event(stop, Duration::ZERO));
        let t = Instant::now();
        assert!(!wait_event(stop, Duration::from_millis(300)));
        // Windows may wake a timer tick early.
        assert!(
            t.elapsed() >= Duration::from_millis(200),
            "{:?}",
            t.elapsed()
        );
        set_event(stop);
        assert!(wait_event(stop, Duration::ZERO));
        let t = Instant::now();
        assert!(wait_event(stop, Duration::from_secs(60)));
        assert!(t.elapsed() < Duration::from_secs(30), "{:?}", t.elapsed());
    }

    #[test]
    fn the_accept_wait_is_short_only_while_there_are_threads_to_reap() {
        assert_eq!(accept_wait(false), Duration::from_secs(1));
        assert!(accept_wait(true) >= Duration::from_secs(60));
    }

    #[test]
    fn the_instance_of_a_client_that_left_is_kept_for_the_next_one() {
        let (name, server) = server("recycle");
        let client = open_pipe(&name).expect("open pipe");
        wait_until("connected", || server.connections() == 1);
        assert_eq!(server.shared.spare.lock().unwrap().len(), 0);
        drop(client);
        wait_until("gone", || server.connections() == 0);
        assert_eq!(server.shared.spare.lock().unwrap().len(), 1);
    }

    /// CPU time (kernel and user) the thread has used.
    fn cpu_time(thread: &JoinHandle<()>) -> Duration {
        let mut t = [FILETIME::default(); 4];
        let [created, exited, kernel, user] = &mut t;
        // SAFETY: the handle lives as long as `thread`; the four out slots are valid.
        unsafe {
            GetThreadTimes(
                HANDLE(thread.as_raw_handle()),
                created,
                exited,
                kernel,
                user,
            )
        }
        .unwrap();
        let ticks = |f: &FILETIME| u64::from(f.dwHighDateTime) << 32 | u64::from(f.dwLowDateTime);
        Duration::from_nanos((ticks(kernel) + ticks(user)) * 100)
    }

    #[test]
    fn a_server_nobody_talks_to_sleeps_instead_of_spinning() {
        let (_, server) = server("idlecpu");
        let accept = server.accept.as_ref().unwrap();
        let before = cpu_time(accept);
        // The window over which the use is measured, not a wait for something to happen.
        std::thread::sleep(Duration::from_secs(3));
        let used = cpu_time(accept) - before;
        assert!(used < Duration::from_millis(500), "{used:?}");
    }
}
