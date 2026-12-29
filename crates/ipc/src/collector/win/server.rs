//! The pipe of the elevated collector: one pinned client, one instance, one thread.

use super::super::machine::{ms, Feed, Machine, Step};
use super::super::proto::{
    ExitReason, LaunchArgs, CONNECT_DEADLINE, FROZEN_GAP, MAX_REQUEST_BYTES, WRITE_DEADLINE,
};
use super::peer::{random_bytes, same_path, session_of, units, Process};
use super::StopSignal;
use crate::win::io::{connect, raw, write_all, IoEnd, LineReader, ReadErr};
use crate::win::sec::{collector_sddl, current_user_sid_string, PipeSecurity};
use crate::win::server::{wide, BUFFER_BYTES, PIPE_MODE};
use std::io;
use std::os::windows::io::{FromRawHandle, OwnedHandle};
use std::path::PathBuf;
use std::time::{Duration, Instant};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_PIPE_BUSY};
use windows::Win32::Storage::FileSystem::{
    FILE_FLAGS_AND_ATTRIBUTES, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED,
    PIPE_ACCESS_DUPLEX,
};
use windows::Win32::System::Pipes::{CreateNamedPipeW, GetNamedPipeClientProcessId};

/// The longest one wait for the client to connect runs before the stop signal, the client
/// process and the deadline are looked at again.
const SLICE: Duration = Duration::from_millis(200);
/// The same for one wait for a request. Longer than the client's one-second poll, so a polling
/// client causes no extra wakeups, and shorter than `FROZEN_GAP`, so a normal wait is never
/// taken for a frozen process. The stop event and a broken pipe end the wait at once; the other
/// checks, the hello deadline included, can be this late.
const CONVERSE_SLICE: Duration = Duration::from_millis(1500);
const _: () = assert!(
    CONVERSE_SLICE.as_millis() > 1000 && CONVERSE_SLICE.as_millis() < FROZEN_GAP.as_millis()
);
/// `SECURITY_MANDATORY_MEDIUM_RID`.
const MEDIUM_RID: u32 = 0x2000;

/// Whom the collector serves and how its pipe is secured.
#[derive(Debug, Clone)]
pub struct ServerPolicy {
    /// Owner of the pipe in SDDL form: `BA` (Administrators) in the product; the client verifies
    /// it. Tests, which are not elevated, use their own SID.
    pub owner: String,
    /// The only user whose process is served (also the pipe's DACL).
    pub user_sid: String,
    /// The Windows session the client must be in.
    pub session: u32,
    /// The executables the client may run.
    pub client_images: Vec<PathBuf>,
}

impl ServerPolicy {
    /// The product policy: this process's own user and session, an Administrators owned pipe, and
    /// the two diskwatch programs in this executable's folder.
    pub fn strict() -> io::Result<Self> {
        let exe = std::env::current_exe()?;
        let dir = exe
            .parent()
            .ok_or_else(|| io::Error::other("the program has no folder"))?;
        Self::for_this_user(
            "BA",
            ["diskwatch.exe", "diskwatch-gui.exe"]
                .iter()
                .map(|n| dir.join(n))
                .collect(),
        )
    }

    /// This process's user and session, with the pipe owner and the client executables given.
    pub fn for_this_user(owner: &str, client_images: Vec<PathBuf>) -> io::Result<Self> {
        Ok(Self {
            owner: owner.to_string(),
            user_sid: current_user_sid_string()?,
            session: session_of(std::process::id())
                .ok_or_else(|| io::Error::other("no session id"))?,
            client_images,
        })
    }
}

/// What was found out about the process that is to be served. A field that could not be read is
/// `None`, which never passes.
#[derive(Debug, Clone, Default)]
pub struct ClientFacts {
    pub exited: bool,
    pub start: Option<u64>,
    pub user_sid: Option<String>,
    pub session: Option<u32>,
    pub integrity: Option<u32>,
    pub app_container: Option<bool>,
    pub image: Option<Vec<u16>>,
}

impl ClientFacts {
    fn of(p: &Process, pid: u32) -> Self {
        Self {
            exited: p.exited(),
            start: p.creation_time(),
            user_sid: p.user_sid(),
            session: session_of(pid),
            integrity: p.integrity(),
            app_container: p.app_container(),
            image: p.image_path(),
        }
    }
}

/// All of these must hold, or the client is not served. `start` is the creation time the client
/// was announced with: a reused pid has another one.
pub fn check_client(f: &ClientFacts, policy: &ServerPolicy, start: u64) -> Result<(), ExitReason> {
    const NO: ExitReason = ExitReason::ClientRejected;
    if f.exited {
        return Err(ExitReason::ClientGone);
    }
    if f.start != Some(start) {
        return Err(NO);
    }
    // An unreadable token is what another account looks like.
    if f.user_sid.as_deref() != Some(policy.user_sid.as_str()) {
        return Err(ExitReason::DifferentAccount);
    }
    let image_ok = f.image.as_ref().is_some_and(|image| {
        policy
            .client_images
            .iter()
            .any(|allowed| same_path(image, &units(allowed)))
    });
    if f.session != Some(policy.session)
        || f.integrity.is_none_or(|rid| rid < MEDIUM_RID)
        || f.app_container != Some(false)
        || !image_ok
    {
        return Err(NO);
    }
    Ok(())
}

/// States worth telling the person who looks at the helper's console. No names, no paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerStatus {
    Waiting,
    Connected,
}

impl ServerStatus {
    pub fn text(self) -> &'static str {
        match self {
            Self::Waiting => "waiting for the client",
            Self::Connected => "client connected",
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct ServerTiming {
    /// How long the client has to connect (absolute).
    pub connect: Duration,
    /// How long the client has to take one response (the write deadline).
    pub write: Duration,
}

impl Default for ServerTiming {
    fn default() -> Self {
        Self {
            connect: CONNECT_DEADLINE,
            write: WRITE_DEADLINE,
        }
    }
}

/// The one instance of the collector pipe. The first-instance flag makes it fail when anybody
/// already owns the name.
pub(crate) fn create_pipe(name: &[u16], sec: &PipeSecurity) -> Result<OwnedHandle, ExitReason> {
    let open = FILE_FLAGS_AND_ATTRIBUTES(
        PIPE_ACCESS_DUPLEX.0 | FILE_FLAG_OVERLAPPED.0 | FILE_FLAG_FIRST_PIPE_INSTANCE.0,
    );
    let attrs = sec.attributes();
    // SAFETY: `name` is NUL-terminated and outlives the call; `attrs` and the descriptor it
    // points to (owned by `sec`) outlive the call.
    let h = unsafe {
        CreateNamedPipeW(
            PCWSTR(name.as_ptr()),
            open,
            PIPE_MODE,
            1,
            BUFFER_BYTES,
            BUFFER_BYTES,
            0,
            Some(&attrs),
        )
    };
    if h.is_invalid() {
        let code = io::Error::last_os_error().raw_os_error();
        let taken = [ERROR_ACCESS_DENIED.0, ERROR_PIPE_BUSY.0]
            .iter()
            .any(|c| code == i32::try_from(*c).ok());
        return Err(if taken {
            ExitReason::NameTaken
        } else {
            ExitReason::Setup
        });
    }
    // SAFETY: `h` is a fresh pipe handle that nothing else owns.
    Ok(unsafe { OwnedHandle::from_raw_handle(h.0) })
}

/// Wait for the pinned client and check that it really is the one that connected.
fn accept(
    pipe: &OwnedHandle,
    client: &Process,
    client_pid: u32,
    stop: &StopSignal,
    within: Duration,
) -> Result<(), ExitReason> {
    let start = Instant::now();
    loop {
        let left = within.saturating_sub(start.elapsed());
        if stop.is_set() {
            return Err(ExitReason::Stopped);
        }
        if client.exited() {
            return Err(ExitReason::ClientGone);
        }
        if left.is_zero() {
            return Err(ExitReason::NoClient);
        }
        match connect(pipe, stop.handle(), Instant::now() + left.min(SLICE)) {
            Ok(IoEnd::Done(_)) => break,
            Ok(IoEnd::Timeout) => {}
            Ok(IoEnd::Stopped) => return Err(ExitReason::Stopped),
            // Came and went: the one client this collector has is gone.
            Ok(IoEnd::Eof) => return Err(ExitReason::ClientGone),
            Err(_) => return Err(ExitReason::Setup),
        }
    }
    let mut pid = 0u32;
    // SAFETY: valid connected pipe handle and out slot.
    let known = unsafe { GetNamedPipeClientProcessId(raw(pipe), &mut pid) }.is_ok();
    if !known || pid != client_pid || client.exited() {
        return Err(ExitReason::ClientRejected);
    }
    Ok(())
}

/// Serve the client named by `args` until something ends it, and say what did. `feed` is started
/// only after the client passed every check and said hello, and is dropped before the last answer
/// is sent and before this returns. There is never a second client.
pub fn serve<F: Feed>(
    args: &LaunchArgs,
    policy: &ServerPolicy,
    timing: ServerTiming,
    feed: F,
    build: &str,
    stop: &StopSignal,
    status: &dyn Fn(ServerStatus),
) -> ExitReason {
    match prepare(args, policy, timing, stop, status) {
        Ok((pipe, client)) => converse(&pipe, &client, feed, build, timing, stop),
        Err(reason) => reason,
    }
}

fn prepare(
    args: &LaunchArgs,
    policy: &ServerPolicy,
    timing: ServerTiming,
    stop: &StopSignal,
    status: &dyn Fn(ServerStatus),
) -> Result<(OwnedHandle, Process), ExitReason> {
    // The client is pinned and checked before the pipe exists.
    let client = Process::open(args.client_pid).map_err(|_| ExitReason::ClientRejected)?;
    check_client(
        &ClientFacts::of(&client, args.client_pid),
        policy,
        args.client_start,
    )?;
    let sec = collector_sddl(&policy.owner, &policy.user_sid)
        .and_then(|s| PipeSecurity::from_sddl(&s))
        .map_err(|_| ExitReason::Setup)?;
    let name = wide(&args.pipe_name()).map_err(|_| ExitReason::Setup)?;
    let pipe = create_pipe(&name, &sec)?;
    status(ServerStatus::Waiting);
    accept(&pipe, &client, args.client_pid, stop, timing.connect)?;
    status(ServerStatus::Connected);
    Ok((pipe, client))
}

fn converse<F: Feed>(
    pipe: &OwnedHandle,
    client: &Process,
    feed: F,
    build: &str,
    timing: ServerTiming,
    stop: &StopSignal,
) -> ExitReason {
    let start = Instant::now();
    let now = || ms(start.elapsed());
    let Ok(random) = random_bytes::<8>() else {
        return ExitReason::Setup;
    };
    let mut machine =
        Machine::connected(feed, u64::from_le_bytes(random), build.to_string(), now());
    let mut reader = LineReader::new();
    loop {
        if stop.is_set() {
            return machine.end(ExitReason::Stopped);
        }
        if client.exited() {
            return machine.end(ExitReason::ClientGone);
        }
        if let Some(reason) = machine.tick(now()) {
            return reason;
        }
        // A partial line stays in the reader between the slices.
        let read = reader.read_line(pipe, MAX_REQUEST_BYTES, CONVERSE_SLICE, Some(stop.handle()));
        let step: Step = match read {
            Ok(line) => {
                machine.on_line_unless(&line, now(), diskwatch_core::clock::now_ms(), &|| {
                    if stop.is_set() {
                        Some(ExitReason::Stopped)
                    } else {
                        client.exited().then_some(ExitReason::ClientGone)
                    }
                })
            }
            Err(ReadErr::Timeout) => continue,
            Err(ReadErr::TooLong) => machine.violation(),
            Err(ReadErr::Stopped) => return machine.end(ExitReason::Stopped),
            Err(ReadErr::Eof | ReadErr::Io(_)) => return machine.end(ExitReason::ClientGone),
        };
        if let Some(reply) = &step.reply {
            let deadline = Instant::now() + timing.write;
            if let Err(e) = write_all(pipe, reply, Some(stop.handle()), deadline) {
                let reason = match e.kind() {
                    io::ErrorKind::TimedOut => ExitReason::WriteStalled,
                    io::ErrorKind::Interrupted => ExitReason::Stopped,
                    _ => ExitReason::ClientGone,
                };
                return machine.end(step.end.unwrap_or(reason));
            }
        }
        if let Some(reason) = step.end {
            return reason;
        }
    }
}
