//! The unprivileged end: start the helper, verify the pipe, poll.

use super::super::proto::{
    bye_line, hello_line, poll_line, Bucket, Fault, LaunchArgs, CLIENT_BURST, CLIENT_PER_SEC,
};
use super::super::wire::{parse_hello, parse_poll, PollData};
use super::launch::{Helper, Launcher};
use super::peer::{owner_sid, same_path, Process};
use super::StopSignal;
use crate::win::client::open_pipe;
use crate::win::io::{raw, write_all, LineReader, ReadErr};
use crate::MAX_LINE_BYTES;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::OwnedHandle;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use windows::Win32::System::Pipes::GetNamedPipeServerProcessId;

/// What the pipe and the process serving it must look like before a byte is sent.
#[derive(Debug, Clone)]
pub struct ClientPolicy {
    /// Accepted owner SIDs of the pipe. In the product Administrators and SYSTEM: a program of
    /// the user without elevation cannot give a pipe either of them.
    pub owners: Vec<String>,
    /// The executable the serving process must run.
    pub server_image: PathBuf,
}

impl ClientPolicy {
    /// The product policy for a helper started from `dir`.
    pub fn strict(dir: &Path) -> Self {
        Self {
            owners: vec!["S-1-5-32-544".to_string(), "S-1-5-18".to_string()],
            server_image: dir.join("diskwatch.exe"),
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct ClientTiming {
    /// How long the pipe may take to appear after the helper started.
    pub connect: Duration,
    /// Deadline of one exchange.
    pub io: Duration,
    /// Pause between polls when nothing is waiting.
    pub poll: Duration,
}

impl Default for ClientTiming {
    fn default() -> Self {
        Self {
            connect: Duration::from_secs(30),
            io: Duration::from_secs(10),
            poll: Duration::from_secs(1),
        }
    }
}

#[derive(Debug)]
pub enum ClientEvent {
    /// The helper was verified and answered: tracing runs.
    Connected,
    Data(PollData),
}

/// How the conversation stopped.
enum Stop {
    /// The caller asked.
    Asked,
    Failed(Fault),
}

impl From<Fault> for Stop {
    fn from(f: Fault) -> Self {
        Stop::Failed(f)
    }
}

/// The pipe owner and the serving process must be exactly what was expected.
fn verify(pipe: &OwnedHandle, policy: &ClientPolicy, helper_pid: u32) -> bool {
    let owner_ok = owner_sid(pipe).is_some_and(|o| policy.owners.contains(&o));
    let mut pid = 0u32;
    // SAFETY: valid pipe handle and out slot.
    let known = unsafe { GetNamedPipeServerProcessId(raw(pipe), &mut pid) }.is_ok();
    if !owner_ok || !known || pid != helper_pid {
        return false;
    }
    let expected: Vec<u16> = policy.server_image.as_os_str().encode_wide().collect();
    Process::open(pid)
        .ok()
        .and_then(|p| p.image_path())
        .is_some_and(|image| same_path(&image, &expected))
}

struct Link<'a> {
    pipe: OwnedHandle,
    reader: LineReader,
    timing: ClientTiming,
    stop: &'a StopSignal,
}

impl Link<'_> {
    fn exchange(&mut self, request: &str, stop: Option<&StopSignal>) -> Result<Vec<u8>, Stop> {
        let mut line = request.as_bytes().to_vec();
        line.push(b'\n');
        let deadline = Instant::now() + self.timing.io;
        let handle = stop.map(StopSignal::handle);
        // A refusal may already be waiting although the write failed: read either way.
        let _ = write_all(&self.pipe, &line, handle, deadline);
        match self
            .reader
            .read_line(&self.pipe, MAX_LINE_BYTES, self.timing.io, handle)
        {
            Ok(answer) => Ok(answer),
            Err(ReadErr::Stopped) => Err(Stop::Asked),
            Err(_) if stop.is_some_and(StopSignal::is_set) => Err(Stop::Asked),
            Err(ReadErr::TooLong) => Err(Fault::BadData.into()),
            Err(ReadErr::Timeout) => Err(Fault::TimedOut.into()),
            Err(ReadErr::Eof | ReadErr::Io(_)) => Err(Fault::Gone.into()),
        }
    }

    fn converse(&mut self, history_secs: u64, on: &mut dyn FnMut(ClientEvent)) -> Result<(), Stop> {
        let stop = self.stop;
        let start = Instant::now();
        let now = || u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
        let mut bucket = Bucket::new(CLIENT_BURST, CLIENT_PER_SEC, now());
        bucket.take(now());
        let session = parse_hello(&self.exchange(&hello_line(), Some(stop))?)?;
        on(ClientEvent::Connected);
        let mut seq = 0u64;
        loop {
            while !bucket.take(now()) {
                if stop.wait(Duration::from_millis(bucket.wait_ms(now()).max(1))) {
                    return self.goodbye(session, seq);
                }
            }
            if stop.is_set() {
                return self.goodbye(session, seq);
            }
            seq = seq.saturating_add(1);
            let answer = self.exchange(&poll_line(session, seq), Some(stop))?;
            let data = parse_poll(&answer, seq, diskwatch_core::clock::now_ms(), history_secs)?;
            let more = data.more;
            on(ClientEvent::Data(data));
            if !more && stop.wait(self.timing.poll) {
                return self.goodbye(session, seq);
            }
        }
    }

    /// Tell the helper to end now (it would also notice the closed pipe).
    fn goodbye(&mut self, session: u64, last_seq: u64) -> Result<(), Stop> {
        self.timing.io = self.timing.io.min(Duration::from_secs(2));
        let _ = self.exchange(&bye_line(session, last_seq.saturating_add(1)), None);
        Err(Stop::Asked)
    }
}

/// The helper's exit code explains a lost connection better than the broken pipe does. It is
/// waited for briefly: the pipe closes a moment before the process ends.
fn explain(fault: Fault, answered: bool, helper: &dyn Helper, stop: &StopSignal) -> Fault {
    if !matches!(fault, Fault::Gone | Fault::TimedOut | Fault::Refused) {
        return fault;
    }
    for _ in 0..20 {
        if let Some(code) = helper.exit_code() {
            let told = if answered {
                Fault::from_exit_code(code)
            } else {
                Fault::from_early_exit(code)
            };
            return told.unwrap_or(fault);
        }
        if stop.wait(Duration::from_millis(50)) {
            break;
        }
    }
    fault
}

fn open_when_ready(
    args: &LaunchArgs,
    helper: &dyn Helper,
    timing: ClientTiming,
    stop: &StopSignal,
) -> Result<OwnedHandle, Stop> {
    let name = args.pipe_name();
    let start = Instant::now();
    loop {
        if stop.is_set() {
            return Err(Stop::Asked);
        }
        if let Some(pipe) = open_pipe(&name) {
            return Ok(pipe);
        }
        if let Some(code) = helper.exit_code() {
            return Err(Fault::from_early_exit(code).unwrap_or(Fault::Gone).into());
        }
        if start.elapsed() >= timing.connect {
            return Err(Fault::TimedOut.into());
        }
        stop.wait(Duration::from_millis(100));
    }
}

/// Start the helper with `launcher`, then feed `on` until the helper is lost (the reason is
/// returned) or `stop` is set (`None`). Never reconnects and never starts a second helper.
pub fn run_client(
    args: &LaunchArgs,
    launcher: Launcher,
    policy: &ClientPolicy,
    history_secs: u64,
    timing: ClientTiming,
    stop: &StopSignal,
    on: &mut dyn FnMut(ClientEvent),
) -> Option<Fault> {
    let helper = match launcher(args) {
        Ok(h) => h,
        Err(f) => return Some(f),
    };
    let mut answered = false;
    let result = open_when_ready(args, helper.as_ref(), timing, stop).and_then(|pipe| {
        // Nothing is sent before the pipe and its server are verified.
        if !verify(&pipe, policy, helper.pid()) {
            return Err(Fault::Unverified.into());
        }
        Link {
            pipe,
            reader: LineReader::new(),
            timing,
            stop,
        }
        .converse(history_secs, &mut |event| {
            answered |= matches!(event, ClientEvent::Connected);
            on(event);
        })
    });
    match result {
        Ok(()) | Err(Stop::Asked) => None,
        Err(Stop::Failed(f)) => Some(explain(f, answered, helper.as_ref(), stop)),
    }
}
