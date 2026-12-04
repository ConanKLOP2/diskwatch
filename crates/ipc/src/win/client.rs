//! The client end of the bridge (used by `diskwatch mcp`).

use super::io::{raw, write_all, LineReader};
use super::server::wide;
use crate::proto::PROTOCOL;
use crate::{BridgeError, MAX_LINE_BYTES};
use serde_json::Value;
use std::fs::OpenOptions;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{FromRawHandle, OwnedHandle};
use std::time::{Duration, Instant};
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::ERROR_PIPE_BUSY;
use windows::Win32::Storage::FileSystem::{FILE_FLAG_OVERLAPPED, SECURITY_IDENTIFICATION};
use windows::Win32::System::Pipes::{GetNamedPipeServerProcessId, WaitNamedPipeW};
use windows::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
};

/// How long the whole connect may wait for a busy pipe.
const CONNECT_WAIT: Duration = Duration::from_secs(1);
/// Deadline of one request/response exchange (including the handshake).
const IO_DEADLINE: Duration = Duration::from_secs(10);
/// Image names accepted as the server when `verify_server` is on.
const SERVER_IMAGES: [&str; 2] = ["diskwatch-gui.exe", "diskwatch.exe"];

/// Is this executable path one of the diskwatch programs? (case-insensitive file name)
pub(crate) fn image_name_allowed(path: &str) -> bool {
    let name = path.rsplit(['\\', '/']).next().unwrap_or("");
    SERVER_IMAGES.iter().any(|a| name.eq_ignore_ascii_case(a))
}

/// Best effort anti-squatting: is the process serving this pipe a diskwatch executable?
/// (The DACL and the first-instance flag are the real protection; this catches a same-user
/// process that got there first.)
fn server_is_diskwatch(pipe: &OwnedHandle) -> bool {
    let mut pid: u32 = 0;
    // A pid left at zero would be refused by `OpenProcess` below.
    // SAFETY: valid pipe handle and out slot.
    if unsafe { GetNamedPipeServerProcessId(raw(pipe), &mut pid) }.is_err() {
        return false;
    }
    // SAFETY: plain call; the result is a handle we own (closed by the guard below).
    let Ok(ph) = (unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }) else {
        return false;
    };
    // SAFETY: `ph` was just returned by OpenProcess and nothing else owns it.
    let ph = unsafe { OwnedHandle::from_raw_handle(ph.0) };
    let mut buf = vec![0u16; 32 * 1024];
    let mut len = u32::try_from(buf.len()).unwrap_or(0);
    // SAFETY: `buf` holds `len` u16s and outlives the call; `len` is a valid in/out slot.
    let r = unsafe {
        QueryFullProcessImageNameW(
            raw(&ph),
            PROCESS_NAME_WIN32,
            PWSTR(buf.as_mut_ptr()),
            &mut len,
        )
    };
    if r.is_err() {
        return false;
    }
    let n = usize::try_from(len).unwrap_or(0).min(buf.len());
    let path = String::from_utf16_lossy(buf.get(..n).unwrap_or(&[]));
    image_name_allowed(&path)
}

pub(crate) fn open_pipe(name: &str) -> Option<OwnedHandle> {
    let wname = wide(name).ok()?;
    let start = Instant::now();
    loop {
        let r = OpenOptions::new()
            .access_mode(super::sec::CLIENT_ACCESS)
            .custom_flags(FILE_FLAG_OVERLAPPED.0)
            // The server may learn who we are but never act as us.
            .security_qos_flags(SECURITY_IDENTIFICATION.0)
            .open(name);
        match r {
            Ok(f) => return Some(OwnedHandle::from(f)),
            Err(e) if e.raw_os_error() == i32::try_from(ERROR_PIPE_BUSY.0).ok() => {
                let left = CONNECT_WAIT.checked_sub(start.elapsed())?;
                let ms = u32::try_from(left.as_millis()).unwrap_or(250).clamp(1, 250);
                // SAFETY: `wname` is NUL-terminated and outlives the call.
                let _ = unsafe { WaitNamedPipeW(PCWSTR(wname.as_ptr()), ms) };
            }
            Err(_) => return None,
        }
    }
}

pub(crate) struct ClientInner {
    pipe: OwnedHandle,
    reader: LineReader,
    poisoned: bool,
}

impl ClientInner {
    pub(crate) fn connect(name: &str, verify_server: bool) -> Option<Self> {
        let pipe = open_pipe(name)?;
        if verify_server && !server_is_diskwatch(&pipe) {
            return None;
        }
        let mut c = Self {
            pipe,
            reader: LineReader::new(),
            poisoned: false,
        };
        let hello = c.call("{\"op\":\"hello\"}").ok()?;
        let ok = hello.get("app").and_then(Value::as_str) == Some("diskwatch")
            && hello.get("protocol").and_then(Value::as_u64) == Some(PROTOCOL);
        ok.then_some(c)
    }

    /// One request line out, one response line in. Returns the whole response object when
    /// `ok` is true; the server's error text when it is false. Any I/O or framing problem
    /// poisons the client.
    pub(crate) fn call(&mut self, request: &str) -> Result<Value, BridgeError> {
        if self.poisoned {
            return Err(BridgeError::Io(
                "the connection to the diskwatch app is closed".to_string(),
            ));
        }
        let deadline = Instant::now() + IO_DEADLINE;
        let mut line = request.as_bytes().to_vec();
        line.push(b'\n');
        if let Err(e) = write_all(&self.pipe, &line, None, deadline) {
            self.poisoned = true;
            return Err(BridgeError::Io(format!(
                "cannot talk to the diskwatch app: {e}"
            )));
        }
        let bytes = match self
            .reader
            .read_line(&self.pipe, MAX_LINE_BYTES, IO_DEADLINE, None)
        {
            Ok(b) => b,
            Err(e) => {
                self.poisoned = true;
                return Err(BridgeError::Io(match e {
                    super::io::ReadErr::Eof => "the diskwatch app closed the connection".into(),
                    super::io::ReadErr::Timeout => {
                        "the diskwatch app did not answer in time".into()
                    }
                    super::io::ReadErr::TooLong => "the diskwatch app sent too much data".into(),
                    super::io::ReadErr::Stopped => "stopped".into(),
                    super::io::ReadErr::Io(e) => format!("cannot read from the diskwatch app: {e}"),
                }));
            }
        };
        let Ok(v) = serde_json::from_slice::<Value>(&bytes) else {
            self.poisoned = true;
            return Err(BridgeError::Io(
                "the diskwatch app sent invalid data".to_string(),
            ));
        };
        match v.get("ok").and_then(Value::as_bool) {
            Some(true) => Ok(v),
            Some(false) => Err(BridgeError::Server(
                v.get("error")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown error")
                    .chars()
                    .take(512)
                    .collect(),
            )),
            None => {
                self.poisoned = true;
                Err(BridgeError::Io(
                    "the diskwatch app sent an invalid response".to_string(),
                ))
            }
        }
    }
}
