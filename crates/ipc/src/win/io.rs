//! Overlapped I/O on a pipe handle with a deadline and an optional stop event. Every pipe read,
//! write and server-side connect in the crate goes through here, so no thread can be stuck
//! forever on a silent peer: when the deadline passes (or the stop event is set) the call is
//! cancelled with `CancelIoEx`.

use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::time::{Duration, Instant};
use windows::Win32::Foundation::{
    ERROR_BROKEN_PIPE, ERROR_IO_PENDING, ERROR_NO_DATA, ERROR_OPERATION_ABORTED,
    ERROR_PIPE_CONNECTED, ERROR_PIPE_NOT_CONNECTED, HANDLE, WAIT_OBJECT_0,
};
use windows::Win32::Storage::FileSystem::{ReadFile, WriteFile};
use windows::Win32::System::Pipes::ConnectNamedPipe;
use windows::Win32::System::Threading::{
    CreateEventW, SetEvent, WaitForMultipleObjects, WaitForSingleObject,
};
use windows::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};

/// Size of one read.
const CHUNK: usize = 64 * 1024;

pub(crate) fn raw(h: &OwnedHandle) -> HANDLE {
    HANDLE(h.as_raw_handle())
}

/// A manual-reset, initially unsignalled event.
pub(crate) fn new_event() -> io::Result<OwnedHandle> {
    // SAFETY: plain call with no pointers except the null defaults.
    let h = unsafe { CreateEventW(None, true, false, windows::core::PCWSTR::null()) }
        .map_err(io::Error::from)?;
    // SAFETY: `h` is a freshly created handle that nothing else owns.
    Ok(unsafe { OwnedHandle::from_raw_handle(h.0) })
}

pub(crate) fn set_event(h: &OwnedHandle) {
    // SAFETY: `h` is a valid event handle for the duration of the call.
    // Nothing to do on failure: the waiters also wake on their deadlines.
    let _ = unsafe { SetEvent(raw(h)) };
}

fn win32(e: &windows::core::Error) -> u32 {
    let c = e.code().0 as u32;
    if c >> 16 == 0x8007 {
        c & 0xFFFF
    } else {
        c
    }
}

fn to_io(e: windows::core::Error) -> io::Error {
    io::Error::from_raw_os_error(i32::try_from(win32(&e)).unwrap_or(i32::MAX))
}

pub(crate) enum IoEnd {
    /// Finished, with this many bytes.
    Done(usize),
    Timeout,
    Stopped,
    /// The peer closed the pipe.
    Eof,
}

enum Started {
    Pending,
    /// Completed at once; the byte count is in the OVERLAPPED.
    Immediate,
    /// Completed at once and there is no byte count (`ConnectNamedPipe`).
    ImmediateNoResult,
    /// The operation failed at once because the peer is gone.
    Closed,
}

fn start_result(r: windows::core::Result<()>) -> io::Result<Started> {
    match r {
        Ok(()) => Ok(Started::Immediate),
        Err(e) => match win32(&e) {
            c if c == ERROR_IO_PENDING.0 => Ok(Started::Pending),
            c if c == ERROR_PIPE_CONNECTED.0 => Ok(Started::ImmediateNoResult),
            c if c == ERROR_BROKEN_PIPE.0
                || c == ERROR_PIPE_NOT_CONNECTED.0
                || c == ERROR_NO_DATA.0 =>
            {
                Ok(Started::Closed)
            }
            _ => Err(to_io(e)),
        },
    }
}

/// A wait in the milliseconds Windows takes, never `INFINITE` (`u32::MAX`).
pub(crate) fn wait_millis(d: Duration) -> u32 {
    u32::try_from(d.as_millis()).map_or(u32::MAX - 1, |ms| ms.min(u32::MAX - 1))
}

/// Wait up to `d` for the event `h`; true when it is signalled.
pub(crate) fn wait_event(h: &OwnedHandle, d: Duration) -> bool {
    // SAFETY: `h` is a valid event handle for the duration of the call.
    unsafe { WaitForSingleObject(raw(h), wait_millis(d)) == WAIT_OBJECT_0 }
}

fn finish(h: HANDLE, ov: &OVERLAPPED, wait: bool) -> io::Result<IoEnd> {
    let mut n: u32 = 0;
    // SAFETY: `ov` was used for an operation on `h` and is still alive; `n` is a valid out slot.
    let r = unsafe { GetOverlappedResult(h, ov, &mut n, wait) };
    match r {
        Ok(()) => Ok(IoEnd::Done(usize::try_from(n).unwrap_or(0))),
        Err(e) => match win32(&e) {
            c if c == ERROR_BROKEN_PIPE.0
                || c == ERROR_PIPE_NOT_CONNECTED.0
                || c == ERROR_NO_DATA.0 =>
            {
                Ok(IoEnd::Eof)
            }
            _ => Err(to_io(e)),
        },
    }
}

/// Run one overlapped operation to completion, the deadline or the stop event.
fn run(
    h: HANDLE,
    stop: Option<HANDLE>,
    deadline: Instant,
    op: impl FnOnce(*mut OVERLAPPED) -> io::Result<Started>,
) -> io::Result<IoEnd> {
    let ev = new_event()?;
    let mut ov = OVERLAPPED {
        hEvent: raw(&ev),
        ..OVERLAPPED::default()
    };
    match op(&mut ov)? {
        Started::ImmediateNoResult => return Ok(IoEnd::Done(0)),
        Started::Closed => return Ok(IoEnd::Eof),
        Started::Immediate => return finish(h, &ov, false),
        Started::Pending => {}
    }
    let event = raw(&ev);
    let both;
    let list: &[HANDLE] = match stop {
        Some(stop) => {
            both = [event, stop];
            &both
        }
        None => std::slice::from_ref(&event),
    };
    // SAFETY: every handle in `list` is a valid event that outlives the call.
    let w = unsafe {
        WaitForMultipleObjects(
            list,
            false,
            wait_millis(deadline.saturating_duration_since(Instant::now())),
        )
    };
    if w == WAIT_OBJECT_0 {
        return finish(h, &ov, false);
    }
    let stopped = stop.is_some() && w.0 == WAIT_OBJECT_0.0.saturating_add(1);
    // Cancel, then wait until the kernel is done with `ov` and the buffer: they must not be
    // freed while the operation is live.
    // SAFETY: `ov` belongs to the pending operation on `h`.
    let _ = unsafe { CancelIoEx(h, Some(&ov)) };
    match finish(h, &ov, true) {
        // It completed in the race with the cancel: the data is real, use it.
        Ok(IoEnd::Done(n)) => Ok(IoEnd::Done(n)),
        Ok(IoEnd::Eof) => Ok(IoEnd::Eof),
        Err(e) if e.raw_os_error() == i32::try_from(ERROR_OPERATION_ABORTED.0).ok() => {
            Ok(if stopped {
                IoEnd::Stopped
            } else {
                IoEnd::Timeout
            })
        }
        Err(e) => Err(e),
        Ok(other) => Ok(other),
    }
}

/// Wait for a client to connect to this pipe instance.
pub(crate) fn connect(
    pipe: &OwnedHandle,
    stop: &OwnedHandle,
    deadline: Instant,
) -> io::Result<IoEnd> {
    let h = raw(pipe);
    run(h, Some(raw(stop)), deadline, |ov| {
        // SAFETY: `ov` outlives the operation (see `run`); `h` is a valid pipe handle.
        start_result(unsafe { ConnectNamedPipe(h, Some(ov)) })
    })
}

pub(crate) fn read_some(
    pipe: &OwnedHandle,
    buf: &mut [u8],
    stop: Option<&OwnedHandle>,
    deadline: Instant,
) -> io::Result<IoEnd> {
    let h = raw(pipe);
    run(h, stop.map(raw), deadline, |ov| {
        // SAFETY: `buf` and `ov` outlive the operation (see `run`); `h` is a valid handle.
        start_result(unsafe { ReadFile(h, Some(buf), None, Some(ov)) })
    })
}

fn write_some(
    pipe: &OwnedHandle,
    buf: &[u8],
    stop: Option<&OwnedHandle>,
    deadline: Instant,
) -> io::Result<IoEnd> {
    let h = raw(pipe);
    run(h, stop.map(raw), deadline, |ov| {
        // SAFETY: `buf` and `ov` outlive the operation (see `run`); `h` is a valid handle.
        start_result(unsafe { WriteFile(h, Some(buf), None, Some(ov)) })
    })
}

/// Write all of `data` before `deadline`.
pub(crate) fn write_all(
    pipe: &OwnedHandle,
    data: &[u8],
    stop: Option<&OwnedHandle>,
    deadline: Instant,
) -> io::Result<()> {
    let mut off = 0usize;
    while off < data.len() {
        let end = off.saturating_add(CHUNK).min(data.len());
        let chunk = data.get(off..end).unwrap_or(&[]);
        match write_some(pipe, chunk, stop, deadline)? {
            IoEnd::Done(0) | IoEnd::Eof => {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "pipe closed"))
            }
            IoEnd::Done(n) => off = off.saturating_add(n),
            IoEnd::Timeout => {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "write timed out"))
            }
            IoEnd::Stopped => return Err(io::Error::new(io::ErrorKind::Interrupted, "stopped")),
        }
    }
    Ok(())
}

pub(crate) enum ReadErr {
    /// The peer closed the pipe (a clean end between requests, or mid-line).
    Eof,
    Timeout,
    Stopped,
    /// No newline within the cap.
    TooLong,
    Io(io::Error),
}

/// Most buffer capacity a `LineReader` keeps between lines.
const KEEP_CAPACITY: usize = 4 * CHUNK;

/// Give back the memory one unusually long line left behind; unread bytes stay.
fn release_excess(buf: &mut Vec<u8>) {
    if buf.capacity() > KEEP_CAPACITY {
        buf.shrink_to(CHUNK);
    }
}

/// Reads newline-terminated lines with a cap and a deadline per line.
pub(crate) struct LineReader {
    buf: Vec<u8>,
    scanned: usize,
    /// The read buffer, kept between calls; empty until the first read.
    chunk: Vec<u8>,
}

impl LineReader {
    pub(crate) fn new() -> Self {
        Self {
            buf: Vec::new(),
            scanned: 0,
            chunk: Vec::new(),
        }
    }

    /// The next line without its `\n` (and without a trailing `\r`), at most `max` bytes.
    pub(crate) fn read_line(
        &mut self,
        pipe: &OwnedHandle,
        max: usize,
        timeout: Duration,
        stop: Option<&OwnedHandle>,
    ) -> Result<Vec<u8>, ReadErr> {
        let deadline = Instant::now()
            .checked_add(timeout)
            .unwrap_or_else(Instant::now);
        loop {
            if let Some(rel) = self
                .buf
                .get(self.scanned..)
                .and_then(|s| s.iter().position(|&b| b == b'\n'))
            {
                let end = self.scanned.saturating_add(rel);
                if end > max {
                    return Err(ReadErr::TooLong);
                }
                let mut line: Vec<u8> = self.buf.drain(..=end).collect();
                self.scanned = 0;
                release_excess(&mut self.buf);
                line.pop();
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                return Ok(line);
            }
            self.scanned = self.buf.len();
            if self.buf.len() > max {
                return Err(ReadErr::TooLong);
            }
            self.chunk.resize(CHUNK, 0);
            match read_some(pipe, &mut self.chunk, stop, deadline) {
                Ok(IoEnd::Done(0)) | Ok(IoEnd::Eof) => return Err(ReadErr::Eof),
                Ok(IoEnd::Done(n)) => {
                    let got = self.chunk.get(..n).unwrap_or(&[]);
                    self.buf.extend_from_slice(got);
                }
                Ok(IoEnd::Timeout) => return Err(ReadErr::Timeout),
                Ok(IoEnd::Stopped) => return Err(ReadErr::Stopped),
                Err(e) => return Err(ReadErr::Io(e)),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows::Win32::Foundation::{
        ERROR_ACCESS_DENIED, ERROR_INVALID_HANDLE, STATUS_ACCESS_DENIED, WIN32_ERROR,
    };

    fn start(code: WIN32_ERROR) -> io::Result<Started> {
        start_result(Err(windows::core::Error::from_hresult(code.to_hresult())))
    }

    #[test]
    fn only_the_known_codes_of_a_starting_operation_are_not_errors() {
        assert!(matches!(start_result(Ok(())), Ok(Started::Immediate)));
        assert!(matches!(start(ERROR_IO_PENDING), Ok(Started::Pending)));
        assert!(matches!(
            start(ERROR_PIPE_CONNECTED),
            Ok(Started::ImmediateNoResult)
        ));
        for gone in [ERROR_BROKEN_PIPE, ERROR_PIPE_NOT_CONNECTED, ERROR_NO_DATA] {
            assert!(matches!(start(gone), Ok(Started::Closed)), "{gone:?}");
        }
        for other in [ERROR_ACCESS_DENIED, ERROR_INVALID_HANDLE] {
            let e = start(other).err().expect("an error");
            assert_eq!(e.raw_os_error(), i32::try_from(other.0).ok());
        }
    }

    #[test]
    fn only_a_large_line_buffer_is_given_back_and_unread_bytes_stay() {
        let mut small = Vec::with_capacity(KEEP_CAPACITY);
        small.extend_from_slice(b"next");
        let before = small.capacity();
        release_excess(&mut small);
        assert_eq!(small.capacity(), before);

        let mut large = Vec::with_capacity(KEEP_CAPACITY * 8);
        large.extend_from_slice(b"next");
        release_excess(&mut large);
        assert!(large.capacity() <= KEEP_CAPACITY, "{}", large.capacity());
        assert_eq!(large, b"next");
    }

    #[test]
    fn an_operation_that_failed_for_its_own_reason_is_not_reported_as_a_timeout() {
        // Nothing is really started: the operation claims to be pending and leaves a failure
        // status behind, as one that fails just when its deadline passes does. Its event is
        // never signalled, so the wait runs out.
        let handle = new_event().unwrap();
        let r = run(raw(&handle), None, Instant::now(), |ov| {
            // SAFETY: `run` passes a pointer to its live OVERLAPPED.
            unsafe { (*ov).Internal = STATUS_ACCESS_DENIED.0 as usize };
            Ok(Started::Pending)
        });
        let e = r.err().expect("an error, not a timeout");
        assert_eq!(e.raw_os_error(), i32::try_from(ERROR_ACCESS_DENIED.0).ok());
    }
}
