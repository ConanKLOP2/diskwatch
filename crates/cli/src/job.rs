//! A Windows job object around this process, so that every process it starts, and all of their
//! descendants, are reported as they start and exit (`diskwatch run`, D72). Needs no
//! administrator rights. The job sets no limit and never kills anything; processes may still
//! break away from it as they could without it.
//!
//! This is the only `unsafe` of the `run` command: plain handle calls with local structures.

use crate::proctree::Change;
use std::ffi::c_void;
use windows::core::{HRESULT, PCWSTR};
use windows::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE, WAIT_TIMEOUT};
use windows::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectAssociateCompletionPortInformation,
    JobObjectExtendedLimitInformation, SetInformationJobObject,
    JOBOBJECT_ASSOCIATE_COMPLETION_PORT, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_BREAKAWAY_OK,
};
use windows::Win32::System::Threading::GetCurrentProcess;
use windows::Win32::System::IO::{CreateIoCompletionPort, GetQueuedCompletionStatus, OVERLAPPED};

/// Job notification message ids (`winnt.h`).
const MSG_NEW_PROCESS: u32 = 6;
const MSG_EXIT_PROCESS: u32 = 7;
const MSG_ABNORMAL_EXIT_PROCESS: u32 = 8;

/// Messages read by one `drain` at most, so a fork storm cannot keep the caller forever.
const DRAIN_MAX: usize = 10_000;

/// An owned kernel handle, closed on drop.
struct Owned(HANDLE);

impl Drop for Owned {
    fn drop(&mut self) {
        // SAFETY: the handle was returned by a successful create call, is owned only by this
        // value and is closed exactly once.
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

/// The job this process joined, and the port its notifications arrive on.
pub struct JobWatch {
    port: Owned,
    _job: Owned,
}

// SAFETY: job and completion port handles are process-wide kernel handles that may be used from
// any thread; this type only passes them to thread-safe system calls.
unsafe impl Send for JobWatch {}
// SAFETY: as above; `GetQueuedCompletionStatus` may be called concurrently on one port.
unsafe impl Sync for JobWatch {}

impl JobWatch {
    /// Create a job and put the current process in it. Children started afterwards are members
    /// from their first instruction, so none can be missed. Cannot be undone for this process.
    pub fn attach_current() -> windows::core::Result<Self> {
        // SAFETY: no security attributes and no name; the new handle is owned below.
        let job = Owned(unsafe { CreateJobObjectW(None, PCWSTR::null()) }?);
        // SAFETY: INVALID_HANDLE_VALUE with no existing port creates a new, unattached port.
        let port = Owned(unsafe { CreateIoCompletionPort(INVALID_HANDLE_VALUE, None, 0, 1) }?);
        let association = JOBOBJECT_ASSOCIATE_COMPLETION_PORT {
            CompletionKey: std::ptr::null_mut(),
            CompletionPort: port.0,
        };
        // SAFETY: the pointer and length describe `association`, a live local of the structure
        // this information class expects; it is only read.
        unsafe {
            SetInformationJobObject(
                job.0,
                JobObjectAssociateCompletionPortInformation,
                std::ptr::from_ref(&association).cast::<c_void>(),
                size_u32::<JOBOBJECT_ASSOCIATE_COMPLETION_PORT>(),
            )
        }?;
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_BREAKAWAY_OK;
        // SAFETY: as above, with the structure of the extended limit information class.
        unsafe {
            SetInformationJobObject(
                job.0,
                JobObjectExtendedLimitInformation,
                std::ptr::from_ref(&limits).cast::<c_void>(),
                size_u32::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>(),
            )
        }?;
        // SAFETY: `job.0` is a live job handle and the pseudo handle of the current process is
        // always valid.
        unsafe { AssignProcessToJobObject(job.0, GetCurrentProcess()) }?;
        Ok(Self { port, _job: job })
    }

    /// The next membership change, waiting at most `timeout_ms` for a message. `Ok(None)`: no
    /// message in time, or one that is not about a process starting or exiting.
    pub fn next(&self, timeout_ms: u32) -> windows::core::Result<Option<Change>> {
        let mut message = 0u32;
        let mut key = 0usize;
        let mut overlapped: *mut OVERLAPPED = std::ptr::null_mut();
        // SAFETY: the three out-pointers refer to live locals; the port is live.
        let got = unsafe {
            GetQueuedCompletionStatus(
                self.port.0,
                &mut message,
                &mut key,
                &mut overlapped,
                timeout_ms,
            )
        };
        match got {
            // For job messages the "overlapped pointer" carries the process id; it is never
            // dereferenced.
            Ok(()) => Ok(change(message, overlapped as usize)),
            Err(e) if e.code() == HRESULT::from_win32(WAIT_TIMEOUT.0) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Hand every message already waiting to `apply`, without blocking.
    pub fn drain(&self, mut apply: impl FnMut(Change)) {
        for _ in 0..DRAIN_MAX {
            let mut message = 0u32;
            let mut key = 0usize;
            let mut overlapped: *mut OVERLAPPED = std::ptr::null_mut();
            // SAFETY: as in `next`; a zero timeout never blocks.
            let got = unsafe {
                GetQueuedCompletionStatus(self.port.0, &mut message, &mut key, &mut overlapped, 0)
            };
            if got.is_err() {
                return;
            }
            if let Some(c) = change(message, overlapped as usize) {
                apply(c);
            }
        }
    }
}

fn size_u32<T>() -> u32 {
    // The job structures are a few hundred bytes at most.
    u32::try_from(std::mem::size_of::<T>()).unwrap_or(u32::MAX)
}

fn change(message: u32, value: usize) -> Option<Change> {
    let pid = u32::try_from(value).ok()?;
    match message {
        MSG_NEW_PROCESS => Some(Change::Started(pid)),
        MSG_EXIT_PROCESS | MSG_ABNORMAL_EXIT_PROCESS => Some(Change::Exited(pid)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_process_messages_become_changes() {
        assert_eq!(change(6, 12), Some(Change::Started(12)));
        assert_eq!(change(7, 12), Some(Change::Exited(12)));
        assert_eq!(change(8, 12), Some(Change::Exited(12)));
        for other in [0, 1, 4, 5, 9, 11] {
            assert_eq!(change(other, 12), None, "{other}");
        }
        assert_eq!(change(6, usize::MAX), None, "not a process id");
    }
}
