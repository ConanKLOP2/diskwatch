//! Starting the elevated helper: the sibling `diskwatch.exe` with the `runas` verb.

use super::super::proto::{Fault, LaunchArgs};
use super::peer::{random_bytes, Process};
use crate::win::io::raw;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use windows::core::{w, PCWSTR};
use windows::Win32::Foundation::{GetLastError, WAIT_OBJECT_0};
use windows::Win32::Storage::FileSystem::{GetDriveTypeW, QueryDosDeviceW};
use windows::Win32::System::SystemInformation::GetSystemDirectoryW;
use windows::Win32::System::Threading::{GetExitCodeProcess, GetProcessId, WaitForSingleObject};
use windows::Win32::UI::Shell::{
    ShellExecuteExW, SEE_MASK_FLAG_NO_UI, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS,
    SHELLEXECUTEINFOW,
};
use windows::Win32::UI::WindowsAndMessaging::SW_SHOWMINNOACTIVE;

/// The started helper, as far as the client needs it.
pub trait Helper: Send {
    fn pid(&self) -> u32;
    /// `None` while it runs.
    fn exit_code(&self) -> Option<u32>;
}

/// Starts the helper for the given arguments. Called once, on the client's thread (the Windows
/// prompt blocks it). Tests give their own, so no test ever raises a prompt.
pub type Launcher = Box<dyn FnOnce(&LaunchArgs) -> Result<Box<dyn Helper>, Fault> + Send>;

/// Fresh arguments for a helper that is to serve THIS process.
pub fn new_launch_args() -> io::Result<LaunchArgs> {
    let pid = std::process::id();
    let start = Process::open(pid)?
        .creation_time()
        .ok_or_else(|| io::Error::other("cannot read this process's start time"))?;
    let id: [u8; 16] = random_bytes()?;
    Ok(LaunchArgs {
        pipe_id: format!("{:032x}", u128::from_le_bytes(id)),
        client_pid: pid,
        client_start: start,
    })
}

/// The executable path for `ShellExecuteExW`: exactly the UTF-16 of the file system (never a
/// lossy copy, which could name another file), absolute on a drive letter, without NUL.
/// Network (UNC) and device paths are refused.
pub fn exe_wide(path: &Path) -> Result<Vec<u16>, Fault> {
    let mut w: Vec<u16> = path.as_os_str().encode_wide().collect();
    let drive = matches!(w.as_slice(), [d, colon, slash, ..]
        if u8::try_from(*d).is_ok_and(|d| d.is_ascii_alphabetic())
            && *colon == u16::from(b':')
            && *slash == u16::from(b'\\'));
    if !drive || w.contains(&0) {
        return Err(Fault::BadExePath);
    }
    w.push(0);
    Ok(w)
}

/// A drive the helper can be started from: it must also exist for the elevated token, which a
/// mapped network drive or a `subst` letter (both per logon) may not.
pub fn drive_allowed(drive_type: u32, dos_target: &str) -> bool {
    // DRIVE_REMOVABLE, DRIVE_FIXED, DRIVE_CDROM, DRIVE_RAMDISK.
    matches!(drive_type, 2 | 3 | 5 | 6) && !dos_target.starts_with(r"\??\")
}

/// What a failed `ShellExecuteExW` means.
pub fn launch_error(code: u32) -> Fault {
    // ERROR_CANCELLED: the prompt was closed or denied.
    if code == 1223 {
        Fault::LaunchCancelled
    } else {
        Fault::LaunchFailed
    }
}

struct Elevated {
    handle: OwnedHandle,
    pid: u32,
}

impl Helper for Elevated {
    fn pid(&self) -> u32 {
        self.pid
    }

    fn exit_code(&self) -> Option<u32> {
        // SAFETY: the process handle is valid while `self` holds it.
        if unsafe { WaitForSingleObject(raw(&self.handle), 0) } != WAIT_OBJECT_0 {
            return None;
        }
        let mut code = 0u32;
        // SAFETY: valid process handle and out slot.
        unsafe { GetExitCodeProcess(raw(&self.handle), &mut code) }.ok()?;
        Some(code)
    }
}

pub(crate) fn on_local_drive(exe: &[u16]) -> bool {
    let Some(letter) = exe.first().copied() else {
        return false;
    };
    let device = [letter, u16::from(b':'), 0];
    let root = [letter, u16::from(b':'), u16::from(b'\\'), 0];
    // SAFETY: `root` is NUL-terminated and outlives the call.
    let kind = unsafe { GetDriveTypeW(PCWSTR(root.as_ptr())) };
    let mut target = vec![0u16; 1024];
    // SAFETY: `device` is NUL-terminated; `target` is writable for its length.
    let n = unsafe { QueryDosDeviceW(PCWSTR(device.as_ptr()), Some(&mut target)) };
    let n = usize::try_from(n).unwrap_or(0).min(target.len());
    let target = String::from_utf16_lossy(target.get(..n).unwrap_or(&[]));
    n > 0 && drive_allowed(kind, &target)
}

/// What `ShellExecuteExW` is asked: run `exe` elevated, keeping its process handle. The three
/// strings are NUL-terminated and must outlive every use of the result.
pub(crate) fn launch_request(exe: &[u16], params: &[u16], dir: &[u16]) -> SHELLEXECUTEINFOW {
    SHELLEXECUTEINFOW {
        cbSize: u32::try_from(size_of::<SHELLEXECUTEINFOW>()).unwrap_or(0),
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI,
        lpVerb: w!("runas"),
        lpFile: PCWSTR(exe.as_ptr()),
        lpParameters: PCWSTR(params.as_ptr()),
        lpDirectory: PCWSTR(dir.as_ptr()),
        nShow: SW_SHOWMINNOACTIVE.0,
        ..SHELLEXECUTEINFOW::default()
    }
}

fn start(dir: &Path, args: &LaunchArgs) -> Result<Box<dyn Helper>, Fault> {
    let exe: PathBuf = dir.join("diskwatch.exe");
    let wide = exe_wide(&exe)?;
    if !exe.is_file() {
        return Err(Fault::MissingExe);
    }
    if !on_local_drive(&wide) {
        return Err(Fault::BadExePath);
    }
    // The working directory comes from the system, never from an environment variable.
    let mut system = vec![0u16; 1024];
    // SAFETY: `system` is writable for its length.
    let n = unsafe { GetSystemDirectoryW(Some(&mut system)) };
    if usize::try_from(n).map_or(true, |n| n == 0 || n >= system.len()) {
        return Err(Fault::LaunchFailed);
    }
    let params: Vec<u16> = args.command_line().encode_utf16().chain([0]).collect();
    let mut info = launch_request(&wide, &params, &system);
    // SAFETY: `info` is fully initialised; every string is NUL-terminated and outlives the call.
    if unsafe { ShellExecuteExW(&mut info) }.is_err() {
        // SAFETY: reads the calling thread's last-error value; nothing ran in between.
        return Err(launch_error(unsafe { GetLastError() }.0));
    }
    // Fail closed: without a process handle and its pid the server cannot be verified.
    if info.hProcess.is_invalid() {
        return Err(Fault::LaunchFailed);
    }
    // SAFETY: SEE_MASK_NOCLOSEPROCESS hands us this handle; the guard closes it once.
    let handle = unsafe { OwnedHandle::from_raw_handle(info.hProcess.0) };
    // SAFETY: valid process handle.
    let pid = unsafe { GetProcessId(raw(&handle)) };
    if pid == 0 {
        return Err(Fault::LaunchFailed);
    }
    Ok(Box::new(Elevated { handle, pid }))
}

/// The real launcher: raises the Windows prompt for `diskwatch.exe` in `dir`.
pub fn elevated_launcher(dir: PathBuf) -> Launcher {
    Box::new(move |args| start(&dir, args))
}
