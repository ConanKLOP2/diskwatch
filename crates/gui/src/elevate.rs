//! Relaunch the GUI with administrator rights (UAC prompt), needed for ETW.

use windows::core::{w, PCWSTR};
use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

/// Start this executable elevated. Returns true when Windows accepted the request
/// (the user approved the UAC prompt); the caller should then close this instance.
pub fn relaunch_as_admin() -> bool {
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let mut path: Vec<u16> = exe.to_string_lossy().encode_utf16().collect();
    path.push(0);
    // SAFETY: both strings are NUL-terminated and outlive the call; no window handle is passed.
    let result = unsafe {
        ShellExecuteW(
            None,
            w!("runas"),
            PCWSTR(path.as_ptr()),
            PCWSTR::null(),
            PCWSTR::null(),
            SW_SHOWNORMAL,
        )
    };
    // ShellExecute returns a value greater than 32 on success.
    result.0 as usize > 32
}
