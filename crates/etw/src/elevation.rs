//! Administrator check (ETW kernel providers need it).

use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

/// True when the current process runs elevated.
pub fn is_elevated() -> bool {
    let mut token = HANDLE::default();
    // SAFETY: `GetCurrentProcess` returns a pseudo handle; `token` is a valid out-pointer.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }.is_err() {
        return false;
    }
    let mut elevation = TOKEN_ELEVATION::default();
    let mut returned = 0u32;
    let size = std::mem::size_of::<TOKEN_ELEVATION>() as u32;
    // SAFETY: `elevation` is a valid buffer of `size` bytes for `TokenElevation`.
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            Some(std::ptr::from_mut(&mut elevation).cast()),
            size,
            &mut returned,
        )
    }
    .is_ok();
    // SAFETY: `token` was opened above and is closed exactly once.
    unsafe {
        let _ = CloseHandle(token);
    }
    ok && elevation.TokenIsElevated != 0
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Windows' own tool is the second opinion: an elevated token runs at high (or system)
    /// integrity.
    #[test]
    fn agrees_with_the_integrity_level_of_the_process() {
        let root = std::env::var_os("SystemRoot").expect("SystemRoot");
        let out =
            std::process::Command::new(std::path::Path::new(&root).join(r"System32\whoami.exe"))
                .args(["/groups", "/fo", "csv", "/nh"])
                .output()
                .expect("run whoami");
        assert!(out.status.success());
        let text = String::from_utf8_lossy(&out.stdout);
        let high = text.contains("S-1-16-12288") || text.contains("S-1-16-16384");
        assert_eq!(is_elevated(), high);
    }
}
