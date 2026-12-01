//! Relaunch the GUI with administrator rights (UAC prompt), needed for ETW.

use crate::i18n::Text;
use windows::core::{w, PCWSTR};
use windows::Win32::Foundation::GetLastError;
use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

/// How a relaunch attempt ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Relaunch {
    /// Windows accepted the request: the caller should close this instance.
    Started,
    /// The user cancelled or denied the UAC prompt.
    Cancelled,
    /// Anything else (the executable could not be found or started).
    Failed,
}

/// `SE_ERR_ACCESSDENIED`: what `ShellExecute` returns when the elevation was refused.
const SE_ERR_ACCESSDENIED: usize = 5;
/// `ERROR_CANCELLED`: what `GetLastError` holds after the user closed the UAC prompt.
const ERROR_CANCELLED: u32 = 1223;

/// Sort the result of `ShellExecuteW` (a value above 32 is success, a smaller one an error
/// code) and the last error into an outcome. Pure, so the mapping is tested without a prompt.
pub fn classify(code: usize, last_error: u32) -> Relaunch {
    if code > 32 {
        Relaunch::Started
    } else if code == SE_ERR_ACCESSDENIED || last_error == ERROR_CANCELLED {
        Relaunch::Cancelled
    } else {
        Relaunch::Failed
    }
}

/// What to tell the user after a relaunch that did not start (`None` when it started).
pub fn feedback_text(r: Relaunch) -> Option<Text> {
    match r {
        Relaunch::Started => None,
        Relaunch::Cancelled => Some(Text::RelaunchCancelled),
        Relaunch::Failed => Some(Text::RelaunchFailed),
    }
}

/// Start this executable elevated. `Started` means the user approved the UAC prompt and the
/// caller should close this instance; `Cancelled` and `Failed` leave it running.
pub fn relaunch_as_admin() -> Relaunch {
    let Ok(exe) = std::env::current_exe() else {
        return Relaunch::Failed;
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
    // SAFETY: reads the calling thread's last-error value; nothing ran in between.
    let last = unsafe { GetLastError() }.0;
    classify(result.0 as usize, last)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn above_32_is_started_and_a_refusal_is_cancelled_not_failed() {
        assert_eq!(classify(33, 0), Relaunch::Started);
        assert_eq!(classify(42, 1223), Relaunch::Started);
        assert_eq!(classify(5, 0), Relaunch::Cancelled);
        assert_eq!(classify(0, 1223), Relaunch::Cancelled);
        assert_eq!(classify(2, 2), Relaunch::Failed, "file not found");
        assert_eq!(classify(0, 0), Relaunch::Failed);
    }

    #[test]
    fn only_a_relaunch_that_did_not_start_has_feedback() {
        assert_eq!(feedback_text(Relaunch::Started), None);
        assert_eq!(
            feedback_text(Relaunch::Cancelled),
            Some(Text::RelaunchCancelled)
        );
        assert_eq!(feedback_text(Relaunch::Failed), Some(Text::RelaunchFailed));
    }
}
