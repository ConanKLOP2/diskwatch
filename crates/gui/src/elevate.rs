//! Relaunch the GUI with administrator rights (UAC prompt), needed for ETW.

use crate::i18n::{Lang, Text};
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

/// The command line of the elevated copy, NUL-terminated UTF-16. Only fixed words for what this
/// run already holds are carried over, never text from the command line: the language shown now
/// (the new copy would else start in English unless settings are remembered) and `--disk-io`
/// (D67), which matters exactly in the elevated copy.
fn relaunch_params(disk_io: bool, lang: Lang) -> Vec<u16> {
    let disk_io = if disk_io { " --disk-io" } else { "" };
    let line = format!("--lang {}{disk_io}", lang.code());
    line.encode_utf16().chain([0]).collect()
}

/// Start `exe` elevated with `params` (one command line, already quoted). Windows asks the user;
/// the error says what to tell them when it did not start (D114).
pub fn run_elevated(exe: &std::path::Path, params: &str) -> Result<(), String> {
    let mut path: Vec<u16> = exe.to_string_lossy().encode_utf16().collect();
    path.push(0);
    let params: Vec<u16> = params.encode_utf16().chain([0]).collect();
    // SAFETY: both strings are NUL-terminated and outlive the call; no window handle is passed.
    let result = unsafe {
        ShellExecuteW(
            None,
            w!("runas"),
            PCWSTR(path.as_ptr()),
            PCWSTR(params.as_ptr()),
            PCWSTR::null(),
            SW_SHOWNORMAL,
        )
    };
    // SAFETY: reads the calling thread's last-error value; nothing ran in between.
    let last = unsafe { GetLastError() }.0;
    match classify(result.0 as usize, last) {
        Relaunch::Started => Ok(()),
        Relaunch::Cancelled => Err("the Windows prompt was cancelled".to_string()),
        Relaunch::Failed => Err(format!("{} could not be started", exe.display())),
    }
}

/// Start this executable elevated, keeping the language and `--disk-io`. `Started` means the
/// user approved the UAC prompt and the caller should close this instance; `Cancelled` and
/// `Failed` leave it running.
pub fn relaunch_as_admin(disk_io: bool, lang: Lang) -> Relaunch {
    let Ok(exe) = std::env::current_exe() else {
        return Relaunch::Failed;
    };
    let mut path: Vec<u16> = exe.to_string_lossy().encode_utf16().collect();
    path.push(0);
    let params = relaunch_params(disk_io, lang);
    // SAFETY: every non-null string is NUL-terminated and its buffer (`path`, the vector behind
    // `params`, a static literal) outlives the call; no window handle is passed.
    let result = unsafe {
        ShellExecuteW(
            None,
            w!("runas"),
            PCWSTR(path.as_ptr()),
            PCWSTR(params.as_ptr()),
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
    fn the_elevated_copy_keeps_the_language_and_disk_io_and_gets_nothing_else() {
        let line = |disk_io, lang| {
            let p = relaunch_params(disk_io, lang);
            assert_eq!(p.last(), Some(&0), "NUL-terminated");
            String::from_utf16_lossy(&p[..p.len() - 1])
        };
        assert_eq!(line(false, Lang::Vi), "--lang vi");
        assert_eq!(line(true, Lang::En), "--lang en --disk-io");
        assert_eq!(line(false, Lang::Zh), "--lang zh");
        assert_eq!(line(true, Lang::Ja), "--lang ja --disk-io");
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
