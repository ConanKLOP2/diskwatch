//! Windows named-pipe plumbing.

pub(crate) mod client;
pub(crate) mod io;
pub(crate) mod sec;
pub(crate) mod server;

use std::os::windows::io::OwnedHandle;
use windows::core::PWSTR;
use windows::Win32::System::Threading::{QueryFullProcessImageNameW, PROCESS_NAME_WIN32};

/// Longest image path asked for, in UTF-16 units; a longer one fails the query.
const PATH_UNITS: usize = 32 * 1024;

/// The full Win32 path of the executable of an open process (query rights are enough); `None`
/// when it cannot be read whole.
pub(crate) fn image_path(process: &OwnedHandle) -> Option<Vec<u16>> {
    let mut buf = vec![0u16; PATH_UNITS];
    let mut len = u32::try_from(buf.len()).ok()?;
    // SAFETY: `buf` holds `len` u16s and outlives the call; `len` is a valid in/out slot.
    unsafe {
        QueryFullProcessImageNameW(
            io::raw(process),
            PROCESS_NAME_WIN32,
            PWSTR(buf.as_mut_ptr()),
            &mut len,
        )
    }
    .ok()?;
    let n = usize::try_from(len).ok().filter(|n| *n < buf.len())?;
    buf.truncate(n);
    (n > 0).then_some(buf)
}
