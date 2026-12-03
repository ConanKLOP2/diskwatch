//! Facts about the process at the other end of the collector pipe, and about the pipe itself.

use crate::win::io::raw;
use crate::win::sec::{local_free, token_info, token_user_sid};
use std::io;
use std::os::windows::io::{FromRawHandle, OwnedHandle};
use windows::core::PWSTR;
use windows::Win32::Foundation::{FILETIME, HANDLE, WAIT_TIMEOUT};
use windows::Win32::Globalization::{CompareStringOrdinal, CSTR_EQUAL};
use windows::Win32::Security::Authorization::{
    ConvertSidToStringSidW, GetSecurityInfo, SE_KERNEL_OBJECT,
};
use windows::Win32::Security::Cryptography::{BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG};
use windows::Win32::Security::{
    GetSidSubAuthority, GetSidSubAuthorityCount, TokenIntegrityLevel, TokenIsAppContainer,
    OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, TOKEN_MANDATORY_LABEL, TOKEN_QUERY,
};
use windows::Win32::System::RemoteDesktop::ProcessIdToSessionId;
use windows::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, OpenProcessToken, QueryFullProcessImageNameW,
    WaitForSingleObject, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_SYNCHRONIZE,
};

/// Longest image path asked for, in UTF-16 units; a longer one fails the query.
const PATH_UNITS: usize = 32 * 1024;

/// A process we hold open: while we do, its pid cannot be given to another one.
pub(crate) struct Process(OwnedHandle);

impl Process {
    pub(crate) fn open(pid: u32) -> io::Result<Self> {
        // SAFETY: plain call; the result is a new handle owned by the guard below.
        let h = unsafe {
            OpenProcess(
                PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
                false,
                pid,
            )
        }
        .map_err(io::Error::from)?;
        // SAFETY: `h` was just returned by OpenProcess and nothing else owns it.
        Ok(Self(unsafe { OwnedHandle::from_raw_handle(h.0) }))
    }

    /// True when the process has ended (or the question cannot be answered).
    pub(crate) fn exited(&self) -> bool {
        // SAFETY: the handle is valid while `self` holds it; it was opened with SYNCHRONIZE.
        unsafe { WaitForSingleObject(raw(&self.0), 0) != WAIT_TIMEOUT }
    }

    /// Creation time as the 64 bit `FILETIME` value.
    pub(crate) fn creation_time(&self) -> Option<u64> {
        let mut t = [FILETIME::default(); 4];
        let [created, exit, kernel, user] = &mut t;
        // SAFETY: four valid out slots; the handle has query rights.
        unsafe { GetProcessTimes(raw(&self.0), created, exit, kernel, user) }.ok()?;
        Some(u64::from(created.dwHighDateTime) << 32 | u64::from(created.dwLowDateTime))
    }

    /// The full Win32 path of the executable; `None` when it cannot be read whole.
    pub(crate) fn image_path(&self) -> Option<Vec<u16>> {
        let mut buf = vec![0u16; PATH_UNITS];
        let mut len = u32::try_from(buf.len()).ok()?;
        // SAFETY: `buf` holds `len` u16s and outlives the call; `len` is a valid in/out slot.
        unsafe {
            QueryFullProcessImageNameW(
                raw(&self.0),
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

    fn token(&self) -> Option<OwnedHandle> {
        let mut token = HANDLE::default();
        // SAFETY: valid process handle and out slot.
        unsafe { OpenProcessToken(raw(&self.0), TOKEN_QUERY, &mut token) }.ok()?;
        // SAFETY: OpenProcessToken just returned this handle; the guard closes it once.
        Some(unsafe { OwnedHandle::from_raw_handle(token.0) })
    }

    pub(crate) fn user_sid(&self) -> Option<String> {
        token_user_sid(&self.token()?).ok()
    }

    /// The RID of the integrity level (0x2000 medium, 0x3000 high).
    pub(crate) fn integrity(&self) -> Option<u32> {
        let buf = token_info(&self.token()?, TokenIntegrityLevel).ok()?;
        // SAFETY: the buffer was filled with a TOKEN_MANDATORY_LABEL and is aligned like u64.
        let sid = unsafe { (*buf.as_ptr().cast::<TOKEN_MANDATORY_LABEL>()).Label.Sid };
        last_sub_authority(sid)
    }

    pub(crate) fn app_container(&self) -> Option<bool> {
        let buf = token_info(&self.token()?, TokenIsAppContainer).ok()?;
        // A DWORD at the start of the buffer.
        buf.first().map(|v| v & u64::from(u32::MAX) != 0)
    }
}

fn last_sub_authority(sid: PSID) -> Option<u32> {
    // SAFETY: `sid` is a valid SID inside a live token information buffer.
    let count = unsafe { GetSidSubAuthorityCount(sid) };
    if count.is_null() {
        return None;
    }
    // SAFETY: the returned pointer points into the SID.
    let last = u32::from(unsafe { *count }).checked_sub(1)?;
    // SAFETY: `last` is below the sub authority count of the SID.
    let p = unsafe { GetSidSubAuthority(sid, last) };
    if p.is_null() {
        return None;
    }
    // SAFETY: a non-null result points at that sub authority inside the SID.
    Some(unsafe { *p })
}

/// The Windows session a process belongs to.
pub(crate) fn session_of(pid: u32) -> Option<u32> {
    let mut session = 0u32;
    // SAFETY: valid out slot.
    unsafe { ProcessIdToSessionId(pid, &mut session) }.ok()?;
    Some(session)
}

/// Whether two Windows paths are the same text under the system's ordinal, case-ignoring rule.
pub(crate) fn same_path(a: &[u16], b: &[u16]) -> bool {
    // Nothing is the same as an empty path, not even another one.
    // SAFETY: both slices are valid for their lengths, which the binding passes along.
    !a.is_empty() && unsafe { CompareStringOrdinal(a, b, true) == CSTR_EQUAL }
}

/// The owner SID of a kernel object we hold with `READ_CONTROL`.
pub(crate) fn owner_sid(handle: &OwnedHandle) -> Option<String> {
    let mut owner = PSID::default();
    let mut sd = PSECURITY_DESCRIPTOR::default();
    // SAFETY: valid handle and out slots; the descriptor returned in `sd` is freed below.
    let r = unsafe {
        GetSecurityInfo(
            raw(handle),
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            Some(&mut owner),
            None,
            None,
            None,
            Some(&mut sd),
        )
    };
    if r.0 != 0 {
        return None;
    }
    let mut s = PWSTR::null();
    // SAFETY: `owner` points into `sd`, still allocated; `s` is a valid out slot.
    let converted = unsafe { ConvertSidToStringSidW(owner, &mut s) };
    let text = if converted.is_ok() {
        // SAFETY: on success `s` is a NUL-terminated wide string, copied before it is freed.
        unsafe { s.to_string() }.ok()
    } else {
        None
    };
    local_free(s.0.cast());
    local_free(sd.0);
    text
}

/// `N` bytes from the system random generator.
pub(crate) fn random_bytes<const N: usize>() -> io::Result<[u8; N]> {
    let mut b = [0u8; N];
    // SAFETY: `b` is writable for its length; no algorithm handle with the system-preferred flag.
    let status = unsafe { BCryptGenRandom(None, &mut b, BCRYPT_USE_SYSTEM_PREFERRED_RNG) };
    if status.0 == 0 {
        Ok(b)
    } else {
        Err(io::Error::other("the system random generator failed"))
    }
}
