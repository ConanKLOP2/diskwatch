//! Who may connect: the SID of the current user and the security descriptor built from it.

use std::io;
use std::os::windows::io::{FromRawHandle, OwnedHandle};
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{LocalFree, HLOCAL};
use windows::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::{
    GetTokenInformation, TokenElevation, TokenUser, PSECURITY_DESCRIPTOR, PSID,
    SECURITY_ATTRIBUTES, TOKEN_ELEVATION, TOKEN_INFORMATION_CLASS, TOKEN_QUERY, TOKEN_USER,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

/// What a client needs on the pipe: `FILE_GENERIC_READ | FILE_GENERIC_WRITE` without
/// `FILE_CREATE_PIPE_INSTANCE` (0x4, the append-data bit). No `WRITE_DAC`, no `WRITE_OWNER`.
pub(crate) const CLIENT_ACCESS: u32 = 0x0012_019F & !0x4;
/// `CLIENT_ACCESS` plus `FILE_CREATE_PIPE_INSTANCE`: what the server needs to add instances.
pub(crate) const SERVER_ACCESS: u32 = 0x0012_019F;

/// The token records read here are a few dozen bytes; refuse anything absurd.
const MAX_TOKEN_INFO_BYTES: u32 = 4096;

/// Free a `LocalAlloc` block (SID strings, security descriptors).
pub(crate) fn local_free(p: *mut core::ffi::c_void) {
    if !p.is_null() {
        // SAFETY: `p` was allocated by the system with LocalAlloc (documented for the
        // Convert* functions) and is freed exactly once by the caller.
        let _ = unsafe { LocalFree(Some(HLOCAL(p))) };
    }
}

/// The SID of the user this process runs as, in string form (`S-1-5-21-...`).
pub(crate) fn current_user_sid_string() -> io::Result<String> {
    let mut token = windows::Win32::Foundation::HANDLE::default();
    // SAFETY: the pseudo handle from GetCurrentProcess needs no closing; `token` is a valid out
    // slot.
    unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }
        .map_err(io::Error::from)?;
    // SAFETY: OpenProcessToken just returned this handle; the guard closes it once.
    let token = unsafe { OwnedHandle::from_raw_handle(token.0) };
    token_user_sid(&token)
}

/// One token information record, in a buffer aligned like `u64`.
pub(crate) fn token_info(
    token: &OwnedHandle,
    class: TOKEN_INFORMATION_CLASS,
) -> io::Result<Vec<u64>> {
    let th = super::io::raw(token);
    let mut needed: u32 = 0;
    // SAFETY: a size query: no buffer, `needed` is a valid out slot. The call is expected to
    // fail with "insufficient buffer" and report the size.
    let _ = unsafe { GetTokenInformation(th, class, None, 0, &mut needed) };
    // A fixed-size class does not report its size from a null buffer on every system.
    let needed = needed.max(4);
    if needed > MAX_TOKEN_INFO_BYTES {
        return Err(io::Error::other("unexpected token information size"));
    }
    let words = usize::try_from(needed.div_ceil(8)).map_err(io::Error::other)?;
    let mut buf = vec![0u64; words];
    let mut got: u32 = 0;
    // SAFETY: `buf` is at least `needed` bytes (words * 8 >= needed), properly aligned, and
    // outlives the call.
    unsafe { GetTokenInformation(th, class, Some(buf.as_mut_ptr().cast()), needed, &mut got) }
        .map_err(io::Error::from)?;
    Ok(buf)
}

/// The user SID of a token, in string form.
pub(crate) fn token_user_sid(token: &OwnedHandle) -> io::Result<String> {
    let buf = token_info(token, TokenUser)?;
    // SAFETY: the call above filled `buf` with a TOKEN_USER; its alignment is that of u64.
    let sid = unsafe { (*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    // SAFETY: `sid` points into `buf`, alive until the end of this function.
    unsafe { sid_to_string(sid) }
}

/// A SID in string form (`S-1-...`).
///
/// # Safety
/// `sid` must point to a SID that stays alive for the whole call.
pub(crate) unsafe fn sid_to_string(sid: PSID) -> io::Result<String> {
    let mut s = PWSTR::null();
    // SAFETY: `sid` is a live SID (the caller's contract); `s` is a valid out slot.
    unsafe { ConvertSidToStringSidW(sid, &mut s) }.map_err(io::Error::from)?;
    // SAFETY: on success `s` is a NUL-terminated wide string that we free right after copying.
    let out = unsafe { s.to_string() };
    local_free(s.0.cast());
    out.map_err(io::Error::other)
}

/// Whether this process runs with an elevated (full administrator) token.
pub(crate) fn is_elevated() -> bool {
    let mut token = windows::Win32::Foundation::HANDLE::default();
    // SAFETY: the pseudo handle needs no closing; `token` is a valid out slot.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }.is_err() {
        return false;
    }
    // SAFETY: OpenProcessToken just returned this handle; the guard closes it once.
    let token = unsafe { OwnedHandle::from_raw_handle(token.0) };
    let mut e = TOKEN_ELEVATION::default();
    let mut got: u32 = 0;
    // SAFETY: `e` is a TOKEN_ELEVATION and the size passed is exactly its size.
    let ok = unsafe {
        GetTokenInformation(
            super::io::raw(&token),
            TokenElevation,
            Some((&mut e as *mut TOKEN_ELEVATION).cast()),
            u32::try_from(size_of::<TOKEN_ELEVATION>()).unwrap_or(0),
            &mut got,
        )
    };
    ok.is_ok() && e.TokenIsElevated != 0
}

/// The pipe DACL as SDDL.
///
/// * The user: read and write, never `WRITE_DAC` / `WRITE_OWNER` / (when elevated)
///   `FILE_CREATE_PIPE_INSTANCE`.
/// * OWNER RIGHTS: `READ_CONTROL` only, so the owner does not get implicit `WRITE_DAC`.
/// * Creating further instances needs `FILE_CREATE_PIPE_INSTANCE` in this very DACL, and the
///   server itself needs it for instances 2 and up. Elevated, it is granted to
///   BUILTIN\Administrators only: the elevated server token has that group enabled, a plain
///   same-user process (the filtered token) has it deny-only, so it cannot add instances under
///   our name. Not elevated there is no privilege boundary to protect, so the user gets it.
pub(crate) fn sddl_for(sid: &str, elevated: bool) -> io::Result<String> {
    if !sid
        .bytes()
        .all(|b| b == b'S' || b == b'-' || b.is_ascii_digit())
    {
        return Err(io::Error::other("unexpected SID text"));
    }
    Ok(if elevated {
        format!(
            "D:(A;;0x{CLIENT_ACCESS:08x};;;{sid})(A;;0x{SERVER_ACCESS:08x};;;BA)(A;;0x00020000;;;OW)"
        )
    } else {
        format!("D:(A;;0x{SERVER_ACCESS:08x};;;{sid})(A;;0x00020000;;;OW)")
    })
}

/// The descriptor of the collector pipe (D75), as SDDL.
///
/// * Owner given explicitly (`BA` in the product): it is what the client verifies.
/// * Protected DACL: the user may read and write, never add an instance or rewrite the DACL;
///   OWNER RIGHTS is `READ_CONTROL` only.
/// * An explicit medium integrity label that forbids reading as well as writing up, so a low
///   integrity process of the same user cannot even open the pipe for reading.
pub(crate) fn collector_sddl(owner: &str, sid: &str) -> io::Result<String> {
    let plain = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b == b'S' || b == b'-' || b.is_ascii_digit())
    };
    if !plain(sid) || !(owner == "BA" || plain(owner)) {
        return Err(io::Error::other("unexpected SID text"));
    }
    Ok(format!(
        "O:{owner}D:P(A;;0x{CLIENT_ACCESS:08x};;;{sid})(A;;0x00020000;;;OW)S:(ML;;NWNR;;;ME)"
    ))
}

/// An owned security descriptor for `CreateNamedPipeW`, built from SDDL: [`sddl_for`] for the
/// bridge, [`collector_sddl`] for the collector.
pub(crate) struct PipeSecurity {
    sd: PSECURITY_DESCRIPTOR,
}

// SAFETY: the descriptor is immutable heap memory owned by this value; nothing mutates it.
unsafe impl Send for PipeSecurity {}
// SAFETY: see above; shared reads only.
unsafe impl Sync for PipeSecurity {}

impl PipeSecurity {
    /// The descriptor for this process: elevation decides who may create more instances.
    pub(crate) fn for_current_user() -> io::Result<Self> {
        Self::build(is_elevated())
    }

    /// `elevated` picks the SDDL, see [`sddl_for`]. Tests force it to model an elevated server.
    pub(crate) fn build(elevated: bool) -> io::Result<Self> {
        let sid = current_user_sid_string()?;
        Self::from_sddl(&sddl_for(&sid, elevated)?)
    }

    /// The descriptor an SDDL string describes.
    pub(crate) fn from_sddl(sddl: &str) -> io::Result<Self> {
        let sddl: Vec<u16> = sddl.encode_utf16().chain(Some(0)).collect();
        let mut sd = PSECURITY_DESCRIPTOR::default();
        // SAFETY: `sddl` is NUL-terminated and outlives the call; `sd` is a valid out slot.
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR(sddl.as_ptr()),
                SDDL_REVISION_1,
                &mut sd,
                None,
            )
        }
        .map_err(io::Error::from)?;
        Ok(Self { sd })
    }

    pub(crate) fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(0),
            lpSecurityDescriptor: self.sd.0,
            bInheritHandle: false.into(),
        }
    }
}

impl Drop for PipeSecurity {
    fn drop(&mut self) {
        local_free(self.sd.0);
    }
}
