//! Who may connect: the SID of the current user and the security descriptor built from it.

use std::io;
use std::os::windows::io::{FromRawHandle, OwnedHandle};
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{LocalFree, HLOCAL};
use windows::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::{
    GetTokenInformation, TokenUser, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY,
    TOKEN_USER,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

/// A token user record is a few dozen bytes; refuse anything absurd.
const MAX_TOKEN_USER_BYTES: u32 = 4096;

/// Free a `LocalAlloc` block (SID strings, security descriptors).
fn local_free(p: *mut core::ffi::c_void) {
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
    let th = super::io::raw(&token);

    let mut needed: u32 = 0;
    // SAFETY: a size query: no buffer, `needed` is a valid out slot. The call is expected to
    // fail with "insufficient buffer" and report the size.
    let _ = unsafe { GetTokenInformation(th, TokenUser, None, 0, &mut needed) };
    if needed == 0 || needed > MAX_TOKEN_USER_BYTES {
        return Err(io::Error::other("unexpected token user size"));
    }
    let words = usize::try_from(needed.div_ceil(8)).map_err(io::Error::other)?;
    // u64 elements: the TOKEN_USER record needs pointer alignment.
    let mut buf = vec![0u64; words];
    let mut got: u32 = 0;
    // SAFETY: `buf` is at least `needed` bytes (words * 8 >= needed), properly aligned, and
    // outlives the call.
    unsafe {
        GetTokenInformation(
            th,
            TokenUser,
            Some(buf.as_mut_ptr().cast()),
            needed,
            &mut got,
        )
    }
    .map_err(io::Error::from)?;
    // SAFETY: the call above filled `buf` with a TOKEN_USER; its alignment is that of u64.
    let sid = unsafe { (*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    let mut s = PWSTR::null();
    // SAFETY: `sid` points into `buf`, alive here; `s` is a valid out slot.
    unsafe { ConvertSidToStringSidW(sid, &mut s) }.map_err(io::Error::from)?;
    // SAFETY: on success `s` is a NUL-terminated wide string that we free right after copying.
    let out = unsafe { s.to_string() };
    local_free(s.0.cast());
    out.map_err(io::Error::other)
}

/// The security attributes handed to `CreateNamedPipeW`: a DACL with exactly one ACE that grants
/// the current user all access. Nobody else (not Everyone, not Authenticated Users, not
/// ANONYMOUS) can open the pipe.
pub(crate) struct PipeSecurity {
    sd: PSECURITY_DESCRIPTOR,
}

// SAFETY: the descriptor is immutable heap memory owned by this value; nothing mutates it.
unsafe impl Send for PipeSecurity {}
// SAFETY: see above; shared reads only.
unsafe impl Sync for PipeSecurity {}

impl PipeSecurity {
    pub(crate) fn for_current_user() -> io::Result<Self> {
        let sid = current_user_sid_string()?;
        if !sid
            .bytes()
            .all(|b| b == b'S' || b == b'-' || b.is_ascii_digit())
        {
            return Err(io::Error::other("unexpected SID text"));
        }
        let sddl: Vec<u16> = format!("D:(A;;GA;;;{sid})")
            .encode_utf16()
            .chain(Some(0))
            .collect();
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
