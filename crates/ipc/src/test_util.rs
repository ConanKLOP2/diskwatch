//! Helpers shared by the Windows tests of this crate.

use crate::win::sec::local_free;
use std::time::{Duration, Instant};
use windows::core::PWSTR;
use windows::Win32::Foundation::HANDLE;
use windows::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
    SE_KERNEL_OBJECT,
};
use windows::Win32::Security::{OBJECT_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR};

/// Poll until `f` is true; panics after 30 seconds.
pub(crate) fn wait_until(what: &str, mut f: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(30);
    while !f() {
        assert!(Instant::now() < end, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// The parts `what` of a kernel object's security descriptor, in SDDL form, read back through
/// the OS.
pub(crate) fn sddl_of(handle: HANDLE, what: OBJECT_SECURITY_INFORMATION) -> String {
    let mut sd = PSECURITY_DESCRIPTOR::default();
    // SAFETY: valid handle; only the security descriptor out slot is requested.
    let err = unsafe {
        GetSecurityInfo(
            handle,
            SE_KERNEL_OBJECT,
            what,
            None,
            None,
            None,
            None,
            Some(&mut sd),
        )
    };
    assert_eq!(err.0, 0, "GetSecurityInfo failed: {}", err.0);
    let mut s = PWSTR::null();
    // SAFETY: `sd` was just returned by GetSecurityInfo; `s` is a valid out slot.
    unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            sd,
            SDDL_REVISION_1,
            what,
            &mut s,
            None,
        )
    }
    .unwrap();
    // SAFETY: `s` is a NUL-terminated string allocated by the call above.
    let out = unsafe { s.to_string() }.unwrap();
    local_free(s.0.cast());
    local_free(sd.0);
    out
}
