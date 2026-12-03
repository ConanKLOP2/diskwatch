//! Free and total space of a drive letter (`GetDiskFreeSpaceExW`).

use windows::core::PCWSTR;
use windows::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;

/// `(free bytes available to the caller, total bytes)` of a volume such as `C:`.
/// `None` when the volume cannot be read (no media, access denied, not a drive letter).
pub fn volume_space(letter: &str) -> Option<(u64, u64)> {
    let b = letter.as_bytes();
    if b.len() < 2 || !b[0].is_ascii_alphabetic() || b[1] != b':' {
        return None;
    }
    let root: Vec<u16> = format!("{}:\\", char::from(b[0].to_ascii_uppercase()))
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let (mut free, mut total) = (0u64, 0u64);
    // SAFETY: `root` is NUL-terminated and outlives the call; the two out-pointers are valid
    // `u64`s; the third (total free bytes) is not requested.
    unsafe {
        GetDiskFreeSpaceExW(
            PCWSTR(root.as_ptr()),
            Some(&mut free),
            Some(&mut total),
            None,
        )
    }
    .ok()?;
    Some((free.min(total), total))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_drive_has_space_and_garbage_is_rejected() {
        let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
        let (free, total) = volume_space(&drive).expect("system drive readable");
        assert!(total > 0 && free < total, "free {free} total {total}");
        // a lower-case letter is the same drive
        let lower = volume_space(&drive.to_ascii_lowercase()).expect("lower-case readable");
        assert_eq!(lower.1, total);
        assert_eq!(volume_space(""), None);
        assert_eq!(volume_space("C"), None);
        assert_eq!(volume_space("1:"), None);
        // a letter without the colon is not that drive
        assert_eq!(volume_space(&format!("{}x", &drive[..1])), None);
        assert_eq!(volume_space(r"\\server\share"), None);
    }
}
