//! Build the volume -> disk map (`IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS`).

use diskwatch_core::target::kind_from_drive_type;
use diskwatch_core::{VolumeKind, VolumeMap};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, HANDLE, MAX_PATH};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FindFirstVolumeW, FindNextVolumeW, FindVolumeClose, GetDriveTypeW,
    GetVolumePathNamesForVolumeNameW, QueryDosDeviceW, FILE_SHARE_READ, FILE_SHARE_WRITE,
    OPEN_EXISTING,
};
use windows::Win32::System::Ioctl::DISK_EXTENT;
use windows::Win32::System::IO::DeviceIoControl;

/// `IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS` (CTL_CODE(IOCTL_VOLUME_BASE 'V', 0, METHOD_BUFFERED, FILE_ANY_ACCESS)).
const IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS: u32 = 0x0056_0000;

/// Enumerate local volumes and map each (device name and drive letters) to its disk numbers.
/// Volumes that cannot be queried (CD-ROM, offline, access denied) are skipped.
pub fn build_volume_map() -> VolumeMap {
    let mut map = VolumeMap::new();
    let mut name = [0u16; MAX_PATH as usize + 1];
    // SAFETY: `name` is a writable buffer whose length is passed alongside.
    let Ok(find) = (unsafe { FindFirstVolumeW(&mut name) }) else {
        return map;
    };
    loop {
        add_volume(&mut map, &name);
        // SAFETY: `find` is a live search handle and `name` is writable.
        if unsafe { FindNextVolumeW(find, &mut name) }.is_err() {
            break;
        }
    }
    // SAFETY: `find` came from `FindFirstVolumeW` and is closed once.
    unsafe {
        let _ = FindVolumeClose(find);
    }
    mark_letters_without_a_disk(&mut map, drive_kind);
    map
}

/// True when the drive letter `path` starts with is a fixed local disk (`DRIVE_FIXED`). Only
/// the letter is looked at: the file itself is not touched.
pub fn is_fixed_drive(path: &str) -> bool {
    let Some(letter) = path.chars().next().filter(char::is_ascii_alphabetic) else {
        return false;
    };
    let root: Vec<u16> = wide_nul(&format!("{letter}:\\"));
    drive_kind(&root) == VolumeKind::Local
}

/// `s` as UTF-16 with the terminating NUL the Win32 calls want.
fn wide_nul(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// `GetDriveTypeW` of a NUL-terminated root (`C:\` or `\\?\Volume{...}\`) as a kind.
fn drive_kind(root: &[u16]) -> VolumeKind {
    debug_assert_eq!(root.last(), Some(&0));
    // SAFETY: `root` is NUL-terminated and outlives the call; the call only reads the string.
    let drive_type = unsafe { GetDriveTypeW(PCWSTR(root.as_ptr())) };
    kind_from_drive_type(drive_type)
}

/// Whether the drive letter `letter` (`b'D'`) stands for a network share.
pub fn is_network_letter(letter: u8) -> bool {
    drive_kind(&wide_nul(&format!("{}:\\", char::from(letter)))) == VolumeKind::Network
}

/// Drive letters that no local volume owns but that exist: a mapped network drive, a RAM disk
/// or an optical drive. Their I/O has no physical disk, so the decoder counts it as not
/// attributable (D70) instead of calling it just "unmapped". `kind_of` is asked with the
/// NUL-terminated root of each letter the map has no disk for (`drive_kind`; a fake in tests).
fn mark_letters_without_a_disk(map: &mut VolumeMap, kind_of: impl Fn(&[u16]) -> VolumeKind) {
    for letter in b'A'..=b'Z' {
        let name = format!("{}:", char::from(letter));
        if map.disk_for_path(&format!("{name}\\")).is_some() {
            continue;
        }
        let kind = kind_of(&wide_nul(&format!("{name}\\")));
        if kind.is_off_disk() {
            map.mark_unattributed(&name, kind);
        }
    }
}

fn add_volume(map: &mut VolumeMap, guid_path: &[u16]) {
    let len = guid_path
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(guid_path.len());
    let guid = &guid_path[..len]; // `\\?\Volume{...}\`
    let Some(spans) = disk_extents(guid) else {
        return;
    };
    let disks = distinct_disks(&spans);
    if disks.is_empty() {
        return;
    }
    let mut zero_term: Vec<u16> = guid.to_vec();
    zero_term.push(0);
    let kind = drive_kind(&zero_term);
    // Device name, e.g. `\Device\HarddiskVolume3`, via QueryDosDevice("Volume{...}").
    let device_name = dos_device_key(guid).and_then(|key| {
        let mut buf = [0u16; 1024];
        // SAFETY: `key` is NUL-terminated; `buf` is writable with its length passed.
        let n = unsafe { QueryDosDeviceW(PCWSTR(key.as_ptr()), Some(&mut buf)) };
        queried_device(n, &buf)
    });
    if let Some(dev) = &device_name {
        map.insert_with_kind(dev, disks.clone(), kind);
        map.insert_spans(dev, &spans);
    }
    // Drive letters / mount points.
    let mut names = vec![0u16; 1024];
    let mut returned = 0u32;
    // SAFETY: `zero_term` is NUL-terminated; `names` is writable and `returned` a valid out-pointer.
    let ok = unsafe {
        GetVolumePathNamesForVolumeNameW(
            PCWSTR(zero_term.as_ptr()),
            Some(&mut names),
            &mut returned,
        )
    };
    if ok.is_ok() {
        for part in names.split(|&c| c == 0).filter(|p| !p.is_empty()) {
            let s = String::from_utf16_lossy(part);
            // Only plain drive roots (`C:\`) are useful as path prefixes.
            if is_drive_root(&s) {
                map.insert_with_kind(&s[..2], disks.clone(), kind);
                if device_name.is_none() {
                    // no device name to key the spans by: the letter does it
                    map.insert_spans(&s[..2], &spans);
                }
                if let Some(dev) = &device_name {
                    map.insert_letter(dev, &s[..2]);
                }
            }
        }
    }
}

/// The `QueryDosDeviceW` name of a volume GUID path: `\\?\Volume{...}\` -> `Volume{...}` with a
/// NUL. `None` for a path of another form.
fn dos_device_key(guid: &[u16]) -> Option<Vec<u16>> {
    const BACKSLASH: u16 = b'\\' as u16;
    let mut key = guid
        .strip_prefix(&[BACKSLASH, BACKSLASH, b'?' as u16, BACKSLASH])?
        .to_vec();
    while key.last() == Some(&BACKSLASH) {
        key.pop();
    }
    key.push(0);
    Some(key)
}

/// The first name in the answer of `QueryDosDeviceW`, which wrote `written` units (0: it failed).
fn queried_device(written: u32, buf: &[u16]) -> Option<String> {
    if written == 0 {
        return None;
    }
    let end = buf.iter().position(|&c| c == 0).unwrap_or(0);
    Some(String::from_utf16_lossy(&buf[..end]))
}

/// True for a plain drive root (`C:\`), not a folder mount point.
fn is_drive_root(path: &str) -> bool {
    path.len() == 3 && path.ends_with(":\\")
}

/// The extents of a volume: `(disk, start offset, length)` in bytes.
fn disk_extents(guid_path: &[u16]) -> Option<Vec<(u32, u64, u64)>> {
    // Open `\\?\Volume{...}` without the trailing backslash, with no access rights.
    let mut path: Vec<u16> = guid_path.to_vec();
    while path.last() == Some(&(b'\\' as u16)) {
        path.pop();
    }
    path.push(0);
    // SAFETY: `path` is NUL-terminated; access 0 only allows querying device information.
    let handle = unsafe {
        CreateFileW(
            PCWSTR(path.as_ptr()),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            Default::default(),
            None,
        )
    }
    .ok()?;
    let result = query_extents(handle);
    // SAFETY: `handle` was opened above and is closed exactly once.
    unsafe {
        let _ = CloseHandle(handle);
    }
    result
}

fn query_extents(handle: HANDLE) -> Option<Vec<(u32, u64, u64)>> {
    // u64 elements give 8-byte alignment for `VOLUME_DISK_EXTENTS`.
    let mut buf = vec![0u64; 512]; // 4 KB: room for ~100 extents
    let mut returned = 0u32;
    let size = u32::try_from(buf.len().checked_mul(8)?).ok()?;
    // SAFETY: `buf` is a writable buffer of `size` bytes; no input buffer is used.
    unsafe {
        DeviceIoControl(
            handle,
            IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS,
            None,
            0,
            Some(buf.as_mut_ptr().cast()),
            size,
            Some(&mut returned),
            None,
        )
    }
    .ok()?;
    parse_spans(&buf, usize::try_from(returned).ok()?)
}

/// The distinct disk numbers of some extents, in order.
fn distinct_disks(spans: &[(u32, u64, u64)]) -> Vec<u32> {
    let mut disks = Vec::new();
    for (disk, _, _) in spans {
        if !disks.contains(disk) {
            disks.push(*disk);
        }
    }
    disks
}

/// The distinct disk numbers of a `VOLUME_DISK_EXTENTS` answer of `returned` bytes in `buf`.
#[cfg(test)]
fn parse_extents(buf: &[u64], returned: usize) -> Option<Vec<u32>> {
    parse_spans(buf, returned).map(|s| distinct_disks(&s))
}

/// The extents of a `VOLUME_DISK_EXTENTS` answer of `returned` bytes in `buf`, as `(disk, start,
/// length)`; a negative offset or length counts as 0. `None` when the extents it announces do not
/// fit in the buffer or in what was returned.
fn parse_spans(buf: &[u64], returned: usize) -> Option<Vec<(u32, u64, u64)>> {
    let size = buf.len().checked_mul(8)?;
    // NumberOfDiskExtents is the first u32; the rest of the word is padding.
    let n = u32::try_from(buf.first()? & 0xFFFF_FFFF).ok()?;
    let n = usize::try_from(n).ok()?;
    // Header is 8 bytes (u32 count + padding); each extent follows at 8-byte alignment.
    let ext_size = std::mem::size_of::<DISK_EXTENT>();
    let needed = 8usize.checked_add(n.checked_mul(ext_size)?)?;
    if needed > size || returned < needed {
        return None;
    }
    let base = buf.as_ptr().cast::<u8>();
    let mut spans = Vec::new();
    for i in 0..n {
        let off = 8 + i * ext_size;
        // SAFETY: `off + ext_size <= needed <= size`, inside `buf`; `DISK_EXTENT` is 8-aligned
        // and every bit pattern is valid for its integer fields.
        let ext = unsafe { &*base.add(off).cast::<DISK_EXTENT>() };
        spans.push((
            ext.DiskNumber,
            u64::try_from(ext.StartingOffset).unwrap_or(0),
            u64::try_from(ext.ExtentLength).unwrap_or(0),
        ));
    }
    Some(spans)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The machine always has a system volume; its drive letter must map to some disk.
    #[test]
    fn system_drive_maps_to_a_disk() {
        let map = build_volume_map();
        let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
        assert!(
            map.disk_for_path(&format!("{drive}\\Windows")).is_some(),
            "system drive {drive} not mapped"
        );
    }

    #[test]
    fn only_letters_without_a_disk_and_of_an_off_disk_kind_are_marked() {
        let mut map = VolumeMap::new();
        map.insert("C:", vec![0]);
        let asked = std::cell::RefCell::new(Vec::new());
        mark_letters_without_a_disk(&mut map, |root| {
            assert_eq!(root.last(), Some(&0), "the root must be NUL-terminated");
            let name = String::from_utf16_lossy(&root[..root.len() - 1]);
            asked.borrow_mut().push(name.clone());
            match name.as_str() {
                r"C:\" | r"Z:\" => VolumeKind::Network,
                r"R:\" => VolumeKind::Virtual,
                r"D:\" => VolumeKind::Removable,
                r"E:\" => VolumeKind::Local,
                _ => VolumeKind::Unknown,
            }
        });
        let asked = asked.into_inner();
        // every letter but the mapped one, once
        assert_eq!(asked.len(), 25, "{asked:?}");
        assert!(!asked.iter().any(|a| a.starts_with('C')));
        assert!(asked.contains(&r"A:\".to_string()) && asked.contains(&r"Z:\".to_string()));
        let notes = map.notes();
        assert_eq!(notes["Z:"].kind, VolumeKind::Network);
        assert_eq!(notes["R:"].kind, VolumeKind::Virtual);
        assert_eq!(notes["D:"].kind, VolumeKind::Removable);
        assert_eq!(notes["C:"].kind, VolumeKind::Local);
        // local and unknown letters are not marked
        assert_eq!(notes.len(), 4, "{notes:?}");
        assert!(!map.target(r"Z:\f").attributed);
    }

    #[test]
    fn only_a_plain_drive_root_counts_as_a_drive_letter() {
        assert!(is_drive_root(r"C:\"));
        for no in ["", "C:", r"C:\mnt\", r"\\x", "abc", r"C:\x"] {
            assert!(!is_drive_root(no), "{no}");
        }
    }

    /// The system drive is a local volume with at least one disk behind it, never a network one.
    #[test]
    fn system_drive_has_a_note_with_a_disk_behind_it() {
        let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
        let notes = build_volume_map().notes();
        let n = notes
            .get(&drive.to_ascii_uppercase())
            .expect("system drive note");
        assert!(n.spans >= 1, "{n:?}");
        assert_ne!(n.kind, VolumeKind::Network);
        assert_ne!(n.kind, VolumeKind::Unknown);
    }

    #[test]
    fn drive_kind_asks_the_system_and_a_missing_drive_is_not_local() {
        let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
        let root: Vec<u16> = format!("{drive}\\")
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        assert_ne!(drive_kind(&root), VolumeKind::Unknown);
        // a root that cannot exist is "no root dir", which is not a kind we know
        let nothing: Vec<u16> = r"\\?\Volume{00000000-0000-0000-0000-000000000000}\"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        assert_eq!(drive_kind(&nothing), VolumeKind::Unknown);
    }

    fn utf16(text: &str) -> Vec<u16> {
        text.encode_utf16().collect()
    }

    #[test]
    fn the_device_key_is_the_volume_name_without_prefix_and_trailing_backslashes() {
        let key = |p: &str| dos_device_key(&utf16(p));
        assert_eq!(key(r"\\?\Volume{ab-1}\"), Some(utf16("Volume{ab-1}\0")));
        assert_eq!(key(r"\\?\Volume{ab-1}"), Some(utf16("Volume{ab-1}\0")));
        assert_eq!(key(r"\\?\a\b\\"), Some(utf16("a\\b\0")));
        assert_eq!(key(r"\\.\Volume{ab-1}\"), None);
        assert_eq!(key("C:\\"), None);
    }

    #[test]
    fn a_device_name_is_read_only_from_a_successful_query() {
        let buf = utf16("\\Device\\HarddiskVolume9\0other\0\0");
        for written in [1, 31] {
            assert_eq!(
                queried_device(written, &buf).as_deref(),
                Some(r"\Device\HarddiskVolume9")
            );
        }
        assert_eq!(queried_device(0, &buf), None);
    }

    /// A `VOLUME_DISK_EXTENTS` buffer of `words` words announcing `disks`, with junk in the
    /// padding after the count.
    fn extents(words: usize, disks: &[u32]) -> Vec<u64> {
        let per = std::mem::size_of::<DISK_EXTENT>() / 8;
        let mut buf = vec![0u64; words];
        buf[0] = 0xDEAD_BEEF_0000_0000 | disks.len() as u64;
        for (i, d) in disks.iter().enumerate() {
            let at = 1 + i * per;
            // DiskNumber is the first u32 of an extent; starting offset and length follow.
            buf[at] = u64::from(*d);
            buf[at + 1] = 1_000 + i as u64;
            buf[at + 2] = 2_000 + i as u64;
        }
        buf
    }

    #[test]
    fn extents_give_each_disk_once_in_order() {
        assert_eq!(std::mem::size_of::<DISK_EXTENT>(), 24);
        let buf = extents(32, &[7, 3, 7, 5]);
        assert_eq!(parse_extents(&buf, 8 + 4 * 24), Some(vec![7, 3, 5]));
        assert_eq!(parse_extents(&buf, 256), Some(vec![7, 3, 5]));
        assert_eq!(parse_extents(&extents(1, &[]), 8), Some(vec![]));
    }

    #[test]
    fn spans_carry_the_offset_and_length_of_every_extent() {
        let buf = extents(32, &[7, 3]);
        assert_eq!(
            parse_spans(&buf, 8 + 2 * 24),
            Some(vec![(7, 1_000, 2_000), (3, 1_001, 2_001)])
        );
        // a negative offset or length is not an extent of anything
        let mut neg = extents(32, &[1]);
        neg[2] = u64::MAX;
        neg[3] = u64::MAX;
        assert_eq!(parse_spans(&neg, 8 + 24), Some(vec![(1, 0, 0)]));
    }

    #[test]
    fn extents_must_fit_in_the_buffer_and_in_what_was_returned() {
        // two extents need 8 + 2 * 24 = 56 bytes = 7 words
        let exact = extents(7, &[1, 2]);
        assert_eq!(parse_extents(&exact, 56), Some(vec![1, 2]));
        assert_eq!(parse_extents(&exact, 55), None, "short answer");
        // a count the buffer cannot hold, whatever the system claims to have returned
        let mut lying = extents(7, &[1, 2]);
        lying[0] = 3;
        assert_eq!(parse_extents(&lying, 4096), None);
        assert_eq!(parse_extents(&[], 4096), None);
    }

    #[test]
    fn a_volume_or_handle_that_does_not_exist_has_no_extents() {
        let nothing = utf16(r"\\?\Volume{00000000-0000-0000-0000-000000000000}\");
        assert_eq!(disk_extents(&nothing), None);
        assert_eq!(query_extents(HANDLE::default()), None);
    }

    /// The map knows the device name behind the system drive too: ETW reports paths that way.
    #[test]
    fn the_device_path_of_the_system_drive_maps_like_its_letter() {
        let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
        let mut letter = utf16(&drive);
        letter.push(0);
        let mut buf = [0u16; 1024];
        // SAFETY: `letter` is NUL-terminated; `buf` is writable with its length passed.
        let n = unsafe { QueryDosDeviceW(PCWSTR(letter.as_ptr()), Some(&mut buf)) };
        let device = queried_device(n, &buf).expect("device of the system drive");
        let map = build_volume_map();
        let by_letter = map.disk_for_path(&format!("{drive}\\f"));
        assert!(by_letter.is_some());
        assert_eq!(map.disk_for_path(&format!("{device}\\f")), by_letter);
        assert_eq!(
            map.friendly_path(&format!("{device}\\f")),
            format!("{}\\f", drive.to_ascii_uppercase())
        );
    }
}
