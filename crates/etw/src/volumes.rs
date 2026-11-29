//! Build the volume -> disk map (`IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS`).

use diskwatch_core::VolumeMap;
use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, HANDLE, MAX_PATH};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FindFirstVolumeW, FindNextVolumeW, FindVolumeClose,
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
    map
}

fn add_volume(map: &mut VolumeMap, guid_path: &[u16]) {
    let len = guid_path
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(guid_path.len());
    let guid = &guid_path[..len]; // `\\?\Volume{...}\`
    let Some(disks) = disk_extents(guid) else {
        return;
    };
    if disks.is_empty() {
        return;
    }
    // Device name, e.g. `\Device\HarddiskVolume3`, via QueryDosDevice("Volume{...}").
    let mut device_name: Option<String> = None;
    let trimmed = guid.strip_prefix(&[b'\\' as u16, b'\\' as u16, b'?' as u16, b'\\' as u16]);
    if let Some(dev_key) = trimmed {
        let mut key: Vec<u16> = dev_key.to_vec();
        while key.last() == Some(&(b'\\' as u16)) {
            key.pop();
        }
        key.push(0);
        let mut buf = [0u16; 1024];
        // SAFETY: `key` is NUL-terminated; `buf` is writable with its length passed.
        let n = unsafe { QueryDosDeviceW(PCWSTR(key.as_ptr()), Some(&mut buf)) };
        if n > 0 {
            let end = buf.iter().position(|&c| c == 0).unwrap_or(0);
            let dev = String::from_utf16_lossy(&buf[..end]);
            map.insert(&dev, disks.clone());
            device_name = Some(dev);
        }
    }
    // Drive letters / mount points.
    let mut zero_term: Vec<u16> = guid.to_vec();
    zero_term.push(0);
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
            if s.len() == 3 && s.ends_with(":\\") {
                map.insert(&s[..2], disks.clone());
                if let Some(dev) = &device_name {
                    map.insert_letter(dev, &s[..2]);
                }
            }
        }
    }
}

fn disk_extents(guid_path: &[u16]) -> Option<Vec<u32>> {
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

fn query_extents(handle: HANDLE) -> Option<Vec<u32>> {
    // u64 elements give 8-byte alignment for `VOLUME_DISK_EXTENTS`.
    let mut buf = vec![0u64; 512]; // 4 KiB: room for ~100 extents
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
    let n = u32::try_from(buf[0] & 0xFFFF_FFFF).ok()?; // NumberOfDiskExtents (first u32)
    let n = usize::try_from(n).ok()?;
    // Header is 8 bytes (u32 count + padding); each extent follows at 8-byte alignment.
    let ext_size = std::mem::size_of::<DISK_EXTENT>();
    let needed = 8usize.checked_add(n.checked_mul(ext_size)?)?;
    if needed > usize::try_from(size).ok()? || usize::try_from(returned).ok()? < needed {
        return None;
    }
    let base = buf.as_ptr().cast::<u8>();
    let mut disks = Vec::new();
    for i in 0..n {
        let off = 8 + i * ext_size;
        // SAFETY: `off + ext_size <= needed <= size`, inside `buf`; `DISK_EXTENT` is 8-aligned
        // and every bit pattern is valid for its integer fields.
        let ext = unsafe { &*base.add(off).cast::<DISK_EXTENT>() };
        if !disks.contains(&ext.DiskNumber) {
            disks.push(ext.DiskNumber);
        }
    }
    Some(disks)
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
}
