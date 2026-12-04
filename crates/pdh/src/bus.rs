//! Is a physical disk an NVMe drive? Asked of the storage stack (`IOCTL_STORAGE_QUERY_PROPERTY`,
//! `StorageDeviceProperty`) on `\\.\PhysicalDriveN`. Opening the drive with no access rights is
//! enough for this query, so it works without administrator rights.

use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows::Win32::System::Ioctl::{
    PropertyStandardQuery, StorageDeviceProperty, IOCTL_STORAGE_QUERY_PROPERTY,
    STORAGE_PROPERTY_QUERY,
};
use windows::Win32::System::IO::DeviceIoControl;

/// `STORAGE_BUS_TYPE::BusTypeNvme`.
const BUS_TYPE_NVME: u32 = 17;
/// Byte offset of `BusType` in `STORAGE_DEVICE_DESCRIPTOR`
/// (Version, Size, DeviceType, DeviceTypeModifier, RemovableMedia, CommandQueueing, then four
/// offsets, then `BusType`).
const BUS_TYPE_OFFSET: usize = 28;
/// Size of the answer buffer: the descriptor plus the strings it points to.
const ANSWER_BYTES: usize = 1024;

/// `Some(true)` for an NVMe drive, `Some(false)` for any other bus (SATA, USB, virtual, ...),
/// `None` when the drive cannot be asked (no such disk, access denied).
pub fn disk_is_nvme(disk: u32) -> Option<bool> {
    nvme_from_descriptor(&query_descriptor(disk)?)
}

/// Detection for several disks at once, in the same order.
pub fn detect_nvme(disks: &[u32]) -> Vec<Option<bool>> {
    disks.iter().map(|d| disk_is_nvme(*d)).collect()
}

/// The `BusType` field of a `STORAGE_DEVICE_DESCRIPTOR` held in `buf` (pure, bounds-checked).
fn nvme_from_descriptor(buf: &[u8]) -> Option<bool> {
    let bytes: [u8; 4] = buf
        .get(BUS_TYPE_OFFSET..BUS_TYPE_OFFSET + 4)?
        .try_into()
        .ok()?;
    // The descriptor's own `Size` field must cover the bus type, else the answer is junk.
    let size = u32::from_le_bytes(buf.get(4..8)?.try_into().ok()?);
    if (size as usize) < BUS_TYPE_OFFSET + 4 {
        return None;
    }
    Some(u32::from_le_bytes(bytes) == BUS_TYPE_NVME)
}

fn query_descriptor(disk: u32) -> Option<Vec<u8>> {
    let path: Vec<u16> = format!(r"\\.\PhysicalDrive{disk}")
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    // SAFETY: `path` is NUL-terminated and outlives the call. Zero access rights are requested
    // (a query handle), so nothing can be read or written through it.
    let handle = unsafe {
        CreateFileW(
            PCWSTR(path.as_ptr()),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )
    }
    .ok()?;
    let answer = ioctl_property(handle);
    // SAFETY: `handle` was returned by `CreateFileW` above and is closed exactly once.
    unsafe {
        let _ = CloseHandle(handle);
    }
    answer
}

fn ioctl_property(handle: HANDLE) -> Option<Vec<u8>> {
    let query = STORAGE_PROPERTY_QUERY {
        PropertyId: StorageDeviceProperty,
        QueryType: PropertyStandardQuery,
        AdditionalParameters: [0],
    };
    let mut out = vec![0u8; ANSWER_BYTES];
    let mut returned = 0u32;
    // SAFETY: the input is a valid `STORAGE_PROPERTY_QUERY` of the size passed, the output is a
    // writable buffer of `ANSWER_BYTES`, and `returned` is a valid out-pointer; no overlapped I/O.
    unsafe {
        DeviceIoControl(
            handle,
            IOCTL_STORAGE_QUERY_PROPERTY,
            Some(std::ptr::from_ref(&query).cast()),
            std::mem::size_of::<STORAGE_PROPERTY_QUERY>() as u32,
            Some(out.as_mut_ptr().cast()),
            ANSWER_BYTES as u32,
            Some(&mut returned),
            None,
        )
    }
    .ok()?;
    out.truncate(returned as usize);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A descriptor with the given size field and bus type, padded to `len` bytes.
    fn descriptor(size: u32, bus: u32, len: usize) -> Vec<u8> {
        let mut v = vec![0u8; len];
        v[4..8].copy_from_slice(&size.to_le_bytes());
        if len >= BUS_TYPE_OFFSET + 4 {
            v[BUS_TYPE_OFFSET..BUS_TYPE_OFFSET + 4].copy_from_slice(&bus.to_le_bytes());
        }
        v
    }

    #[test]
    fn parses_the_bus_type_and_rejects_truncated_or_inconsistent_answers() {
        assert_eq!(nvme_from_descriptor(&descriptor(40, 17, 64)), Some(true));
        assert_eq!(nvme_from_descriptor(&descriptor(40, 11, 64)), Some(false)); // SATA
        assert_eq!(nvme_from_descriptor(&descriptor(40, 7, 64)), Some(false)); // USB
        assert_eq!(
            nvme_from_descriptor(&descriptor(40, 17, 31)),
            None,
            "truncated"
        );
        assert_eq!(nvme_from_descriptor(&[]), None);
        assert_eq!(nvme_from_descriptor(&[0u8; 7]), None);
        // a descriptor whose Size ends exactly with the bus type covers it
        assert_eq!(nvme_from_descriptor(&descriptor(32, 17, 64)), Some(true));
        assert_eq!(nvme_from_descriptor(&descriptor(31, 17, 64)), None);
        // the Size field says the descriptor ends before the bus type: do not trust it
        assert_eq!(nvme_from_descriptor(&descriptor(24, 17, 64)), None);
    }

    #[test]
    fn an_absurd_disk_number_is_unknown_not_a_panic() {
        assert_eq!(disk_is_nvme(9999), None);
        assert_eq!(detect_nvme(&[]), Vec::<Option<bool>>::new());
    }

    #[test]
    fn several_disks_are_answered_one_each_in_order() {
        assert_eq!(detect_nvme(&[9999, 9998]), vec![None, None]);
        assert_eq!(detect_nvme(&[9999, 0]), vec![None, disk_is_nvme(0)]);
    }

    #[test]
    fn disk_zero_answers_on_a_real_machine() {
        // Which kind it is depends on the machine; it must answer, not fail, without admin.
        assert!(
            disk_is_nvme(0).is_some(),
            "PhysicalDrive0 could not be queried"
        );
    }
}
