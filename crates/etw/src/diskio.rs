//! Opt-in decoder of `Microsoft-Windows-Kernel-Disk` (DiskIo) events (D67).
//!
//! The provider reports what reaches the physical disk: the disk number, the transfer size, the
//! direction and the service time. File events carry no disk number and include reads the cache
//! answered; these events are the measured side of the reconciliation in `core::reconcile`.
//!
//! The decoder is a pure function over the event payload bytes (no session, no Windows). The
//! layout is the public manifest's `DiskRead` (id 10) and `DiskWrite` (id 11) template, versions
//! 0 to 3; every field is little endian and packed (ETW payloads have no padding):
//!
//! | offset      | field                | type    |
//! |-------------|----------------------|---------|
//! | 0           | `DiskNumber`         | u32     |
//! | 4           | `IrpFlags`           | u32     |
//! | 8           | `TransferSize`       | u32     |
//! | 12          | `Reserved`           | u32     |
//! | 16          | `ByteOffset`         | u64     |
//! | 24          | `FileObject`         | pointer |
//! | 24 + P      | `Irp`                | pointer |
//! | 24 + 2P     | `HighResResponseTime`| u64     |
//!
//! | 24 + 2P + 8 | `IssuingThreadId`    | u32     |
//!
//! `P` is the pointer size of the event (4 or 8). The thread is what D100 attributes an I/O to.
//! `HighResResponseTime` is read as session clock ticks (see `Decoder::new`); that is the
//! documented expectation, not something verified on a live machine (see D67).

use diskwatch_core::reconcile::PhysicalHistory;
use diskwatch_core::IoKind;
use std::sync::Mutex;

/// Provider GUID of `Microsoft-Windows-Kernel-Disk`.
pub const KERNEL_DISK_GUID: &str = "c7bde69a-e1e0-4177-b6ef-283ad1525271";
/// Match-any keyword mask for the provider: 0 means every keyword, so a keyword guessed wrong can
/// never silently turn the events off; the event id filters what is used.
pub const KERNEL_DISK_KEYWORDS: u64 = 0;
pub const EVENT_DISK_READ: u16 = 10;
pub const EVENT_DISK_WRITE: u16 = 11;

/// One disk transfer as the provider reported it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiskIoEvent {
    /// Physical disk number, the same numbering as `IoEvent::disk` and PDH.
    pub disk: u32,
    pub kind: IoKind,
    /// Bytes transferred (`TransferSize`).
    pub bytes: u64,
    /// Service time in microseconds, when the payload has it and the clock is known.
    pub service_us: Option<u64>,
    /// False when the event names no file object (metadata, paging, flushes).
    pub has_file: bool,
    /// The file object, 0 when there is none (D100: the key to the name of a file opened while
    /// the trace ran).
    pub file_object: u64,
    /// The thread that issued the I/O, when the payload has it (D100).
    pub thread: Option<u32>,
    /// Where on the disk it went (`ByteOffset`), which names the volume (D100).
    pub offset: u64,
}

/// Decode one DiskRead or DiskWrite payload. `ptr_size` is 4 or 8, `ticks_per_sec` the frequency
/// of the session clock. `None` for another event id, an unknown pointer size or a payload too
/// short to hold the disk number, size and file object; a payload without the response time
/// still decodes (`service_us` is `None`).
pub fn decode_disk_io(
    event_id: u16,
    ptr_size: usize,
    payload: &[u8],
    ticks_per_sec: u64,
) -> Option<DiskIoEvent> {
    let kind = match event_id {
        EVENT_DISK_READ => IoKind::Read,
        EVENT_DISK_WRITE => IoKind::Write,
        _ => return None,
    };
    if ptr_size != 4 && ptr_size != 8 {
        return None;
    }
    let disk = u32_at(payload, 0)?;
    let bytes = u64::from(u32_at(payload, 8)?);
    let file_object = uint_at(payload, 24, ptr_size)?;
    let irp_end = 24usize.checked_add(ptr_size.checked_mul(2)?)?;
    let service_us = u64_at(payload, irp_end).and_then(|t| ticks_to_us(t, ticks_per_sec));
    let thread = irp_end.checked_add(8).and_then(|at| u32_at(payload, at));
    Some(DiskIoEvent {
        disk,
        kind,
        bytes,
        service_us,
        has_file: file_object != 0,
        file_object,
        thread,
        offset: u64_at(payload, 16)?,
    })
}

/// Decode one event and count it in `history`. Returns false when the event was not a usable
/// DiskRead or DiskWrite (nothing is counted) or the history's lock is poisoned.
pub fn record_disk_io(
    history: &Mutex<PhysicalHistory>,
    event_id: u16,
    ptr_size: usize,
    payload: &[u8],
    ticks_per_sec: u64,
    now_ms: u64,
) -> bool {
    let Some(e) = decode_disk_io(event_id, ptr_size, payload, ticks_per_sec) else {
        return false;
    };
    match history.lock() {
        Ok(mut h) => {
            h.record(e.disk, now_ms, e.kind, e.bytes, e.has_file);
            true
        }
        Err(_) => false,
    }
}

/// Microseconds in `ticks` of a clock of `ticks_per_sec` (a zero frequency counts as 1);
/// `None` on overflow.
pub fn ticks_to_us(ticks: u64, ticks_per_sec: u64) -> Option<u64> {
    let us = u128::from(ticks).checked_mul(1_000_000)? / u128::from(ticks_per_sec.max(1));
    u64::try_from(us).ok()
}

fn bytes_at(b: &[u8], off: usize, len: usize) -> Option<&[u8]> {
    b.get(off..off.checked_add(len)?)
}

fn u32_at(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes_at(b, off, 4)?.try_into().ok()?))
}

fn u64_at(b: &[u8], off: usize) -> Option<u64> {
    Some(u64::from_le_bytes(bytes_at(b, off, 8)?.try_into().ok()?))
}

/// A 4 or 8 byte unsigned integer widened to u64.
fn uint_at(b: &[u8], off: usize, len: usize) -> Option<u64> {
    match len {
        4 => u32_at(b, off).map(u64::from),
        8 => u64_at(b, off),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A DiskRead/DiskWrite payload with the manifest layout.
    fn payload(disk: u32, size: u32, file_object: u64, resp: Option<u64>, ptr: usize) -> Vec<u8> {
        let mut p = Vec::new();
        p.extend_from_slice(&disk.to_le_bytes());
        p.extend_from_slice(&0x43u32.to_le_bytes()); // IrpFlags
        p.extend_from_slice(&size.to_le_bytes());
        p.extend_from_slice(&0u32.to_le_bytes()); // Reserved
        p.extend_from_slice(&0xAABB_CCDD_1122_3344u64.to_le_bytes()); // ByteOffset
        let put_ptr = |p: &mut Vec<u8>, v: u64| {
            if ptr == 8 {
                p.extend_from_slice(&v.to_le_bytes());
            } else {
                p.extend_from_slice(&(v as u32).to_le_bytes());
            }
        };
        put_ptr(&mut p, file_object);
        put_ptr(&mut p, 0xFFFF_8000_0000_1000); // Irp
        if let Some(r) = resp {
            p.extend_from_slice(&r.to_le_bytes());
            p.extend_from_slice(&1234u32.to_le_bytes()); // IssuingThreadId
        }
        p
    }

    const HZ: u64 = 10_000_000;

    #[test]
    fn read_event_64_bit() {
        let p = payload(3, 4096, 0xFFFF_8000_DEAD_BEEF, Some(25_000), 8);
        let e = decode_disk_io(EVENT_DISK_READ, 8, &p, HZ).unwrap();
        assert_eq!(
            e,
            DiskIoEvent {
                disk: 3,
                kind: IoKind::Read,
                bytes: 4096,
                service_us: Some(2_500),
                has_file: true,
                file_object: 0xFFFF_8000_DEAD_BEEF,
                thread: Some(1234),
                offset: 0xAABB_CCDD_1122_3344,
            }
        );
    }

    #[test]
    fn write_event_32_bit_pointers() {
        let p = payload(1, 65_536, 0x1234, Some(10), 4);
        let e = decode_disk_io(EVENT_DISK_WRITE, 4, &p, 1_000_000).unwrap();
        assert_eq!((e.disk, e.kind, e.bytes), (1, IoKind::Write, 65_536));
        assert_eq!(e.service_us, Some(10));
        assert!(e.has_file);
    }

    #[test]
    fn a_zero_file_object_means_no_file() {
        let p = payload(0, 512, 0, Some(1), 8);
        assert!(!decode_disk_io(EVENT_DISK_READ, 8, &p, HZ).unwrap().has_file);
        let p = payload(0, 512, 0, Some(1), 4);
        assert!(!decode_disk_io(EVENT_DISK_READ, 4, &p, HZ).unwrap().has_file);
        // only the low half set on a 32-bit event is still a file
        let p = payload(0, 512, 1, Some(1), 4);
        assert!(decode_disk_io(EVENT_DISK_READ, 4, &p, HZ).unwrap().has_file);
    }

    #[test]
    fn other_events_pointer_sizes_and_short_payloads_are_rejected() {
        let p = payload(0, 512, 7, Some(1), 8);
        assert_eq!(decode_disk_io(12, 8, &p, HZ), None);
        assert_eq!(decode_disk_io(0, 8, &p, HZ), None);
        assert_eq!(decode_disk_io(EVENT_DISK_READ, 0, &p, HZ), None);
        assert_eq!(decode_disk_io(EVENT_DISK_READ, 2, &p, HZ), None);
        assert_eq!(decode_disk_io(EVENT_DISK_READ, 16, &p, HZ), None);
        // every truncation up to the end of the file object is rejected
        let need = 24 + 8;
        for n in 0..need {
            assert_eq!(
                decode_disk_io(EVENT_DISK_READ, 8, &p[..n], HZ),
                None,
                "len {n}"
            );
        }
        assert!(decode_disk_io(EVENT_DISK_READ, 8, &p[..need], HZ).is_some());
        assert_eq!(decode_disk_io(EVENT_DISK_READ, 8, &[], HZ), None);
    }

    #[test]
    fn a_payload_without_the_response_time_still_decodes() {
        let p = payload(2, 100, 5, None, 8); // ends after the Irp
        let e = decode_disk_io(EVENT_DISK_READ, 8, &p, HZ).unwrap();
        assert_eq!((e.bytes, e.service_us), (100, None));
        // a response time cut in the middle is also just missing
        let mut q = payload(2, 100, 5, Some(77), 8);
        q.truncate(24 + 16 + 7);
        assert_eq!(
            decode_disk_io(EVENT_DISK_READ, 8, &q, HZ)
                .unwrap()
                .service_us,
            None
        );
        // exactly eight bytes of response time are enough
        q = payload(2, 100, 5, Some(77), 8);
        q.truncate(24 + 16 + 8);
        assert_eq!(
            decode_disk_io(EVENT_DISK_READ, 8, &q, 1_000_000)
                .unwrap()
                .service_us,
            Some(77)
        );
    }

    #[test]
    fn the_thread_follows_the_response_time_and_may_be_missing() {
        let p = payload(1, 8, 5, Some(9), 8);
        let e = decode_disk_io(EVENT_DISK_READ, 8, &p, HZ).unwrap();
        assert_eq!((e.thread, e.file_object), (Some(1234), 5));
        let p = payload(1, 8, 5, Some(9), 4);
        assert_eq!(
            decode_disk_io(EVENT_DISK_READ, 4, &p, HZ).unwrap().thread,
            Some(1234)
        );
        // cut inside the thread id, or before it: no thread, the rest still decodes
        let mut q = payload(1, 8, 5, Some(9), 8);
        q.truncate(24 + 16 + 8 + 3);
        let e = decode_disk_io(EVENT_DISK_READ, 8, &q, HZ).unwrap();
        assert_eq!((e.thread, e.service_us), (None, Some(0)));
        let q = payload(1, 8, 5, None, 8);
        assert_eq!(
            decode_disk_io(EVENT_DISK_READ, 8, &q, HZ).unwrap().thread,
            None
        );
    }

    #[test]
    fn the_size_is_the_transfer_size_not_another_field() {
        // disk, flags, size and offset all differ so a wrong offset shows
        let mut p = payload(9, 0x0102_0304, 1, Some(0), 8);
        p[4..8].copy_from_slice(&0x1111_1111u32.to_le_bytes());
        p[12..16].copy_from_slice(&0x2222_2222u32.to_le_bytes());
        let e = decode_disk_io(EVENT_DISK_WRITE, 8, &p, HZ).unwrap();
        assert_eq!((e.disk, e.bytes), (9, 0x0102_0304));
        assert_eq!(e.service_us, Some(0));
    }

    #[test]
    fn ticks_convert_to_microseconds_without_overflow() {
        assert_eq!(ticks_to_us(10_000, 10_000_000), Some(1_000));
        assert_eq!(ticks_to_us(5, 3_000_000), Some(1)); // 5/3 us truncates
        assert_eq!(ticks_to_us(7, 0), Some(7_000_000)); // zero frequency counts as 1 Hz
        assert_eq!(ticks_to_us(0, 10), Some(0));
        assert_eq!(ticks_to_us(u64::MAX, 1), None);
        assert_eq!(ticks_to_us(u64::MAX, 1_000_000), Some(u64::MAX));
        assert_eq!(ticks_to_us(u64::MAX, 10_000_000), Some(u64::MAX / 10));
    }

    #[test]
    fn the_provider_constants_match_the_manifest() {
        assert_eq!(KERNEL_DISK_GUID, "c7bde69a-e1e0-4177-b6ef-283ad1525271");
        assert_eq!((EVENT_DISK_READ, EVENT_DISK_WRITE), (10, 11));
        assert_eq!(KERNEL_DISK_KEYWORDS, 0);
    }

    #[test]
    fn recorded_events_land_in_the_history_by_disk_and_direction() {
        let h = Mutex::new(PhysicalHistory::new(0));
        let now = 5_000;
        let r = payload(2, 4096, 9, Some(1), 8);
        let w = payload(2, 512, 0, Some(1), 8);
        assert!(record_disk_io(&h, EVENT_DISK_READ, 8, &r, HZ, now));
        assert!(record_disk_io(&h, EVENT_DISK_WRITE, 8, &w, HZ, now));
        // a payload or event that does not decode counts nothing
        assert!(!record_disk_io(&h, 12, 8, &r, HZ, now));
        assert!(!record_disk_io(&h, EVENT_DISK_READ, 8, &r[..10], HZ, now));
        let win = h.lock().unwrap().window(2, 6_000, 3).unwrap();
        assert_eq!((win.read, win.write, win.no_file), (4096, 512, 512));
        // another disk saw nothing, but the provider is known to work
        let other = h.lock().unwrap().window(0, 6_000, 3).unwrap();
        assert_eq!((other.read, other.write), (0, 0));
    }

    #[test]
    fn a_poisoned_history_counts_nothing() {
        let h = std::sync::Arc::new(Mutex::new(PhysicalHistory::new(0)));
        let h2 = std::sync::Arc::clone(&h);
        let _ = std::thread::spawn(move || {
            let _g = h2.lock().unwrap();
            panic!("poison");
        })
        .join();
        let p = payload(0, 1, 1, Some(1), 8);
        assert!(!record_disk_io(&h, EVENT_DISK_READ, 8, &p, HZ, 1));
    }
}
