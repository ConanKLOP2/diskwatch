//! Local wall-clock time through the Windows time-zone API (the pure part is in
//! `diskwatch_core::buildinfo`, which takes the offset as a parameter).

/// `(year, month, day, hour, minute, second)`.
pub type Parts = (u16, u16, u16, u16, u16, u16);

/// Local time fields of a Unix ms timestamp; `None` when the OS conversion fails.
pub fn local_parts(unix_ms: u64) -> Option<Parts> {
    #[cfg(windows)]
    {
        use windows::Win32::Foundation::{FILETIME, SYSTEMTIME};
        use windows::Win32::System::Time::{FileTimeToSystemTime, SystemTimeToTzSpecificLocalTime};
        // 100 ns ticks since 1601-01-01.
        let ticks = unix_ms
            .checked_mul(10_000)?
            .checked_add(116_444_736_000_000_000)?;
        let ft = FILETIME {
            dwLowDateTime: (ticks & 0xFFFF_FFFF) as u32,
            dwHighDateTime: (ticks >> 32) as u32,
        };
        let mut utc = SYSTEMTIME::default();
        let mut local = SYSTEMTIME::default();
        // SAFETY: both pointers refer to live, properly sized locals.
        unsafe {
            FileTimeToSystemTime(&ft, &mut utc).ok()?;
            SystemTimeToTzSpecificLocalTime(None, &utc, &mut local).ok()?;
        }
        Some((
            local.wYear,
            local.wMonth,
            local.wDay,
            local.wHour,
            local.wMinute,
            local.wSecond,
        ))
    }
    #[cfg(not(windows))]
    {
        let _ = unix_ms;
        None
    }
}

/// Seconds east of UTC at that instant (includes daylight saving), `None` when unknown.
pub fn offset_secs(unix_ms: u64) -> Option<i64> {
    let (y, mo, d, h, mi, s) = local_parts(unix_ms)?;
    let local = diskwatch_core::buildinfo::civil_to_secs(
        i64::from(y),
        u32::from(mo),
        u32::from(d),
        u32::from(h),
        u32::from(mi),
        u32::from(s),
    );
    local.checked_sub(i64::try_from(unix_ms / 1000).ok()?)
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn offset_is_a_plausible_zone() {
        let now = diskwatch_core::clock::now_ms();
        let off = offset_secs(now).expect("the OS knows the zone");
        // UTC-12 .. UTC+14 and a whole number of 15 minutes
        assert!((-12 * 3600..=14 * 3600).contains(&off), "{off}");
        assert_eq!(off % 900, 0, "{off}");
        // the offset agrees with the fields
        let (y, mo, d, h, mi, _) = local_parts(now).unwrap();
        let text = diskwatch_core::buildinfo::format_minute(now, off);
        assert_eq!(text, format!("{y:04}-{mo:02}-{d:02} {h:02}:{mi:02}"));
    }
}
