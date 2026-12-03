//! Naming and stale-session cleanup for the ETW sessions of diskwatch.
//!
//! Every [`crate::session::Collector`] owns a session called
//! `diskwatch-kernel-file-<pid>-<n>`, so several diskwatch processes (and several collectors in
//! one process) can trace at the same time. At start only sessions of dead owners are removed.

use std::collections::HashSet;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Mutex, MutexGuard};
use windows::Win32::Foundation::{CloseHandle, ERROR_INVALID_PARAMETER};
use windows::Win32::System::Diagnostics::Etw::{
    QueryAllTracesW, EVENT_TRACE_PROPERTIES, WNODE_FLAG_TRACED_GUID,
};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_FORMAT, PROCESS_QUERY_LIMITED_INFORMATION,
};

/// Prefix of every diskwatch kernel-file session; the bare prefix is the legacy fixed name.
pub const SESSION_PREFIX: &str = "diskwatch-kernel-file";
/// Image file names that count as a diskwatch process (compared ignoring ASCII case).
const DISKWATCH_IMAGES: [&str; 2] = ["diskwatch.exe", "diskwatch-gui.exe"];
/// `QueryAllTracesW` supports at most 64 sessions.
const MAX_SESSIONS: usize = 64;
/// Bytes reserved for each of the logger name and the log file name of one entry.
const NAME_BYTES: usize = 1024;

static NEXT_INSTANCE: AtomicU32 = AtomicU32::new(1);
/// Session names handed out by this process and not yet released: the only own-pid sessions
/// that count as live. Any other session carrying our pid is a leftover of an earlier process
/// that had the same pid.
static OWNED: Mutex<Option<HashSet<String>>> = Mutex::new(None);

fn owned_lock() -> MutexGuard<'static, Option<HashSet<String>>> {
    OWNED.lock().unwrap_or_else(|e| e.into_inner())
}

/// True when `name` was created by this process and not released yet.
pub fn is_owned_session(name: &str) -> bool {
    owned_lock().as_ref().is_some_and(|s| s.contains(name))
}

/// Forget `name` (its session is stopped).
pub fn release_session_name(name: &str) {
    if let Some(s) = owned_lock().as_mut() {
        s.remove(name);
    }
}

/// Hand every session name this process still owns to `stop`. The names stay registered: their
/// collectors release them when they are dropped. Returns what was handed over.
pub fn stop_owned_sessions(stop: &mut dyn FnMut(&str)) -> Vec<String> {
    let names: Vec<String> = owned_lock().iter().flatten().cloned().collect();
    for n in &names {
        stop(n);
    }
    names
}

/// Build the session name for `pid` and instance counter `n`.
pub fn session_name(pid: u32, n: u32) -> String {
    format!("{SESSION_PREFIX}-{pid}-{n}")
}

/// A fresh session name for this process: current pid plus a per-process counter.
pub fn next_session_name() -> String {
    let name = session_name(
        std::process::id(),
        NEXT_INSTANCE.fetch_add(1, Ordering::Relaxed),
    );
    owned_lock()
        .get_or_insert_with(HashSet::new)
        .insert(name.clone());
    name
}

/// What a trace session name says about its owner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionOwner {
    /// Not one of ours (different prefix): never touched.
    Foreign,
    /// The old fixed name `diskwatch-kernel-file`.
    Legacy,
    /// `diskwatch-kernel-file-<pid>-<n>`.
    Instance(u32),
    /// Has our prefix but not a form we know: left alone.
    Malformed,
}

/// Classify a session name. Never panics, whatever the input.
pub fn parse_session_owner(name: &str) -> SessionOwner {
    let Some(rest) = name.strip_prefix(SESSION_PREFIX) else {
        return SessionOwner::Foreign;
    };
    if rest.is_empty() {
        return SessionOwner::Legacy;
    }
    let Some(rest) = rest.strip_prefix('-') else {
        return SessionOwner::Malformed;
    };
    let Some((pid, n)) = rest.split_once('-') else {
        return SessionOwner::Malformed;
    };
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    if !digits(pid) || !digits(n) {
        return SessionOwner::Malformed;
    }
    match (pid.parse::<u32>(), n.parse::<u32>()) {
        (Ok(pid), Ok(_)) => SessionOwner::Instance(pid),
        _ => SessionOwner::Malformed,
    }
}

/// Decide which of `names` are stale diskwatch sessions that may be stopped.
///
/// * names without the diskwatch prefix and malformed names are never returned;
/// * `-<pid>-<n>` names are returned when `is_live_diskwatch_pid(pid)` is false (the process is
///   gone, or the pid was reused by another program);
/// * the legacy fixed name is returned only when no listed instance session has a live owner
///   (an old-version diskwatch may still use it; the OS-level caller uses
///   [`stale_session_names_with`] with a real process check instead).
pub fn stale_session_names<S: AsRef<str>>(
    names: &[S],
    is_live_diskwatch_pid: impl Fn(u32) -> bool,
) -> Vec<String> {
    let any_live = names.iter().any(|n| {
        matches!(parse_session_owner(n.as_ref()), SessionOwner::Instance(p) if is_live_diskwatch_pid(p))
    });
    stale_session_names_with(names, is_live_diskwatch_pid, any_live)
}

/// Like [`stale_session_names`], with the "a diskwatch process is running" fact given by the
/// caller; it decides the legacy name.
pub fn stale_session_names_with<S: AsRef<str>>(
    names: &[S],
    is_live_diskwatch_pid: impl Fn(u32) -> bool,
    diskwatch_running: bool,
) -> Vec<String> {
    names
        .iter()
        .map(AsRef::as_ref)
        .filter(|n| match parse_session_owner(n) {
            SessionOwner::Foreign | SessionOwner::Malformed => false,
            SessionOwner::Legacy => !diskwatch_running,
            SessionOwner::Instance(pid) => !is_live_diskwatch_pid(pid),
        })
        .map(str::to_string)
        .collect()
}

/// Like [`stale_session_names_with`], but a name for which `is_owned` is true (created by this
/// process and still in use) is never returned, whatever its pid says.
pub fn stale_session_names_owned<S: AsRef<str>>(
    names: &[S],
    is_live_diskwatch_pid: impl Fn(u32) -> bool,
    diskwatch_running: bool,
    is_owned: impl Fn(&str) -> bool,
) -> Vec<String> {
    stale_session_names_with(names, is_live_diskwatch_pid, diskwatch_running)
        .into_iter()
        .filter(|n| !is_owned(n))
        .collect()
}

fn is_diskwatch_image(file: &str) -> bool {
    DISKWATCH_IMAGES
        .iter()
        .any(|i| file.eq_ignore_ascii_case(i))
}

/// True when `pid` is a running diskwatch process. The current process always counts (its own
/// sessions are never stale). When the process exists but cannot be inspected the answer is
/// "live", so that nothing is stopped on doubt.
pub fn is_live_diskwatch_pid(pid: u32) -> bool {
    if pid == std::process::id() {
        return true;
    }
    // SAFETY: plain query-limited open of a process by id; the handle is closed below.
    let h = match unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) } {
        Ok(h) => h,
        // "invalid parameter" is what Windows answers for a pid that does not exist.
        Err(e) => return e.code() != ERROR_INVALID_PARAMETER.to_hresult(),
    };
    let mut buf = [0u16; 1024];
    let mut len = u32::try_from(buf.len()).unwrap_or(0);
    // SAFETY: `buf` is writable for `len` u16s; `len` is updated to the written length.
    let ok = unsafe {
        QueryFullProcessImageNameW(
            h,
            PROCESS_NAME_FORMAT(0),
            windows::core::PWSTR(buf.as_mut_ptr()),
            &mut len,
        )
    }
    .is_ok();
    // SAFETY: `h` was opened above and is closed exactly once.
    unsafe {
        let _ = CloseHandle(h);
    }
    if !ok {
        return true;
    }
    let n = usize::try_from(len).unwrap_or(0).min(buf.len());
    let full = String::from_utf16_lossy(&buf[..n]);
    is_diskwatch_image(full.rsplit('\\').next().unwrap_or(&full))
}

/// True when a process other than this one runs a diskwatch image.
fn other_diskwatch_running() -> bool {
    // SAFETY: a process snapshot has no preconditions; the handle is closed below.
    let Ok(snap) = (unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }) else {
        // Cannot tell: behave as if one runs, so the legacy session is left alone.
        return true;
    };
    let me = std::process::id();
    let mut entry = PROCESSENTRY32W {
        dwSize: u32::try_from(std::mem::size_of::<PROCESSENTRY32W>()).unwrap_or(0),
        ..Default::default()
    };
    let mut found = false;
    // SAFETY: `snap` is a valid snapshot and `entry.dwSize` is set.
    let mut more = unsafe { Process32FirstW(snap, &mut entry) }.is_ok();
    while more {
        let end = entry
            .szExeFile
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(entry.szExeFile.len());
        let file = String::from_utf16_lossy(&entry.szExeFile[..end]);
        if entry.th32ProcessID != me && is_diskwatch_image(&file) {
            found = true;
            break;
        }
        // SAFETY: same snapshot and entry as above.
        more = unsafe { Process32NextW(snap, &mut entry) }.is_ok();
    }
    // SAFETY: `snap` was opened above and is closed exactly once.
    unsafe {
        let _ = CloseHandle(snap);
    }
    found
}

/// Names of all running trace sessions of the system (at most 64, an API limit).
pub fn list_session_names() -> Vec<String> {
    let header = std::mem::size_of::<EVENT_TRACE_PROPERTIES>();
    let Some(stride) = header
        .checked_add(NAME_BYTES)
        .and_then(|s| s.checked_add(NAME_BYTES))
        .and_then(|s| s.checked_next_multiple_of(8))
    else {
        return Vec::new();
    };
    let Some(total) = stride.checked_mul(MAX_SESSIONS) else {
        return Vec::new();
    };
    let (Ok(stride_u32), Ok(header_u32), Some(Ok(log_off))) = (
        u32::try_from(stride),
        u32::try_from(header),
        header.checked_add(NAME_BYTES).map(u32::try_from),
    ) else {
        return Vec::new();
    };
    // u64 elements give the alignment the properties struct needs.
    let mut buf = vec![0u64; total / 8];
    let base = buf.as_mut_ptr().cast::<u8>();
    let mut ptrs = [std::ptr::null_mut::<EVENT_TRACE_PROPERTIES>(); MAX_SESSIONS];
    for (i, p) in ptrs.iter_mut().enumerate() {
        // SAFETY: `i < MAX_SESSIONS`, so `i * stride + stride <= total`: the slot lies inside
        // `buf` and is 8-byte aligned (`stride` is a multiple of 8).
        let slot = unsafe { base.add(i * stride) }.cast::<EVENT_TRACE_PROPERTIES>();
        // SAFETY: `slot` points at a zeroed, aligned, in-bounds properties struct.
        unsafe {
            (*slot).Wnode.BufferSize = stride_u32;
            (*slot).Wnode.Flags = WNODE_FLAG_TRACED_GUID;
            (*slot).LoggerNameOffset = header_u32;
            (*slot).LogFileNameOffset = log_off;
        }
        *p = slot;
    }
    let mut count = 0u32;
    // SAFETY: every pointer addresses a properly sized slot in `buf`, which outlives the call.
    let status = unsafe { QueryAllTracesW(&mut ptrs, &mut count) };
    if status.0 != 0 {
        return Vec::new();
    }
    let count = usize::try_from(count).unwrap_or(0).min(MAX_SESSIONS);
    // SAFETY: `base` covers `total` initialised bytes of `buf`; no other reference is live.
    let bytes = unsafe { std::slice::from_raw_parts(base, total) };
    let Some(field) = offset_of_logger_name() else {
        return Vec::new();
    };
    (0..count)
        .filter_map(|i| {
            let start = i.checked_mul(stride)?;
            let slot = bytes.get(start..start.checked_add(stride)?)?;
            // The OS reports the offset of this entry's logger name; check it before use.
            let end = field.checked_add(4)?;
            let off_bytes: [u8; 4] = slot.get(field..end)?.try_into().ok()?;
            let off = usize::try_from(u32::from_le_bytes(off_bytes)).ok()?;
            if off < header || off % 2 != 0 || off >= stride {
                return None;
            }
            let units: Vec<u16> = slot
                .get(off..)?
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .take_while(|&u| u != 0)
                .collect();
            Some(String::from_utf16_lossy(&units))
        })
        .collect()
}

/// Byte offset of `LoggerNameOffset` inside `EVENT_TRACE_PROPERTIES`.
fn offset_of_logger_name() -> Option<usize> {
    std::mem::offset_of!(EVENT_TRACE_PROPERTIES, LoggerNameOffset).into()
}

/// Stop every stale diskwatch session (see [`stale_session_names`]) through `stop`.
/// Returns the names handed to `stop`.
pub fn cleanup_stale_sessions(stop: &mut dyn FnMut(&str)) -> Vec<String> {
    let names = list_session_names();
    let running = names
        .iter()
        .any(|n| parse_session_owner(n) == SessionOwner::Legacy)
        && other_diskwatch_running();
    // Our own pid is live only through names this process registered: a session carrying our
    // pid that we did not create is a leftover of a crashed process whose pid was reused.
    let me = std::process::id();
    let stale = stale_session_names_owned(
        &names,
        |p| p != me && is_live_diskwatch_pid(p),
        running,
        is_owned_session,
    );
    for n in &stale {
        stop(n);
    }
    stale
}

#[cfg(test)]
mod tests {
    use super::*;

    fn live(pids: &'static [u32]) -> impl Fn(u32) -> bool {
        move |p| pids.contains(&p)
    }

    #[test]
    fn name_format_and_uniqueness() {
        assert_eq!(session_name(42, 7), "diskwatch-kernel-file-42-7");
        let a = next_session_name();
        let b = next_session_name();
        assert_ne!(a, b);
        let pid = std::process::id();
        assert!(a.starts_with(&format!("{SESSION_PREFIX}-{pid}-")));
        assert!(matches!(parse_session_owner(&a), SessionOwner::Instance(p) if p == pid));
    }

    #[test]
    fn parse_edge_cases() {
        use SessionOwner::*;
        assert_eq!(parse_session_owner(""), Foreign);
        assert_eq!(parse_session_owner("diskwatch-kernel-file"), Legacy);
        assert_eq!(
            parse_session_owner("diskwatch-kernel-file-12-3"),
            Instance(12)
        );
        assert_eq!(
            parse_session_owner("diskwatch-kernel-file-4294967295-0"),
            Instance(u32::MAX)
        );
        for bad in [
            "diskwatch-kernel-file-",
            "diskwatch-kernel-file--",
            "diskwatch-kernel-file-12",
            "diskwatch-kernel-file-12-",
            "diskwatch-kernel-file--3",
            "diskwatch-kernel-file-abc-1",
            "diskwatch-kernel-file-1-abc",
            "diskwatch-kernel-file-4294967296-1",
            "diskwatch-kernel-file-99999999999999999999999-1",
            "diskwatch-kernel-file-1-2-3",
            "diskwatch-kernel-file-+1-2",
            "diskwatch-kernel-file-\u{661}\u{662}-3",
            "diskwatch-kernel-file-1-2\u{0}",
            "diskwatch-kernel-fileX",
            "diskwatch-kernel-file\u{1F600}",
            "diskwatch-kernel-file-\u{e9}-1",
        ] {
            assert_eq!(parse_session_owner(bad), Malformed, "{bad:?}");
        }
        for foreign in [
            "Diskwatch-kernel-file-1-1",
            "x-diskwatch-kernel-file",
            "NT Kernel Logger",
            "\u{65e5}\u{672c}\u{8a9e}",
        ] {
            assert_eq!(parse_session_owner(foreign), Foreign, "{foreign:?}");
        }
    }

    #[test]
    fn live_pid_kept_dead_pid_stopped() {
        let names = ["diskwatch-kernel-file-10-1", "diskwatch-kernel-file-20-1"];
        assert_eq!(
            stale_session_names(&names, live(&[10])),
            vec!["diskwatch-kernel-file-20-1".to_string()]
        );
        assert_eq!(
            stale_session_names(&names, live(&[10, 20])),
            Vec::<String>::new()
        );
        assert_eq!(stale_session_names(&names, live(&[])).len(), 2);
    }

    #[test]
    fn pid_reuse_counts_as_dead() {
        // The closure is false for a pid whose image is not diskwatch: the session is stale.
        let names = ["diskwatch-kernel-file-777-1"];
        assert_eq!(stale_session_names(&names, |_| false).len(), 1);
    }

    #[test]
    fn legacy_rules() {
        let legacy = "diskwatch-kernel-file";
        // No diskwatch process anywhere: removed.
        assert_eq!(
            stale_session_names(&[legacy], live(&[])),
            vec![legacy.to_string()]
        );
        // A live instance session proves a diskwatch process runs: kept.
        let names = [legacy, "diskwatch-kernel-file-5-1"];
        assert!(stale_session_names(&names, live(&[5])).is_empty());
        // Only dead instances: legacy goes with them.
        assert_eq!(stale_session_names(&names, live(&[])).len(), 2);
        // Explicit fact from the OS-level caller.
        assert!(stale_session_names_with(&[legacy], |_| false, true).is_empty());
        assert_eq!(
            stale_session_names_with(&[legacy], |_| false, false).len(),
            1
        );
    }

    #[test]
    fn foreign_and_malformed_never_stopped() {
        let names = [
            "NT Kernel Logger",
            "EventLog-System",
            "other-diskwatch-kernel-file-1-1",
            "diskwatch-kernel-file-abc-1",
            "diskwatch-kernel-fileX",
            "",
        ];
        assert!(stale_session_names(&names, |_| false).is_empty());
        assert!(stale_session_names_with(&names, |_| false, false).is_empty());
    }

    #[test]
    fn owned_names_are_never_stale_but_leftovers_with_own_pid_are() {
        let me = 4242u32;
        let mine = "diskwatch-kernel-file-4242-2";
        let leftover = "diskwatch-kernel-file-4242-1";
        let names = [mine, leftover, "diskwatch-kernel-file-9-1"];
        // Own pid reported dead (as cleanup does) and only `mine` registered.
        let got = stale_session_names_owned(&names, |p| p != me && p == 9, false, |n| n == mine);
        assert_eq!(got, vec![leftover.to_string()]);
        // Nothing registered: both own-pid sessions are stale.
        let got = stale_session_names_owned(&names, |p| p == 9, false, |_| false);
        assert_eq!(got.len(), 2);
    }

    #[test]
    fn registry_tracks_handed_out_names() {
        let n = next_session_name();
        assert!(is_owned_session(&n));
        release_session_name(&n);
        assert!(!is_owned_session(&n));
        assert!(!is_owned_session("diskwatch-kernel-file-1-1000000"));
    }

    #[test]
    fn stopping_the_owned_sessions_names_only_ours() {
        let mine = next_session_name();
        let released = next_session_name();
        release_session_name(&released);
        let mut seen = Vec::new();
        let names = stop_owned_sessions(&mut |n| seen.push(n.to_string()));
        assert_eq!(seen, names);
        assert!(names.contains(&mine));
        assert!(!names.contains(&released));
        assert!(is_owned_session(&mine), "still registered");
        release_session_name(&mine);
    }

    #[test]
    fn image_names_match_case_insensitively() {
        assert!(is_diskwatch_image("DiskWatch.EXE"));
        assert!(is_diskwatch_image("diskwatch-gui.exe"));
        assert!(!is_diskwatch_image("diskwatch.exe.bak"));
        assert!(!is_diskwatch_image("notepad.exe"));
    }

    #[test]
    fn own_pid_is_live_and_absurd_pid_is_not() {
        assert!(is_live_diskwatch_pid(std::process::id()));
        assert!(!is_live_diskwatch_pid(u32::MAX - 1));
    }

    #[test]
    fn listing_does_not_panic_and_has_no_nul() {
        for n in list_session_names() {
            assert!(!n.contains('\0'));
        }
    }
}
