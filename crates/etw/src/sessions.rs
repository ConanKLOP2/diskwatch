//! Naming and stale-session cleanup for the ETW sessions of diskwatch.
//!
//! Every [`crate::session::Collector`] owns a session called
//! `diskwatch-kernel-file-<pid>-<n>-<created>`, so several diskwatch processes (and several
//! collectors in one process) can trace at the same time. At start only sessions of dead owners
//! are removed. `<created>` is the creation time of the owning process: with the pid it names one
//! process, whatever its image file is called by now. Names without it (written by earlier
//! versions, or when the time cannot be read) are judged by the image file name.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Mutex, MutexGuard};
use windows::Win32::Foundation::{
    CloseHandle, ERROR_INVALID_PARAMETER, ERROR_MORE_DATA, FILETIME, HANDLE, STILL_ACTIVE,
};
use windows::Win32::System::Diagnostics::Etw::{
    QueryAllTracesW, EVENT_TRACE_PROPERTIES, WNODE_FLAG_TRACED_GUID,
};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::Threading::{
    GetCurrentProcess, GetExitCodeProcess, GetProcessTimes, OpenProcess,
    QueryFullProcessImageNameW, PROCESS_NAME_FORMAT, PROCESS_QUERY_LIMITED_INFORMATION,
};

/// Prefix of every diskwatch kernel-file session; the bare prefix is the legacy fixed name.
pub const SESSION_PREFIX: &str = "diskwatch-kernel-file";
/// Image file names that count as a diskwatch process (compared ignoring ASCII case).
const DISKWATCH_IMAGES: [&str; 2] = ["diskwatch.exe", "diskwatch-gui.exe"];
/// `QueryAllTracesW` supports at most 64 sessions.
const MAX_SESSIONS: usize = 64;
/// Bytes reserved for each of the logger name and the log file name of one entry.
pub(crate) const NAME_BYTES: usize = 1024;

static NEXT_INSTANCE: AtomicU32 = AtomicU32::new(1);
/// Session names handed out by this process and not yet released: the only own-pid sessions
/// that count as live. Any other session carrying our pid is a leftover of an earlier process
/// that had the same pid.
static OWNED: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());

fn owned_lock() -> MutexGuard<'static, BTreeSet<String>> {
    OWNED.lock().unwrap_or_else(|e| e.into_inner())
}

/// True when `name` was created by this process and not released yet.
pub fn is_owned_session(name: &str) -> bool {
    owned_lock().contains(name)
}

/// Forget `name` (its session is stopped).
pub fn release_session_name(name: &str) {
    owned_lock().remove(name);
}

/// Hand every session name this process still owns to `stop`. The names stay registered: their
/// collectors release them when they are dropped. Returns what was handed over.
pub fn stop_owned_sessions(stop: &mut dyn FnMut(&str)) -> Vec<String> {
    let names: Vec<String> = owned_lock().iter().cloned().collect();
    for n in &names {
        stop(n);
    }
    names
}

/// Build the session name for `pid`, instance counter `n` and the creation time of the process
/// (left out when it could not be read).
pub fn session_name(pid: u32, n: u32, created: Option<u64>) -> String {
    match created {
        Some(c) => format!("{SESSION_PREFIX}-{pid}-{n}-{c}"),
        None => format!("{SESSION_PREFIX}-{pid}-{n}"),
    }
}

/// A fresh session name for this process: current pid, a per-process counter and the creation
/// time of this process.
pub fn next_session_name() -> String {
    // SAFETY: the pseudo handle of the current process is always valid and is not closed.
    let me = unsafe { GetCurrentProcess() };
    let name = session_name(
        std::process::id(),
        NEXT_INSTANCE.fetch_add(1, Ordering::Relaxed),
        creation_time(me),
    );
    owned_lock().insert(name.clone());
    name
}

/// What a trace session name says about its owner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionOwner {
    /// Not one of ours (different prefix): never touched.
    Foreign,
    /// The old fixed name `diskwatch-kernel-file`.
    Legacy,
    /// `diskwatch-kernel-file-<pid>-<n>` with an optional `-<created>`.
    Instance { pid: u32, created: Option<u64> },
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
    let (n, created) = match n.split_once('-') {
        Some((n, created)) => (n, Some(created)),
        None => (n, None),
    };
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    if !digits(pid) || !digits(n) || !created.is_none_or(digits) {
        return SessionOwner::Malformed;
    }
    let (Ok(pid), Ok(_)) = (pid.parse::<u32>(), n.parse::<u32>()) else {
        return SessionOwner::Malformed;
    };
    match created.map(str::parse::<u64>).transpose() {
        Ok(created) => SessionOwner::Instance { pid, created },
        Err(_) => SessionOwner::Malformed,
    }
}

/// Decide which of `names` are stale diskwatch sessions that may be stopped.
///
/// * names without the diskwatch prefix and malformed names are never returned;
/// * `-<pid>-<n>[-<created>]` names are returned when `is_live_diskwatch_pid(pid, created)` is
///   false (the process is gone, or the pid was reused);
/// * the legacy fixed name is returned only when `diskwatch_running` is false (an old-version
///   diskwatch may still use it).
pub fn stale_session_names_with<S: AsRef<str>>(
    names: &[S],
    is_live_diskwatch_pid: impl Fn(u32, Option<u64>) -> bool,
    diskwatch_running: bool,
) -> Vec<String> {
    names
        .iter()
        .map(AsRef::as_ref)
        .filter(|n| match parse_session_owner(n) {
            SessionOwner::Foreign | SessionOwner::Malformed => false,
            SessionOwner::Legacy => !diskwatch_running,
            SessionOwner::Instance { pid, created } => !is_live_diskwatch_pid(pid, created),
        })
        .map(str::to_string)
        .collect()
}

/// Like [`stale_session_names_with`], but a name for which `is_owned` is true (created by this
/// process and still in use) is never returned, whatever its pid says.
pub fn stale_session_names_owned<S: AsRef<str>>(
    names: &[S],
    is_live_diskwatch_pid: impl Fn(u32, Option<u64>) -> bool,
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

/// True when the owner of a session still runs: with `created`, the process `pid` that was
/// created at that time, whatever its image is called; without it, a diskwatch image under `pid`.
/// The current process always counts (its own sessions are never stale). When the process exists
/// but cannot be inspected the answer is "live", so that nothing is stopped on doubt.
pub fn is_live_diskwatch_pid(pid: u32, created: Option<u64>) -> bool {
    if pid == std::process::id() {
        return true;
    }
    match created {
        Some(created) => is_same_running_process(created, process_run(pid)),
        None => is_live_diskwatch_image(pid),
    }
}

/// The rule for names without a creation time (and for the legacy ones).
fn is_live_diskwatch_image(pid: u32) -> bool {
    alive_or_doubt(process_image(pid), |file| is_diskwatch_image(&file))
}

/// Whether a process is alive, given what Windows said about it. Only a clear "no" is false:
/// when it cannot be told (access denied, no answer), the process is taken to be alive.
fn alive_or_doubt<T>(
    found: windows::core::Result<Option<T>>,
    alive: impl FnOnce(T) -> bool,
) -> bool {
    match found {
        // "invalid parameter" is what Windows answers for a pid that does not exist.
        Err(e) => e.code() != ERROR_INVALID_PARAMETER.to_hresult(),
        Ok(None) => true,
        Ok(Some(v)) => alive(v),
    }
}

/// What Windows says about one run of a process.
#[derive(Debug, Clone, Copy)]
struct ProcessRun {
    created: u64,
    exited: bool,
}

/// `found` is the answer of [`process_run`] for the owner pid: is it still the run that was
/// created at `created`? Only a clear "no" is false.
fn is_same_running_process(created: u64, found: windows::core::Result<Option<ProcessRun>>) -> bool {
    alive_or_doubt(found, |run| !run.exited && run.created == created)
}

/// Creation time (a `FILETIME` as one number) of the process behind `h`.
fn creation_time(h: HANDLE) -> Option<u64> {
    let mut created = FILETIME::default();
    let (mut exit, mut kernel, mut user) = (created, created, created);
    // SAFETY: `h` is a process handle with query rights; the four out-pointers are valid.
    unsafe { GetProcessTimes(h, &mut created, &mut exit, &mut kernel, &mut user) }.ok()?;
    Some((u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime))
}

/// Creation time and state of process `pid`: `Err` when the process cannot be opened, `Ok(None)`
/// when it is open but its times cannot be queried.
fn process_run(pid: u32) -> windows::core::Result<Option<ProcessRun>> {
    // SAFETY: plain query-limited open of a process by id; the handle is closed below.
    let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }?;
    let created = creation_time(h);
    let mut code = 0u32;
    // SAFETY: `h` was opened with query rights and `code` is a valid out-pointer.
    let answered = unsafe { GetExitCodeProcess(h, &mut code) }.is_ok();
    // SAFETY: `h` was opened above and is closed exactly once.
    unsafe {
        let _ = CloseHandle(h);
    }
    // An exited process stays openable while somebody holds a handle to it. No answer is doubt.
    let exited = answered && i32::from_ne_bytes(code.to_ne_bytes()) != STILL_ACTIVE.0;
    Ok(created.map(|created| ProcessRun { created, exited }))
}

/// The image file name of process `pid`: `Err` when the process cannot be opened, `Ok(None)`
/// when it is open but its image name cannot be queried.
pub(crate) fn process_image(pid: u32) -> windows::core::Result<Option<String>> {
    // SAFETY: plain query-limited open of a process by id; the handle is closed below.
    let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }?;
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
        return Ok(None);
    }
    let n = usize::try_from(len).unwrap_or(0).min(buf.len());
    let full = String::from_utf16_lossy(&buf[..n]);
    Ok(Some(full.rsplit('\\').next().unwrap_or(&full).to_string()))
}

/// True when a process other than `me` runs an image whose file name `matches`.
fn other_process_runs(me: u32, matches: impl Fn(&str) -> bool) -> bool {
    // SAFETY: a process snapshot has no preconditions; the handle is closed below.
    let Ok(snap) = (unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }) else {
        // Cannot tell: behave as if one runs, so the legacy session is left alone.
        return true;
    };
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
        if entry.th32ProcessID != me && matches(&file) {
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
    session_names(|slots, count| {
        // SAFETY: `session_names` passes pointers that each address a properly sized, initialised
        // properties slot which outlives the call, and `count` is a valid out-pointer.
        unsafe { QueryAllTracesW(slots, count) }.0
    })
}

/// [`list_session_names`] with the system call injected: `query` fills the slots, sets the count
/// and returns the Win32 status.
fn session_names(
    query: impl FnOnce(&mut [*mut EVENT_TRACE_PROPERTIES], &mut u32) -> u32,
) -> Vec<String> {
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
    // With more sessions than slots the call fills them all and returns ERROR_MORE_DATA.
    let status = query(&mut ptrs, &mut count);
    if status != 0 && status != ERROR_MORE_DATA.0 {
        return Vec::new();
    }
    let count = usize::try_from(count).unwrap_or(0).min(MAX_SESSIONS);
    // SAFETY: `base` covers `total` initialised bytes of `buf`; no other reference is live.
    let bytes = unsafe { std::slice::from_raw_parts(base, total) };
    let field = std::mem::offset_of!(EVENT_TRACE_PROPERTIES, LoggerNameOffset);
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

/// Stop every stale diskwatch session (see [`stale_session_names_with`]) through `stop`.
/// Returns the names handed to `stop`.
pub fn cleanup_stale_sessions(stop: &mut dyn FnMut(&str)) -> Vec<String> {
    cleanup_sessions(
        &list_session_names(),
        is_live_diskwatch_pid,
        || other_process_runs(std::process::id(), is_diskwatch_image),
        stop,
    )
}

/// [`cleanup_stale_sessions`] over the given session `names`, with the process checks injected.
/// `other_diskwatch_running` is only asked when the legacy session is among the names.
fn cleanup_sessions(
    names: &[String],
    is_live_diskwatch_pid: impl Fn(u32, Option<u64>) -> bool,
    other_diskwatch_running: impl FnOnce() -> bool,
    stop: &mut dyn FnMut(&str),
) -> Vec<String> {
    let running = names
        .iter()
        .any(|n| parse_session_owner(n) == SessionOwner::Legacy)
        && other_diskwatch_running();
    // Our own pid is live only through names this process registered: a session carrying our
    // pid that we did not create is a leftover of a crashed process whose pid was reused.
    let me = std::process::id();
    let stale = stale_session_names_owned(
        names,
        |p, created| p != me && is_live_diskwatch_pid(p, created),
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

    fn live(pids: &'static [u32]) -> impl Fn(u32, Option<u64>) -> bool {
        move |p, _| pids.contains(&p)
    }

    fn owner(pid: u32, created: Option<u64>) -> SessionOwner {
        SessionOwner::Instance { pid, created }
    }

    #[test]
    fn name_format_and_uniqueness() {
        assert_eq!(session_name(42, 7, None), "diskwatch-kernel-file-42-7");
        assert_eq!(
            session_name(42, 7, Some(u64::MAX)),
            "diskwatch-kernel-file-42-7-18446744073709551615"
        );
        let a = next_session_name();
        let b = next_session_name();
        assert_ne!(a, b);
        let pid = std::process::id();
        assert!(a.starts_with(&format!("{SESSION_PREFIX}-{pid}-")));
        // the creation time of this very process, as Windows reports it for our pid
        let created = process_run(pid).unwrap().expect("own times").created;
        assert!(created > 0);
        assert_eq!(parse_session_owner(&a), owner(pid, Some(created)));
        assert_eq!(parse_session_owner(&b), owner(pid, Some(created)));
    }

    #[test]
    fn parse_edge_cases() {
        use SessionOwner::*;
        assert_eq!(parse_session_owner(""), Foreign);
        assert_eq!(parse_session_owner("diskwatch-kernel-file"), Legacy);
        assert_eq!(
            parse_session_owner("diskwatch-kernel-file-12-3"),
            owner(12, None)
        );
        assert_eq!(
            parse_session_owner("diskwatch-kernel-file-4294967295-0"),
            owner(u32::MAX, None)
        );
        assert_eq!(
            parse_session_owner("diskwatch-kernel-file-12-3-456"),
            owner(12, Some(456))
        );
        assert_eq!(
            parse_session_owner("diskwatch-kernel-file-1-2-18446744073709551615"),
            owner(1, Some(u64::MAX))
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
            "diskwatch-kernel-file-1-2-3-4",
            "diskwatch-kernel-file-1-2-",
            "diskwatch-kernel-file-1--3",
            "diskwatch-kernel-file-1-2-x",
            "diskwatch-kernel-file-1-2-+3",
            "diskwatch-kernel-file-1-2-18446744073709551616",
            "diskwatch-kernel-file-1-2-\u{663}",
            "diskwatch-kernel-file-1-2-3\u{0}",
            "diskwatch-kernel-file-4294967296-1-3",
            "diskwatch-kernel-file-1-4294967296-3",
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
            stale_session_names_with(&names, live(&[10]), false),
            vec!["diskwatch-kernel-file-20-1".to_string()]
        );
        assert_eq!(
            stale_session_names_with(&names, live(&[10, 20]), false),
            Vec::<String>::new()
        );
        assert_eq!(stale_session_names_with(&names, live(&[]), false).len(), 2);
    }

    #[test]
    fn pid_reuse_counts_as_dead() {
        // The closure is false for a pid whose image is not diskwatch: the session is stale.
        let names = ["diskwatch-kernel-file-777-1"];
        assert_eq!(
            stale_session_names_with(&names, |_, _| false, false).len(),
            1
        );
    }

    #[test]
    fn legacy_rules() {
        let legacy = "diskwatch-kernel-file";
        // No diskwatch process anywhere: removed.
        assert_eq!(
            stale_session_names_with(&[legacy], |_, _| false, false),
            vec![legacy.to_string()]
        );
        // A diskwatch process runs: kept, and so is its live instance session.
        assert!(stale_session_names_with(&[legacy], |_, _| false, true).is_empty());
        let names = [legacy, "diskwatch-kernel-file-5-1"];
        assert!(stale_session_names_with(&names, live(&[5]), true).is_empty());
        // Only dead instances and nothing running: legacy goes with them.
        assert_eq!(stale_session_names_with(&names, live(&[]), false).len(), 2);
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
        assert!(stale_session_names_with(&names, |_, _| false, false).is_empty());
    }

    #[test]
    fn owned_names_are_never_stale_but_leftovers_with_own_pid_are() {
        let me = 4242u32;
        let mine = "diskwatch-kernel-file-4242-2";
        let leftover = "diskwatch-kernel-file-4242-1";
        let names = [mine, leftover, "diskwatch-kernel-file-9-1"];
        // Own pid reported dead (as cleanup does) and only `mine` registered.
        let got = stale_session_names_owned(&names, |p, _| p != me && p == 9, false, |n| n == mine);
        assert_eq!(got, vec![leftover.to_string()]);
        // Nothing registered: both own-pid sessions are stale.
        let got = stale_session_names_owned(&names, |p, _| p == 9, false, |_| false);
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
        for created in [None, Some(1)] {
            assert!(is_live_diskwatch_pid(std::process::id(), created));
            assert!(!is_live_diskwatch_pid(u32::MAX - 1, created));
        }
    }

    #[test]
    fn listing_does_not_panic_and_has_no_nul() {
        for n in list_session_names() {
            assert!(!n.contains('\0'));
        }
    }

    // ---- the session list, with a fake `QueryAllTracesW` ----

    const HEADER: u32 = std::mem::size_of::<EVENT_TRACE_PROPERTIES>() as u32;

    /// Writes `name` as the logger name of a slot, announced at byte offset `at` of the slot.
    fn put_session(slot: *mut EVENT_TRACE_PROPERTIES, at: u32, name: &str) {
        let units: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        // SAFETY: the slot is `BufferSize` bytes long and callers keep `at` plus the name inside
        // it; the bytes are copied one by one, so no alignment is needed.
        unsafe {
            (*slot).LoggerNameOffset = at;
            let to = slot.cast::<u8>().add(at as usize);
            for (i, b) in units.iter().flat_map(|u| u.to_le_bytes()).enumerate() {
                to.add(i).write(b);
            }
        }
    }

    #[test]
    fn the_query_gets_one_prepared_slot_per_possible_session() {
        let got = session_names(|slots, count| {
            assert_eq!(slots.len(), MAX_SESSIONS);
            let first = slots[0] as usize;
            // SAFETY: every slot was initialised by the code under test.
            let size = unsafe { (*slots[0]).Wnode.BufferSize } as usize;
            assert!(size >= HEADER as usize + 2 * NAME_BYTES && size % 8 == 0);
            for (i, &s) in slots.iter().enumerate() {
                assert_eq!(s as usize, first + i * size, "slot {i}");
                // SAFETY: as above.
                let p = unsafe { &*s };
                assert_eq!(p.Wnode.BufferSize as usize, size);
                assert_eq!(p.Wnode.Flags, WNODE_FLAG_TRACED_GUID);
                assert_eq!(p.LoggerNameOffset, HEADER);
                assert_eq!(p.LogFileNameOffset as usize, HEADER as usize + NAME_BYTES);
            }
            for (i, &s) in slots.iter().enumerate() {
                put_session(s, HEADER, &format!("session {i}"));
            }
            *count = u32::MAX; // more than there are slots: cut to the slots
            0
        });
        let want: Vec<String> = (0..MAX_SESSIONS).map(|i| format!("session {i}")).collect();
        assert_eq!(got, want);
    }

    #[test]
    fn only_the_reported_sessions_are_listed_and_a_failed_query_lists_none() {
        let listed = vec!["one", "two"];
        for (status, want) in [
            (0, listed.clone()),
            (ERROR_MORE_DATA.0, listed),
            (5, vec![]),
        ] {
            let got = session_names(|slots, count| {
                for (i, name) in ["one", "two", "three"].iter().enumerate() {
                    put_session(slots[i], HEADER, name);
                }
                *count = 2;
                status
            });
            assert_eq!(got, want, "status {status}");
        }
    }

    #[test]
    fn a_name_offset_outside_the_name_area_or_odd_is_not_followed() {
        let got = session_names(|slots, count| {
            // SAFETY: slot 0 was initialised by the code under test.
            let size = unsafe { (*slots[0]).Wnode.BufferSize };
            // inside the fixed header, odd, at the end of the slot, past it
            for (i, bad) in [HEADER - 20, HEADER + 1, size, size + 2].iter().enumerate() {
                // SAFETY: only the offset field of an initialised slot is written.
                unsafe { (*slots[i]).LoggerNameOffset = *bad };
            }
            put_session(slots[4], HEADER + 2, "shifted");
            *count = 5;
            0
        });
        assert_eq!(got, vec!["shifted".to_string()]);
    }

    #[test]
    fn running_sessions_have_names() {
        assert!(list_session_names().iter().all(|n| !n.is_empty()));
    }

    // ---- cleanup ----

    fn cleaned(names: &[&str], live_pids: &[u32], other: Option<bool>) -> Vec<String> {
        let names: Vec<String> = names.iter().map(|n| n.to_string()).collect();
        let mut stopped = Vec::new();
        let got = cleanup_sessions(
            &names,
            |p, _| live_pids.contains(&p),
            || other.expect("no legacy session: nobody asks for other processes"),
            &mut |n| stopped.push(n.to_string()),
        );
        assert_eq!(got, stopped);
        got
    }

    #[test]
    fn cleanup_keeps_the_legacy_session_only_while_another_diskwatch_runs() {
        let legacy = [SESSION_PREFIX];
        assert!(cleaned(&legacy, &[], Some(true)).is_empty());
        assert_eq!(cleaned(&legacy, &[], Some(false)), vec![SESSION_PREFIX]);
    }

    #[test]
    fn cleanup_stops_dead_owners_and_leftovers_that_carry_our_pid() {
        let me = std::process::id();
        // neither can be our own pid
        let alive = me.wrapping_add(1);
        let dead = me.wrapping_add(2);
        let leftover = session_name(me, u32::MAX, None);
        let mine = next_session_name();
        let names = [
            session_name(alive, 1, None),
            session_name(dead, 1, None),
            leftover.clone(),
            mine.clone(),
            "NT Kernel Logger".to_string(),
        ];
        let refs: Vec<&str> = names.iter().map(String::as_str).collect();
        // the process check calls our own pid live; cleanup must not rely on that
        let got = cleaned(&refs, &[alive, me], None);
        release_session_name(&mine);
        assert_eq!(got, vec![session_name(dead, 1, None), leftover]);
    }

    #[test]
    fn cleanup_judges_each_name_by_its_own_pid_and_creation_time() {
        let me = std::process::id();
        let other = me.wrapping_add(1);
        // same pid twice: only the run created at 50 is the one that lives
        let kept = session_name(other, 1, Some(50));
        let reused = session_name(other, 2, Some(49));
        let ours = session_name(me, u32::MAX, Some(50));
        let names = vec![kept, reused.clone(), ours.clone(), "x-trace".to_string()];
        let mut stopped = Vec::new();
        let got = cleanup_sessions(
            &names,
            |p, created| p == other && created == Some(50),
            || unreachable!("no legacy session"),
            &mut |n| stopped.push(n.to_string()),
        );
        assert_eq!(got, stopped);
        assert_eq!(got, vec![reused, ours]);
    }

    #[test]
    fn a_session_owner_is_dead_only_on_a_clear_answer() {
        let run = |created, exited| Ok(Some(ProcessRun { created, exited }));
        let error = |code: u32| {
            Err(windows::core::Error::from_hresult(
                windows::Win32::Foundation::WIN32_ERROR(code).to_hresult(),
            ))
        };
        assert!(is_same_running_process(7, run(7, false)));
        assert!(!is_same_running_process(7, run(8, false)), "pid reused");
        assert!(!is_same_running_process(7, run(7, true)), "exited");
        assert!(!is_same_running_process(7, error(87)), "no such pid");
        assert!(is_same_running_process(7, error(5)), "access denied");
        assert!(is_same_running_process(7, Ok(None)), "times unreadable");
    }

    /// Safe on every machine: the stop function only records.
    #[test]
    fn cleanup_of_the_real_system_returns_exactly_what_it_stops() {
        let mut stopped = Vec::new();
        let got = cleanup_stale_sessions(&mut |n| stopped.push(n.to_string()));
        assert_eq!(got, stopped);
    }

    // ---- processes: a copy of this test binary under a chosen name ----

    const WAIT_VAR: &str = "DW_TEST_WAIT";

    /// Only does something in the child of `Waiting`: lives until its input closes.
    #[test]
    fn child_waits_for_its_input_to_close() {
        if std::env::var_os(WAIT_VAR).is_some() {
            let _ = std::io::Read::read_to_end(&mut std::io::stdin(), &mut Vec::new());
        }
    }

    struct Waiting {
        child: std::process::Child,
        dir: std::path::PathBuf,
    }

    impl Waiting {
        fn start(tag: &str, file: &str) -> Self {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            let dir = std::env::temp_dir().join(format!("dw-etw-{tag}-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let exe = dir.join(file);
            std::fs::copy(std::env::current_exe().unwrap(), &exe).unwrap();
            let child = std::process::Command::new(&exe)
                .args([
                    "--exact",
                    "sessions::tests::child_waits_for_its_input_to_close",
                ])
                .env(WAIT_VAR, "1")
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .creation_flags(CREATE_NO_WINDOW)
                .spawn()
                .expect("start the copy");
            Self { child, dir }
        }
    }

    impl Drop for Waiting {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    #[test]
    fn only_a_running_diskwatch_image_counts_as_a_live_owner() {
        let other = Waiting::start("other", "dw-not-it.exe");
        assert!(!is_live_diskwatch_pid(other.child.id(), None));
        let ours = Waiting::start("ours", "diskwatch.exe");
        assert!(is_live_diskwatch_pid(ours.child.id(), None));
    }

    #[test]
    fn a_renamed_running_exe_still_owns_its_session() {
        let child = Waiting::start("renamed", "diskwatch-gui.exe");
        let pid = child.child.id();
        let created = process_run(pid).unwrap().expect("times").created;
        std::fs::rename(
            child.dir.join("diskwatch-gui.exe"),
            child.dir.join("diskwatch-gui.old.exe"),
        )
        .expect("rename a running exe");
        // the cause: Windows now answers with the new file name
        assert_eq!(
            process_image(pid).unwrap().as_deref(),
            Some("diskwatch-gui.old.exe")
        );
        assert!(is_live_diskwatch_pid(pid, Some(created)));
        // a name without creation time is still judged by the image name
        assert!(!is_live_diskwatch_pid(pid, None));
    }

    #[test]
    fn another_creation_time_or_an_exited_process_is_not_the_owner() {
        let mut child = Waiting::start("created", "diskwatch.exe");
        let pid = child.child.id();
        let created = process_run(pid).unwrap().expect("times").created;
        assert!(is_live_diskwatch_pid(pid, Some(created)));
        // a reused pid is dead even when a diskwatch image has it now
        assert!(!is_live_diskwatch_pid(pid, Some(created + 1)));
        child.child.kill().unwrap();
        child.child.wait().unwrap();
        // `child` still holds its handle, so the exited process can still be opened
        assert!(process_run(pid).unwrap().expect("still there").exited);
        assert!(!is_live_diskwatch_pid(pid, Some(created)));
    }

    #[test]
    fn another_process_is_found_by_its_image_name_but_never_the_excluded_one() {
        let file = format!("dw-probe-{}.exe", std::process::id());
        let probe = Waiting::start("probe", &file);
        let me = std::process::id();
        assert!(other_process_runs(me, |f| f == file));
        assert!(!other_process_runs(probe.child.id(), |f| f == file));
        assert!(!other_process_runs(me, |_| false));
    }
}
