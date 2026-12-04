//! Which Windows services a process hosts (`svchost.exe` alone says nothing; `camsvc` does).
//!
//! The service control manager (SCM) is enumerated read-only (`SERVICE_ACTIVE`, no administrator
//! rights needed). The pid -> services map is cached and refreshed lazily. Windows only.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Instant;

use diskwatch_core::watch::ProcessLabeler;
use windows::core::HRESULT;
use windows::Win32::Foundation::ERROR_MORE_DATA;
use windows::Win32::System::Services::{
    CloseServiceHandle, EnumServicesStatusExW, OpenSCManagerW, ENUM_SERVICE_STATUS_PROCESSW,
    SC_ENUM_PROCESS_INFO, SC_HANDLE, SC_MANAGER_ENUMERATE_SERVICE, SERVICE_ACTIVE, SERVICE_WIN32,
};

/// The cached map is refreshed when it is older than this.
const REFRESH_INTERVAL_MS: u64 = 30_000;
/// Initial enumeration buffer size in bytes.
const INITIAL_BUFFER_BYTES: usize = 64 * 1024;
/// Upper bound for the enumeration buffer (the API tells us how much it wants; we do not trust it).
const MAX_BUFFER_BYTES: usize = 4 * 1024 * 1024;
/// Upper bound for the number of `EnumServicesStatusExW` calls per refresh.
const MAX_CALLS: usize = 64;
/// At most this many service names are shown in a label.
const MAX_LABEL_NAMES: usize = 5;

type PidMap = HashMap<u32, Vec<String>>;

struct State {
    map: PidMap,
    /// Clock value (ms) of the last refresh attempt; `None` before the first one.
    refreshed_at: Option<u64>,
}

/// Maps a process id to the names of the services it hosts, using the service control
/// manager. The list is cached and refreshed at most every 30 seconds; a refresh never blocks
/// the caller for long and a failure keeps the previous list.
pub struct ServiceLabeler {
    state: Mutex<State>,
    start: Instant,
}

impl ServiceLabeler {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(State {
                map: PidMap::new(),
                refreshed_at: None,
            }),
            start: Instant::now(),
        }
    }

    fn now_ms(&self) -> u64 {
        u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// Names of the services running in process `pid`, e.g. `["camsvc"]` (sorted, may be empty),
    /// with an injected clock and enumerator. The cached list is refreshed once it is old.
    fn services_of_at(
        &self,
        pid: u32,
        now_ms: u64,
        fetch: impl FnOnce() -> Option<Vec<(String, u32)>>,
    ) -> Vec<String> {
        let mut st = match self.state.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        let stale = match st.refreshed_at {
            None => true,
            Some(t) => now_ms.saturating_sub(t) >= REFRESH_INTERVAL_MS,
        };
        if stale {
            // A failed refresh keeps the previous map; it is still retried only after the
            // interval so a broken SCM is not hammered.
            if let Some(entries) = fetch() {
                st.map = build_map(entries);
            }
            st.refreshed_at = Some(now_ms);
        }
        st.map.get(&pid).cloned().unwrap_or_default()
    }
}

impl Default for ServiceLabeler {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessLabeler for ServiceLabeler {
    fn label(&self, pid: u32, image: &str) -> Option<String> {
        self.label_at(pid, image, self.now_ms(), enumerate_services)
    }
}

impl ServiceLabeler {
    /// `label` with an injected clock and enumerator (for tests).
    fn label_at(
        &self,
        pid: u32,
        image: &str,
        now_ms: u64,
        fetch: impl FnOnce() -> Option<Vec<(String, u32)>>,
    ) -> Option<String> {
        if !image.eq_ignore_ascii_case("svchost.exe") {
            return None;
        }
        format_label(&self.services_of_at(pid, now_ms, fetch))
    }
}

/// `a, b, c` for up to 5 names, `a, b, c, d, e +N more` beyond that; `None` when empty.
pub fn format_label(names: &[String]) -> Option<String> {
    if names.is_empty() {
        return None;
    }
    let shown: Vec<&str> = names
        .iter()
        .take(MAX_LABEL_NAMES)
        .map(String::as_str)
        .collect();
    let mut text = shown.join(", ");
    let more = names.len().saturating_sub(MAX_LABEL_NAMES);
    if more > 0 {
        text.push_str(&format!(" +{more} more"));
    }
    Some(text)
}

/// Builds pid -> sorted, de-duplicated service names. Entries with pid 0 are ignored.
fn build_map(entries: Vec<(String, u32)>) -> PidMap {
    let mut map = PidMap::new();
    for (name, pid) in entries {
        if pid == 0 {
            continue;
        }
        map.entry(pid).or_default().push(name);
    }
    for names in map.values_mut() {
        names.sort();
        names.dedup();
    }
    map
}

/// Closes the service control manager handle on every path.
struct ScmGuard(SC_HANDLE);

impl Drop for ScmGuard {
    fn drop(&mut self) {
        // SAFETY: the handle was returned by OpenSCManagerW and is closed exactly once, here.
        let _ = unsafe { CloseServiceHandle(self.0) };
    }
}

fn open_scm() -> Option<ScmGuard> {
    // SAFETY: null machine and database names mean "local machine, active database"; no
    // pointers are passed.
    let handle = unsafe { OpenSCManagerW(None, None, SC_MANAGER_ENUMERATE_SERVICE) }.ok()?;
    Some(ScmGuard(handle))
}

/// Result of one `EnumServicesStatusExW` call.
struct CallOutcome {
    more_data: bool,
    entries: Vec<(String, u32)>,
    bytes_needed: usize,
    resume: u32,
}

fn enum_call(scm: &ScmGuard, buf: &mut [u64], resume: u32) -> Option<CallOutcome> {
    let byte_len = buf.len().checked_mul(8)?;
    let mut needed: u32 = 0;
    let mut returned: u32 = 0;
    let mut resume_handle = resume;
    // SAFETY: `buf` is a live, exclusively borrowed allocation of `byte_len` bytes (any bit
    // pattern is valid for u8); the slice is dropped before `buf` is read again.
    let bytes: &mut [u8] =
        unsafe { std::slice::from_raw_parts_mut(buf.as_mut_ptr().cast::<u8>(), byte_len) };
    // SAFETY: the handle is valid (owned by `scm`), the buffer slice and the out-pointers are
    // valid for the duration of the call, and the group name is None.
    let result = unsafe {
        EnumServicesStatusExW(
            scm.0,
            SC_ENUM_PROCESS_INFO,
            SERVICE_WIN32,
            SERVICE_ACTIVE,
            Some(bytes),
            &mut needed,
            &mut returned,
            Some(&mut resume_handle),
            None,
        )
    };
    let more_data = match result {
        Ok(()) => false,
        Err(e) if e.code() == HRESULT::from_win32(ERROR_MORE_DATA.0) => true,
        Err(_) => return None,
    };
    let entries = parse_entries(buf, usize::try_from(returned).ok()?)?;
    Some(CallOutcome {
        more_data,
        entries,
        bytes_needed: usize::try_from(needed).ok()?,
        resume: resume_handle,
    })
}

/// Reads `count` ENUM_SERVICE_STATUS_PROCESSW entries from the start of `buf`, validating that
/// the entry array and every name pointer lie inside the buffer.
fn parse_entries(buf: &[u64], count: usize) -> Option<Vec<(String, u32)>> {
    if count == 0 {
        return Some(Vec::new());
    }
    let size = std::mem::size_of::<ENUM_SERVICE_STATUS_PROCESSW>();
    let byte_len = buf.len().checked_mul(8)?;
    if count.checked_mul(size)? > byte_len {
        return None;
    }
    let base = buf.as_ptr() as usize;
    let end = base.checked_add(byte_len)?;
    // SAFETY: buf is 8-byte aligned (Vec<u64>), which satisfies the entry alignment, the bounds
    // check above shows `count` entries fit, and the memory was filled by the SCM (plain data).
    let entries = unsafe {
        std::slice::from_raw_parts(buf.as_ptr().cast::<ENUM_SERVICE_STATUS_PROCESSW>(), count)
    };
    let mut out = Vec::with_capacity(count);
    for entry in entries {
        let ptr = entry.lpServiceName.0 as usize;
        if ptr < base || ptr >= end || ptr % 2 != 0 {
            continue;
        }
        let max_units = (end - ptr) / 2;
        // SAFETY: ptr is 2-aligned and inside `buf`; `max_units` u16 units fit before its end.
        let units = unsafe { std::slice::from_raw_parts(ptr as *const u16, max_units) };
        let Some(len) = units.iter().position(|&u| u == 0) else {
            continue; // unterminated: ignore the entry
        };
        let name = String::from_utf16_lossy(&units[..len]);
        out.push((name, entry.ServiceStatusProcess.dwProcessId));
    }
    Some(out)
}

/// Enumerates the active Win32 services as (name, pid) pairs. `None` on failure.
fn enumerate_services() -> Option<Vec<(String, u32)>> {
    enumerate_limited(INITIAL_BUFFER_BYTES, MAX_BUFFER_BYTES, MAX_CALLS).map(|(all, _)| all)
}

/// The enumeration loop with injectable limits; also returns the number of API calls made.
/// A small `initial_bytes` forces the `ERROR_MORE_DATA` / resume / grow path (for tests).
fn enumerate_limited(
    initial_bytes: usize,
    max_buffer_bytes: usize,
    max_calls: usize,
) -> Option<(Vec<(String, u32)>, usize)> {
    let scm = open_scm()?;
    let mut buf: Vec<u64> = vec![0; initial_bytes.div_ceil(8)];
    let mut all = Vec::new();
    let mut resume: u32 = 0;
    for call in 1..=max_calls {
        let outcome = enum_call(&scm, &mut buf, resume)?;
        all.extend(outcome.entries);
        if !outcome.more_data {
            return Some((all, call));
        }
        resume = outcome.resume;
        let have = buf.len().checked_mul(8)?;
        let want = next_buffer_bytes(have, outcome.bytes_needed, max_buffer_bytes)?;
        if want != have {
            buf = vec![0; want / 8];
        }
    }
    None
}

/// Size of the buffer for the next call: the present one when `needed` fits in it, else `needed`
/// rounded up to whole words; `None` when that would pass `max`.
fn next_buffer_bytes(have: usize, needed: usize, max: usize) -> Option<usize> {
    if needed <= have {
        return Some(have);
    }
    let want = needed.checked_add(7)? / 8 * 8;
    (want <= max).then_some(want)
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows::Win32::System::Services::SERVICE_STATUS_PROCESS;

    fn names(n: usize) -> Vec<String> {
        (0..n).map(|i| format!("s{i}")).collect()
    }

    #[test]
    fn format_label_boundaries() {
        assert_eq!(format_label(&[]), None);
        assert_eq!(format_label(&names(1)).as_deref(), Some("s0"));
        assert_eq!(
            format_label(&names(5)).as_deref(),
            Some("s0, s1, s2, s3, s4")
        );
        assert_eq!(
            format_label(&names(6)).as_deref(),
            Some("s0, s1, s2, s3, s4 +1 more")
        );
        assert_eq!(
            format_label(&names(100)).as_deref(),
            Some("s0, s1, s2, s3, s4 +95 more")
        );
        assert_eq!(
            format_label(&[String::new(), String::new()]).as_deref(),
            Some(", ")
        );
    }

    #[test]
    fn build_map_ignores_pid_zero_sorts_and_dedups() {
        let map = build_map(vec![
            ("zeta".into(), 10),
            ("alpha".into(), 10),
            ("alpha".into(), 10),
            ("idle".into(), 0),
            ("solo".into(), 20),
        ]);
        assert_eq!(map.len(), 2);
        assert_eq!(map[&10], vec!["alpha".to_string(), "zeta".to_string()]);
        assert_eq!(map[&20], vec!["solo".to_string()]);
        assert!(!map.contains_key(&0));
    }

    #[test]
    fn cache_refreshes_only_after_interval() {
        let l = ServiceLabeler::new();
        let first = l.services_of_at(1, 1_000, || Some(vec![("a".into(), 1)]));
        assert_eq!(first, vec!["a".to_string()]);
        // Not refreshed before 30 s: the fetcher must not run.
        let cached = l.services_of_at(1, 30_999, || panic!("must not refresh"));
        assert_eq!(cached, vec!["a".to_string()]);
        // Refreshed after 30 s.
        let fresh = l.services_of_at(1, 31_000, || Some(vec![("b".into(), 1)]));
        assert_eq!(fresh, vec!["b".to_string()]);
    }

    #[test]
    fn failed_refresh_keeps_old_data() {
        let l = ServiceLabeler::new();
        l.services_of_at(1, 0, || Some(vec![("a".into(), 1)]));
        let kept = l.services_of_at(1, 40_000, || None);
        assert_eq!(kept, vec!["a".to_string()]);
        // The failed attempt counts: no immediate retry.
        let again = l.services_of_at(1, 41_000, || panic!("must not retry yet"));
        assert_eq!(again, vec!["a".to_string()]);
    }

    // ---- parse_entries on hand-built buffers ----

    const ESIZE: usize = std::mem::size_of::<ENUM_SERVICE_STATUS_PROCESSW>();

    /// Writes `text` (NUL terminated) as UTF-16 at byte offset `off` of the buffer.
    fn put_name(buf: &mut [u64], off: usize, text: &str) {
        let units: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
        for (i, u) in units.iter().enumerate() {
            let o = off + i * 2;
            let shift = (o % 8) * 8;
            buf[o / 8] = (buf[o / 8] & !(0xFFFFu64 << shift)) | (u64::from(*u) << shift);
        }
    }

    /// Writes entry `idx` with a name pointer `rel` bytes from the buffer start (may be
    /// negative or past the end: the value is only stored, never dereferenced here).
    fn put_entry(buf: &mut [u64], idx: usize, rel: isize, pid: u32) {
        let base = buf.as_ptr() as isize;
        let e = ENUM_SERVICE_STATUS_PROCESSW {
            lpServiceName: windows::core::PWSTR((base + rel) as *mut u16),
            ServiceStatusProcess: SERVICE_STATUS_PROCESS {
                dwProcessId: pid,
                ..Default::default()
            },
            ..Default::default()
        };
        // SAFETY: the entry lies inside `buf` (callers keep (idx + 1) * ESIZE <= buf bytes) and
        // the buffer is 8-byte aligned, which satisfies the entry alignment.
        unsafe {
            buf.as_mut_ptr()
                .cast::<ENUM_SERVICE_STATUS_PROCESSW>()
                .add(idx)
                .write(e);
        }
    }

    #[test]
    fn parse_entries_returns_valid_and_skips_bad_pointers() {
        let mut buf = vec![0u64; 64]; // 512 bytes
        let bytes = buf.len() * 8;
        let alpha = 384;
        let beta = 408;
        put_name(&mut buf, alpha, "alpha");
        put_name(&mut buf, beta, "beta");
        put_entry(&mut buf, 0, alpha as isize, 10);
        put_entry(&mut buf, 1, bytes as isize + 16, 11); // beyond the end
        put_entry(&mut buf, 2, alpha as isize + 1, 12); // odd pointer
        put_entry(&mut buf, 3, -8, 13); // before the start
        put_entry(&mut buf, 4, beta as isize, 14);
        let got = parse_entries(&buf, 5).unwrap();
        assert_eq!(
            got,
            vec![("alpha".to_string(), 10), ("beta".to_string(), 14)]
        );
    }

    #[test]
    fn parse_entries_pointer_bounds_are_exact() {
        let mut buf = vec![0u64; 64];
        let bytes = buf.len() * 8;
        // Pointer at end - 2 holds the terminating NUL: an empty name, accepted.
        put_entry(&mut buf, 0, bytes as isize - 2, 1);
        // Pointer exactly at the end is outside the buffer.
        put_entry(&mut buf, 1, bytes as isize, 2);
        let got = parse_entries(&buf, 2).unwrap();
        assert_eq!(got, vec![(String::new(), 1)]);
    }

    #[test]
    fn parse_entries_ignores_unterminated_name() {
        let mut buf = vec![0u64; 64];
        let bytes = buf.len() * 8;
        for w in &mut buf[56..] {
            *w = u64::MAX; // 0xFFFF units up to the end, no NUL
        }
        put_name(&mut buf, 384, "ok");
        put_entry(&mut buf, 0, (bytes - 16) as isize, 1);
        put_entry(&mut buf, 1, 384, 2);
        let got = parse_entries(&buf, 2).unwrap();
        assert_eq!(got, vec![("ok".to_string(), 2)]);
    }

    #[test]
    fn parse_entries_rejects_impossible_counts() {
        let buf = vec![0u64; 16]; // 128 bytes
        assert_eq!(parse_entries(&buf, 0), Some(Vec::new()));
        let fit = buf.len() * 8 / ESIZE;
        assert!(parse_entries(&buf, fit).is_some());
        assert!(parse_entries(&buf, fit + 1).is_none());
        assert!(parse_entries(&buf, usize::MAX).is_none());
    }

    // ---- label via injected data ----

    #[test]
    fn label_only_for_svchost_and_uses_injected_entries() {
        let l = ServiceLabeler::new();
        let entries: Vec<(String, u32)> = (0..7).map(|i| (format!("svc{i}"), 5)).collect();
        assert_eq!(
            l.label_at(5, "SvcHost.EXE", 0, || Some(entries)).as_deref(),
            Some("svc0, svc1, svc2, svc3, svc4 +2 more")
        );
        assert_eq!(
            l.label_at(5, "notepad.exe", 1, || panic!("not svchost")),
            None
        );
        assert_eq!(l.label_at(99, "svchost.exe", 2, || panic!("cached")), None);
    }

    // ---- live SCM ----

    fn sorted(mut v: Vec<(String, u32)>) -> Vec<(String, u32)> {
        v.sort();
        v
    }

    #[test]
    fn live_enumeration_finds_shared_hosts() {
        // Listing the active services needs no special rights on any Windows.
        let entries = enumerate_services().expect("service enumeration");
        let map = build_map(entries.clone());
        assert!(!map.is_empty(), "no active services found");
        let shared = map
            .iter()
            .find(|(_, v)| v.len() >= 2)
            .map(|(pid, _)| *pid)
            .expect("expected a process hosting 2+ services");
        // One enumeration only: the same data feeds the labeler, so a service restart between
        // two live calls cannot make this flaky.
        let l = ServiceLabeler::new();
        let label = l.label_at(shared, "SvcHost.EXE", 0, || Some(entries));
        assert_eq!(label, format_label(&map[&shared]));
        assert!(label.is_some());
        assert_eq!(l.label_at(shared, "notepad.exe", 1, || None), None);
    }

    #[test]
    fn live_tiny_buffer_exercises_more_data_resume_and_grow() {
        // Services can start or stop between the two enumerations; retry a few times.
        let mut last = None;
        for _ in 0..3 {
            let (normal, normal_calls) =
                enumerate_limited(INITIAL_BUFFER_BYTES, MAX_BUFFER_BYTES, MAX_CALLS)
                    .expect("service enumeration");
            assert!(!normal.is_empty());
            assert!(normal_calls >= 1);
            // 64 bytes returns no entry on the first call; 512 and 2048 return a partial page
            // first, so a wrong resume handle would duplicate or lose entries.
            let mut all_equal = true;
            for size in [64, 512, 2048] {
                let (tiny, tiny_calls) = enumerate_limited(size, MAX_BUFFER_BYTES, MAX_CALLS)
                    .expect("small-buffer enumeration must succeed through growth");
                assert!(
                    tiny_calls >= 2,
                    "{size}-byte buffer did not need a second call"
                );
                if sorted(normal.clone()) != sorted(tiny.clone()) {
                    all_equal = false;
                    last = Some((size, normal.len(), tiny.len()));
                }
            }
            if all_equal {
                return;
            }
        }
        panic!("tiny-buffer result differs from normal result: {last:?}");
    }

    #[test]
    fn live_enumeration_limits_are_enforced() {
        assert!(enumerate_services().is_some());
        // Needs more than 64 bytes but the cap is 64: refuse instead of growing.
        assert!(enumerate_limited(64, 64, MAX_CALLS).is_none());
        // Needs a second call but only one is allowed.
        assert!(enumerate_limited(64, MAX_BUFFER_BYTES, 1).is_none());
    }

    #[test]
    fn limits_are_sane() {
        const { assert!(INITIAL_BUFFER_BYTES <= MAX_BUFFER_BYTES) };
        assert_eq!(INITIAL_BUFFER_BYTES, 65_536);
        assert_eq!(MAX_CALLS, 64);
        assert_eq!(MAX_BUFFER_BYTES, 4 * 1024 * 1024);
    }

    #[test]
    fn the_buffer_grows_only_when_needed_and_never_past_the_cap() {
        assert_eq!(next_buffer_bytes(128, 0, 64), Some(128));
        assert_eq!(
            next_buffer_bytes(128, 128, 64),
            Some(128),
            "it fits already"
        );
        assert_eq!(next_buffer_bytes(128, 129, 4096), Some(136));
        assert_eq!(
            next_buffer_bytes(128, 136, 136),
            Some(136),
            "the cap itself"
        );
        assert_eq!(next_buffer_bytes(128, 137, 136), None);
        assert_eq!(next_buffer_bytes(128, usize::MAX, usize::MAX), None);
    }

    #[test]
    fn parse_entries_accepts_entries_that_fill_the_buffer_exactly() {
        assert_eq!(ESIZE % 8, 0);
        let buf = vec![0u64; ESIZE / 8];
        // the zeroed name pointer is outside the buffer, so the entry itself is skipped
        assert_eq!(parse_entries(&buf, 1), Some(Vec::new()));
    }

    #[test]
    fn parse_entries_accepts_a_name_at_the_very_start() {
        let mut buf = vec![0u64; 16];
        put_entry(&mut buf, 0, 0, 7);
        let got = parse_entries(&buf, 1).unwrap();
        assert_eq!(got.iter().map(|e| e.1).collect::<Vec<_>>(), vec![7]);
    }

    #[test]
    fn a_failing_enumeration_call_is_not_taken_for_more_data() {
        let scm = ScmGuard(SC_HANDLE::default());
        let mut buf = vec![0u64; 64];
        assert!(enum_call(&scm, &mut buf, 0).is_none());
    }

    #[test]
    fn the_labeler_clock_counts_milliseconds_since_it_was_made() {
        let mut l = ServiceLabeler::new();
        l.start = Instant::now()
            .checked_sub(std::time::Duration::from_secs(5))
            .expect("the machine has been up for five seconds");
        let ms = l.now_ms();
        assert!((5_000..600_000).contains(&ms), "{ms}");
    }

    #[test]
    fn the_process_labeler_names_the_services_of_a_svchost() {
        let l = ServiceLabeler::new();
        // A cache filled just now: the trait method reads it without asking the system.
        l.services_of_at(77, l.now_ms(), || Some(vec![("camsvc".into(), 77)]));
        assert_eq!(
            ProcessLabeler::label(&l, 77, "svchost.exe").as_deref(),
            Some("camsvc")
        );
        assert_eq!(ProcessLabeler::label(&l, 77, "other.exe"), None);
    }

    const CHILD_VAR: &str = "DW_TEST_SCM_CHILD";

    /// The handle check runs alone in a process of its own: another test opening the service
    /// control manager could otherwise be given the same handle value again.
    #[test]
    fn dropping_the_guard_closes_the_handle() {
        if std::env::var_os(CHILD_VAR).is_some() {
            let scm = open_scm().expect("service control manager");
            let handle = scm.0;
            drop(scm);
            // SAFETY: closing an already closed service handle only fails with an error.
            let again = unsafe { CloseServiceHandle(handle) };
            assert!(again.is_err(), "the handle was still open");
            return;
        }
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "services::tests::dropping_the_guard_closes_the_handle",
                "--test-threads=1",
            ])
            .env(CHILD_VAR, "1")
            .output()
            .expect("run the test binary");
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success() && text.contains("1 passed"), "{text}");
    }
}
