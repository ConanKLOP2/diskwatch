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

    /// Names of the services running in process `pid`, e.g. `["camsvc"]` (sorted, may be empty).
    pub fn services_of(&self, pid: u32) -> Vec<String> {
        self.services_of_at(pid, self.now_ms(), enumerate_services)
    }

    /// Same as `services_of` with an injected clock and enumerator (for tests).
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
        if !image.eq_ignore_ascii_case("svchost.exe") {
            return None;
        }
        format_label(&self.services_of(pid))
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
    let scm = open_scm()?;
    let mut buf: Vec<u64> = vec![0; INITIAL_BUFFER_BYTES / 8];
    let mut all = Vec::new();
    let mut resume: u32 = 0;
    for _ in 0..MAX_CALLS {
        let outcome = enum_call(&scm, &mut buf, resume)?;
        all.extend(outcome.entries);
        if !outcome.more_data {
            return Some(all);
        }
        resume = outcome.resume;
        let have = buf.len().checked_mul(8)?;
        if outcome.bytes_needed > have {
            let want = outcome.bytes_needed.checked_add(7)? / 8 * 8;
            if want > MAX_BUFFER_BYTES {
                return None;
            }
            buf = vec![0; want / 8];
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn live_enumeration_finds_shared_hosts() {
        let Some(entries) = enumerate_services() else {
            eprintln!("SKIP: service control manager enumeration failed on this machine");
            return;
        };
        let map = build_map(entries);
        assert!(!map.is_empty(), "no active services found");
        let shared = map
            .iter()
            .find(|(_, v)| v.len() >= 2)
            .map(|(pid, _)| *pid)
            .expect("expected a process hosting 2+ services");
        let l = ServiceLabeler::new();
        let label = l.services_of_at(shared, 0, || Some(vec![]));
        assert!(label.is_empty());
        let live = ServiceLabeler::new();
        assert!(live.label(shared, "SvcHost.EXE").is_some());
        assert_eq!(live.label(shared, "notepad.exe"), None);
    }
}
