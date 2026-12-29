//! The request handler: one request line in, one response line out. Pure (no pipe, no OS), so it
//! is shared by the server and tested without one. The ceiling is applied HERE, on every
//! response, whatever the request contains.

use crate::limit::{limit_alerts_numbered, ProcessNumbers};
use crate::wire::{
    alerts_to_json, report_to_json, update_info_to_json, MAX_ALERTS, MAX_DISKS, MAX_HISTORY,
    MAX_ROWS, MAX_VOLUMES,
};
use crate::{BridgeLimits, BridgeProvider, MAX_LINE_BYTES};
use diskwatch_core::aggregate::ProcessRow;
use diskwatch_core::report::{fold_processes, redact, PathDetail, Redaction, Report};
use serde_json::{json, Map, Value};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Mutex;

/// Wire protocol version, checked in the handshake.
pub(crate) const PROTOCOL: u64 = 1;
/// Default and bounds of the `window_secs` request field.
const DEFAULT_WINDOW_SECS: u64 = 5;
const MAX_WINDOW_SECS: u64 = 3600;
/// Longest status text sent.
const MAX_STATUS_CHARS: usize = 512;

fn encode(v: &Value) -> Vec<u8> {
    let mut b = serde_json::to_vec(v).unwrap_or_else(|_| b"{\"ok\":false}".to_vec());
    b.push(b'\n');
    b
}

/// An error response line (with the trailing newline).
pub(crate) fn error_line(msg: &str) -> Vec<u8> {
    encode(&json!({"ok": false, "error": msg}))
}

/// The success envelope around `data`, which is moved in rather than serialised twice.
fn ok_line(data: Value) -> Vec<u8> {
    let mut m = Map::new();
    m.insert("ok".into(), Value::Bool(true));
    m.insert("data".into(), data);
    encode(&Value::Object(m))
}

pub(crate) fn ok_data(data: Value) -> Vec<u8> {
    let b = ok_line(data);
    if b.len() > MAX_LINE_BYTES {
        return error_line("response too large");
    }
    b
}

/// Cut a process table to `n` rows; the bytes of the rows cut stay in an `<other>` row.
fn fold_to(rows: &mut Vec<ProcessRow>, n: usize) {
    *rows = fold_processes(std::mem::take(rows), n);
}

/// Clamp a report to the wire caps. Returns true when something was dropped.
pub(crate) fn clamp_caps(r: &mut Report) -> bool {
    let mut cut = false;
    if r.disks.len() > MAX_DISKS {
        r.disks.truncate(MAX_DISKS);
        cut = true;
    }
    for d in &mut r.disks {
        if d.history.len() > MAX_HISTORY {
            // Keep the newest samples.
            let drop_n = d.history.len().saturating_sub(MAX_HISTORY);
            d.history.drain(..drop_n);
            cut = true;
        }
        if d.top_processes.len() > MAX_ROWS {
            fold_to(&mut d.top_processes, MAX_ROWS);
            cut = true;
        }
        if d.top_files.len() > MAX_ROWS {
            d.top_files.truncate(MAX_ROWS);
            cut = true;
        }
        if d.volumes.len() > MAX_VOLUMES {
            d.volumes.truncate(MAX_VOLUMES);
            cut = true;
        }
        for v in &mut d.volumes {
            if v.top_processes.len() > MAX_ROWS {
                fold_to(&mut v.top_processes, MAX_ROWS);
                cut = true;
            }
            if v.top_files.len() > MAX_ROWS {
                v.top_files.truncate(MAX_ROWS);
                cut = true;
            }
        }
    }
    cut
}

/// Drop about half of the first category that still has rows, in this order: volume files,
/// volume processes, disk files, disk processes, history, disks. False when there is nothing
/// left to drop.
pub(crate) fn shrink(r: &mut Report) -> bool {
    // The volume tables repeat rows of their disk, so they go first.
    if r.disks
        .iter()
        .any(|d| d.volumes.iter().any(|v| !v.top_files.is_empty()))
    {
        for v in r.disks.iter_mut().flat_map(|d| d.volumes.iter_mut()) {
            v.top_files.truncate(v.top_files.len() / 2);
        }
        return true;
    }
    if r.disks
        .iter()
        .any(|d| d.volumes.iter().any(|v| !v.top_processes.is_empty()))
    {
        for v in r.disks.iter_mut().flat_map(|d| d.volumes.iter_mut()) {
            let n = v.top_processes.len() / 2;
            fold_to(&mut v.top_processes, n);
        }
        return true;
    }
    if r.disks.iter().any(|d| !d.top_files.is_empty()) {
        for d in &mut r.disks {
            d.top_files.truncate(d.top_files.len() / 2);
        }
        return true;
    }
    if r.disks.iter().any(|d| !d.top_processes.is_empty()) {
        for d in &mut r.disks {
            let n = d.top_processes.len() / 2;
            fold_to(&mut d.top_processes, n);
        }
        return true;
    }
    if r.disks.iter().any(|d| !d.history.is_empty()) {
        for d in &mut r.disks {
            let keep = d.history.len() / 2;
            let drop_n = d.history.len().saturating_sub(keep);
            d.history.drain(..drop_n);
        }
        return true;
    }
    if !r.disks.is_empty() {
        r.disks.truncate(r.disks.len() / 2);
        return true;
    }
    false
}

/// The response for a (already redacted) report: caps applied, rows dropped until it fits, and
/// `"truncated": true` inside `data` when anything was dropped.
fn report_response(mut r: Report, paths: PathDetail) -> Vec<u8> {
    let mut truncated = clamp_caps(&mut r);
    loop {
        let mut data = report_to_json(&r);
        if let Some(o) = data.as_object_mut() {
            // The ceiling this answer was cut to: without it an empty file table cannot be
            // told apart from a quiet disk.
            o.insert("paths".into(), json!(paths.as_str()));
            if truncated {
                o.insert("truncated".into(), Value::Bool(true));
            }
        }
        let b = ok_line(data);
        if b.len() <= MAX_LINE_BYTES {
            return b;
        }
        truncated = true;
        if !shrink(&mut r) {
            return error_line("response too large");
        }
    }
}

pub(crate) fn alerts_response(mut alerts: Vec<diskwatch_core::watch::Alert>) -> Vec<u8> {
    alerts.truncate(MAX_ALERTS);
    let mut files_dropped = false;
    loop {
        let b = ok_line(alerts_to_json(&alerts));
        if b.len() <= MAX_LINE_BYTES {
            return b;
        }
        if alerts.is_empty() {
            return error_line("response too large");
        }
        // The file lists are extra detail: they go before any alert does.
        if !files_dropped {
            files_dropped = true;
            for a in &mut alerts {
                a.top_files.clear();
                a.top_files_secs = 0;
            }
            continue;
        }
        let keep = alerts.len() / 2;
        alerts.truncate(keep);
    }
}

fn clean_status(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(MAX_STATUS_CHARS)
        .collect()
}

fn window_secs(req: &Value) -> Result<u64, &'static str> {
    match req.get("window_secs") {
        None => Ok(DEFAULT_WINDOW_SECS),
        Some(v) => v
            .as_u64()
            .map(|n| n.clamp(1, MAX_WINDOW_SECS))
            .ok_or("window_secs must be a non-negative integer"),
    }
}

/// The CURRENT ceiling. A poisoned lock still holds a valid `Copy` value.
fn current(limits: &Mutex<BridgeLimits>) -> BridgeLimits {
    *limits.lock().unwrap_or_else(|e| e.into_inner())
}

/// `respond_numbered` for a single request, with numbers of its own.
#[cfg(test)]
pub(crate) fn respond(
    line: &[u8],
    provider: &dyn BridgeProvider,
    limits: &Mutex<BridgeLimits>,
) -> Vec<u8> {
    respond_numbered(line, provider, limits, &Mutex::default())
}

/// An alert list under the current ceiling, as a response line.
fn alert_list_response(
    alerts: Vec<diskwatch_core::watch::Alert>,
    limits: &Mutex<BridgeLimits>,
    numbers: &Mutex<ProcessNumbers>,
) -> Vec<u8> {
    let mut numbers = numbers.lock().unwrap_or_else(|e| e.into_inner());
    alerts_response(limit_alerts_numbered(
        &alerts,
        current(limits),
        &mut numbers,
    ))
}

/// Run one provider call and answer with its result, or "internal error" when it panics.
/// `answer` runs only after the provider has returned.
fn guarded<T>(provider: impl FnOnce() -> T, answer: impl FnOnce(T) -> Vec<u8>) -> Vec<u8> {
    match catch_unwind(AssertUnwindSafe(provider)) {
        Ok(x) => answer(x),
        Err(_) => error_line("internal error"),
    }
}

/// Answer one request line (without its newline). Always returns exactly one line. `numbers`
/// belongs to the server: hidden process names keep their number across requests.
pub(crate) fn respond_numbered(
    line: &[u8],
    provider: &dyn BridgeProvider,
    limits: &Mutex<BridgeLimits>,
    numbers: &Mutex<ProcessNumbers>,
) -> Vec<u8> {
    let Ok(req) = serde_json::from_slice::<Value>(line) else {
        return error_line("bad json");
    };
    let Some(op) = req.get("op").and_then(Value::as_str) else {
        return error_line("unknown op");
    };
    // The ceiling is read AFTER the provider returns (see `current`), so a change by the user
    // applies even to a request that is already in flight.
    match op {
        "hello" => encode(&json!({"ok": true, "app": "diskwatch", "protocol": PROTOCOL})),
        "report" => {
            let secs = match window_secs(&req) {
                Ok(s) => s,
                Err(e) => return error_line(e),
            };
            guarded(
                || provider.report(secs),
                |r| {
                    let lim = current(limits);
                    let redaction = Redaction {
                        paths: lim.paths,
                        process_names: lim.process_names,
                    };
                    report_response(redact(&r, redaction), lim.paths)
                },
            )
        }
        "alerts" => guarded(
            || provider.alerts(),
            |a| alert_list_response(a, limits, numbers),
        ),
        "ended_alerts" => guarded(
            || provider.ended_alerts(),
            |a| alert_list_response(a, limits, numbers),
        ),
        "update" => guarded(
            || provider.update_info(),
            |info| ok_data(update_info_to_json(&info.unwrap_or_default())),
        ),
        "update_request" => guarded(
            || provider.request_update(),
            |answer| ok_data(json!({"answer": answer.word()})),
        ),
        "status" => guarded(
            || provider.status(),
            |s| ok_data(json!({"text": clean_status(&s)})),
        ),
        _ => error_line("unknown op"),
    }
}
