//! The MCP tools: schemas, argument validation and the data they return.

use crate::{ReportSource, RpcError, ServerOptions, MAX_TOOL_OUTPUT_BYTES};
use diskwatch_core::aggregate::{FileRow, ProcessRow, OTHER, UNKNOWN_FILE};
use diskwatch_core::model::Counters;
use diskwatch_core::reconcile::{DiskGap, Gap};
use diskwatch_core::report::{
    analyze_with, extension_path, limit_finding_params, redact, DiskReport, FindingParams,
    PathDetail, Redaction, Report, SlowKind, VolumeReport,
};
use diskwatch_core::watch::{Alert, AlertParams, SuggestionKind};
use diskwatch_core::{known_pid, Filter};
use serde_json::{json, Map, Value};

const DEFAULT_WINDOW_SECS: u64 = 5;
const MAX_WINDOW_SECS: u64 = 3600;
const DEFAULT_HISTORY_SECS: u64 = 60;
const MAX_HISTORY_SECS: u64 = 300;
const DEFAULT_LIMIT: u64 = 10;
const MAX_LIMIT: u64 = 100;

/// Said when rows were filtered: the filter only sees what the source ranked into the report.
const FILTER_SCOPE_NOTE: &str = "filter searched only the data source's top rows by bytes (about \
50 per table when collected locally, 20 through the running app): activity below them is not \
found, so no match does not mean there was none";

/// Said when rows were sorted by something other than bytes: only the source's rows are ranked.
const SORT_SCOPE_NOTE: &str = "sort_by ranked only the data source's top rows by bytes (about 50 \
per table when collected locally, 20 through the running app): a slower or busier small-I/O entry \
below them is not listed";

/// Said by `disk_history` when the source has fewer samples than asked for.
const SHORT_HISTORY_NOTE: &str = "fewer seconds than requested: the data source has not been \
collecting that long, or keeps less history (the running diskwatch app keeps 120 seconds)";

const ETW_NOTE: &str = "No per-process or per-file data: the ETW collector is not running \
(diskwatch needs administrator rights for it). Only per-disk totals are available.";

// ---------------------------------------------------------------- schemas

fn window_prop(what: &str) -> Value {
    json!({
        "type": "integer", "minimum": 1, "maximum": MAX_WINDOW_SECS, "default": DEFAULT_WINDOW_SECS,
        "description": format!("Averaging window in seconds for {what}. Default {DEFAULT_WINDOW_SECS}.")
    })
}

fn disk_prop() -> Value {
    json!({"type": "integer", "minimum": 0,
        "description": "Disk number as returned by list_disks (the `disk` field)."})
}

fn volume_prop() -> Value {
    json!({"type": "string", "pattern": "^[A-Za-z]:?$",
        "description": "Optional drive letter such as C or C: (a `volume` listed under `volumes` \
of that disk in list_disks). Limits the rows to that volume. Letters only, never a path."})
}

fn filter_prop(what: &str) -> Value {
    json!({"type": "string", "maxLength": diskwatch_core::filter::MAX_LEN,
        "description": format!("Optional filter on {what}, in one small language: terms \
separated by spaces. `pid=1234` (exact), `pname=chrome.exe` (exact name) or `pname~chrome` \
(contains), `path~cache` (contains) or `path=...` (exact); case-insensitive. Different keys \
must all match, repeat a key to allow either value (`pname=a.exe pname=b.exe`). A plain word \
matches the process name or the path. Put text with spaces in double quotes. Matching is done \
on what this tool is allowed to show: names that are hidden or paths reduced to drive and \
extension (`C:\\*.mkv`) can only be matched in that reduced form, so a filter never reveals \
more than the privacy options allow. In top_processes and top_files only the rows the data \
source already ranked highest by bytes are searched (about 50 per table when collected locally, \
20 through the running app), so an empty result does not prove there was no activity. At most \
{} terms and {} bytes; no regular expressions.", diskwatch_core::filter::MAX_TERMS, diskwatch_core::filter::MAX_LEN)})
}

fn limit_prop() -> Value {
    json!({"type": "integer", "minimum": 1, "maximum": MAX_LIMIT, "default": DEFAULT_LIMIT,
        "description": "Maximum number of rows to return. Default 10."})
}

fn sort_prop() -> Value {
    json!({"type": "string", "enum": ["bytes", "iops", "latency"], "default": "bytes",
        "description": "Ranking metric: `bytes` = read+write bytes, `iops` = read+write \
operations, `latency` = average file-level response time in ms. `iops` and `latency` only \
re-rank the rows the data source already ranked highest by bytes (about 50 per table when \
collected locally, 20 through the running app)."})
}

fn schema(properties: Value, required: &[&str]) -> Value {
    json!({"type": "object", "properties": properties, "required": required,
        "additionalProperties": false})
}

/// What `top_files` shows when the agent does not say: full paths once the user allowed them
/// (they asked for that when they started the server), else drive and extension.
fn default_paths(options: &ServerOptions) -> &'static str {
    if options.allow_full_paths {
        "full"
    } else {
        "extension"
    }
}

/// The `tools/list` entries.
pub(crate) fn definitions(options: &ServerOptions) -> Value {
    let mut tools = json!([
        {
            "name": "get_status",
            "description": "Overall state of the diskwatch data source: whether per-process and \
    per-file data (ETW, needs administrator rights) is available, how many disks are seen, counts of \
    events the collector lost or could not attribute, how many watchdog alerts are active \
    (active_alerts; details in get_alerts), which privacy options the user granted, and which \
    build answers (build: version, git commit, built_ms), and `reconcile` (only when known): how \
    many disks have a file-level versus physical byte comparison and from which sources. Call \
    this first.",
            "inputSchema": schema(json!({}), &[])
        },
        {
            "name": "list_disks",
            "description": "One entry per physical disk with current activity: read_bps / \
    write_bps / total_bps (bytes per second averaged over the window), queue (average queue length), \
    latency_ms (PHYSICAL disk response time per transfer in milliseconds, from performance \
    counters), active_percent (percentage of time busy, null if unknown), free_bytes and total_bytes \
    (null if unknown). The rates, queue and latency are null for a disk whose performance counters \
    cannot be read (its process and file rows still work), and `window_secs` is the time the \
    answer really covers. `volumes`: the drive letters on that disk, each with its own read_bps / \
    write_bps / total_bps, queue and latency_ms (LogicalDisk counters, null when unavailable), \
    free_bytes / total_bytes and `kind` (local, network, virtual, removable or unknown; a volume that \
    spans several disks also has `spans_disks`, and its I/O is attributed to its first disk only). \
    Works without administrator rights. When ETW runs, each disk may also carry `reconcile`: \
    over `window_secs` the bytes the FILE SYSTEM was asked to move (file_bytes, ETW, includes \
    reads the OS cache answered) against the bytes the PHYSICAL disk moved (physical_bytes), for \
    read, write and total: gap_bytes = physical - file (negative: the cache or a different \
    window; positive: metadata, paging or other callers), gap_percent (of file_bytes, null when \
    there are none) and not_attributable_bytes (physical bytes no file event explains). `source` \
    says where physical_bytes came from: `diskio` (measured, kernel disk events, opt-in) or \
    `pdh` (sampled once a second); with `diskio`, no_file_bytes counts disk transfers that name \
    no file. Numbers only.",
            "inputSchema": schema(json!({"window_secs": window_prop("the rates")}), &[])
        },
        {
            "name": "disk_history",
            "description": "Recent per-second throughput of one disk, oldest first, as \
    [read_bps, write_bps] pairs in bytes per second (one pair per second). Use it to see bursts \
    and trends. Works without administrator rights.",
            "inputSchema": schema(json!({
                "disk": disk_prop(),
                "seconds": {"type": "integer", "minimum": 1, "maximum": MAX_HISTORY_SECS,
                    "default": DEFAULT_HISTORY_SECS,
                    "description": "How many seconds of history. Default 60, at most 300 (the running diskwatch app keeps only 120)."}
            }), &["disk"])
        },
        {
            "name": "top_processes",
            "description": "The processes doing the most I/O on one disk over the window. Per \
    row: pid (null, with process `<unknown>`, when the process could not be told), process, \
    read_bps and write_bps (bytes per second), iops (operations per second), \
    avg_latency_ms (FILE-LEVEL response time of the process's requests in milliseconds; not the \
    same as the physical disk latency_ms of list_disks, null when unmeasured). Needs ETW, i.e. \
    administrator rights; otherwise the list is empty. Process names may be replaced by \
    process-1, process-2... when the user chose to hide them.",
            "inputSchema": schema(json!({
                "disk": disk_prop(),
                "volume": volume_prop(),
                "window_secs": window_prop("the rates"),
                "limit": limit_prop(),
                "sort_by": sort_prop(),
                "filter": filter_prop("the processes (pid, pname; a path term does not apply here)")
            }), &["disk"])
        },
        {
            "name": "top_files",
            "description": "The files with the most I/O on one disk over the window. Per row: \
    path, process, pid (null when the process could not be told), read_bps and write_bps (bytes \
    per second), iops (operations per second), \
    avg_latency_ms (FILE-LEVEL response time in milliseconds, not the physical disk latency). Needs \
    ETW, i.e. administrator rights; otherwise empty. File names reveal what the user does, so by \
    default paths are reduced to drive and extension (`C:\\*.mkv`) unless the user started the \
    server with full-path permission, then the default is `full`; `none` returns no file rows; \
    `full` is refused without that permission.",
            "inputSchema": schema(json!({
                "disk": disk_prop(),
                "volume": volume_prop(),
                "window_secs": window_prop("the rates"),
                "limit": limit_prop(),
                "sort_by": sort_prop(),
                "filter": filter_prop("the files (pid, pname, path)"),
                "paths": {"type": "string", "enum": ["none", "extension", "full"],
                    "default": default_paths(options),
                    "description": "How much of each path to reveal; see `default`."}
            }), &["disk"])
        },
        {
            "name": "find_anomalies",
            "description": "Runs the local anomaly rules (high active time, low free space, \
    latency spikes...) and returns findings sorted by severity (critical first). Each finding has \
    severity, disk (null for machine-wide), a stable code, a title and a detail text. Start here \
    to learn what deserves attention. Works without administrator rights, with fewer findings.",
            "inputSchema": schema(json!({
                "window_secs": window_prop("the analysis"),
                "filter": filter_prop("the findings that name a process or a file (pid, pname, path); machine-wide findings and findings without that field do not match a filter")
            }), &[])
        },
        {
            "name": "get_alerts",
            "description": "Long-term watchdog alerts: I/O that looks harmless second by second \
    but is wrong over minutes (a process or service that keeps reading or writing for a long time, \
    or re-reads the same file again and again). Per alert: severity, code (`sustained_io` or \
    `repeated_read`), disk, title, detail, suggestion (advice text, null when none), process, pid, \
    label (the Windows services a shared host such as svchost.exe runs, null when unknown), file \
    (for repeated_read), first_seen_ms / last_seen_ms (milliseconds timestamps) and duration_secs. \
    `params` (when known) holds the numbers behind detail and suggestion, so a client can phrase \
    them in its own language. For repeated_read, `params.modified_between_reads` true means the \
    file was modified after the first of the counted reads (false also when unknown), and \
    `params.process_count` is a lower bound of the processes of that name that read it (null \
    when unknown or hidden). `watching` tells whether the watchdog is running (it needs ETW, \
    i.e. administrator rights). \
    A `sustained_io` alert may carry `top_files`: up to 10 files (path, read_bytes, \
    write_bytes) that process moved the most bytes in during the `top_files_secs` seconds before \
    the alert was raised or escalated; later I/O is not in it. The list can be INCOMPLETE and is \
    not the whole of the traffic: smaller files are left out, rows the collector folded together \
    are lost, and `<unknown>` stands for bytes without a file name. It is missing when file names \
    are withheld. `ended` lists alerts that have cleared since the app or server started \
    watching, the last cleared first, at most 20, kept in memory only; they are not active and \
    not part of `count` (`ended_truncated` true when some did not fit). The active `alerts` are \
    served first: `ended` gets only the room they leave. When the active ones do not fit with \
    their file lists, all their `top_files`, and those of `ended`, are left out \
    (`top_files_dropped` true) before any alert is. \
    Process names, labels and file names follow the user's privacy options; with hidden process \
    names the text fields are generic. An empty `alerts` list means nothing suspicious right \
    now.",
            "inputSchema": schema(json!({}), &[])
        },
        {
            "name": "get_update",
            "description": "Whether a newer build of diskwatch is waiting in the update folder \
    the user chose in the app (a folder on this computer; nothing is downloaded). `state` is one \
    of off (no update folder), checking, none (nothing newer), newer or error; `files` names the \
    files of a newer build; `asked` is true while an earlier request waits for the user. No paths \
    are returned. Needs the diskwatch app to be running.",
            "inputSchema": schema(json!({}), &[])
        },
        {
            "name": "request_update",
            "description": "Asks the USER to install the newer build that waits in their update \
    folder. This installs nothing: the app opens a confirmation and only the user pressing \
    Install installs it, after which the app closes and starts again. `answer` is asked, \
    already_asked (an earlier request is still waiting), nothing_newer or off (no update folder, \
    or no app running). It does not wait for the decision: call get_update later to see.",
            "inputSchema": schema(json!({}), &[])
        }
    ]);
    decorate(&mut tools);
    tools
}

/// The one tool that is not a pure read: it asks the user a question in the app (D115).
const ASKING_TOOL: &str = "request_update";

/// The tools whose answer can be long: the client may keep up to the size cap of this server in
/// the conversation instead of saving it to a file (`anthropic/maxResultSizeChars`, Claude Code).
const LARGE_ANSWER: [&str; 5] = [
    "get_alerts",
    "top_files",
    "top_processes",
    "list_disks",
    "find_anomalies",
];

/// A title (for a person), hints for a client (never a security boundary: the server enforces
/// the privacy options itself) and, for long answers, the size the client may keep (D129).
fn decorate(tools: &mut Value) {
    let Some(list) = tools.as_array_mut() else {
        return;
    };
    for tool in list {
        let name = tool["name"].as_str().unwrap_or_default().to_string();
        let title = name.replace('_', " ");
        let title = title[..1].to_uppercase() + &title[1..];
        // Asking again while a request waits only answers `already_asked`: nothing changes.
        let read_only = name != ASKING_TOOL;
        tool["title"] = json!(title);
        tool["annotations"] = json!({
            "title": title,
            "readOnlyHint": read_only,
            "destructiveHint": false,
            "idempotentHint": true,
            "openWorldHint": false,
        });
        if LARGE_ANSWER.contains(&name.as_str()) {
            tool["_meta"] = json!({"anthropic/maxResultSizeChars": MAX_TOOL_OUTPUT_BYTES});
        }
    }
}

// ---------------------------------------------------------------- arguments

pub(crate) fn reject_unknown(args: &Map<String, Value>, allowed: &[&str]) -> Result<(), RpcError> {
    for k in args.keys() {
        if !allowed.contains(&k.as_str()) {
            return Err(RpcError::invalid_params(format!("unknown argument: {k}")));
        }
    }
    Ok(())
}

fn int_arg(
    args: &Map<String, Value>,
    key: &str,
    range: std::ops::RangeInclusive<u64>,
    default: Option<u64>,
) -> Result<u64, RpcError> {
    match args.get(key) {
        None => default.ok_or_else(|| RpcError::invalid_params(format!("{key} is required"))),
        Some(v) => {
            let n = v.as_u64().ok_or_else(|| {
                RpcError::invalid_params(format!("{key} must be a non-negative integer"))
            })?;
            if range.contains(&n) {
                Ok(n)
            } else {
                Err(RpcError::invalid_params(format!(
                    "{key} must be between {} and {}",
                    range.start(),
                    range.end()
                )))
            }
        }
    }
}

fn enum_arg<'a>(
    args: &'a Map<String, Value>,
    key: &str,
    allowed: &[&'a str],
    default: &'a str,
) -> Result<&'a str, RpcError> {
    match args.get(key) {
        None => Ok(default),
        Some(v) => {
            let s = v
                .as_str()
                .ok_or_else(|| RpcError::invalid_params(format!("{key} must be a string")))?;
            allowed.iter().copied().find(|a| *a == s).ok_or_else(|| {
                RpcError::invalid_params(format!("{key} must be one of: {}", allowed.join(", ")))
            })
        }
    }
}

/// The optional `volume` argument as a canonical drive letter (`C:`). Anything that is not a
/// plain drive letter (a path, a UNC name, several letters) is refused.
fn volume_arg(args: &Map<String, Value>) -> Result<Option<String>, RpcError> {
    let Some(v) = args.get("volume") else {
        return Ok(None);
    };
    let text = v
        .as_str()
        .ok_or_else(|| RpcError::invalid_params("volume must be a string"))?;
    // A trailing separator is not accepted here: the schema says letter or letter and colon.
    let canon = diskwatch_core::parse_volume_arg(text).filter(|c| {
        text.trim()
            .trim_end_matches(':')
            .eq_ignore_ascii_case(c.trim_end_matches(':'))
    });
    canon
        .map(Some)
        .ok_or_else(|| RpcError::invalid_params("volume must be a drive letter such as C or C:"))
}

/// The optional `filter` argument (D69). Absent or empty is "no filter"; a malformed text is
/// invalid params, with the message naming the term.
fn filter_arg(args: &Map<String, Value>) -> Result<Filter, RpcError> {
    let Some(v) = args.get("filter") else {
        return Ok(Filter::default());
    };
    let text = v
        .as_str()
        .ok_or_else(|| RpcError::invalid_params("filter must be a string"))?;
    Filter::parse(text).map_err(|e| RpcError::invalid_params(format!("invalid filter: {e}")))
}

fn disk_arg(args: &Map<String, Value>) -> Result<u32, RpcError> {
    let n = int_arg(args, "disk", 0..=u64::from(u32::MAX), None)?;
    u32::try_from(n).map_err(|_| RpcError::invalid_params("disk out of range"))
}

fn window_arg(args: &Map<String, Value>) -> Result<u64, RpcError> {
    int_arg(
        args,
        "window_secs",
        1..=MAX_WINDOW_SECS,
        Some(DEFAULT_WINDOW_SECS),
    )
}

/// The arguments `top_processes` and `top_files` share.
struct TableArgs {
    disk: u32,
    volume: Option<String>,
    filter: Filter,
    window: u64,
    limit: u64,
    sort: Sort,
}

fn table_args(args: &Map<String, Value>) -> Result<TableArgs, RpcError> {
    // Fields are read in this order: it decides which error a call with several bad ones gets.
    Ok(TableArgs {
        disk: disk_arg(args)?,
        volume: volume_arg(args)?,
        filter: filter_arg(args)?,
        window: window_arg(args)?,
        limit: int_arg(args, "limit", 1..=MAX_LIMIT, Some(DEFAULT_LIMIT))?,
        sort: Sort::parse(enum_arg(
            args,
            "sort_by",
            &["bytes", "iops", "latency"],
            "bytes",
        )?),
    })
}

// ---------------------------------------------------------------- output

fn text_result(text: String, is_error: bool) -> Value {
    json!({"content": [{"type": "text", "text": text}], "isError": is_error})
}

fn tool_error(message: &str) -> Value {
    text_result(json!({"error": message}).to_string(), true)
}

/// A finite number rounded to two decimals, `null` otherwise.
fn num(x: f64) -> Value {
    if x.is_finite() {
        json!((x * 100.0).round() / 100.0)
    } else {
        Value::Null
    }
}

/// Bytes or operations per second. The u64 to f64 conversion may lose precision above 2^53,
/// which is irrelevant for a rate shown to two decimals.
fn rate(count: u64, window: u64) -> f64 {
    count as f64 / window.max(1) as f64
}

/// Serialise `obj` with the list under `list_key`, dropping list items from the end until the
/// text fits in `max` bytes. Sets `"truncated": true` when anything was dropped.
pub(crate) fn finish(mut obj: Map<String, Value>, list_key: &str, max: usize) -> Value {
    let items = match obj.remove(list_key) {
        Some(Value::Array(a)) => a,
        _ => Vec::new(),
    };
    obj.insert("truncated".into(), Value::Bool(false));
    obj.insert(list_key.into(), Value::Array(Vec::new()));
    let base = Value::Object(obj.clone()).to_string().len();
    // Room for `"truncated":true` instead of false.
    let mut used = base.saturating_add(1);
    let mut keep = 0usize;
    for item in &items {
        let len = item.to_string().len().saturating_add(1);
        match used.checked_add(len) {
            Some(total) if total <= max => {
                used = total;
                keep = keep.saturating_add(1);
            }
            _ => break,
        }
    }
    let truncated = keep < items.len();
    obj.insert("truncated".into(), Value::Bool(truncated));
    obj.insert(
        list_key.into(),
        Value::Array(items.into_iter().take(keep).collect()),
    );
    let text = Value::Object(obj).to_string();
    if text.len() > max {
        // Even the empty list does not fit (absurdly long scalar fields): say so, stay valid.
        return text_result(
            json!({"truncated": true, "error": "output too large"}).to_string(),
            true,
        );
    }
    text_result(text, false)
}

fn volume_json(v: &VolumeReport) -> Value {
    let mut m = json!({
        "volume": v.volume,
        "kind": v.note.kind.as_str(),
        "read_bps": num(v.read_bps),
        "write_bps": num(v.write_bps),
        "total_bps": num(v.read_bps + v.write_bps),
        "queue": v.queue.map_or(Value::Null, num),
        "latency_ms": v.latency_ms.map_or(Value::Null, num),
        "free_bytes": v.free_bytes,
        "total_bytes": v.total_bytes,
    });
    // Only a volume on several disks has the flag: the first disk's numbers are approximate.
    if let (Some(n), Some(o)) = (v.note.spans_disks(), m.as_object_mut()) {
        o.insert("spans_disks".into(), json!(n));
    }
    m
}

fn unknown_volume(d: &DiskReport, volume: &str) -> Value {
    let valid: Vec<&str> = d.volumes.iter().map(|v| v.volume.as_str()).collect();
    let list = if valid.is_empty() {
        "none".to_string()
    } else {
        valid.join(", ")
    };
    tool_error(&format!(
        "unknown volume {volume} on disk {}; valid volumes: {list}",
        d.disk
    ))
}

fn gap_json(g: &Gap) -> Value {
    json!({
        "file_bytes": g.file_bytes,
        "physical_bytes": g.physical_bytes,
        "gap_bytes": g.gap_bytes,
        "gap_percent": g.gap_percent.map_or(Value::Null, num),
        "not_attributable_bytes": g.unattributed_bytes,
    })
}

/// The reconciliation of a disk (D67): numbers and a source label, nothing else.
fn reconcile_json(g: &DiskGap) -> Value {
    json!({
        "window_secs": g.window_secs,
        "source": g.source.as_str(),
        "read": gap_json(&g.read),
        "write": gap_json(&g.write),
        "total": gap_json(&g.total()),
        "no_file_bytes": g.no_file_bytes,
    })
}

fn disk_json(d: &DiskReport) -> Value {
    let mut v = json!({
        "volumes": d.volumes.iter().map(volume_json).collect::<Vec<_>>(),
        "disk": d.disk,
        "label": d.label,
        "read_bps": num(d.read_bps),
        "write_bps": num(d.write_bps),
        "total_bps": num(d.read_bps + d.write_bps),
        "queue": num(d.queue),
        "latency_ms": num(d.latency_ms),
        "active_percent": d.active_percent.map_or(Value::Null, num),
        "free_bytes": d.free_bytes,
        "total_bytes": d.total_bytes,
    });
    // Optional (D67): absent unless both sides are known.
    if let (Some(g), Some(m)) = (&d.reconcile, v.as_object_mut()) {
        m.insert("reconcile".into(), reconcile_json(g));
    }
    v
}

fn unknown_disk(report: &Report, disk: u32) -> Value {
    let valid: Vec<String> = report
        .disks
        .iter()
        .map(|d| {
            if d.label.is_empty() {
                d.disk.to_string()
            } else {
                format!("{} ({})", d.disk, d.label)
            }
        })
        .collect();
    let list = if valid.is_empty() {
        "none".to_string()
    } else {
        valid.join(", ")
    };
    tool_error(&format!("unknown disk {disk}; valid disks: {list}"))
}

fn counters_json(c: &Counters, window: u64) -> Vec<(&'static str, Value)> {
    let ops = c.read_ops.saturating_add(c.write_ops);
    vec![
        ("read_bps", num(rate(c.read_bytes, window))),
        ("write_bps", num(rate(c.write_bytes, window))),
        ("iops", num(rate(ops, window))),
        (
            "avg_latency_ms",
            c.avg_latency_ms().map_or(Value::Null, num),
        ),
    ]
}

#[derive(Clone, Copy)]
enum Sort {
    Bytes,
    Iops,
    Latency,
}

impl Sort {
    fn parse(s: &str) -> Self {
        match s {
            "iops" => Sort::Iops,
            "latency" => Sort::Latency,
            _ => Sort::Bytes,
        }
    }

    fn key(self, c: &Counters) -> f64 {
        match self {
            // Only used for ordering, so f64 precision loss is harmless.
            Sort::Bytes => c.read_bytes.saturating_add(c.write_bytes) as f64,
            Sort::Iops => c.read_ops.saturating_add(c.write_ops) as f64,
            Sort::Latency => c.avg_latency_ms().unwrap_or(-1.0),
        }
    }
}

/// What an answer says about rows it could not look at: the filter and a non-bytes sort only
/// work on the rows the source already picked by bytes.
fn scope_note(filtered: bool, sort: Sort) -> Option<String> {
    match (filtered, matches!(sort, Sort::Bytes)) {
        (false, true) => None,
        (true, true) => Some(FILTER_SCOPE_NOTE.to_string()),
        (false, false) => Some(SORT_SCOPE_NOTE.to_string()),
        (true, false) => Some(format!("{FILTER_SCOPE_NOTE}; {SORT_SCOPE_NOTE}")),
    }
}

fn sorted<T>(rows: &[T], sort: Sort, counters: impl Fn(&T) -> &Counters) -> Vec<&T> {
    let mut v: Vec<&T> = rows.iter().collect();
    v.sort_by(|a, b| sort.key(counters(b)).total_cmp(&sort.key(counters(a))));
    v
}

fn process_json(p: &ProcessRow, window: u64) -> Value {
    let mut m = Map::new();
    m.insert("pid".into(), json!(known_pid(p.pid)));
    m.insert("process".into(), json!(&*p.process));
    for (k, v) in counters_json(&p.counters, window) {
        m.insert(k.into(), v);
    }
    Value::Object(m)
}

/// The longest extension (without the dot) an `extension`-mode path may show.
const MAX_EXTENSION_LEN: usize = 16;

/// After `redact` an `extension` path has exactly the shape `C:\*.ext` (a drive, one separator,
/// `*`, and an optional short extension). Anything else is replaced, so a faulty redaction can
/// never leak a file or directory name through this tool.
pub(crate) fn guard_extension_path(path: &str) -> String {
    if is_extension_shape(path) {
        path.to_string()
    } else {
        "<redacted>".to_string()
    }
}

fn is_extension_shape(path: &str) -> bool {
    let b = path.as_bytes();
    // `X:` + separator, then `*`.
    if b.len() < 4 || !b[0].is_ascii_alphabetic() || b[1] != b':' || !matches!(b[2], b'\\' | b'/') {
        return false;
    }
    let Some(rest) = path.get(3..) else {
        return false;
    };
    let Some(ext) = rest.strip_prefix('*') else {
        return false;
    };
    if ext.is_empty() {
        return true;
    }
    let Some(ext) = ext.strip_prefix('.') else {
        return false;
    };
    !ext.is_empty()
        && ext.len() <= MAX_EXTENSION_LEN
        && ext
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '+'))
}

/// Replace every process name in the report by `process-1`, `process-2`... (numbered by first
/// appearance, the same name always getting the same number). Defence in depth: `redact` is
/// expected to do this, but the server does not rely on it for the process-name setting.
pub(crate) fn anonymise_process_names(report: &mut Report) {
    let mut aliases = Aliases::default();
    for d in &mut report.disks {
        for p in &mut d.top_processes {
            p.process = aliases.get(&p.process).into();
        }
        for f in &mut d.top_files {
            f.process = aliases.get(&f.process).into();
        }
    }
    // The volume tables repeat the disk's rows: they are named after the disks' own tables.
    for v in report.disks.iter_mut().flat_map(|d| d.volumes.iter_mut()) {
        for p in &mut v.top_processes {
            p.process = aliases.get(&p.process).into();
        }
        for f in &mut v.top_files {
            f.process = aliases.get(&f.process).into();
        }
    }
}

/// A path as an answer shows it. The `filter` of `top_files` matches this same text, so it can
/// never see more than the rows do.
fn shown_path(path: &str, paths: PathDetail) -> String {
    if is_fixed_word(path) {
        return path.to_string();
    }
    match paths {
        PathDetail::Full => path.to_string(),
        _ => guard_extension_path(path),
    }
}

fn file_json(f: &FileRow, window: u64, paths: PathDetail) -> Value {
    let mut m = Map::new();
    m.insert("path".into(), json!(shown_path(&f.path, paths)));
    m.insert("process".into(), json!(&*f.process));
    m.insert("pid".into(), json!(known_pid(f.pid)));
    for (k, v) in counters_json(&f.counters, window) {
        m.insert(k.into(), v);
    }
    Value::Object(m)
}

// ---------------------------------------------------------------- dispatch

/// Run one tool. `Err` is a protocol error (-32602); tool failures are `Ok` with `isError`.
pub(crate) fn call(
    src: &dyn ReportSource,
    name: &str,
    args: &Map<String, Value>,
    options: &ServerOptions,
) -> Result<Value, RpcError> {
    match name {
        "get_status" => {
            reject_unknown(args, &[])?;
            Ok(get_status(src, options))
        }
        "list_disks" => {
            reject_unknown(args, &["window_secs"])?;
            Ok(list_disks(src, window_arg(args)?))
        }
        "disk_history" => {
            reject_unknown(args, &["disk", "seconds"])?;
            let disk = disk_arg(args)?;
            let secs = int_arg(
                args,
                "seconds",
                1..=MAX_HISTORY_SECS,
                Some(DEFAULT_HISTORY_SECS),
            )?;
            Ok(disk_history(src, disk, secs))
        }
        "top_processes" => {
            reject_unknown(
                args,
                &[
                    "disk",
                    "volume",
                    "window_secs",
                    "limit",
                    "sort_by",
                    "filter",
                ],
            )?;
            Ok(top_processes(src, options, table_args(args)?))
        }
        "top_files" => {
            reject_unknown(
                args,
                &[
                    "disk",
                    "volume",
                    "window_secs",
                    "limit",
                    "sort_by",
                    "paths",
                    "filter",
                ],
            )?;
            let table = table_args(args)?;
            let word = enum_arg(
                args,
                "paths",
                &["none", "extension", "full"],
                default_paths(options),
            )?;
            let paths = PathDetail::from_word(word).unwrap_or(PathDetail::Extension);
            Ok(top_files(src, options, table, paths))
        }
        "find_anomalies" => {
            reject_unknown(args, &["window_secs", "filter"])?;
            let filter = filter_arg(args)?;
            Ok(find_anomalies(src, options, window_arg(args)?, &filter))
        }
        "get_alerts" => {
            reject_unknown(args, &[])?;
            Ok(get_alerts(src, options))
        }
        "get_update" => {
            reject_unknown(args, &[])?;
            Ok(get_update(src))
        }
        "request_update" => {
            reject_unknown(args, &[])?;
            Ok(request_update(src))
        }
        _ => Err(RpcError::invalid_params(format!("unknown tool: {name}"))),
    }
}

/// The source's report; `Err` is the tool error of a refusal, so that "nothing was read" never
/// looks like an idle machine, a missing disk or missing administrator rights.
fn fetch(src: &dyn ReportSource, window: u64) -> Result<Report, Value> {
    let report = src.report(window);
    match src.refusal() {
        Some(why) => Err(tool_error(&why)),
        None => Ok(report),
    }
}

fn get_status(src: &dyn ReportSource, options: &ServerOptions) -> Value {
    let report = match fetch(src, DEFAULT_WINDOW_SECS) {
        Ok(report) => report,
        Err(error) => return error,
    };
    let mut m = Map::new();
    m.insert("status".into(), json!(src.status()));
    m.insert("etw_available".into(), json!(report.etw_available));
    m.insert("disk_count".into(), json!(report.disks.len()));
    m.insert("lost_events".into(), json!(report.lost_events));
    m.insert("unnamed_events".into(), json!(report.unnamed_events));
    m.insert("unmapped_events".into(), json!(report.unmapped_events));
    m.insert("active_alerts".into(), json!(src.alerts().len()));
    m.insert(
        "privacy".into(),
        json!({"full_paths_allowed": options.allow_full_paths,
               "process_names": options.process_names}),
    );
    m.insert("profile".into(), json!(options.profile.name()));
    // Optional (D67): how many disks have a file-level versus physical comparison, and from
    // which sources. Absent when none has.
    let mut sources: Vec<&str> = report
        .disks
        .iter()
        .filter_map(|d| d.reconcile.as_ref().map(|g| g.source.as_str()))
        .collect();
    let with_data = sources.len();
    sources.sort_unstable();
    sources.dedup();
    if with_data > 0 {
        m.insert(
            "reconcile".into(),
            json!({"disks": with_data, "sources": sources}),
        );
    }
    // Which build answers (D48): version, short git commit and the executable's file time as
    // Unix ms (`null` when unknown). No path, no user name.
    let build = diskwatch_core::buildinfo::current();
    m.insert(
        "build".into(),
        json!({"version": build.version, "git": build.git, "built_ms": build.built_ms()}),
    );
    if !report.etw_available {
        m.insert("note".into(), json!(ETW_NOTE));
    }
    let mut text = Value::Object(m).to_string();
    if text.len() > MAX_TOOL_OUTPUT_BYTES {
        // Only an absurdly long status string can get here; keep the JSON valid.
        text = json!({"truncated": true, "error": "status too long"}).to_string();
    }
    text_result(text, false)
}

fn list_disks(src: &dyn ReportSource, window: u64) -> Value {
    let report = match fetch(src, window) {
        Ok(report) => report,
        Err(error) => return error,
    };
    let mut m = Map::new();
    m.insert(
        "window_secs".into(),
        json!(effective_window(&report, window)),
    );
    m.insert("etw_available".into(), json!(report.etw_available));
    m.insert(
        "disks".into(),
        Value::Array(report.disks.iter().map(disk_json).collect()),
    );
    finish(m, "disks", MAX_TOOL_OUTPUT_BYTES)
}

fn disk_history(src: &dyn ReportSource, disk: u32, seconds: u64) -> Value {
    let report = match fetch(src, seconds) {
        Ok(report) => report,
        Err(error) => return error,
    };
    let Some(d) = report.disks.iter().find(|d| d.disk == disk) else {
        return unknown_disk(&report, disk);
    };
    let want = usize::try_from(seconds).unwrap_or(usize::MAX);
    let skip = d.history.len().saturating_sub(want);
    let samples: Vec<Value> = d
        .history
        .iter()
        .skip(skip)
        .map(|(r, w)| json!([num(*r), num(*w)]))
        .collect();
    let mut m = Map::new();
    m.insert("disk".into(), json!(disk));
    m.insert("columns".into(), json!(["read_bps", "write_bps"]));
    m.insert("seconds".into(), json!(samples.len()));
    if samples.len() < want {
        m.insert("note".into(), json!(SHORT_HISTORY_NOTE));
    }
    m.insert("samples".into(), Value::Array(samples));
    finish(m, "samples", MAX_TOOL_OUTPUT_BYTES)
}

/// Fetch the report and redact it for the given detail. Returns the redacted report.
fn redacted(
    src: &dyn ReportSource,
    options: &ServerOptions,
    window: u64,
    paths: PathDetail,
) -> Result<(Report, Redaction), Value> {
    let r = Redaction {
        paths,
        process_names: options.process_names,
    };
    let mut report = redact(&fetch(src, window)?, r);
    if !options.process_names {
        anonymise_process_names(&mut report);
    }
    Ok((report, r))
}

/// Said when the app that serves the data withholds the file names (no rows, or rows whose path
/// is `<redacted>`).
const SOURCE_HIDES_FILES_NOTE: &str = "file names are withheld by the running diskwatch app: its \
AI bridge is set to show no file names, so rows are missing or read <redacted>. This says nothing about disk activity; ask the user to \
choose \"extension\" or \"full\" file names in that panel.";

/// Said by `get_alerts` when the running app withholds file names.
const SOURCE_HIDES_ALERT_FILES_NOTE: &str = "the running diskwatch app withholds file names: its AI bridge is set to show none, so alerts carry no file and no top_files.";

/// Said when a volume was asked for, its tables are empty and the disk's are not: the source
/// (for example the GUI bridge) fills only the disk tables.
const NO_VOLUME_TABLES_NOTE: &str = "per-volume tables are not available from this source";

fn effective_window(report: &Report, requested: u64) -> u64 {
    if report.window_secs == 0 {
        requested
    } else {
        report.window_secs
    }
}

/// The disk and, when one was asked for, its volume; `Err` is the tool error that names the
/// valid ones.
fn disk_and_volume<'a>(
    report: &'a Report,
    disk: u32,
    volume: Option<&str>,
) -> Result<(&'a DiskReport, Option<&'a VolumeReport>), Value> {
    let Some(d) = report.disks.iter().find(|d| d.disk == disk) else {
        return Err(unknown_disk(report, disk));
    };
    let vol = match volume {
        Some(v) => match d.volume(v) {
            Some(x) => Some(x),
            None => return Err(unknown_volume(d, v)),
        },
        None => None,
    };
    Ok((d, vol))
}

fn top_processes(src: &dyn ReportSource, options: &ServerOptions, args: TableArgs) -> Value {
    let TableArgs {
        disk,
        volume,
        filter,
        window,
        limit,
        sort,
    } = args;
    let report = match redacted(src, options, window, PathDetail::None) {
        Ok((report, _)) => report,
        Err(error) => return error,
    };
    let (d, vol) = match disk_and_volume(&report, disk, volume.as_deref()) {
        Ok(found) => found,
        Err(error) => return error,
    };
    let win = effective_window(&report, window);
    let take = usize::try_from(limit).unwrap_or(usize::MAX);
    let table = vol.map_or(&d.top_processes, |v| &v.top_processes);
    // The filter reads the redacted rows (hidden names are already `process-N`), so it can never
    // match on, or reveal, more than the rows themselves show.
    let rows: Vec<Value> = sorted(table, sort, |p| &p.counters)
        .into_iter()
        .filter(|p| filter.matches_process(p.pid, &p.process))
        .take(take)
        .map(|p| process_json(p, win))
        .collect();
    let mut m = Map::new();
    m.insert("disk".into(), json!(disk));
    if let Some(v) = vol {
        m.insert("volume".into(), json!(v.volume));
    }
    m.insert("window_secs".into(), json!(win));
    if vol.is_some_and(|v| v.top_processes.is_empty()) && !d.top_processes.is_empty() {
        m.insert("note".into(), json!(NO_VOLUME_TABLES_NOTE));
    } else if rows.is_empty() && !report.etw_available {
        m.insert("note".into(), json!(ETW_NOTE));
    } else if let Some(note) = scope_note(!filter.is_empty(), sort) {
        m.insert("note".into(), json!(note));
    }
    m.insert("processes".into(), Value::Array(rows));
    finish(m, "processes", MAX_TOOL_OUTPUT_BYTES)
}

fn top_files(
    src: &dyn ReportSource,
    options: &ServerOptions,
    args: TableArgs,
    paths: PathDetail,
) -> Value {
    let TableArgs {
        disk,
        volume,
        filter,
        window,
        limit,
        sort,
    } = args;
    if paths == PathDetail::Full && !options.allow_full_paths {
        return tool_error(
            "full paths were refused: the server was started without full-path permission; \
use paths \"extension\" or \"none\", or ask the user to start diskwatch with full paths allowed",
        );
    }
    let report = match redacted(src, options, window, paths) {
        Ok((report, _)) => report,
        Err(error) => return error,
    };
    let (d, vol) = match disk_and_volume(&report, disk, volume.as_deref()) {
        Ok(found) => found,
        Err(error) => return error,
    };
    let win = effective_window(&report, window);
    let take = usize::try_from(limit).unwrap_or(usize::MAX);
    let table = vol.map_or(&d.top_files, |v| &v.top_files);
    let rows: Vec<Value> = if paths == PathDetail::None {
        // No file rows at all, whatever the report holds.
        Vec::new()
    } else {
        // Match the path exactly as the answer would show it: `C:\*.mkv` at the default level
        // (never the real path, so a `path~secret` cannot tell whether a path exists), the full
        // path only when the server was started with full-path permission.
        sorted(table, sort, |f| &f.counters)
            .into_iter()
            .filter(|f| filter.matches_file(&shown_path(&f.path, paths), f.pid, &f.process))
            .take(take)
            .map(|f| file_json(f, win, paths))
            .collect()
    };
    let mut m = Map::new();
    m.insert("disk".into(), json!(disk));
    if let Some(v) = vol {
        m.insert("volume".into(), json!(v.volume));
    }
    m.insert("window_secs".into(), json!(win));
    m.insert("paths".into(), json!(paths.as_str()));
    if paths == PathDetail::None {
        m.insert(
            "note".into(),
            json!("paths is none: file rows are withheld."),
        );
    } else if src.source_path_ceiling() == Some(PathDetail::None) {
        m.insert("note".into(), json!(SOURCE_HIDES_FILES_NOTE));
    } else if vol.is_some_and(|v| v.top_files.is_empty()) && !d.top_files.is_empty() {
        m.insert("note".into(), json!(NO_VOLUME_TABLES_NOTE));
    } else if rows.is_empty() && !report.etw_available {
        m.insert("note".into(), json!(ETW_NOTE));
    } else if let Some(note) = scope_note(!filter.is_empty(), sort) {
        m.insert("note".into(), json!(note));
    }
    m.insert("files".into(), Value::Array(rows));
    finish(m, "files", MAX_TOOL_OUTPUT_BYTES)
}

/// The structured facts behind a finding (D63), `kind` = the finding's code. A hidden name is
/// null and a non-finite number is null.
fn finding_params_json(p: &FindingParams) -> Value {
    match p {
        FindingParams::HighActiveTime {
            percent,
            warn_percent,
            crit_percent,
        } => json!({"kind": p.code(), "percent": percent, "warn_percent": warn_percent,
                    "crit_percent": crit_percent}),
        FindingParams::HighQueue { queue, warn, crit } => {
            json!({"kind": p.code(), "queue": queue, "warn": warn, "crit": crit})
        }
        FindingParams::HighLatency {
            ms,
            warn_ms,
            crit_ms,
        } => json!({"kind": p.code(), "ms": ms, "warn_ms": warn_ms, "crit_ms": crit_ms}),
        FindingParams::LowFreeSpace {
            free_bytes,
            total_bytes,
            percent,
            warn_percent,
            crit_percent,
        } => json!({"kind": p.code(), "free_bytes": free_bytes, "total_bytes": total_bytes,
                    "percent": percent, "warn_percent": warn_percent,
                    "crit_percent": crit_percent}),
        FindingParams::ThroughputSpike {
            what,
            recent_bps,
            median_bps,
            recent_secs,
            earlier_secs,
            factor,
        } => json!({"kind": p.code(), "what": what.as_str(), "recent_bps": recent_bps,
                    "median_bps": median_bps, "recent_secs": recent_secs,
                    "earlier_secs": earlier_secs, "factor": factor}),
        FindingParams::DominantProcess {
            process,
            pid,
            share_percent,
            disk_bps,
            window_secs,
        } => json!({"kind": p.code(), "process": process, "pid": known_pid(*pid),
                    "share_percent": share_percent, "disk_bps": disk_bps,
                    "window_secs": window_secs}),
        FindingParams::SlowResponse {
            kind,
            name,
            pid,
            avg_ms,
            ops,
            threshold_ms,
        } => json!({"kind": p.code(), "what": kind.as_str(), "name": name, "pid": known_pid(*pid),
                    "avg_ms": avg_ms, "ops": ops, "threshold_ms": threshold_ms}),
        FindingParams::DataQuality {
            lost,
            unnamed,
            unmapped,
        } => json!({"kind": p.code(), "lost": lost, "unnamed": unnamed, "unmapped": unmapped}),
        FindingParams::EtwUnavailable => json!({"kind": p.code()}),
    }
}

/// What a finding says about a process or a file, for the filter: its pid, the process name and
/// the path, each only when the (already limited) params carry it.
pub(crate) fn finding_keys(p: Option<&FindingParams>) -> (Option<u32>, Option<&str>, Option<&str>) {
    match p {
        Some(FindingParams::DominantProcess { process, pid, .. }) => {
            (Some(*pid), process.as_deref(), None)
        }
        Some(FindingParams::SlowResponse {
            kind, name, pid, ..
        }) => match kind {
            SlowKind::Process => (Some(*pid), name.as_deref(), None),
            SlowKind::File => (Some(*pid), None, name.as_deref()),
        },
        _ => (None, None, None),
    }
}

fn find_anomalies(
    src: &dyn ReportSource,
    options: &ServerOptions,
    window: u64,
    filter: &Filter,
) -> Value {
    // Findings may quote process names, never paths.
    let (report, r) = match redacted(src, options, window, PathDetail::None) {
        Ok(found) => found,
        Err(error) => return error,
    };
    let mut found = analyze_with(&report, &options.profile.thresholds());
    // The structured params shrink the way the texts do (D63): hidden names are dropped.
    limit_finding_params(&mut found, r);
    // The filter reads the limited params, i.e. exactly what the answer shows.
    found.retain(|f| {
        let (pid, name, path) = finding_keys(f.params.as_ref());
        filter.matches_finding(pid, name, path)
    });
    let findings: Vec<Value> = found
        .iter()
        .map(|f| {
            let mut m = Map::new();
            m.insert("severity".into(), json!(f.severity.as_str()));
            m.insert("disk".into(), json!(f.disk));
            m.insert("code".into(), json!(f.code));
            m.insert("title".into(), json!(f.title));
            m.insert("detail".into(), json!(f.detail));
            // Additive: absent when the finding has no params.
            if let Some(p) = &f.params {
                m.insert("params".into(), finding_params_json(p));
            }
            Value::Object(m)
        })
        .collect();
    let mut m = Map::new();
    m.insert(
        "window_secs".into(),
        json!(effective_window(&report, window)),
    );
    m.insert("profile".into(), json!(options.profile.name()));
    m.insert("findings".into(), Value::Array(findings));
    finish(m, "findings", MAX_TOOL_OUTPUT_BYTES)
}

// ---------------------------------------------------------------- alerts

/// `<unknown>` and `<other>` stand for bytes of no one process or file: they are not names, so
/// they are neither hidden nor numbered.
fn is_fixed_word(s: &str) -> bool {
    s == UNKNOWN_FILE || s == OTHER
}

/// Numbers strings `process-1`, `process-2`... by first appearance; the same text always gets
/// the same number.
#[derive(Default)]
struct Aliases(Vec<String>);

impl Aliases {
    fn get(&mut self, text: &str) -> String {
        if is_fixed_word(text) {
            return text.to_string();
        }
        let idx = match self.0.iter().position(|n| n == text) {
            Some(i) => i,
            None => {
                self.0.push(text.to_string());
                self.0.len().saturating_sub(1)
            }
        };
        format!("process-{}", idx.saturating_add(1))
    }
}

fn suggestion_params_json(k: &SuggestionKind) -> Value {
    match k {
        SuggestionKind::RestartService { name } => json!({"kind": "restart_service", "name": name}),
        SuggestionKind::ProgramFileOther { file_name, reader } => {
            json!({"kind": "program_file_other", "file_name": file_name, "reader": reader})
        }
        SuggestionKind::KeepsReadingSameFile { image } => {
            json!({"kind": "keeps_reading_same_file", "image": image})
        }
        SuggestionKind::CheckProcess { image } => json!({"kind": "check_process", "image": image}),
    }
}

/// The structured facts behind the texts (D56). Non-finite numbers become null.
fn alert_params_json(p: &AlertParams) -> Value {
    match p {
        AlertParams::SustainedIo {
            avg_bps,
            read_bps,
            write_bps,
            active_fraction,
            window_secs,
            hosted_services,
            suggestion,
        } => json!({
            "kind": "sustained_io",
            "avg_bps": avg_bps,
            "read_bps": read_bps,
            "write_bps": write_bps,
            "active_fraction": active_fraction,
            "window_secs": window_secs,
            "hosted_services": hosted_services,
            "suggestion": suggestion.as_ref().map(suggestion_params_json),
        }),
        AlertParams::RepeatedRead {
            read_bytes,
            window_secs,
            file_size,
            ratio,
            modified_between_reads,
            process_count,
            suggestion,
        } => json!({
            "kind": "repeated_read",
            "read_bytes": read_bytes,
            "window_secs": window_secs,
            "file_size": file_size,
            "ratio": ratio,
            "modified_between_reads": modified_between_reads,
            "process_count": process_count,
            "suggestion": suggestion.as_ref().map(suggestion_params_json),
        }),
    }
}

/// An alert's path as the options allow it, for its `file` and for each of its `top_files`.
fn alert_path(path: &str, options: &ServerOptions) -> String {
    if options.allow_full_paths {
        path.to_string()
    } else {
        guard_extension_path(&extension_path(path))
    }
}

fn alert_json(a: &Alert, options: &ServerOptions, aliases: &mut Aliases) -> Value {
    let names_visible = options.process_names;
    let file = a.file.as_deref().map(|f| alert_path(f, options));
    // The original title/detail/suggestion embed names and paths. They are used as they are only
    // when nothing in them is hidden; otherwise they are built again from the structured fields.
    let text_is_safe = names_visible && (a.file.is_none() || options.allow_full_paths);
    let duration_secs = a.last_seen_ms.saturating_sub(a.first_seen_ms) / 1000;
    let (process, pid, label) = if names_visible {
        (a.process.clone(), a.pid, a.label.clone())
    } else {
        (
            aliases.get(&a.process),
            0,
            a.label.as_deref().map(|l| aliases.get(l)),
        )
    };
    let (title, detail, suggestion) = if text_is_safe {
        (a.title.clone(), a.detail.clone(), a.suggestion.clone())
    } else {
        let who = match &label {
            Some(l) => format!("{process} ({l})"),
            None => process.clone(),
        };
        let (title, tail) = match (a.code, &file) {
            ("repeated_read", Some(f)) => (
                format!("{who} keeps re-reading {f} on disk {}", a.disk),
                "The same file was read again and again.",
            ),
            ("repeated_read", None) => (
                format!("{who} keeps re-reading a file on disk {}", a.disk),
                "The same file was read again and again.",
            ),
            _ => (
                format!("{who} has kept disk {} busy for a long time", a.disk),
                "The disk activity did not stop.",
            ),
        };
        (
            title,
            format!("{tail} It has lasted {duration_secs} s so far."),
            None,
        )
    };
    let mut v = json!({
        "severity": a.severity.as_str(),
        "code": a.code,
        "disk": a.disk,
        "title": title,
        "detail": detail,
        "suggestion": suggestion,
        "process": process,
        "pid": known_pid(pid),
        "label": label,
        "file": file,
        "first_seen_ms": a.first_seen_ms,
        "last_seen_ms": a.last_seen_ms,
        "duration_secs": duration_secs,
    });
    // Additive (D56): the numbers behind the texts. Names (hosted services, the advice) only
    // when the original texts are shown; otherwise the numbers-only form, the same rule as the
    // bridge's `limit_alerts`.
    if let (Some(p), Some(m)) = (&a.params, v.as_object_mut()) {
        let shown = if text_is_safe {
            p.clone()
        } else {
            p.numbers_only()
        };
        m.insert("params".into(), alert_params_json(&shown));
    }
    // Additive: the files taken with the alert, under the same path rule as `file`.
    if let (false, Some(m)) = (a.top_files.is_empty(), v.as_object_mut()) {
        let files: Vec<Value> = a
            .top_files
            .iter()
            .map(|f| {
                // The fixed words for unnamed or folded bytes name no file.
                let fixed = f.path == UNKNOWN_FILE || f.path == OTHER;
                let path = if fixed {
                    f.path.clone()
                } else {
                    alert_path(&f.path, options)
                };
                json!({"path": path, "read_bytes": f.read_bytes, "write_bytes": f.write_bytes})
            })
            .collect();
        m.insert("top_files".into(), Value::Array(files));
        m.insert("top_files_secs".into(), json!(a.top_files_secs));
    }
    // Additive (D49): present only when known; numbers and a fixed word, never a name.
    if let (Some(c), Some(m)) = (&a.cache_served, v.as_object_mut()) {
        m.insert(
            "cache".into(),
            json!({
                "state": c.class.as_str(),
                "file_read_bytes": c.file_read_bytes,
                "disk_read_bytes": c.disk_read_bytes,
            }),
        );
    }
    v
}

/// How many items from the head of a list fit in `room` bytes, and the bytes they take.
fn fitting(items: &[Value], room: usize) -> (usize, usize) {
    let mut used = 0usize;
    let mut count = 0usize;
    for item in items {
        let next = used.saturating_add(item.to_string().len().saturating_add(1));
        if next > room {
            break;
        }
        used = next;
        count = count.saturating_add(1);
    }
    (count, used)
}

/// Take the file lists out of alert items. True when there was any.
fn drop_top_files(items: &mut [Value]) -> bool {
    let mut any = false;
    for m in items.iter_mut().filter_map(Value::as_object_mut) {
        any |= m.remove("top_files").is_some();
        m.remove("top_files_secs");
    }
    any
}

/// What `get_update` answers: words and file names only, never the folder.
fn get_update(src: &dyn ReportSource) -> Value {
    let info = src.update_info().clamped();
    text_result(
        json!({"state": info.state, "files": info.files, "asked": info.asked}).to_string(),
        false,
    )
}

/// What `request_update` answers. Only a request: the user decides in the app.
fn request_update(src: &dyn ReportSource) -> Value {
    let answer = src.request_update();
    text_result(
        json!({
            "answer": answer.word(),
            "note": "nothing was installed: the user has to press Install in the app",
        })
        .to_string(),
        false,
    )
}

fn get_alerts(src: &dyn ReportSource, options: &ServerOptions) -> Value {
    // The report first: once the source has answered it, the alert list is a real one too.
    // The watchdog is fed by ETW, so it runs exactly when ETW does.
    let watching = match fetch(src, DEFAULT_WINDOW_SECS) {
        Ok(report) => report.etw_available,
        Err(error) => return error,
    };
    let alerts = src.alerts();
    let mut aliases = Aliases::default();
    let mut items: Vec<Value> = alerts
        .iter()
        .map(|a| alert_json(a, options, &mut aliases))
        .collect();
    let ended = src.ended_alerts();
    let mut m = Map::new();
    m.insert("count".into(), json!(items.len()));
    m.insert("watching".into(), json!(watching));
    if !watching {
        m.insert("note".into(), json!(ETW_NOTE));
    } else if src.source_path_ceiling() == Some(PathDetail::None) {
        m.insert("note".into(), json!(SOURCE_HIDES_ALERT_FILES_NOTE));
    }
    // The room for the two lists: everything else, with every flag that may be added, is taken
    // off first. The active alerts are served from it before any cleared one.
    let mut shell = m.clone();
    for flag in ["truncated", "ended_truncated", "top_files_dropped"] {
        shell.insert(flag.into(), Value::Bool(false));
    }
    shell.insert("ended".into(), Value::Array(Vec::new()));
    shell.insert("alerts".into(), Value::Array(Vec::new()));
    let free = MAX_TOOL_OUTPUT_BYTES
        .saturating_sub(Value::Object(shell).to_string().len().saturating_add(1));
    // The file lists are extra detail: they go before any active alert does, as on the bridge.
    let dropped = fitting(&items, free).0 < items.len() && drop_top_files(&mut items);
    if dropped {
        m.insert("top_files_dropped".into(), Value::Bool(true));
    }
    // The cleared alerts get what the active ones leave, at most half of the answer.
    let mut room = free
        .saturating_sub(fitting(&items, free).1)
        .min(MAX_TOOL_OUTPUT_BYTES / 2);
    let mut cleared = Vec::new();
    for a in &ended {
        let mut item = alert_json(a, options, &mut aliases);
        if dropped {
            // Detail of a cleared alert never takes the place of that of an active one.
            drop_top_files(std::slice::from_mut(&mut item));
        }
        let Some(left) = room.checked_sub(item.to_string().len().saturating_add(1)) else {
            break;
        };
        room = left;
        cleared.push(item);
    }
    if cleared.len() < ended.len() {
        m.insert("ended_truncated".into(), Value::Bool(true));
    }
    m.insert("ended".into(), Value::Array(cleared));
    m.insert("alerts".into(), Value::Array(items));
    finish(m, "alerts", MAX_TOOL_OUTPUT_BYTES)
}
