//! MCP (Model Context Protocol) server over stdio: lets an agent ask diskwatch what the disks
//! are doing. Local only: it reads stdin and writes stdout, never opens a socket.
//!
//! Transport: line-delimited JSON-RPC 2.0 (one message per line), tools and prompts. Batches are
//! accepted only after protocol 2025-03-26 was negotiated.
//!
//! Privacy: the tools that return report rows or findings run the report through
//! `diskwatch_core::report::redact` first; `get_alerts` applies the same options to each alert in
//! `tools::alert_json`.

mod prompts;
mod tools;

#[cfg(test)]
mod tests;

use diskwatch_core::profile::Profile;
use diskwatch_core::report::Report;
use diskwatch_core::update_info::{UpdateAnswer, UpdateInfo};
use serde_json::{json, Map, Value};
use std::borrow::Cow;
use std::io::{BufRead, Write};

/// Longest accepted input line in bytes; longer lines are rejected without parsing.
pub const MAX_LINE_BYTES: usize = 1024 * 1024;
/// Largest tool output text in bytes.
pub const MAX_TOOL_OUTPUT_BYTES: usize = 64 * 1024;

const SUPPORTED_VERSIONS: [&str; 3] = ["2024-11-05", "2025-03-26", "2025-06-18"];
const LATEST_VERSION: &str = "2025-06-18";
/// The only supported version whose spec allows JSON-RPC batches.
const BATCH_VERSION: &str = "2025-03-26";

const PARSE_ERROR: i64 = -32700;
const INVALID_REQUEST: i64 = -32600;
const METHOD_NOT_FOUND: i64 = -32601;
const INVALID_PARAMS: i64 = -32602;
const SERVER_BUSY: i64 = -32000;

/// Where the server gets its data. The binary implements it with the live collectors; tests use
/// a fake.
pub trait ReportSource {
    /// A fresh report; `window_secs` is the averaging window for process/file rows.
    fn report(&self, window_secs: u64) -> Report;
    /// Why the last `report` holds nothing: the source was asked and refused (the running app
    /// is busy, for instance). The tools answer with this instead of the empty report.
    fn refusal(&self) -> Option<String> {
        None
    }
    /// The file name ceiling the data source itself applied to the last report, when it has
    /// one (the running app, through the bridge).
    fn source_path_ceiling(&self) -> Option<diskwatch_core::report::PathDetail> {
        None
    }
    /// Where an update stands in the running app (D115); off for a source that offers none.
    fn update_info(&self) -> UpdateInfo {
        UpdateInfo::off()
    }
    /// Ask the user, through the running app, to install the newer build. This never installs.
    fn request_update(&self) -> UpdateAnswer {
        UpdateAnswer::Off
    }
    /// Short human text about the data source, e.g. "ETW running" or
    /// "not elevated: per-disk totals only".
    fn status(&self) -> String;
    /// Active long-term watchdog alerts (see `diskwatch_core::watch`). Sources without a
    /// watchdog have none.
    fn alerts(&self) -> Vec<diskwatch_core::watch::Alert> {
        Vec::new()
    }
    /// Alerts that cleared (see `Watchdog::ended_alerts`).
    fn ended_alerts(&self) -> Vec<diskwatch_core::watch::Alert> {
        Vec::new()
    }
}

/// What the server may reveal. The defaults are the safe ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServerOptions {
    /// Honour `paths: "full"` in `top_files`.
    pub allow_full_paths: bool,
    /// Keep real process names (otherwise `process-1`, `process-2`...).
    pub process_names: bool,
    /// Threshold profile behind `find_anomalies` (the watchdog is configured by the caller).
    pub profile: Profile,
}

impl Default for ServerOptions {
    fn default() -> Self {
        Self {
            allow_full_paths: false,
            process_names: true,
            profile: Profile::Standard,
        }
    }
}

/// A JSON-RPC error: code and message.
pub(crate) struct RpcError {
    code: i64,
    message: String,
}

impl RpcError {
    pub(crate) fn invalid_params(message: impl Into<String>) -> Self {
        Self {
            code: INVALID_PARAMS,
            message: message.into(),
        }
    }
}

fn error_response(id: &Value, code: i64, message: &str) -> String {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}}).to_string()
}

fn result_response(id: &Value, result: Value) -> String {
    json!({"jsonrpc": "2.0", "id": id, "result": result}).to_string()
}

const INSTRUCTIONS: &str = "diskwatch reports what the local Windows disks are doing. \
Rates are bytes per second averaged over the window; latency is in milliseconds. Disk-level \
numbers (list_disks, disk_history) come from performance counters and need no special rights; \
their latency is the physical response time of the disk. Per-process and per-file data \
(top_processes, top_files) comes from ETW and is only available when diskwatch runs as \
administrator (check get_status: etw_available); without elevation those lists are empty. \
File-level response time is measured per request at the file system and is not the same as the \
physical disk response time. File paths are withheld by default; the user decides what is \
shared. get_alerts returns the long-term watchdog alerts (a process or service that keeps \
reading or writing for minutes, or re-reads the same file), and under `ended` the ones that \
cleared; check it after find_anomalies. get_update says whether a newer diskwatch build waits \
in the update folder the user chose; request_update asks the USER to install it (the user must \
press Install in the app: you cannot install anything). \
Start with get_status, then list_disks, find_anomalies and get_alerts.";

/// Per-connection state: the negotiated protocol version decides whether JSON-RPC batches are
/// accepted (2025-03-26 allows them; 2024-11-05 and 2025-06-18 do not).
#[derive(Debug, Default)]
struct Session {
    batches: bool,
}

/// Handle one JSON-RPC message (one line). Returns the response line, or `None` for
/// notifications. Pure: no I/O besides `src`. Stateless, so batches are always rejected here;
/// `serve` accepts them once `2025-03-26` has been negotiated.
pub fn handle_message(
    src: &dyn ReportSource,
    line: &str,
    options: &ServerOptions,
) -> Option<String> {
    handle_line(src, line, options, &mut Session::default())
}

fn handle_line(
    src: &dyn ReportSource,
    line: &str,
    options: &ServerOptions,
    session: &mut Session,
) -> Option<String> {
    if line.len() > MAX_LINE_BYTES {
        return Some(oversized_response());
    }
    let value: Value = match serde_json::from_str(line) {
        Ok(v) => v,
        Err(_) => return Some(error_response(&Value::Null, PARSE_ERROR, "parse error")),
    };
    match value {
        Value::Array(items) => {
            if !session.batches {
                return Some(error_response(
                    &Value::Null,
                    INVALID_REQUEST,
                    "batch requests are not supported",
                ));
            }
            handle_batch(src, &items, options)
        }
        other => handle_value(src, &other, options, Some(session)),
    }
}

/// Handle a batch: one response per request, none for notifications; `None` when the batch holds
/// only notifications. The summed size of the responses stays within `MAX_TOOL_OUTPUT_BYTES`:
/// once it would be exceeded, the remaining requests are answered with a small error instead of
/// being run.
fn handle_batch(
    src: &dyn ReportSource,
    items: &[Value],
    options: &ServerOptions,
) -> Option<String> {
    if items.is_empty() {
        return Some(error_response(&Value::Null, INVALID_REQUEST, "empty batch"));
    }
    // Leave room for the closing error entry, so the whole array stays within the cap.
    const BUDGET: usize = MAX_TOOL_OUTPUT_BYTES - 256;
    let mut responses: Vec<String> = Vec::new();
    let mut total: usize = 2; // the brackets
    let mut truncated = false;
    let mut unanswered: usize = 0;
    for item in items {
        let has_id = matches!(
            item.get("id"),
            Some(Value::Null | Value::String(_) | Value::Number(_))
        );
        if truncated {
            // Over budget: do not run it.
            if has_id {
                unanswered = unanswered.saturating_add(1);
            }
            continue;
        }
        let resp = if item.get("method").and_then(Value::as_str) == Some("initialize") {
            Some(error_response(
                item.get("id").unwrap_or(&Value::Null),
                INVALID_REQUEST,
                "initialize must not be part of a batch",
            ))
        } else {
            handle_value(src, item, options, None)
        };
        if let Some(r) = resp {
            // `+ 1` for the separating comma.
            let next = total.saturating_add(r.len()).saturating_add(1);
            if next > BUDGET {
                truncated = true;
                unanswered = unanswered.saturating_add(1);
                continue;
            }
            total = next;
            responses.push(r);
        }
    }
    if truncated {
        responses.push(error_response(
            &Value::Null,
            SERVER_BUSY,
            &format!(
                "batch response too large (limit is 64 KB); {unanswered} request(s) not answered"
            ),
        ));
    }
    if responses.is_empty() {
        return None;
    }
    Some(format!("[{}]", responses.join(",")))
}

/// Handle one decoded message. With a `session`, a successful `initialize` records whether the
/// negotiated version allows batches.
fn handle_value(
    src: &dyn ReportSource,
    value: &Value,
    options: &ServerOptions,
    session: Option<&mut Session>,
) -> Option<String> {
    let obj = match value {
        Value::Object(o) => o,
        _ => {
            return Some(error_response(
                &Value::Null,
                INVALID_REQUEST,
                "request must be a JSON object",
            ))
        }
    };
    let id = match obj.get("id") {
        None => None,
        Some(v @ (Value::Null | Value::String(_) | Value::Number(_))) => Some(v),
        Some(_) => {
            return Some(error_response(
                &Value::Null,
                INVALID_REQUEST,
                "id must be a string, a number or null",
            ))
        }
    };
    let reply_id = id.unwrap_or(&Value::Null);
    if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Some(error_response(
            reply_id,
            INVALID_REQUEST,
            "jsonrpc must be \"2.0\"",
        ));
    }
    let Some(method) = obj.get("method").and_then(Value::as_str) else {
        return Some(error_response(
            reply_id,
            INVALID_REQUEST,
            "method must be a string",
        ));
    };
    // No id: a notification, never answered, even when it is unknown or malformed.
    id?;
    Some(match dispatch(src, method, obj.get("params"), options) {
        Ok(result) => {
            if let (Some(session), "initialize") = (session, method) {
                session.batches =
                    result.get("protocolVersion").and_then(Value::as_str) == Some(BATCH_VERSION);
            }
            result_response(reply_id, result)
        }
        Err(e) => error_response(reply_id, e.code, &e.message),
    })
}

fn oversized_response() -> String {
    error_response(
        &Value::Null,
        INVALID_REQUEST,
        "line too long (limit is 1 MB)",
    )
}

fn dispatch(
    src: &dyn ReportSource,
    method: &str,
    params: Option<&Value>,
    options: &ServerOptions,
) -> Result<Value, RpcError> {
    match method {
        "initialize" => initialize(params),
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({"tools": tools::definitions(options)})),
        "prompts/list" => Ok(json!({"prompts": prompts::definitions()})),
        "prompts/get" => {
            let (name, args) = name_and_args(params)?;
            prompts::get(name, &args)
        }
        "tools/call" => {
            let (name, args) = name_and_args(params)?;
            tools::call(src, name, &args, options)
        }
        _ => Err(RpcError {
            code: METHOD_NOT_FOUND,
            message: format!("method not found: {method}"),
        }),
    }
}

fn object_params(params: Option<&Value>) -> Result<&Map<String, Value>, RpcError> {
    match params {
        Some(Value::Object(m)) => Ok(m),
        _ => Err(RpcError::invalid_params("params must be an object")),
    }
}

/// The arguments object of a call: borrowed from the request, owned only when absent.
type Args<'a> = Cow<'a, Map<String, Value>>;

/// The `name` and `arguments` of a `prompts/get` or `tools/call`; absent arguments are empty.
fn name_and_args(params: Option<&Value>) -> Result<(&str, Args<'_>), RpcError> {
    let p = object_params(params)?;
    let name = p
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| RpcError::invalid_params("name must be a string"))?;
    let args = match p.get("arguments") {
        None => Cow::Owned(Map::new()),
        Some(Value::Object(m)) => Cow::Borrowed(m),
        Some(_) => return Err(RpcError::invalid_params("arguments must be an object")),
    };
    Ok((name, args))
}

fn initialize(params: Option<&Value>) -> Result<Value, RpcError> {
    let p = object_params(params)?;
    let requested = p
        .get("protocolVersion")
        .and_then(Value::as_str)
        .ok_or_else(|| RpcError::invalid_params("protocolVersion must be a string"))?;
    let version = if SUPPORTED_VERSIONS.contains(&requested) {
        requested
    } else {
        LATEST_VERSION
    };
    Ok(json!({
        "protocolVersion": version,
        "capabilities": {"tools": {}, "prompts": {}},
        "serverInfo": {"name": "diskwatch", "version": env!("CARGO_PKG_VERSION")},
        "instructions": INSTRUCTIONS,
    }))
}

enum Line {
    Text(Vec<u8>),
    TooLong,
}

/// Read one line holding at most `MAX_LINE_BYTES` in memory; the rest of a longer line is
/// discarded. `None` at end of input.
fn read_capped_line<R: BufRead>(r: &mut R) -> std::io::Result<Option<Line>> {
    let mut buf = Vec::new();
    let mut too_long = false;
    let mut any = false;
    loop {
        let chunk = r.fill_buf()?;
        if chunk.is_empty() {
            break;
        }
        any = true;
        let newline = chunk.iter().position(|&b| b == b'\n');
        let take = newline.unwrap_or(chunk.len());
        if !too_long {
            if buf.len().saturating_add(take) > MAX_LINE_BYTES {
                too_long = true;
                buf = Vec::new();
            } else {
                buf.extend_from_slice(&chunk[..take]);
            }
        }
        let used = if newline.is_some() {
            take.saturating_add(1)
        } else {
            take
        };
        r.consume(used);
        if newline.is_some() {
            break;
        }
    }
    Ok(match (any, too_long) {
        (false, _) => None,
        (true, true) => Some(Line::TooLong),
        (true, false) => Some(Line::Text(buf)),
    })
}

/// Serve line-delimited JSON-RPC 2.0 until `input` ends.
pub fn serve<R: BufRead, W: Write>(
    src: &dyn ReportSource,
    mut input: R,
    mut output: W,
    options: &ServerOptions,
) -> std::io::Result<()> {
    let mut session = Session::default();
    while let Some(line) = read_capped_line(&mut input)? {
        let response = match line {
            Line::TooLong => Some(oversized_response()),
            Line::Text(bytes) => match String::from_utf8(bytes) {
                Ok(text) => {
                    if text.trim().is_empty() {
                        continue;
                    }
                    handle_line(src, &text, options, &mut session)
                }
                Err(_) => Some(error_response(&Value::Null, PARSE_ERROR, "parse error")),
            },
        };
        if let Some(resp) = response {
            writeln!(output, "{resp}")?;
            output.flush()?;
        }
    }
    Ok(())
}
