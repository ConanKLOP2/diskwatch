//! Local bridge between the elevated diskwatch app and an unprivileged `diskwatch mcp` started by
//! an agent: the app serves its data on a named pipe, the MCP process reads it.
//!
//! SECURITY MODEL (read this before changing anything): the data on the pipe was collected with
//! administrator rights. Serving it crosses a privilege boundary, so (1) the server exists only
//! when the user turns the bridge on in the app (default off), (2) the user chooses the CEILING of
//! what is exposed (`BridgeLimits`: path detail, process names) and the server enforces it with
//! `diskwatch_core::report::redact` before anything is written, whatever the client asks for,
//! (3) only the current user can connect (DACL), network clients are rejected, the first pipe
//! instance flag prevents name squatting, (4) requests and responses are size-capped and
//! time-limited, (5) nothing is written to disk.
//!
//! STATUS: interface skeleton, implemented by the ipc work item.

use diskwatch_core::report::{PathDetail, Report};
use diskwatch_core::watch::Alert;
use serde_json::Value;
use std::sync::{Arc, Mutex};

/// Name of the pipe (`\.\pipe\...`).
pub const PIPE_NAME: &str = r"\.\pipe\diskwatch-bridge";
/// Largest request or response line accepted, in bytes.
pub const MAX_LINE_BYTES: usize = 4 * 1024 * 1024;

/// The most the user allows the bridge to reveal. The server never sends more than this.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BridgeLimits {
    pub paths: PathDetail,
    pub process_names: bool,
}

impl Default for BridgeLimits {
    /// The safe default: no file names, process names kept.
    fn default() -> Self {
        Self {
            paths: PathDetail::None,
            process_names: true,
        }
    }
}

/// What the elevated app provides.
pub trait BridgeProvider: Send + Sync {
    fn report(&self, window_secs: u64) -> Report;
    fn alerts(&self) -> Vec<Alert>;
    /// Short human text, e.g. "ETW running".
    fn status(&self) -> String;
}

/// JSON <-> `Report` / `Alert` (the wire format; round-trips exactly for valid data).
pub fn report_to_json(_r: &Report) -> Value {
    Value::Null // TODO(ipc work item)
}
pub fn report_from_json(_v: &Value) -> Result<Report, String> {
    Err("not implemented".into()) // TODO(ipc work item)
}
pub fn alerts_to_json(_a: &[Alert]) -> Value {
    Value::Null // TODO(ipc work item)
}
pub fn alerts_from_json(_v: &Value) -> Result<Vec<Alert>, String> {
    Err("not implemented".into()) // TODO(ipc work item)
}

/// Apply the ceiling to an alert list: file paths and process names beyond `limits` are removed
/// or generalised (the text is rebuilt from the structured fields, never regex-scrubbed).
pub fn limit_alerts(alerts: &[Alert], _limits: BridgeLimits) -> Vec<Alert> {
    alerts.to_vec() // TODO(ipc work item)
}

/// The pipe server. Dropping it stops it and closes every connection.
pub struct BridgeServer {
    // state is added by the work item
}

impl BridgeServer {
    /// Start serving. `limits` can be changed while running (the user edits the setting).
    /// Fails (never panics) when the pipe cannot be created, e.g. another process already owns
    /// the name.
    #[cfg(windows)]
    pub fn start(
        _provider: Arc<dyn BridgeProvider>,
        _limits: Arc<Mutex<BridgeLimits>>,
    ) -> std::io::Result<BridgeServer> {
        Err(std::io::Error::other("not implemented")) // TODO(ipc work item)
    }

    /// How many clients are connected right now.
    pub fn connections(&self) -> usize {
        0 // TODO(ipc work item)
    }
}

/// A client of the bridge (used by `diskwatch mcp`).
pub struct BridgeClient {
    // state is added by the work item
}

impl BridgeClient {
    /// Connect to the running app, `None` when there is none (or it is not a diskwatch app).
    #[cfg(windows)]
    pub fn connect() -> Option<BridgeClient> {
        None // TODO(ipc work item)
    }

    pub fn report(&mut self, _window_secs: u64) -> Result<Report, String> {
        Err("not implemented".into()) // TODO(ipc work item)
    }

    pub fn alerts(&mut self) -> Result<Vec<Alert>, String> {
        Err("not implemented".into()) // TODO(ipc work item)
    }

    pub fn status(&mut self) -> Result<String, String> {
        Err("not implemented".into()) // TODO(ipc work item)
    }
}
