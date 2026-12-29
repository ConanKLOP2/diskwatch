//! Local bridge between the elevated diskwatch app and an unprivileged `diskwatch mcp` started by
//! an agent: the app serves its data on a named pipe, the MCP process reads it.
//!
//! SECURITY MODEL (read this before changing anything): the data on the pipe was collected with
//! administrator rights. Serving it crosses a privilege boundary, so (1) the server exists only
//! when the user turns the bridge on in the app (default off), (2) the user chooses the CEILING of
//! what is exposed (`BridgeLimits`: path detail, process names) and the server enforces it with
//! `diskwatch_core::report::redact` before anything is written, whatever the client asks for,
//! (3) only the current user (and administrators when the app is elevated) can connect (DACL),
//! network clients are rejected, the first pipe instance flag prevents name squatting,
//! (4) requests and responses are size-capped and time-limited, (5) nothing is written to disk.
//!
//! How each point is met:
//! - The ceiling is read from the shared `Mutex<BridgeLimits>` at the moment of EACH request
//!   (`proto::respond_numbered`), so a change by the user applies to the next response. Requests carry no
//!   privacy options at all; unknown request fields are ignored.
//! - The pipe DACL (see `win::sec::sddl_for`) grants the current user read and write (never
//!   `WRITE_DAC` or `WRITE_OWNER`) and OWNER RIGHTS only `READ_CONTROL`. When the app is
//!   elevated, BUILTIN\Administrators may read and write and are the only ones who may create
//!   more instances; not elevated, the user has that right. Nothing is granted to Everyone,
//!   Authenticated Users or ANONYMOUS. The pipe is created with `PIPE_REJECT_REMOTE_CLIENTS`,
//!   and `FILE_FLAG_FIRST_PIPE_INSTANCE` on the first instance, so starting fails when another
//!   process already owns the name. At most 4 connections are served; the pipe has one instance
//!   more, and a client that lands on it while all slots are taken gets a "too many
//!   connections" error line. The name never lapses while the server runs.
//!   (`GetNamedPipeInfo` does not report the remote-clients flag, so that flag is covered by a
//!   test of the mode constant only; the SDDL is read back from the live pipe in tests.)
//! - Request lines are capped at 64 KB, response lines at `MAX_LINE_BYTES` (rows are dropped
//!   and `"truncated": true` set inside `data` rather than sending broken JSON). Every pipe wait
//!   has a deadline (idle 30 s per request) and is cancelled with `CancelIoEx`, so a silent
//!   client cannot hold a thread. The client has a 10 s deadline for each half (write, then read)
//!   of an exchange.
//! - Peer data is parsed defensively: integers must be integers, arrays are capped, nothing
//!   panics. The server never writes to disk and never opens a network socket.
//! - `BridgeClient::connect` can verify that the pipe is served by `diskwatch-gui.exe` or
//!   `diskwatch.exe` (best effort: a same-user process cannot be told apart by a name alone).
//!
//! Limits of the model: any process of the SAME user can read what the ceiling allows (that is
//! the purpose: an unprivileged agent reads it). The ceiling, not the ACL, is what the user
//! should think about. Status text comes from the provider and is sent as is (control characters
//! removed, 512 characters at most): providers must keep it generic.

pub mod collector;
mod limit;
mod proto;
#[cfg(windows)]
mod win;
mod wire;

#[cfg(all(test, windows))]
mod test_child;
#[cfg(all(test, windows))]
mod test_util;
#[cfg(test)]
mod tests;

pub use limit::limit_alerts;
use wire::update_info_from_json;
pub use wire::{
    alerts_from_json, alerts_to_json, finding_params_to_json, findings_from_json, findings_to_json,
    report_from_json, report_to_json, MAX_ALERTS, MAX_DISKS, MAX_FINDINGS, MAX_HISTORY, MAX_ROWS,
    MAX_VOLUMES,
};

use diskwatch_core::report::{PathDetail, Report};
use diskwatch_core::update_info::{UpdateAnswer, UpdateInfo};
use diskwatch_core::watch::Alert;
use serde_json::Value;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Name of the pipe (`\\.\pipe\...`).
pub const PIPE_NAME: &str = r"\\.\pipe\diskwatch-bridge";
/// Largest response line, in bytes (request lines have their own, smaller caps).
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
    /// Alerts that cleared (see `Watchdog::ended_alerts`).
    fn ended_alerts(&self) -> Vec<Alert> {
        Vec::new()
    }
    /// Short human text, e.g. "ETW running".
    fn status(&self) -> String;
    /// Where an update stands (D115); `None` when this app offers none.
    fn update_info(&self) -> Option<UpdateInfo> {
        None
    }
    /// An agent asks the user to install the newer build. Nothing is installed by this: the app
    /// shows its confirmation and the user decides.
    fn request_update(&self) -> UpdateAnswer {
        UpdateAnswer::Off
    }
}

/// Server timing. The defaults are the product values; tests shorten them.
#[derive(Debug, Clone, Copy)]
pub struct ServerConfig {
    /// A connection that sends no complete request line within this time is dropped (30 s).
    pub idle_timeout: Duration,
    /// A client that does not read its response within this time is dropped (10 s).
    pub write_timeout: Duration,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            idle_timeout: Duration::from_secs(30),
            write_timeout: Duration::from_secs(10),
        }
    }
}

/// The pipe server. Dropping it stops it and closes every connection.
pub struct BridgeServer {
    #[cfg(windows)]
    inner: win::server::ServerInner,
}

impl BridgeServer {
    /// Start serving on the pipe `name` (the app uses `PIPE_NAME`). `limits` can be changed
    /// while running (the user edits the setting). Fails (never panics) when the pipe cannot be
    /// created, e.g. another process already owns the name.
    #[cfg(windows)]
    pub fn start_named(
        name: &str,
        provider: Arc<dyn BridgeProvider>,
        limits: Arc<Mutex<BridgeLimits>>,
    ) -> std::io::Result<BridgeServer> {
        Self::start_with(name, provider, limits, ServerConfig::default())
    }

    /// Like `start_named` with explicit timing.
    #[cfg(windows)]
    pub fn start_with(
        name: &str,
        provider: Arc<dyn BridgeProvider>,
        limits: Arc<Mutex<BridgeLimits>>,
        config: ServerConfig,
    ) -> std::io::Result<BridgeServer> {
        Ok(BridgeServer {
            inner: win::server::ServerInner::start(name, provider, limits, config)?,
        })
    }

    /// How many clients are connected right now.
    pub fn connections(&self) -> usize {
        #[cfg(windows)]
        {
            self.inner.connections()
        }
        #[cfg(not(windows))]
        {
            0
        }
    }
}

/// Why a bridge call failed. `Server` is a well-formed refusal from the app (too many
/// connections, internal error, ...): the connection is healthy. `Io` is a broken or unusable
/// connection (I/O, framing, undecodable data): the client must be replaced. `Display` shows the
/// bare message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BridgeError {
    Server(String),
    Io(String),
}

impl BridgeError {
    /// The message text, without the kind.
    pub fn message(&self) -> &str {
        match self {
            BridgeError::Server(m) | BridgeError::Io(m) => m,
        }
    }
}

impl std::fmt::Display for BridgeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for BridgeError {}

#[cfg(all(test, windows))]
thread_local! {
    /// Lets a test point `BridgeClient::connect` at its own pipe instead of the machine's.
    pub(crate) static TEST_PIPE: std::cell::RefCell<Option<String>> =
        const { std::cell::RefCell::new(None) };
}

/// The pipe `BridgeClient::connect` talks to: `PIPE_NAME` in the product.
#[cfg(windows)]
pub(crate) fn default_pipe_name() -> String {
    #[cfg(test)]
    if let Some(name) = TEST_PIPE.with(|p| p.borrow().clone()) {
        return name;
    }
    PIPE_NAME.to_string()
}

/// A client of the bridge (used by `diskwatch mcp`).
pub struct BridgeClient {
    /// `None` while the app has no free connection slot; each call then tries again.
    #[cfg(windows)]
    inner: Option<win::client::ClientInner>,
    /// The pipe name and `verify_server`, for those retries.
    #[cfg(windows)]
    pipe: (String, bool),
    /// The file name ceiling of the last report.
    paths: Option<PathDetail>,
}

impl BridgeClient {
    /// Connect to the running app, `None` when there is none (or it is not a diskwatch app).
    /// An app whose connection slots are all taken is there: the client answers
    /// `BridgeError::Server` until a slot frees, so the caller does not collect on its own.
    #[cfg(windows)]
    pub fn connect() -> Option<BridgeClient> {
        Self::connect_or_wait(&default_pipe_name(), true)
    }

    /// `connect` on a given pipe.
    #[cfg(windows)]
    pub(crate) fn connect_or_wait(name: &str, verify_server: bool) -> Option<BridgeClient> {
        use win::client::{Attempt, ClientInner};
        let inner = match ClientInner::attempt(name, verify_server) {
            Attempt::Ready(c) => Some(c),
            Attempt::Busy => None,
            Attempt::Absent => return None,
        };
        Some(Self::with_inner(inner, name, verify_server))
    }

    #[cfg(windows)]
    fn with_inner(
        inner: Option<win::client::ClientInner>,
        name: &str,
        verify_server: bool,
    ) -> BridgeClient {
        BridgeClient {
            inner,
            pipe: (name.to_string(), verify_server),
            paths: None,
        }
    }

    /// Like `connect` on another pipe name. With `verify_server` the pipe's server process must
    /// be `diskwatch-gui.exe` or `diskwatch.exe`.
    #[cfg(windows)]
    pub fn connect_named(name: &str, verify_server: bool) -> Option<BridgeClient> {
        win::client::ClientInner::connect(name, verify_server)
            .map(|inner| Self::with_inner(Some(inner), name, verify_server))
    }

    /// The report for the last `window_secs` seconds (the server clamps it to 1..=3600), already
    /// redacted to the server's ceiling.
    pub fn report(&mut self, window_secs: u64) -> Result<Report, BridgeError> {
        let req = serde_json::json!({"op": "report", "window_secs": window_secs});
        let resp = self.call(&req.to_string())?;
        let data = data_of(&resp)?;
        self.paths = data
            .get("paths")
            .and_then(Value::as_str)
            .and_then(PathDetail::from_word);
        report_from_json(data).map_err(BridgeError::Io)
    }

    /// How much of the file names the app put into the last report: its user's setting, not
    /// anything the client asked for. `None` before a report, or from an app that does not say.
    pub fn path_ceiling(&self) -> Option<PathDetail> {
        self.paths
    }

    /// The active alerts, already limited to the server's ceiling.
    pub fn alerts(&mut self) -> Result<Vec<Alert>, BridgeError> {
        self.alert_list("{\"op\":\"alerts\"}")
    }

    /// The alerts that cleared, limited like `alerts`. An app that predates this answers
    /// `BridgeError::Server` and the connection stays usable.
    pub fn ended_alerts(&mut self) -> Result<Vec<Alert>, BridgeError> {
        self.alert_list("{\"op\":\"ended_alerts\"}")
    }

    fn alert_list(&mut self, request: &str) -> Result<Vec<Alert>, BridgeError> {
        let resp = self.call(request)?;
        alerts_from_json(data_of(&resp)?).map_err(BridgeError::Io)
    }

    /// Where an update stands in the app (D115). An app that predates this answers
    /// `BridgeError::Server` and the connection stays usable.
    pub fn update_info(&mut self) -> Result<UpdateInfo, BridgeError> {
        let resp = self.call("{\"op\":\"update\"}")?;
        update_info_from_json(data_of(&resp)?).map_err(BridgeError::Io)
    }

    /// Ask the user, through the app, to install the newer build.
    pub fn request_update(&mut self) -> Result<UpdateAnswer, BridgeError> {
        let resp = self.call("{\"op\":\"update_request\"}")?;
        resp.get("data")
            .and_then(|d| d.get("answer"))
            .and_then(Value::as_str)
            .and_then(UpdateAnswer::from_word)
            .ok_or_else(|| BridgeError::Io("missing or unknown answer".to_string()))
    }

    /// The app's one-line status text.
    pub fn status(&mut self) -> Result<String, BridgeError> {
        let resp = self.call("{\"op\":\"status\"}")?;
        resp.get("data")
            .and_then(|d| d.get("text"))
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| BridgeError::Io("missing field text".to_string()))
    }

    /// One request to the app: the whole response object when it is `ok`.
    fn call(&mut self, request: &str) -> Result<Value, BridgeError> {
        #[cfg(windows)]
        {
            use win::client::{Attempt, ClientInner};
            let inner = match &mut self.inner {
                Some(c) => c,
                None => match ClientInner::attempt(&self.pipe.0, self.pipe.1) {
                    Attempt::Ready(c) => self.inner.insert(c),
                    Attempt::Busy => {
                        return Err(BridgeError::Server(win::server::TOO_MANY.to_string()))
                    }
                    Attempt::Absent => {
                        return Err(BridgeError::Io("the diskwatch app is gone".to_string()))
                    }
                },
            };
            inner.call(request)
        }
        #[cfg(not(windows))]
        {
            let _ = request;
            Err(BridgeError::Io("the bridge needs Windows".into()))
        }
    }
}

/// The `data` field of a response.
fn data_of(resp: &Value) -> Result<&Value, BridgeError> {
    resp.get("data")
        .ok_or_else(|| BridgeError::Io("missing field data".into()))
}
