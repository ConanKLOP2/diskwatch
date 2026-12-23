//! Constants and small pure types of the collector protocol (D75): the command line of the
//! elevated helper, why it ends, what the client may say about a failure, the request grammar
//! and the rate limit. Nothing here touches the operating system.

use serde_json::Value;
use std::time::Duration;

/// Protocol version; both sides require exact equality.
pub const PROTOCOL: u64 = 1;
pub const ROLE_CLIENT: &str = "collector-client";
pub const ROLE_SERVER: &str = "collector";
/// Every collector pipe is `PIPE_PREFIX` + a 32 digit id.
pub const PIPE_PREFIX: &str = r"\\.\pipe\diskwatch-collector-";
/// Hex digits of a pipe id (128 bits).
pub const PIPE_ID_LEN: usize = 32;

/// Largest request line.
pub const MAX_REQUEST_BYTES: usize = 1024;
/// Most rows in one response.
pub const MAX_ROWS_PER_POLL: usize = 5000;

/// Timing of the elevated side.
pub const CONNECT_DEADLINE: Duration = Duration::from_secs(60);
pub const HELLO_DEADLINE: Duration = Duration::from_secs(5);
pub const IDLE_DEADLINE: Duration = Duration::from_secs(30);
pub const WRITE_DEADLINE: Duration = Duration::from_secs(10);
/// A longer pause between two passes of the server means this process itself did not run (the
/// machine slept): that time is not counted against the client.
pub const FROZEN_GAP: Duration = Duration::from_secs(5);
/// How often the feed is asked whether it still collects.
pub const HEALTH_EVERY: Duration = Duration::from_secs(1);

/// The server's request budget: exceeding it ends the collector.
pub const SERVER_BURST: u64 = 8;
pub const SERVER_PER_SEC: u64 = 4;
/// The client keeps itself well inside the server's budget, so a delayed or bunched request of an
/// honest client is never taken for an attack.
pub const CLIENT_BURST: u64 = 6;
pub const CLIENT_PER_SEC: u64 = 3;

/// A token bucket over a caller-supplied clock (milliseconds).
#[derive(Debug, Clone)]
pub struct Bucket {
    /// Thousandths of a token.
    level: u64,
    full: u64,
    per_sec: u64,
    last_ms: u64,
}

impl Bucket {
    pub fn new(burst: u64, per_sec: u64, now_ms: u64) -> Self {
        let full = burst.saturating_mul(1000);
        Self {
            level: full,
            full,
            per_sec,
            last_ms: now_ms,
        }
    }

    fn refill(&mut self, now_ms: u64) {
        // `per_sec` tokens a second are `per_sec` thousandths a millisecond. A clock that steps
        // back adds nothing.
        let gain = now_ms
            .saturating_sub(self.last_ms)
            .saturating_mul(self.per_sec);
        self.level = self.level.saturating_add(gain).min(self.full);
        self.last_ms = self.last_ms.max(now_ms);
    }

    /// Spend one token, or refuse.
    pub fn take(&mut self, now_ms: u64) -> bool {
        self.refill(now_ms);
        match self.level.checked_sub(1000) {
            Some(left) => {
                self.level = left;
                true
            }
            None => false,
        }
    }

    /// Milliseconds from `now_ms` until `take` succeeds.
    pub fn wait_ms(&mut self, now_ms: u64) -> u64 {
        self.refill(now_ms);
        1000u64
            .saturating_sub(self.level)
            .div_ceil(self.per_sec.max(1))
    }
}

/// What the unprivileged program tells the elevated helper it starts. All three are required: the
/// helper serves exactly this process and no other.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchArgs {
    /// 32 lower-case hex digits. Not a secret: it only separates launches.
    pub pipe_id: String,
    pub client_pid: u32,
    /// Creation time of the client process (`FILETIME` as a number), so that a reused pid is not
    /// mistaken for the client.
    pub client_start: u64,
}

/// A pipe id is exactly 32 lower-case hex digits.
pub fn parse_pipe_id(s: &str) -> Result<String, &'static str> {
    let ok = s.len() == PIPE_ID_LEN && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    if ok {
        Ok(s.to_string())
    } else {
        Err("expected 32 lower-case hex digits")
    }
}

impl LaunchArgs {
    pub fn pipe_name(&self) -> String {
        format!("{PIPE_PREFIX}{}", self.pipe_id)
    }

    /// The parameters of `diskwatch.exe`: fixed words, hex digits and numbers only, so nothing
    /// needs quoting.
    pub fn command_line(&self) -> String {
        format!(
            "collector --pipe-id {} --client-pid {} --client-start {}",
            self.pipe_id, self.client_pid, self.client_start
        )
    }
}

/// The exit code of a command line the program does not understand.
const USAGE_EXIT: u32 = 2;

/// Why the elevated collector ended. The process exit code carries it to the client, which holds
/// the process handle; the messages are fixed (no names, no paths, no data).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitReason {
    Bye,
    ClientGone,
    Stopped,
    Idle,
    DifferentAccount,
    ClientRejected,
    NameTaken,
    NoClient,
    NoHello,
    VersionMismatch,
    Violation,
    RateLimited,
    EtwFailed,
    FeedLost,
    WriteStalled,
    Setup,
    NotElevated,
}

impl ExitReason {
    pub const ALL: [ExitReason; 17] = [
        Self::Bye,
        Self::ClientGone,
        Self::Stopped,
        Self::Idle,
        Self::DifferentAccount,
        Self::ClientRejected,
        Self::NameTaken,
        Self::NoClient,
        Self::NoHello,
        Self::VersionMismatch,
        Self::Violation,
        Self::RateLimited,
        Self::EtwFailed,
        Self::FeedLost,
        Self::WriteStalled,
        Self::Setup,
        Self::NotElevated,
    ];

    /// The process exit code (0 for the ordinary ends).
    pub fn code(self) -> u32 {
        match self {
            Self::Bye | Self::ClientGone | Self::Stopped => 0,
            Self::Idle => 20,
            Self::DifferentAccount => 21,
            Self::ClientRejected => 22,
            Self::NameTaken => 23,
            Self::NoClient => 24,
            Self::NoHello => 25,
            Self::VersionMismatch => 26,
            Self::Violation => 27,
            Self::RateLimited => 28,
            Self::EtwFailed => 29,
            Self::FeedLost => 30,
            Self::WriteStalled => 31,
            Self::Setup => 32,
            Self::NotElevated => 33,
        }
    }

    pub fn message(self) -> &'static str {
        match self {
            Self::Bye => "the client said goodbye",
            Self::ClientGone => "the client closed",
            Self::Stopped => "stopped from this window",
            Self::Idle => "the client stopped asking",
            Self::DifferentAccount => {
                "the client runs as another account (another administrator's password, or \
                 Windows Administrator protection): not supported"
            }
            Self::ClientRejected => "the client did not pass the identity checks",
            Self::NameTaken => "the pipe name is already in use",
            Self::NoClient => "no client connected in time",
            Self::NoHello => "the client said nothing after connecting",
            Self::VersionMismatch => "the client speaks another protocol version",
            Self::Violation => "the client broke the protocol",
            Self::RateLimited => "the client asked too often",
            Self::EtwFailed => "ETW tracing could not start",
            Self::FeedLost => "ETW tracing stopped unexpectedly",
            Self::WriteStalled => "the client stopped reading",
            Self::Setup => "the collector could not be set up",
            Self::NotElevated => "administrator rights are required",
        }
    }
}

/// Why the unprivileged client has no (more) data from a collector. It carries no text from the
/// other side: everything shown or logged is fixed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    /// The Windows prompt was cancelled or denied.
    LaunchCancelled,
    LaunchFailed,
    /// `diskwatch.exe` is not next to this program.
    MissingExe,
    /// The program's folder is not on a local drive letter.
    BadExePath,
    DifferentAccount,
    /// The collector refused this program.
    Refused,
    NameTaken,
    /// The pipe is not served by the collector that was started.
    Unverified,
    /// The two programs speak different protocol versions (the collector's, when it said).
    Version(Option<u64>),
    EtwFailed,
    /// The collector's tracing stopped.
    TraceLost,
    /// The collector ended or closed the connection.
    Gone,
    TimedOut,
    /// The collector sent something that is not the protocol.
    BadData,
}

impl Fault {
    /// A fixed English line for the error log and the terminal: never anything received.
    pub fn text(self) -> &'static str {
        match self {
            Self::LaunchCancelled => "administrator permission was not granted",
            Self::LaunchFailed => "Windows could not start the administrator helper",
            Self::MissingExe => "diskwatch.exe is not next to this program",
            Self::BadExePath => "the program folder is not on a local drive letter",
            Self::DifferentAccount => {
                "the helper runs as another account (another administrator's password, or \
                 Windows Administrator protection), which is not supported"
            }
            Self::Refused => "the helper refused this program",
            Self::NameTaken => "the pipe name was already in use",
            Self::Unverified => "the helper could not be verified, no data was accepted",
            Self::Version(_) => "the helper speaks another protocol version",
            Self::EtwFailed => "the helper could not start ETW tracing",
            Self::TraceLost => "ETW tracing in the helper stopped",
            Self::Gone => "the helper stopped",
            Self::TimedOut => "the helper did not answer in time",
            Self::BadData => "the helper sent invalid data",
        }
    }

    /// `from_exit_code` for a helper that ended before it ever answered `hello`. There the exit
    /// code 2 of a usage error means that the `diskwatch.exe` beside this program does not know
    /// the `collector` command or its options: another version.
    pub fn from_early_exit(code: u32) -> Option<Fault> {
        if code == USAGE_EXIT {
            return Some(Fault::Version(None));
        }
        Fault::from_exit_code(code)
    }

    /// What the exit code of the helper process says; `None` for a code that explains nothing.
    pub fn from_exit_code(code: u32) -> Option<Fault> {
        let reason = ExitReason::ALL
            .into_iter()
            .find(|r| r.code() == code && code != 0)?;
        Some(match reason {
            ExitReason::DifferentAccount => Fault::DifferentAccount,
            ExitReason::ClientRejected | ExitReason::Violation | ExitReason::RateLimited => {
                Fault::Refused
            }
            ExitReason::NameTaken => Fault::NameTaken,
            ExitReason::NoClient | ExitReason::NoHello => Fault::TimedOut,
            ExitReason::VersionMismatch => Fault::Version(None),
            ExitReason::EtwFailed | ExitReason::NotElevated => Fault::EtwFailed,
            ExitReason::FeedLost => Fault::TraceLost,
            _ => Fault::Gone,
        })
    }
}

/// A request of the client. There are exactly three operations and none carries a name, a path
/// or an option.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Request {
    Hello,
    Poll { session: u64, seq: u64 },
    Bye { session: u64, seq: u64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BadRequest {
    /// A well-formed `hello` of another protocol version.
    Version,
    /// Anything else that is not exactly one of the three requests.
    Violation,
}

/// Strict: unknown operations, unknown fields, missing fields and wrong types are violations.
pub fn parse_request(line: &[u8]) -> Result<Request, BadRequest> {
    const BAD: BadRequest = BadRequest::Violation;
    if line.len() > MAX_REQUEST_BYTES {
        return Err(BAD);
    }
    let v: Value = serde_json::from_slice(line).map_err(|_| BAD)?;
    let o = v.as_object().ok_or(BAD)?;
    let only = |keys: &[&str]| o.len() == keys.len() && keys.iter().all(|k| o.contains_key(*k));
    let num = |k: &str| o.get(k).and_then(Value::as_u64).ok_or(BAD);
    match o.get("op").and_then(Value::as_str) {
        Some("hello") => {
            if o.get("role").and_then(Value::as_str) != Some(ROLE_CLIENT) {
                return Err(BAD);
            }
            // Checked before the field set: a newer client may say more.
            if num("protocol")? != PROTOCOL {
                return Err(BadRequest::Version);
            }
            if !only(&["op", "role", "protocol"]) {
                return Err(BAD);
            }
            Ok(Request::Hello)
        }
        Some(op @ ("poll" | "bye")) => {
            if !only(&["op", "session", "seq"]) {
                return Err(BAD);
            }
            let (session, seq) = (num("session")?, num("seq")?);
            Ok(if op == "poll" {
                Request::Poll { session, seq }
            } else {
                Request::Bye { session, seq }
            })
        }
        _ => Err(BAD),
    }
}

/// The request lines, without the newline.
pub fn hello_line() -> String {
    format!(r#"{{"op":"hello","protocol":{PROTOCOL},"role":"{ROLE_CLIENT}"}}"#)
}

pub fn poll_line(session: u64, seq: u64) -> String {
    format!(r#"{{"op":"poll","session":{session},"seq":{seq}}}"#)
}

pub fn bye_line(session: u64, seq: u64) -> String {
    format!(r#"{{"op":"bye","session":{session},"seq":{seq}}}"#)
}
