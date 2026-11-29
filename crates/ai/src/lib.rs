//! AI analysis of a disk report through the Anthropic Messages API.
//!
//! Privacy rules (the whole point of this crate): nothing is sent unless the caller calls
//! `analyze`; the request is built from an already redacted `Report` and can be previewed with
//! `preview_text` before sending; the API key is never logged, never part of `Debug` output and
//! never written to disk by this crate.
//!
//! STATUS: interface skeleton, implemented by the AI work item.

use diskwatch_core::report::{Finding, Report};
use serde_json::Value;
use std::time::Duration;

/// Connection settings. `Debug` must not print the key.
#[derive(Clone)]
pub struct ApiConfig {
    pub api_key: String,
    /// e.g. `claude-sonnet-5-5`.
    pub model: String,
    pub max_tokens: u32,
    pub timeout: Duration,
    /// e.g. `https://api.anthropic.com`.
    pub base_url: String,
}

impl std::fmt::Debug for ApiConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApiConfig")
            .field("api_key", &"<redacted>")
            .field("model", &self.model)
            .finish_non_exhaustive()
    }
}

impl ApiConfig {
    pub fn new(api_key: String) -> Self {
        Self {
            api_key,
            model: "claude-sonnet-5-5".to_string(),
            max_tokens: 1500,
            timeout: Duration::from_secs(60),
            base_url: "https://api.anthropic.com".to_string(),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum AiError {
    /// No API key.
    NoKey,
    /// Too soon after the previous request.
    RateLimited,
    /// Network or TLS failure (message never contains the key).
    Transport(String),
    /// The API answered with an error status.
    Api { status: u16, message: String },
    /// The answer could not be understood.
    BadResponse(String),
}

/// How to send an HTTP request. The real one uses `ureq`; tests use a fake.
pub trait Transport {
    /// POST `body`; returns `(status, response body)`.
    fn post(
        &self,
        url: &str,
        headers: &[(String, String)],
        body: &str,
        timeout: Duration,
    ) -> Result<(u16, String), String>;
}

/// The JSON body of the Messages API request. `lang` is a language code (`en`, `vi`, ...) the
/// answer should be written in.
pub fn build_request(
    _cfg: &ApiConfig,
    _report: &Report,
    _findings: &[Finding],
    _lang: &str,
) -> Value {
    Value::Null // TODO(ai work item)
}

/// Exactly what would be sent, as readable text for the preview dialog (never contains the key).
pub fn preview_text(_request: &Value) -> String {
    String::new() // TODO(ai work item)
}

/// The assistant text of a Messages API response body.
pub fn parse_response(_body: &str) -> Result<String, AiError> {
    Err(AiError::BadResponse("not implemented".into())) // TODO(ai work item)
}

/// Build, send and parse. Fails with `NoKey` when the key is empty.
pub fn analyze(
    _cfg: &ApiConfig,
    _transport: &dyn Transport,
    _report: &Report,
    _findings: &[Finding],
    _lang: &str,
) -> Result<String, AiError> {
    Err(AiError::BadResponse("not implemented".into())) // TODO(ai work item)
}

/// Minimum time between two requests (cost and abuse guard). Time is passed in, so it is testable.
#[derive(Debug)]
pub struct RateLimiter {
    pub min_interval: Duration,
    last: Option<Duration>,
}

impl RateLimiter {
    pub fn new(min_interval: Duration) -> Self {
        Self {
            min_interval,
            last: None,
        }
    }

    /// `now` is any monotonic clock reading. Returns true and records it when allowed.
    pub fn allow(&mut self, now: Duration) -> bool {
        let _ = now;
        let _ = &self.last;
        true // TODO(ai work item)
    }
}

/// The real HTTP transport.
pub struct UreqTransport;

impl Transport for UreqTransport {
    fn post(
        &self,
        _url: &str,
        _headers: &[(String, String)],
        _body: &str,
        _timeout: Duration,
    ) -> Result<(u16, String), String> {
        Err("not implemented".into()) // TODO(ai work item)
    }
}
