//! AI analysis of a disk report through the Anthropic Messages API.
//!
//! Privacy rules (the whole point of this crate): nothing is sent unless the caller calls
//! `analyze` or `analyze_streaming`; the request is built from an already redacted `Report` and
//! can be previewed with `preview_for` before sending; the API key is never logged, never part of
//! `Debug` output and never written to disk by this crate.

mod prompt;
mod sse;

pub use prompt::{language_name, system_prompt, MAX_HISTORY_POINTS, MAX_USER_BYTES};

use diskwatch_core::report::{Finding, Report};
use serde_json::{json, Value};
use std::io::Read;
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
            // A ceiling, not a target: the model's thinking counts against it too (D124).
            max_tokens: 8192,
            // A global timeout: it covers the whole streamed answer, so long enough to write all
            // of `MAX_OUTPUT_TOKENS`.
            timeout: Duration::from_secs(1800),
            base_url: "https://api.anthropic.com".to_string(),
        }
    }

    /// Reject settings the API would refuse or that would be unsafe to send.
    pub fn validate(&self) -> Result<(), String> {
        if self.model.trim().is_empty() {
            return Err("model is empty".to_string());
        }
        if self.max_tokens == 0 || self.max_tokens > MAX_OUTPUT_TOKENS {
            return Err(format!(
                "max_tokens must be between 1 and {MAX_OUTPUT_TOKENS}"
            ));
        }
        Ok(())
    }
}

/// Largest `max_tokens` accepted by `ApiConfig::validate`.
pub const MAX_OUTPUT_TOKENS: u32 = 128_000;

/// The API key from `ANTHROPIC_API_KEY`, trimmed; `None` when unset or empty.
pub fn api_key_from_env() -> Option<String> {
    normalize_key(std::env::var("ANTHROPIC_API_KEY").ok())
}

/// Trims a raw key value; `None` when absent or blank.
pub fn normalize_key(raw: Option<String>) -> Option<String> {
    let v = raw?;
    let v = v.trim();
    (!v.is_empty()).then(|| v.to_string())
}

#[derive(Debug, PartialEq, Eq)]
pub enum AiError {
    /// No API key.
    NoKey,
    /// Network or TLS failure (message never contains the key).
    Transport(String),
    /// The API answered with an error status.
    Api { status: u16, message: String },
    /// The answer could not be understood.
    BadResponse(String),
}

impl std::fmt::Display for AiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AiError::NoKey => write!(f, "no API key"),
            AiError::Transport(m) => write!(f, "network error: {m}"),
            AiError::Api { status, message } => write!(f, "API error {status}: {message}"),
            AiError::BadResponse(m) => write!(f, "unexpected response: {m}"),
        }
    }
}

impl std::error::Error for AiError {}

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

    /// Like `post`, but hands the response body to `on_chunk` as it arrives. The default hands
    /// it over in one piece, after the whole answer.
    fn post_streaming(
        &self,
        url: &str,
        headers: &[(String, String)],
        body: &str,
        timeout: Duration,
        on_chunk: &mut dyn FnMut(&[u8]),
    ) -> Result<(u16, String), String> {
        let (status, text) = self.post(url, headers, body, timeout)?;
        on_chunk(text.as_bytes());
        Ok((status, text))
    }
}

/// The Messages API URL for a base URL (a trailing slash is ignored).
pub fn endpoint(base_url: &str) -> String {
    format!("{}/v1/messages", base_url.trim_end_matches('/'))
}

/// The request headers. The key is trimmed.
pub fn request_headers(api_key: &str) -> Vec<(String, String)> {
    vec![
        ("x-api-key".to_string(), api_key.trim().to_string()),
        ("anthropic-version".to_string(), "2023-06-01".to_string()),
        ("content-type".to_string(), "application/json".to_string()),
    ]
}

/// True for `https://...`, or `http://` to localhost, 127.0.0.1 or [::1] (local test servers).
/// URLs with user info are refused.
pub fn url_allowed(url: &str) -> bool {
    let lower = url.trim().to_ascii_lowercase();
    let (https, rest) = if let Some(r) = lower.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = lower.strip_prefix("http://") {
        (false, r)
    } else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    if https {
        return true;
    }
    let host = if authority.starts_with('[') {
        authority.split_inclusive(']').next().unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or("")
    };
    matches!(host, "localhost" | "127.0.0.1" | "[::1]")
}

/// The JSON body of the Messages API request. `lang` is a language code (`en`, `vi`, ...) the
/// answer should be written in. The report must already be redacted by the caller.
pub fn build_request(cfg: &ApiConfig, report: &Report, findings: &[Finding], lang: &str) -> Value {
    json!({
        "model": cfg.model,
        "max_tokens": cfg.max_tokens,
        "stream": true,
        "system": prompt::system_prompt(lang),
        "messages": [{
            "role": "user",
            "content": prompt::user_message(report, findings),
        }],
    })
}

/// Exactly what would be sent to the endpoint of `cfg`, as readable text for the preview dialog
/// (never contains the key).
pub fn preview_for(cfg: &ApiConfig, request: &Value) -> String {
    let field = |v: &Value| v.as_str().unwrap_or("").to_string();
    let user = request["messages"]
        .as_array()
        .map(|m| {
            m.iter()
                .map(|x| field(&x["content"]))
                .collect::<Vec<_>>()
                .join("\n")
        })
        .unwrap_or_default();
    format!(
        "Endpoint: POST {}\nModel: {}\nMax tokens: {}\n\n--- System prompt ---\n{}\n\n--- User message ---\n{}\n",
        endpoint(&cfg.base_url),
        field(&request["model"]),
        request["max_tokens"],
        field(&request["system"]),
        user
    )
}

fn api_error_message(v: &Value) -> Option<String> {
    let e = v.get("error")?;
    let msg = e.get("message").and_then(Value::as_str).unwrap_or("");
    let ty = e.get("type").and_then(Value::as_str).unwrap_or("");
    match (ty.is_empty(), msg.is_empty()) {
        (true, true) => None,
        (false, true) => Some(ty.to_string()),
        (true, false) => Some(msg.to_string()),
        (false, false) => Some(format!("{ty}: {msg}")),
    }
}

/// The error an `error` event or document in a response body stands for.
fn body_error(v: &Value) -> AiError {
    AiError::Api {
        status: 0,
        message: api_error_message(v).unwrap_or_else(|| "unknown error".to_string()),
    }
}

/// The assistant text of a Messages API response body: a streamed one or one JSON document.
pub fn parse_response(body: &str) -> Result<String, AiError> {
    if sse::is_stream(body) {
        return parse_stream(body);
    }
    let v: Value = serde_json::from_str(body)
        .map_err(|_| AiError::BadResponse("the answer is not valid JSON".to_string()))?;
    if v["type"].as_str() == Some("error") {
        return Err(body_error(&v));
    }
    let blocks = v["content"]
        .as_array()
        .ok_or_else(|| AiError::BadResponse("no content in the answer".to_string()))?;
    let mut text = String::new();
    for b in blocks {
        if b["type"].as_str() == Some("text") {
            if let Some(t) = b["text"].as_str() {
                text.push_str(t);
            }
        }
    }
    finish_answer(text, v["stop_reason"].as_str() == Some("max_tokens"))
}

fn parse_stream(body: &str) -> Result<String, AiError> {
    let mut text = String::new();
    let (mut cut, mut complete) = (false, false);
    for v in body.lines().filter_map(sse::event) {
        if let Some(t) = sse::text_delta(&v) {
            text.push_str(t);
        }
        match v["type"].as_str() {
            Some("error") => return Err(body_error(&v)),
            Some("message_delta") => {
                cut |= v["delta"]["stop_reason"].as_str() == Some("max_tokens");
            }
            Some("message_stop") => complete = true,
            _ => {}
        }
    }
    if !complete {
        return Err(AiError::BadResponse(
            "the stream ended before the answer was complete".to_string(),
        ));
    }
    finish_answer(text, cut)
}

fn finish_answer(mut text: String, cut: bool) -> Result<String, AiError> {
    if text.trim().is_empty() {
        let why = if cut {
            "max_tokens reached before any answer text"
        } else {
            "the answer has no text"
        };
        return Err(AiError::BadResponse(why.to_string()));
    }
    if cut {
        text.push_str("\n\n[answer truncated: max_tokens reached]");
    }
    Ok(text)
}

/// Replace every occurrence of the key (raw and trimmed) by `<redacted>`.
fn scrub(msg: &str, key: &str) -> String {
    let mut out = msg.to_string();
    for k in [key, key.trim()] {
        if !k.is_empty() {
            out = out.replace(k, "<redacted>");
        }
    }
    out
}

fn scrub_error(e: AiError, key: &str) -> AiError {
    match e {
        AiError::Transport(m) => AiError::Transport(scrub(&m, key)),
        AiError::Api { status, message } => AiError::Api {
            status,
            message: scrub(&message, key),
        },
        AiError::BadResponse(m) => AiError::BadResponse(scrub(&m, key)),
        other => other,
    }
}

/// A short server message from an error body, or the start of the body.
fn server_message(body: &str) -> String {
    let m = serde_json::from_str::<Value>(body)
        .ok()
        .and_then(|v| api_error_message(&v))
        .unwrap_or_else(|| body.trim().chars().take(200).collect());
    m.chars().take(300).collect()
}

fn map_status(status: u16, body: &str) -> Result<String, AiError> {
    let with_detail = |base: &str| {
        let detail = server_message(body);
        if detail.is_empty() {
            base.to_string()
        } else {
            format!("{base} ({detail})")
        }
    };
    match status {
        200 => parse_response(body),
        401 | 403 => Err(AiError::Api {
            status,
            message: "invalid API key or no access".to_string(),
        }),
        429 => Err(AiError::Api {
            status,
            message: "rate limited, retry in a minute".to_string(),
        }),
        500..=599 => Err(AiError::Api {
            status,
            message: with_detail("the service had an error, try again later"),
        }),
        _ => Err(AiError::Api {
            status,
            message: with_detail("unexpected status"),
        }),
    }
}

/// Build, send and parse. Fails with `NoKey` when the key is empty. Every error text is free of
/// the API key.
pub fn analyze(
    cfg: &ApiConfig,
    transport: &dyn Transport,
    report: &Report,
    findings: &[Finding],
    lang: &str,
) -> Result<String, AiError> {
    analyze_streaming(cfg, transport, report, findings, lang, &mut |_| {})
}

/// `analyze` that also hands each piece of the answer to `on_text` as it arrives. The pieces are
/// for showing progress: the returned text (or error) is the result.
pub fn analyze_streaming(
    cfg: &ApiConfig,
    transport: &dyn Transport,
    report: &Report,
    findings: &[Finding],
    lang: &str,
    on_text: &mut dyn FnMut(&str),
) -> Result<String, AiError> {
    if cfg.api_key.trim().is_empty() {
        return Err(AiError::NoKey);
    }
    let mut run = || -> Result<String, AiError> {
        cfg.validate()
            .map_err(|m| AiError::Transport(format!("invalid settings: {m}")))?;
        let url = endpoint(&cfg.base_url);
        if !url_allowed(&url) {
            return Err(AiError::Transport(
                "refusing a non-https URL (only localhost may use http)".to_string(),
            ));
        }
        let body = build_request(cfg, report, findings, lang).to_string();
        let headers = request_headers(&cfg.api_key);
        let mut live = sse::LiveText::default();
        let (status, text) = transport
            .post_streaming(&url, &headers, &body, cfg.timeout, &mut |chunk| {
                live.feed(chunk, &mut |t| on_text(&scrub(t, &cfg.api_key)));
            })
            .map_err(AiError::Transport)?;
        // Scrub BEFORE `server_message` truncates, or a key cut at the limit would no longer match.
        map_status(status, &scrub(&text, &cfg.api_key))
    };
    run().map_err(|e| scrub_error(e, &cfg.api_key))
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

    /// `now` is any monotonic clock reading. Returns true and records it when allowed. A clock
    /// that went backwards never allows a request.
    pub fn allow(&mut self, now: Duration) -> bool {
        let ok = match self.last {
            None => true,
            Some(last) => now
                .checked_sub(last)
                .is_some_and(|elapsed| elapsed >= self.min_interval),
        };
        if ok {
            self.last = Some(now);
        }
        ok
    }
}

/// Removes every header value (the API key) from a transport error text.
fn scrub_headers(mut m: String, headers: &[(String, String)]) -> String {
    for (_, v) in headers {
        m = scrub(&m, v);
    }
    m
}

/// Largest response body read, in bytes.
const MAX_RESPONSE_BYTES: u64 = 32 * 1024 * 1024;

/// The real HTTP transport: https through rustls, no redirects, bounded response.
pub struct UreqTransport;

impl Transport for UreqTransport {
    fn post(
        &self,
        url: &str,
        headers: &[(String, String)],
        body: &str,
        timeout: Duration,
    ) -> Result<(u16, String), String> {
        self.post_streaming(url, headers, body, timeout, &mut |_| {})
    }

    fn post_streaming(
        &self,
        url: &str,
        headers: &[(String, String)],
        body: &str,
        timeout: Duration,
        on_chunk: &mut dyn FnMut(&[u8]),
    ) -> Result<(u16, String), String> {
        let fail = |e: ureq::Error| scrub_headers(e.to_string(), headers);
        if !url_allowed(url) {
            return Err("refusing a non-https URL".to_string());
        }
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .timeout_global(Some(timeout))
            .http_status_as_error(false)
            .max_redirects(0)
            .build()
            .into();
        let mut req = agent.post(url);
        for (k, v) in headers {
            req = req.header(k.as_str(), v.as_str());
        }
        let mut resp = req.send(body).map_err(fail)?;
        let status = resp.status().as_u16();
        let mut reader = resp
            .body_mut()
            .with_config()
            .limit(MAX_RESPONSE_BYTES)
            .reader();
        let mut got = Vec::new();
        let mut buf = [0u8; 8192];
        loop {
            let n = match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(scrub_headers(e.to_string(), headers)),
            };
            let chunk = buf.get(..n).unwrap_or_default();
            got.extend_from_slice(chunk);
            on_chunk(chunk);
        }
        let text = String::from_utf8_lossy(&got).into_owned();
        Ok((status, text))
    }
}

#[cfg(test)]
mod tests;
