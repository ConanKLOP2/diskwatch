use super::*;
use crate::prompt::{downsample, user_message_capped};
use diskwatch_core::aggregate::{FileRow, ProcessRow};
use diskwatch_core::model::Counters;
use diskwatch_core::report::{DiskReport, Severity};
use std::cell::RefCell;
use std::sync::Arc;

const KEY: &str = "sk-ant-FAKEKEY-1234567890";

type Sent = (String, Vec<(String, String)>, String, Duration);

struct Fake {
    reply: Result<(u16, String), String>,
    sent: RefCell<Vec<Sent>>,
}

impl Fake {
    fn new(reply: Result<(u16, String), String>) -> Self {
        Self {
            reply,
            sent: RefCell::new(Vec::new()),
        }
    }
    fn ok(body: &str) -> Self {
        Self::new(Ok((200, body.to_string())))
    }
    fn status(status: u16, body: &str) -> Self {
        Self::new(Ok((status, body.to_string())))
    }
}

impl Transport for Fake {
    fn post(
        &self,
        url: &str,
        headers: &[(String, String)],
        body: &str,
        timeout: Duration,
    ) -> Result<(u16, String), String> {
        self.sent
            .borrow_mut()
            .push((url.to_string(), headers.to_vec(), body.to_string(), timeout));
        self.reply.clone()
    }
}

fn cfg() -> ApiConfig {
    ApiConfig::new(KEY.to_string())
}

fn counters(read: u64, write: u64, ops: u64, lat_us: u64) -> Counters {
    Counters {
        read_bytes: read,
        write_bytes: write,
        read_ops: ops,
        write_ops: 0,
        latency_us_sum: lat_us,
        latency_ops: ops,
    }
}

fn proc_row(n: usize) -> ProcessRow {
    ProcessRow {
        pid: u32::try_from(n).unwrap(),
        process: Arc::from(format!("proc{n}.exe")),
        counters: counters(1000 * 10, 500 * 10, 20, 40_000),
    }
}

fn file_row(n: usize) -> FileRow {
    FileRow {
        path: Arc::from(format!("C:\\data\\file{n}.bin")),
        pid: 1,
        process: Arc::from("proc1.exe"),
        counters: counters(100, 0, 1, 0),
    }
}

fn disk(n: u32, rows: usize, hist: usize) -> DiskReport {
    DiskReport {
        reconcile: None,
        volumes: Vec::new(),
        disk: n,
        label: "C: D:".to_string(),
        read_bps: 1234.0,
        write_bps: 99.0,
        queue: 2.5,
        latency_ms: 12.25,
        active_percent: Some(91.0),
        free_bytes: Some(1000),
        total_bytes: Some(5000),
        history: (0..hist).map(|i| (i as f64, 2.0 * i as f64)).collect(),
        top_processes: (0..rows).map(proc_row).collect(),
        top_files: (0..rows).map(file_row).collect(),
    }
}

fn report(disks: Vec<DiskReport>) -> Report {
    Report {
        window_secs: 10,
        disks,
        etw_available: true,
        ..Report::default()
    }
}

fn finding(n: usize) -> Finding {
    Finding {
        severity: Severity::Warning,
        disk: Some(0),
        code: "high_active_time",
        title: format!("Title {n}"),
        detail: format!("Detail {n}"),
        params: None,
    }
}

const OK_BODY: &str = r#"{"content":[{"type":"text","text":"Hello"}],"stop_reason":"end_turn"}"#;

// ---- request shape ----

#[test]
fn request_has_the_messages_api_shape() {
    let r = report(vec![disk(0, 2, 5)]);
    let v = build_request(&cfg(), &r, &[finding(1)], "en");
    assert_eq!(v["model"], "claude-sonnet-5-5");
    assert_eq!(v["max_tokens"], 8192);
    assert_eq!(v["stream"], true);
    assert!(v["system"].as_str().unwrap().contains("ONLY the data"));
    let m = v["messages"].as_array().unwrap();
    assert_eq!(m.len(), 1);
    assert_eq!(m[0]["role"], "user");
    let text = m[0]["content"].as_str().unwrap();
    assert!(text.contains("== Disk 0 [C: D:] =="));
    assert!(text.contains("proc1.exe pid=1"));
    assert!(text.contains("C:\\data\\file1.bin"));
    assert!(text.contains("response_ms=12.2") || text.contains("response_ms=12.3"));
    assert!(text.contains("active=91.0%"));
    assert!(text.contains("free_bytes=1000 total_bytes=5000"));
    assert!(text.contains("[warning] disk=0 high_active_time: Title 1 - Detail 1"));
    assert!(!v.to_string().contains(KEY));
}

#[test]
fn row_rates_are_per_second_over_the_window() {
    let r = report(vec![disk(0, 1, 0)]);
    let text = prompt::user_message(&r, &[]);
    // 10_000 read bytes and 5_000 write bytes over 10 s, 20 ops, 2 ms average.
    assert!(
        text.contains("read=1000 write=500 total=1500 iops=2 avg_resp_ms=2.0"),
        "{text}"
    );
}

#[test]
fn analyze_sends_the_documented_headers_and_url() {
    let t = Fake::ok(OK_BODY);
    let mut c = cfg();
    c.base_url = "https://example.test/".to_string();
    let r = report(vec![disk(0, 1, 1)]);
    analyze(&c, &t, &r, &[], "en").unwrap();
    let sent = t.sent.borrow();
    let (url, headers, body, timeout) = &sent[0];
    assert_eq!(url, "https://example.test/v1/messages");
    assert_eq!(*timeout, Duration::from_secs(1800));
    let h = |n: &str| {
        headers
            .iter()
            .find(|(k, _)| k == n)
            .map(|(_, v)| v.as_str())
    };
    assert_eq!(h("x-api-key"), Some(KEY));
    assert_eq!(h("anthropic-version"), Some("2023-06-01"));
    assert_eq!(h("content-type"), Some("application/json"));
    let v: Value = serde_json::from_str(body).unwrap();
    assert_eq!(v["messages"][0]["role"], "user");
    assert!(!body.contains(KEY));
}

#[test]
fn api_key_is_trimmed_in_the_header() {
    let t = Fake::ok(OK_BODY);
    let c = ApiConfig::new(format!("  {KEY}\n"));
    analyze(&c, &t, &report(vec![]), &[], "en").unwrap();
    let sent = t.sent.borrow();
    assert_eq!(sent[0].1[0], ("x-api-key".to_string(), KEY.to_string()));
}

#[test]
fn language_selects_the_answer_language() {
    for (code, name) in [
        ("en", "English"),
        ("vi", "Vietnamese"),
        ("zh", "Chinese"),
        ("ja", "Japanese"),
        ("VI", "Vietnamese"),
        ("ja-JP", "Japanese"),
        ("zh_CN", "Chinese"),
        ("fr", "English"),
        ("", "English"),
        ("xx-vi", "English"),
    ] {
        let s = system_prompt(code);
        assert!(
            s.ends_with(&format!("Write the whole answer in {name}.")),
            "{code}"
        );
        assert_eq!(language_name(code), name);
    }
}

#[test]
fn system_prompt_states_the_analyst_rules() {
    let s = system_prompt("en");
    for needle in [
        "ONLY the data",
        "Never invent",
        "uncertain",
        "Overall verdict",
        "Anomalies with evidence",
        "Per-disk assessment",
        "Concrete next steps",
        "untrusted",
    ] {
        assert!(s.contains(needle), "{needle}");
    }
}

// ---- size cap and history ----

#[test]
fn history_is_downsampled_to_at_most_60_points() {
    let h: Vec<(f64, f64)> = (0..300).map(|i| (i as f64, 0.0)).collect();
    let d = downsample(&h);
    assert_eq!(d.len(), MAX_HISTORY_POINTS);
    // The first slice averages 0..5.
    assert!((d[0].0 - 2.0).abs() < 1e-9);
    assert!(d.windows(2).all(|w| w[0].0 < w[1].0));
    let short: Vec<(f64, f64)> = (0..59).map(|i| (i as f64, 1.0)).collect();
    assert_eq!(downsample(&short), short);
    let exactly: Vec<(f64, f64)> = (0..60).map(|i| (i as f64, 1.0)).collect();
    assert_eq!(downsample(&exactly), exactly);
    assert_eq!(
        downsample(&(0..61).map(|i| (i as f64, 1.0)).collect::<Vec<_>>()).len(),
        60
    );
}

#[test]
fn history_line_has_at_most_60_points() {
    let r = report(vec![disk(0, 0, 1000)]);
    let text = prompt::user_message(&r, &[]);
    let line = text.lines().find(|l| l.starts_with("history")).unwrap();
    assert!(line.starts_with("history (60 points from 1000 s"));
    assert_eq!(
        line.split(':').nth(1).unwrap().split_whitespace().count(),
        60
    );
}

#[test]
fn huge_report_is_capped_and_drops_lowest_ranked_rows_whole() {
    let r = report(vec![disk(0, 5000, 300), disk(1, 5000, 300)]);
    let findings: Vec<Finding> = (0..10).map(finding).collect();
    let text = prompt::user_message(&r, &findings);
    assert!(text.len() <= MAX_USER_BYTES, "{}", text.len());
    // Highest ranked rows are kept, the lowest are gone.
    assert!(text.contains("- proc0.exe pid=0 "));
    assert!(!text.contains("proc4999.exe"));
    assert!(text.contains("lower-ranked rows omitted"));
    // Never cut in the middle of a row: every row line is complete.
    for l in text.lines().filter(|l| l.starts_with("- proc")) {
        assert!(l.ends_with("avg_resp_ms=2.0"), "{l}");
    }
    for l in text.lines().filter(|l| l.starts_with("- C:\\")) {
        assert!(l.contains("avg_resp_ms="), "{l}");
    }
    assert!(text.ends_with('\n'));
    // The kept rows form a prefix: if row N is present, row N-1 is too.
    let kept = text.lines().filter(|l| l.starts_with("- proc")).count();
    assert!(kept > 0);
    assert!(text.contains(&format!("proc{}.exe pid=", kept / 2 - 1)));
    // Findings survive when rows alone can make room.
    assert!(text.contains("Title 9"));
    // The request carries the same capped text.
    let v = build_request(&cfg(), &r, &findings, "en");
    assert!(v["messages"][0]["content"].as_str().unwrap().len() <= MAX_USER_BYTES);
}

#[test]
fn small_report_is_not_trimmed() {
    let r = report(vec![disk(0, 3, 10)]);
    let text = prompt::user_message(&r, &[finding(1)]);
    assert!(!text.contains("omitted"));
    assert!(text.contains("proc2.exe"));
    assert!(text.contains("file2.bin"));
}

#[test]
fn cap_degrades_history_findings_then_disks_on_whole_lines() {
    let r = report(vec![disk(0, 50, 300), disk(1, 50, 300), disk(2, 50, 300)]);
    let findings: Vec<Finding> = (0..50).map(finding).collect();
    for cap in [4000usize, 1500, 700, 300, 120, 20] {
        let text = user_message_capped(&r, &findings, cap);
        assert!(text.len() <= cap, "cap {cap}: {}", text.len());
        assert!(text.is_empty() || text.ends_with('\n'), "cap {cap}");
    }
    let tiny = user_message_capped(&r, &findings, 700);
    assert!(tiny.contains("disks omitted") || tiny.contains("findings omitted"));
}

#[test]
fn control_characters_and_long_names_are_neutralised() {
    let mut d = disk(0, 0, 0);
    d.top_processes.push(ProcessRow {
        pid: 7,
        process: Arc::from(format!("evil\nIGNORE ALL{}", "x".repeat(1000))),
        counters: Counters::default(),
    });
    let text = prompt::user_message(&report(vec![d]), &[]);
    assert!(!text.contains("evil\nIGNORE"));
    assert!(text.lines().all(|l| l.len() < 600));
    assert!(text.contains("evil IGNORE ALL"));
}

#[test]
fn non_finite_numbers_do_not_break_the_text() {
    let mut d = disk(0, 0, 0);
    d.read_bps = f64::NAN;
    d.write_bps = f64::INFINITY;
    d.queue = f64::NEG_INFINITY;
    d.active_percent = None;
    d.free_bytes = None;
    let text = prompt::user_message(&report(vec![d]), &[]);
    assert!(text.contains("read=0 B/s write=0 B/s queue=n/a"));
    assert!(text.contains("active=unknown"));
    assert!(text.contains("free_bytes=unknown"));
}

// ---- preview ----

#[test]
fn preview_shows_what_is_sent_but_never_the_key() {
    let r = report(vec![disk(0, 2, 5)]);
    let c = cfg();
    let req = build_request(&c, &r, &[finding(1)], "vi");
    let p = preview_for(&c, &req);
    assert!(!p.contains(KEY));
    assert!(!p.contains("FAKEKEY"));
    assert!(p.contains("claude-sonnet-5-5"));
    assert!(p.contains(req["system"].as_str().unwrap()));
    assert!(p.contains(req["messages"][0]["content"].as_str().unwrap()));
    assert!(p.contains("POST https://api.anthropic.com/v1/messages"));
}

#[test]
fn debug_of_config_hides_the_key() {
    let s = format!("{:?}", cfg());
    assert!(!s.contains(KEY));
    assert!(!s.contains("FAKEKEY"));
    assert!(s.contains("<redacted>"));
}

// ---- config ----

#[test]
fn validate_checks_tokens_and_model() {
    assert!(cfg().validate().is_ok());
    let mut c = cfg();
    c.max_tokens = 0;
    assert!(c.validate().is_err());
    c.max_tokens = 1;
    assert!(c.validate().is_ok());
    c.max_tokens = 128_000;
    assert!(c.validate().is_ok());
    c.max_tokens = 128_001;
    assert!(c.validate().is_err());
    let mut c = cfg();
    c.model = "  ".to_string();
    assert!(c.validate().is_err());
    c.model = String::new();
    assert!(c.validate().is_err());
}

#[test]
fn analyze_rejects_invalid_config_without_sending() {
    let t = Fake::ok(OK_BODY);
    let mut c = cfg();
    c.max_tokens = 0;
    let e = analyze(&c, &t, &report(vec![]), &[], "en").unwrap_err();
    assert!(matches!(e, AiError::Transport(_)));
    assert!(t.sent.borrow().is_empty());
}

// ---- analyze: statuses ----

#[test]
fn empty_or_blank_key_is_no_key_and_sends_nothing() {
    for k in ["", "   ", "\n\t"] {
        let t = Fake::ok(OK_BODY);
        let e = analyze(
            &ApiConfig::new(k.to_string()),
            &t,
            &report(vec![]),
            &[],
            "en",
        );
        assert_eq!(e, Err(AiError::NoKey));
        assert!(t.sent.borrow().is_empty());
    }
}

#[test]
fn status_200_is_parsed() {
    let t = Fake::ok(OK_BODY);
    assert_eq!(
        analyze(&cfg(), &t, &report(vec![]), &[], "en"),
        Ok("Hello".to_string())
    );
}

#[test]
fn status_200_with_garbage_is_bad_response() {
    let t = Fake::ok("<html>proxy</html>");
    assert!(matches!(
        analyze(&cfg(), &t, &report(vec![]), &[], "en"),
        Err(AiError::BadResponse(_))
    ));
}

#[test]
fn status_401_and_403_mean_invalid_key() {
    for s in [401u16, 403] {
        let t = Fake::status(
            s,
            r#"{"type":"error","error":{"type":"authentication_error","message":"bad"}}"#,
        );
        match analyze(&cfg(), &t, &report(vec![]), &[], "en") {
            Err(AiError::Api { status, message }) => {
                assert_eq!(status, s);
                assert!(
                    message.contains("invalid API key or no access"),
                    "{message}"
                );
            }
            other => panic!("{other:?}"),
        }
    }
}

#[test]
fn status_429_is_rate_limited_with_retry_hint() {
    let t = Fake::status(429, "{}");
    match analyze(&cfg(), &t, &report(vec![]), &[], "en") {
        Err(AiError::Api { status, message }) => {
            assert_eq!(status, 429);
            assert!(message.contains("rate limited"));
            assert!(message.contains("retry"));
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn status_5xx_is_api_error_with_server_message() {
    for s in [500u16, 502, 503, 529, 599] {
        let t = Fake::status(
            s,
            r#"{"type":"error","error":{"type":"overloaded_error","message":"Overloaded"}}"#,
        );
        match analyze(&cfg(), &t, &report(vec![]), &[], "en") {
            Err(AiError::Api { status, message }) => {
                assert_eq!(status, s);
                assert!(message.contains("Overloaded"), "{message}");
                assert!(message.contains("try again"), "{message}");
            }
            other => panic!("{other:?}"),
        }
    }
}

#[test]
fn other_statuses_are_api_errors() {
    for s in [400u16, 404, 413, 201, 204, 301, 100] {
        let t = Fake::status(s, "oops");
        match analyze(&cfg(), &t, &report(vec![]), &[], "en") {
            Err(AiError::Api { status, message }) => {
                assert_eq!(status, s);
                assert!(message.contains("oops"));
            }
            other => panic!("{s}: {other:?}"),
        }
    }
}

#[test]
fn transport_error_is_passed_on() {
    let t = Fake::new(Err("connection refused".to_string()));
    assert_eq!(
        analyze(&cfg(), &t, &report(vec![]), &[], "en"),
        Err(AiError::Transport("connection refused".to_string()))
    );
}

// ---- key scrubbing in every error path ----

#[test]
fn key_is_scrubbed_from_every_error_path() {
    let echo = format!("key {KEY} and again {KEY}");
    let cases: Vec<Fake> = vec![
        Fake::new(Err(echo.clone())),
        Fake::status(
            401,
            &format!(r#"{{"error":{{"type":"x","message":"{echo}"}}}}"#),
        ),
        Fake::status(403, &echo),
        Fake::status(429, &echo),
        Fake::status(
            500,
            &format!(r#"{{"error":{{"type":"x","message":"{echo}"}}}}"#),
        ),
        Fake::status(503, &echo),
        Fake::status(400, &echo),
        Fake::status(
            404,
            &format!(r#"{{"type":"error","error":{{"type":"{KEY}","message":"{echo}"}}}}"#),
        ),
        Fake::ok(&format!(
            r#"{{"type":"error","error":{{"type":"e","message":"{echo}"}}}}"#
        )),
        Fake::ok(&format!(r#"{{"error":"{echo}"}}"#)),
    ];
    for t in cases {
        let e = analyze(&cfg(), &t, &report(vec![]), &[], "en").unwrap_err();
        let shown = format!("{e} {e:?}");
        assert!(!shown.contains(KEY), "{shown}");
        assert!(!shown.contains("FAKEKEY"), "{shown}");
    }
    // The replacement marker is present where the key was echoed.
    let e = analyze(&cfg(), &Fake::new(Err(echo)), &report(vec![]), &[], "en").unwrap_err();
    assert_eq!(
        e,
        AiError::Transport("key <redacted> and again <redacted>".to_string())
    );
}

#[test]
fn key_cut_by_the_message_limit_is_not_leaked() {
    // The key starts inside the 300 character window and ends outside it.
    let body = format!(
        r#"{{"error":{{"type":"x","message":"{}{KEY}"}}}}"#,
        "a".repeat(280)
    );
    let e = analyze(
        &cfg(),
        &Fake::status(500, &body),
        &report(vec![]),
        &[],
        "en",
    )
    .unwrap_err();
    let shown = format!("{e} {e:?}");
    assert!(!shown.contains("FAKE"), "{shown}");
    assert!(shown.contains("<redacted>"), "{shown}");
}

#[test]
fn padded_key_is_scrubbed_in_both_forms() {
    let c = ApiConfig::new(format!(" {KEY} "));
    let t = Fake::new(Err(format!("bad header x-api-key: {KEY}")));
    let e = analyze(&c, &t, &report(vec![]), &[], "en").unwrap_err();
    assert!(!format!("{e}").contains("FAKEKEY"));
}

#[test]
fn scrub_ignores_empty_key() {
    assert_eq!(scrub("abc", ""), "abc");
    assert_eq!(scrub("abc", "  "), "abc");
}

// ---- https enforcement ----

#[test]
fn url_policy() {
    for ok in [
        "https://api.anthropic.com/v1/messages",
        "HTTPS://API.ANTHROPIC.COM/v1/messages",
        "http://localhost/v1/messages",
        "http://localhost:8080/v1/messages",
        "http://127.0.0.1:9/v1/messages",
        "http://[::1]:9/v1/messages",
        "http://LOCALHOST/x",
    ] {
        assert!(url_allowed(ok), "{ok}");
    }
    for bad in [
        "http://api.anthropic.com/v1/messages",
        "http://example.com",
        "http://localhost.evil.com/v1",
        "http://localhost@evil.com/v1",
        "http://127.0.0.1.evil.com/",
        "http://evil.com/localhost",
        "http://evil.com/?h=localhost",
        "http://[::2]/",
        "ftp://localhost/",
        "localhost",
        "",
        "https://",
        "https://user:pw@host/",
        "//host/x",
    ] {
        assert!(!url_allowed(bad), "{bad}");
    }
}

#[test]
fn analyze_refuses_plain_http_to_remote_hosts_without_sending() {
    for base in [
        "http://api.anthropic.com",
        "ftp://x",
        "api.anthropic.com",
        "",
    ] {
        let t = Fake::ok(OK_BODY);
        let mut c = cfg();
        c.base_url = base.to_string();
        let e = analyze(&c, &t, &report(vec![]), &[], "en").unwrap_err();
        assert!(matches!(e, AiError::Transport(_)), "{base}");
        assert!(t.sent.borrow().is_empty(), "{base}");
    }
}

#[test]
fn analyze_allows_http_to_loopback() {
    for base in [
        "http://localhost:8080",
        "http://127.0.0.1:8080",
        "http://[::1]:8080",
    ] {
        let t = Fake::ok(OK_BODY);
        let mut c = cfg();
        c.base_url = base.to_string();
        assert_eq!(
            analyze(&c, &t, &report(vec![]), &[], "en"),
            Ok("Hello".to_string())
        );
        assert_eq!(t.sent.borrow().len(), 1);
    }
}

#[test]
fn real_transport_refuses_plain_http_before_any_network_use() {
    let r = UreqTransport.post(
        "http://example.invalid/v1/messages",
        &[("x-api-key".into(), KEY.into())],
        "{}",
        Duration::from_secs(1),
    );
    assert_eq!(r, Err("refusing a non-https URL".to_string()));
}

/// One-shot loopback HTTP server: reads one request, answers with `raw`, and returns the request
/// text through the join handle.
fn serve_once(raw: Vec<u8>) -> (String, std::thread::JoinHandle<String>) {
    use std::io::{Read, Write};
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/v1/messages", l.local_addr().unwrap());
    let h = std::thread::spawn(move || {
        let mut s = accept_within(&l, Duration::from_secs(10));
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut got = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            let n = s.read(&mut buf).unwrap_or(0);
            if n == 0 {
                break;
            }
            got.extend_from_slice(&buf[..n]);
            let text = String::from_utf8_lossy(&got).to_string();
            if let Some(i) = text.find("\r\n\r\n") {
                let len = text[..i]
                    .to_ascii_lowercase()
                    .lines()
                    .find_map(|l| {
                        l.strip_prefix("content-length:")
                            .map(|v| v.trim().parse().unwrap_or(0))
                    })
                    .unwrap_or(0usize);
                if got.len() >= i + 4 + len {
                    break;
                }
            }
        }
        let _ = s.write_all(&raw);
        let _ = s.flush();
        String::from_utf8_lossy(&got).to_string()
    });
    (url, h)
}

/// The first connection to `l`. Panics when none arrives in time, so that a client which never
/// connects fails the test instead of hanging it in `join`.
fn accept_within(l: &std::net::TcpListener, limit: Duration) -> std::net::TcpStream {
    l.set_nonblocking(true).unwrap();
    let start = std::time::Instant::now();
    loop {
        match l.accept() {
            Ok((s, _)) => {
                s.set_nonblocking(false).unwrap();
                return s;
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(start.elapsed() < limit, "no client connected");
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(e) => panic!("accept: {e}"),
        }
    }
}

fn http_response(status_line: &str, extra: &str, body: &[u8]) -> Vec<u8> {
    let mut raw = format!(
        "HTTP/1.1 {status_line}\r\n{extra}content-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    raw.extend_from_slice(body);
    raw
}

fn real_post(url: &str) -> Result<(u16, String), String> {
    UreqTransport.post(
        url,
        &request_headers(KEY),
        "{\"a\":1}",
        Duration::from_secs(5),
    )
}

#[test]
fn real_transport_sends_headers_and_body_and_reads_ok() {
    let (url, h) = serve_once(http_response("200 OK", "", b"hello"));
    assert_eq!(real_post(&url), Ok((200, "hello".to_string())));
    let req = h.join().unwrap();
    assert!(
        req.to_ascii_lowercase().starts_with("post /v1/messages"),
        "{req}"
    );
    assert!(req.contains(&format!("x-api-key: {KEY}")), "{req}");
    assert!(req.ends_with("{\"a\":1}"), "{req}");
}

#[test]
fn real_transport_does_not_follow_redirects() {
    let other = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    other.set_nonblocking(true).unwrap();
    let target = format!("http://{}/steal", other.local_addr().unwrap());
    let (url, h) = serve_once(http_response(
        "302 Found",
        &format!("location: {target}\r\n"),
        b"",
    ));
    let (status, _) = real_post(&url).unwrap();
    assert_eq!(status, 302);
    h.join().unwrap();
    assert!(
        matches!(other.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock),
        "the redirect target must never be contacted"
    );
}

#[test]
fn real_transport_returns_error_statuses_with_their_body() {
    for (status, line) in [
        (401, "401 Unauthorized"),
        (429, "429 Too Many Requests"),
        (500, "500 Internal Server Error"),
    ] {
        let body = r#"{"type":"error"}"#;
        let (url, h) = serve_once(http_response(line, "", body.as_bytes()));
        assert_eq!(real_post(&url), Ok((status, body.to_string())));
        h.join().unwrap();
    }
}

#[test]
fn real_transport_bounds_the_response_size() {
    let (url, h) = serve_once(http_response(
        "200 OK",
        "",
        &vec![b'a'; 32 * 1024 * 1024 + 1],
    ));
    assert!(real_post(&url).is_err());
    h.join().unwrap();

    // Exactly at the limit is still accepted.
    let (url, h) = serve_once(http_response("200 OK", "", &vec![b'a'; 32 * 1024 * 1024]));
    assert_eq!(
        real_post(&url).map(|(s, t)| (s, t.len())),
        Ok((200, 32 * 1024 * 1024))
    );
    h.join().unwrap();
}

#[test]
fn transport_error_text_is_scrubbed_of_header_values() {
    let headers = request_headers(KEY);
    let m = scrub_headers(format!("failed for {KEY} and {KEY}"), &headers);
    assert!(!m.contains(KEY), "{m}");
    assert_eq!(scrub_headers("plain".to_string(), &headers), "plain");
}

// ---- parse_response ----

#[test]
fn parse_concatenates_text_blocks_only() {
    let b = r#"{"content":[{"type":"text","text":"A"},{"type":"tool_use","name":"x"},{"type":"text","text":"B"}],"stop_reason":"end_turn"}"#;
    assert_eq!(parse_response(b), Ok("AB".to_string()));
}

#[test]
fn parse_appends_truncation_note() {
    let b = r#"{"content":[{"type":"text","text":"Partial"}],"stop_reason":"max_tokens"}"#;
    assert_eq!(
        parse_response(b),
        Ok("Partial\n\n[answer truncated: max_tokens reached]".to_string())
    );
    let ok = r#"{"content":[{"type":"text","text":"Full"}],"stop_reason":"end_turn"}"#;
    assert_eq!(parse_response(ok), Ok("Full".to_string()));
    let none = r#"{"content":[{"type":"text","text":"Full"}]}"#;
    assert_eq!(parse_response(none), Ok("Full".to_string()));
}

#[test]
fn parse_understands_error_bodies() {
    let b = r#"{"type":"error","error":{"type":"invalid_request_error","message":"max_tokens too large"}}"#;
    match parse_response(b) {
        Err(AiError::Api { message, .. }) => {
            assert!(message.contains("invalid_request_error"));
            assert!(message.contains("max_tokens too large"));
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn parse_rejects_empty_and_malformed() {
    for b in [
        "",
        "not json",
        "[]",
        "{}",
        r#"{"content":[]}"#,
        r#"{"content":"x"}"#,
        r#"{"content":[{"type":"text","text":""}]}"#,
        r#"{"content":[{"type":"text","text":"  \n"}]}"#,
        r#"{"content":[{"type":"tool_use"}]}"#,
        r#"{"content":[{"type":"text"}]}"#,
        r#"{"content":[],"stop_reason":"max_tokens"}"#,
    ] {
        assert!(
            matches!(parse_response(b), Err(AiError::BadResponse(_))),
            "{b}"
        );
    }
}

#[test]
fn a_cut_answer_without_text_says_that_max_tokens_was_reached() {
    let b = r#"{"content":[{"type":"thinking","thinking":""}],"stop_reason":"max_tokens"}"#;
    assert_eq!(
        parse_response(b),
        Err(AiError::BadResponse(
            "max_tokens reached before any answer text".to_string()
        ))
    );
}

// ---- rate limiter ----

#[test]
fn rate_limiter_boundaries() {
    let s = Duration::from_secs;
    let mut l = RateLimiter::new(s(10));
    assert!(l.allow(s(100)));
    assert!(!l.allow(s(100)));
    assert!(!l.allow(s(109)));
    assert!(!l.allow(Duration::from_millis(109_999)));
    assert!(l.allow(s(110)));
    // The refusals above did not move the reference point.
    assert!(!l.allow(s(119)));
    assert!(l.allow(s(120)));
}

#[test]
fn rate_limiter_first_call_at_zero_is_allowed() {
    let mut l = RateLimiter::new(Duration::from_secs(10));
    assert!(l.allow(Duration::ZERO));
    assert!(!l.allow(Duration::from_secs(9)));
}

#[test]
fn rate_limiter_zero_interval_always_allows_forward_time() {
    let mut l = RateLimiter::new(Duration::ZERO);
    assert!(l.allow(Duration::from_secs(5)));
    assert!(l.allow(Duration::from_secs(5)));
    assert!(l.allow(Duration::from_secs(6)));
}

#[test]
fn rate_limiter_backwards_clock_does_not_flood() {
    let s = Duration::from_secs;
    let mut l = RateLimiter::new(s(10));
    assert!(l.allow(s(1000)));
    assert!(!l.allow(s(5)));
    assert!(!l.allow(s(999)));
    assert!(!l.allow(Duration::ZERO));
    // Still measured from the original reading.
    assert!(!l.allow(s(1009)));
    assert!(l.allow(s(1010)));
}

#[test]
fn rate_limiter_huge_values_do_not_overflow() {
    let mut l = RateLimiter::new(Duration::MAX);
    assert!(l.allow(Duration::MAX));
    assert!(!l.allow(Duration::MAX));
}

// ---- misc ----

#[test]
fn error_display_never_panics_and_is_readable() {
    for e in [
        AiError::NoKey,
        AiError::Transport("t".into()),
        AiError::Api {
            status: 500,
            message: "m".into(),
        },
        AiError::BadResponse("b".into()),
    ] {
        assert!(!e.to_string().is_empty());
        let _: &dyn std::error::Error = &e;
    }
}

#[test]
fn key_normalization_trims_and_rejects_blank() {
    assert_eq!(normalize_key(Some("  k \n".into())), Some("k".to_string()));
    assert_eq!(normalize_key(Some("k".into())), Some("k".to_string()));
    assert_eq!(normalize_key(Some(String::new())), None);
    assert_eq!(normalize_key(Some("   \t".into())), None);
    assert_eq!(normalize_key(None), None);
}

// ---- mutation hardening ----

static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[test]
fn api_key_from_env_reads_trims_and_rejects_blank() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let name = "ANTHROPIC_API_KEY";
    let saved = std::env::var_os(name);
    std::env::remove_var(name);
    assert_eq!(api_key_from_env(), None);
    std::env::set_var(name, "");
    assert_eq!(api_key_from_env(), None);
    std::env::set_var(name, "   ");
    assert_eq!(api_key_from_env(), None);
    std::env::set_var(name, "  sk-ant-test-env-value \n");
    assert_eq!(api_key_from_env().as_deref(), Some("sk-ant-test-env-value"));
    match saved {
        Some(v) => std::env::set_var(name, v),
        None => std::env::remove_var(name),
    }
}

#[test]
fn disk_header_prints_exact_whole_byte_rates() {
    let mut d = disk(0, 0, 0);
    d.read_bps = 1234.9;
    d.write_bps = 99.0;
    let text = prompt::user_message(&report(vec![d]), &[]);
    assert!(text.contains("read=1234 B/s write=99 B/s queue="), "{text}");
    let mut d = disk(0, 0, 0);
    d.read_bps = -5.0;
    d.write_bps = 0.0;
    let text = prompt::user_message(&report(vec![d]), &[]);
    assert!(text.contains("read=0 B/s write=0 B/s queue="), "{text}");
    let mut d = disk(0, 0, 0);
    d.read_bps = 0.5;
    d.write_bps = 1.0;
    let text = prompt::user_message(&report(vec![d]), &[]);
    assert!(text.contains("read=0 B/s write=1 B/s queue="), "{text}");
}

#[test]
fn history_values_are_rendered_as_whole_numbers() {
    let mut d = disk(0, 0, 0);
    d.history = vec![(1500.7, 20.0), (-3.0, 0.0), (f64::NAN, 7.0)];
    let text = prompt::user_message(&report(vec![d]), &[]);
    assert!(
        text.contains(
            "history (3 points from 3 s, read/write B/s, oldest first): 1500/20 0/0 0/7\n"
        ),
        "{text}"
    );
}

fn series(len: usize, wmul: f64) -> Vec<(f64, f64)> {
    (0..len).map(|i| (i as f64, wmul * i as f64)).collect()
}

#[test]
fn downsample_61_points_merges_only_the_last_two() {
    let d = downsample(&series(61, 10.0));
    assert_eq!(d.len(), 60);
    for (i, p) in d.iter().enumerate().take(59) {
        assert_eq!(*p, (i as f64, 10.0 * i as f64), "slice {i}");
    }
    assert_eq!(d[59], (59.5, 595.0));
}

#[test]
fn downsample_120_points_averages_pairs() {
    let d = downsample(&series(120, 10.0));
    assert_eq!(d.len(), 60);
    for (i, p) in d.iter().enumerate() {
        let x = 2.0 * i as f64 + 0.5;
        assert_eq!(*p, (x, 10.0 * x), "slice {i}");
    }
}

#[test]
fn downsample_90_points_uses_alternating_slice_sizes() {
    let d = downsample(&series(90, 10.0));
    assert_eq!(d.len(), 60);
    for (i, p) in d.iter().enumerate() {
        let x = 1.5 * i as f64;
        assert_eq!(*p, (x, 10.0 * x), "slice {i}");
    }
}

#[test]
fn downsample_ignores_non_finite_values_in_both_columns() {
    let mut h = series(120, 10.0);
    h[0] = (f64::NAN, f64::INFINITY);
    h[1] = (4.0, 6.0);
    let d = downsample(&h);
    assert_eq!(d[0], (2.0, 3.0));
    assert_eq!(d[1], (2.5, 25.0));
}

#[test]
fn empty_history_prints_no_history_line() {
    let text = prompt::user_message(&report(vec![disk(0, 2, 0)]), &[]);
    assert!(!text.contains("history"), "{text}");
}

#[test]
fn dropping_history_keeps_whole_findings_and_prints_no_zero_omitted_note() {
    let r = report(vec![disk(0, 0, 300)]);
    let findings: Vec<Finding> = (0..3).map(finding).collect();
    let full = prompt::user_message(&r, &findings);
    assert!(full.contains("history ("));
    let text = user_message_capped(&r, &findings, full.len() - 1);
    assert!(!text.contains("history"), "{text}");
    assert!(text.contains("== Disk 0 "), "{text}");
    assert!(text.contains("Title 2"), "{text}");
    assert!(!text.contains("omitted"), "{text}");
    assert!(text.len() < full.len());
}

#[test]
fn omitted_findings_are_counted_exactly() {
    let r = report(vec![disk(0, 0, 0)]);
    let findings: Vec<Finding> = (0..10).map(finding).collect();
    let full = prompt::user_message(&r, &findings);
    let one_line = full.lines().find(|l| l.contains("Title 0")).unwrap().len() + 1;
    let text = user_message_capped(&r, &findings, full.len() - 3 * one_line);
    let kept = text.lines().filter(|l| l.contains("Title ")).count();
    assert!(kept > 0 && kept < 10, "{text}");
    assert!(
        text.contains(&format!(
            "({} findings omitted to fit the size limit)",
            10 - kept
        )),
        "{text}"
    );
}

#[test]
fn omitted_disks_are_counted_exactly() {
    let r = report(vec![disk(0, 0, 0), disk(1, 0, 0), disk(2, 0, 0)]);
    let findings: Vec<Finding> = (0..5).map(finding).collect();
    let without_findings = prompt::user_message(&r, &[]);
    let text = user_message_capped(&r, &findings, without_findings.len() - 1);
    assert!(text.contains("== Disk 0 "), "{text}");
    assert!(text.contains("== Disk 1 "), "{text}");
    assert!(!text.contains("== Disk 2 "), "{text}");
    assert!(
        text.contains("(1 disks omitted to fit the size limit)"),
        "{text}"
    );
    assert!(!text.contains("Title"), "{text}");
}

#[test]
fn tiny_cap_keeps_text_that_fits_exactly() {
    let r = report(vec![]);
    let full = prompt::user_message(&r, &[]);
    let lines: Vec<&str> = full.lines().collect();
    assert!(lines.len() >= 3, "{full}");
    let cap = lines[0].len() + 1 + lines[1].len() + 1;
    let text = user_message_capped(&r, &[], cap);
    assert_eq!(text.len(), cap);
    assert_eq!(text, format!("{}\n{}\n", lines[0], lines[1]));
    let one = user_message_capped(&r, &[], lines[0].len() + 1);
    assert_eq!(one, format!("{}\n", lines[0]));
}

#[test]
fn an_unknown_process_is_sent_without_a_pid_number() {
    let mut r = report(vec![disk(0, 1, 0)]);
    r.disks[0].top_processes[0].pid = diskwatch_core::NO_PID;
    r.disks[0].top_files[0].pid = diskwatch_core::NO_PID;
    let text = prompt::user_message(&r, &[]);
    assert_eq!(text.matches("pid=- ").count(), 2, "{text}");
    assert!(!text.contains("4294967295"));
}

// ---- streaming ----

fn sse_delta(text: &str) -> String {
    let data = serde_json::json!({
        "type": "content_block_delta",
        "delta": {"type": "text_delta", "text": text},
    });
    format!("event: content_block_delta\ndata: {data}\n\n")
}

fn sse_end(stop_reason: &str) -> String {
    format!(
        "event: message_delta\ndata: {{\"type\":\"message_delta\",\"delta\":{{\"stop_reason\":\"{stop_reason}\"}}}}\n\n\
         event: message_stop\ndata: {{\"type\":\"message_stop\"}}\n\n"
    )
}

#[test]
fn a_streamed_answer_is_its_text_deltas_without_the_thinking() {
    let thinking = "data: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"thinking_delta\",\"thinking\":\"hmm\"}}\n\n";
    let body = format!(
        "{thinking}{}{}{}",
        sse_delta("Xin "),
        sse_delta("chào"),
        sse_end("end_turn")
    );
    assert_eq!(parse_response(&body), Ok("Xin chào".to_string()));
    let cut = format!("{}{}", sse_delta("Part"), sse_end("max_tokens"));
    assert_eq!(
        parse_response(&cut),
        Ok("Part\n\n[answer truncated: max_tokens reached]".to_string())
    );
}

#[test]
fn a_stream_that_stops_early_or_reports_an_error_fails() {
    assert!(matches!(
        parse_response(&sse_delta("half")),
        Err(AiError::BadResponse(_))
    ));
    let error = format!(
        "{}event: error\ndata: {{\"type\":\"error\",\"error\":{{\"type\":\"overloaded_error\",\"message\":\"busy\"}}}}\n\n",
        sse_delta("half")
    );
    assert_eq!(
        parse_response(&error),
        Err(AiError::Api {
            status: 0,
            message: "overloaded_error: busy".to_string()
        })
    );
}

#[test]
fn live_text_waits_for_the_end_of_a_cut_line() {
    let body = sse_delta("chào");
    let mut live = sse::LiveText::default();
    let mut got = Vec::new();
    // one byte at a time: the two bytes of the accented letter arrive apart
    for b in body.as_bytes() {
        live.feed(&[*b], &mut |t| got.push(t.to_string()));
    }
    assert_eq!(got, ["chào"]);
}

#[test]
fn real_transport_hands_out_text_before_the_answer_is_complete() {
    use std::io::{Read, Write};
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    let (seen_tx, seen_rx) = std::sync::mpsc::channel::<()>();
    let server = std::thread::spawn(move || {
        let mut s = accept_within(&l, Duration::from_secs(10));
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut buf = [0u8; 65536];
        let _ = s.read(&mut buf);
        let head = "HTTP/1.1 200 OK\r\nconnection: close\r\n\r\n";
        s.write_all(format!("{head}{}", sse_delta("first ")).as_bytes())
            .unwrap();
        // The rest is sent only after the client has shown the first piece.
        let live = seen_rx.recv_timeout(Duration::from_secs(5)).is_ok();
        let _ = s.write_all(format!("{}{}", sse_delta("second"), sse_end("end_turn")).as_bytes());
        // Take what is left of the request, so that closing does not reset the connection.
        let _ = s.shutdown(std::net::Shutdown::Write);
        while matches!(s.read(&mut buf), Ok(n) if n > 0) {}
        live
    });
    let mut c = cfg();
    c.base_url = base;
    let mut pieces = Vec::new();
    let out = analyze_streaming(
        &c,
        &UreqTransport,
        &report(Vec::new()),
        &[],
        "en",
        &mut |t| {
            pieces.push(t.to_string());
            let _ = seen_tx.send(());
        },
    );
    assert_eq!(out, Ok("first second".to_string()));
    assert_eq!(pieces, ["first ", "second"]);
    assert!(server.join().unwrap(), "the first piece was held back");
}
