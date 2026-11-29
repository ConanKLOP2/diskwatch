//! Tests for the MCP server. A fake `ReportSource` serves fixed reports: no real I/O.

use super::*;
use diskwatch_core::aggregate::{FileRow, ProcessRow};
use diskwatch_core::model::Counters;
use diskwatch_core::report::{DiskReport, Severity};
use std::io::Cursor;
use std::sync::Arc;

const SECRET_PATH: &str = r"C:\Users\alice\private\holiday.mkv";

struct Fake {
    report: Report,
}

impl ReportSource for Fake {
    fn report(&self, _window_secs: u64) -> Report {
        self.report.clone()
    }
    fn status(&self) -> String {
        "fake source".to_string()
    }
}

fn counters(read: u64, write: u64, ops: u64, lat_us: u64) -> Counters {
    Counters {
        read_bytes: read,
        write_bytes: write,
        read_ops: ops,
        write_ops: ops,
        latency_us_sum: lat_us,
        latency_ops: if lat_us == 0 { 0 } else { 1 },
    }
}

fn proc_row(pid: u32, name: &str, c: Counters) -> ProcessRow {
    ProcessRow {
        pid,
        process: Arc::from(name),
        counters: c,
    }
}

fn file_row(path: &str, pid: u32, name: &str, c: Counters) -> FileRow {
    FileRow {
        path: Arc::from(path),
        pid,
        process: Arc::from(name),
        counters: c,
    }
}

fn disk(n: u32, label: &str) -> DiskReport {
    DiskReport {
        disk: n,
        label: label.to_string(),
        read_bps: 1000.0,
        write_bps: 500.0,
        queue: 0.5,
        latency_ms: 2.0,
        active_percent: Some(40.0),
        free_bytes: Some(100),
        total_bytes: Some(1000),
        history: (0..300).map(|i| (f64::from(i), 1.0)).collect(),
        top_processes: vec![
            proc_row(1, "small.exe", counters(10, 10, 1, 1000)),
            proc_row(2, "big.exe", counters(1000, 1000, 2, 4000)),
            proc_row(3, "chatty.exe", counters(100, 100, 50, 9000)),
        ],
        top_files: vec![
            file_row(SECRET_PATH, 2, "big.exe", counters(1000, 0, 2, 4000)),
            file_row(
                r"C:\Windows\log.txt",
                3,
                "chatty.exe",
                counters(5, 5, 30, 100),
            ),
        ],
    }
}

fn report() -> Report {
    Report {
        window_secs: 10,
        disks: vec![disk(0, "C:"), disk(1, "D:")],
        etw_available: true,
        lost_events: 3,
        unnamed_events: 4,
        unmapped_events: 5,
    }
}

fn fake() -> Fake {
    Fake { report: report() }
}

fn send(src: &dyn ReportSource, opts: &ServerOptions, line: &str) -> Option<Value> {
    handle_message(src, line, opts).map(|s| {
        assert!(!s.contains('\n'), "response must be one line");
        let v: Value = serde_json::from_str(&s).expect("response is JSON");
        assert_eq!(v["jsonrpc"], "2.0");
        v
    })
}

fn rpc(method: &str, params: Value) -> String {
    json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).to_string()
}

fn call_line(tool: &str, args: Value) -> String {
    rpc("tools/call", json!({"name": tool, "arguments": args}))
}

fn call_with(src: &dyn ReportSource, opts: &ServerOptions, tool: &str, args: Value) -> Value {
    send(src, opts, &call_line(tool, args)).unwrap()
}

fn call(tool: &str, args: Value) -> Value {
    call_with(&fake(), &ServerOptions::default(), tool, args)
}

/// The JSON inside the single text block of a successful tool result.
fn tool_json(resp: &Value) -> Value {
    assert!(resp.get("error").is_none(), "unexpected error: {resp}");
    assert_eq!(resp["result"]["isError"], false, "{resp}");
    let content = resp["result"]["content"].as_array().unwrap();
    assert_eq!(content.len(), 1);
    assert_eq!(content[0]["type"], "text");
    serde_json::from_str(content[0]["text"].as_str().unwrap()).unwrap()
}

fn tool_text(resp: &Value) -> &str {
    resp["result"]["content"][0]["text"].as_str().unwrap()
}

fn code(resp: &Value) -> i64 {
    resp["error"]["code"]
        .as_i64()
        .unwrap_or_else(|| panic!("no error in {resp}"))
}

#[test]
fn full_conversation() {
    let src = fake();
    let o = ServerOptions::default();
    let init = send(
        &src,
        &o,
        &rpc(
            "initialize",
            json!({"protocolVersion": "2025-03-26", "capabilities": {}}),
        ),
    )
    .unwrap();
    assert_eq!(init["result"]["protocolVersion"], "2025-03-26");
    assert_eq!(init["result"]["capabilities"], json!({"tools": {}}));
    assert_eq!(init["result"]["serverInfo"]["name"], "diskwatch");
    assert_eq!(
        init["result"]["serverInfo"]["version"],
        env!("CARGO_PKG_VERSION")
    );
    let instr = init["result"]["instructions"].as_str().unwrap();
    assert!(instr.contains("administrator"));

    let note = json!({"jsonrpc": "2.0", "method": "notifications/initialized"}).to_string();
    assert!(send(&src, &o, &note).is_none());

    let list = send(&src, &o, &rpc("tools/list", json!({}))).unwrap();
    let tools = list["result"]["tools"].as_array().unwrap();
    let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert_eq!(
        names,
        [
            "get_status",
            "list_disks",
            "disk_history",
            "top_processes",
            "top_files",
            "find_anomalies",
            "get_alerts"
        ]
    );
    assert_eq!(tools.len(), 7);
    assert!(instr.contains("get_alerts"));
    for t in tools {
        assert!(t["description"].as_str().unwrap().len() > 40);
        assert_eq!(t["inputSchema"]["type"], "object");
        assert_eq!(t["inputSchema"]["additionalProperties"], false);
        assert!(t["inputSchema"]["properties"].is_object());
    }

    let status = tool_json(&call_with(&src, &o, "get_status", json!({})));
    assert_eq!(status["etw_available"], true);
    assert_eq!(status["disk_count"], 2);
    assert_eq!(status["lost_events"], 3);
    assert_eq!(status["status"], "fake source");
    assert_eq!(status["privacy"]["full_paths_allowed"], false);

    let disks = tool_json(&call_with(
        &src,
        &o,
        "list_disks",
        json!({"window_secs": 5}),
    ));
    assert_eq!(disks["disks"].as_array().unwrap().len(), 2);
    assert_eq!(disks["disks"][0]["label"], "C:");
    assert_eq!(disks["disks"][0]["total_bps"], 1500.0);
    assert_eq!(disks["truncated"], false);

    let hist = tool_json(&call_with(&src, &o, "disk_history", json!({"disk": 1})));
    assert_eq!(hist["samples"].as_array().unwrap().len(), 60);
    assert_eq!(hist["samples"][59], json!([299.0, 1.0]));
    assert_eq!(hist["samples"][0], json!([240.0, 1.0]));

    let procs = tool_json(&call_with(&src, &o, "top_processes", json!({"disk": 0})));
    assert_eq!(procs["processes"][0]["process"], "big.exe");

    let files = tool_json(&call_with(&src, &o, "top_files", json!({"disk": 0})));
    assert_eq!(files["paths"], "extension");
    assert!(!files["files"].as_array().unwrap().is_empty());

    let anomalies = tool_json(&call_with(&src, &o, "find_anomalies", json!({})));
    assert!(anomalies["findings"].is_array());

    let alerts = tool_json(&call_with(&src, &o, "get_alerts", json!({})));
    assert_eq!(alerts["alerts"], json!([]));
    assert_eq!(alerts["count"], 0);

    assert_eq!(
        send(&src, &o, &rpc("ping", json!({}))).unwrap()["result"],
        json!({})
    );
}

#[test]
fn rates_sorting_and_limit() {
    // Window is the report's 10 s: big.exe read 1000 B -> 100 B/s, 4 ops -> 0.4 iops.
    let r = tool_json(&call("top_processes", json!({"disk": 0})));
    let rows = r["processes"].as_array().unwrap();
    assert_eq!(rows[0]["pid"], 2);
    assert_eq!(rows[0]["read_bps"], 100.0);
    assert_eq!(rows[0]["write_bps"], 100.0);
    assert_eq!(rows[0]["iops"], 0.4);
    assert_eq!(rows[0]["avg_latency_ms"], 4.0);
    assert_eq!(rows[2]["avg_latency_ms"], 1.0);
    assert_eq!(r["window_secs"], 10);

    let by_iops = tool_json(&call(
        "top_processes",
        json!({"disk": 0, "sort_by": "iops"}),
    ));
    assert_eq!(by_iops["processes"][0]["process"], "chatty.exe");
    let by_lat = tool_json(&call(
        "top_processes",
        json!({"disk": 0, "sort_by": "latency"}),
    ));
    assert_eq!(by_lat["processes"][0]["process"], "chatty.exe");
    assert_eq!(by_lat["processes"][1]["process"], "big.exe");

    let limited = tool_json(&call("top_processes", json!({"disk": 0, "limit": 1})));
    assert_eq!(limited["processes"].as_array().unwrap().len(), 1);
}

#[test]
fn history_returns_requested_tail() {
    let h = tool_json(&call("disk_history", json!({"disk": 0, "seconds": 3})));
    assert_eq!(
        h["samples"],
        json!([[297.0, 1.0], [298.0, 1.0], [299.0, 1.0]])
    );
    assert_eq!(h["seconds"], 3);
}

#[test]
fn etw_unavailable_says_so() {
    let mut rep = report();
    rep.etw_available = false;
    for d in &mut rep.disks {
        d.top_processes.clear();
        d.top_files.clear();
    }
    let src = Fake { report: rep };
    let o = ServerOptions::default();
    let p = tool_json(&call_with(&src, &o, "top_processes", json!({"disk": 0})));
    assert_eq!(p["processes"], json!([]));
    assert!(p["note"].as_str().unwrap().contains("administrator"));
    let f = tool_json(&call_with(&src, &o, "top_files", json!({"disk": 0})));
    assert!(f["note"].as_str().unwrap().contains("administrator"));
    let s = tool_json(&call_with(&src, &o, "get_status", json!({})));
    assert_eq!(s["etw_available"], false);
    assert!(s["note"].as_str().unwrap().contains("administrator"));
}

#[test]
fn unknown_disk_lists_valid_disks() {
    for (tool, args) in [
        ("disk_history", json!({"disk": 9})),
        ("top_processes", json!({"disk": 9})),
        ("top_files", json!({"disk": 9})),
    ] {
        let r = call(tool, args);
        assert_eq!(r["result"]["isError"], true, "{tool}");
        let t = tool_text(&r);
        assert!(t.contains("unknown disk 9"), "{t}");
        assert!(t.contains("0 (C:)") && t.contains("1 (D:)"), "{t}");
    }
}

// ------------------------------------------------------------ errors

#[test]
fn error_codes() {
    let src = fake();
    let o = ServerOptions::default();
    let e = |line: &str| send(&src, &o, line).unwrap();

    let r = e("{not json");
    assert_eq!(code(&r), -32700);
    assert_eq!(r["id"], Value::Null);
    assert_eq!(code(&e("")), -32700);

    for bad in [
        "[]",
        r#"[{"jsonrpc":"2.0","id":1,"method":"ping"}]"#,
        "42",
        r#""str""#,
        "null",
        r#"{"jsonrpc":"1.0","id":1,"method":"ping"}"#,
        r#"{"id":1,"method":"ping"}"#,
        r#"{"jsonrpc":"2.0","id":1}"#,
        r#"{"jsonrpc":"2.0","id":1,"method":5}"#,
        r#"{"jsonrpc":"2.0","id":true,"method":"ping"}"#,
        r#"{"jsonrpc":"2.0","id":{"a":1},"method":"ping"}"#,
        r#"{"jsonrpc":"2.0","id":[1],"method":"ping"}"#,
    ] {
        assert_eq!(code(&e(bad)), -32600, "{bad}");
    }
    // A batch is rejected with a null id.
    assert_eq!(e("[]")["id"], Value::Null);

    let r = e(r#"{"jsonrpc":"2.0","id":7,"method":"nope/nothing"}"#);
    assert_eq!(code(&r), -32601);
    assert_eq!(r["id"], 7);

    for bad in [
        rpc("initialize", json!({})),
        rpc("initialize", json!({"protocolVersion": 5})),
        rpc("initialize", json!([])),
        rpc("tools/call", json!({})),
        rpc("tools/call", json!({"name": 5})),
        rpc("tools/call", json!({"name": "no_such_tool"})),
        rpc("tools/call", json!({"name": "get_status", "arguments": []})),
        rpc("tools/call", json!([1])),
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call"}"#.to_string(),
    ] {
        assert_eq!(code(&e(&bad)), -32602, "{bad}");
    }
}

#[test]
fn parameter_validation() {
    let bad: Vec<(&str, Value)> = vec![
        ("get_status", json!({"x": 1})),
        ("list_disks", json!({"window_secs": "5"})),
        ("list_disks", json!({"window_secs": 0})),
        ("list_disks", json!({"window_secs": 3601})),
        ("list_disks", json!({"window_secs": 1.5})),
        ("list_disks", json!({"window_secs": -1})),
        ("list_disks", json!({"window_secs": null})),
        ("list_disks", json!({"other": 1})),
        ("disk_history", json!({})),
        ("disk_history", json!({"disk": "0"})),
        ("disk_history", json!({"disk": -1})),
        ("disk_history", json!({"disk": 1.0e0 + 0.5})),
        ("disk_history", json!({"disk": 99999999999u64})),
        ("disk_history", json!({"disk": 0, "seconds": 0})),
        ("disk_history", json!({"disk": 0, "seconds": 301})),
        ("disk_history", json!({"disk": 0, "seconds": "60"})),
        ("top_processes", json!({"disk": 0, "limit": 0})),
        ("top_processes", json!({"disk": 0, "limit": 101})),
        ("top_processes", json!({"disk": 0, "limit": true})),
        ("top_processes", json!({"disk": 0, "window_secs": 3601})),
        ("top_processes", json!({"disk": 0, "sort_by": "name"})),
        ("top_processes", json!({"disk": 0, "sort_by": 3})),
        ("top_processes", json!({"disk": 0, "paths": "full"})),
        ("top_files", json!({"disk": 0, "paths": "everything"})),
        ("top_files", json!({"disk": 0, "paths": 1})),
        ("top_files", json!({"disk": 0, "limit": 101})),
        ("top_files", json!({"disk": 0, "sort_by": "x"})),
        ("find_anomalies", json!({"window_secs": 0})),
        ("find_anomalies", json!({"disk": 0})),
        ("get_alerts", json!({"disk": 0})),
    ];
    for (tool, args) in bad {
        let r = call(tool, args.clone());
        assert_eq!(code(&r), -32602, "{tool} {args}");
    }
    // Boundaries are accepted.
    for (tool, args) in [
        ("list_disks", json!({"window_secs": 1})),
        ("list_disks", json!({"window_secs": 3600})),
        ("disk_history", json!({"disk": 0, "seconds": 1})),
        ("disk_history", json!({"disk": 0, "seconds": 300})),
        (
            "top_processes",
            json!({"disk": 0, "limit": 100, "sort_by": "latency"}),
        ),
        (
            "top_processes",
            json!({"disk": 0, "limit": 1, "window_secs": 3600}),
        ),
        ("top_files", json!({"disk": 0, "paths": "none"})),
        ("find_anomalies", json!({"window_secs": 3600})),
    ] {
        let r = call(tool, args.clone());
        tool_json(&r);
    }
}

#[test]
fn tool_arguments_may_be_absent() {
    let r = send(
        &fake(),
        &ServerOptions::default(),
        &rpc("tools/call", json!({"name": "get_status"})),
    )
    .unwrap();
    tool_json(&r);
}

#[test]
fn schemas_match_what_is_enforced() {
    let list = send(
        &fake(),
        &ServerOptions::default(),
        &rpc("tools/list", json!({})),
    )
    .unwrap();
    let tools = list["result"]["tools"].as_array().unwrap();
    let props =
        |name: &str| tools.iter().find(|t| t["name"] == name).unwrap()["inputSchema"].clone();
    let top = props("top_processes");
    assert_eq!(top["required"], json!(["disk"]));
    assert_eq!(top["properties"]["limit"]["maximum"], 100);
    assert_eq!(top["properties"]["window_secs"]["maximum"], 3600);
    assert_eq!(
        top["properties"]["sort_by"]["enum"],
        json!(["bytes", "iops", "latency"])
    );
    assert_eq!(
        props("disk_history")["properties"]["seconds"]["maximum"],
        300
    );
    assert_eq!(
        props("top_files")["properties"]["paths"]["default"],
        "extension"
    );
    assert_eq!(props("get_status")["properties"], json!({}));
    assert_eq!(props("get_alerts")["properties"], json!({}));
    assert_eq!(props("get_alerts")["additionalProperties"], false);
}

// ------------------------------------------------------------ alerts

use diskwatch_core::watch::Alert;

struct AlertFake {
    report: Report,
    alerts: Vec<Alert>,
}

impl ReportSource for AlertFake {
    fn report(&self, _window_secs: u64) -> Report {
        self.report.clone()
    }
    fn status(&self) -> String {
        "fake source".to_string()
    }
    fn alerts(&self) -> Vec<Alert> {
        self.alerts.clone()
    }
}

const ALERT_FILE: &str = r"C:\Users\alice\private\holiday.mkv";

fn sustained_alert() -> Alert {
    Alert {
        key: "sustained_io:0:svchost.exe:camsvc".into(),
        severity: Severity::Warning,
        code: "sustained_io",
        disk: 0,
        process: "svchost.exe".into(),
        pid: 1234,
        label: Some("camsvc".into()),
        file: None,
        title: "svchost.exe (camsvc) keeps the disk busy".into(),
        detail: "5.0 MiB/s for 12 minutes".into(),
        suggestion: Some("Check what camsvc is doing".into()),
        first_seen_ms: 1_000,
        last_seen_ms: 721_000,
    }
}

fn repeated_alert() -> Alert {
    Alert {
        key: format!("repeated_read:0:svchost.exe:{ALERT_FILE}"),
        severity: Severity::Critical,
        code: "repeated_read",
        disk: 0,
        process: "svchost.exe".into(),
        pid: 1234,
        label: Some("camsvc".into()),
        file: Some(ALERT_FILE.into()),
        title: format!("svchost.exe (camsvc) re-reads {ALERT_FILE}"),
        detail: format!("{ALERT_FILE} was read 100 times"),
        suggestion: Some(format!("Look at {ALERT_FILE}")),
        first_seen_ms: 5_000,
        last_seen_ms: 65_500,
    }
}

fn alert_src(alerts: Vec<Alert>) -> AlertFake {
    AlertFake {
        report: report(),
        alerts,
    }
}

fn opts(full: bool, names: bool) -> ServerOptions {
    ServerOptions {
        allow_full_paths: full,
        process_names: names,
    }
}

#[test]
fn default_source_has_no_alerts() {
    assert!(fake().alerts().is_empty());
    let r = tool_json(&call("get_alerts", json!({})));
    assert_eq!(r["alerts"], json!([]));
    assert_eq!(r["count"], 0);
    assert_eq!(r["truncated"], false);
    assert_eq!(r["watching"], true);
}

#[test]
fn get_alerts_shape_and_visible_names() {
    let src = alert_src(vec![sustained_alert()]);
    let r = tool_json(&call_with(
        &src,
        &opts(false, true),
        "get_alerts",
        json!({}),
    ));
    assert_eq!(r["count"], 1);
    let a = &r["alerts"][0];
    assert_eq!(a["severity"], "warning");
    assert_eq!(a["code"], "sustained_io");
    assert_eq!(a["disk"], 0);
    assert_eq!(a["process"], "svchost.exe");
    assert_eq!(a["pid"], 1234);
    assert_eq!(a["label"], "camsvc");
    assert_eq!(a["file"], Value::Null);
    assert_eq!(a["title"], "svchost.exe (camsvc) keeps the disk busy");
    assert_eq!(a["detail"], "5.0 MiB/s for 12 minutes");
    assert_eq!(a["suggestion"], "Check what camsvc is doing");
    assert_eq!(a["first_seen_ms"], 1_000);
    assert_eq!(a["last_seen_ms"], 721_000);
    assert_eq!(a["duration_secs"], 720);
}

#[test]
fn get_alerts_default_privacy_hides_the_path() {
    let src = alert_src(vec![repeated_alert()]);
    let r = call_with(&src, &opts(false, true), "get_alerts", json!({}));
    let t = tool_text(&r);
    for secret in ["alice", "holiday", "private"] {
        assert!(!t.contains(secret), "{t}");
    }
    let a = &tool_json(&r)["alerts"][0];
    assert_eq!(a["file"], r"C:\*.mkv");
    assert_eq!(a["process"], "svchost.exe");
    assert_eq!(a["label"], "camsvc");
    assert_eq!(a["duration_secs"], 60);
    assert_eq!(a["suggestion"], Value::Null);
    assert!(a["title"].as_str().unwrap().contains(r"C:\*.mkv"));
}

#[test]
fn get_alerts_full_paths_only_with_permission() {
    let src = alert_src(vec![repeated_alert()]);
    let r = tool_json(&call_with(&src, &opts(true, true), "get_alerts", json!({})));
    let a = &r["alerts"][0];
    assert_eq!(a["file"], ALERT_FILE);
    assert!(a["title"].as_str().unwrap().contains(ALERT_FILE));
    assert!(a["suggestion"].as_str().unwrap().contains(ALERT_FILE));
}

#[test]
fn get_alerts_hidden_names_are_not_returned() {
    let mut second = sustained_alert();
    second.process = "other.exe".into();
    second.label = None;
    let src = alert_src(vec![sustained_alert(), repeated_alert(), second]);
    for full in [false, true] {
        let r = call_with(&src, &opts(full, false), "get_alerts", json!({}));
        let t = tool_text(&r);
        for secret in ["svchost", "camsvc", "other.exe", "1234"] {
            assert!(!t.contains(secret), "full={full}: {t}");
        }
        if !full {
            assert!(!t.contains("alice") && !t.contains("holiday"), "{t}");
        }
        let v = tool_json(&r);
        let alerts = v["alerts"].as_array().unwrap();
        assert_eq!(alerts.len(), 3);
        // The same process gets the same alias; another process another one.
        assert_eq!(alerts[0]["process"], alerts[1]["process"]);
        assert_ne!(alerts[0]["process"], alerts[2]["process"]);
        for a in alerts {
            assert!(a["process"].as_str().unwrap().starts_with("process-"));
            assert_eq!(a["pid"], 0);
            assert_eq!(a["suggestion"], Value::Null);
        }
        assert_eq!(alerts[2]["label"], Value::Null);
    }
}

#[test]
fn get_alerts_is_capped_and_truncated() {
    let many: Vec<Alert> = (0..2000)
        .map(|i| {
            let mut a = sustained_alert();
            a.key = format!("k{i}");
            a.detail = "x".repeat(200);
            a
        })
        .collect();
    let src = alert_src(many);
    let r = call_with(&src, &opts(false, true), "get_alerts", json!({}));
    assert!(tool_text(&r).len() <= MAX_TOOL_OUTPUT_BYTES);
    let v = tool_json(&r);
    assert_eq!(v["truncated"], true);
    assert_eq!(v["count"], 2000);
    let kept = v["alerts"].as_array().unwrap().len();
    assert!(kept > 0 && kept < 2000);
}

#[test]
fn get_alerts_reports_when_the_watchdog_cannot_run() {
    let mut rep = report();
    rep.etw_available = false;
    let src = AlertFake {
        report: rep,
        alerts: Vec::new(),
    };
    let v = tool_json(&call_with(
        &src,
        &opts(false, true),
        "get_alerts",
        json!({}),
    ));
    assert_eq!(v["watching"], false);
    assert!(v["note"].as_str().unwrap().contains("administrator"));
}

#[test]
fn get_status_counts_active_alerts() {
    let src = alert_src(vec![sustained_alert(), repeated_alert()]);
    let v = tool_json(&call_with(
        &src,
        &opts(false, true),
        "get_status",
        json!({}),
    ));
    assert_eq!(v["active_alerts"], 2);
}

// ------------------------------------------------------------ negotiation

#[test]
fn version_negotiation() {
    let src = fake();
    let o = ServerOptions::default();
    for v in ["2024-11-05", "2025-03-26", "2025-06-18"] {
        let r = send(&src, &o, &rpc("initialize", json!({"protocolVersion": v}))).unwrap();
        assert_eq!(r["result"]["protocolVersion"], v);
    }
    for v in ["1999-01-01", "2099-12-31", "", "latest"] {
        let r = send(&src, &o, &rpc("initialize", json!({"protocolVersion": v}))).unwrap();
        assert_eq!(r["result"]["protocolVersion"], "2025-06-18", "{v}");
    }
}

// ------------------------------------------------------------ privacy

#[test]
fn default_options_are_safe() {
    let o = ServerOptions::default();
    assert!(!o.allow_full_paths);
    assert!(o.process_names);
}

#[test]
fn default_options_never_leak_a_path() {
    let src = fake();
    let o = ServerOptions::default();
    for tool in [
        "top_files",
        "top_processes",
        "list_disks",
        "find_anomalies",
        "get_status",
    ] {
        for args in [
            json!({"disk": 0, "paths": "none"}),
            json!({"disk": 0, "paths": "extension"}),
            json!({"disk": 0}),
            json!({"disk": 0, "limit": 100}),
        ] {
            // Arguments a tool does not know are rejected; skip those combinations.
            let r = call_with(&src, &o, tool, args);
            if r.get("error").is_some() {
                continue;
            }
            let t = tool_text(&r);
            assert!(!t.contains("alice"), "{tool}: {t}");
            assert!(!t.contains("holiday"), "{tool}: {t}");
            assert!(!t.contains("private"), "{tool}: {t}");
        }
    }
}

#[test]
fn paths_none_returns_no_file_rows() {
    let r = tool_json(&call("top_files", json!({"disk": 0, "paths": "none"})));
    assert_eq!(r["files"], json!([]));
    assert_eq!(r["paths"], "none");
}

#[test]
fn full_paths_refused_without_permission() {
    let r = call("top_files", json!({"disk": 0, "paths": "full"}));
    assert_eq!(r["result"]["isError"], true);
    let t = tool_text(&r);
    assert!(t.contains("full-path permission"), "{t}");
    assert!(!t.contains("alice"));
}

#[test]
fn full_paths_honoured_with_permission() {
    let o = ServerOptions {
        allow_full_paths: true,
        process_names: true,
    };
    let r = tool_json(&call_with(
        &fake(),
        &o,
        "top_files",
        json!({"disk": 0, "paths": "full"}),
    ));
    assert_eq!(r["paths"], "full");
    let paths: Vec<&str> = r["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["path"].as_str().unwrap())
        .collect();
    assert!(paths.contains(&SECRET_PATH), "{paths:?}");
    // The permission does not widen the default.
    let d = tool_json(&call_with(&fake(), &o, "top_files", json!({"disk": 0})));
    assert!(!d.to_string().contains("alice"));
}

#[test]
fn extension_mode_never_returns_a_deep_path_even_if_redact_misbehaves() {
    let r = tool_json(&call("top_files", json!({"disk": 0})));
    for f in r["files"].as_array().unwrap() {
        let p = f["path"].as_str().unwrap();
        assert!(p.matches(['\\', '/']).count() <= 1, "{p}");
    }
}

#[test]
fn hidden_process_names_are_not_returned() {
    // Unconditional: the server anonymises process names itself, whatever `redact` does.
    let o = ServerOptions {
        allow_full_paths: false,
        process_names: false,
    };
    for (tool, args) in [
        ("top_processes", json!({"disk": 0})),
        ("top_files", json!({"disk": 0})),
        ("find_anomalies", json!({})),
    ] {
        let r = call_with(&fake(), &o, tool, args);
        let t = tool_text(&r);
        for name in ["big.exe", "small.exe", "chatty.exe"] {
            assert!(!t.contains(name), "{tool}: {t}");
        }
    }
    let r = tool_json(&call_with(&fake(), &o, "top_processes", json!({"disk": 0})));
    let names: Vec<&str> = r["processes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["process"].as_str().unwrap())
        .collect();
    assert!(!names.is_empty());
    assert!(names.iter().all(|n| n.starts_with("process-")), "{names:?}");
}

#[test]
fn visible_process_names_are_kept_when_allowed() {
    let o = ServerOptions {
        allow_full_paths: false,
        process_names: true,
    };
    let t = tool_text(&call_with(&fake(), &o, "top_processes", json!({"disk": 0}))).to_string();
    assert!(t.contains("big.exe"), "{t}");
}

#[test]
fn anonymise_is_stable_per_name_and_covers_files() {
    let mut rep = report();
    tools::anonymise_process_names(&mut rep);
    let d = &rep.disks[0];
    let procs: Vec<&str> = d.top_processes.iter().map(|p| &*p.process).collect();
    assert_eq!(procs, ["process-1", "process-2", "process-3"]);
    // big.exe is the second process and keeps its alias on the file rows.
    assert_eq!(&*d.top_files[0].process, "process-2");
    assert_eq!(&*d.top_files[1].process, "process-3");
}

#[test]
fn guard_accepts_only_the_extension_shape() {
    for ok in [r"C:\*.mkv", r"D:\*", "C:/*.txt", "C:\\*.7z"] {
        assert_eq!(tools::guard_extension_path(ok), ok);
    }
    for bad in [
        r"C:\secret.docx",
        r"C:\salary-2026.xlsx",
        r"C:\*secret.docx",
        r"\\host",
        r"\\host\share",
        r"C:\Users\alice\*.txt",
        r"C:\*.",
        r"C:\*.a b",
        r"C:\*.averyveryverylongextension",
        r"C:*.txt",
        r"C:\",
        "C:",
        "",
        "secret.docx",
        "\u{e9}:\\*.txt",
    ] {
        assert_eq!(tools::guard_extension_path(bad), "<redacted>", "{bad}");
    }
}

#[test]
fn root_level_file_name_is_not_returned_in_extension_mode() {
    let mut rep = report();
    rep.disks[0].top_files = vec![file_row(
        r"C:\salary-2026.xlsx",
        2,
        "big.exe",
        counters(1, 1, 1, 1),
    )];
    let src = Fake { report: rep };
    for args in [json!({"disk": 0}), json!({"disk": 0, "paths": "extension"})] {
        let resp = call_with(&src, &ServerOptions::default(), "top_files", args);
        let t = tool_text(&resp);
        assert!(!t.contains("salary"), "{t}");
    }
}

// ------------------------------------------------------------ cap

fn huge_report() -> Report {
    let long = "x".repeat(2000);
    let mut d = disk(0, "C:");
    d.top_processes = (0..100)
        .map(|i| proc_row(i, &format!("{long}{i}"), counters(u64::from(i), 1, 1, 1)))
        .collect();
    d.top_files = (0..100)
        .map(|i| {
            file_row(
                &format!(r"C:\{long}{i}.dat"),
                i,
                &long,
                counters(u64::from(i), 1, 1, 1),
            )
        })
        .collect();
    let mut rep = report();
    rep.disks = (0..3000)
        .map(|i| {
            let mut x = disk(i, &format!("{long}{i}"));
            x.history = Vec::new();
            x.top_processes.clear();
            x.top_files.clear();
            x
        })
        .collect();
    rep.disks[0] = d;
    rep
}

#[test]
fn tool_output_is_capped_without_breaking_json() {
    let src = Fake {
        report: huge_report(),
    };
    let o = ServerOptions {
        allow_full_paths: true,
        process_names: true,
    };
    for (tool, key, args) in [
        ("list_disks", "disks", json!({})),
        (
            "top_processes",
            "processes",
            json!({"disk": 0, "limit": 100}),
        ),
        (
            "top_files",
            "files",
            json!({"disk": 0, "limit": 100, "paths": "full"}),
        ),
    ] {
        let r = call_with(&src, &o, tool, args);
        let t = tool_text(&r);
        assert!(t.len() <= MAX_TOOL_OUTPUT_BYTES, "{tool}: {}", t.len());
        let v: Value = serde_json::from_str(t).expect("valid JSON after truncation");
        assert_eq!(v["truncated"], true, "{tool}");
        let n = v[key].as_array().unwrap().len();
        assert!(n > 0 && n < 100, "{tool}: {n}");
        assert_eq!(r["result"]["isError"], false);
    }
    // A small report is not flagged.
    let v = tool_json(&call("list_disks", json!({})));
    assert_eq!(v["truncated"], false);
}

#[test]
fn truncation_keeps_the_head_of_the_list() {
    let src = Fake {
        report: huge_report(),
    };
    let r = call_with(&src, &ServerOptions::default(), "list_disks", json!({}));
    let v: Value = serde_json::from_str(tool_text(&r)).unwrap();
    let disks = v["disks"].as_array().unwrap();
    assert!(disks.len() < 3000);
    for (i, d) in disks.iter().enumerate() {
        assert_eq!(d["disk"], i);
    }
}

// ------------------------------------------------------------ lines and serve

#[test]
fn oversized_line_is_rejected_without_parsing() {
    let src = fake();
    let o = ServerOptions::default();
    // A valid request padded beyond the limit would parse fine if it were parsed.
    let pad = "a".repeat(MAX_LINE_BYTES);
    let line = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"ping","x":"{pad}"}}"#);
    let r = send(&src, &o, &line).unwrap();
    assert_eq!(code(&r), -32600);
    assert_eq!(r["id"], Value::Null);
    // Exactly at the limit still parses (here: garbage, so a parse error, not "too long").
    let at_limit = "z".repeat(MAX_LINE_BYTES);
    assert_eq!(code(&send(&src, &o, &at_limit).unwrap()), -32700);
}

#[test]
fn serve_rejects_long_line_and_continues() {
    let src = fake();
    let mut input = Vec::new();
    input.extend_from_slice(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n");
    input.extend(std::iter::repeat_n(b'q', MAX_LINE_BYTES * 3 + 17));
    input.push(b'\n');
    input.extend_from_slice(b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}\n");
    let mut out = Vec::new();
    serve(
        &src,
        Cursor::new(input),
        &mut out,
        &ServerOptions::default(),
    )
    .unwrap();
    let lines: Vec<Value> = String::from_utf8(out)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 3);
    assert_eq!(lines[0]["id"], 1);
    assert_eq!(code(&lines[1]), -32600);
    assert_eq!(lines[2]["id"], 2);
    assert_eq!(lines[2]["result"], json!({}));
}

#[test]
fn serve_long_line_without_newline_at_eof() {
    let src = fake();
    let input = vec![b'q'; MAX_LINE_BYTES + 1];
    let mut out = Vec::new();
    serve(
        &src,
        Cursor::new(input),
        &mut out,
        &ServerOptions::default(),
    )
    .unwrap();
    let text = String::from_utf8(out).unwrap();
    assert_eq!(text.lines().count(), 1);
    let v: Value = serde_json::from_str(text.trim()).unwrap();
    assert_eq!(code(&v), -32600);
}

#[test]
fn serve_conversation_in_memory() {
    let src = fake();
    let input = [
        rpc("initialize", json!({"protocolVersion": "2025-06-18"})),
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"}).to_string(),
        String::new(),
        "   ".to_string(),
        rpc("tools/list", json!({})),
        // CRLF line ending, last line without newline.
        format!("{}\r", call_line("get_status", json!({}))),
    ]
    .join("\n");
    let mut out = Vec::new();
    serve(
        &src,
        Cursor::new(input.into_bytes()),
        &mut out,
        &ServerOptions::default(),
    )
    .unwrap();
    let lines: Vec<Value> = String::from_utf8(out)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    // initialize, tools/list, get_status: the notification and blank lines print nothing.
    assert_eq!(lines.len(), 3);
    assert!(lines[0]["result"]["serverInfo"].is_object());
    assert!(lines[1]["result"]["tools"].is_array());
    assert_eq!(tool_json(&lines[2])["disk_count"], 2);
}

#[test]
fn serve_invalid_utf8_is_a_parse_error() {
    let src = fake();
    let mut input = vec![0xff, 0xfe, b'\n'];
    input.extend_from_slice(b"{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"ping\"}\n");
    let mut out = Vec::new();
    serve(
        &src,
        Cursor::new(input),
        &mut out,
        &ServerOptions::default(),
    )
    .unwrap();
    let lines: Vec<Value> = String::from_utf8(out)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 2);
    assert_eq!(code(&lines[0]), -32700);
    assert_eq!(lines[1]["id"], 9);
}

// ------------------------------------------------------------ ids and notifications

#[test]
fn ids_of_every_json_type_are_echoed() {
    let src = fake();
    let o = ServerOptions::default();
    for id in [
        json!(0),
        json!(-5),
        json!(42),
        json!(9007199254740993u64),
        json!(1.5),
        json!("abc"),
        json!(""),
        json!("with \"quotes\" and \u{e9}"),
        Value::Null,
    ] {
        for method in ["ping", "tools/list", "nope"] {
            let line = json!({"jsonrpc": "2.0", "id": id, "method": method}).to_string();
            let r = send(&src, &o, &line).unwrap();
            assert_eq!(r["id"], id, "{method} {id}");
        }
        // Errors echo it too.
        let line = json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": {}});
        let r = send(&src, &o, &line.to_string()).unwrap();
        assert_eq!(code(&r), -32602);
        assert_eq!(r["id"], id);
        let line = json!({"jsonrpc": "1.0", "id": id, "method": "ping"}).to_string();
        let r = send(&src, &o, &line).unwrap();
        assert_eq!(code(&r), -32600);
        assert_eq!(r["id"], id);
    }
}

#[test]
fn notifications_get_no_output() {
    let src = fake();
    let o = ServerOptions::default();
    for line in [
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}"#,
        r#"{"jsonrpc":"2.0","method":"notifications/anything","params":[1,2]}"#,
        r#"{"jsonrpc":"2.0","method":"unknown/method"}"#,
        r#"{"jsonrpc":"2.0","method":"tools/call","params":{}}"#,
        r#"{"jsonrpc":"2.0","method":"ping"}"#,
    ] {
        assert!(handle_message(&src, line, &o).is_none(), "{line}");
    }
    let mut out = Vec::new();
    let input = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","method":"notifications/cancelled"}
"#;
    serve(&src, Cursor::new(input.as_bytes()), &mut out, &o).unwrap();
    assert!(out.is_empty());
}

// ------------------------------------------------------------ garbage

struct Lcg(u64);

impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0 >> 33
    }
}

fn check_response(r: Option<String>) {
    if let Some(s) = r {
        let v: Value = serde_json::from_str(&s).expect("every response is valid JSON");
        assert_eq!(v["jsonrpc"], "2.0");
        assert!(v.get("result").is_some() ^ v.get("error").is_some());
        assert!(!s.contains('\n'));
    }
}

#[test]
fn garbage_lines_never_panic() {
    let src = fake();
    let o = ServerOptions {
        allow_full_paths: true,
        process_names: false,
    };
    let mut rng = Lcg(0x5eed);
    // Random bytes.
    for _ in 0..2000 {
        let len = usize::try_from(rng.next() % 200).unwrap();
        let bytes: Vec<u8> = (0..len)
            .map(|_| u8::try_from(rng.next() % 256).unwrap())
            .collect();
        check_response(handle_message(&src, &String::from_utf8_lossy(&bytes), &o));
    }
    // Random JSON-ish soup.
    let alphabet: Vec<char> = "{}[]\",:0123456789-.eE tfnulrsa\\/idjsonrpcmethodparams"
        .chars()
        .collect();
    for _ in 0..3000 {
        let len = usize::try_from(rng.next() % 120).unwrap();
        let s: String = (0..len)
            .map(|_| alphabet[usize::try_from(rng.next()).unwrap() % alphabet.len()])
            .collect();
        check_response(handle_message(&src, &s, &o));
    }
    // Every prefix and a few single-byte mutations of valid messages.
    let valid = [
        call_line("top_files", json!({"disk": 0, "paths": "full", "limit": 5})),
        rpc("initialize", json!({"protocolVersion": "2025-06-18"})),
        call_line("disk_history", json!({"disk": 1, "seconds": 7})),
    ];
    for v in &valid {
        for end in 0..=v.len() {
            check_response(handle_message(&src, &v[..end], &o));
        }
        for _ in 0..500 {
            let mut b = v.clone().into_bytes();
            let i = usize::try_from(rng.next()).unwrap() % b.len();
            b[i] = u8::try_from(rng.next() % 128).unwrap();
            check_response(handle_message(&src, &String::from_utf8_lossy(&b), &o));
        }
    }
    // Deeply nested input does not overflow the stack (serde_json caps recursion).
    let deep = format!("{}{}", "[".repeat(100_000), "]".repeat(100_000));
    check_response(handle_message(&src, &deep, &o));
    let deep_obj = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{}1{}}}"#,
        "[".repeat(50_000),
        "]".repeat(50_000)
    );
    check_response(handle_message(&src, &deep_obj, &o));
}

#[test]
fn garbage_through_serve_never_panics() {
    let src = fake();
    let mut rng = Lcg(77);
    let bytes: Vec<u8> = (0..200_000)
        .map(|_| {
            let b = u8::try_from(rng.next() % 256).unwrap();
            // Plenty of newlines so that many separate lines are produced.
            if b < 20 {
                b'\n'
            } else {
                b
            }
        })
        .collect();
    let mut out = Vec::new();
    serve(
        &src,
        Cursor::new(bytes),
        &mut out,
        &ServerOptions::default(),
    )
    .unwrap();
    for l in String::from_utf8(out).unwrap().lines() {
        let v: Value = serde_json::from_str(l).unwrap();
        assert!(v.get("error").is_some());
    }
}
