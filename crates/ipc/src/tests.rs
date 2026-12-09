//! Tests. The wire format, `limit_alerts` and the request handler need no pipe; the `pipe`
//! module runs a real server and client in this process (no administrator rights needed, one
//! unique pipe name per test).

use crate::proto::respond;
use crate::*;
use diskwatch_core::aggregate::{FileRow, ProcessRow};
use diskwatch_core::model::Counters;
use diskwatch_core::report::{
    DiskReport, Finding, FindingParams, Report, Severity, SlowKind, SpikeKind,
};
use diskwatch_core::update_info::{UpdateAnswer, UpdateInfo};
use diskwatch_core::watch::{AlertFile, AlertParams, SuggestionKind, MAX_ALERT_FILES};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicU64, Ordering};

fn counters(read: u64, write: u64) -> Counters {
    Counters {
        read_bytes: read,
        write_bytes: write,
        read_ops: 3,
        write_ops: 4,
        latency_us_sum: 500,
        latency_ops: 2,
    }
}

fn prow(pid: u32, name: &str, bytes: u64) -> ProcessRow {
    ProcessRow {
        pid,
        process: Arc::from(name),
        counters: counters(bytes, 1),
    }
}

fn frow(path: &str, pid: u32, name: &str, bytes: u64) -> FileRow {
    FileRow {
        path: Arc::from(path),
        pid,
        process: Arc::from(name),
        counters: counters(bytes, 2),
    }
}

fn disk(n: u32) -> DiskReport {
    DiskReport {
        reconcile: None,
        volumes: Vec::new(),
        disk: n,
        label: "C: D:".into(),
        read_bps: 1.5,
        write_bps: 2.5,
        queue: 0.25,
        latency_ms: 3.0,
        active_percent: Some(42.5),
        free_bytes: Some(100),
        total_bytes: Some(1000),
        history: vec![(1.0, 2.0), (3.0, 4.0)],
        top_processes: vec![],
        top_files: vec![],
    }
}

const SECRET_PATH: &str = r"C:\Users\alice\Secret Plans\Movie.MKV";
const SECRET_PATH2: &str = r"D:\private\notes.txt";
const SECRET_PROC: &str = "secretproc.exe";
const SECRET_PROC2: &str = "othertool.exe";
const SECRET_LABEL: &str = "secretsvc";

fn sample_report() -> Report {
    let mut d0 = disk(0);
    d0.top_processes = vec![prow(10, SECRET_PROC, 900), prow(11, SECRET_PROC2, 100)];
    d0.top_files = vec![
        frow(SECRET_PATH, 10, SECRET_PROC, 800),
        frow(SECRET_PATH2, 11, SECRET_PROC2, 50),
    ];
    let mut d1 = disk(1);
    d1.top_processes = vec![prow(10, SECRET_PROC, 5)];
    Report {
        window_secs: 5,
        disks: vec![d0, d1],
        etw_available: true,
        lost_events: 1,
        unnamed_events: 2,
        unmapped_events: 3,
    }
}

fn alert(code: &'static str, process: &str, file: Option<&str>, disk: u32) -> Alert {
    Alert {
        key: format!("{code}:{disk}:{process}:{}", file.unwrap_or("")),
        severity: Severity::Warning,
        code,
        disk,
        process: process.to_string(),
        pid: 77,
        label: Some(SECRET_LABEL.to_string()),
        file: file.map(str::to_string),
        title: format!("{process} keeps doing {}", file.unwrap_or("things")),
        detail: format!("{process} read {} a lot", file.unwrap_or("nothing")),
        suggestion: Some(format!("Stop {process} touching {}", file.unwrap_or("it"))),
        first_seen_ms: 1_000,
        last_seen_ms: 1_000 + 12 * 60_000,
        cache_served: None,
        params: None,
        top_files: Vec::new(),
        top_files_secs: 0,
    }
}

fn sample_alerts() -> Vec<Alert> {
    vec![
        alert("sustained_io", SECRET_PROC, None, 0),
        alert("repeated_read", SECRET_PROC, Some(SECRET_PATH), 0),
        alert("repeated_read", SECRET_PROC2, Some(SECRET_PATH2), 1),
    ]
}

/// A `sustained_io` alert with files, as the watchdog hands it out.
fn alert_with_files(process: &str) -> Alert {
    let mut a = alert("sustained_io", process, None, 0);
    a.top_files = [SECRET_PATH, "<unknown>", "<other>"]
        .iter()
        .enumerate()
        .map(|(i, p)| AlertFile {
            path: p.to_string(),
            read_bytes: i as u64,
            write_bytes: 10,
        })
        .collect();
    a.top_files_secs = 120;
    a
}

struct Fake {
    report: Mutex<Report>,
    alerts: Vec<Alert>,
    ended: Vec<Alert>,
    status: String,
    last_window: AtomicU64,
}

impl Fake {
    fn new(report: Report, alerts: Vec<Alert>) -> Arc<Fake> {
        Arc::new(Fake {
            report: Mutex::new(report),
            alerts,
            ended: vec![alert_with_files(SECRET_PROC2)],
            status: "ETW running".to_string(),
            last_window: AtomicU64::new(u64::MAX),
        })
    }
}

impl BridgeProvider for Fake {
    fn report(&self, window_secs: u64) -> Report {
        self.last_window.store(window_secs, Ordering::SeqCst);
        self.report.lock().unwrap().clone()
    }
    fn alerts(&self) -> Vec<Alert> {
        self.alerts.clone()
    }
    fn ended_alerts(&self) -> Vec<Alert> {
        self.ended.clone()
    }
    fn status(&self) -> String {
        self.status.clone()
    }
}

fn limits(paths: PathDetail, process_names: bool) -> BridgeLimits {
    BridgeLimits {
        paths,
        process_names,
    }
}

fn shared(l: BridgeLimits) -> Arc<Mutex<BridgeLimits>> {
    Arc::new(Mutex::new(l))
}

// ---------------------------------------------------------------------------------------------
// Wire format
// ---------------------------------------------------------------------------------------------

type Case = (&'static str, Box<dyn Fn(&mut Value)>);

fn roundtrip(r: &Report) -> Report {
    // Through text, as on the wire.
    let text = report_to_json(r).to_string();
    report_from_json(&serde_json::from_str(&text).unwrap()).unwrap()
}

#[test]
fn report_roundtrip_empty() {
    let r = Report::default();
    assert_eq!(roundtrip(&r), r);
}

#[test]
fn report_roundtrip_rich() {
    let r = sample_report();
    assert_eq!(roundtrip(&r), r);
}

#[test]
fn report_roundtrip_many_disks() {
    let r = Report {
        window_secs: 3600,
        disks: (0..MAX_DISKS as u32).map(disk).collect(),
        etw_available: false,
        ..Report::default()
    };
    assert_eq!(roundtrip(&r), r);
}

#[test]
fn report_roundtrip_u64_max_and_unicode() {
    let mut d = disk(u32::MAX);
    d.label = "Δ: \"quoted\" \\ back\nline \u{1F600}".into();
    d.free_bytes = Some(u64::MAX);
    d.total_bytes = Some(u64::MAX);
    let mut c = counters(u64::MAX, u64::MAX);
    c.read_ops = u64::MAX;
    c.write_ops = u64::MAX;
    c.latency_us_sum = u64::MAX;
    c.latency_ops = u64::MAX;
    d.top_processes = vec![ProcessRow {
        pid: u32::MAX,
        process: Arc::from("pröcess \"x\".exe"),
        counters: c,
    }];
    d.top_files = vec![FileRow {
        path: Arc::from("C:\\dir\\fïle \"q\" \u{1F600}\\a\tb.txt"),
        pid: 1,
        process: Arc::from("p\\q"),
        counters: c,
    }];
    let r = Report {
        window_secs: u64::MAX,
        disks: vec![d],
        etw_available: true,
        lost_events: u64::MAX,
        unnamed_events: u64::MAX,
        unmapped_events: u64::MAX,
    };
    assert_eq!(roundtrip(&r), r);
}

#[test]
fn report_roundtrip_floats_exact() {
    let mut d = disk(0);
    d.read_bps = 0.1 + 0.2;
    d.write_bps = f64::MAX;
    d.queue = 1e-300;
    d.latency_ms = f64::MIN_POSITIVE;
    d.active_percent = Some(-0.0);
    d.history = vec![(1.0 / 3.0, 2.0 / 3.0), (f64::MAX, f64::MIN)];
    let r = Report {
        disks: vec![d],
        ..Report::default()
    };
    let back = roundtrip(&r);
    assert_eq!(back, r);
    assert_eq!(back.disks[0].read_bps.to_bits(), (0.1f64 + 0.2).to_bits());
}

#[test]
fn report_non_finite_becomes_null_then_zero() {
    let mut d = disk(0);
    d.read_bps = f64::NAN;
    d.write_bps = f64::INFINITY;
    d.queue = f64::NEG_INFINITY;
    d.active_percent = Some(f64::NAN);
    d.history = vec![(f64::NAN, f64::INFINITY)];
    let r = Report {
        disks: vec![d],
        ..Report::default()
    };
    let v = report_to_json(&r);
    let d0 = &v["disks"][0];
    assert!(d0["read_bps"].is_null() && d0["write_bps"].is_null() && d0["queue"].is_null());
    assert!(d0["history"][0][0].is_null());
    // The text must be valid JSON.
    serde_json::from_str::<Value>(&v.to_string()).unwrap();
    let back = roundtrip(&r);
    let b = &back.disks[0];
    assert_eq!((b.read_bps, b.write_bps, b.queue), (0.0, 0.0, 0.0));
    assert_eq!(b.active_percent, None);
    assert_eq!(b.history, vec![(0.0, 0.0)]);
}

#[test]
fn report_missing_field_names_it() {
    let base = report_to_json(&sample_report());
    for name in [
        "window_secs",
        "disks",
        "etw_available",
        "lost_events",
        "unnamed_events",
        "unmapped_events",
    ] {
        let mut v = base.clone();
        v.as_object_mut().unwrap().remove(name);
        let e = report_from_json(&v).unwrap_err();
        assert!(e.contains(name), "{name}: {e}");
    }
    for name in [
        "disk",
        "label",
        "read_bps",
        "write_bps",
        "queue",
        "latency_ms",
        "active_percent",
        "free_bytes",
        "total_bytes",
        "history",
        "top_processes",
        "top_files",
    ] {
        let mut v = base.clone();
        v["disks"][0].as_object_mut().unwrap().remove(name);
        let e = report_from_json(&v).unwrap_err();
        assert!(e.contains(name), "{name}: {e}");
    }
    for name in [
        "pid",
        "process",
        "read_bytes",
        "write_bytes",
        "read_ops",
        "write_ops",
        "latency_us_sum",
        "latency_ops",
    ] {
        let mut v = base.clone();
        v["disks"][0]["top_processes"][0]
            .as_object_mut()
            .unwrap()
            .remove(name);
        let e = report_from_json(&v).unwrap_err();
        assert!(e.contains(name), "process row {name}: {e}");
    }
    let mut v = base.clone();
    v["disks"][0]["top_files"][0]
        .as_object_mut()
        .unwrap()
        .remove("path");
    assert!(report_from_json(&v).unwrap_err().contains("path"));
}

#[test]
fn report_wrong_types_are_errors() {
    let base = report_to_json(&sample_report());
    let cases: Vec<Case> = vec![
        (
            "negative window",
            Box::new(|v| v["window_secs"] = json!(-1)),
        ),
        ("float window", Box::new(|v| v["window_secs"] = json!(5.5))),
        ("float with .0", Box::new(|v| v["window_secs"] = json!(5.0))),
        ("string window", Box::new(|v| v["window_secs"] = json!("5"))),
        ("bool etw", Box::new(|v| v["etw_available"] = json!(1))),
        ("disks not array", Box::new(|v| v["disks"] = json!({}))),
        ("disk not object", Box::new(|v| v["disks"][0] = json!(7))),
        ("negative lost", Box::new(|v| v["lost_events"] = json!(-3))),
        (
            "pid too big",
            Box::new(|v| v["disks"][0]["top_processes"][0]["pid"] = json!(4_294_967_296u64)),
        ),
        (
            "negative bytes",
            Box::new(|v| v["disks"][0]["top_files"][0]["read_bytes"] = json!(-1)),
        ),
        (
            "float ops",
            Box::new(|v| v["disks"][0]["top_files"][0]["read_ops"] = json!(1.5)),
        ),
        (
            "label number",
            Box::new(|v| v["disks"][0]["label"] = json!(5)),
        ),
        (
            "bps string",
            Box::new(|v| v["disks"][0]["read_bps"] = json!("fast")),
        ),
        (
            "free float",
            Box::new(|v| v["disks"][0]["free_bytes"] = json!(1.5)),
        ),
        (
            "history triple",
            Box::new(|v| v["disks"][0]["history"][0] = json!([1.0, 2.0, 3.0])),
        ),
        (
            "history string",
            Box::new(|v| v["disks"][0]["history"][0] = json!(["a", "b"])),
        ),
        (
            "path number",
            Box::new(|v| v["disks"][0]["top_files"][0]["path"] = json!(1)),
        ),
    ];
    for (name, f) in cases {
        let mut v = base.clone();
        f(&mut v);
        assert!(report_from_json(&v).is_err(), "{name} must be an error");
    }
    assert!(report_from_json(&json!([])).is_err());
    assert!(report_from_json(&json!(null)).is_err());
    assert!(report_from_json(&json!("x")).is_err());
}

#[test]
fn report_oversize_arrays_rejected_and_limits_accepted() {
    let mut r = Report {
        disks: vec![disk(0)],
        ..Report::default()
    };
    r.disks[0].history = vec![(1.0, 1.0); MAX_HISTORY];
    r.disks[0].top_processes = vec![prow(1, "a.exe", 1); MAX_ROWS];
    r.disks[0].top_files = vec![frow("C:\\a", 1, "a.exe", 1); MAX_ROWS];
    assert!(report_from_json(&report_to_json(&r)).is_ok());

    let mut over = r.clone();
    over.disks[0].history.push((1.0, 1.0));
    assert!(report_from_json(&report_to_json(&over)).is_err());
    let mut over = r.clone();
    over.disks[0].top_processes.push(prow(1, "a.exe", 1));
    assert!(report_from_json(&report_to_json(&over)).is_err());
    let mut over = r.clone();
    over.disks[0].top_files.push(frow("C:\\a", 1, "a.exe", 1));
    assert!(report_from_json(&report_to_json(&over)).is_err());
    let over = Report {
        disks: (0..=MAX_DISKS as u32).map(disk).collect(),
        ..Report::default()
    };
    assert!(report_from_json(&report_to_json(&over)).is_err());
}

#[test]
fn alerts_roundtrip() {
    for list in [Vec::new(), sample_alerts()] {
        let text = alerts_to_json(&list).to_string();
        let back = alerts_from_json(&serde_json::from_str(&text).unwrap()).unwrap();
        assert_eq!(back, list);
    }
    let mut a = alert(
        "sustained_io",
        "wéird \"x\".exe",
        Some("C:\\π\\\"q\".bin"),
        3,
    );
    a.severity = Severity::Critical;
    a.first_seen_ms = u64::MAX - 1;
    a.last_seen_ms = u64::MAX;
    a.suggestion = None;
    a.label = None;
    let back = alerts_from_json(&alerts_to_json(std::slice::from_ref(&a))).unwrap();
    assert_eq!(back, vec![a]);
}

#[test]
fn alerts_severity_is_lowercase_text() {
    let mut a = sample_alerts();
    a[0].severity = Severity::Info;
    a[1].severity = Severity::Warning;
    a[2].severity = Severity::Critical;
    let v = alerts_to_json(&a);
    assert_eq!(v[0]["severity"], "info");
    assert_eq!(v[1]["severity"], "warning");
    assert_eq!(v[2]["severity"], "critical");
}

#[test]
fn alerts_bad_input_is_error() {
    let base = alerts_to_json(&sample_alerts());
    let cases: Vec<Case> = vec![
        (
            "severity",
            Box::new(|v| v[0]["severity"] = json!("Warning")),
        ),
        ("code", Box::new(|v| v[0]["code"] = json!("made_up"))),
        (
            "negative ms",
            Box::new(|v| v[0]["first_seen_ms"] = json!(-1)),
        ),
        ("float ms", Box::new(|v| v[0]["last_seen_ms"] = json!(1.5))),
        ("pid", Box::new(|v| v[0]["pid"] = json!("x"))),
        ("file type", Box::new(|v| v[0]["file"] = json!(3))),
        ("label type", Box::new(|v| v[0]["label"] = json!(3))),
        ("not object", Box::new(|v| v[0] = json!(1))),
        ("not array", Box::new(|v| *v = json!({}))),
    ];
    for (name, f) in cases {
        let mut v = base.clone();
        f(&mut v);
        assert!(alerts_from_json(&v).is_err(), "{name}");
    }
    for name in [
        "key",
        "severity",
        "code",
        "disk",
        "process",
        "pid",
        "label",
        "file",
        "title",
        "detail",
        "suggestion",
        "first_seen_ms",
        "last_seen_ms",
    ] {
        let mut v = base.clone();
        v[0].as_object_mut().unwrap().remove(name);
        let e = alerts_from_json(&v).unwrap_err();
        assert!(e.contains(name), "{name}: {e}");
    }
    let many: Vec<Alert> = (0..=MAX_ALERTS)
        .map(|i| alert("sustained_io", "a.exe", None, u32::try_from(i).unwrap()))
        .collect();
    assert!(alerts_from_json(&alerts_to_json(&many)).is_err());
    assert!(alerts_from_json(&alerts_to_json(&many[..MAX_ALERTS])).is_ok());
}

// ---------------------------------------------------------------------------------------------
// limit_alerts
// ---------------------------------------------------------------------------------------------

fn assert_absent(haystack: &str, needles: &[&str]) {
    for n in needles {
        assert!(!haystack.contains(n), "{n:?} survived in {haystack}");
    }
}

#[test]
fn limit_alerts_passes_through_when_everything_is_allowed() {
    let a = sample_alerts();
    assert_eq!(limit_alerts(&a, limits(PathDetail::Full, true)), a);
}

#[test]
fn limit_alerts_every_combination() {
    let input = sample_alerts();
    let path_bits = [
        r"Secret Plans",
        "alice",
        "Movie",
        r"C:\Users",
        "private",
        "notes",
    ];
    for paths in [PathDetail::None, PathDetail::Extension, PathDetail::Full] {
        for names in [false, true] {
            if paths == PathDetail::Full && names {
                continue;
            }
            let out = limit_alerts(&input, limits(paths, names));
            assert_eq!(out.len(), input.len());
            let text = format!("{out:?}");
            // Free text is rebuilt: never the original, never a suggestion.
            for (o, i) in out.iter().zip(&input) {
                assert_ne!(o.title, i.title);
                assert_ne!(o.detail, i.detail);
                assert_eq!(o.suggestion, None);
                assert_eq!((o.severity, o.code, o.disk), (i.severity, i.code, i.disk));
                assert_eq!(
                    (o.first_seen_ms, o.last_seen_ms),
                    (i.first_seen_ms, i.last_seen_ms)
                );
                assert!(o.detail.contains("12 minutes"), "{}", o.detail);
                assert!(o.detail.contains("Warning"), "{}", o.detail);
            }
            // Keys are unique.
            let mut keys: Vec<_> = out.iter().map(|a| a.key.clone()).collect();
            keys.sort();
            keys.dedup();
            assert_eq!(keys.len(), out.len());
            // Names.
            if names {
                assert_eq!(out[0].process, SECRET_PROC);
                assert_eq!(out[0].label.as_deref(), Some(SECRET_LABEL));
                assert!(out[0].title.contains(SECRET_PROC));
            } else {
                assert_absent(&text, &[SECRET_PROC, SECRET_PROC2, SECRET_LABEL]);
                assert_eq!(out[0].process, "process-1");
                assert_eq!(out[1].process, "process-1");
                assert_eq!(out[2].process, "process-2");
                assert!(out.iter().all(|a| a.pid == 0 && a.label.is_none()));
                assert!(out[0].title.starts_with("A process"));
            }
            // Paths.
            match paths {
                PathDetail::None => {
                    assert!(out.iter().all(|a| a.file.is_none()));
                    assert_absent(&text, &path_bits);
                    assert_absent(&text, &[".mkv", ".txt", "MKV"]);
                }
                PathDetail::Extension => {
                    assert_eq!(out[0].file, None);
                    assert_eq!(out[1].file.as_deref(), Some(r"C:\*.mkv"));
                    assert_eq!(out[2].file.as_deref(), Some(r"D:\*.txt"));
                    assert!(out[1].title.contains(r"C:\*.mkv"), "{}", out[1].title);
                    assert_absent(&text, &path_bits);
                }
                PathDetail::Full => {
                    assert_eq!(out[1].file.as_deref(), Some(SECRET_PATH));
                    // Even then the title does not carry the path.
                    assert_absent(&out[1].title, &path_bits);
                }
            }
        }
    }
}

#[test]
fn limit_alerts_titles_are_rebuilt_per_code() {
    let one = [alert("sustained_io", "x.exe", None, 4)];
    let t = &limit_alerts(&one, limits(PathDetail::None, false))[0].title;
    assert_eq!(t, "A process keeps using Disk 4");
    let one = [alert("repeated_read", "x.exe", Some(r"C:\a\b.mp4"), 2)];
    let t = &limit_alerts(&one, limits(PathDetail::None, false))[0].title;
    assert_eq!(t, "A process keeps reading a file on Disk 2");
    let t = &limit_alerts(&one, limits(PathDetail::Extension, true))[0].title;
    assert_eq!(t, r"x.exe keeps reading a file (C:\*.mp4) on Disk 2");
}

#[test]
fn limit_alerts_numbering_is_stable_by_first_appearance() {
    let a = vec![
        alert("sustained_io", "b.exe", None, 0),
        alert("sustained_io", "a.exe", None, 0),
        alert("repeated_read", "b.exe", Some("C:\\f.bin"), 0),
        alert("sustained_io", "c.exe", None, 1),
    ];
    let l = limits(PathDetail::None, false);
    let out = limit_alerts(&a, l);
    let procs: Vec<_> = out.iter().map(|x| x.process.as_str()).collect();
    assert_eq!(procs, ["process-1", "process-2", "process-1", "process-3"]);
    assert_eq!(limit_alerts(&a, l), out);
}

#[test]
fn limit_alerts_handles_empty_and_odd_input() {
    assert!(limit_alerts(&[], limits(PathDetail::None, false)).is_empty());
    let mut a = alert("sustained_io", "a.exe", None, 0);
    a.first_seen_ms = 10_000;
    a.last_seen_ms = 5; // clock went backwards: no underflow
    let out = limit_alerts(&[a], limits(PathDetail::None, false));
    assert!(out[0].detail.contains("0 seconds"));
    // A path without a drive letter becomes a bare pattern.
    let a = alert(
        "repeated_read",
        "a.exe",
        Some("\\\\server\\share\\x.dat"),
        0,
    );
    let out = limit_alerts(&[a], limits(PathDetail::Extension, true));
    assert_eq!(out[0].file.as_deref(), Some("*"));
    assert!(!out[0].title.contains('('));
}

// ---------------------------------------------------------------------------------------------
// Request handler
// ---------------------------------------------------------------------------------------------

fn ask(line: &str, p: &Arc<Fake>, l: &Arc<Mutex<BridgeLimits>>) -> Value {
    let out = respond(line.as_bytes(), &**p, l);
    assert_eq!(out.last(), Some(&b'\n'));
    assert_eq!(out.iter().filter(|&&b| b == b'\n').count(), 1, "one line");
    serde_json::from_slice(&out).unwrap()
}

#[test]
fn respond_hello_and_errors() {
    let p = Fake::new(sample_report(), sample_alerts());
    let l = shared(BridgeLimits::default());
    let v = ask(r#"{"op":"hello"}"#, &p, &l);
    assert_eq!(v, json!({"ok": true, "app": "diskwatch", "protocol": 1}));
    for bad in [
        "{",
        "",
        "garbage",
        "[]",
        "null",
        r#"{"op":5}"#,
        r#"{}"#,
        r#"{"op":"nope"}"#,
        r#"{"op":"REPORT"}"#,
    ] {
        let v = ask(bad, &p, &l);
        assert_eq!(v["ok"], false, "{bad}");
        assert!(v["error"].is_string());
    }
}

#[test]
fn respond_window_secs_clamped_and_typed() {
    let p = Fake::new(sample_report(), vec![]);
    let l = shared(BridgeLimits::default());
    let cases: [(&str, u64); 6] = [
        (r#"{"op":"report"}"#, 5),
        (r#"{"op":"report","window_secs":0}"#, 1),
        (r#"{"op":"report","window_secs":1}"#, 1),
        (r#"{"op":"report","window_secs":3600}"#, 3600),
        (r#"{"op":"report","window_secs":3601}"#, 3600),
        (
            r#"{"op":"report","window_secs":18446744073709551615}"#,
            3600,
        ),
    ];
    for (req, want) in cases {
        let v = ask(req, &p, &l);
        assert_eq!(v["ok"], true, "{req}");
        assert_eq!(p.last_window.load(Ordering::SeqCst), want, "{req}");
    }
    p.last_window.store(u64::MAX, Ordering::SeqCst);
    for bad in [
        r#"{"op":"report","window_secs":"5"}"#,
        r#"{"op":"report","window_secs":-1}"#,
        r#"{"op":"report","window_secs":1.5}"#,
        r#"{"op":"report","window_secs":null}"#,
        r#"{"op":"report","window_secs":[5]}"#,
        r#"{"op":"report","window_secs":true}"#,
    ] {
        assert_eq!(ask(bad, &p, &l)["ok"], false, "{bad}");
    }
    assert_eq!(
        p.last_window.load(Ordering::SeqCst),
        u64::MAX,
        "provider not called"
    );
}

#[test]
fn respond_enforces_the_ceiling_whatever_the_request_says() {
    let p = Fake::new(sample_report(), sample_alerts());
    let l = shared(BridgeLimits::default());
    // A greedy request: extra fields asking for everything are ignored.
    let greedy = r#"{"op":"report","paths":"full","process_names":true,"limits":{"paths":"Full"},"full":true}"#;
    let v = ask(greedy, &p, &l);
    let r = report_from_json(&v["data"]).unwrap();
    assert!(r.disks.iter().all(|d| d.top_files.is_empty()));
    assert_absent(&v.to_string(), &[SECRET_PATH, "Movie", "alice"]);
    let v = ask(r#"{"op":"alerts","paths":"full"}"#, &p, &l);
    assert_absent(&v.to_string(), &[SECRET_PATH, "Movie", "alice", "private"]);

    // The user widens the ceiling at runtime: the next request sees it.
    *l.lock().unwrap() = limits(PathDetail::Extension, true);
    let r = report_from_json(&ask(greedy, &p, &l)["data"]).unwrap();
    let files: Vec<_> = r.disks[0].top_files.iter().map(|f| &*f.path).collect();
    assert_eq!(files, [r"C:\*.mkv", r"D:\*.txt"]);
    // ... and narrows it again.
    *l.lock().unwrap() = limits(PathDetail::None, false);
    let v = ask(greedy, &p, &l);
    assert_absent(&v.to_string(), &[SECRET_PROC, SECRET_PROC2, ".mkv"]);
    let r = report_from_json(&v["data"]).unwrap();
    assert_eq!(&*r.disks[0].top_processes[0].process, "process-1");
    let v = ask(r#"{"op":"alerts"}"#, &p, &l);
    assert_absent(&v.to_string(), &[SECRET_PROC, SECRET_LABEL, "Movie"]);
    *l.lock().unwrap() = limits(PathDetail::Full, true);
    let v = ask(r#"{"op":"alerts"}"#, &p, &l);
    assert_eq!(alerts_from_json(&v["data"]).unwrap(), sample_alerts());
    let r = report_from_json(&ask(greedy, &p, &l)["data"]).unwrap();
    assert_eq!(r, sample_report());
}

#[test]
fn respond_survives_a_poisoned_limits_lock() {
    let p = Fake::new(sample_report(), vec![]);
    let l = shared(BridgeLimits::default());
    let l2 = l.clone();
    let _ = std::thread::spawn(move || {
        let _g = l2.lock().unwrap();
        panic!("poison the lock");
    })
    .join();
    assert_eq!(ask(r#"{"op":"hello"}"#, &p, &l)["ok"], true);
}

struct Panicky;
impl BridgeProvider for Panicky {
    fn report(&self, _: u64) -> Report {
        panic!("provider bug")
    }
    fn alerts(&self) -> Vec<Alert> {
        panic!("provider bug")
    }
    fn status(&self) -> String {
        panic!("provider bug")
    }
}

/// A provider that lowers the ceiling while it is "working" on the request.
struct Lowering {
    inner: Arc<Fake>,
    limits: Arc<Mutex<BridgeLimits>>,
}

impl BridgeProvider for Lowering {
    fn report(&self, w: u64) -> Report {
        *self.limits.lock().unwrap() = limits(PathDetail::None, false);
        self.inner.report(w)
    }
    fn alerts(&self) -> Vec<Alert> {
        *self.limits.lock().unwrap() = limits(PathDetail::None, false);
        self.inner.alerts()
    }
    fn ended_alerts(&self) -> Vec<Alert> {
        *self.limits.lock().unwrap() = limits(PathDetail::None, false);
        self.inner.ended_alerts()
    }
    fn status(&self) -> String {
        self.inner.status()
    }
}

#[test]
fn a_ceiling_lowered_during_the_provider_call_applies_to_that_response() {
    for op in ["report", "alerts", "ended_alerts"] {
        let l = shared(limits(PathDetail::Full, true));
        let p = Lowering {
            inner: Fake::new(sample_report(), sample_alerts()),
            limits: l.clone(),
        };
        let out = respond(format!(r#"{{"op":"{op}"}}"#).as_bytes(), &p, &l);
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains(r#""ok":true"#), "{op}: {text}");
        // Neither the original paths nor the process names may be in the response.
        for secret in [
            SECRET_PROC,
            SECRET_PROC2,
            SECRET_PATH,
            SECRET_PATH2,
            SECRET_LABEL,
        ] {
            assert!(
                !text.contains(&serde_json::to_string(secret).unwrap()[1..secret.len() + 1]),
                "{op}: leaked {secret}"
            );
        }
    }
}

#[test]
fn respond_turns_a_provider_panic_into_an_error() {
    let l = shared(BridgeLimits::default());
    for op in ["report", "alerts", "status"] {
        let out = respond(format!(r#"{{"op":"{op}"}}"#).as_bytes(), &Panicky, &l);
        let v: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(v["ok"], false, "{op}");
    }
}

#[test]
fn respond_status_is_cleaned_and_capped() {
    let mut f = Fake {
        report: Mutex::new(Report::default()),
        alerts: vec![],
        ended: vec![],
        status: format!("line1\nline2\u{7}{}", "x".repeat(2000)),
        last_window: AtomicU64::new(0),
    };
    let l = shared(BridgeLimits::default());
    let out = respond(br#"{"op":"status"}"#, &f, &l);
    assert_eq!(out.iter().filter(|&&b| b == b'\n').count(), 1);
    let v: Value = serde_json::from_slice(&out).unwrap();
    let t = v["data"]["text"].as_str().unwrap();
    assert!(t.starts_with("line1 line2 x"));
    assert_eq!(t.chars().count(), 512);
    f.status = "ETW running".into();
    let v: Value = serde_json::from_slice(&respond(br#"{"op":"status"}"#, &f, &l)).unwrap();
    assert_eq!(v["data"], json!({"text": "ETW running"}));
}

fn huge_report() -> Report {
    let path = format!("C:\\{}\\file.bin", "d".repeat(200));
    let mut r = Report {
        window_secs: 5,
        ..Report::default()
    };
    for n in 0..MAX_DISKS as u32 {
        let mut d = disk(n);
        d.history = vec![(1.5, 2.5); 100];
        d.top_files = (0..MAX_ROWS)
            .map(|i| frow(&path, u32::try_from(i).unwrap(), "proc.exe", 10))
            .collect();
        d.top_processes = vec![prow(1, "proc.exe", 10)];
        r.disks.push(d);
    }
    r
}

#[test]
fn respond_truncates_a_huge_report_into_valid_json() {
    let p = Fake::new(huge_report(), vec![]);
    let l = shared(limits(PathDetail::Full, true));
    let out = respond(br#"{"op":"report"}"#, &*p, &l);
    assert!(out.len() <= MAX_LINE_BYTES, "{} bytes", out.len());
    let v: Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(v["ok"], true);
    assert_eq!(v["data"]["truncated"], true);
    let r = report_from_json(&v["data"]).unwrap();
    let rows: usize = r.disks.iter().map(|d| d.top_files.len()).sum();
    assert!(rows > 0 && rows < MAX_DISKS * MAX_ROWS, "{rows}");
    // Rows go first; the disks themselves are still all there.
    assert_eq!(r.disks.len(), MAX_DISKS);
}

#[test]
fn respond_clamps_to_the_wire_caps_and_says_so() {
    let mut r = Report {
        disks: (0..MAX_DISKS as u32 + 3).map(disk).collect(),
        ..Report::default()
    };
    r.disks[0].top_files = vec![frow("C:\\a.bin", 1, "a.exe", 1); MAX_ROWS + 10];
    let p = Fake::new(r, vec![]);
    let l = shared(limits(PathDetail::Full, true));
    let v: Value = serde_json::from_slice(&respond(br#"{"op":"report"}"#, &*p, &l)).unwrap();
    assert_eq!(v["data"]["truncated"], true);
    let back = report_from_json(&v["data"]).expect("the client accepts what the server sends");
    assert_eq!(back.disks.len(), MAX_DISKS);
    assert_eq!(back.disks[0].top_files.len(), MAX_ROWS);
    // A small report carries no flag.
    let p = Fake::new(sample_report(), vec![]);
    let v: Value = serde_json::from_slice(&respond(br#"{"op":"report"}"#, &*p, &l)).unwrap();
    assert!(v["data"].get("truncated").is_none());
}

#[test]
fn respond_report_with_an_absurd_row_drops_it_instead_of_sending_broken_json() {
    let mut r = Report::default();
    let mut d = disk(0);
    d.label = "L".repeat(MAX_LINE_BYTES + 10);
    r.disks.push(d);
    let p = Fake::new(r, vec![]);
    let l = shared(BridgeLimits::default());
    let out = respond(br#"{"op":"report"}"#, &*p, &l);
    assert!(out.len() <= MAX_LINE_BYTES);
    let v: Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(v["ok"], true);
    assert_eq!(v["data"]["truncated"], true);
    assert!(report_from_json(&v["data"]).unwrap().disks.is_empty());
}

#[test]
fn respond_alerts_are_clamped() {
    let many: Vec<Alert> = (0..MAX_ALERTS as u32 + 20)
        .map(|i| alert("sustained_io", "a.exe", None, i))
        .collect();
    let p = Fake::new(Report::default(), many);
    let l = shared(limits(PathDetail::Full, true));
    let v: Value = serde_json::from_slice(&respond(br#"{"op":"alerts"}"#, &*p, &l)).unwrap();
    assert_eq!(alerts_from_json(&v["data"]).unwrap().len(), MAX_ALERTS);
}

#[test]
fn constants_and_defaults() {
    assert_eq!(PIPE_NAME, r"\\.\pipe\diskwatch-bridge");
    assert_eq!(MAX_LINE_BYTES, 4 * 1024 * 1024);
    let d = BridgeLimits::default();
    assert_eq!((d.paths, d.process_names), (PathDetail::None, true));
    let c = ServerConfig::default();
    assert_eq!(c.idle_timeout.as_secs(), 30);
}

// ---------------------------------------------------------------------------------------------
// Real pipe
// ---------------------------------------------------------------------------------------------

#[cfg(windows)]
mod pipe {
    use super::*;
    use crate::test_child;
    use crate::win::client::{image_name_allowed, open_pipe, ClientInner};
    use crate::win::io::{connect, new_event, write_all, IoEnd, LineReader, ReadErr};
    use crate::win::sec::{current_user_sid_string, local_free, PipeSecurity, CLIENT_ACCESS};
    use crate::win::server::{create_instance, wide, LAST_MODE, PIPE_MODE};
    use std::io::{BufRead, BufReader};
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::{AsRawHandle, OwnedHandle};
    use std::process::Stdio;
    use std::sync::mpsc;
    use std::time::{Duration, Instant};
    use windows::core::PWSTR;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Security::Authorization::{
        ConvertSecurityDescriptorToStringSecurityDescriptorW, GetSecurityInfo, SE_KERNEL_OBJECT,
    };
    use windows::Win32::Security::{DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR};
    use windows::Win32::System::Pipes::PIPE_REJECT_REMOTE_CLIENTS;
    use windows::Win32::System::ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS_EX};
    use windows::Win32::System::Threading::GetCurrentProcess;

    fn name(test: &str) -> String {
        format!(r"\\.\pipe\diskwatch-test-{test}-{}", std::process::id())
    }

    fn wait_until(what: &str, mut f: impl FnMut() -> bool) {
        let end = Instant::now() + Duration::from_secs(30);
        while !f() {
            assert!(Instant::now() < end, "timed out waiting for {what}");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn fast() -> ServerConfig {
        ServerConfig {
            idle_timeout: Duration::from_millis(400),
            write_timeout: Duration::from_secs(5),
        }
    }

    struct Rig {
        name: String,
        server: BridgeServer,
        provider: Arc<Fake>,
        limits: Arc<Mutex<BridgeLimits>>,
    }

    fn rig_with(test: &str, report: Report, l: BridgeLimits, cfg: ServerConfig) -> Rig {
        let name = name(test);
        let provider = Fake::new(report, sample_alerts());
        let limits = shared(l);
        let server = BridgeServer::start_with(&name, provider.clone(), limits.clone(), cfg)
            .expect("start server");
        Rig {
            name,
            server,
            provider,
            limits,
        }
    }

    fn rig(test: &str) -> Rig {
        rig_with(
            test,
            sample_report(),
            BridgeLimits::default(),
            ServerConfig::default(),
        )
    }

    /// Connect, retrying for a while: the server recycles a finished connection's pipe instance
    /// in the background, and on a loaded (CI) machine that can take longer than the client's
    /// own short busy-retry. The product behaviour (a bounded wait, then `None`) is tested
    /// separately.
    fn client(r: &Rig) -> BridgeClient {
        let end = Instant::now() + Duration::from_secs(30);
        loop {
            if let Some(c) = BridgeClient::connect_named(&r.name, false) {
                return c;
            }
            assert!(Instant::now() < end, "could not connect within 30 s");
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// `open_pipe`, retried: on a loaded machine the server can take longer than the client's
    /// own short busy-retry to offer the next instance.
    fn open_patiently(name: &str) -> OwnedHandle {
        let end = Instant::now() + Duration::from_secs(30);
        loop {
            if let Some(p) = open_pipe(name) {
                return p;
            }
            assert!(Instant::now() < end, "could not open the pipe within 30 s");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    #[test]
    fn a_report_says_which_file_name_ceiling_it_was_cut_to() {
        let r = rig("ceilingword");
        let mut c = client(&r);
        assert_eq!(c.path_ceiling(), None);
        c.report(5).expect("report");
        assert_eq!(c.path_ceiling(), Some(PathDetail::None));
        r.limits.lock().unwrap().paths = PathDetail::Full;
        c.report(5).expect("report");
        assert_eq!(c.path_ceiling(), Some(PathDetail::Full));
    }

    /// A bare connection speaking lines, to send what a well-behaved client never would.
    struct Raw {
        pipe: OwnedHandle,
        reader: LineReader,
    }

    impl Raw {
        fn open(name: &str) -> Raw {
            Raw {
                pipe: open_patiently(name),
                reader: LineReader::new(),
            }
        }
        fn send(&self, bytes: &[u8]) {
            write_all(
                &self.pipe,
                bytes,
                None,
                Instant::now() + Duration::from_secs(45),
            )
            .unwrap();
        }
        fn line(&mut self) -> Result<Vec<u8>, ReadErr> {
            self.reader
                .read_line(&self.pipe, MAX_LINE_BYTES, Duration::from_secs(45), None)
        }
        fn json(&mut self) -> Value {
            match self.line() {
                Ok(b) => serde_json::from_slice(&b).expect("valid json line"),
                Err(_) => panic!("no line"),
            }
        }
        fn ask(&mut self, req: &str) -> Value {
            self.send(format!("{req}\n").as_bytes());
            self.json()
        }
        fn closed(&mut self) -> bool {
            matches!(self.line(), Err(ReadErr::Eof))
        }
    }

    #[test]
    fn hello_report_alerts_status() {
        let r = rig("basic");
        let mut c = client(&r);
        assert_eq!(c.status().unwrap(), "ETW running");
        let rep = c.report(5).unwrap();
        assert_eq!(rep.disks.len(), 2);
        assert!(rep.etw_available);
        assert_eq!(rep.window_secs, 5);
        let alerts = c.alerts().unwrap();
        assert_eq!(alerts.len(), 3);
        assert_eq!(r.provider.last_window.load(Ordering::SeqCst), 5);
        c.report(99_999).unwrap();
        assert_eq!(r.provider.last_window.load(Ordering::SeqCst), 3600);
        c.report(0).unwrap();
        assert_eq!(r.provider.last_window.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn the_client_reads_cleared_alerts_apart_from_the_active_ones() {
        let r = rig("ended");
        let mut c = client(&r);
        let ended = c.ended_alerts().unwrap();
        assert_eq!(ended.len(), 1);
        assert_eq!(ended[0].process, SECRET_PROC2);
        // the default ceiling: no file at all
        assert!(ended[0].top_files.is_empty());
        r.limits.lock().unwrap().paths = PathDetail::Full;
        assert_eq!(c.ended_alerts().unwrap()[0].top_files[0].path, SECRET_PATH);
        assert_eq!(c.alerts().unwrap().len(), 3);
    }

    #[test]
    fn hidden_process_names_are_numbered_alike_in_both_alert_lists() {
        let r = rig("aliases");
        r.limits.lock().unwrap().process_names = false;
        let mut c = client(&r);
        // active: two alerts of SECRET_PROC, one of SECRET_PROC2; cleared: SECRET_PROC2
        let ended = c.ended_alerts().unwrap();
        let active = c.alerts().unwrap();
        assert_eq!(active[0].process, active[1].process);
        assert_ne!(active[0].process, active[2].process);
        assert_eq!(ended[0].process, active[2].process);
        // another connection of the same server sees the same numbers
        drop(c);
        let mut again = client(&r);
        assert_eq!(again.alerts().unwrap(), active);
        assert_eq!(again.ended_alerts().unwrap(), ended);
    }

    #[test]
    fn many_requests_on_one_connection_and_pipelined() {
        let r = rig("pipelined");
        let mut raw = Raw::open(&r.name);
        // Two requests in one write: both are answered, in order.
        raw.send(b"{\"op\":\"hello\"}\n{\"op\":\"status\"}\n");
        assert_eq!(raw.json()["app"], "diskwatch");
        assert_eq!(raw.json()["data"]["text"], "ETW running");
        // CRLF is accepted too.
        raw.send(b"{\"op\":\"hello\"}\r\n");
        assert_eq!(raw.json()["ok"], true);
        let mut c = client(&r);
        for _ in 0..20 {
            c.status().unwrap();
        }
    }

    #[test]
    fn raw_window_secs_and_bad_requests() {
        let r = rig("rawreq");
        let mut raw = Raw::open(&r.name);
        assert_eq!(raw.ask(r#"{"op":"report","window_secs":0}"#)["ok"], true);
        assert_eq!(r.provider.last_window.load(Ordering::SeqCst), 1);
        assert_eq!(raw.ask(r#"{"op":"report","window_secs":7200}"#)["ok"], true);
        assert_eq!(r.provider.last_window.load(Ordering::SeqCst), 3600);
        assert_eq!(raw.ask(r#"{"op":"report"}"#)["ok"], true);
        assert_eq!(r.provider.last_window.load(Ordering::SeqCst), 5);
        for bad in [
            r#"{"op":"report","window_secs":"5"}"#,
            r#"{"op":"report","window_secs":-5}"#,
            r#"{"op":"report","window_secs":2.5}"#,
            r#"{"op":"frobnicate"}"#,
            "this is not json",
            "{",
            r#"{"op":42}"#,
            "",
        ] {
            let v = raw.ask(bad);
            assert_eq!(v["ok"], false, "{bad}");
            assert!(v["error"].is_string());
        }
        // The connection survived all of that.
        assert_eq!(raw.ask(r#"{"op":"hello"}"#)["ok"], true);
        // Raw bytes that are not UTF-8.
        raw.send(&[0xff, 0xfe, 0xfd, b'\n']);
        assert_eq!(raw.json()["ok"], false);
        assert_eq!(raw.ask(r#"{"op":"hello"}"#)["ok"], true);
    }

    #[test]
    fn over_long_request_gets_an_error_and_is_closed() {
        let r = rig("longline");
        for with_newline in [true, false] {
            let mut raw = Raw::open(&r.name);
            let mut big = vec![b'a'; 64 * 1024 + 100];
            if with_newline {
                big.push(b'\n');
            }
            raw.send(&big);
            let v = raw.json();
            assert_eq!(v["ok"], false);
            assert!(v["error"].as_str().unwrap().contains("long"));
            assert!(raw.closed());
        }
        // The server is fine.
        assert_eq!(client(&r).status().unwrap(), "ETW running");
    }

    #[test]
    fn huge_report_is_truncated_over_the_pipe() {
        let r = rig_with(
            "huge",
            huge_report(),
            limits(PathDetail::Full, true),
            ServerConfig::default(),
        );
        let mut raw = Raw::open(&r.name);
        raw.send(b"{\"op\":\"report\"}\n");
        let line = raw.line().ok().expect("a line");
        assert!(line.len() < MAX_LINE_BYTES);
        let v: Value = serde_json::from_slice(&line).unwrap();
        assert_eq!(v["ok"], true);
        assert_eq!(v["data"]["truncated"], true);
        report_from_json(&v["data"]).unwrap();
        // And the real client reads it. Building this answer is slow in a debug build, and the
        // client's deadline is the product one: a loaded machine gets more than one try.
        let end = Instant::now() + Duration::from_secs(60);
        let rep = loop {
            match client(&r).report(5) {
                Ok(rep) => break rep,
                Err(e) => assert!(Instant::now() < end, "{e}"),
            }
        };
        assert_eq!(rep.disks.len(), MAX_DISKS);
    }

    #[test]
    fn the_ceiling_is_enforced_and_follows_runtime_changes() {
        let r = rig("ceiling");
        let mut c = client(&r);
        let full = |rep: &Report| {
            rep.disks
                .iter()
                .flat_map(|d| d.top_files.iter().map(|f| f.path.to_string()))
                .collect::<Vec<_>>()
        };
        // Default ceiling: no files, names kept.
        let rep = c.report(5).unwrap();
        assert!(full(&rep).is_empty());
        assert_eq!(&*rep.disks[0].top_processes[0].process, SECRET_PROC);
        assert_absent(
            &format!("{:?}", c.alerts().unwrap()),
            &[SECRET_PATH, "Movie", "alice"],
        );

        *r.limits.lock().unwrap() = limits(PathDetail::Extension, false);
        let rep = c.report(5).unwrap();
        assert_eq!(full(&rep), [r"C:\*.mkv", r"D:\*.txt"]);
        assert_absent(
            &format!("{rep:?} {:?}", c.alerts().unwrap()),
            &[
                SECRET_PROC,
                SECRET_PROC2,
                SECRET_PATH,
                SECRET_LABEL,
                "Movie",
            ],
        );

        *r.limits.lock().unwrap() = limits(PathDetail::Full, true);
        assert_eq!(full(&c.report(5).unwrap())[0], SECRET_PATH);
        assert_eq!(c.alerts().unwrap(), sample_alerts());

        *r.limits.lock().unwrap() = BridgeLimits::default();
        assert!(full(&c.report(5).unwrap()).is_empty());

        // A client asking for more than the ceiling gets nothing more.
        let mut raw = Raw::open(&r.name);
        let v = raw.ask(r#"{"op":"report","paths":"full","process_names":true}"#);
        assert_absent(&v.to_string(), &[SECRET_PATH, "Movie", "alice"]);
    }

    #[test]
    fn fifth_connection_is_refused_and_a_slot_frees_up() {
        let r = rig("fifth");
        let mut held: Vec<BridgeClient> = (0..4).map(|_| client(&r)).collect();
        wait_until("four connections", || r.server.connections() == 4);
        let t = Instant::now();
        assert!(BridgeClient::connect_named(&r.name, false).is_none());
        assert!(t.elapsed() < Duration::from_secs(5));
        // The surplus client is told why, then closed.
        let mut extra = Raw::open(&r.name);
        let j = extra.json();
        assert_eq!(j["ok"], false);
        assert_eq!(j["error"], "too many connections");
        assert!(extra.closed());
        assert_eq!(r.server.connections(), 4);
        // They still work.
        assert_eq!(held[0].status().unwrap(), "ETW running");
        // Free one: a new client gets in.
        held.pop();
        wait_until("three connections", || r.server.connections() == 3);
        let mut again = None;
        wait_until("a free slot", || {
            again = BridgeClient::connect_named(&r.name, false);
            again.is_some()
        });
        assert_eq!(again.unwrap().status().unwrap(), "ETW running");
    }

    #[test]
    fn connections_is_accurate() {
        let r = rig("conncount");
        assert_eq!(r.server.connections(), 0);
        let c1 = client(&r);
        wait_until("1", || r.server.connections() == 1);
        let c2 = client(&r);
        wait_until("2", || r.server.connections() == 2);
        drop(c1);
        wait_until("1 again", || r.server.connections() == 1);
        drop(c2);
        wait_until("0", || r.server.connections() == 0);
    }

    #[test]
    fn idle_connection_is_dropped_after_the_timeout() {
        let r = rig_with("idle", sample_report(), BridgeLimits::default(), fast());
        let started = Instant::now();
        let mut raw = Raw::open(&r.name);
        wait_until("connected", || r.server.connections() == 1);
        // Sends nothing: the server hangs up.
        assert!(raw.closed());
        wait_until("slot released", || r.server.connections() == 0);
        // The bound only has to separate the 400 ms test timeout from the 30 s product one, so it
        // is generous for loaded runners.
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "{:?}",
            started.elapsed()
        );
        // A slow-drip client cannot extend the deadline one byte at a time.
        let mut slow = Raw::open(&r.name);
        // Drip a byte every 50 ms for up to 5 s: the 400 ms deadline must hang up on us (a write
        // fails) long before the cap, however slow the runner. A deadline that restarts on every
        // byte would let the loop run to the cap.
        let t = Instant::now();
        let mut hung_up = false;
        while t.elapsed() < Duration::from_secs(5) {
            if write_all(
                &slow.pipe,
                b" ",
                None,
                Instant::now() + Duration::from_secs(1),
            )
            .is_err()
            {
                hung_up = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(hung_up, "the server must drop a slow-drip client");
        assert!(slow.closed());
        // A well-behaved client is unaffected.
        assert_eq!(client(&r).status().unwrap(), "ETW running");
    }

    #[test]
    fn second_server_on_the_same_name_fails() {
        let r = rig("twice");
        let p = Fake::new(Report::default(), vec![]);
        let e = BridgeServer::start_named(&r.name, p, shared(BridgeLimits::default()))
            .err()
            .expect("second server must fail");
        assert!(e.to_string().contains("pipe"), "{e}");
        // The first one is untouched.
        assert_eq!(client(&r).status().unwrap(), "ETW running");
    }

    #[test]
    fn dropping_the_server_stops_it_and_the_name_is_reusable() {
        let r = rig("drop");
        let Rig { name, server, .. } = r;
        let mut c = BridgeClient::connect_named(&name, false).unwrap();
        let _idle = Raw::open(&name);
        wait_until("two connections", || server.connections() == 2);
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            drop(server);
            let _ = tx.send(());
        });
        rx.recv_timeout(Duration::from_secs(5))
            .expect("drop must not hang");
        // The connected client now fails, and stays failed.
        assert!(c.status().is_err());
        assert!(BridgeClient::connect_named(&name, false).is_none());
        // A new server can take the name.
        let p = Fake::new(Report::default(), vec![]);
        let s2 = BridgeServer::start_named(&name, p, shared(BridgeLimits::default()))
            .expect("name is free again");
        assert!(BridgeClient::connect_named(&name, false).is_some());
        drop(s2);
    }

    #[test]
    fn client_is_poisoned_after_an_error() {
        let r = rig("poison");
        let Rig { name, server, .. } = r;
        let mut c = BridgeClient::connect_named(&name, false).unwrap();
        assert!(c.status().is_ok());
        drop(server);
        let first = c.status().unwrap_err();
        let t = Instant::now();
        let second = c.report(5).unwrap_err();
        assert!(c.alerts().is_err());
        assert!(c.status().is_err());
        // Poisoned calls fail without I/O; the bound is far below the 10 s exchange deadline.
        assert!(
            t.elapsed() < Duration::from_secs(5),
            "poisoned calls are quick"
        );
        assert!(!first.to_string().is_empty() && !second.to_string().is_empty());
        // A broken connection is an Io error, never a Server one.
        assert!(
            matches!(first, BridgeError::Io(_)) && matches!(second, BridgeError::Io(_)),
            "{first:?} {second:?}"
        );
        assert!(matches!(c.status(), Err(BridgeError::Io(_))));
    }

    #[test]
    fn server_errors_do_not_poison_the_client() {
        // A well-formed `ok:false` is an application error, not a broken stream.
        struct Quirky;
        impl BridgeProvider for Quirky {
            fn report(&self, _: u64) -> Report {
                panic!("bug")
            }
            fn alerts(&self) -> Vec<Alert> {
                Vec::new()
            }
            fn status(&self) -> String {
                "fine".into()
            }
        }
        let n = name("nopoison");
        let _s = BridgeServer::start_named(&n, Arc::new(Quirky), shared(BridgeLimits::default()))
            .unwrap();
        let mut c = BridgeClient::connect_named(&n, false).unwrap();
        let e = c.report(5).unwrap_err();
        assert_eq!(e, BridgeError::Server("internal error".to_string()));
        assert_eq!(e.message(), "internal error");
        assert_eq!(e.to_string(), "internal error");
        assert_eq!(c.status().unwrap(), "fine");
    }

    #[test]
    fn connect_without_a_server_is_none() {
        let t = Instant::now();
        assert!(BridgeClient::connect_named(&name("nobody"), false).is_none());
        assert!(BridgeClient::connect_named(&name("nobody"), true).is_none());
        assert!(BridgeClient::connect_named("bad\0name", false).is_none());
        assert!(t.elapsed() < Duration::from_secs(9));
    }

    #[test]
    fn verify_server_refuses_a_server_that_is_not_diskwatch() {
        // The server here is the test binary itself.
        let r = rig("verify");
        assert!(BridgeClient::connect_named(&r.name, true).is_none());
        assert!(BridgeClient::connect_named(&r.name, false).is_some());
        let exe = std::env::current_exe().unwrap();
        assert!(!image_name_allowed(&exe.to_string_lossy()));
    }

    #[test]
    fn image_name_rule() {
        for ok in [
            r"C:\Program Files\diskwatch\diskwatch-gui.exe",
            r"C:\x\DiskWatch.EXE",
            r"D:\DISKWATCH-GUI.exe",
            "diskwatch.exe",
            "C:/x/diskwatch.exe",
        ] {
            assert!(image_name_allowed(ok), "{ok}");
        }
        for bad in [
            "",
            r"C:\x\diskwatch-evil.exe",
            r"C:\x\mydiskwatch.exe",
            r"C:\diskwatch.exe\evil.exe",
            r"C:\x\diskwatch.exe.bat",
            r"C:\x\diskwatch",
            r"C:\x\diskwatch-gui.exe ",
        ] {
            assert!(!image_name_allowed(bad), "{bad}");
        }
    }

    /// Wait on a pipe that never answers: the deadline fires and cancels the read.
    #[test]
    fn a_silent_peer_cannot_block_a_read_past_its_deadline() {
        let n = name("silent");
        let w = wide(&n).unwrap();
        let sec = PipeSecurity::for_current_user().unwrap();
        let server_end = create_instance(&w, true, &sec).unwrap();
        let client_end = open_pipe(&n).unwrap();
        let mut reader = LineReader::new();
        let t = Instant::now();
        let r = reader.read_line(&client_end, 1024, Duration::from_millis(200), None);
        assert!(matches!(r, Err(ReadErr::Timeout)));
        assert!(t.elapsed() < Duration::from_secs(20));
        // The pipe still works after the cancelled read.
        write_all(
            &server_end,
            b"hello\n",
            None,
            Instant::now() + Duration::from_secs(30),
        )
        .unwrap();
        let line = reader
            .read_line(&client_end, 1024, Duration::from_secs(30), None)
            .ok()
            .expect("line");
        assert_eq!(line, b"hello");
        // Closing the other end is an EOF, not a hang.
        drop(server_end);
        assert!(matches!(
            reader.read_line(&client_end, 1024, Duration::from_secs(30), None),
            Err(ReadErr::Eof)
        ));
    }

    #[test]
    fn a_stop_event_interrupts_a_wait() {
        use crate::win::io::set_event;
        let n = name("stopev");
        let w = wide(&n).unwrap();
        let sec = PipeSecurity::for_current_user().unwrap();
        let _server_end = create_instance(&w, true, &sec).unwrap();
        let client_end = open_pipe(&n).unwrap();
        let stop = new_event().unwrap();
        set_event(&stop);
        let mut reader = LineReader::new();
        let t = Instant::now();
        let r = reader.read_line(&client_end, 1024, Duration::from_secs(30), Some(&stop));
        assert!(matches!(r, Err(ReadErr::Stopped)));
        assert!(t.elapsed() < Duration::from_secs(20));
    }

    #[test]
    fn the_name_is_never_free_while_the_server_runs() {
        // After every connection ends, a would-be squatter must still be refused: the server
        // keeps an instance alive at all times (first-instance flag fails while any exists).
        let r = rig("nolapse");
        let w = wide(&r.name).unwrap();
        let sec = PipeSecurity::for_current_user().unwrap();
        for i in 0..40 {
            let mut c = client(&r);
            assert_eq!(c.status().unwrap(), "ETW running", "round {i}");
            drop(c);
            assert!(
                create_instance(&w, true, &sec).is_err(),
                "round {i}: name lapsed"
            );
        }
        // Same with connections that die without saying anything, and over-long ones.
        for _ in 0..10 {
            drop(Raw::open(&r.name));
            assert!(create_instance(&w, true, &sec).is_err());
        }
        // The slots of those dead connections free up at their own pace: until one is free the
        // server turns a newcomer away and closes, perhaps in the middle of the write.
        let end = Instant::now() + Duration::from_secs(30);
        loop {
            let mut raw = Raw::open(&r.name);
            let sent = write_all(&raw.pipe, &vec![b'x'; 70 * 1024], None, end).is_ok();
            if sent {
                let v = raw.json();
                assert_eq!(v["ok"], false);
                if v["error"].as_str().unwrap().contains("long") {
                    break;
                }
            }
            assert!(Instant::now() < end, "never got a slot");
        }
        assert!(create_instance(&w, true, &sec).is_err());
        assert_eq!(client(&r).status().unwrap(), "ETW running");
    }

    #[test]
    fn concurrent_clients_all_get_answers() {
        let r = rig("concurrent");
        let n = r.name.clone();
        let threads: Vec<_> = (0..8)
            .map(|_| {
                let n = n.clone();
                std::thread::spawn(move || {
                    let mut ok = 0;
                    for round in 0..10 {
                        // More threads than slots: a busy pipe is retried by the caller.
                        let end = Instant::now() + Duration::from_secs(20);
                        let mut c = loop {
                            if let Some(c) = BridgeClient::connect_named(&n, false) {
                                break c;
                            }
                            assert!(Instant::now() < end, "never got a slot");
                        };
                        // Fail at the first bad answer: a broken server must not make this
                        // test wait out the exchange deadline eighty times.
                        c.report(5)
                            .unwrap_or_else(|e| panic!("round {round}: report: {e}"));
                        c.status()
                            .unwrap_or_else(|e| panic!("round {round}: status: {e}"));
                        ok += 1;
                    }
                    ok
                })
            })
            .collect();
        let total: i32 = threads.into_iter().map(|t| t.join().unwrap()).sum();
        assert_eq!(total, 80);
        wait_until("all gone", || r.server.connections() == 0);
    }

    // -- Client end -------------------------------------------------------------------------

    const PATIENCE: Duration = Duration::from_secs(30);
    const HELLO: &str = r#"{"ok":true,"app":"diskwatch","protocol":1}"#;

    /// A hand-made server end: accepts one client, then runs `talk` with it.
    fn one_client_server(
        n: &str,
        talk: impl FnOnce(&OwnedHandle, &mut LineReader) + Send + 'static,
    ) -> std::thread::JoinHandle<()> {
        let sec = PipeSecurity::for_current_user().unwrap();
        let pipe = create_instance(&wide(n).unwrap(), true, &sec).unwrap();
        std::thread::spawn(move || {
            let stop = new_event().unwrap();
            assert!(matches!(
                connect(&pipe, &stop, Instant::now() + PATIENCE),
                Ok(IoEnd::Done(_))
            ));
            talk(&pipe, &mut LineReader::new());
        })
    }

    fn hear(pipe: &OwnedHandle, reader: &mut LineReader) -> Option<Vec<u8>> {
        reader.read_line(pipe, MAX_LINE_BYTES, PATIENCE, None).ok()
    }

    fn say(pipe: &OwnedHandle, line: &str) {
        let _ = write_all(
            pipe,
            format!("{line}\n").as_bytes(),
            None,
            Instant::now() + PATIENCE,
        );
    }

    #[test]
    fn a_server_must_name_itself_and_speak_our_protocol() {
        let cases = [
            (HELLO, true),
            (r#"{"ok":true,"app":"other","protocol":1}"#, false),
            (r#"{"ok":true,"app":"diskwatch","protocol":2}"#, false),
            (r#"{"ok":true,"protocol":1}"#, false),
            (r#"{"ok":true,"app":"diskwatch"}"#, false),
        ];
        for (i, (answer, accepted)) in cases.into_iter().enumerate() {
            let n = name(&format!("hello{i}"));
            // The client is opened while the server waits or just before: both are served.
            let server = one_client_server(&n, move |pipe, reader| {
                hear(pipe, reader).expect("hello");
                say(pipe, answer);
                // Stay until the client leaves, so the answer is never lost.
                let _ = hear(pipe, reader);
            });
            let client = BridgeClient::connect_named(&n, false);
            assert_eq!(client.is_some(), accepted, "{answer}");
            drop(client);
            server.join().unwrap();
        }
    }

    #[test]
    fn a_request_the_app_takes_a_while_to_read_is_still_delivered() {
        // Far larger than the pipe's buffer: the write has to wait for the reader, within the
        // exchange deadline.
        let request = format!(r#"{{"op":"status","pad":"{}"}}"#, "x".repeat(1024 * 1024));
        let expected = request.len();
        let n = name("slowread");
        let server = one_client_server(&n, move |pipe, reader| {
            hear(pipe, reader).expect("hello");
            say(pipe, HELLO);
            // Slow on purpose: the client's write is still pending meanwhile.
            std::thread::sleep(Duration::from_millis(500));
            assert_eq!(hear(pipe, reader).expect("request").len(), expected);
            say(pipe, r#"{"ok":true,"n":7}"#);
            let _ = hear(pipe, reader);
        });
        let mut client = ClientInner::connect(&n, false).expect("connect");
        let answer = client.call(&request).expect("answer");
        assert_eq!(answer["n"], 7);
        drop(client);
        server.join().unwrap();
    }

    // -- A server that is a diskwatch program -----------------------------------------------

    const SERVE_PROBE: &str = "tests::pipe::probe_serve_as_diskwatch";
    const PIPE_VAR: &str = "DW_TEST_PIPE";
    const READY: &str = "bridge-ready";

    /// The child of the test below: serves until its standard input closes.
    #[test]
    fn probe_serve_as_diskwatch() {
        if std::env::var(test_child::SCENARIO).as_deref() != Ok("serve") {
            return;
        }
        let n = std::env::var(PIPE_VAR).unwrap();
        let provider = Fake::new(Report::default(), vec![]);
        let _server = BridgeServer::start_named(&n, provider, shared(BridgeLimits::default()))
            .expect("start server");
        println!("{READY}");
        let _ = std::io::stdin().read_line(&mut String::new());
    }

    /// Removes its folder when dropped, also while a failing test unwinds. The program copied
    /// there may stay locked for a moment after its process has ended.
    struct RemoveDir(std::path::PathBuf);

    impl Drop for RemoveDir {
        fn drop(&mut self) {
            for _ in 0..100 {
                if std::fs::remove_dir_all(&self.0).is_ok() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    }

    #[test]
    fn connect_accepts_a_server_that_runs_a_diskwatch_program() {
        assert_eq!(default_pipe_name(), PIPE_NAME);
        // The verification looks at the file name of the serving process, so the server is a
        // copy of this test binary under the product's name. The copy stays inside the build
        // folder: a run that is killed leaves nothing behind elsewhere on the machine.
        let own = std::env::current_exe().unwrap();
        let dir =
            RemoveDir(own.with_file_name(format!("diskwatch-ipc-test-{}", std::process::id())));
        std::fs::create_dir_all(&dir.0).unwrap();
        let exe = dir.0.join("diskwatch.exe");
        std::fs::copy(&own, &exe).unwrap();
        let n = name("verified");
        let mut child = test_child::command(&exe, SERVE_PROBE, "serve")
            .env(PIPE_VAR, &n)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("start the copy");
        let mut out = BufReader::new(child.stdout.take().unwrap()).lines();
        let ready = out
            .by_ref()
            .map_while(Result::ok)
            .any(|l| l.contains(READY));
        TEST_PIPE.with(|p| *p.borrow_mut() = Some(n.clone()));
        let end = Instant::now() + Duration::from_secs(30);
        let mut client = None;
        while ready && client.is_none() && Instant::now() < end {
            client = BridgeClient::connect();
            std::thread::sleep(Duration::from_millis(20));
        }
        TEST_PIPE.with(|p| *p.borrow_mut() = None);
        let status = client.as_mut().map(|c| c.status());
        drop(client);
        drop(child.stdin.take());
        // Drain what the child still prints, so that it never writes to a closed pipe.
        out.map_while(Result::ok).for_each(drop);
        let exit = child.wait();
        drop(dir);
        assert!(ready, "the copy did not start serving");
        assert_eq!(status, Some(Ok("ETW running".to_string())));
        assert!(exit.unwrap().success());
    }

    // -- Server buffers and limits ----------------------------------------------------------

    /// A report whose response line (newline included) is exactly `len` bytes.
    fn report_with_response_of(len: usize) -> Report {
        let size = |r: &Report| {
            let p = Fake::new(r.clone(), vec![]);
            respond(br#"{"op":"report"}"#, &*p, &shared(BridgeLimits::default())).len()
        };
        let mut r = report_of(vec![disk(0)]);
        r.disks[0].label = String::new();
        r.disks[0].label = "x".repeat(len - size(&r));
        assert_eq!(size(&r), len);
        r
    }

    #[test]
    fn a_response_that_fits_the_pipe_buffer_does_not_wait_for_the_client() {
        let cfg = ServerConfig {
            idle_timeout: PATIENCE,
            write_timeout: Duration::from_millis(300),
        };
        let r = rig_with(
            "buffered",
            report_with_response_of(40 * 1024),
            BridgeLimits::default(),
            cfg,
        );
        let mut raw = Raw::open(&r.name);
        raw.send(b"{\"op\":\"report\"}\n");
        // Longer than the write timeout: nothing may have been waiting for us.
        std::thread::sleep(Duration::from_millis(1500));
        assert_eq!(raw.json()["ok"], true);
        assert_eq!(raw.ask(r#"{"op":"hello"}"#)["ok"], true);
    }

    #[test]
    fn a_request_line_may_be_exactly_64_kib() {
        let r = rig("reqcap");
        let request = |len: usize| {
            let frame = r#"{"op":"hello","pad":""}"#.len();
            format!(r#"{{"op":"hello","pad":"{}"}}"#, "x".repeat(len - frame))
        };
        let mut raw = Raw::open(&r.name);
        assert_eq!(raw.ask(&request(64 * 1024))["ok"], true);
        let v = raw.ask(&request(64 * 1024 + 1));
        assert_eq!(v["error"], "line too long");
    }

    #[test]
    fn the_reason_for_closing_waits_for_a_client_that_is_behind() {
        // The first response fills the pipe buffer to the last byte, so the error line that
        // follows has to wait (within the write timeout) until the client reads.
        let cfg = ServerConfig {
            idle_timeout: PATIENCE,
            write_timeout: PATIENCE,
        };
        let r = rig_with(
            "behind",
            report_with_response_of(64 * 1024),
            BridgeLimits::default(),
            cfg,
        );
        let mut raw = Raw::open(&r.name);
        let mut bytes = b"{\"op\":\"report\"}\n".to_vec();
        bytes.resize(bytes.len() + 64 * 1024 + 1, b'x');
        write_all(&raw.pipe, &bytes, None, Instant::now() + PATIENCE).expect("send");
        // Give the server time to reach the error line while the buffer is still full.
        std::thread::sleep(Duration::from_millis(1000));
        assert_eq!(raw.json()["ok"], true);
        assert_eq!(raw.json()["error"], "line too long");
        assert!(raw.closed());
    }

    // -- Line reader ------------------------------------------------------------------------

    /// Both ends of a fresh pipe: (writer, reader).
    fn pipe_pair(test: &str) -> (OwnedHandle, OwnedHandle) {
        let n = name(test);
        let sec = PipeSecurity::for_current_user().unwrap();
        let server_end = create_instance(&wide(&n).unwrap(), true, &sec).unwrap();
        let client_end = open_pipe(&n).unwrap();
        (server_end, client_end)
    }

    #[test]
    fn the_line_cap_is_exact() {
        const MAX: usize = 8;
        let send = |pipe: &OwnedHandle, bytes: &[u8]| {
            write_all(pipe, bytes, None, Instant::now() + PATIENCE).unwrap();
        };
        let read = |reader: &mut LineReader, pipe: &OwnedHandle, wait: Duration| {
            reader.read_line(pipe, MAX, wait, None)
        };

        // A whole line of exactly the cap.
        let (w, r) = pipe_pair("cap-whole");
        let mut reader = LineReader::new();
        send(&w, b"12345678\n");
        assert_eq!(
            read(&mut reader, &r, PATIENCE).ok(),
            Some(b"12345678".to_vec())
        );
        // One byte more.
        send(&w, b"123456789\n");
        assert!(matches!(
            read(&mut reader, &r, PATIENCE),
            Err(ReadErr::TooLong)
        ));

        // Exactly the cap and no newline yet: not too long, wait for the rest.
        let (w, r) = pipe_pair("cap-split");
        let mut reader = LineReader::new();
        send(&w, b"12345678");
        assert!(matches!(
            read(&mut reader, &r, Duration::from_millis(300)),
            Err(ReadErr::Timeout)
        ));
        send(&w, b"\n");
        assert_eq!(
            read(&mut reader, &r, PATIENCE).ok(),
            Some(b"12345678".to_vec())
        );

        // Over the cap with no newline: refused without waiting for one.
        let (w, r) = pipe_pair("cap-over");
        let mut reader = LineReader::new();
        send(&w, b"123456789");
        assert!(matches!(
            read(&mut reader, &r, PATIENCE),
            Err(ReadErr::TooLong)
        ));
    }

    // -- Memory handed out by Windows -------------------------------------------------------

    const MEMORY_PROBE: &str = "tests::pipe::probe_security_descriptors_are_freed";

    fn private_bytes() -> usize {
        let mut c = PROCESS_MEMORY_COUNTERS_EX::default();
        let size = u32::try_from(size_of::<PROCESS_MEMORY_COUNTERS_EX>()).unwrap();
        // SAFETY: `c` is writable for `size` bytes; the extended record starts like the plain one.
        unsafe {
            GetProcessMemoryInfo(
                GetCurrentProcess(),
                (&mut c as *mut PROCESS_MEMORY_COUNTERS_EX).cast(),
                size,
            )
        }
        .unwrap();
        c.PrivateUsage
    }

    /// Runs alone in a child process: no other test may move the memory use.
    #[test]
    fn probe_security_descriptors_are_freed() {
        if std::env::var(test_child::SCENARIO).as_deref() != Ok("memory") {
            return;
        }
        // About 40 KB of descriptor each time: 12 MB over the loop if none is freed.
        let sddl = format!("D:{}", "(A;;GA;;;WD)".repeat(2000));
        drop(PipeSecurity::from_sddl(&sddl).unwrap());
        let before = private_bytes();
        for _ in 0..300 {
            drop(PipeSecurity::from_sddl(&sddl).unwrap());
        }
        let grown = private_bytes().saturating_sub(before);
        assert!(grown < 6 * 1024 * 1024, "grew by {grown} bytes");
    }

    #[test]
    fn security_descriptors_are_freed() {
        test_child::run(MEMORY_PROBE, "memory");
    }

    // -- Security descriptor ----------------------------------------------------------------

    /// The DACL of the live pipe, in SDDL form, read back through the OS.
    fn dacl_of(handle: HANDLE) -> String {
        let mut sd = PSECURITY_DESCRIPTOR::default();
        // SAFETY: valid handle; only the security descriptor out slot is requested.
        let err = unsafe {
            GetSecurityInfo(
                handle,
                SE_KERNEL_OBJECT,
                DACL_SECURITY_INFORMATION,
                None,
                None,
                None,
                None,
                Some(&mut sd),
            )
        };
        assert_eq!(err.0, 0, "GetSecurityInfo failed: {}", err.0);
        let mut s = PWSTR::null();
        // SAFETY: `sd` was just returned by GetSecurityInfo; `s` is a valid out slot.
        unsafe {
            ConvertSecurityDescriptorToStringSecurityDescriptorW(
                sd,
                1,
                DACL_SECURITY_INFORMATION,
                &mut s,
                None,
            )
        }
        .unwrap();
        // SAFETY: `s` is a NUL-terminated string allocated by the call above.
        let out = unsafe { s.to_string() }.unwrap();
        local_free(s.0.cast());
        local_free(sd.0);
        out
    }

    /// The ACEs of an SDDL string as `[type, flags, rights, .., trustee]` field lists.
    fn aces_of(sddl: &str) -> Vec<Vec<String>> {
        let start = sddl.find('(').expect("an ACE");
        sddl[start..]
            .split(')')
            .filter(|s| !s.is_empty())
            .map(|s| {
                s.trim_start_matches('(')
                    .split(';')
                    .map(String::from)
                    .collect()
            })
            .collect()
    }

    /// Rights of an ACE as a number (`0x...` form or the two-letter form used here).
    fn rights_of(ace: &[String]) -> u32 {
        let r = ace[2].as_str();
        if let Some(h) = r.strip_prefix("0x") {
            return u32::from_str_radix(h, 16).unwrap();
        }
        match r {
            "RC" => 0x0002_0000,
            other => panic!("unexpected rights {other}"),
        }
    }

    fn assert_dacl_is_ours(sddl: &str, me: &str) {
        let aces = aces_of(sddl);
        let elevated = crate::win::sec::is_elevated();
        assert_eq!(aces.len(), if elevated { 3 } else { 2 }, "{sddl}");
        for a in &aces {
            assert_eq!(a.len(), 6, "{sddl}");
            assert_eq!(a[0], "A", "must be an allow ACE: {sddl}");
            // Nobody may rewrite the DACL or take ownership.
            assert_eq!(
                rights_of(a) & 0x000C_0000,
                0,
                "WRITE_DAC/OWNER granted: {sddl}"
            );
        }
        // Wildcard principals, spelled out.
        for who in [
            "WD",
            "AU",
            "AN",
            "BU",
            "S-1-1-0",
            "S-1-5-11",
            "S-1-5-7",
            "IU",
            "NU",
            "S-1-5-32-545",
        ] {
            assert!(
                !aces.iter().any(|a| a[5] == who),
                "{who} must not be granted: {sddl}"
            );
        }
        // Reading an SD back, Windows prints some well-known accounts by alias: the built-in
        // local administrator (RID 500, e.g. the CI runner's account) comes back as `LA`.
        let alias = if me.ends_with("-500") { "LA" } else { me };
        let user = aces
            .iter()
            .find(|a| a[5] == me || a[5] == alias)
            .expect("the user's ACE");
        let want = if elevated {
            CLIENT_ACCESS
        } else {
            crate::win::sec::SERVER_ACCESS
        };
        assert_eq!(rights_of(user), want, "{sddl}");
        // Elevated: the user cannot add instances, only the administrators group (the elevated
        // server token) can.
        let ba = aces.iter().filter(|a| a[5] == "BA").count();
        assert_eq!(ba, usize::from(elevated), "{sddl}");
        // OWNER RIGHTS present and read-only: no implicit WRITE_DAC for the owner.
        let ow = aces
            .iter()
            .find(|a| a[5] == "OW")
            .expect("OWNER RIGHTS ACE");
        assert_eq!(rights_of(ow), 0x0002_0000, "{sddl}");
        assert!(!sddl.contains("S:"), "{sddl}");
    }

    #[test]
    fn every_pipe_instance_grants_access_to_the_current_user_only() {
        let r = rig("dacl");
        let me = current_user_sid_string().unwrap();
        assert!(me.starts_with("S-1-5-"), "{me}");
        // Four open clients land on four different instances (the fifth instance is the
        // listening spare). The SD of each, read back through its own handle, must be ours.
        let held: Vec<OwnedHandle> = (0..4).map(|_| open_patiently(&r.name)).collect();
        wait_until("four connections", || r.server.connections() == 4);
        for (i, h) in held.iter().enumerate() {
            let sddl = dacl_of(HANDLE(h.as_raw_handle()));
            eprintln!("instance {i}: {sddl}");
            assert_dacl_is_ours(&sddl, &me);
        }
    }

    #[test]
    fn the_sddl_text_for_both_token_kinds() {
        use crate::win::sec::sddl_for;
        let sid = "S-1-5-21-1-2-3-1001";
        let plain = sddl_for(sid, false).unwrap();
        assert_eq!(
            plain,
            format!("D:(A;;0x0012019f;;;{sid})(A;;0x00020000;;;OW)")
        );
        let elevated = sddl_for(sid, true).unwrap();
        assert_eq!(
            elevated,
            format!("D:(A;;0x0012019b;;;{sid})(A;;0x0012019f;;;BA)(A;;0x00020000;;;OW)")
        );
        assert!(sddl_for("S-1-5-1;(A;;GA;;;WD)", true).is_err());
        assert_eq!(CLIENT_ACCESS & 0x4, 0);
        assert_eq!(CLIENT_ACCESS & 0x000C_0000, 0);
    }

    #[test]
    fn a_same_user_process_cannot_rewrite_the_dacl_or_add_instances() {
        // Live server: nobody gets WRITE_DAC / WRITE_OWNER / GENERIC_ALL, not even the owner.
        let r = rig("nowritedac");
        for extra in [0x0004_0000u32, 0x0008_0000, 0x1000_0000] {
            let e = std::fs::OpenOptions::new()
                .access_mode(CLIENT_ACCESS | extra)
                .open(&r.name);
            assert!(e.is_err(), "access 0x{extra:x} must be refused");
        }
        // Model of an elevated server (administrators-only create ACE) against this process,
        // which plays the plain same-user attacker: it cannot add an instance under the name.
        let n = name("squat");
        let w = wide(&n).unwrap();
        let sec = PipeSecurity::build(true).unwrap();
        let _first = create_instance(&w, true, &sec).unwrap();
        if crate::win::sec::is_elevated() {
            eprintln!("skipped: this test process is elevated and would be allowed");
        } else {
            let e = create_instance(&w, false, &sec).expect_err("extra instance must be refused");
            assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied, "{e}");
        }
        let e = std::fs::OpenOptions::new()
            .access_mode(CLIENT_ACCESS | 0x0004_0000)
            .open(&n);
        assert!(e.is_err(), "WRITE_DAC must be refused");
    }

    #[test]
    fn the_pipe_mode_rejects_remote_clients() {
        // The OS does not report PIPE_REJECT_REMOTE_CLIENTS back (GetNamedPipeInfo returns only
        // the end and type flags) and a loopback SMB open depends on the machine's services, so
        // the flag cannot be read from a live pipe. Instead `create_instance` has a single
        // `CreateNamedPipeW` call site and records the mode it hands over; that is checked here.
        let r = rig("mode");
        drop(client(&r));
        let m = LAST_MODE.load(std::sync::atomic::Ordering::SeqCst);
        assert_ne!(m & PIPE_REJECT_REMOTE_CLIENTS.0, 0, "mode 0x{m:x}");
        assert_eq!(m & 0x4, 0, "message type must be off");
        assert_eq!(m & 0x2, 0, "message read mode must be off");
        assert_eq!(m & 0x1, 0, "no nowait");
        assert_eq!(m, PIPE_MODE.0);
        // A later instance (not the first) goes through the same path.
        LAST_MODE.store(0, std::sync::atomic::Ordering::SeqCst);
        let held: Vec<_> = (0..2).map(|_| client(&r)).collect();
        wait_until("two connections", || r.server.connections() == 2);
        wait_until("mode recorded again", || {
            LAST_MODE.load(std::sync::atomic::Ordering::SeqCst) == PIPE_MODE.0
        });
        drop(held);
    }
}

// ---------------------------------------------------------------------------------------------
// Boundaries and exact counts (mutation hardening)
// ---------------------------------------------------------------------------------------------

#[test]
fn limit_alerts_detail_text_per_code_and_duration_boundaries() {
    let l = limits(PathDetail::None, true);
    let mut a = alert("repeated_read", "x.exe", None, 3);
    a.severity = Severity::Critical;
    let d = &limit_alerts(&[a], l)[0].detail;
    assert_eq!(
        d,
        "Critical severity: the same file has been read repeatedly on Disk 3 for about 12 minutes."
    );
    let a = alert("sustained_io", "x.exe", None, 3);
    let d = &limit_alerts(&[a], l)[0].detail;
    assert_eq!(
        d,
        "Warning severity: sustained disk activity on Disk 3 for about 12 minutes."
    );
    let a = alert("other_code", "x.exe", None, 3);
    let out = &limit_alerts(&[a], l)[0];
    assert_eq!(
        out.detail,
        "Warning severity: unusual disk activity on Disk 3 for about 12 minutes."
    );
    assert_eq!(out.title, "x.exe is active on Disk 3");
    let mut i = alert("sustained_io", "x.exe", None, 1);
    i.severity = Severity::Info;
    assert!(limit_alerts(&[i], l)[0]
        .detail
        .starts_with("Info severity:"));

    // 59 s / 60 s and 3599 s / 3600 s sit on the unit boundaries.
    for (secs, want) in [
        (0u64, "0 seconds"),
        (59, "59 seconds"),
        (60, "1 minutes"),
        (61, "1 minutes"),
        (3599, "59 minutes"),
        (3600, "1 hours"),
        (7200, "2 hours"),
    ] {
        let mut a = alert("sustained_io", "x.exe", None, 0);
        a.first_seen_ms = 5_000;
        a.last_seen_ms = 5_000 + secs * 1000;
        let d = &limit_alerts(&[a], l)[0].detail;
        assert!(d.ends_with(&format!("for about {want}.")), "{secs}: {d}");
    }
    // last before first saturates to zero.
    let mut a = alert("sustained_io", "x.exe", None, 0);
    a.first_seen_ms = 9_000;
    a.last_seen_ms = 1_000;
    assert!(limit_alerts(&[a], l)[0]
        .detail
        .ends_with("about 0 seconds."));
}

#[test]
fn every_severity_string_roundtrips() {
    for s in [Severity::Info, Severity::Warning, Severity::Critical] {
        let mut a = alert("sustained_io", "x.exe", None, 1);
        a.severity = s;
        let v = alerts_to_json(&[a]);
        assert_eq!(alerts_from_json(&v).unwrap()[0].severity, s);
    }
    let mut v = alerts_to_json(&[alert("sustained_io", "x.exe", None, 1)]);
    v[0]["severity"] = json!("info");
    assert_eq!(alerts_from_json(&v).unwrap()[0].severity, Severity::Info);
    v[0]["severity"] = json!("Info");
    assert!(alerts_from_json(&v).is_err());
}

#[test]
fn ok_data_size_boundary_is_exact() {
    use crate::proto::ok_data;
    let overhead = serde_json::to_vec(&json!({"ok": true, "data": ""}))
        .unwrap()
        .len()
        + 1;
    let at = ok_data(json!("x".repeat(MAX_LINE_BYTES - overhead)));
    assert_eq!(at.len(), MAX_LINE_BYTES);
    let v: Value = serde_json::from_slice(&at).unwrap();
    assert_eq!(v["ok"], true);
    let over = ok_data(json!("x".repeat(MAX_LINE_BYTES - overhead + 1)));
    let v: Value = serde_json::from_slice(&over).unwrap();
    assert_eq!(v["ok"], false);
    assert_eq!(v["error"], "response too large");
    let below = ok_data(json!("x".repeat(MAX_LINE_BYTES - overhead - 1)));
    assert_eq!(below.len(), MAX_LINE_BYTES - 1);
}

fn disk_with(history: usize, procs: usize, files: usize) -> DiskReport {
    let mut d = disk(0);
    d.history = (0..history).map(|i| (i as f64, 0.0)).collect();
    d.top_processes = (0..procs)
        .map(|i| prow(u32::try_from(i).unwrap(), "p.exe", 1))
        .collect();
    d.top_files = (0..files)
        .map(|i| frow("C:\\a.bin", u32::try_from(i).unwrap(), "p.exe", 1))
        .collect();
    d
}

fn report_of(disks: Vec<DiskReport>) -> Report {
    Report {
        disks,
        ..Report::default()
    }
}

#[test]
fn clamp_caps_each_cap_is_exact() {
    use crate::proto::clamp_caps;
    // Exactly at every cap: nothing dropped.
    let mut r = report_of(
        (0..MAX_DISKS as u32)
            .map(|_| disk_with(MAX_HISTORY, MAX_ROWS, MAX_ROWS))
            .collect(),
    );
    assert!(!clamp_caps(&mut r));
    assert_eq!(r.disks.len(), MAX_DISKS);
    assert_eq!(r.disks[0].history.len(), MAX_HISTORY);
    assert_eq!(r.disks[0].top_processes.len(), MAX_ROWS);
    assert_eq!(r.disks[0].top_files.len(), MAX_ROWS);

    // Disks: one over, and two over.
    for extra in [1usize, 2] {
        let mut r = report_of((0..(MAX_DISKS + extra) as u32).map(disk).collect());
        assert!(clamp_caps(&mut r));
        assert_eq!(r.disks.len(), MAX_DISKS);
        assert_eq!(r.disks[MAX_DISKS - 1].disk, MAX_DISKS as u32 - 1);
    }
    // History keeps the newest samples.
    for extra in [1usize, 2] {
        let mut r = report_of(vec![disk_with(MAX_HISTORY + extra, 0, 0)]);
        assert!(clamp_caps(&mut r));
        let h = &r.disks[0].history;
        assert_eq!(h.len(), MAX_HISTORY);
        assert_eq!(h[0].0, extra as f64);
        assert_eq!(h[MAX_HISTORY - 1].0, (MAX_HISTORY + extra - 1) as f64);
    }
    // Processes and files, independently.
    for extra in [1usize, 2] {
        let mut r = report_of(vec![disk_with(0, MAX_ROWS + extra, 0)]);
        assert!(clamp_caps(&mut r));
        assert_eq!(r.disks[0].top_processes.len(), MAX_ROWS);
        let mut r = report_of(vec![disk_with(0, 0, MAX_ROWS + extra)]);
        assert!(clamp_caps(&mut r));
        assert_eq!(r.disks[0].top_files.len(), MAX_ROWS);
    }
    // Just below each cap: untouched.
    let mut r = report_of(vec![disk_with(MAX_HISTORY - 1, MAX_ROWS - 1, MAX_ROWS - 1)]);
    assert!(!clamp_caps(&mut r));
}

#[test]
fn shrink_drops_half_in_the_documented_order() {
    use crate::proto::shrink;
    let counts = |r: &Report| -> Vec<(usize, usize, usize)> {
        r.disks
            .iter()
            .map(|d| (d.history.len(), d.top_processes.len(), d.top_files.len()))
            .collect()
    };
    let mut r = report_of(vec![
        disk_with(5, 7, 5),
        disk_with(4, 3, 1),
        disk_with(2, 2, 0),
    ]);
    // Files first (floor of half), everything else untouched.
    assert!(shrink(&mut r));
    assert_eq!(counts(&r), vec![(5, 7, 2), (4, 3, 0), (2, 2, 0)]);
    assert!(shrink(&mut r));
    assert_eq!(counts(&r), vec![(5, 7, 1), (4, 3, 0), (2, 2, 0)]);
    assert!(shrink(&mut r));
    assert_eq!(counts(&r), vec![(5, 7, 0), (4, 3, 0), (2, 2, 0)]);
    // Then processes.
    assert!(shrink(&mut r));
    assert_eq!(counts(&r), vec![(5, 3, 0), (4, 1, 0), (2, 1, 0)]);
    assert!(shrink(&mut r));
    assert_eq!(counts(&r), vec![(5, 1, 0), (4, 0, 0), (2, 0, 0)]);
    assert!(shrink(&mut r));
    assert_eq!(counts(&r), vec![(5, 0, 0), (4, 0, 0), (2, 0, 0)]);
    // Then history: the newest half survives.
    assert!(shrink(&mut r));
    assert_eq!(counts(&r), vec![(2, 0, 0), (2, 0, 0), (1, 0, 0)]);
    assert_eq!(r.disks[0].history[0].0, 3.0);
    assert!(shrink(&mut r));
    assert_eq!(counts(&r), vec![(1, 0, 0), (1, 0, 0), (0, 0, 0)]);
    assert!(shrink(&mut r));
    assert_eq!(counts(&r), vec![(0, 0, 0), (0, 0, 0), (0, 0, 0)]);
    // Then disks.
    assert!(shrink(&mut r));
    assert_eq!(r.disks.len(), 1);
    assert!(shrink(&mut r));
    assert!(r.disks.is_empty());
    assert!(!shrink(&mut r));
}

#[test]
fn shrink_single_category_cases() {
    use crate::proto::shrink;
    let mut r = report_of(vec![disk_with(5, 0, 0)]);
    assert!(shrink(&mut r));
    assert_eq!(r.disks[0].history.len(), 2);
    assert_eq!(r.disks[0].history[0].0, 3.0);
    let mut r = report_of(vec![
        disk_with(0, 0, 0),
        disk_with(0, 0, 0),
        disk_with(0, 0, 0),
    ]);
    assert!(shrink(&mut r));
    assert_eq!(r.disks.len(), 1);
    let mut r = report_of(vec![disk_with(9, 5, 0)]);
    assert!(shrink(&mut r));
    assert_eq!(r.disks[0].top_processes.len(), 2);
    assert_eq!(r.disks[0].history.len(), 9);
}

#[test]
fn alerts_response_truncates_and_halves_exactly() {
    use crate::proto::alerts_response;
    let count = |out: &[u8]| -> usize {
        let v: Value = serde_json::from_slice(out).unwrap();
        v["data"].as_array().unwrap().len()
    };
    let many: Vec<Alert> = (0..MAX_ALERTS as u32 + 7)
        .map(|i| alert("sustained_io", "a.exe", None, i))
        .collect();
    assert_eq!(count(&alerts_response(many.clone())), MAX_ALERTS);
    assert_eq!(
        count(&alerts_response(many[..MAX_ALERTS].to_vec())),
        MAX_ALERTS
    );
    assert_eq!(count(&alerts_response(many[..3].to_vec())), 3);
    // Too big for one line: halved until it fits (100 -> 50 -> 25).
    let big: Vec<Alert> = (0..100u32)
        .map(|i| {
            let mut a = alert("sustained_io", "a.exe", None, i);
            a.title = "t".repeat(100_000);
            a
        })
        .collect();
    let out = alerts_response(big);
    assert!(out.len() <= MAX_LINE_BYTES);
    assert_eq!(count(&out), 25);
    // A single alert that can never fit is dropped, leaving an empty (valid) list.
    let mut one = alert("sustained_io", "a.exe", None, 0);
    one.title = "t".repeat(MAX_LINE_BYTES);
    let v: Value = serde_json::from_slice(&alerts_response(vec![one])).unwrap();
    assert_eq!(v["ok"], true);
    assert_eq!(v["data"], json!([]));
}

#[test]
fn cache_flag_roundtrips_and_is_absent_when_unknown() {
    use diskwatch_core::cache::{CacheClass, CacheEvidence};
    let mut list = sample_alerts();
    // Unknown: not even a key, so an older reader sees the same JSON as before.
    let v = alerts_to_json(&list);
    assert!(v[0].get("cache").is_none());
    list[0].cache_served = Some(CacheEvidence {
        class: CacheClass::DiskBacked,
        file_read_bytes: u64::MAX,
        disk_read_bytes: 5,
    });
    list[1].cache_served = Some(CacheEvidence {
        class: CacheClass::MostlyCache,
        file_read_bytes: 9,
        disk_read_bytes: 0,
    });
    let v = alerts_to_json(&list);
    assert_eq!(v[0]["cache"]["state"], "disk_backed");
    assert_eq!(alerts_from_json(&v).unwrap(), list);
    // The ceiling keeps the numbers (they name nothing).
    let limited = limit_alerts(&list, limits(PathDetail::None, false));
    assert_eq!(limited[0].cache_served, list[0].cache_served);
    // An older server never sent the key; a bad value is refused.
    let mut old = alerts_to_json(&sample_alerts());
    old[0].as_object_mut().unwrap().remove("cache");
    assert!(alerts_from_json(&old).is_ok());
    let mut bad = alerts_to_json(&list);
    bad[0]["cache"]["state"] = json!("maybe");
    assert!(alerts_from_json(&bad).is_err());
}

// ---- D56: structured alert params ---------------------------------------------------------

fn sustained_params() -> AlertParams {
    AlertParams::SustainedIo {
        avg_bps: 5_242_880.0,
        read_bps: 1_048_576.0,
        write_bps: 4_194_304.0,
        active_fraction: 0.75,
        window_secs: 720.0,
        hosted_services: Some("secretsvc, Dhcp".to_string()),
        suggestion: Some(SuggestionKind::CheckProcess {
            image: SECRET_PROC.to_string(),
        }),
    }
}

fn repeated_params() -> AlertParams {
    AlertParams::RepeatedRead {
        read_bytes: 60_000,
        window_secs: 60.0,
        file_size: Some(1000),
        ratio: Some(60.0),
        modified_between_reads: false,
        process_count: None,
        suggestion: Some(SuggestionKind::ProgramFileOther {
            file_name: "secretfile.exe".to_string(),
            reader: SECRET_PROC.to_string(),
        }),
    }
}

fn alerts_with_params() -> Vec<Alert> {
    let mut a = sample_alerts();
    a[0].params = Some(sustained_params());
    a[1].params = Some(repeated_params());
    a
}

#[test]
fn alert_params_round_trip_every_suggestion_kind() {
    let kinds = [
        SuggestionKind::RestartService {
            name: "camsvc".into(),
        },
        SuggestionKind::ProgramFileOther {
            file_name: "x.exe".into(),
            reader: "y.exe".into(),
        },
        SuggestionKind::KeepsReadingSameFile {
            image: "a.exe".into(),
        },
        SuggestionKind::CheckProcess {
            image: "a.exe".into(),
        },
    ];
    for k in kinds {
        let mut a = sample_alerts();
        a.truncate(1);
        a[0].params = Some(AlertParams::RepeatedRead {
            read_bytes: u64::MAX,
            window_secs: 1.5,
            file_size: None,
            ratio: None,
            modified_between_reads: false,
            process_count: None,
            suggestion: Some(k),
        });
        let text = alerts_to_json(&a).to_string();
        let back = alerts_from_json(&serde_json::from_str(&text).unwrap()).unwrap();
        assert_eq!(back, a);
    }
    let a = alerts_with_params();
    let back = alerts_from_json(&alerts_to_json(&a)).unwrap();
    assert_eq!(back, a);
}

#[test]
fn alert_without_params_omits_the_field_and_old_peers_parse() {
    let v = alerts_to_json(&sample_alerts());
    assert!(v[0].get("params").is_none());
    // Absent and null both mean "unknown".
    assert!(alerts_from_json(&v).unwrap()[0].params.is_none());
    let mut with_null = v.clone();
    with_null[0]["params"] = Value::Null;
    assert!(alerts_from_json(&with_null).unwrap()[0].params.is_none());
    // A reader that predates params still finds every old field.
    let new = alerts_to_json(&alerts_with_params());
    assert!(new[0]["params"].is_object());
    assert_eq!(new[0]["key"], v[0]["key"]);
}

#[test]
fn bad_alert_params_are_refused() {
    let base = alerts_to_json(&alerts_with_params());
    type Edit = (&'static str, fn(&mut Value));
    let edits: Vec<Edit> = vec![
        ("not an object", |v| v[0]["params"] = json!(5)),
        ("unknown kind", |v| v[0]["params"]["kind"] = json!("x")),
        ("negative rate", |v| v[0]["params"]["avg_bps"] = json!(-1.0)),
        ("fraction over one", |v| {
            v[0]["params"]["active_fraction"] = json!(1.5)
        }),
        ("string window", |v| {
            v[0]["params"]["window_secs"] = json!("60")
        }),
        ("missing field", |v| {
            v[0]["params"].as_object_mut().unwrap().remove("read_bps");
        }),
        ("unknown suggestion", |v| {
            v[0]["params"]["suggestion"]["kind"] = json!("rm_rf")
        }),
        ("suggestion name not a string", |v| {
            v[0]["params"]["suggestion"]["image"] = json!(3)
        }),
        ("negative ratio", |v| v[1]["params"]["ratio"] = json!(-2.0)),
        ("float byte count", |v| {
            v[1]["params"]["read_bytes"] = json!(1.5)
        }),
    ];
    for (name, edit) in edits {
        let mut v = base.clone();
        edit(&mut v);
        assert!(alerts_from_json(&v).is_err(), "{name}");
    }
}

#[test]
fn non_finite_alert_params_do_not_break_the_wire() {
    let mut a = alerts_with_params();
    if let Some(AlertParams::SustainedIo { avg_bps, .. }) = a[0].params.as_mut() {
        *avg_bps = f64::NAN;
    }
    if let Some(AlertParams::RepeatedRead { ratio, .. }) = a[1].params.as_mut() {
        *ratio = Some(f64::INFINITY);
    }
    let back = alerts_from_json(&alerts_to_json(&a)).unwrap();
    assert!(matches!(
        back[0].params,
        Some(AlertParams::SustainedIo { avg_bps, .. }) if avg_bps == 0.0
    ));
}

#[test]
fn limit_alerts_params_follow_the_same_hiding_as_the_texts() {
    use diskwatch_core::report::PathDetail;
    let list = alerts_with_params();
    // Full paths and names: nothing is hidden, params pass untouched.
    let open = limit_alerts(
        &list,
        BridgeLimits {
            paths: PathDetail::Full,
            process_names: true,
        },
    );
    assert_eq!(open, list);
    for (paths, names) in [
        (PathDetail::Full, false),
        (PathDetail::Extension, true),
        (PathDetail::Extension, false),
        (PathDetail::None, true),
        (PathDetail::None, false),
    ] {
        let out = limit_alerts(
            &list,
            BridgeLimits {
                paths,
                process_names: names,
            },
        );
        for (o, original) in out.iter().zip(&list) {
            let want = original.params.as_ref().map(AlertParams::numbers_only);
            assert_eq!(o.params, want, "{paths:?} names={names}");
            // Where the advice text is dropped, the advice kind is dropped too.
            assert!(o.suggestion.is_none());
            assert!(o
                .params
                .as_ref()
                .and_then(AlertParams::suggestion)
                .is_none());
        }
        // The alert's own `label` keeps today's behaviour; only the params are judged here.
        let wire: String = out
            .iter()
            .filter_map(|a| a.params.as_ref())
            .map(|p| crate::wire::params_to_json(p).to_string())
            .collect();
        for secret in ["secretfile.exe", "secretsvc"] {
            assert!(
                !wire.contains(secret),
                "{secret} leaked at {paths:?}/{names}"
            );
        }
        // The numbers survive, the file size does not.
        assert!(wire.contains("60000"));
        assert!(!wire.contains("\"file_size\":1000"));
    }
}

// ---- D97: the notes of a repeated read ------------------------------------------------------

#[test]
fn repeated_read_notes_round_trip_and_an_older_peer_has_none() {
    let mut a = alerts_with_params();
    if let Some(AlertParams::RepeatedRead {
        modified_between_reads,
        process_count,
        ..
    }) = a[1].params.as_mut()
    {
        *modified_between_reads = true;
        *process_count = Some(37);
    }
    let v = alerts_to_json(&a);
    assert_eq!(v[1]["params"]["modified_between_reads"], true);
    assert_eq!(v[1]["params"]["process_count"], 37);
    assert_eq!(alerts_from_json(&v).unwrap(), a);
    // A server that predates the fields: absent (or null) means "nothing to say".
    for edit in [false, true] {
        let mut old = v.clone();
        let p = old[1]["params"].as_object_mut().unwrap();
        for name in ["modified_between_reads", "process_count"] {
            if edit {
                p.insert(name.into(), Value::Null);
            } else {
                p.remove(name);
            }
        }
        let back = alerts_from_json(&old).unwrap();
        assert!(matches!(
            back[1].params,
            Some(AlertParams::RepeatedRead {
                modified_between_reads: false,
                process_count: None,
                ..
            })
        ));
    }
    // A field of the wrong type is refused like any other.
    for (name, bad) in [
        ("modified_between_reads", json!("yes")),
        ("process_count", json!(-1)),
        ("process_count", json!(u64::MAX)),
    ] {
        let mut broken = v.clone();
        broken[1]["params"][name] = bad;
        assert!(alerts_from_json(&broken).is_err(), "{name}");
    }
    // Anything hidden drops both: they are facts about a file and the processes reading it.
    let out = limit_alerts(&a, BridgeLimits::default());
    assert!(matches!(
        out[1].params,
        Some(AlertParams::RepeatedRead {
            modified_between_reads: false,
            process_count: None,
            ..
        })
    ));
}

// ---- D63: structured finding params -------------------------------------------------------

fn finding_with(params: FindingParams, disk: Option<u32>) -> Finding {
    Finding {
        severity: Severity::Warning,
        disk,
        code: params.code(),
        title: params.title("Disk 0 (C:)"),
        detail: params.detail(),
        params: Some(params),
    }
}

fn every_finding_params() -> Vec<FindingParams> {
    vec![
        FindingParams::HighActiveTime {
            percent: 99.5,
            warn_percent: 90.0,
            crit_percent: 98.0,
        },
        FindingParams::HighQueue {
            queue: 20.0,
            warn: 4.0,
            crit: 16.0,
        },
        FindingParams::HighLatency {
            ms: 300.0,
            warn_ms: 50.0,
            crit_ms: 200.0,
        },
        FindingParams::LowFreeSpace {
            free_bytes: 30,
            total_bytes: 1000,
            percent: 3,
            warn_percent: 10,
            crit_percent: 5,
        },
        FindingParams::ThroughputSpike {
            what: SpikeKind::Write,
            recent_bps: 5.0e7,
            median_bps: 1.0e6,
            recent_secs: 5,
            earlier_secs: 20,
            factor: 4.0,
        },
        FindingParams::DominantProcess {
            process: Some("chrome.exe".into()),
            pid: 10,
            share_percent: 90,
            disk_bps: 2.0e6,
            window_secs: 60,
        },
        FindingParams::SlowResponse {
            kind: SlowKind::File,
            name: Some(r"C:\*.mkv".into()),
            pid: 4,
            avg_ms: 250.5,
            ops: 9,
            threshold_ms: 100.0,
        },
        FindingParams::DataQuality {
            lost: 7,
            unnamed: 3,
            unmapped: 2,
        },
        FindingParams::EtwUnavailable,
    ]
}

fn finding_list() -> Vec<Finding> {
    every_finding_params()
        .into_iter()
        .enumerate()
        .map(|(i, p)| finding_with(p, if i % 2 == 0 { Some(0) } else { None }))
        .collect()
}

#[test]
fn finding_params_round_trip_for_every_code() {
    let list = finding_list();
    assert_eq!(findings_from_json(&findings_to_json(&list)).unwrap(), list);
    // Hidden names round trip as null.
    let hidden = vec![
        finding_with(
            FindingParams::DominantProcess {
                process: None,
                pid: 0,
                share_percent: 90,
                disk_bps: 2.0e6,
                window_secs: 60,
            },
            Some(1),
        ),
        finding_with(
            FindingParams::SlowResponse {
                kind: SlowKind::Process,
                name: None,
                pid: 0,
                avg_ms: 120.0,
                ops: 5,
                threshold_ms: 100.0,
            },
            Some(1),
        ),
    ];
    assert_eq!(
        findings_from_json(&findings_to_json(&hidden)).unwrap(),
        hidden
    );
}

#[test]
fn finding_without_params_omits_the_field_and_old_peers_parse() {
    let mut list = finding_list();
    list[0].params = None;
    let v = findings_to_json(&list);
    assert!(v[0].get("params").is_none());
    assert!(findings_from_json(&v).unwrap()[0].params.is_none());
    let mut with_null = v.clone();
    with_null[0]["params"] = Value::Null;
    assert!(findings_from_json(&with_null).unwrap()[0].params.is_none());
    // The old fields are the same ones as before, an old reader ignores `params`.
    let new = findings_to_json(&finding_list());
    assert!(new[1]["params"].is_object());
    for k in ["severity", "disk", "code", "title", "detail"] {
        assert!(new[1].get(k).is_some(), "{k}");
    }
}

#[test]
fn bad_finding_params_are_refused() {
    let base = findings_to_json(&finding_list());
    type Edit = (&'static str, fn(&mut Value));
    let edits: Vec<Edit> = vec![
        ("not an object", |v| v[0]["params"] = json!(5)),
        ("unknown kind", |v| v[0]["params"]["kind"] = json!("x")),
        ("kind differs from code", |v| {
            v[0]["params"]["kind"] = json!("high_queue")
        }),
        ("unknown code", |v| v[0]["code"] = json!("nope")),
        ("negative percent", |v| {
            v[0]["params"]["percent"] = json!(-1.0)
        }),
        ("string number", |v| v[1]["params"]["queue"] = json!("20")),
        ("percent over 100", |v| {
            v[3]["params"]["percent"] = json!(101)
        }),
        ("float byte count", |v| {
            v[3]["params"]["free_bytes"] = json!(1.5)
        }),
        ("unknown spike kind", |v| {
            v[4]["params"]["what"] = json!("erase")
        }),
        ("name not a string", |v| {
            v[5]["params"]["process"] = json!(3)
        }),
        ("pid out of range", |v| {
            v[5]["params"]["pid"] = json!(u64::MAX)
        }),
        ("unknown slow kind", |v| v[6]["params"]["what"] = json!("x")),
        ("missing field", |v| {
            v[7]["params"].as_object_mut().unwrap().remove("lost");
        }),
        ("bad severity", |v| v[0]["severity"] = json!("fatal")),
        ("disk out of range", |v| v[0]["disk"] = json!(u64::MAX)),
    ];
    for (name, edit) in edits {
        let mut v = base.clone();
        edit(&mut v);
        assert!(findings_from_json(&v).is_err(), "{name}");
    }
    assert!(findings_from_json(&json!({})).is_err());
    let many = Value::Array(vec![base[0].clone(); MAX_FINDINGS + 1]);
    assert!(findings_from_json(&many).is_err());
}

#[test]
fn non_finite_finding_params_become_null_and_read_back_as_zero() {
    let mut list = finding_list();
    list[1].params = Some(FindingParams::HighQueue {
        queue: f64::NAN,
        warn: 4.0,
        crit: f64::INFINITY,
    });
    let v = findings_to_json(&list);
    assert!(v[1]["params"]["queue"].is_null() && v[1]["params"]["crit"].is_null());
    let back = findings_from_json(&v).unwrap();
    assert!(matches!(
        back[1].params,
        Some(FindingParams::HighQueue { queue, warn, crit })
            if queue == 0.0 && warn == 4.0 && crit == 0.0
    ));
}

#[test]
fn analysed_findings_survive_the_wire_at_every_privacy_level() {
    use diskwatch_core::report::{analyze_redacted, PathDetail, Redaction};
    let d = DiskReport {
        reconcile: None,
        volumes: Vec::new(),
        disk: 0,
        label: "C:".into(),
        read_bps: 0.0,
        write_bps: 0.0,
        queue: 20.0,
        latency_ms: 0.0,
        active_percent: Some(99.0),
        free_bytes: Some(10),
        total_bytes: Some(1000),
        history: vec![(1.0e6, 0.0); 25],
        top_processes: vec![ProcessRow {
            pid: 4242,
            process: "secretproc.exe".into(),
            counters: Counters {
                read_bytes: 100 << 20,
                latency_ops: 5,
                latency_us_sum: 5_000_000,
                ..Counters::default()
            },
        }],
        top_files: vec![],
    };
    let report = Report {
        window_secs: 10,
        disks: vec![d],
        lost_events: 1,
        ..Report::default()
    };
    for paths in [PathDetail::None, PathDetail::Extension, PathDetail::Full] {
        for names in [true, false] {
            let f = analyze_redacted(
                &report,
                Redaction {
                    paths,
                    process_names: names,
                },
            );
            assert!(f.len() >= 5);
            let v = findings_to_json(&f);
            assert_eq!(findings_from_json(&v).unwrap(), f);
            let wire = v.to_string();
            assert_eq!(wire.contains("4242"), names, "{wire}");
            // The title and detail text of a redacted report never carry a hidden name.
            assert_eq!(wire.contains("secretproc.exe"), names, "{wire}");
        }
    }
}

// ------------------------------------------------------------------ per-volume data

use diskwatch_core::report::VolumeReport;

fn vrep(letter: &str) -> VolumeReport {
    VolumeReport {
        volume: letter.into(),
        read_bps: 10.5,
        write_bps: 20.5,
        queue: Some(0.5),
        latency_ms: None,
        free_bytes: Some(7),
        total_bytes: Some(70),
        top_processes: vec![prow(10, SECRET_PROC, 900)],
        top_files: vec![frow(SECRET_PATH, 10, SECRET_PROC, 800)],
        note: Default::default(),
    }
}

fn volume_report() -> Report {
    let mut d = disk(0);
    d.top_processes = vec![prow(10, SECRET_PROC, 900)];
    d.top_files = vec![frow(SECRET_PATH, 10, SECRET_PROC, 800)];
    d.volumes = vec![vrep("C:"), vrep("D:")];
    Report {
        window_secs: 5,
        disks: vec![d],
        etw_available: true,
        ..Report::default()
    }
}

#[test]
fn volumes_roundtrip_exactly() {
    let r = volume_report();
    assert_eq!(roundtrip(&r), r);
    let v = report_to_json(&r);
    assert_eq!(v["disks"][0]["volumes"][0]["volume"], "C:");
    assert!(v["disks"][0]["volumes"][0]["latency_ms"].is_null());
    assert_eq!(v["disks"][0]["volumes"][1]["free_bytes"], 7);
}

#[test]
fn the_volume_kind_and_span_roundtrip_and_an_older_peer_gets_the_default() {
    use diskwatch_core::{VolumeKind, VolumeNote};
    let mut r = volume_report();
    r.disks[0].volumes[0].note = VolumeNote {
        kind: VolumeKind::Removable,
        spans: 1,
    };
    r.disks[0].volumes[1].note = VolumeNote {
        kind: VolumeKind::Local,
        spans: 4,
    };
    assert_eq!(roundtrip(&r), r);
    let v = report_to_json(&r);
    assert_eq!(v["disks"][0]["volumes"][0]["note"]["kind"], "removable");
    assert_eq!(v["disks"][0]["volumes"][1]["note"]["spans"], 4);
    // a peer from before D70 sends no `note` (or null): the default, not an error
    let mut old = report_to_json(&r);
    for i in 0..2 {
        old["disks"][0]["volumes"][i]
            .as_object_mut()
            .unwrap()
            .remove("note");
    }
    let parsed = report_from_json(&old).unwrap();
    assert!(parsed.disks[0]
        .volumes
        .iter()
        .all(|v| v.note == VolumeNote::default()));
    old["disks"][0]["volumes"][0]["note"] = Value::Null;
    assert_eq!(
        report_from_json(&old).unwrap().disks[0].volumes[0].note,
        VolumeNote::default()
    );
}

#[test]
fn a_hostile_volume_note_is_an_error_naming_the_field() {
    let base = report_to_json(&volume_report());
    let bad = |edit: &dyn Fn(&mut Value), what: &str| {
        let mut v = base.clone();
        edit(&mut v);
        let e = report_from_json(&v).unwrap_err();
        assert!(e.contains(what), "{what}: {e}");
    };
    // not one of the five words (a path or free text would be a leak)
    for kind in ["", "Local", r"C:\Users", "net", "virtual "] {
        bad(
            &|v| v["disks"][0]["volumes"][0]["note"]["kind"] = Value::from(kind),
            "kind",
        );
    }
    bad(
        &|v| v["disks"][0]["volumes"][0]["note"]["kind"] = Value::from(3),
        "kind",
    );
    bad(
        &|v| v["disks"][0]["volumes"][0]["note"] = Value::from("local"),
        "note",
    );
    bad(
        &|v| v["disks"][0]["volumes"][0]["note"]["spans"] = Value::from(u64::from(u32::MAX) + 1),
        "spans",
    );
    bad(
        &|v| v["disks"][0]["volumes"][0]["note"]["spans"] = Value::from(-1),
        "spans",
    );
    bad(
        &|v| {
            v["disks"][0]["volumes"][0]["note"]
                .as_object_mut()
                .unwrap()
                .remove("spans");
        },
        "spans",
    );
    // the largest span that fits is fine
    let mut ok = base.clone();
    ok["disks"][0]["volumes"][0]["note"]["spans"] = Value::from(u32::MAX);
    assert_eq!(
        report_from_json(&ok).unwrap().disks[0].volumes[0]
            .note
            .spans,
        u32::MAX
    );
}

#[test]
fn a_peer_without_volumes_still_parses() {
    // An older server sends no `volumes` field at all (or null): that means no volumes.
    let mut v = report_to_json(&sample_report());
    for d in v["disks"].as_array_mut().unwrap() {
        d.as_object_mut().unwrap().remove("volumes");
    }
    let r = report_from_json(&v).unwrap();
    assert!(r.disks.iter().all(|d| d.volumes.is_empty()));
    v["disks"][0]["volumes"] = Value::Null;
    assert!(report_from_json(&v).unwrap().disks[0].volumes.is_empty());
}

#[test]
fn hostile_volume_data_is_an_error_naming_the_field() {
    let base = report_to_json(&volume_report());
    let bad = |edit: &dyn Fn(&mut Value), what: &str| {
        let mut v = base.clone();
        edit(&mut v);
        let e = report_from_json(&v).unwrap_err();
        assert!(e.contains(what), "{what}: {e}");
    };
    // a path or anything but a canonical drive letter is refused: letters only
    for name in [
        r"C:\Users",
        "c:",
        "C",
        "CD:",
        "",
        "\\\\srv\\share",
        "1:",
        "C: ",
        "é:",
    ] {
        bad(
            &|v| v["disks"][0]["volumes"][0]["volume"] = Value::from(name),
            "volume",
        );
    }
    bad(
        &|v| v["disks"][0]["volumes"][0]["volume"] = Value::from(5),
        "volume",
    );
    bad(&|v| v["disks"][0]["volumes"] = Value::from("x"), "volumes");
    bad(
        &|v| {
            v["disks"][0]["volumes"][0]
                .as_object_mut()
                .unwrap()
                .remove("read_bps");
        },
        "read_bps",
    );
    bad(
        &|v| v["disks"][0]["volumes"][0]["free_bytes"] = Value::from(-1),
        "free_bytes",
    );
    bad(
        &|v| v["disks"][0]["volumes"][0]["top_files"] = Value::from(1),
        "top_files",
    );
    // too many volumes
    bad(
        &|v| {
            let one = v["disks"][0]["volumes"][0].clone();
            v["disks"][0]["volumes"] = Value::Array(vec![one; MAX_VOLUMES + 1]);
        },
        "volumes",
    );
    // too many rows inside a volume
    bad(
        &|v| {
            let row = v["disks"][0]["volumes"][0]["top_files"][0].clone();
            v["disks"][0]["volumes"][0]["top_files"] = Value::Array(vec![row; MAX_ROWS + 1]);
        },
        "top_files",
    );
}

#[test]
fn a_drive_letter_twice_on_one_disk_is_refused_but_once_per_disk_is_fine() {
    let mut v = report_to_json(&volume_report());
    let first = v["disks"][0]["volumes"][0].clone();
    v["disks"][0]["volumes"][1] = first;
    let e = report_from_json(&v).unwrap_err();
    assert!(e.contains("volumes") && e.contains("C: twice"), "{e}");
    // the same letter under two different disks is a different matter: the reader accepts it
    // (the consumers show it under the first disk only)
    let mut r = volume_report();
    let mut d1 = disk(1);
    d1.volumes = vec![vrep("C:")];
    r.disks.push(d1);
    assert_eq!(roundtrip(&r), r);
}

#[test]
fn the_ceiling_redacts_volume_rows_like_disk_rows() {
    let p = Fake::new(volume_report(), vec![]);
    let l = shared(limits(PathDetail::None, false));
    let greedy = r#"{"op":"report","paths":"full","process_names":true}"#;
    let v = ask(greedy, &p, &l);
    assert_absent(
        &v.to_string(),
        &[SECRET_PATH, "Movie", "alice", SECRET_PROC],
    );
    let r = report_from_json(&v["data"]).unwrap();
    assert!(r.disks[0].volumes.iter().all(|x| x.top_files.is_empty()));
    assert_eq!(
        &*r.disks[0].volumes[0].top_processes[0].process,
        "process-1"
    );
    assert_eq!(r.disks[0].volumes.len(), 2);
    // Extension level: the volume rows are reduced to drive and extension too.
    *l.lock().unwrap() = limits(PathDetail::Extension, true);
    let v = ask(greedy, &p, &l);
    assert_absent(&v.to_string(), &[SECRET_PATH, "Movie", "alice"]);
    let r = report_from_json(&v["data"]).unwrap();
    assert_eq!(&*r.disks[0].volumes[1].top_files[0].path, r"C:\*.mkv");
    // Everything allowed: unchanged.
    *l.lock().unwrap() = limits(PathDetail::Full, true);
    let r = report_from_json(&ask(greedy, &p, &l)["data"]).unwrap();
    assert_eq!(r, volume_report());
}

#[test]
fn respond_clamps_volume_counts_and_rows_and_says_so() {
    let mut r = volume_report();
    r.disks[0].volumes = (0..MAX_VOLUMES + 4)
        .map(|i| {
            vrep(&format!(
                "{}:",
                char::from(b'A' + u8::try_from(i % 26).unwrap())
            ))
        })
        .collect();
    r.disks[0].volumes[0].top_files = vec![frow("C:\\a.bin", 1, "a.exe", 1); MAX_ROWS + 10];
    r.disks[0].volumes[0].top_processes = vec![prow(1, "a.exe", 1); MAX_ROWS + 10];
    let p = Fake::new(r, vec![]);
    let l = shared(limits(PathDetail::Full, true));
    let v: Value = serde_json::from_slice(&respond(br#"{"op":"report"}"#, &*p, &l)).unwrap();
    assert_eq!(v["data"]["truncated"], true);
    let back = report_from_json(&v["data"]).expect("the client accepts what the server sends");
    assert_eq!(back.disks[0].volumes.len(), MAX_VOLUMES);
    assert_eq!(back.disks[0].volumes[0].top_files.len(), MAX_ROWS);
    assert_eq!(back.disks[0].volumes[0].top_processes.len(), MAX_ROWS);
}

#[test]
fn a_huge_report_sheds_volume_tables_before_the_disk_tables() {
    let mut r = huge_report();
    let path = format!("C:\\{}\\file.bin", "d".repeat(200));
    for d in &mut r.disks {
        let mut v = vrep("C:");
        v.top_files = (0..MAX_ROWS)
            .map(|i| frow(&path, u32::try_from(i).unwrap(), "proc.exe", 10))
            .collect();
        d.volumes = vec![v];
    }
    let p = Fake::new(r, vec![]);
    let l = shared(limits(PathDetail::Full, true));
    let out = respond(br#"{"op":"report"}"#, &*p, &l);
    assert!(out.len() <= MAX_LINE_BYTES, "{} bytes", out.len());
    let v: Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(v["data"]["truncated"], true);
    let back = report_from_json(&v["data"]).unwrap();
    let vol_rows: usize = back
        .disks
        .iter()
        .map(|d| d.volumes[0].top_files.len())
        .sum();
    let disk_rows: usize = back.disks.iter().map(|d| d.top_files.len()).sum();
    assert!(vol_rows < MAX_DISKS * MAX_ROWS);
    // the disk tables are shed only after the volume tables are gone
    assert!(
        disk_rows == MAX_DISKS * MAX_ROWS || vol_rows == 0,
        "{vol_rows} {disk_rows}"
    );
}

#[test]
fn volume_caps_are_exact_boundaries() {
    use crate::proto::clamp_caps;
    let mk = |volumes: usize, rows: usize| {
        let mut v = vrep("C:");
        v.top_files = vec![frow(r"C:\a", 1, "a.exe", 1); rows];
        v.top_processes = vec![prow(1, "a.exe", 1); rows];
        let mut d = disk(0);
        d.volumes = vec![v; volumes];
        Report {
            disks: vec![d],
            ..Report::default()
        }
    };
    // exactly at the caps: nothing is cut, nothing is flagged
    let mut at = mk(MAX_VOLUMES, MAX_ROWS);
    assert!(!clamp_caps(&mut at));
    assert_eq!(at.disks[0].volumes.len(), MAX_VOLUMES);
    assert_eq!(at.disks[0].volumes[0].top_files.len(), MAX_ROWS);
    // one over each cap is cut and flagged, separately
    let mut volumes = mk(MAX_VOLUMES + 1, 1);
    assert!(clamp_caps(&mut volumes));
    assert_eq!(volumes.disks[0].volumes.len(), MAX_VOLUMES);
    let mut files = mk(1, MAX_ROWS + 1);
    files.disks[0].volumes[0].top_processes.truncate(MAX_ROWS);
    assert!(clamp_caps(&mut files));
    assert_eq!(files.disks[0].volumes[0].top_files.len(), MAX_ROWS);
    let mut procs = mk(1, MAX_ROWS + 1);
    procs.disks[0].volumes[0].top_files.truncate(MAX_ROWS);
    assert!(clamp_caps(&mut procs));
    assert_eq!(procs.disks[0].volumes[0].top_processes.len(), MAX_ROWS);
}

#[test]
fn shrink_halves_volume_files_then_volume_processes_before_the_disk_tables() {
    use crate::proto::shrink;
    let mut v = vrep("C:");
    v.top_files = vec![frow(r"C:\a", 1, "a.exe", 1); 5];
    v.top_processes = vec![prow(1, "a.exe", 1); 7];
    let mut d = disk(0);
    d.top_files = vec![frow(r"C:\a", 1, "a.exe", 1); 9];
    d.top_processes = vec![prow(1, "a.exe", 1); 9];
    d.volumes = vec![v];
    let mut r = Report {
        disks: vec![d],
        ..Report::default()
    };
    let vol = |r: &Report| {
        let v = &r.disks[0].volumes[0];
        (v.top_files.len(), v.top_processes.len())
    };
    assert!(shrink(&mut r));
    assert_eq!(vol(&r), (2, 7)); // 5 / 2, processes untouched yet
    assert_eq!(r.disks[0].top_files.len(), 9);
    assert!(shrink(&mut r));
    assert_eq!(vol(&r), (1, 7));
    assert!(shrink(&mut r));
    assert_eq!(vol(&r), (0, 7));
    assert!(shrink(&mut r));
    assert_eq!(vol(&r), (0, 3)); // 7 / 2
    assert_eq!(r.disks[0].top_processes.len(), 9);
    assert!(shrink(&mut r));
    assert!(shrink(&mut r));
    assert_eq!(vol(&r), (0, 0));
    // only now do the disk's own tables go
    assert_eq!(r.disks[0].top_files.len(), 9);
    assert!(shrink(&mut r));
    assert_eq!(r.disks[0].top_files.len(), 4);
}

// ---------------------------------------------------------------------------------------------
// Reconcile (D67)
// ---------------------------------------------------------------------------------------------

fn gap_report(source: diskwatch_core::reconcile::PhysicalSource, no_file: Option<u64>) -> Report {
    use diskwatch_core::reconcile::{DiskGap, Gap};
    let mut d = disk(0);
    d.reconcile = Some(DiskGap {
        window_secs: 30,
        source,
        read: Gap::new(1000, 250),
        write: Gap::new(10, 500),
        no_file_bytes: no_file,
    });
    Report {
        disks: vec![d],
        ..Report::default()
    }
}

#[test]
fn reconcile_round_trips_and_is_absent_when_unknown() {
    use diskwatch_core::reconcile::PhysicalSource;
    for (source, no_file) in [
        (PhysicalSource::Pdh, None),
        (PhysicalSource::DiskIo, Some(77)),
        (PhysicalSource::DiskIo, None),
    ] {
        let r = gap_report(source, no_file);
        assert_eq!(roundtrip(&r), r);
    }
    // an unknown reconcile adds no key at all, so older readers see the same JSON
    let plain = Report {
        disks: vec![disk(0)],
        ..Report::default()
    };
    assert!(report_to_json(&plain)["disks"][0]
        .get("reconcile")
        .is_none());
    assert_eq!(roundtrip(&plain).disks[0].reconcile, None);
    // a peer that predates the field, or sends null, has none
    let mut v = report_to_json(&gap_report(PhysicalSource::Pdh, None));
    v["disks"][0]["reconcile"] = Value::Null;
    assert_eq!(report_from_json(&v).unwrap().disks[0].reconcile, None);
}

#[test]
fn reconcile_sends_raw_numbers_only_and_recomputes_the_gap() {
    use diskwatch_core::reconcile::PhysicalSource;
    let v = report_to_json(&gap_report(PhysicalSource::Pdh, None));
    let g = &v["disks"][0]["reconcile"];
    assert_eq!(g["source"], "pdh");
    assert_eq!(g["window_secs"], 30);
    assert_eq!(
        g["read"],
        json!({"file_bytes": 1000, "physical_bytes": 250})
    );
    assert_eq!(g["write"], json!({"file_bytes": 10, "physical_bytes": 500}));
    assert!(g["no_file_bytes"].is_null());
    // extra (derived) fields from a peer are ignored, never trusted
    let mut v2 = v.clone();
    v2["disks"][0]["reconcile"]["read"]["gap_bytes"] = json!(123456);
    let back = report_from_json(&v2).unwrap();
    let g = back.disks[0].reconcile.unwrap();
    assert_eq!(g.read.gap_bytes, -750);
    assert_eq!(g.write.unattributed_bytes, 490);
}

#[test]
fn reconcile_from_a_hostile_peer_is_an_error_naming_the_field() {
    use diskwatch_core::reconcile::PhysicalSource;
    let base = report_to_json(&gap_report(PhysicalSource::DiskIo, Some(5)));
    let cases: Vec<Case> = vec![
        ("source", Box::new(|v| v["source"] = json!("magic"))),
        ("source", Box::new(|v| v["source"] = json!(1))),
        ("window_secs", Box::new(|v| v["window_secs"] = json!(-1))),
        ("window_secs", Box::new(|v| v["window_secs"] = json!(1.5))),
        (
            "window_secs",
            Box::new(|v| {
                v.as_object_mut().unwrap().remove("window_secs");
            }),
        ),
        ("read", Box::new(|v| v["read"] = json!(5))),
        (
            "read",
            Box::new(|v| {
                v.as_object_mut().unwrap().remove("read");
            }),
        ),
        (
            "file_bytes",
            Box::new(|v| v["read"]["file_bytes"] = json!("1")),
        ),
        (
            "physical_bytes",
            Box::new(|v| v["write"]["physical_bytes"] = json!(-4)),
        ),
        (
            "physical_bytes",
            Box::new(|v| {
                v["write"].as_object_mut().unwrap().remove("physical_bytes");
            }),
        ),
        (
            "no_file_bytes",
            Box::new(|v| v["no_file_bytes"] = json!("x")),
        ),
        (
            "no_file_bytes",
            Box::new(|v| v["no_file_bytes"] = json!(-1)),
        ),
        (
            "no_file_bytes",
            Box::new(|v| {
                v.as_object_mut().unwrap().remove("no_file_bytes");
            }),
        ),
        ("reconcile", Box::new(|_| {})),
    ];
    for (name, mutate) in cases {
        let mut v = base.clone();
        if name == "reconcile" {
            v["disks"][0]["reconcile"] = json!([1, 2]);
        } else {
            mutate(&mut v["disks"][0]["reconcile"]);
        }
        let e = report_from_json(&v).unwrap_err();
        assert!(e.contains(name), "{name}: {e}");
    }
    // a PDH number cannot claim a measured no-file figure
    let mut v = report_to_json(&gap_report(PhysicalSource::Pdh, None));
    v["disks"][0]["reconcile"]["no_file_bytes"] = json!(9);
    let e = report_from_json(&v).unwrap_err();
    assert!(e.contains("no_file_bytes"), "{e}");
}

#[test]
fn alert_param_boundaries_are_accepted() {
    // Active all of the time, and a read ratio of nothing.
    let mut full = sustained_params();
    match &mut full {
        AlertParams::SustainedIo {
            active_fraction, ..
        } => *active_fraction = 1.0,
        other => panic!("{other:?}"),
    }
    let mut none = repeated_params();
    match &mut none {
        AlertParams::RepeatedRead { ratio, .. } => *ratio = Some(0.0),
        other => panic!("{other:?}"),
    }
    for params in [full, none] {
        let mut a = alert("sustained_io", "a.exe", None, 0);
        a.params = Some(params);
        let back = alerts_from_json(&alerts_to_json(std::slice::from_ref(&a))).unwrap();
        assert_eq!(back, vec![a]);
    }
}

#[test]
fn a_read_spike_survives_the_wire() {
    let mut params = every_finding_params()
        .into_iter()
        .find(|p| matches!(p, FindingParams::ThroughputSpike { .. }))
        .expect("a spike among the samples");
    if let FindingParams::ThroughputSpike { what, .. } = &mut params {
        *what = SpikeKind::Read;
    }
    let list = vec![finding_with(params, Some(0))];
    assert_eq!(findings_from_json(&findings_to_json(&list)).unwrap(), list);
}

#[test]
fn the_findings_cap_is_exact() {
    let one = finding_with(FindingParams::EtwUnavailable, None);
    let at = vec![one.clone(); MAX_FINDINGS];
    assert_eq!(findings_from_json(&findings_to_json(&at)).unwrap(), at);
    let over = vec![one; MAX_FINDINGS + 1];
    assert!(findings_from_json(&findings_to_json(&over)).is_err());
}

// ---------------------------------------------------------------------------------------------
// The files taken with an alert, and cleared alerts
// ---------------------------------------------------------------------------------------------

#[test]
fn alert_files_cross_the_wire_and_are_optional() {
    let a = vec![alert_with_files("a.exe")];
    let json = alerts_to_json(&a);
    assert_eq!(alerts_from_json(&json).unwrap(), a);
    // none: the JSON of an older app, read as none
    let plain = alerts_to_json(&[alert("sustained_io", "a.exe", None, 0)]);
    let o = plain[0].as_object().unwrap();
    assert!(!o.contains_key("top_files") && !o.contains_key("top_files_secs"));
    let read = alerts_from_json(&plain).unwrap();
    assert!(read[0].top_files.is_empty() && read[0].top_files_secs == 0);
}

#[test]
fn a_peer_cannot_send_more_files_than_an_alert_can_hold() {
    let mut json = alerts_to_json(&[alert_with_files("a.exe")]);
    let one = json[0]["top_files"][0].clone();
    json[0]["top_files"] = Value::Array(vec![one.clone(); MAX_ALERT_FILES]);
    assert!(alerts_from_json(&json).is_ok());
    json[0]["top_files"] = Value::Array(vec![one; MAX_ALERT_FILES + 1]);
    assert!(alerts_from_json(&json).unwrap_err().contains("top_files"));
}

#[test]
fn the_ceiling_decides_what_an_alert_tells_about_its_files() {
    let a = vec![alert_with_files(SECRET_PROC)];
    for process_names in [true, false] {
        let none = limit_alerts(&a, limits(PathDetail::None, process_names));
        assert!(none[0].top_files.is_empty() && none[0].top_files_secs == 0);

        let ext = limit_alerts(&a, limits(PathDetail::Extension, process_names));
        assert_eq!(ext[0].top_files_secs, 120);
        let shown: Vec<&str> = ext[0].top_files.iter().map(|f| f.path.as_str()).collect();
        assert_eq!(shown.len(), 3);
        assert!(
            shown[0].contains('*') && shown[0] != SECRET_PATH,
            "{shown:?}"
        );
        assert_eq!(&shown[1..], ["<unknown>", "<other>"]);
        let bytes: Vec<u64> = ext[0].top_files.iter().map(|f| f.read_bytes).collect();
        assert_eq!(bytes, [0, 1, 2]);

        let full = limit_alerts(&a, limits(PathDetail::Full, process_names));
        assert_eq!(full[0].top_files, a[0].top_files);
        assert_eq!(full[0].top_files_secs, 120);
    }
}

#[test]
fn file_lists_are_dropped_before_alerts_when_an_answer_is_too_big() {
    let mut big = alert_with_files("a.exe");
    big.top_files[0].path = "x".repeat(MAX_LINE_BYTES / 50);
    let line = crate::proto::alerts_response(vec![big; 100]);
    assert!(line.len() <= MAX_LINE_BYTES);
    let v: Value = serde_json::from_slice(&line).unwrap();
    let back = alerts_from_json(&v["data"]).unwrap();
    assert_eq!(back.len(), 100, "no alert was lost");
    assert!(back
        .iter()
        .all(|a| a.top_files.is_empty() && a.top_files_secs == 0));
}

#[test]
fn both_alert_ops_answer_under_the_ceiling() {
    let mut p = Fake::new(sample_report(), vec![alert_with_files(SECRET_PROC)]);
    Arc::get_mut(&mut p).unwrap().ended = vec![alert_with_files(SECRET_PROC2)];
    for (op, process) in [("alerts", SECRET_PROC), ("ended_alerts", SECRET_PROC2)] {
        for paths in [PathDetail::None, PathDetail::Extension, PathDetail::Full] {
            let l = shared(limits(paths, true));
            let out = respond(format!(r#"{{"op":"{op}"}}"#).as_bytes(), &*p, &l);
            let v: Value = serde_json::from_slice(&out).unwrap();
            let got = alerts_from_json(&v["data"]).unwrap();
            assert_eq!(got.len(), 1, "{op}");
            assert_eq!(got[0].process, process, "{op}");
            let text = String::from_utf8(out).unwrap();
            let full = serde_json::to_string(SECRET_PATH).unwrap();
            assert_eq!(
                text.contains(&full),
                paths == PathDetail::Full,
                "{op} {paths:?}"
            );
            assert_eq!(
                got[0].top_files.is_empty(),
                paths == PathDetail::None,
                "{op} {paths:?}"
            );
        }
    }
}

#[test]
fn the_stand_ins_for_hidden_names_are_bounded() {
    let mut numbers = crate::limit::ProcessNumbers::default();
    let max = crate::limit::MAX_NUMBERED;
    for i in 0..max {
        assert_eq!(
            numbers.label(&format!("p{i}.exe")),
            format!("process-{}", i + 1)
        );
    }
    assert_eq!(numbers.label("late.exe"), "process-other");
    assert_eq!(numbers.label("p0.exe"), "process-1");
}

// ---------------------------------------------------------------------------------------------
// Update (D115)
// ---------------------------------------------------------------------------------------------

struct Updating {
    info: UpdateInfo,
    asked: std::sync::atomic::AtomicBool,
}

impl BridgeProvider for Updating {
    fn report(&self, _: u64) -> Report {
        Report::default()
    }
    fn alerts(&self) -> Vec<Alert> {
        Vec::new()
    }
    fn status(&self) -> String {
        "ETW running".to_string()
    }
    fn update_info(&self) -> Option<UpdateInfo> {
        Some(self.info.clone())
    }
    fn request_update(&self) -> UpdateAnswer {
        if self.asked.swap(true, Ordering::SeqCst) {
            UpdateAnswer::AlreadyAsked
        } else {
            UpdateAnswer::Asked
        }
    }
}

fn ask_provider(line: &str, p: &dyn BridgeProvider) -> Value {
    let l = shared(BridgeLimits::default());
    let out = respond(line.as_bytes(), p, &l);
    assert_eq!(out.iter().filter(|&&b| b == b'\n').count(), 1, "one line");
    serde_json::from_slice(&out).unwrap()
}

#[test]
fn an_app_without_updates_says_off_and_asks_nobody() {
    let p = Fake::new(sample_report(), sample_alerts());
    let v = ask_provider(r#"{"op":"update"}"#, &*p);
    assert_eq!(
        v["data"],
        json!({"state": "off", "files": [], "asked": false})
    );
    let v = ask_provider(r#"{"op":"update_request"}"#, &*p);
    assert_eq!(v["data"], json!({"answer": "off"}));
}

#[test]
fn the_update_status_goes_out_clamped_and_a_request_is_passed_on_once() {
    let p = Updating {
        info: UpdateInfo {
            state: "newer".into(),
            files: (0..10).map(|i| format!("{i}{}", "x".repeat(200))).collect(),
            asked: false,
        },
        asked: std::sync::atomic::AtomicBool::new(false),
    };
    let v = ask_provider(r#"{"op":"update"}"#, &p);
    assert_eq!(v["data"]["state"], "newer");
    let files = v["data"]["files"].as_array().unwrap();
    assert_eq!(files.len(), diskwatch_core::update_info::MAX_FILES);
    assert!(files
        .iter()
        .all(|f| f.as_str().unwrap().chars().count() <= 64));
    assert_eq!(
        ask_provider(r#"{"op":"update_request"}"#, &p)["data"]["answer"],
        "asked"
    );
    assert_eq!(
        ask_provider(r#"{"op":"update_request"}"#, &p)["data"]["answer"],
        "already_asked"
    );
}

#[test]
fn a_failing_provider_does_not_take_the_update_ops_down() {
    for op in ["update", "update_request"] {
        let v = ask_provider(&format!(r#"{{"op":"{op}"}}"#), &UpdatePanics);
        assert_eq!(v["ok"], false, "{op}");
    }
}

struct UpdatePanics;
impl BridgeProvider for UpdatePanics {
    fn report(&self, _: u64) -> Report {
        Report::default()
    }
    fn alerts(&self) -> Vec<Alert> {
        Vec::new()
    }
    fn status(&self) -> String {
        String::new()
    }
    fn update_info(&self) -> Option<UpdateInfo> {
        panic!("provider bug")
    }
    fn request_update(&self) -> UpdateAnswer {
        panic!("provider bug")
    }
}

#[test]
fn the_client_side_reads_an_update_status_strictly() {
    use crate::wire::update_info_from_json;
    let ok = update_info_from_json(
        &json!({"state": "newer", "files": ["a.exe", 5, null], "asked": true}),
    )
    .unwrap();
    assert_eq!(
        (ok.state.as_str(), ok.files, ok.asked),
        ("newer", vec!["a.exe".to_string()], true)
    );
    assert!(update_info_from_json(&json!({"files": []})).is_err());
    // a state that is not one of ours cannot reach the agent
    let odd = update_info_from_json(&json!({"state": "run this command"})).unwrap();
    assert_eq!(odd.state, "error");
}
