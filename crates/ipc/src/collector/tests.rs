//! Pure parts of the collector protocol: requests, responses, limits and the server's state
//! machine with a fake clock and a fake source.

use super::machine::{Batch, Feed, Machine, Step};
use super::proto::*;
use super::wire::*;
use crate::MAX_LINE_BYTES;
use diskwatch_core::delta::{
    DeltaBuffer, DeltaLimits, MAX_PATH_BYTES, MAX_PROCESS_BYTES, MAX_VOLUME_BYTES,
};
use diskwatch_core::{Counters, DeltaRow, KindTally, Tally};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

pub(super) fn row(sec: u64, process: &str, file: Option<&str>, vol: Option<&str>) -> DeltaRow {
    DeltaRow {
        sec,
        disk: 1,
        volume: vol.map(Arc::from),
        pid: 42,
        process: Arc::from(process),
        file: file.map(Arc::from),
        counters: Counters {
            read_bytes: 10,
            write_bytes: 20,
            read_ops: 1,
            write_ops: 2,
            latency_us_sum: 30,
            latency_ops: 3,
        },
    }
}

fn stats() -> WireStats {
    let t = |n: u64| Tally {
        events: n,
        bytes: n * 100,
    };
    WireStats {
        etw_lost: Some(1),
        channel_drops: 2,
        unnamed: 3,
        unmapped: 4,
        name_evictions: 5,
        folded: 6,
        dropped: 7,
        not_attributable: KindTally {
            local: t(8),
            network: t(9),
            virtual_: t(10),
            removable: t(11),
            unknown: t(12),
        },
    }
}

#[test]
fn rows_and_counters_survive_the_round_trip() {
    let rows = vec![
        row(1000, "a.exe", Some("C:\\x \"q\"\n\u{1}é"), Some("C:")),
        row(1001, "a.exe", None, None),
        row(999, "b.exe", Some("C:\\x \"q\"\n\u{1}é"), Some("C:")),
    ];
    let mut s = stats();
    for lost in [Some(1), None] {
        s.etw_lost = lost;
        let bytes = poll_response(7, 1_001_000, &rows, true, &s);
        assert_eq!(bytes.last(), Some(&b'\n'));
        let got = parse_poll(&bytes, 7, 1_001_000, 300).expect("parses");
        assert_eq!(got.rows, rows);
        assert_eq!(got.stats, s);
        assert!(got.more);
        assert_eq!(got.skipped, 0);
        // names are sent once
        let v: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["procs"].as_array().unwrap().len(), 2);
        assert_eq!(v["files"].as_array().unwrap().len(), 1);
        assert_eq!(v["vols"].as_array().unwrap().len(), 1);
    }
    let bytes = poll_response(1, 5, &[], false, &s);
    assert!(!parse_poll(&bytes, 1, 5, 300).unwrap().more);
}

#[test]
fn rows_outside_the_clients_history_are_left_out_and_counted() {
    let now = 10_000_000u64;
    let secs = [
        now / 1000 - 126,
        now / 1000 - 125,
        now / 1000,
        now / 1000 + 5,
        now / 1000 + 6,
        u64::MAX,
    ];
    let rows: Vec<DeltaRow> = secs.iter().map(|s| row(*s, "a", None, None)).collect();
    let got = parse_poll(&poll_response(1, now, &rows, false, &stats()), 1, now, 120).unwrap();
    assert_eq!(
        got.rows.iter().map(|r| r.sec).collect::<Vec<_>>(),
        vec![secs[1], secs[2], secs[3]]
    );
    assert_eq!(got.skipped, 3);
}

#[test]
fn rows_of_a_collector_with_another_clock_are_moved_to_the_clients() {
    let client = 10_000_000u64;
    // the collector's clock is behind (first) or ahead (second) of the client's
    for server in [client - 60_000, client + 60_000, client - 600_000] {
        let rows = [row(server / 1000 - 1, "a", None, None)];
        let bytes = poll_response(1, server, &rows, false, &stats());
        let got = parse_poll(&bytes, 1, client, 120).unwrap();
        assert_eq!(got.skipped, 0, "server at {server}");
        assert_eq!(got.rows[0].sec, client / 1000 - 1, "server at {server}");
    }
    // a small difference is left alone
    let rows = [row(client / 1000 - 1, "a", None, None)];
    let bytes = poll_response(1, client - 1999, &rows, false, &stats());
    let got = parse_poll(&bytes, 1, client, 120).unwrap();
    assert_eq!(got.rows[0].sec, client / 1000 - 1);
}

fn good() -> Value {
    serde_json::from_slice(&poll_response(
        3,
        1_000_000,
        &[row(1000, "a", Some("f"), Some("C:"))],
        false,
        &stats(),
    ))
    .unwrap()
}

fn parse(v: &Value) -> Result<PollData, Fault> {
    parse_poll(v.to_string().as_bytes(), 3, 1_000_000, 300)
}

#[test]
fn hostile_responses_are_refused_whole() {
    assert!(parse(&good()).is_ok());
    let changed = |f: &dyn Fn(&mut Value)| {
        let mut v = good();
        f(&mut v);
        v
    };
    let mut cases: Vec<(&str, Value)> = vec![
        ("seq", changed(&|v| v["seq"] = json!(4))),
        ("no seq", changed(&|v| v["seq"] = Value::Null)),
        ("now", changed(&|v| v["now_ms"] = json!(-1))),
        ("more", changed(&|v| v["more"] = json!("no"))),
        ("rows", changed(&|v| v["rows"] = json!({}))),
        ("short row", changed(&|v| v["rows"][0] = json!([1000, 1]))),
        (
            "long row",
            changed(&|v| v["rows"][0].as_array_mut().unwrap().push(json!(1))),
        ),
        (
            "disk range",
            changed(&|v| v["rows"][0][1] = json!(u64::from(u32::MAX) + 1)),
        ),
        (
            "pid range",
            changed(&|v| v["rows"][0][3] = json!(u64::from(u32::MAX) + 1)),
        ),
        ("vol index", changed(&|v| v["rows"][0][2] = json!(1))),
        ("proc index", changed(&|v| v["rows"][0][4] = json!(1))),
        (
            "file index",
            changed(&|v| v["rows"][0][5] = json!(u64::MAX)),
        ),
        ("null proc", changed(&|v| v["rows"][0][4] = Value::Null)),
        (
            "long vol",
            changed(&|v| v["vols"][0] = json!("v".repeat(MAX_VOLUME_BYTES + 1))),
        ),
        (
            "long proc",
            changed(&|v| v["procs"][0] = json!("p".repeat(MAX_PROCESS_BYTES + 1))),
        ),
        (
            "long file",
            changed(&|v| v["files"][0] = json!("f".repeat(MAX_PATH_BYTES + 1))),
        ),
        ("name type", changed(&|v| v["procs"][0] = json!(1))),
        (
            "many names",
            changed(&|v| v["procs"] = json!(vec!["a"; MAX_ROWS_PER_POLL + 1])),
        ),
        (
            "many rows",
            changed(&|v| {
                let r = v["rows"][0].clone();
                v["rows"] = Value::Array(vec![r; MAX_ROWS_PER_POLL + 1]);
            }),
        ),
        ("no stats", changed(&|v| v["stats"] = Value::Null)),
        (
            "stat type",
            changed(&|v| v["stats"]["unnamed"] = json!("x")),
        ),
        (
            "lost type",
            changed(&|v| v["stats"]["etw_lost"] = json!("x")),
        ),
        ("na short", changed(&|v| v["stats"]["na"] = json!([[1, 1]]))),
        (
            "na long",
            changed(&|v| v["stats"]["na"] = json!(vec![[1, 1]; 6])),
        ),
        ("na pair", changed(&|v| v["stats"]["na"][2] = json!([1]))),
        (
            "na value",
            changed(&|v| v["stats"]["na"][2] = json!([1, -2])),
        ),
        ("no ok", changed(&|v| v["ok"] = json!(1))),
    ];
    // every column of a row, with every wrong type
    for column in 0..12 {
        for bad in [json!(-1), json!(1.5), json!("1"), json!(true)] {
            cases.push(("column", changed(&|v| v["rows"][0][column] = bad.clone())));
        }
    }
    for (name, v) in &cases {
        assert_eq!(parse(v), Err(Fault::BadData), "{name}: {v}");
    }
    // limits exactly reached are fine
    let mut v = good();
    v["vols"][0] = json!("v".repeat(MAX_VOLUME_BYTES));
    v["procs"][0] = json!("p".repeat(MAX_PROCESS_BYTES));
    v["files"][0] = json!("f".repeat(MAX_PATH_BYTES));
    let r = v["rows"][0].clone();
    v["rows"] = Value::Array(vec![r; MAX_ROWS_PER_POLL]);
    assert_eq!(parse(&v).unwrap().rows.len(), MAX_ROWS_PER_POLL);
    // truncated and garbage input
    let bytes = good().to_string().into_bytes();
    for cut in [0, 1, bytes.len() / 2, bytes.len() - 1] {
        assert_eq!(
            parse_poll(&bytes[..cut], 3, 1_000_000, 300),
            Err(Fault::BadData)
        );
    }
    let deep = "[".repeat(100_000);
    assert_eq!(parse_response(deep.as_bytes()), Err(Fault::BadData));
    assert_eq!(parse_response(&[0xff, 0xfe]), Err(Fault::BadData));
}

#[test]
fn nothing_received_reaches_the_fault_text() {
    const SECRET: &str = "C:\\Users\\someone\\secret-diary.txt";
    let inputs = [
        format!("{SECRET} is not json"),
        json!({"ok": false, "code": SECRET, "error": SECRET}).to_string(),
        json!({"ok": false, "code": "version", "protocol": SECRET}).to_string(),
        json!({"ok": true, "seq": SECRET}).to_string(),
        json!({"ok": true, "app": SECRET, "role": SECRET}).to_string(),
    ];
    for i in &inputs {
        for fault in [
            parse_poll(i.as_bytes(), 1, 0, 300).err(),
            parse_hello(i.as_bytes()).err(),
        ] {
            let fault = fault.expect("refused");
            for shown in [fault.text().to_string(), format!("{fault:?}")] {
                assert!(
                    !shown.contains("secret") && !shown.contains("Users"),
                    "{shown}"
                );
            }
        }
    }
}

#[test]
fn refusals_map_to_faults_by_code_only() {
    let f = |code: &str| parse_response(&refusal(code)).unwrap_err();
    assert_eq!(f("version"), Fault::Version(Some(PROTOCOL)));
    assert_eq!(f("etw"), Fault::EtwFailed);
    assert_eq!(f("feed"), Fault::TraceLost);
    assert_eq!(f("violation"), Fault::Refused);
    assert_eq!(f("rate"), Fault::Refused);
    assert_eq!(
        parse_response(br#"{"ok":false}"#).unwrap_err(),
        Fault::Refused
    );
}

#[test]
fn hello_round_trips_and_checks_every_field() {
    assert_eq!(parse_hello(&hello_response("1.2.3", 99)), Ok(99));
    let base: Value = serde_json::from_slice(&hello_response("b", 5)).unwrap();
    for (key, value, fault) in [
        ("app", json!("other"), Fault::BadData),
        ("role", json!(ROLE_CLIENT), Fault::BadData),
        ("protocol", json!(2), Fault::Version(Some(2))),
        ("protocol", json!("1"), Fault::BadData),
        ("session", json!(-1), Fault::BadData),
        ("ok", json!(false), Fault::Refused),
    ] {
        let mut v = base.clone();
        v[key] = value;
        assert_eq!(parse_hello(v.to_string().as_bytes()), Err(fault), "{key}");
    }
}

#[test]
fn there_are_exactly_three_requests_and_nothing_may_be_added() {
    assert_eq!(parse_request(hello_line().as_bytes()), Ok(Request::Hello));
    assert_eq!(
        parse_request(poll_line(7, 3).as_bytes()),
        Ok(Request::Poll { session: 7, seq: 3 })
    );
    assert_eq!(
        parse_request(bye_line(u64::MAX, 1).as_bytes()),
        Ok(Request::Bye {
            session: u64::MAX,
            seq: 1
        })
    );
    let bad = [
        r#"{"op":"config","session":1,"seq":1}"#,
        r#"{"op":"poll","session":1,"seq":1,"path":"C:\\x"}"#,
        r#"{"op":"poll","session":1}"#,
        r#"{"op":"poll","session":1,"x":1}"#,
        r#"{"op":"poll","session":"1","seq":1}"#,
        r#"{"op":"poll","session":1,"seq":-1}"#,
        r#"{"op":"hello","protocol":1,"role":"collector-client","extra":1}"#,
        r#"{"op":"hello","protocol":1,"role":"bridge"}"#,
        r#"{"op":"hello","role":"collector-client"}"#,
        r#"{"op":"hello"}"#,
        r#"{"op":7}"#,
        r#"[1]"#,
        "",
        "{",
    ];
    for b in bad {
        assert_eq!(
            parse_request(b.as_bytes()),
            Err(BadRequest::Violation),
            "{b}"
        );
    }
    // another version is told apart, even with fields we do not know
    assert_eq!(
        parse_request(br#"{"op":"hello","protocol":2,"role":"collector-client","new":1}"#),
        Err(BadRequest::Version)
    );
    // exactly the cap is read, one byte more is not
    let padded = |n: usize| {
        let line = poll_line(1, 1);
        format!("{line}{}", " ".repeat(n - line.len()))
    };
    assert!(parse_request(padded(MAX_REQUEST_BYTES).as_bytes()).is_ok());
    assert!(parse_request(padded(MAX_REQUEST_BYTES + 1).as_bytes()).is_err());
}

#[test]
fn the_bucket_gives_a_burst_then_the_refill_rate() {
    let mut b = Bucket::new(3, 4, 1000);
    assert!(b.take(1000) && b.take(1000) && b.take(1000));
    assert!(!b.take(1000));
    assert_eq!(b.wait_ms(1000), 250);
    assert!(!b.take(1249));
    assert_eq!(b.wait_ms(1249), 1);
    assert!(b.take(1250));
    assert!(!b.take(1250));
    // never more than the burst however long the pause, and a clock step back adds nothing
    assert_eq!(b.wait_ms(100_000), 0);
    assert!(b.take(100_000) && b.take(100_000) && b.take(100_000));
    assert!(!b.take(100_000));
    assert!(!b.take(0));
    assert!(!b.take(100_000));
    // a rate of zero never divides by zero
    let mut z = Bucket::new(0, 0, 0);
    assert!(!z.take(5));
    assert_eq!(z.wait_ms(5), 1000);
}

#[test]
fn an_honest_client_never_exceeds_the_servers_budget_whatever_the_delays() {
    for latency in [0u64, 1, 40, 400, 700] {
        let mut client = Bucket::new(CLIENT_BURST, CLIENT_PER_SEC, 0);
        let mut server = Bucket::new(SERVER_BURST, SERVER_PER_SEC, 0);
        let mut now = 0u64;
        for i in 0..2000u64 {
            // polls as fast as allowed, with a long sleep (suspend) now and then
            if i % 301 == 300 {
                now += 60_000;
            }
            while !client.take(now) {
                now += client.wait_ms(now).max(1);
            }
            // every few requests are delayed on the way, the next ones are not
            let arrival = now + if i % 7 == 0 { latency } else { 0 };
            assert!(server.take(arrival), "latency {latency}, request {i}");
            now = arrival;
        }
    }
}

#[test]
fn launch_arguments_are_fixed_words_and_numbers() {
    let id = "0123456789abcdef0123456789abcdef";
    assert_eq!(parse_pipe_id(id).unwrap(), id);
    for bad in [
        "",
        &id[1..],
        &format!("{id}0"),
        &id.to_uppercase(),
        &format!("{}g", &id[1..]),
        &format!("{}\\", &id[1..]),
        &format!("{} ", &id[1..]),
    ] {
        assert!(parse_pipe_id(bad).is_err(), "{bad:?}");
    }
    let a = LaunchArgs {
        pipe_id: id.to_string(),
        client_pid: 12,
        client_start: 133_000_000_000_000_000,
    };
    assert_eq!(a.pipe_name(), format!(r"\\.\pipe\diskwatch-collector-{id}"));
    assert_eq!(
        a.command_line(),
        format!("collector --pipe-id {id} --client-pid 12 --client-start 133000000000000000")
    );
}

#[test]
fn exit_codes_are_distinct_and_explain_the_end_to_the_client() {
    let mut codes: Vec<u32> = ExitReason::ALL
        .iter()
        .map(|r| r.code())
        .filter(|c| *c != 0)
        .collect();
    let n = codes.len();
    codes.sort_unstable();
    codes.dedup();
    assert_eq!((codes.len(), n), (14, 14));
    // clap's usage error and a plain failure stay unexplained
    assert!(!codes.contains(&1) && !codes.contains(&2));
    for r in ExitReason::ALL {
        assert!(!r.message().is_empty());
        let fault = Fault::from_exit_code(r.code());
        assert_eq!(fault.is_none(), r.code() == 0, "{r:?}");
    }
    use ExitReason as R;
    for (r, f) in [
        (R::Idle, Fault::Gone),
        (R::DifferentAccount, Fault::DifferentAccount),
        (R::ClientRejected, Fault::Refused),
        (R::Violation, Fault::Refused),
        (R::RateLimited, Fault::Refused),
        (R::NameTaken, Fault::NameTaken),
        (R::NoClient, Fault::TimedOut),
        (R::NoHello, Fault::TimedOut),
        (R::VersionMismatch, Fault::Version(None)),
        (R::EtwFailed, Fault::EtwFailed),
        (R::NotElevated, Fault::EtwFailed),
        (R::FeedLost, Fault::TraceLost),
        (R::WriteStalled, Fault::Gone),
        (R::Setup, Fault::Gone),
    ] {
        assert_eq!(Fault::from_exit_code(r.code()), Some(f), "{r:?}");
    }
    assert_eq!(Fault::from_exit_code(2), None);
    // before the first answer, a usage error is an older or newer diskwatch.exe
    assert_eq!(Fault::from_early_exit(2), Some(Fault::Version(None)));
    assert_eq!(Fault::from_early_exit(1), None);
    assert_eq!(Fault::from_early_exit(0), None);
    assert_eq!(
        Fault::from_early_exit(ExitReason::FeedLost.code()),
        Some(Fault::TraceLost)
    );
    let texts = [
        Fault::LaunchCancelled,
        Fault::LaunchFailed,
        Fault::MissingExe,
        Fault::BadExePath,
        Fault::DifferentAccount,
        Fault::Refused,
        Fault::NameTaken,
        Fault::Unverified,
        Fault::Version(None),
        Fault::EtwFailed,
        Fault::TraceLost,
        Fault::Gone,
        Fault::TimedOut,
        Fault::BadData,
    ]
    .map(Fault::text);
    let mut unique = texts.to_vec();
    unique.sort_unstable();
    unique.dedup();
    assert_eq!(unique.len(), texts.len());
}

#[test]
fn string_sizes_are_exactly_what_serde_json_writes() {
    let mut all: String = (0u8..128).map(char::from).collect();
    all.push_str("é€😀\u{2028}");
    for s in ["", "plain", "\"\\", "\u{1}\u{1f}\u{8}\u{c}\n\r\t", &all] {
        assert_eq!(
            json_str_len(s),
            serde_json::to_string(s).unwrap().len(),
            "{s:?}"
        );
    }
}

#[test]
fn the_budget_counts_each_name_once_and_refuses_without_accounting() {
    // one row with three new names of 1 byte: row bytes plus 3 * (3 + 1)
    let r = row(1, "a", Some("b"), Some("c"));
    let one = 12 * 21 + 2 + 12;
    let again = 12 * 21 + 2;
    let mut b = Budget::new(one + again);
    assert!(b.fits(&r));
    assert!(b.fits(&r), "the names are already in");
    assert!(!b.fits(&r));
    assert!(!Budget::new(one - 1).fits(&r));
    // a refused row accounts for nothing: its names are still new afterwards
    let big = row(1, &"x".repeat(1000), Some("b"), None);
    let mut b = Budget::new(one + again);
    assert!(!b.fits(&big));
    assert!(b.fits(&r));
    assert!(b.fits(&r));
    // the same text in another table is another entry
    let same = row(1, "z", Some("z"), Some("z"));
    assert!(!Budget::new(again + 8).fits(&same));
    assert!(Budget::new(again + 12).fits(&same));
}

#[test]
fn the_worst_possible_rows_still_fit_one_response_line() {
    let mut buffer = DeltaBuffer::new(DeltaLimits::default());
    // control characters take six bytes each on the wire
    let nasty = |n: usize, i: usize| {
        let tail = format!("{i:08}");
        format!("{}{tail}", "\u{1}".repeat(n - tail.len()))
    };
    for i in 0..60 {
        buffer.add(&row(
            1000,
            &nasty(MAX_PROCESS_BYTES, i),
            Some(&nasty(MAX_PATH_BYTES, i)),
            Some(&nasty(MAX_VOLUME_BYTES, i)),
        ));
    }
    let mut total = 0;
    while !buffer.is_empty() {
        let mut budget = Budget::default();
        let rows = buffer.take(MAX_ROWS_PER_POLL, &mut |r| budget.fits(r));
        assert!(!rows.is_empty() && rows.len() < 60);
        total += rows.len();
        let mut s = stats();
        s.unnamed = u64::MAX;
        let bytes = poll_response(u64::MAX, u64::MAX, &rows, true, &s);
        assert!(bytes.len() <= MAX_LINE_BYTES, "{}", bytes.len());
        assert!(rows.iter().all(|r| r.process.len() == MAX_PROCESS_BYTES));
    }
    assert_eq!(total, 60);
    assert_eq!(buffer.folded(), 0);
    // and the largest numbers fit the reserve per row
    let mut max = row(u64::MAX, "a", None, None);
    max.disk = u32::MAX;
    max.counters = Counters {
        read_bytes: u64::MAX,
        write_bytes: u64::MAX,
        read_ops: u64::MAX,
        write_ops: u64::MAX,
        latency_us_sum: u64::MAX,
        latency_ops: u64::MAX,
    };
    let many = vec![max; MAX_ROWS_PER_POLL];
    let bytes = poll_response(1, 1, &many, false, &stats());
    assert!(bytes.len() < MAX_ROWS_PER_POLL * (12 * 21 + 2) + 4096);
}

// ---------------------------------------------------------------------------------------------
// The state machine.

#[derive(Default)]
pub(super) struct Probe {
    pub started: AtomicUsize,
    pub dropped: AtomicBool,
    pub sick: AtomicBool,
    pub broken: AtomicBool,
    pub refuse_start: AtomicBool,
    pub prepared: AtomicUsize,
    /// Set by `prepare`, so a test can lose the client in the middle of it.
    pub on_prepare: std::sync::Mutex<Option<Box<dyn Fn() + Send>>>,
}

pub(super) struct FakeFeed {
    pub probe: Arc<Probe>,
    pub buffer: DeltaBuffer,
}

impl FakeFeed {
    pub fn new(rows: &[DeltaRow]) -> (Self, Arc<Probe>) {
        let probe = Arc::new(Probe::default());
        let mut buffer = DeltaBuffer::new(DeltaLimits {
            history_secs: u64::MAX,
            ..DeltaLimits::default()
        });
        for r in rows {
            buffer.add(r);
        }
        (
            Self {
                probe: probe.clone(),
                buffer,
            },
            probe,
        )
    }
}

impl Feed for FakeFeed {
    fn prepare(&mut self) {
        self.probe.prepared.fetch_add(1, Ordering::SeqCst);
        if let Some(f) = self.probe.on_prepare.lock().unwrap().as_ref() {
            f();
        }
    }

    fn start(&mut self) -> bool {
        self.probe.started.fetch_add(1, Ordering::SeqCst);
        !self.probe.refuse_start.load(Ordering::SeqCst)
    }

    fn healthy(&mut self) -> bool {
        !self.probe.sick.load(Ordering::SeqCst)
    }

    fn take(&mut self, max_rows: usize, fits: &mut dyn FnMut(&DeltaRow) -> bool) -> Option<Batch> {
        if self.probe.broken.load(Ordering::SeqCst) {
            return None;
        }
        let rows = self.buffer.take(max_rows, fits);
        Some(Batch {
            rows,
            more: !self.buffer.is_empty(),
            stats: stats(),
        })
    }
}

impl Drop for FakeFeed {
    fn drop(&mut self) {
        self.probe.dropped.store(true, Ordering::SeqCst);
    }
}

const SESSION: u64 = 77;

fn machine(rows: &[DeltaRow]) -> (Machine<FakeFeed>, Arc<Probe>) {
    let (feed, probe) = FakeFeed::new(rows);
    (
        Machine::connected(feed, SESSION, "build".into(), 1000),
        probe,
    )
}

fn serving(rows: &[DeltaRow]) -> (Machine<FakeFeed>, Arc<Probe>) {
    let (mut m, p) = machine(rows);
    let s = m.on_line(hello_line().as_bytes(), 1000, 0);
    assert_eq!(parse_hello(&s.reply.unwrap()), Ok(SESSION));
    assert_eq!(s.end, None);
    (m, p)
}

pub(super) fn dropped(p: &Probe) -> bool {
    p.dropped.load(Ordering::SeqCst)
}

fn ends(s: &Step, reason: ExitReason, p: &Probe) {
    assert_eq!(s.end, Some(reason));
    assert!(dropped(p), "{reason:?}: the feed must be gone");
}

#[test]
fn nothing_is_traced_before_a_good_hello_and_each_end_drops_the_feed() {
    let (m, p) = machine(&[]);
    assert_eq!(p.started.load(Ordering::SeqCst), 0);
    assert!(!dropped(&p));
    drop(m);
    assert!(dropped(&p), "unwinding or an early return drops it too");

    for (line, reason) in [
        (poll_line(SESSION, 1), ExitReason::Violation),
        (bye_line(SESSION, 1), ExitReason::Violation),
        ("junk".to_string(), ExitReason::Violation),
        (
            r#"{"op":"hello","protocol":9,"role":"collector-client"}"#.to_string(),
            ExitReason::VersionMismatch,
        ),
    ] {
        let (mut m, p) = machine(&[]);
        let s = m.on_line(line.as_bytes(), 1000, 0);
        ends(&s, reason, &p);
        assert_eq!(p.started.load(Ordering::SeqCst), 0, "{line}");
        assert!(parse_response(&s.reply.unwrap()).is_err());
    }
}

#[test]
fn a_version_mismatch_names_our_version() {
    const NEWER: &[u8] = br#"{"op":"hello","protocol":9,"role":"collector-client"}"#;
    let (mut m, _) = machine(&[]);
    let s = m.on_line(NEWER, 1000, 0);
    assert_eq!(
        parse_hello(&s.reply.unwrap()),
        Err(Fault::Version(Some(PROTOCOL)))
    );
    // after the hello it is just a violation
    let (mut m, p) = serving(&[]);
    let s = m.on_line(NEWER, 1001, 0);
    ends(&s, ExitReason::Violation, &p);
}

#[test]
fn a_silent_client_gets_five_seconds_for_its_hello() {
    let (mut m, p) = machine(&[]);
    assert_eq!(m.tick(5999), None);
    assert!(!dropped(&p));
    assert_eq!(m.tick(6000), Some(ExitReason::NoHello));
    assert!(dropped(&p));
    // a hello that arrives too late is not served
    let (mut m, p) = machine(&[]);
    let s = m.on_line(hello_line().as_bytes(), 6000, 0);
    assert_eq!((s.end, s.reply), (Some(ExitReason::NoHello), None));
    assert_eq!(p.started.load(Ordering::SeqCst), 0);
}

#[test]
fn etw_that_cannot_start_ends_the_collector() {
    for sick in [false, true] {
        let (mut m, p) = machine(&[]);
        if sick {
            p.sick.store(true, Ordering::SeqCst);
        } else {
            p.refuse_start.store(true, Ordering::SeqCst);
        }
        let s = m.on_line(hello_line().as_bytes(), 1000, 0);
        ends(&s, ExitReason::EtwFailed, &p);
        assert_eq!(parse_hello(&s.reply.unwrap()), Err(Fault::EtwFailed));
    }
}

#[test]
fn polls_carry_the_rows_and_bye_ends() {
    let rows: Vec<DeltaRow> = (1..=3).map(|s| row(s, "a", None, None)).collect();
    let (mut m, p) = serving(&rows);
    assert_eq!(p.started.load(Ordering::SeqCst), 1);
    let s = m.on_line(poll_line(SESSION, 1).as_bytes(), 1100, 4000);
    assert_eq!(s.end, None);
    let reply = s.reply.unwrap();
    assert_eq!(parse_poll(&reply, 1, 4000, 300).unwrap().rows, rows);
    let v: Value = serde_json::from_slice(&reply).unwrap();
    assert_eq!(v["now_ms"], json!(4000));
    let s = m.on_line(poll_line(SESSION, 2).as_bytes(), 1200, 4000);
    assert!(parse_poll(&s.reply.unwrap(), 2, 4000, 300)
        .unwrap()
        .rows
        .is_empty());
    assert!(!dropped(&p));
    let s = m.on_line(bye_line(SESSION, 3).as_bytes(), 1300, 4000);
    ends(&s, ExitReason::Bye, &p);
    assert!(parse_response(&s.reply.unwrap()).is_ok());
    // ended for good; the first reason stays
    let s = m.on_line(poll_line(SESSION, 4).as_bytes(), 1400, 0);
    assert_eq!((s.end, s.reply), (Some(ExitReason::Bye), None));
    assert_eq!(m.tick(1500), Some(ExitReason::Bye));
    assert_eq!(m.end(ExitReason::Stopped), ExitReason::Bye);
}

#[test]
fn a_wrong_session_or_sequence_number_is_a_violation() {
    for line in [
        poll_line(SESSION + 1, 1),
        poll_line(SESSION, 0),
        poll_line(SESSION, 2),
        bye_line(SESSION + 1, 1),
        bye_line(SESSION, 2),
        hello_line(),
    ] {
        let (mut m, p) = serving(&[]);
        let s = m.on_line(line.as_bytes(), 1001, 0);
        ends(&s, ExitReason::Violation, &p);
    }
    // a repeated number too
    let (mut m, p) = serving(&[]);
    assert_eq!(
        m.on_line(poll_line(SESSION, 1).as_bytes(), 1001, 0).end,
        None
    );
    let s = m.on_line(poll_line(SESSION, 1).as_bytes(), 1002, 0);
    ends(&s, ExitReason::Violation, &p);
    // and a line too long to read
    let (mut m, p) = serving(&[]);
    ends(&m.violation(), ExitReason::Violation, &p);
}

#[test]
fn asking_too_often_ends_the_collector() {
    let (mut m, p) = serving(&[]);
    // the hello took one of the eight
    for seq in 1..SERVER_BURST {
        assert_eq!(
            m.on_line(poll_line(SESSION, seq).as_bytes(), 1000, 0).end,
            None
        );
    }
    let s = m.on_line(poll_line(SESSION, SERVER_BURST).as_bytes(), 1000, 0);
    ends(&s, ExitReason::RateLimited, &p);
}

/// The passes of an idle server after `from`, a second apart, up to `to`.
fn pass(m: &mut Machine<FakeFeed>, from: u64, to: u64) {
    for now in (from + 1000..=to).step_by(1000) {
        assert_eq!(m.tick(now), None, "at {now}");
    }
}

#[test]
fn time_the_server_itself_was_frozen_is_not_idleness() {
    // the machine sleeps for an hour: noticed by the next pass
    let (mut m, p) = serving(&[]);
    pass(&mut m, 1000, 21_000);
    let woke = 3_600_000;
    assert_eq!(m.tick(woke), None);
    assert!(!dropped(&p));
    // the client gets the whole wait again, and no more than that
    pass(&mut m, woke, woke + 29_000);
    assert_eq!(m.tick(woke + 30_000), Some(ExitReason::Idle));
    // or by a request that is already there on waking
    let (mut m, _) = serving(&[]);
    let s = m.on_line(poll_line(SESSION, 1).as_bytes(), woke, 0);
    assert_eq!(s.end, None);
    // the same before the hello
    let (mut m, _) = machine(&[]);
    assert_eq!(m.tick(woke), None);
    assert_eq!(m.tick(woke + 4999), None);
    assert_eq!(m.tick(woke + 5000), Some(ExitReason::NoHello));
    // up to five seconds between two passes is a slow server, not a frozen one
    for (step, ends) in [(5000, true), (5001, false)] {
        let (mut m, _) = serving(&[]);
        let mut now = 1000;
        for _ in 0..5 {
            now += step.min(5000);
            assert_eq!(m.tick(now), None);
        }
        // 26 s idle so far
        assert_eq!(m.tick(now + step).is_some(), ends, "{step}");
    }
}

#[test]
fn a_client_lost_while_the_feed_prepares_never_gets_a_trace() {
    for reason in [ExitReason::ClientGone, ExitReason::Stopped] {
        let (mut m, p) = machine(&[]);
        let seen = p.clone();
        let s = m.on_line_unless(hello_line().as_bytes(), 1000, 0, &move || {
            assert_eq!(seen.prepared.load(Ordering::SeqCst), 1, "asked afterwards");
            Some(reason)
        });
        assert_eq!(s.reply, None);
        assert_eq!(s.end, Some(reason));
        assert_eq!(p.started.load(Ordering::SeqCst), 0);
        assert!(dropped(&p));
    }
}

#[test]
fn thirty_seconds_without_a_request_end_the_collector() {
    let (mut m, p) = serving(&[]);
    pass(&mut m, 1000, 30_000);
    assert_eq!(m.tick(30_999), None);
    assert_eq!(m.tick(31_000), Some(ExitReason::Idle));
    assert!(dropped(&p));
    // each good request starts the wait again; bytes that make no request do not reach here
    let (mut m, p) = serving(&[]);
    pass(&mut m, 1000, 19_000);
    assert_eq!(
        m.on_line(poll_line(SESSION, 1).as_bytes(), 20_000, 0).end,
        None
    );
    pass(&mut m, 20_000, 49_000);
    assert_eq!(m.tick(49_999), None);
    assert_eq!(m.tick(50_000), Some(ExitReason::Idle));
    assert!(dropped(&p));
}

#[test]
fn a_dead_or_broken_feed_ends_the_collector() {
    // noticed within a second without any request
    let (mut m, p) = serving(&[]);
    p.sick.store(true, Ordering::SeqCst);
    assert_eq!(m.tick(1999), None);
    assert_eq!(m.tick(2000), Some(ExitReason::FeedLost));
    assert!(dropped(&p));
    // a healthy one is asked again a second later
    let (mut m, p) = serving(&[]);
    assert_eq!(m.tick(2000), None);
    p.sick.store(true, Ordering::SeqCst);
    assert_eq!(m.tick(2999), None);
    assert_eq!(m.tick(3000), Some(ExitReason::FeedLost));
    // and at once by a poll, which gets told instead of empty data
    for broken in [false, true] {
        let (mut m, p) = serving(&[]);
        if broken {
            p.broken.store(true, Ordering::SeqCst);
        } else {
            p.sick.store(true, Ordering::SeqCst);
        }
        let s = m.on_line(poll_line(SESSION, 1).as_bytes(), 1001, 0);
        ends(&s, ExitReason::FeedLost, &p);
        assert_eq!(
            parse_poll(&s.reply.unwrap(), 1, 0, 300),
            Err(Fault::TraceLost)
        );
    }
}

#[test]
fn every_end_of_the_collector_has_its_own_words() {
    let mut seen = std::collections::HashSet::new();
    for r in ExitReason::ALL {
        assert!(r.message().len() > 10, "{r:?}");
        assert!(seen.insert(r.message()), "{r:?}");
    }
}
