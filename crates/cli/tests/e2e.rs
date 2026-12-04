//! End-to-end tests: run the real `diskwatch` binary the way a user or an agent does.
//!
//! They must pass both on a normal developer machine (no administrator rights) and on a CI
//! runner that is elevated, so every assertion about ETW is conditional on `is_elevated()`.

use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{channel, Receiver};
use std::time::{Duration, Instant};

const EXE: &str = env!("CARGO_BIN_EXE_diskwatch");

fn elevated() -> bool {
    diskwatch_etw::elevation::is_elevated()
}

/// Where the spawned binaries write their logs: never the real `%LOCALAPPDATA%`.
fn log_dir() -> std::path::PathBuf {
    std::env::temp_dir().join(format!("diskwatch-e2e-logs-{}", std::process::id()))
}

fn run(args: &[&str]) -> std::process::Output {
    Command::new(EXE)
        .env("DISKWATCH_LOG_DIR", log_dir())
        .args(args)
        .output()
        .expect("run diskwatch")
}

fn no_bridge_pipe() -> String {
    format!(r"\\.\pipe\diskwatch-e2e-none-{}", std::process::id())
}

/// A running `diskwatch mcp` with line-based, time-limited reads.
struct Mcp {
    child: Child,
    lines: Receiver<String>,
    next_id: i64,
}

impl Mcp {
    fn start(extra: &[&str]) -> Mcp {
        Self::start_env(extra, &[])
    }

    fn start_env(extra: &[&str], env: &[(&str, &str)]) -> Mcp {
        let mut child = Command::new(EXE)
            .arg("mcp")
            .args(extra)
            // Never the bridge of a diskwatch the developer has open: a pipe nobody serves.
            // A test that wants a bridge overrides it through `env`.
            .env("DISKWATCH_BRIDGE_PIPE", no_bridge_pipe())
            .env("DISKWATCH_LOG_DIR", log_dir())
            .envs(env.iter().copied())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn diskwatch mcp");
        let out = child.stdout.take().expect("stdout");
        let (tx, lines) = channel();
        std::thread::spawn(move || {
            for l in BufReader::new(out).lines().map_while(Result::ok) {
                if tx.send(l).is_err() {
                    break;
                }
            }
        });
        Mcp {
            child,
            lines,
            next_id: 0,
        }
    }

    fn send_raw(&mut self, line: &str) {
        let stdin = self.child.stdin.as_mut().expect("stdin");
        writeln!(stdin, "{line}").expect("write");
        stdin.flush().expect("flush");
    }

    fn read(&mut self) -> Value {
        let line = self
            .lines
            .recv_timeout(Duration::from_secs(20))
            .expect("no response within 20 s");
        serde_json::from_str(&line).expect("response is JSON")
    }

    fn request(&mut self, method: &str, params: Value) -> Value {
        self.next_id += 1;
        let id = self.next_id;
        self.send_raw(
            &json!({"jsonrpc":"2.0","id":id,"method":method,"params":params}).to_string(),
        );
        let r = self.read();
        assert_eq!(r["id"], id, "response id");
        assert_eq!(r["jsonrpc"], "2.0");
        r
    }

    fn call(&mut self, name: &str, args: Value) -> Value {
        self.request("tools/call", json!({"name": name, "arguments": args}))
    }

    fn handshake(&mut self) {
        let r = self.request(
            "initialize",
            json!({"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"e2e","version":"1"}}),
        );
        assert_eq!(r["result"]["serverInfo"]["name"], "diskwatch");
        self.send_raw(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#);
    }

    /// Close stdin and wait for the process to end (it must, promptly).
    fn finish(mut self) -> std::process::ExitStatus {
        drop(self.child.stdin.take());
        let t = Instant::now();
        loop {
            if let Some(st) = self.child.try_wait().expect("wait") {
                return st;
            }
            assert!(
                t.elapsed() < Duration::from_secs(15),
                "mcp did not exit on EOF"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

fn text_of(result: &Value) -> Value {
    let t = result["result"]["content"][0]["text"]
        .as_str()
        .expect("text content");
    serde_json::from_str(t).expect("tool text is JSON")
}

#[test]
fn version_and_help_describe_every_command() {
    let v = run(&["--version"]);
    assert!(v.status.success());
    assert!(String::from_utf8_lossy(&v.stdout).starts_with("diskwatch "));
    let h = String::from_utf8_lossy(&run(&["--help"]).stdout).to_string();
    for cmd in ["disks", "top", "export", "tui", "mcp", "watch"] {
        assert!(h.contains(cmd), "help does not mention `{cmd}`:\n{h}");
    }
}

#[test]
fn version_prints_commit_and_build_time_on_one_line() {
    let flag = run(&["--version"]);
    let sub = run(&["version"]);
    assert_eq!(flag.status.code(), Some(0));
    assert_eq!(sub.status.code(), Some(0));
    let (a, b) = (
        String::from_utf8_lossy(&flag.stdout).trim().to_string(),
        String::from_utf8_lossy(&sub.stdout).trim().to_string(),
    );
    assert_eq!(a, b, "--version and `version` print the same line");
    assert_eq!(a.lines().count(), 1, "{a}");
    // `diskwatch 0.2.0 (7f63581-dirty, built 2026-12-01 07:49)`; the commit is `unknown`
    // without git, the time `time unknown` when the file time cannot be read.
    let rest = a.strip_prefix("diskwatch ").expect("starts with the name");
    assert!(rest.starts_with(env!("CARGO_PKG_VERSION")), "{a}");
    let inner = rest
        .split_once('(')
        .and_then(|x| x.1.strip_suffix(')'))
        .expect("(commit, built time)");
    let (git, built) = inner.split_once(", built ").expect("commit, built ...");
    let sha = git.strip_suffix("-dirty").unwrap_or(git);
    assert!(
        sha == "unknown" || (sha.len() == 7 && sha.chars().all(|c| c.is_ascii_hexdigit())),
        "{a}"
    );
    let b = built.as_bytes();
    let dated = built.len() == 16 && b[4] == b'-' && b[7] == b'-' && b[10] == b' ' && b[13] == b':';
    assert!(dated || built == "time unknown", "{a}");
    // no path, no user name
    assert!(!a.contains('\\') && !a.contains('/'), "{a}");
}

#[test]
fn bad_arguments_fail_cleanly() {
    let o = run(&["top", "--interval", "0s"]);
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("greater than zero"));
    assert!(!run(&["no-such-command"]).status.success());
}

#[test]
fn invalid_profile_is_rejected_with_exit_code_2() {
    for cmd in ["watch", "mcp"] {
        let o = run(&[cmd, "--profile", "bogus"]);
        assert_eq!(o.status.code(), Some(2), "{cmd}");
        assert!(
            String::from_utf8_lossy(&o.stderr).contains("bogus"),
            "{cmd}"
        );
    }
}

#[test]
fn help_documents_the_profile_flag() {
    for cmd in ["watch", "mcp"] {
        let h = String::from_utf8_lossy(&run(&[cmd, "--help"]).stdout).to_string();
        assert!(
            h.contains("--profile"),
            "{cmd}:
{h}"
        );
        assert!(
            h.contains("nvme") && h.contains("auto"),
            "{cmd}:
{h}"
        );
    }
}

#[test]
fn disks_lists_at_least_one_physical_disk() {
    let o = run(&["disks"]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(out.starts_with("DISK"), "{out}");
    assert!(out.lines().count() >= 2, "no disk row:\n{out}");
}

#[test]
fn invalid_volume_is_rejected_with_exit_code_2_before_anything_starts() {
    for cmd in ["top", "export"] {
        for bad in [r"C:\Users", "cd", "1", r"\\srv\share"] {
            let o = run(&[cmd, "--volume", bad]);
            assert_eq!(o.status.code(), Some(2), "{cmd} {bad}");
            let err = String::from_utf8_lossy(&o.stderr);
            assert!(err.contains("invalid volume"), "{cmd} {bad}: {err}");
        }
    }
}

#[test]
fn help_documents_the_volume_flag() {
    for cmd in ["top", "export"] {
        let h = String::from_utf8_lossy(&run(&[cmd, "--help"]).stdout).to_string();
        assert!(h.contains("--volume"), "{cmd}: {h}");
        assert!(h.contains("drive letter"), "{cmd}: {h}");
    }
}

#[test]
fn a_valid_volume_reaches_the_collector_start() {
    if elevated() {
        return; // it would really start tracing
    }
    for args in [
        &["top", "--volume", "c", "--iterations", "1"][..],
        &["export", "--volume", "C:", "--seconds", "1"][..],
    ] {
        let o = run(args);
        assert_eq!(o.status.code(), Some(1), "{args:?}");
        let err = String::from_utf8_lossy(&o.stderr);
        assert!(err.contains("administrator"), "{args:?}: {err}");
    }
}

#[test]
fn disks_table_has_the_volume_columns_and_well_formed_volume_rows() {
    // The drives differ per machine: check the format, never a specific drive.
    let o = run(&["disks"]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let out = String::from_utf8_lossy(&o.stdout);
    let header = out.lines().next().unwrap();
    for col in [
        "DISK", "VOLUMES", "READ", "WRITE", "QUEUE", "LATENCY", "FREE",
    ] {
        assert!(header.contains(col), "{col} missing in {header}");
    }
    // A volume row has no disk number: six blanks, then the drive letter and its own rates.
    for row in out.lines().skip(1).filter(|l| l.starts_with("      ")) {
        let t = row.trim_start();
        let b = t.as_bytes();
        assert!(
            b.len() > 2 && b[0].is_ascii_alphabetic() && b[1] == b':',
            "not a volume row: {row:?}"
        );
        assert_eq!(row.matches("/s").count(), 2, "{row:?}");
    }
}

#[test]
fn live_commands_explain_the_missing_administrator_rights() {
    if elevated() {
        return; // they would really start tracing
    }
    for args in [
        &["top", "--iterations", "1"][..],
        &["watch", "--duration", "1"][..],
    ] {
        let o = run(args);
        assert_eq!(o.status.code(), Some(1), "{args:?}");
        let err = String::from_utf8_lossy(&o.stderr);
        assert!(err.contains("administrator"), "{args:?}: {err}");
    }
}

#[test]
fn mcp_full_conversation() {
    let mut m = Mcp::start(&[]);
    m.handshake();

    let l = m.request("tools/list", json!({}));
    let names: Vec<&str> = l["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    for want in [
        "get_status",
        "list_disks",
        "disk_history",
        "top_processes",
        "top_files",
        "find_anomalies",
    ] {
        assert!(names.contains(&want), "missing tool {want}: {names:?}");
    }
    for t in l["result"]["tools"].as_array().unwrap() {
        assert_eq!(t["inputSchema"]["additionalProperties"], false, "{t}");
        assert!(!t["description"].as_str().unwrap_or("").is_empty());
    }
    assert_eq!(m.request("ping", json!({}))["result"], json!({}));

    let status = text_of(&m.call("get_status", json!({})));
    assert!(status["disk_count"].as_u64().unwrap() >= 1, "{status}");
    if !elevated() {
        assert_eq!(status["etw_available"], false, "{status}");
    } // elevated: ETW may or may not start on a given machine, both are valid

    let disks = text_of(&m.call("list_disks", json!({})));
    let first = disks["disks"][0]["disk"].as_u64().expect("a disk");
    // the very first report is complete: the system drive reports its free and total space
    let c_free = disks["disks"]
        .as_array()
        .unwrap()
        .iter()
        .any(|d| d["free_bytes"].is_u64() && d["total_bytes"].is_u64());
    assert!(
        c_free,
        "no disk reports free/total space on the first call: {disks}"
    );
    assert!(disks["disks"][0]["read_bps"].is_number());

    let h = text_of(&m.call("disk_history", json!({"disk": first, "seconds": 5})));
    assert_eq!(h["columns"], json!(["read_bps", "write_bps"]));

    for tool in ["top_processes", "top_files"] {
        let r = m.call(tool, json!({"disk": first, "limit": 5}));
        assert!(
            r["result"]["isError"].is_null() || r["result"]["isError"] == false,
            "{r}"
        );
    }
    let f = text_of(&m.call("find_anomalies", json!({})));
    assert!(f["findings"].is_array());

    assert!(m.finish().success());
}

#[test]
fn mcp_privacy_defaults_and_errors() {
    let mut m = Mcp::start(&[]);
    m.handshake();
    // full paths are refused unless the server was started with --allow-full-paths
    let r = m.call("top_files", json!({"disk": 0, "paths": "full"}));
    assert_eq!(r["result"]["isError"], true, "{r}");
    // unknown disk lists the valid ones
    let r = m.call("disk_history", json!({"disk": 999}));
    assert_eq!(r["result"]["isError"], true);
    assert!(r["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("valid disks"));
    // parameter validation and protocol errors
    assert_eq!(
        m.call("disk_history", json!({"disk": 0, "seconds": 99999}))["error"]["code"],
        -32602
    );
    assert_eq!(m.call("no_such_tool", json!({}))["error"]["code"], -32602);
    assert_eq!(
        m.request("no/such/method", json!({}))["error"]["code"],
        -32601
    );
    // garbage and a batch do not break the session
    m.send_raw("this is not json");
    assert_eq!(m.read()["error"]["code"], -32700);
    m.send_raw(r#"[{"jsonrpc":"2.0","id":1,"method":"ping"}]"#);
    assert_eq!(m.read()["error"]["code"], -32600);
    assert_eq!(m.request("ping", json!({}))["result"], json!({}));
    assert!(m.finish().success());
}

#[test]
fn mcp_survives_an_oversized_line_and_keeps_serving() {
    let mut m = Mcp::start(&[]);
    m.handshake();
    m.send_raw(&"x".repeat(2 * 1024 * 1024));
    let r = m.read();
    assert!(r["error"]["code"].is_number(), "{r}");
    assert_eq!(m.request("ping", json!({}))["result"], json!({}));
    assert!(m.finish().success());
}

#[test]
fn mcp_full_paths_need_the_explicit_flag() {
    let mut m = Mcp::start(&["--allow-full-paths"]);
    m.handshake();
    let status = text_of(&m.call("get_status", json!({})));
    assert_eq!(status["privacy"]["full_paths_allowed"], true, "{status}");
    let r = m.call("top_files", json!({"disk": 0, "paths": "full"}));
    // allowed now: either data or "unknown disk", but never the permission error
    let text = r["result"]["content"][0]["text"].as_str().unwrap_or("");
    assert!(!text.contains("full paths were refused"), "{r}");
    assert!(m.finish().success());
}

#[test]
fn mcp_hide_process_names_is_reported() {
    let mut m = Mcp::start(&["--hide-process-names"]);
    m.handshake();
    let status = text_of(&m.call("get_status", json!({})));
    assert_eq!(status["privacy"]["process_names"], false, "{status}");
    assert!(m.finish().success());
}

// ---- the bridge: a fake "elevated app" serves data, the real `diskwatch mcp` reads it ----

mod bridge {
    use super::*;
    use diskwatch_core::aggregate::{FileRow, ProcessRow};
    use diskwatch_core::report::{DiskReport, PathDetail, Report};
    use diskwatch_core::watch::Alert;
    use diskwatch_core::Counters;
    use diskwatch_ipc::{BridgeLimits, BridgeProvider, BridgeServer};
    use std::sync::{Arc, Mutex};

    struct Fake;

    impl BridgeProvider for Fake {
        fn report(&self, window_secs: u64) -> Report {
            let counters = Counters {
                read_bytes: 5_000_000,
                read_ops: 50,
                ..Counters::default()
            };
            Report {
                window_secs,
                etw_available: true,
                disks: vec![DiskReport {
                    reconcile: None,
                    volumes: Vec::new(),
                    disk: 7,
                    label: "Z:".into(),
                    read_bps: 1_000_000.0,
                    write_bps: 2_000_000.0,
                    queue: 0.5,
                    latency_ms: 1.5,
                    active_percent: Some(12.0),
                    free_bytes: Some(10),
                    total_bytes: Some(100),
                    history: vec![(1.0, 2.0); 30],
                    top_processes: vec![ProcessRow {
                        pid: 4360,
                        process: Arc::from("svchost.exe"),
                        counters,
                    }],
                    top_files: vec![FileRow {
                        path: Arc::from(r"Z:\Secret Projects\plan.mkv"),
                        pid: 4360,
                        process: Arc::from("svchost.exe"),
                        counters,
                    }],
                }],
                ..Report::default()
            }
        }
        fn alerts(&self) -> Vec<Alert> {
            Vec::new()
        }
        fn status(&self) -> String {
            "fake elevated app".into()
        }
    }

    fn unique_pipe(tag: &str) -> String {
        format!(r"\\.\pipe\diskwatch-e2e-{tag}-{}", std::process::id())
    }

    fn start(tag: &str, limits: BridgeLimits) -> (BridgeServer, String, Arc<Mutex<BridgeLimits>>) {
        let name = unique_pipe(tag);
        let shared = Arc::new(Mutex::new(limits));
        let server = BridgeServer::start_named(&name, Arc::new(Fake), Arc::clone(&shared))
            .expect("start the fake bridge server");
        (server, name, shared)
    }

    fn mcp_via(name: &str, extra: &[&str]) -> Mcp {
        Mcp::start_env(extra, &[("DISKWATCH_BRIDGE_PIPE", name)])
    }

    #[test]
    fn mcp_reads_the_app_data_through_the_bridge_and_honours_the_ceiling() {
        let (server, name, limits) = start("ceiling", BridgeLimits::default());
        let mut m = mcp_via(&name, &[]);
        m.handshake();

        let status = text_of(&m.call("get_status", json!({})));
        assert_eq!(status["etw_available"], true, "{status}");
        assert_eq!(server.connections(), 1);

        let disks = text_of(&m.call("list_disks", json!({})));
        assert_eq!(disks["disks"][0]["disk"], 7, "{disks}");
        // the app's default ceiling hides the file names, and the answer says so
        let files = text_of(&m.call("top_files", json!({"disk": 7})));
        let note = files["note"].as_str().unwrap_or_default();
        assert!(
            note.contains("withheld by the running diskwatch app"),
            "{files}"
        );

        // ceiling: no file names by default, whatever the agent asks for
        let dump =
            text_of(&m.call("top_files", json!({"disk": 7, "paths": "extension"}))).to_string();
        assert!(!dump.contains("Secret") && !dump.contains("plan"), "{dump}");
        let p = text_of(&m.call("top_processes", json!({"disk": 7}))).to_string();
        assert!(p.contains("svchost.exe"), "{p}");

        // the user raises the ceiling to extensions: it applies to the next request
        limits.lock().unwrap().paths = PathDetail::Extension;
        let dump =
            text_of(&m.call("top_files", json!({"disk": 7, "paths": "extension"}))).to_string();
        assert!(dump.contains(".mkv"), "{dump}");
        assert!(!dump.contains("Secret") && !dump.contains("plan"), "{dump}");

        // the agent cannot go beyond the ceiling even when the MCP side allows full paths
        let mut m2 = mcp_via(&name, &["--allow-full-paths"]);
        m2.handshake();
        let dump = text_of(&m2.call("top_files", json!({"disk": 7, "paths": "full"}))).to_string();
        assert!(
            !dump.contains("Secret") && !dump.contains("plan.mkv"),
            "ceiling bypassed: {dump}"
        );
        assert!(m2.finish().success());
        assert!(m.finish().success());
    }

    #[test]
    fn mcp_hides_process_names_when_the_ceiling_says_so() {
        let (_server, name, _limits) = start(
            "names",
            BridgeLimits {
                paths: PathDetail::None,
                process_names: false,
            },
        );
        let mut m = mcp_via(&name, &[]);
        m.handshake();
        let p = text_of(&m.call("top_processes", json!({"disk": 7}))).to_string();
        assert!(!p.contains("svchost"), "{p}");
        assert!(p.contains("process-1"), "{p}");
        assert!(m.finish().success());
    }

    #[test]
    fn mcp_without_a_bridge_falls_back_to_local_data() {
        // nothing serves this name: the MCP process must still work on its own
        let mut m = mcp_via(&unique_pipe("nobody"), &[]);
        m.handshake();
        let status = text_of(&m.call("get_status", json!({})));
        assert!(status["disk_count"].as_u64().unwrap() >= 1, "{status}");
        assert!(m.finish().success());
    }

    #[test]
    fn no_bridge_flag_ignores_a_running_app() {
        let (_server, name, _limits) = start("nobridge", BridgeLimits::default());
        let mut m = Mcp::start_env(&["--no-bridge"], &[("DISKWATCH_BRIDGE_PIPE", &name)]);
        m.handshake();
        let disks = text_of(&m.call("list_disks", json!({}))).to_string();
        assert!(!disks.contains("\"disk\":7"), "data must be local: {disks}");
        assert!(m.finish().success());
    }
}

#[test]
fn watch_log_flags_conflict_and_never_log_without_an_alert() {
    let out = run(&["watch", "--no-log", "--log", "x.jsonl"]);
    assert!(!out.status.success());
    let out = run(&["watch", "--no-log", "--log-paths"]);
    assert!(!out.status.success());
    // A short run raises no alert, so it must not create the log folder or file.
    let dir = std::env::temp_dir().join(format!("diskwatch-e2e-log-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let file = dir.join("alerts.jsonl");
    let _ = run(&["watch", "--duration", "1", "--log", file.to_str().unwrap()]);
    assert!(!dir.exists(), "no alert, so no log");
}

#[test]
fn watch_threshold_flags_are_validated_before_tracing_starts() {
    // Exit code 2 with our message (not 1 with the "administrator" message) proves the check
    // runs before any ETW start, elevated or not.
    for args in [
        &["watch", "--warn-mib-s", "0"][..],
        &["watch", "--warn-mib-s", "-3"][..],
        &["watch", "--warn-mib-s", "30", "--crit-mib-s", "5"][..],
        &["watch", "--repeat-read-mib", "0"][..],
        &["watch", "--repeat-read-mib", "18446744073709551615"][..],
    ] {
        let o = run(args);
        assert_eq!(o.status.code(), Some(2), "{args:?}");
        let err = String::from_utf8_lossy(&o.stderr);
        assert!(err.contains("--"), "{args:?}: {err}");
        assert!(!err.contains("administrator"), "{args:?}: {err}");
    }
}

#[test]
fn expected_conditions_are_not_written_to_the_error_log() {
    // Not elevated is guidance for the user, not an application error; a normal `disks` run
    // and the argument errors must leave no errors.jsonl behind.
    let _ = run(&["disks"]);
    let _ = run(&["top", "--iterations", "1"]);
    let _ = run(&["--no-error-log", "disks"]);
    let file = log_dir().join("errors.jsonl");
    assert!(
        !file.exists(),
        "unexpected error log {file:?}:\n{}",
        std::fs::read_to_string(&file).unwrap_or_default()
    );
}

#[test]
fn a_malformed_filter_is_rejected_with_exit_code_2_before_anything_starts() {
    for cmd in ["top", "export"] {
        for bad in ["size~5", "pid=abc", "pid~1", "\"open", "pname="] {
            let o = run(&[cmd, "--filter", bad]);
            assert_eq!(o.status.code(), Some(2), "{cmd} {bad}");
            let err = String::from_utf8_lossy(&o.stderr);
            assert!(err.contains("invalid filter"), "{cmd} {bad}: {err}");
            assert!(err.contains("term 1"), "{cmd} {bad}: {err}");
        }
    }
}

#[test]
fn help_documents_the_filter_flag() {
    for cmd in ["top", "export"] {
        let h = String::from_utf8_lossy(&run(&[cmd, "--help"]).stdout).to_string();
        assert!(h.contains("--filter"), "{cmd}: {h}");
        assert!(h.contains("pid=1234") && h.contains("pname"), "{cmd}: {h}");
        // the old flags are still there
        assert!(
            h.contains("--process") && h.contains("--path"),
            "{cmd}: {h}"
        );
    }
}

// ---- D72: top / tui views, run, compare, watch presets ----

fn stderr_of(o: &std::process::Output) -> String {
    String::from_utf8_lossy(&o.stderr).to_string()
}

#[test]
fn help_documents_the_new_commands_and_flags() {
    let help = |args: &[&str]| String::from_utf8_lossy(&run(args).stdout).to_string();
    let main = help(&["--help"]);
    assert!(main.contains("run") && main.contains("compare"), "{main}");
    let top = help(&["top", "--help"]);
    for flag in ["--active-only", "--cumulative", "-n,", "-d,"] {
        assert!(top.contains(flag), "{flag}: {top}");
    }
    let tui = help(&["tui", "--help"]);
    assert!(
        tui.contains("--active-only") && tui.contains("--cumulative"),
        "{tui}"
    );
    let watch = help(&["watch", "--help"]);
    assert!(
        watch.contains("--preset") && watch.contains("--list-presets"),
        "{watch}"
    );
}

#[test]
fn top_with_the_new_flags_reaches_the_collector_start() {
    if elevated() {
        return; // it would really start tracing
    }
    let o = run(&[
        "top",
        "-n",
        "1",
        "-d",
        "100ms",
        "--cumulative",
        "--active-only",
    ]);
    assert_eq!(o.status.code(), Some(1));
    assert!(stderr_of(&o).contains("administrator"), "{}", stderr_of(&o));
}

#[test]
fn run_starts_the_command_only_with_administrator_rights_and_passes_its_exit_code() {
    // The command is diskwatch itself: `watch --list-presets` prints and exits 0, an unknown
    // command exits 2.
    let ok = run(&["run", "--", EXE, "watch", "--list-presets"]);
    let failing = run(&["run", "--count", "0", "--", EXE, "no-such-command"]);
    let out = String::from_utf8_lossy(&ok.stdout);
    if elevated() {
        assert_eq!(ok.status.code(), Some(0), "{}", stderr_of(&ok));
        assert!(out.contains("low-free-space"), "{out}");
        let err = stderr_of(&ok);
        assert!(err.contains("== diskwatch run"), "{err}");
        assert!(err.contains("runs with Administrator rights"), "{err}");
        assert_eq!(failing.status.code(), Some(2), "{}", stderr_of(&failing));
    } else {
        for o in [&ok, &failing] {
            assert_eq!(o.status.code(), Some(1));
            let err = stderr_of(o);
            assert!(err.contains("administrator"), "{err}");
            assert!(err.contains("not started"), "{err}");
            assert!(!err.contains("no-such-command"), "the command ran: {err}");
        }
        assert!(out.is_empty(), "the command ran: {out}");
    }
}

#[test]
fn run_rejects_a_missing_command_and_batch_files_before_anything_starts() {
    for args in [
        &["run"][..],
        &["run", "--"][..],
        &["run", EXE][..],
        &["run", "--", "build.bat"][..],
        &["run", "--", "build.CMD", "a&b"][..],
    ] {
        let o = run(args);
        assert_eq!(o.status.code(), Some(2), "{args:?}: {}", stderr_of(&o));
        assert!(!stderr_of(&o).contains("administrator"), "{args:?}");
    }
}

#[test]
fn run_help_warns_about_administrator_rights() {
    let o = run(&["run", "--help"]);
    let help = String::from_utf8_lossy(&o.stdout)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    assert!(
        help.contains("every process it starts run with Administrator rights"),
        "{help}"
    );
}

#[test]
fn run_does_not_look_for_a_bare_name_next_to_diskwatch() {
    // `diskwatch.exe` is in the folder of the binary under test and in no folder of this PATH.
    // The lookup comes before tracing, so the answer is the same with and without rights.
    let o = Command::new(EXE)
        .args(["run", "--", "diskwatch", "version"])
        .env("PATH", "")
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(127), "{}", stderr_of(&o));
    let err = stderr_of(&o);
    assert!(err.contains("not found in System32 or PATH"), "{err}");
}

/// A folder of its own for one test, removed at the end.
struct Scratch(std::path::PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let p = std::env::temp_dir().join(format!("diskwatch-e2e-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).expect("scratch folder");
        Scratch(p)
    }

    fn file(&self, name: &str, content: &str) -> String {
        let p = self.0.join(name);
        std::fs::write(&p, content).expect("write");
        p.to_str().expect("utf-8 path").to_string()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn capture(read: u64, paths: bool) -> String {
    let files = if paths {
        json!([{"path": "X:\\sample\\data.bin", "pid": 1, "process": "demo.exe",
                "counters": {"read_bytes": read, "write_bytes": 0}}])
    } else {
        json!([])
    };
    json!({
        "window_secs": 10, "paths_included": paths, "summary": true,
        "lost_events": 0, "late_dropped": 0,
        "disks": [{
            "disk": 0, "volume": null, "volumes": [], "history": [], "files": files,
            "totals": {"read_bytes": read, "write_bytes": 0},
            "processes": [{"pid": 1, "process": "demo.exe",
                           "counters": {"read_bytes": read, "write_bytes": 0}}],
        }],
    })
    .to_string()
}

#[test]
fn compare_prints_the_changes_between_two_captures() {
    let dir = Scratch::new("compare");
    let a = dir.file("a.json", &capture(1024, true));
    let b = dir.file("b.json", &capture(3072, true));
    let o = run(&["compare", &a, &b]);
    assert_eq!(o.status.code(), Some(0), "{}", stderr_of(&o));
    let out = String::from_utf8_lossy(&o.stdout);
    for want in [
        "== Disks",
        "== Processes",
        "== Files",
        "demo.exe",
        "data.bin",
        "+2.0 KB",
    ] {
        assert!(out.contains(want), "{want}: {out}");
    }
    let c = dir.file("c.json", &capture(3072, false));
    let out = String::from_utf8_lossy(&run(&["compare", &a, &c]).stdout).to_string();
    assert!(out.contains("Files are not compared"), "{out}");
    assert!(!out.contains("data.bin"), "{out}");
}

#[test]
fn compare_rejects_bad_input_with_a_message() {
    let dir = Scratch::new("compare-bad");
    let good = dir.file("good.json", &capture(1, false));
    let deep = format!("{}{}", "[".repeat(100_000), "]".repeat(100_000));
    for (name, content, want) in [
        ("broken.json", "{\"disks\":", "not valid JSON"),
        ("empty.json", "{}", "missing"),
        ("deep.json", deep.as_str(), "nested deeper"),
        ("x.csv", "disk,kind,name\n", "CSV"),
    ] {
        let bad = dir.file(name, content);
        for args in [["compare", &good, &bad], ["compare", &bad, &good]] {
            let o = run(&args);
            assert_eq!(o.status.code(), Some(1), "{name}");
            let err = stderr_of(&o);
            assert!(err.contains(want) && err.contains(name), "{name}: {err}");
            assert!(o.stdout.is_empty(), "{name}");
        }
    }
    let missing = dir.0.join("missing.json");
    let o = run(&["compare", &good, missing.to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(1));
    assert!(stderr_of(&o).contains("cannot open"), "{}", stderr_of(&o));
    assert_eq!(run(&["compare", &good]).status.code(), Some(2));
}

#[test]
fn watch_lists_the_presets_without_tracing() {
    let o = run(&["watch", "--list-presets"]);
    assert_eq!(o.status.code(), Some(0), "{}", stderr_of(&o));
    let out = String::from_utf8_lossy(&o.stdout);
    for name in ["low-free-space", "long-queue", "busy-disk"] {
        assert!(out.contains(name), "{name}: {out}");
    }
}

#[test]
fn watch_preset_values_are_validated_before_tracing_starts() {
    for args in [
        &["watch", "--preset", "nope"][..],
        &["watch", "--min-free-percent", "0"][..],
        &["watch", "--min-free-percent", "101"][..],
        &["watch", "--queue-length", "-1"][..],
        &["watch", "--preset", "busy-disk", "--busy-percent", "NaN"][..],
        &["watch", "--preset", "busy-disk", "--sustain-secs", "1"][..],
        &["watch", "--sustain-secs", "60"][..],
    ] {
        let o = run(args);
        assert_eq!(o.status.code(), Some(2), "{args:?}: {}", stderr_of(&o));
        assert!(!stderr_of(&o).contains("administrator"), "{args:?}");
    }
    if !elevated() {
        let o = run(&["watch", "--preset", "low-free-space", "--duration", "1"]);
        assert_eq!(o.status.code(), Some(1));
        assert!(stderr_of(&o).contains("administrator"), "{}", stderr_of(&o));
    }
}

// ---------------------------------------------------------------------------------------------
// The elevated helper (D75). Nothing here starts a helper through Windows or raises a prompt:
// the subcommand is run directly, with arguments it must refuse.

#[test]
fn the_collector_without_a_pinned_client_is_refused_by_the_arguments() {
    let o = run(&["collector"]);
    assert_eq!(o.status.code(), Some(2));
    let text = String::from_utf8_lossy(&o.stderr).into_owned();
    for flag in ["--pipe-id", "--client-pid", "--client-start"] {
        assert!(text.contains(flag), "{flag}: {text}");
    }
}

#[test]
fn the_collector_serves_neither_without_rights_nor_a_stranger_and_writes_no_file() {
    let logs = std::env::temp_dir().join(format!("diskwatch-e2e-collector-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&logs);
    // This test process is not diskwatch (and the start time is wrong): an elevated runner
    // rejects it before there is a pipe or a trace.
    let o = Command::new(EXE)
        .env("DISKWATCH_LOG_DIR", &logs)
        .args(["collector", "--pipe-id", "0123456789abcdef0123456789abcdef"])
        .args(["--client-pid", &std::process::id().to_string()])
        .args(["--client-start", "1"])
        .output()
        .expect("run diskwatch");
    let text = String::from_utf8_lossy(&o.stdout).into_owned();
    let (code, why) = if elevated() {
        (22, "did not pass the identity checks")
    } else {
        (33, "administrator rights are required")
    };
    assert_eq!(o.status.code(), Some(code), "{text}");
    assert!(text.contains(why), "{text}");
    assert!(!logs.exists(), "the collector writes no file");
}

/// `IMAGE_LOAD_CONFIG_DIRECTORY64::DependentLoadFlags` of a 64-bit executable.
#[cfg(target_env = "msvc")]
fn dependent_load_flags(pe: &[u8]) -> Option<u16> {
    let u16_at = |o: usize| Some(u16::from_le_bytes(pe.get(o..o + 2)?.try_into().ok()?));
    let at = |o: usize| {
        let v = u32::from_le_bytes(pe.get(o..o + 4)?.try_into().ok()?);
        usize::try_from(v).ok()
    };
    let header = at(0x3c)?;
    assert_eq!(pe.get(header..header + 4)?, b"PE\0\0");
    let sections = usize::from(u16_at(header + 6)?);
    let optional = header + 24;
    assert_eq!(u16_at(optional)?, 0x20b, "a 64-bit image");
    // data directory 10: the load configuration
    let rva = at(optional + 112 + 10 * 8)?;
    let table = optional + usize::from(u16_at(header + 20)?);
    let file = (0..sections).find_map(|i| {
        let s = table + i * 40;
        let (size, start, raw) = (at(s + 8)?, at(s + 12)?, at(s + 20)?);
        (rva >= start && rva < start + size).then(|| raw + (rva - start))
    })?;
    assert!(at(file)? >= 80, "the field is inside the structure");
    u16_at(file + 78)
}

#[cfg(target_env = "msvc")]
#[test]
fn the_executable_loads_its_static_dlls_from_system32_only() {
    let image = std::fs::read(EXE).expect("read diskwatch.exe");
    // LOAD_LIBRARY_SEARCH_SYSTEM32
    assert_eq!(dependent_load_flags(&image), Some(0x800));
}
