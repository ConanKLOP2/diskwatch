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

fn run(args: &[&str]) -> std::process::Output {
    Command::new(EXE)
        .args(args)
        .output()
        .expect("run diskwatch")
}

/// A running `diskwatch mcp` with line-based, time-limited reads.
struct Mcp {
    child: Child,
    lines: Receiver<String>,
    next_id: i64,
}

impl Mcp {
    fn start(extra: &[&str]) -> Mcp {
        let mut child = Command::new(EXE)
            .arg("mcp")
            .args(extra)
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
fn bad_arguments_fail_cleanly() {
    let o = run(&["top", "--interval", "0s"]);
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("greater than zero"));
    assert!(!run(&["no-such-command"]).status.success());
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
