//! The job object behind `diskwatch run`, with real processes and no administrator rights. A
//! separate test binary: joining a job cannot be undone for the process that does it.

#![cfg(windows)]

use diskwatch::job::JobWatch;
use diskwatch::proctree::{Change, ProcessTree};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Set for the copy of this test binary that plays the command: it starts a grandchild.
const ROLE: &str = "DISKWATCH_JOB_TEST_CHILD";
const NAME: &str = "children_and_grandchildren_are_reported";

#[test]
fn children_and_grandchildren_are_reported() {
    if std::env::var_os(ROLE).is_some() {
        let mut g = Command::new(env!("CARGO_BIN_EXE_diskwatch"))
            .arg("version")
            .stdout(Stdio::null())
            .spawn()
            .expect("start the grandchild");
        println!("\ngrandchild={}", g.id());
        g.wait().expect("wait");
        return;
    }
    let job = JobWatch::attach_current().expect("join a job (needs no administrator rights)");
    let child = Command::new(std::env::current_exe().expect("own path"))
        .args(["--exact", NAME, "--nocapture"])
        .env(ROLE, "1")
        .stdout(Stdio::piped())
        .spawn()
        .expect("start the child");
    let child_pid = child.id();
    let out = child.wait_with_output().expect("wait");
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    let grandchild: u32 = text
        .split("grandchild=")
        .nth(1)
        .and_then(|t| t.split_whitespace().next())
        .and_then(|t| t.parse().ok())
        .unwrap_or_else(|| panic!("no grandchild id in {text}"));

    let mut tree = ProcessTree::new(std::process::id());
    let mut changes = Vec::new();
    let wanted = [
        Change::Started(child_pid),
        Change::Started(grandchild),
        Change::Exited(grandchild),
        Change::Exited(child_pid),
    ];
    let deadline = Instant::now() + Duration::from_secs(30);
    while !wanted.iter().all(|w| changes.contains(w)) {
        assert!(Instant::now() < deadline, "missing messages: {changes:?}");
        if let Some(c) = job.next(100).expect("read the port") {
            tree.apply(c, 1_000);
            changes.push(c);
        }
    }
    let at = |c: Change| changes.iter().position(|x| *x == c);
    for pid in [child_pid, grandchild] {
        assert!(at(Change::Started(pid)) < at(Change::Exited(pid)));
        assert!(tree.owns(pid, 1_000) && !tree.is_running(pid));
    }
    assert!(!tree.owns(std::process::id(), 1_000));
    // everything about them has been read: draining again finds nothing
    job.drain(|c| assert!(!wanted.contains(&c), "{c:?} twice"));
    // an empty port is "nothing yet", not an error
    assert!(matches!(job.next(0), Ok(None)));
    // `drain` alone delivers what arrives, without ever blocking
    let mut later = Command::new(env!("CARGO_BIN_EXE_diskwatch"))
        .arg("version")
        .stdout(Stdio::null())
        .spawn()
        .expect("start another child");
    let pid = later.id();
    later.wait().expect("wait");
    let mut seen = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(30);
    while !seen.contains(&Change::Exited(pid)) {
        assert!(Instant::now() < deadline, "missing messages: {seen:?}");
        job.drain(|c| seen.push(c));
        std::thread::yield_now();
    }
    assert!(seen.contains(&Change::Started(pid)));
}
