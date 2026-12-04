//! Real named pipes in this process, with a fake data source. Nothing is elevated, nothing is
//! traced and no helper is ever started: the launcher is a fake that runs the server on a thread.

use super::proto::*;
use super::tests::{row, FakeFeed, Probe};
use super::win::client::{run_client, ClientEvent, ClientPolicy, ClientTiming};
use super::win::launch::{
    drive_allowed, exe_wide, launch_error, launch_request, new_launch_args, on_local_drive, Helper,
    Launcher,
};
use super::win::peer::{owner_sid, random_bytes, same_path, session_of, Process};
use super::win::server::{
    check_client, create_pipe, serve, ClientFacts, ServerPolicy, ServerStatus, ServerTiming,
};
use super::win::{current_user_sid, StopSignal};
use super::wire::{self, parse_hello, parse_poll};
use crate::win::client::open_pipe;
use crate::win::io::wait_millis;
use crate::win::io::{connect, raw, write_all, IoEnd, LineReader, ReadErr};
use crate::win::sec::{collector_sddl, is_elevated, PipeSecurity};
use crate::win::server::wide;
use std::ffi::OsString;
use std::fs::OpenOptions;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{FromRawHandle, OwnedHandle};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc::{channel, Receiver};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::HANDLE;
use windows::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW, ConvertStringSidToSidW, GetSecurityInfo,
    SDDL_REVISION_1, SE_KERNEL_OBJECT,
};
use windows::Win32::Security::{
    DuplicateTokenEx, ImpersonateLoggedOnUser, RevertToSelf, SecurityImpersonation,
    SetTokenInformation, TokenImpersonation, TokenIntegrityLevel, DACL_SECURITY_INFORMATION,
    LABEL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    SID_AND_ATTRIBUTES, TOKEN_ALL_ACCESS, TOKEN_DUPLICATE, TOKEN_MANDATORY_LABEL, TOKEN_QUERY,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

const LONG: Duration = Duration::from_secs(20);

fn me() -> PathBuf {
    std::env::current_exe().unwrap()
}

fn own_sid() -> String {
    current_user_sid().unwrap()
}

fn server_policy() -> ServerPolicy {
    ServerPolicy::for_this_user(&own_sid(), vec![me()]).unwrap()
}

fn client_policy() -> ClientPolicy {
    ClientPolicy {
        owners: vec![own_sid()],
        server_image: me(),
    }
}

fn timing() -> ServerTiming {
    ServerTiming {
        connect: LONG,
        write: LONG,
    }
}

fn client_timing() -> ClientTiming {
    ClientTiming {
        connect: LONG,
        io: LONG,
        poll: Duration::from_millis(20),
    }
}

struct Server {
    end: JoinHandle<ExitReason>,
    status: Receiver<ServerStatus>,
    probe: Arc<Probe>,
    stop: StopSignal,
}

impl Server {
    fn waiting(&self) {
        assert_eq!(self.status.recv_timeout(LONG), Ok(ServerStatus::Waiting));
    }

    fn join(self) -> (ExitReason, Arc<Probe>) {
        let deadline = Instant::now() + LONG;
        while !self.end.is_finished() {
            assert!(Instant::now() < deadline, "the server did not end");
            std::thread::yield_now();
        }
        (self.end.join().unwrap(), self.probe)
    }
}

fn start_with(
    args: &LaunchArgs,
    policy: ServerPolicy,
    timing: ServerTiming,
    rows: &[diskwatch_core::DeltaRow],
) -> Server {
    let (feed, probe) = FakeFeed::new(rows);
    let stop = StopSignal::new().unwrap();
    let (tx, status) = channel();
    let (a, s) = (args.clone(), stop.clone());
    let end = std::thread::spawn(move || {
        serve(&a, &policy, timing, feed, "test", &s, &|st| {
            let _ = tx.send(st);
        })
    });
    Server {
        end,
        status,
        probe,
        stop,
    }
}

fn start(args: &LaunchArgs) -> Server {
    start_with(args, server_policy(), timing(), &[])
}

fn connect_to(args: &LaunchArgs) -> OwnedHandle {
    open_pipe(&args.pipe_name()).expect("the pipe is there")
}

fn send(pipe: &OwnedHandle, line: &str) {
    write_all(
        pipe,
        format!("{line}\n").as_bytes(),
        None,
        Instant::now() + LONG,
    )
    .unwrap();
}

fn answer(pipe: &OwnedHandle, reader: &mut LineReader) -> Option<Vec<u8>> {
    reader
        .read_line(pipe, crate::MAX_LINE_BYTES, LONG, None)
        .ok()
}

fn dropped(p: &Probe) -> bool {
    p.dropped.load(Ordering::SeqCst)
}

fn started(p: &Probe) -> usize {
    p.started.load(Ordering::SeqCst)
}

struct FakeHelper {
    pid: u32,
    code: Arc<AtomicU32>,
}

/// "Still running".
const RUNNING: u32 = u32::MAX;

impl Helper for FakeHelper {
    fn pid(&self) -> u32 {
        self.pid
    }

    fn exit_code(&self) -> Option<u32> {
        Some(self.code.load(Ordering::SeqCst)).filter(|c| *c != RUNNING)
    }
}

fn helper(pid: u32, code: u32) -> Launcher {
    Box::new(move |_| {
        Ok(Box::new(FakeHelper {
            pid,
            code: Arc::new(AtomicU32::new(code)),
        }))
    })
}

fn now_sec() -> u64 {
    diskwatch_core::clock::now_ms() / 1000
}

#[test]
fn a_client_gets_the_rows_and_stopping_it_ends_the_server_with_bye() {
    let args = new_launch_args().unwrap();
    let rows: Vec<_> = (0..3)
        .map(|i| {
            row(
                now_sec(),
                &format!("p{i}.exe"),
                Some("C:\\data\\file"),
                Some("C:"),
            )
        })
        .collect();
    let (tx, server_rx) = channel();
    let served = rows.clone();
    // the "elevated helper": the server on a thread of this process
    let launcher: Launcher = Box::new(move |a| {
        let server = start_with(a, server_policy(), timing(), &served);
        server.waiting();
        let _ = tx.send(server);
        Ok(Box::new(FakeHelper {
            pid: std::process::id(),
            code: Arc::new(AtomicU32::new(RUNNING)),
        }))
    });
    let stop = StopSignal::new().unwrap();
    let mut connected = false;
    let mut got = Vec::new();
    let mut polls = 0;
    let s = stop.clone();
    let fault = run_client(
        &args,
        launcher,
        &client_policy(),
        300,
        client_timing(),
        &stop,
        &mut |e| match e {
            ClientEvent::Connected => connected = true,
            ClientEvent::Data(d) => {
                got.extend(d.rows);
                polls += 1;
                if polls == 8 {
                    s.set();
                }
            }
        },
    );
    assert_eq!(fault, None);
    assert!(connected);
    assert_eq!(got, rows);
    let (end, probe) = server_rx.recv().unwrap().join();
    assert_eq!(end, ExitReason::Bye);
    assert!(dropped(&probe));
    assert_eq!(started(&probe), 1);
}

#[test]
fn a_server_that_ends_is_reported_with_the_reason_of_its_exit_code() {
    for (code, fault) in [
        (RUNNING, Fault::Gone),
        (ExitReason::FeedLost.code(), Fault::TraceLost),
        // a usage error after the hello explains nothing
        (2, Fault::Gone),
    ] {
        let args = new_launch_args().unwrap();
        let (tx, rx) = channel();
        let exit = Arc::new(AtomicU32::new(RUNNING));
        let e = exit.clone();
        let launcher: Launcher = Box::new(move |a| {
            let server = start(a);
            server.waiting();
            let _ = tx.send(server);
            Ok(Box::new(FakeHelper {
                pid: std::process::id(),
                code: e,
            }))
        });
        let stop = StopSignal::new().unwrap();
        let mut server = None;
        let got = run_client(
            &args,
            launcher,
            &client_policy(),
            300,
            client_timing(),
            &stop,
            &mut |ev| {
                if matches!(ev, ClientEvent::Connected) {
                    let s: Server = rx.recv().unwrap();
                    exit.store(code, Ordering::SeqCst);
                    s.stop.set();
                    server = Some(s);
                }
            },
        );
        assert_eq!(got, Some(fault));
        let (end, probe) = server.unwrap().join();
        assert_eq!(end, ExitReason::Stopped);
        assert!(dropped(&probe));
    }
}

#[test]
fn only_the_announced_process_of_this_user_and_session_from_the_right_folder_is_served() {
    let good = new_launch_args().unwrap();
    let folder = me().parent().unwrap().to_path_buf();
    let name = me().file_name().unwrap().to_os_string();
    let mut cases: Vec<(&str, LaunchArgs, ServerPolicy, ExitReason)> = Vec::new();
    let mut add = |what: &'static str,
                   change: &dyn Fn(&mut LaunchArgs, &mut ServerPolicy),
                   end: ExitReason| {
        let (mut a, mut p) = (good.clone(), server_policy());
        change(&mut a, &mut p);
        cases.push((what, a, p, end));
    };
    use ExitReason::{ClientRejected as No, DifferentAccount};
    add("start time", &|a, _| a.client_start += 1, No);
    add("no such process", &|a, _| a.client_pid = u32::MAX - 3, No);
    add(
        "user",
        &|_, p| p.user_sid = "S-1-5-18".into(),
        DifferentAccount,
    );
    add("session", &|_, p| p.session += 1, No);
    add(
        "same name in a subfolder",
        &|_, p| p.client_images = vec![folder.join("sub").join(&name)],
        No,
    );
    add(
        "same name in a sibling folder",
        &|_, p| p.client_images = vec![folder.parent().unwrap().join("other").join(&name)],
        No,
    );
    add(
        "another file in the folder",
        &|_, p| p.client_images = vec![folder.join("diskwatch.exe")],
        No,
    );
    add("nothing allowed", &|_, p| p.client_images.clear(), No);
    for (what, args, policy, end) in cases {
        let server = start_with(&args, policy, timing(), &[]);
        let (got, probe) = server.join();
        assert_eq!(got, end, "{what}");
        assert!(dropped(&probe), "{what}");
        assert_eq!(started(&probe), 0, "{what}");
        assert!(open_pipe(&args.pipe_name()).is_none(), "{what}: no pipe");
    }
}

#[test]
fn the_facts_about_a_client_must_all_be_known_and_acceptable() {
    let policy = server_policy();
    let image: Vec<u16> = me().as_os_str().encode_wide().collect();
    let upper: Vec<u16> = me()
        .to_str()
        .unwrap()
        .to_uppercase()
        .encode_utf16()
        .collect();
    let good = ClientFacts {
        exited: false,
        start: Some(5),
        user_sid: Some(policy.user_sid.clone()),
        session: Some(policy.session),
        integrity: Some(0x2000),
        app_container: Some(false),
        image: Some(image),
    };
    assert_eq!(check_client(&good, &policy, 5), Ok(()));
    let check = |f: &dyn Fn(&mut ClientFacts)| {
        let mut x = good.clone();
        f(&mut x);
        check_client(&x, &policy, 5)
    };
    assert_eq!(check(&|f| f.integrity = Some(0x3000)), Ok(()));
    assert_eq!(check(&|f| f.image = Some(upper.clone())), Ok(()));
    assert_eq!(check(&|f| f.exited = true), Err(ExitReason::ClientGone));
    assert_eq!(
        check(&|f| f.user_sid = None),
        Err(ExitReason::DifferentAccount)
    );
    let no = Err(ExitReason::ClientRejected);
    assert_eq!(check(&|f| f.start = None), no);
    assert_eq!(check(&|f| f.start = Some(6)), no);
    assert_eq!(check(&|f| f.session = None), no);
    assert_eq!(check(&|f| f.integrity = Some(0x1fff)), no);
    assert_eq!(check(&|f| f.integrity = Some(0x1000)), no, "low integrity");
    assert_eq!(check(&|f| f.integrity = None), no);
    assert_eq!(check(&|f| f.app_container = Some(true)), no);
    assert_eq!(check(&|f| f.app_container = None), no);
    assert_eq!(check(&|f| f.image = None), no);
    assert_eq!(check(&|f| f.image = Some(Vec::new())), no);
}

#[test]
fn what_is_known_about_this_process_is_right() {
    let p = Process::open(std::process::id()).unwrap();
    assert!(!p.exited());
    assert_eq!(p.user_sid(), Some(own_sid()));
    let rid = p.integrity().unwrap();
    assert_eq!(rid, if is_elevated() { 0x3000 } else { 0x2000 });
    assert_eq!(p.app_container(), Some(false));
    assert!(session_of(std::process::id()).is_some());
    assert_eq!(session_of(u32::MAX - 3), None);
    let image = p.image_path().unwrap();
    let mine: Vec<u16> = me().as_os_str().encode_wide().collect();
    assert!(same_path(&image, &mine));
    assert!(!same_path(&image, &mine[..mine.len() - 1]));
    assert!(!same_path(&[], &[]));
    assert!(same_path(
        &"C:\\A\\é".encode_utf16().collect::<Vec<_>>(),
        &"c:\\a\\É".encode_utf16().collect::<Vec<_>>()
    ));
    let mut child = sleeper();
    let c = Process::open(child.id()).unwrap();
    assert!(!c.exited());
    assert_ne!(c.creation_time(), p.creation_time());
    child.kill().unwrap();
    child.wait().unwrap();
    assert!(c.exited());
    let (a, b): ([u8; 16], [u8; 16]) = (random_bytes().unwrap(), random_bytes().unwrap());
    assert_ne!(a, b);
}

/// A harmless process of this user that waits for input until it is killed. No window.
fn sleeper() -> Child {
    Command::new(cmd_exe())
        .args(["/d", "/c", "pause"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(0x0800_0000) // CREATE_NO_WINDOW
        .spawn()
        .unwrap()
}

fn cmd_exe() -> PathBuf {
    Path::new(r"C:\Windows\System32\cmd.exe").to_path_buf()
}

fn pinned_to(child: &Child) -> (LaunchArgs, ServerPolicy) {
    let mut args = new_launch_args().unwrap();
    args.client_pid = child.id();
    args.client_start = Process::open(child.id()).unwrap().creation_time().unwrap();
    let mut policy = server_policy();
    policy.client_images = vec![cmd_exe()];
    (args, policy)
}

#[test]
fn another_process_connecting_ends_the_server_and_so_does_the_client_exiting() {
    let mut child = sleeper();
    let (args, policy) = pinned_to(&child);
    let server = start_with(&args, policy.clone(), timing(), &[]);
    server.waiting();
    // this test process is not the pinned one
    let pipe = connect_to(&args);
    let (end, probe) = server.join();
    assert_eq!(end, ExitReason::ClientRejected);
    assert_eq!(started(&probe), 0);
    drop(pipe);

    let (mut args2, policy2) = pinned_to(&child);
    args2.pipe_id = new_launch_args().unwrap().pipe_id;
    let server = start_with(&args2, policy2, timing(), &[]);
    server.waiting();
    child.kill().unwrap();
    child.wait().unwrap();
    let (end, probe) = server.join();
    assert_eq!(end, ExitReason::ClientGone);
    assert!(dropped(&probe));
    // a client that has already gone is not even waited for
    let server = start_with(&args, policy, timing(), &[]);
    let (end, _) = server.join();
    assert!(
        matches!(end, ExitReason::ClientGone | ExitReason::ClientRejected),
        "{end:?}"
    );
}

#[test]
fn nobody_connecting_and_stopping_end_the_wait() {
    let args = new_launch_args().unwrap();
    let server = start_with(
        &args,
        server_policy(),
        ServerTiming {
            connect: Duration::from_millis(450),
            write: LONG,
        },
        &[],
    );
    let begun = Instant::now();
    let (end, probe) = server.join();
    assert_eq!(end, ExitReason::NoClient);
    assert!(begun.elapsed() >= Duration::from_millis(400));
    assert!(dropped(&probe));

    let server = start(&args);
    server.waiting();
    server.stop.set();
    assert_eq!(server.join().0, ExitReason::Stopped);

    let server = start(&args);
    server.waiting();
    let pipe = connect_to(&args);
    assert_eq!(
        server.status.recv_timeout(LONG),
        Ok(ServerStatus::Connected)
    );
    server.stop.set();
    assert_eq!(server.join().0, ExitReason::Stopped);
    drop(pipe);
}

#[test]
fn there_is_one_instance_one_client_and_one_owner_of_the_name() {
    let args = new_launch_args().unwrap();
    let server = start(&args);
    server.waiting();
    let first = connect_to(&args);
    assert!(
        open_pipe(&args.pipe_name()).is_none(),
        "no second connection"
    );
    // a second collector cannot take the name
    let second = start(&args);
    let (end, probe) = second.join();
    assert_eq!(end, ExitReason::NameTaken);
    assert!(dropped(&probe));
    // the client leaving ends the first, which never accepts another
    drop(first);
    let (end, probe) = server.join();
    assert_eq!(end, ExitReason::ClientGone);
    assert!(dropped(&probe));
    assert!(open_pipe(&args.pipe_name()).is_none());
}

#[test]
fn the_conversation_over_a_real_pipe_and_a_violation_that_is_answered() {
    let args = new_launch_args().unwrap();
    let server = start_with(
        &args,
        server_policy(),
        timing(),
        &[row(5, "a.exe", None, None)],
    );
    server.waiting();
    let pipe = connect_to(&args);
    let mut reader = LineReader::new();
    send(&pipe, &hello_line());
    let session = parse_hello(&answer(&pipe, &mut reader).unwrap()).unwrap();
    send(&pipe, &poll_line(session, 1));
    let data = parse_poll(&answer(&pipe, &mut reader).unwrap(), 1, 5000, 300).unwrap();
    assert_eq!(data.rows.len(), 1);
    // a request that is too long: answered, then closed, the feed gone
    send(&pipe, &"x".repeat(MAX_REQUEST_BYTES + 100));
    let refused = answer(&pipe, &mut reader).expect("the refusal is readable");
    assert_eq!(wire::parse_response(&refused), Err(Fault::Refused));
    assert!(answer(&pipe, &mut reader).is_none());
    let (end, probe) = server.join();
    assert_eq!(end, ExitReason::Violation);
    assert!(dropped(&probe));
}

#[test]
fn a_connected_but_silent_client_is_dropped_after_the_hello_deadline() {
    let args = new_launch_args().unwrap();
    let server = start(&args);
    server.waiting();
    let pipe = connect_to(&args);
    let begun = Instant::now();
    // bytes trickling in without ever making a line do not buy time
    while !server.end.is_finished() {
        let _ = write_all(&pipe, b"{", None, Instant::now() + LONG);
        std::thread::sleep(Duration::from_millis(100));
        assert!(begun.elapsed() < LONG);
    }
    let (end, probe) = server.join();
    assert_eq!(end, ExitReason::NoHello);
    assert!(begun.elapsed() >= Duration::from_secs(4));
    assert_eq!(started(&probe), 0);
}

/// Rows whose answer is far larger than the pipe's buffer.
fn large_rows() -> Vec<diskwatch_core::DeltaRow> {
    let long = "f".repeat(30_000);
    (0..100)
        .map(|i| row(5, "a", Some(&format!("{long}{i}")), None))
        .collect()
}

#[test]
fn a_client_that_does_not_read_cannot_hold_the_collector() {
    let args = new_launch_args().unwrap();
    let server = start_with(
        &args,
        server_policy(),
        ServerTiming {
            connect: LONG,
            write: Duration::from_millis(300),
        },
        &large_rows(),
    );
    server.waiting();
    let pipe = connect_to(&args);
    let mut reader = LineReader::new();
    send(&pipe, &hello_line());
    let session = parse_hello(&answer(&pipe, &mut reader).unwrap()).unwrap();
    send(&pipe, &poll_line(session, 1));
    let (end, probe) = server.join();
    assert_eq!(end, ExitReason::WriteStalled);
    assert!(dropped(&probe));
    drop(pipe);
}

#[test]
fn a_large_answer_is_written_to_a_client_that_reads_a_little_late() {
    let args = new_launch_args().unwrap();
    let server = start_with(&args, server_policy(), timing(), &large_rows());
    server.waiting();
    let pipe = connect_to(&args);
    let mut reader = LineReader::new();
    send(&pipe, &hello_line());
    let session = parse_hello(&answer(&pipe, &mut reader).unwrap()).unwrap();
    send(&pipe, &poll_line(session, 1));
    std::thread::sleep(Duration::from_millis(500));
    let line = answer(&pipe, &mut reader).expect("the whole answer");
    assert!(line.len() > 64 * 1024, "larger than the pipe's buffer");
    drop(pipe);
    assert_eq!(server.join().0, ExitReason::ClientGone);
}

#[test]
fn stopping_ends_a_write_that_the_client_does_not_take() {
    let args = new_launch_args().unwrap();
    let server = start_with(&args, server_policy(), timing(), &large_rows());
    server.waiting();
    let pipe = connect_to(&args);
    let mut reader = LineReader::new();
    send(&pipe, &hello_line());
    let session = parse_hello(&answer(&pipe, &mut reader).unwrap()).unwrap();
    send(&pipe, &poll_line(session, 1));
    std::thread::sleep(Duration::from_millis(500));
    server.stop.set();
    let (end, probe) = server.join();
    assert_eq!(end, ExitReason::Stopped);
    assert!(dropped(&probe));
    drop(pipe);
}

#[test]
fn a_client_with_nothing_waiting_pauses_between_polls() {
    let args = new_launch_args().unwrap();
    let (tx, server_rx) = channel();
    let launcher: Launcher = Box::new(move |a| {
        let server = start(a);
        server.waiting();
        let _ = tx.send(server);
        Ok(Box::new(FakeHelper {
            pid: std::process::id(),
            code: Arc::new(AtomicU32::new(RUNNING)),
        }))
    });
    let stop = StopSignal::new().unwrap();
    let s = stop.clone();
    let stopper = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(1500));
        s.set();
    });
    let timing = ClientTiming {
        poll: LONG,
        ..client_timing()
    };
    let mut polls = 0;
    let fault = run_client(
        &args,
        launcher,
        &client_policy(),
        300,
        timing,
        &stop,
        &mut |e| {
            if matches!(e, ClientEvent::Data(_)) {
                polls += 1;
            }
        },
    );
    stopper.join().unwrap();
    assert_eq!(fault, None);
    assert_eq!(polls, 1);
    assert_eq!(server_rx.recv().unwrap().join().0, ExitReason::Bye);
}

#[test]
fn a_pipe_that_appears_late_is_still_found() {
    let args = new_launch_args().unwrap();
    let name = args.pipe_name();
    let late = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(500));
        fake_server(&name, |_, _| None)
    });
    let got = client_against(
        &args,
        &client_policy(),
        helper(std::process::id(), RUNNING),
        client_timing(),
    );
    // found, verified and talked to: the server closes on the first line
    assert_eq!(got, Some(Fault::Gone));
    let (server, _stop) = late.join().unwrap();
    assert_eq!(server.join().unwrap().len(), 1);
}

#[test]
fn the_helper_is_asked_for_elevated_and_nothing_else() {
    let (exe, params, dir) = ([1u16, 0], [2u16, 0], [3u16, 0]);
    let info = launch_request(&exe, &params, &dir);
    assert_eq!(
        usize::try_from(info.cbSize).unwrap(),
        std::mem::size_of_val(&info)
    );
    // keep the process handle, finish before returning, no error boxes
    assert_eq!(info.fMask, 0x40 | 0x100 | 0x400);
    // SAFETY: the verb is a static NUL-terminated string.
    assert_eq!(unsafe { info.lpVerb.to_string() }.unwrap(), "runas");
    assert_eq!(info.lpFile.0, exe.as_ptr());
    assert_eq!(info.lpParameters.0, params.as_ptr());
    assert_eq!(info.lpDirectory.0, dir.as_ptr());
    // SW_SHOWMINNOACTIVE: the helper's window never takes the focus
    assert_eq!(info.nShow, 7);
}

#[test]
fn a_wait_is_never_infinite() {
    assert_eq!(wait_millis(Duration::from_millis(7)), 7);
    let longest = u64::from(u32::MAX);
    for ms in [longest - 1, longest, longest + 1] {
        assert_eq!(wait_millis(Duration::from_millis(ms)), u32::MAX - 1);
    }
    assert_eq!(wait_millis(Duration::MAX), u32::MAX - 1);
}

#[test]
fn the_start_time_is_the_whole_file_time_and_the_console_says_what_happens() {
    let started = Process::open(std::process::id())
        .unwrap()
        .creation_time()
        .unwrap();
    // 2020-01-01 as a FILETIME: both halves are there
    assert!(started > 132_223_104_000_000_000, "{started}");
    assert_eq!(ServerStatus::Waiting.text(), "waiting for the client");
    assert_eq!(ServerStatus::Connected.text(), "client connected");
}

#[test]
fn only_an_existing_local_drive_can_hold_the_helper() {
    let here: Vec<u16> = me().as_os_str().encode_wide().collect();
    assert!(on_local_drive(&here), "the drive this test runs from");
    assert!(!on_local_drive(&[]));
    assert!(!on_local_drive(&[u16::from(b'1'), u16::from(b':'), 0]));
}

// ---------------------------------------------------------------------------------------------
// The pipe's security.

fn descriptor_text(handle: &OwnedHandle) -> String {
    let what = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION;
    let mut sd = PSECURITY_DESCRIPTOR::default();
    // SAFETY: valid handle and out slot; the descriptor is freed below.
    let r = unsafe {
        GetSecurityInfo(
            raw(handle),
            SE_KERNEL_OBJECT,
            what,
            None,
            None,
            None,
            None,
            Some(&mut sd),
        )
    };
    assert_eq!(r.0, 0);
    let mut s = PWSTR::null();
    // SAFETY: `sd` is the descriptor just returned; `s` is a valid out slot.
    unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            sd,
            SDDL_REVISION_1,
            what,
            &mut s,
            None,
        )
    }
    .unwrap();
    // SAFETY: a NUL-terminated wide string from the system.
    let text = unsafe { s.to_string() }.unwrap();
    crate::win::sec::local_free(s.0.cast());
    crate::win::sec::local_free(sd.0);
    text
}

fn own_pipe(name: &str, owner: &str) -> Result<OwnedHandle, ExitReason> {
    let sec = PipeSecurity::from_sddl(&collector_sddl(owner, &own_sid()).unwrap()).unwrap();
    create_pipe(&wide(name).unwrap(), &sec)
}

fn fresh_name() -> String {
    new_launch_args().unwrap().pipe_name()
}

#[test]
fn the_live_pipe_has_the_owner_the_dacl_and_the_explicit_medium_label() {
    let name = fresh_name();
    let _server = own_pipe(&name, &own_sid()).unwrap();
    let client = open_pipe(&name).unwrap();
    assert_eq!(owner_sid(&client), Some(own_sid()));
    let text = descriptor_text(&client);
    assert!(text.contains("(ML;;NWNR;;;ME)"), "{text}");
    assert!(text.contains("D:P(A;;0x12019b;;;"), "{text}");
    assert!(text.contains("(A;;RC;;;OW)"), "{text}");
    assert_eq!(text.matches("(A;").count(), 2, "{text}");
}

#[test]
fn the_sddl_takes_only_plain_sids() {
    assert_eq!(
        collector_sddl("BA", "S-1-5-21-1").unwrap(),
        "O:BAD:P(A;;0x0012019b;;;S-1-5-21-1)(A;;0x00020000;;;OW)S:(ML;;NWNR;;;ME)"
    );
    for (owner, sid) in [
        ("BA", ""),
        ("BA", "S-1)(A;;GA;;;WD"),
        ("WD", "S-1-5-18"),
        ("", "S-1-5-18"),
        ("S-1)", "S-1-5-18"),
    ] {
        assert!(collector_sddl(owner, sid).is_err(), "{owner} {sid}");
    }
}

/// Run `f` on a thread that impersonates a low integrity copy of this process's token.
fn at_low_integrity<R: Send>(f: impl FnOnce() -> R + Send) -> R {
    std::thread::scope(|scope| {
        scope
            .spawn(move || {
                let mut own = HANDLE::default();
                // SAFETY: pseudo process handle and a valid out slot.
                unsafe {
                    OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &mut own)
                }
                .unwrap();
                // SAFETY: just opened, owned by the guard.
                let own = unsafe { OwnedHandle::from_raw_handle(own.0) };
                let mut copy = HANDLE::default();
                // SAFETY: valid token handle and out slot.
                unsafe {
                    DuplicateTokenEx(
                        raw(&own),
                        TOKEN_ALL_ACCESS,
                        None,
                        SecurityImpersonation,
                        TokenImpersonation,
                        &mut copy,
                    )
                }
                .unwrap();
                // SAFETY: just created, owned by the guard.
                let copy = unsafe { OwnedHandle::from_raw_handle(copy.0) };
                let low: Vec<u16> = "S-1-16-4096".encode_utf16().chain([0]).collect();
                let mut sid = PSID::default();
                // SAFETY: NUL-terminated string and valid out slot; freed below.
                unsafe { ConvertStringSidToSidW(PCWSTR(low.as_ptr()), &mut sid) }.unwrap();
                let label = TOKEN_MANDATORY_LABEL {
                    Label: SID_AND_ATTRIBUTES {
                        Sid: sid,
                        Attributes: 0x20, // SE_GROUP_INTEGRITY
                    },
                };
                // SAFETY: `label` and the SID it points to live across the call; lowering the
                // integrity of our own token copy needs no privilege.
                unsafe {
                    SetTokenInformation(
                        raw(&copy),
                        TokenIntegrityLevel,
                        (&raw const label).cast(),
                        u32::try_from(size_of::<TOKEN_MANDATORY_LABEL>() + 12).unwrap(),
                    )
                }
                .unwrap();
                crate::win::sec::local_free(sid.0);
                // SAFETY: an impersonation token; this thread reverts before it ends.
                unsafe { ImpersonateLoggedOnUser(raw(&copy)) }.unwrap();
                let out = f();
                // SAFETY: ends the impersonation started above.
                unsafe { RevertToSelf() }.unwrap();
                out
            })
            .join()
            .unwrap()
    })
}

fn try_open(name: &str, access: u32) -> Result<(), i32> {
    OpenOptions::new()
        .access_mode(access)
        .security_qos_flags(0x0001_0000) // SECURITY_IDENTIFICATION
        .open(name)
        .map(drop)
        .map_err(|e| e.raw_os_error().unwrap_or(0))
}

#[test]
fn a_low_integrity_process_of_the_same_user_cannot_open_the_pipe_even_to_read() {
    const READ: u32 = 0x8000_0000;
    const WRITE: u32 = 0x4000_0000;
    const DENIED: Result<(), i32> = Err(5);
    // FILE_READ_DATA and FILE_WRITE_DATA alone as well as the generic rights
    for access in [READ, WRITE, 0x1, 0x2] {
        let name = fresh_name();
        let _server = own_pipe(&name, &own_sid()).unwrap();
        let low = at_low_integrity(|| try_open(&name, access));
        assert_eq!(low, DENIED, "access {access:#x}");
    }
    // control: the same open at our own integrity works
    for access in [0x1, 0x2] {
        let name = fresh_name();
        let _server = own_pipe(&name, &own_sid()).unwrap();
        assert_eq!(try_open(&name, access), Ok(()), "access {access:#x}");
    }
}

#[test]
fn only_an_administrator_can_make_a_pipe_owned_by_administrators() {
    // This is what the client's owner check rests on. Unelevated the creation itself fails;
    // elevated (the CI runner) it succeeds and the owner is what the client wants.
    let name = fresh_name();
    match own_pipe(&name, "BA") {
        Ok(_server) => {
            assert!(is_elevated());
            let client = open_pipe(&name).unwrap();
            let owner = owner_sid(&client).unwrap();
            let strict = ClientPolicy::strict(Path::new("C:\\x"));
            assert_eq!(owner, "S-1-5-32-544");
            assert!(strict.owners.contains(&owner));
        }
        Err(e) => {
            assert!(!is_elevated());
            assert_eq!(e, ExitReason::Setup);
        }
    }
}

#[test]
fn the_product_policies_name_the_siblings_and_the_administrators() {
    let server = ServerPolicy::strict().unwrap();
    let dir = me().parent().unwrap().to_path_buf();
    assert_eq!(server.owner, "BA");
    assert_eq!(server.user_sid, own_sid());
    assert_eq!(Some(server.session), session_of(std::process::id()));
    assert_eq!(
        server.client_images,
        vec![dir.join("diskwatch.exe"), dir.join("diskwatch-gui.exe")]
    );
    let client = ClientPolicy::strict(&dir);
    assert_eq!(client.owners, ["S-1-5-32-544", "S-1-5-18"]);
    assert_eq!(client.server_image, dir.join("diskwatch.exe"));
    let t = ClientTiming::default();
    assert!(t.poll < IDLE_DEADLINE && t.io >= WRITE_DEADLINE);
    assert_eq!(ServerTiming::default().connect, CONNECT_DEADLINE);
    assert_eq!(ServerTiming::default().write, WRITE_DEADLINE);
}

// ---------------------------------------------------------------------------------------------
// The client against pipes it must not trust, and servers that misbehave.

/// A pipe served by this process: each request line is handed to `reply`; `None` closes.
fn fake_server(
    name: &str,
    mut reply: impl FnMut(usize, &[u8]) -> Option<Vec<u8>> + Send + 'static,
) -> (JoinHandle<Vec<Vec<u8>>>, StopSignal) {
    let pipe = own_pipe(name, &own_sid()).unwrap();
    let stop = StopSignal::new().unwrap();
    let s = stop.clone();
    let t = std::thread::spawn(move || {
        let mut lines = Vec::new();
        let connected = connect(&pipe, s.handle(), Instant::now() + LONG);
        if !matches!(connected, Ok(IoEnd::Done(_))) {
            return lines;
        }
        let mut reader = LineReader::new();
        loop {
            match reader.read_line(&pipe, 4096, LONG, Some(s.handle())) {
                Ok(line) => {
                    let r = reply(lines.len(), &line);
                    lines.push(line);
                    match r {
                        Some(r) if r.is_empty() => {}
                        Some(r) => {
                            let _ = write_all(&pipe, &r, Some(s.handle()), Instant::now() + LONG);
                        }
                        None => return lines,
                    }
                }
                Err(ReadErr::Eof | ReadErr::Stopped) => return lines,
                Err(_) => return lines,
            }
        }
    });
    (t, stop)
}

fn client_against(
    args: &LaunchArgs,
    policy: &ClientPolicy,
    helper: Launcher,
    timing: ClientTiming,
) -> Option<Fault> {
    let stop = StopSignal::new().unwrap();
    let s = stop.clone();
    let mut polls = 0;
    // No server used here is meant to go on answering polls: a client that accepts what it
    // should refuse is stopped, so that the test fails instead of polling forever.
    run_client(args, helper, policy, 300, timing, &stop, &mut |event| {
        if matches!(event, ClientEvent::Data(_)) {
            polls += 1;
            if polls == 20 {
                s.set();
            }
        }
    })
}

#[test]
fn a_pipe_that_cannot_be_verified_gets_not_one_byte() {
    let pid = std::process::id();
    let other_image = ClientPolicy {
        server_image: me().with_file_name("diskwatch.exe"),
        ..client_policy()
    };
    let cases = [
        // the strict owner rule: a pipe of the plain user, which is all a squatter can make
        (
            "owner",
            ClientPolicy {
                owners: ClientPolicy::strict(Path::new("C:\\x")).owners,
                ..client_policy()
            },
            pid,
        ),
        ("server image", other_image, pid),
        ("not the started helper", client_policy(), pid + 4),
    ];
    for (what, policy, helper_pid) in cases {
        let args = new_launch_args().unwrap();
        let (server, _stop) = fake_server(&args.pipe_name(), |_, _| None);
        let got = client_against(&args, &policy, helper(helper_pid, RUNNING), client_timing());
        assert_eq!(got, Some(Fault::Unverified), "{what}");
        assert!(server.join().unwrap().is_empty(), "{what}: nothing sent");
    }
}

#[test]
fn a_misbehaving_server_is_a_fixed_fault() {
    let pid = std::process::id();
    // long enough for the server thread to be waiting before the client gives up: a client
    // that has already closed makes the connect fail, and the server never reads the hello
    let silent = ClientTiming {
        io: Duration::from_secs(3),
        ..client_timing()
    };
    type Reply = fn(usize, &[u8]) -> Option<Vec<u8>>;
    let cases: [(Reply, Fault); 7] = [
        (|_, _| None, Fault::Gone),
        (|_, _| Some(Vec::new()), Fault::TimedOut),
        (|_, _| Some(b"C:\\secret\n".to_vec()), Fault::BadData),
        (
            |_, _| Some(vec![b'x'; crate::MAX_LINE_BYTES + 2]),
            Fault::BadData,
        ),
        (
            |_, _| {
                Some(br#"{"ok":false,"code":"version","protocol":9}"#.iter().chain(b"\n").copied().collect())
            },
            Fault::Version(Some(9)),
        ),
        (
            |n, _| (n == 0).then(|| wire::hello_response("x", 1)),
            Fault::Gone,
        ),
        (
            |n, _| {
                Some(match n {
                    0 => wire::hello_response("x", 1),
                    _ => b"{\"ok\":true,\"seq\":99}\n".to_vec(),
                })
            },
            Fault::BadData,
        ),
    ];
    for (i, (reply, fault)) in cases.into_iter().enumerate() {
        let args = new_launch_args().unwrap();
        let (server, _stop) = fake_server(&args.pipe_name(), reply);
        // only the silent server is meant to run into the deadline: on a loaded machine the
        // others (one sends megabytes) need longer than that
        let timing = if fault == Fault::TimedOut {
            silent
        } else {
            client_timing()
        };
        let got = client_against(&args, &client_policy(), helper(pid, RUNNING), timing);
        assert_eq!(got, Some(fault), "case {i}");
        // the client has closed the pipe, so the server ends by itself, after reading what
        // was sent to it
        let lines = server.join().unwrap();
        assert_eq!(lines[0], hello_line().into_bytes(), "case {i}");
    }
}

#[test]
fn without_a_pipe_the_helper_says_why_or_the_client_gives_up() {
    let args = new_launch_args().unwrap();
    let quick = ClientTiming {
        connect: Duration::from_millis(300),
        ..client_timing()
    };
    let go = |h: Launcher| client_against(&args, &client_policy(), h, quick);
    assert_eq!(go(helper(1, RUNNING)), Some(Fault::TimedOut));
    assert_eq!(
        go(helper(1, ExitReason::DifferentAccount.code())),
        Some(Fault::DifferentAccount)
    );
    assert_eq!(go(helper(1, 0)), Some(Fault::Gone));
    // an older diskwatch.exe that does not know the command
    assert_eq!(go(helper(1, 2)), Some(Fault::Version(None)));
    assert_eq!(go(helper(1, 1)), Some(Fault::Gone));
    assert_eq!(
        go(Box::new(|_| Err(Fault::LaunchCancelled))),
        Some(Fault::LaunchCancelled)
    );
    // asked to stop while waiting: no fault
    let stop = StopSignal::new().unwrap();
    assert!(!stop.is_set());
    stop.set();
    assert!(stop.is_set());
    let got = run_client(
        &args,
        helper(1, RUNNING),
        &client_policy(),
        300,
        client_timing(),
        &stop,
        &mut |_| panic!("no events"),
    );
    assert_eq!(got, None);
}

#[test]
fn a_stop_while_the_feed_prepares_ends_the_server_before_any_trace() {
    let args = new_launch_args().unwrap();
    let server = start(&args);
    server.waiting();
    let stop = server.stop.clone();
    *server.probe.on_prepare.lock().unwrap() = Some(Box::new(move || stop.set()));
    let pipe = connect_to(&args);
    send(&pipe, &hello_line());
    let (end, probe) = server.join();
    assert_eq!(end, ExitReason::Stopped);
    assert_eq!(started(&probe), 0);
    assert!(dropped(&probe));
    assert_eq!(answer(&pipe, &mut LineReader::new()), None);
}

#[test]
fn the_launch_arguments_name_this_process_and_a_new_pipe_every_time() {
    let a = new_launch_args().unwrap();
    let b = new_launch_args().unwrap();
    assert_eq!(a.client_pid, std::process::id());
    assert_eq!(
        Some(a.client_start),
        Process::open(std::process::id()).unwrap().creation_time()
    );
    assert!(a.client_start > 0);
    assert_eq!(parse_pipe_id(&a.pipe_id), Ok(a.pipe_id.clone()));
    assert_ne!(a.pipe_id, b.pipe_id);
}

#[test]
fn the_helper_path_is_passed_exactly_and_only_from_a_drive_letter() {
    let wide_of = |s: &str| -> Vec<u16> { s.encode_utf16().chain([0]).collect() };
    assert_eq!(
        exe_wide(Path::new(r"C:\a b\diskwatch.exe")),
        Ok(wide_of(r"C:\a b\diskwatch.exe"))
    );
    // a name that is not valid UTF-16 stays itself instead of turning into another file
    let mut odd: Vec<u16> = r"d:\x".encode_utf16().collect();
    odd.push(0xd800);
    let got = exe_wide(Path::new(&OsString::from_wide(&odd))).unwrap();
    assert_eq!(&got[..odd.len()], &odd[..]);
    assert_eq!(got.len(), odd.len() + 1);
    for bad in [
        r"diskwatch.exe",
        r"\diskwatch.exe",
        r"C:diskwatch.exe",
        r"C:/x/diskwatch.exe",
        r"1:\diskwatch.exe",
        r"\\server\share\diskwatch.exe",
        r"\\?\C:\diskwatch.exe",
        r"\\.\C:\diskwatch.exe",
        "",
        "C:\\a\0b",
    ] {
        assert_eq!(exe_wide(Path::new(bad)), Err(Fault::BadExePath), "{bad:?}");
    }
    for (kind, target, ok) in [
        (3, r"\Device\HarddiskVolume3", true),
        (2, r"\Device\HarddiskVolume9", true),
        (5, r"\Device\CdRom0", true),
        (6, r"\Device\Ramdisk", true),
        (4, r"\Device\LanmanRedirector\;Z:0\server\share", false),
        (3, r"\??\C:\somewhere", false),
        (0, r"\Device\HarddiskVolume3", false),
        (1, r"\Device\HarddiskVolume3", false),
    ] {
        assert_eq!(drive_allowed(kind, target), ok, "{kind} {target}");
    }
    assert_eq!(launch_error(1223), Fault::LaunchCancelled);
    assert_eq!(launch_error(5), Fault::LaunchFailed);
    assert_eq!(launch_error(2), Fault::LaunchFailed);
}
