//! `diskwatch run -- <command> [args]` (D72): start a command, count the file I/O of it and of
//! its descendants while it runs, and print a summary. This module is the pure part (which
//! command is accepted, which events count, what the summary says); the process, job and ETW
//! glue is in the binary. Nothing is written to disk and no shell sees the arguments.

use crate::cumulative::{Cumulative, Scope, FOLDED_NOTE};
use crate::proctree::{Change, ProcessTree, LATE_MS};
use crate::render::{file_totals_table, human_bytes, printable, process_totals_table};
use diskwatch_core::{Config, Counters, Filter, IoEvent, SortBy};
use std::collections::HashMap;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

/// Most rows a summary table may be asked for.
pub const MAX_ROWS: usize = 1_000;

/// A batch file is run by `cmd.exe`, which interprets its arguments: refused, so that `run`
/// never hands arguments to a shell behind the user's back.
pub fn reject_batch_file(program: &OsStr) -> Result<(), String> {
    // Windows ignores trailing dots and spaces of a file name.
    let name = program.to_string_lossy();
    let name = name.trim_end_matches(['.', ' ']).to_ascii_lowercase();
    if name.ends_with(".bat") || name.ends_with(".cmd") {
        return Err(
            "diskwatch run starts programs directly, without a shell; to run a batch file, name \
             the shell yourself: diskwatch run -- cmd /c <file>"
                .to_string(),
        );
    }
    Ok(())
}

/// The program to start. A name with a folder or drive in it is taken as typed. A bare name is
/// looked up in `system_dir`, then in the absolute folders of `path_var`, with `.exe` added when
/// it has no extension. The folder of diskwatch itself and the current folder are not searched
/// (`std::process::Command` would try the former first, and a downloaded diskwatch may sit next
/// to somebody else's `ping.exe`).
pub fn resolve_program(
    program: &OsStr,
    system_dir: Option<&Path>,
    path_var: Option<&OsStr>,
    is_program: impl Fn(&Path) -> bool,
) -> Result<PathBuf, String> {
    let name = program.to_string_lossy();
    if name.contains(['\\', '/', ':']) {
        return Ok(PathBuf::from(program));
    }
    let not_found = || {
        format!(
            "cannot start {}: not found in System32 or PATH; give the full path",
            printable(&name, false)
        )
    };
    if name.is_empty() {
        return Err(not_found());
    }
    let mut file = program.to_os_string();
    if !name.contains('.') {
        file.push(".exe");
    }
    let path_dirs = path_var.into_iter().flat_map(std::env::split_paths);
    system_dir
        .map(Path::to_path_buf)
        .into_iter()
        .chain(path_dirs)
        .filter(|d| d.is_absolute())
        .map(|d| d.join(&file))
        .find(|p| is_program(p))
        .ok_or_else(not_found)
}

/// Whether something that can be started is at `path`. Links are not followed, so that the app
/// execution aliases of the Store are found too.
pub fn program_exists(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| !m.is_dir())
}

/// The exit code when diskwatch was interrupted.
pub const INTERRUPTED: i32 = 130;

/// The last step before the command exists: nothing is started when Ctrl+C was pressed while
/// tracing was starting (the command could not have received it); otherwise the user is told
/// what rights it gets, then `spawn` runs. `None`: not started.
pub fn launch<T>(
    program: &Path,
    interrupts: &AtomicU32,
    mut say: impl FnMut(&str),
    spawn: impl FnOnce() -> T,
) -> Option<T> {
    if interrupts.load(Ordering::SeqCst) > 0 {
        say("interrupted: the command was not started");
        return None;
    }
    say(&format!(
        "warning: {} runs with Administrator rights, and so does every process it starts",
        printable(&program.to_string_lossy(), false)
    ));
    Some(spawn())
}

/// The aggregator of `run` only has to exist: the summary counts through `Session`, so it
/// keeps the shortest history.
pub fn collector_config() -> Config {
    Config {
        history_secs: 1,
        ..Config::default()
    }
}

/// What is collected for one command.
pub struct Session {
    tree: ProcessTree,
    totals: Cumulative,
    /// Events stamped after this are not counted (set once the command has exited).
    cutoff_ms: Option<u64>,
}

impl Session {
    /// `own_pid` is diskwatch's, which shares the job with its child but is not part of it.
    pub fn new(own_pid: u32, started_ms: u64) -> Self {
        Self {
            tree: ProcessTree::new(own_pid),
            totals: Cumulative::new(started_ms),
            cutoff_ms: None,
        }
    }

    pub fn change(&mut self, change: Change, at_ms: u64) {
        self.tree.apply(change, at_ms);
    }

    /// The caller spawned the command itself. The job reports it too, possibly before this call
    /// and even with its exit already read: then nothing is added, or a command that is long
    /// gone would count twice and look alive.
    pub fn command_started(&mut self, pid: u32, at_ms: u64) {
        if !self.tree.knows(pid) {
            self.tree.started(pid, at_ms);
        }
    }

    /// Count `ev` when it belongs to a member of the command's process tree.
    pub fn event(&mut self, ev: &IoEvent) {
        if self.cutoff_ms.is_some_and(|c| ev.ts_ms > c) {
            return;
        }
        if self.tree.owns(ev.pid, ev.ts_ms) {
            self.totals.record(ev);
        }
    }

    /// The command itself exited at `at_ms`: only events delivered shortly after still count.
    pub fn command_exited(&mut self, at_ms: u64) {
        self.cutoff_ms = Some(at_ms.saturating_add(LATE_MS));
    }

    #[cfg(test)]
    fn tree(&self) -> &ProcessTree {
        &self.tree
    }

    #[cfg(test)]
    fn totals(&self) -> &Cumulative {
        &self.totals
    }
}

/// How the command ended, for the first line of the summary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Exited(i32),
    /// The user pressed Ctrl+C twice: diskwatch stopped waiting, the command may still run.
    Abandoned,
}

fn totals_text(c: &Counters) -> String {
    format!(
        "read {} ({} ops), write {} ({} ops)",
        human_bytes(c.read_bytes as f64),
        c.read_ops,
        human_bytes(c.write_bytes as f64),
        c.write_ops
    )
}

/// The summary: how it ended, then per disk its totals, drive letters, top processes and top
/// files (`rows` of each).
pub fn summary(
    s: &Session,
    outcome: Outcome,
    now_ms: u64,
    rows: usize,
    labels: &HashMap<u32, String>,
) -> String {
    let rows = rows.min(MAX_ROWS);
    let secs = s.totals.elapsed_secs(now_ms);
    let how = match outcome {
        Outcome::Exited(code) => format!("command exited with code {code}"),
        Outcome::Abandoned => "stopped waiting; the command was not killed".to_string(),
    };
    let mut out = format!(
        "== diskwatch run: {how} (collected {secs}s, {} processes)\n",
        s.tree.seen()
    );
    let running = s.tree.running();
    if running > 0 {
        out.push_str(&format!(
            "   {running} of them still running: their later I/O is not counted\n"
        ));
    }
    if s.tree.untracked() > 0 {
        out.push_str(&format!(
            "   {} more processes were not tracked: their I/O is missing\n",
            s.tree.untracked()
        ));
    }
    let disks = s.totals.disks();
    if disks.is_empty() {
        out.push_str("no file I/O on a disk was attributed to this command\n");
        return out;
    }
    let mut all = Counters::default();
    for d in &disks {
        all.merge(&s.totals.totals(Scope::Disk(*d)));
    }
    out.push_str(&format!("total: {}\n", totals_text(&all)));
    let filter = Filter::default();
    for d in disks {
        out.push_str(&format!(
            "\n== Disk {d} ({}) {}\n",
            labels.get(&d).map(String::as_str).unwrap_or("?"),
            totals_text(&s.totals.totals(Scope::Disk(d)))
        ));
        for v in s.totals.volumes_of_disk(d) {
            out.push_str(&format!(
                "   {v}  {}\n",
                totals_text(&s.totals.totals(Scope::Volume(&v)))
            ));
        }
        if rows > 0 {
            out.push_str(&process_totals_table(&s.totals.processes(
                Scope::Disk(d),
                SortBy::Bytes,
                rows,
                &filter,
            )));
            out.push_str(&file_totals_table(
                &s.totals.files(Scope::Disk(d), SortBy::Bytes, rows, &filter),
                50,
            ));
            if s.totals.merged(Scope::Disk(d)) {
                out.push_str(&format!("   {FOLDED_NOTE}\n"));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use diskwatch_core::IoKind;
    use std::sync::Arc;

    #[test]
    fn batch_files_are_refused_however_they_are_spelled() {
        for bad in [
            "x.bat",
            "X.CMD",
            r"C:\dir\a.Bat",
            "a.cmd. ",
            "a.bat...",
            ".cmd",
        ] {
            let e = reject_batch_file(OsStr::new(bad)).unwrap_err();
            assert!(e.contains("cmd /c"), "{bad}: {e}");
        }
        for ok in ["cmd", "cmd.exe", "build", "a.bat.exe", "bat", r"C:\x.cmd\y"] {
            assert!(reject_batch_file(OsStr::new(ok)).is_ok(), "{ok}");
        }
    }

    #[cfg(windows)]
    fn resolved(program: &str, path_var: &str, there: &[&str]) -> Result<PathBuf, String> {
        resolve_program(
            OsStr::new(program),
            Some(Path::new(r"C:\Windows\System32")),
            Some(OsStr::new(path_var)),
            |p| there.iter().any(|t| Path::new(t) == p),
        )
    }

    #[cfg(windows)]
    #[test]
    fn bare_names_come_from_system32_then_the_path() {
        let there = [
            r"C:\Windows\System32\ping.exe",
            r"C:\tools\ping.exe",
            r"C:\tools\git.exe",
            r"C:\more\git.exe",
            r"C:\more\a.com",
            r"rel\only.exe",
            r"\rooted\only.exe",
        ];
        let path = r#"rel;.;;\rooted;"C:\tools";C:\more"#;
        let ok = |name: &str| resolved(name, path, &there).unwrap();
        assert_eq!(ok("ping"), Path::new(r"C:\Windows\System32\ping.exe"));
        assert_eq!(ok("git"), Path::new(r"C:\tools\git.exe"));
        assert_eq!(ok("git.exe"), Path::new(r"C:\tools\git.exe"));
        assert_eq!(ok("a.com"), Path::new(r"C:\more\a.com"));
        // relative folders of PATH depend on where the user stands: not searched
        for missing in ["only", "nothing", "", "a"] {
            let e = resolved(missing, path, &there).unwrap_err();
            assert!(
                e.contains("not found in System32 or PATH"),
                "{missing}: {e}"
            );
        }
        // a location the user typed is used as it is, found or not
        for typed in [r".\x", r"sub\x.exe", "sub/x", r"C:\x\y.exe", "C:y"] {
            assert_eq!(ok(typed), Path::new(typed));
        }
    }

    #[test]
    fn a_missing_program_name_cannot_drive_the_terminal() {
        let e = resolve_program(OsStr::new("a\u{1b}[2J"), None, None, |_| false).unwrap_err();
        assert!(!e.contains('\u{1b}'), "{e:?}");
    }

    #[test]
    fn folders_and_missing_files_are_not_programs() {
        let exe = std::env::current_exe().unwrap();
        assert!(program_exists(&exe));
        assert!(!program_exists(exe.parent().unwrap()));
        assert!(!program_exists(&exe.with_file_name("no-such-program.exe")));
    }

    #[test]
    fn the_rights_are_said_before_the_command_starts() {
        let log = std::cell::RefCell::new(Vec::new());
        let got = launch(
            Path::new("tool\u{7}.exe"),
            &AtomicU32::new(0),
            |m| log.borrow_mut().push(m.to_string()),
            || {
                log.borrow_mut().push("spawn".to_string());
                7
            },
        );
        assert_eq!(got, Some(7));
        let log = log.into_inner();
        assert_eq!(log.len(), 2, "{log:?}");
        assert!(
            log[0].contains("tool?.exe runs with Administrator rights"),
            "{log:?}"
        );
        assert_eq!(log[1], "spawn");
    }

    #[test]
    fn ctrl_c_during_start_up_means_the_command_never_starts() {
        for pressed in [1, 2] {
            let mut said = String::new();
            let got = launch(
                Path::new("tool.exe"),
                &AtomicU32::new(pressed),
                |m| said.push_str(m),
                || panic!("the command was started"),
            );
            assert_eq!(got, None::<()>);
            assert_eq!(said, "interrupted: the command was not started");
        }
        assert_eq!(INTERRUPTED, 130);
    }

    fn ev(pid: u32, ts_ms: u64, file: &str, bytes: u64) -> IoEvent {
        IoEvent {
            ts_ms,
            disk: 0,
            pid,
            process: Arc::from(format!("p{pid}.exe")),
            file: Some(Arc::from(file)),
            kind: IoKind::Write,
            bytes,
            latency_us: None,
            volume: Some(Arc::from("C:")),
        }
    }

    /// diskwatch is 1, the command 10, its child 11; 20 is unrelated.
    fn session() -> Session {
        let mut s = Session::new(1, 10_000);
        s.change(Change::Started(1), 10_000);
        s.change(Change::Started(10), 10_000);
        s.change(Change::Started(11), 11_000);
        s
    }

    #[test]
    fn only_the_command_and_its_descendants_are_counted() {
        let mut s = session();
        s.event(&ev(10, 10_500, r"C:\a", 100));
        s.event(&ev(11, 11_500, r"C:\b", 20));
        s.event(&ev(20, 11_500, r"C:\other", 7_000));
        s.event(&ev(1, 11_500, r"C:\self", 9_000));
        assert_eq!(s.totals().totals(Scope::Disk(0)).write_bytes, 120);
    }

    #[test]
    fn the_spawned_command_joins_once_whoever_reports_it_first() {
        let mut s = Session::new(1, 0);
        s.command_started(10, 1_000);
        s.change(Change::Started(10), 1_001);
        assert_eq!((s.tree().seen(), s.tree().running()), (1, 1));
        // a very short command: the job's start and exit are read before the caller reports it
        let mut s = Session::new(1, 0);
        s.change(Change::Started(10), 1_000);
        s.change(Change::Exited(10), 1_010);
        s.command_started(10, 1_000);
        assert_eq!((s.tree().seen(), s.tree().running()), (1, 0));
        s.event(&ev(10, 1_005, r"C:\a", 4));
        assert_eq!(s.totals().totals(Scope::Disk(0)).write_bytes, 4);
    }

    #[test]
    fn a_reused_process_id_is_not_counted() {
        let mut s = session();
        s.change(Change::Exited(11), 12_000);
        s.event(&ev(11, 12_000 + LATE_MS, r"C:\late", 1));
        // the id now belongs to an unrelated process
        s.event(&ev(11, 60_000, r"C:\stranger", 1_000));
        assert_eq!(s.totals().totals(Scope::Disk(0)).write_bytes, 1);
        // and later to a new member of the tree
        s.change(Change::Started(11), 90_000);
        s.event(&ev(11, 90_100, r"C:\again", 2));
        assert_eq!(s.totals().totals(Scope::Disk(0)).write_bytes, 3);
    }

    #[test]
    fn nothing_is_counted_long_after_the_command_exited() {
        let mut s = session();
        s.command_exited(20_000);
        s.change(Change::Exited(10), 20_000);
        // the child 11 keeps running: only its I/O up to the cutoff counts
        s.event(&ev(11, 20_000 + LATE_MS, r"C:\in", 5));
        s.event(&ev(11, 20_001 + LATE_MS, r"C:\out", 500));
        assert_eq!(s.totals().totals(Scope::Disk(0)).write_bytes, 5);
    }

    #[test]
    fn the_summary_says_how_it_ended_and_what_was_moved() {
        let mut s = session();
        s.event(&ev(10, 10_500, r"C:\data\out.bin", 2048));
        s.event(&ev(11, 11_500, r"C:\data\log.txt", 1024));
        s.change(Change::Exited(10), 12_000);
        let labels = HashMap::from([(0, "C:".to_string())]);
        let t = summary(&s, Outcome::Exited(3), 15_000, 10, &labels);
        assert!(
            t.starts_with(
                "== diskwatch run: command exited with code 3 (collected 5s, 2 processes)\n"
            ),
            "{t}"
        );
        assert!(t.contains("1 of them still running"), "{t}");
        assert!(
            t.contains("total: read 0 B (0 ops), write 3.0 KB (2 ops)"),
            "{t}"
        );
        assert!(t.contains("== Disk 0 (C:)") && t.contains("   C:  "), "{t}");
        assert!(
            t.contains("p10.exe") && t.contains(r"C:\data\out.bin"),
            "{t}"
        );
        // one row of each
        let t = summary(&s, Outcome::Exited(0), 15_000, 1, &labels);
        assert!(t.contains("out.bin") && !t.contains("log.txt"), "{t}");
        // no rows: totals only, no file name
        let t = summary(&s, Outcome::Abandoned, 15_000, 0, &labels);
        assert!(t.contains("not killed") && !t.contains("out.bin"), "{t}");
    }

    #[test]
    fn a_summary_whose_small_names_were_folded_says_so() {
        let mut s = session();
        s.event(&ev(10, 10_500, r"C:\one", 1));
        let t = summary(&s, Outcome::Exited(0), 15_000, 5, &HashMap::new());
        assert!(!t.contains(FOLDED_NOTE), "{t}");
        for i in 0..crate::cumulative::KEY_CAP {
            s.event(&ev(10, 10_500, &format!(r"C:\f{i}"), 1));
        }
        let t = summary(&s, Outcome::Exited(0), 15_000, 5, &HashMap::new());
        assert!(t.contains(FOLDED_NOTE) && t.contains("<other>"), "{t}");
        let t = summary(&s, Outcome::Exited(0), 15_000, 0, &HashMap::new());
        assert!(!t.contains(FOLDED_NOTE), "{t}");
    }

    #[test]
    fn a_command_without_io_says_so() {
        let mut s = Session::new(1, 0);
        s.change(Change::Started(10), 0);
        s.change(Change::Exited(10), 100);
        let t = summary(&s, Outcome::Exited(0), 1_000, 10, &HashMap::new());
        assert!(t.contains("no file I/O"), "{t}");
        assert!(!t.contains("still running"), "{t}");
    }

    #[test]
    fn names_with_control_characters_cannot_drive_the_terminal() {
        let mut s = session();
        s.event(&ev(10, 10_500, "C:\\a\u{1b}[2Jb", 1));
        let t = summary(&s, Outcome::Exited(0), 15_000, 5, &HashMap::new());
        assert!(!t.contains('\u{1b}'), "{t:?}");
    }

    #[test]
    fn the_spawned_command_is_a_member_before_the_job_says_so() {
        let mut s = Session::new(1, 0);
        s.command_started(10, 1_000);
        assert_eq!((s.tree().seen(), s.tree().running()), (1, 1));
        s.event(&ev(10, 1_005, r"C:\a", 4));
        assert_eq!(s.totals().totals(Scope::Disk(0)).write_bytes, 4);
    }

    #[test]
    fn processes_beyond_the_tracked_ones_are_reported() {
        let mut s = Session::new(1, 0);
        let max = u32::try_from(crate::proctree::MAX_LIFETIMES).unwrap();
        for pid in 0..max {
            s.change(Change::Started(pid + 10), 0);
        }
        let all = summary(&s, Outcome::Exited(0), 1_000, 0, &HashMap::new());
        assert!(!all.contains("not tracked"), "{all}");
        s.change(Change::Started(max + 10), 0);
        let over = summary(&s, Outcome::Exited(0), 1_000, 0, &HashMap::new());
        assert!(over.contains("1 more processes were not tracked"), "{over}");
    }

    #[test]
    fn run_keeps_almost_no_history_of_its_own() {
        assert_eq!(collector_config().history_secs, 1);
    }
}
