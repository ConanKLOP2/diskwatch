//! The window's side of "update from a build folder on this machine" (D114).
//!
//! The user names a folder in Settings; a thread looks in it now and then for a newer build
//! (`diskwatch::update::check`, no network) and the window says so. Installing is a separate act
//! the user confirms: the installer is the installed `diskwatch.exe`, started with the SHA-256 of
//! each file that was shown, while this window closes and is started again.

use diskwatch::update::{self, Candidate};
use diskwatch_core::update_info::{UpdateAnswer, UpdateInfo};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// How often the folder is looked at.
pub const CHECK_EVERY: Duration = Duration::from_secs(30);
/// How often a failed look is repeated while the files stay as they were.
const RETRY_ERROR_EVERY: Duration = Duration::from_secs(300);

/// What the last look found.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub enum Found {
    /// No folder was named: the feature is off.
    #[default]
    Off,
    Checking,
    /// Nothing newer than what is installed.
    Nothing,
    Newer(Candidate),
    Error(String),
}

/// Where this program is installed: the folder an update replaces files in.
pub fn installed_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
        .unwrap_or_default()
}

/// One look: what `folder` (as typed) holds, compared with the install in `installed_dir`.
pub fn look(folder: &str, installed_dir: &Path) -> Found {
    if folder.trim().is_empty() {
        return Found::Off;
    }
    let folder = match update::usable_folder(folder) {
        Ok(f) => f,
        Err(e) => return Found::Error(e),
    };
    match update::check(&folder, installed_dir) {
        Ok(Some(c)) => Found::Newer(c),
        Ok(None) => Found::Nothing,
        Err(e) => Found::Error(e),
    }
}

/// What the user typed and chose in the Settings card.
#[derive(Default, Debug)]
pub struct Ui {
    /// The folder, as typed. Empty = off. Saved with "Remember settings".
    pub folder: String,
    /// "Install" was pressed once and the confirmation is showing.
    pub confirming: bool,
    /// An agent asked for the update through MCP (D115): the same confirmation shows, saying so.
    pub asked_by_agent: bool,
    /// That request was already shown to the user (so it is shown once).
    pub agent_seen: bool,
    /// The last install attempt failed to start: shown under the button.
    pub failed: Option<String>,
}

struct Shared {
    folder: String,
    found: Found,
    /// A look is wanted now (the folder changed).
    due: bool,
    /// An agent asked for the update and the user has not decided yet (D115).
    asked: bool,
}

/// The thread that looks, and what it found.
pub struct Watch {
    shared: Arc<Mutex<Shared>>,
    stop: Arc<AtomicBool>,
}

impl Watch {
    pub fn start(installed_dir: PathBuf) -> Self {
        let shared = Arc::new(Mutex::new(Shared {
            folder: String::new(),
            found: Found::Off,
            due: false,
            asked: false,
        }));
        let stop = Arc::new(AtomicBool::new(false));
        let (s, st) = (Arc::clone(&shared), Arc::clone(&stop));
        std::thread::spawn(move || run(&s, &st, &installed_dir));
        Self { shared, stop }
    }

    /// Tell the thread which folder to look in; a change is looked at at once.
    pub fn set_folder(&self, folder: &str) {
        let Ok(mut s) = self.shared.lock() else {
            return;
        };
        if s.folder != folder {
            s.folder = folder.to_string();
            s.found = if folder.trim().is_empty() {
                Found::Off
            } else {
                Found::Checking
            };
            s.due = true;
        }
    }

    /// What the bridge reads and writes, for the pipe threads.
    pub fn handle(&self) -> Handle {
        Handle(Arc::clone(&self.shared))
    }

    /// Whether an agent's request waits for the user.
    pub fn asked(&self) -> bool {
        self.shared.lock().is_ok_and(|s| s.asked)
    }

    /// The user decided (installed or cancelled): the request is over.
    pub fn clear_asked(&self) {
        if let Ok(mut s) = self.shared.lock() {
            s.asked = false;
        }
    }

    pub fn found(&self) -> Found {
        self.shared
            .lock()
            .map(|s| s.found.clone())
            .unwrap_or_default()
    }
}

/// The part of the watch an agent can reach through the bridge (D115): the state, in words, and
/// a request that only makes the window ask the user.
#[derive(Clone)]
pub struct Handle(Arc<Mutex<Shared>>);

impl Handle {
    pub fn info(&self) -> UpdateInfo {
        let Ok(s) = self.0.lock() else {
            return UpdateInfo::off();
        };
        let (state, files) = match &s.found {
            Found::Off => ("off", Vec::new()),
            Found::Checking => ("checking", Vec::new()),
            Found::Nothing => ("none", Vec::new()),
            Found::Newer(c) => (
                "newer",
                c.parts.iter().map(|p| p.name.to_string()).collect(),
            ),
            Found::Error(_) => ("error", Vec::new()),
        };
        UpdateInfo {
            state: state.to_string(),
            files,
            asked: s.asked,
        }
    }

    /// An agent asks: only a newer build can be asked about, and only once until the user decides.
    pub fn ask(&self) -> UpdateAnswer {
        let Ok(mut s) = self.0.lock() else {
            return UpdateAnswer::Off;
        };
        match &s.found {
            Found::Off => UpdateAnswer::Off,
            Found::Newer(_) if s.asked => UpdateAnswer::AlreadyAsked,
            Found::Newer(_) => {
                s.asked = true;
                UpdateAnswer::Asked
            }
            Found::Checking | Found::Nothing | Found::Error(_) => UpdateAnswer::NothingNewer,
        }
    }
}

impl Drop for Watch {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

/// How the four files that decide an update look from outside: file time (ms since 1970) and size,
/// `None` for a file that is not there. Reads no contents.
pub type Stamp = Vec<Option<(u64, u64)>>;

pub fn stamp(folder: &str, installed_dir: &Path) -> Stamp {
    // A folder that is refused (a share, a mapped drive) is not even asked about: `look` says why.
    let folder = update::usable_folder(folder).ok();
    update::FILES
        .iter()
        .flat_map(|name| {
            [
                folder.as_ref().map(|f| f.join(name)),
                Some(installed_dir.join(name)),
            ]
        })
        .map(|path| {
            let meta = std::fs::metadata(path?).ok()?;
            let ms = meta
                .modified()
                .ok()?
                .duration_since(std::time::UNIX_EPOCH)
                .ok()?;
            Some((u64::try_from(ms.as_millis()).ok()?, meta.len()))
        })
        .collect()
}

/// Whether the files still look as they did at the last look, so that their contents need not be
/// read and hashed again. A folder the user just changed is always looked at.
pub fn unchanged(seen: Option<&(String, Stamp)>, folder: &str, now: &Stamp, forced: bool) -> bool {
    !forced && seen.is_some_and(|(f, st)| f == folder && st == now)
}

/// Whether a failed look is due again although no file changed: the cause may be passing (a file
/// held by another program). Not every round: a lasting error must not have the files read and
/// hashed every 30 seconds (D116).
fn retry_due(failed: Option<Instant>, now: Instant) -> bool {
    failed.is_some_and(|at| now.saturating_duration_since(at) >= RETRY_ERROR_EVERY)
}

fn run(shared: &Mutex<Shared>, stop: &AtomicBool, installed_dir: &Path) {
    // The first look is forced by `set_folder`, so this start value never delays it.
    let mut last = Instant::now();
    let mut seen: Option<(String, Stamp)> = None;
    // when the last look failed, `None` after one that did not
    let mut failed: Option<Instant> = None;
    while !stop.load(Ordering::Relaxed) {
        std::thread::sleep(Duration::from_millis(250));
        let (folder, forced) = {
            let Ok(mut s) = shared.lock() else {
                return;
            };
            let forced = std::mem::take(&mut s.due);
            let due = forced || last.elapsed() >= CHECK_EVERY;
            if !due || s.folder.trim().is_empty() {
                continue;
            }
            (s.folder.clone(), forced)
        };
        last = Instant::now();
        let now = stamp(&folder, installed_dir);
        if unchanged(seen.as_ref(), &folder, &now, forced) && !retry_due(failed, last) {
            continue;
        }
        seen = Some((folder.clone(), now));
        let found = look(&folder, installed_dir);
        failed = matches!(found, Found::Error(_)).then(Instant::now);
        if let Ok(mut s) = shared.lock() {
            // the folder may have changed while the look was running: that look is for the next turn
            if s.folder == folder {
                s.found = found;
            }
        }
    }
}

/// One argument of a command line, quoted the way Windows splits it again.
pub fn quote(arg: &str) -> String {
    if !arg.is_empty() && !arg.contains([' ', '\t', '"']) {
        return arg.to_string();
    }
    let mut out = String::from("\"");
    let mut slashes = 0usize;
    for c in arg.chars() {
        match c {
            '\\' => slashes = slashes.saturating_add(1),
            '"' => {
                out.push_str(&"\\".repeat(slashes.saturating_mul(2).saturating_add(1)));
                out.push('"');
                slashes = 0;
            }
            _ => {
                out.push_str(&"\\".repeat(slashes));
                out.push(c);
                slashes = 0;
            }
        }
    }
    // backslashes before the closing quote would escape it
    out.push_str(&"\\".repeat(slashes.saturating_mul(2)));
    out.push('"');
    out
}

/// The arguments of the installer for `found`, closing this window first (`pid`) and opening it
/// again afterwards in `lang`.
pub fn installer_args(folder: &str, found: &Candidate, pid: u32, lang: &str) -> Vec<String> {
    let mut from = folder.trim().trim_end_matches(['\\', '/']).to_string();
    // a drive root keeps its separator: `D:` alone is not an absolute path
    if from.len() == 2 && from.ends_with(':') {
        from.push('\\');
    }
    let mut args = vec![
        "update".to_string(),
        "--from".to_string(),
        from,
        "--install".to_string(),
    ];
    for approval in found.approvals() {
        args.push("--approve".to_string());
        args.push(approval);
    }
    args.extend([
        "--wait-pid".to_string(),
        pid.to_string(),
        "--relaunch-lang".to_string(),
        lang.to_string(),
    ]);
    args
}

/// Start the installer, then the caller closes the window. The installer is the `diskwatch.exe`
/// next to this program, which is not the folder the files come from. Already elevated: it is
/// started as it is; otherwise Windows asks the user. Returns why it could not start.
#[cfg(windows)]
pub fn start_installer(args: &[String]) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    let dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
        .ok_or("cannot tell where this program is")?;
    let installer = dir.join("diskwatch.exe");
    if !installer.is_file() {
        return Err(format!("{} is missing", installer.display()));
    }
    if diskwatch_etw::elevation::is_elevated() {
        // DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP: it must outlive this window
        std::process::Command::new(&installer)
            .args(args)
            .creation_flags(0x0000_0008 | 0x0000_0200)
            .spawn()
            .map(|_| ())
            .map_err(|e| e.to_string())
    } else {
        crate::elevate::run_elevated(
            &installer,
            &args.iter().map(|a| quote(a)).collect::<Vec<_>>().join(" "),
        )
    }
}

#[cfg(not(windows))]
pub fn start_installer(_args: &[String]) -> Result<(), String> {
    Err("updating is only available on Windows".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::atomic::AtomicU32;
    use std::time::SystemTime;

    struct Dir(PathBuf);
    impl Dir {
        fn new() -> Self {
            static N: AtomicU32 = AtomicU32::new(0);
            let p = std::env::temp_dir().join(format!(
                "diskwatch-updater-test-{}-{}",
                std::process::id(),
                N.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&p).unwrap();
            Dir(p)
        }
        fn put(&self, name: &str, body: &[u8], age_secs: u64) {
            let path = self.0.join(name);
            fs::write(&path, body).unwrap();
            let when = SystemTime::now() - Duration::from_secs(age_secs);
            fs::File::options()
                .write(true)
                .open(&path)
                .unwrap()
                .set_modified(when)
                .unwrap();
        }
    }
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn a_look_says_off_nothing_newer_or_why_not() {
        let (build, installed) = (Dir::new(), Dir::new());
        assert_eq!(look("", &installed.0), Found::Off);
        assert_eq!(look("   ", &installed.0), Found::Off);
        assert!(matches!(
            look(r"relative\folder", &installed.0),
            Found::Error(_)
        ));
        let folder = build.0.to_string_lossy().into_owned();
        assert!(
            matches!(look(&folder, &installed.0), Found::Error(e) if e.contains("diskwatch.exe"))
        );
        for name in update::FILES {
            installed.put(name, b"MZ old", 1000);
            build.put(name, b"MZ old", 10);
        }
        assert_eq!(look(&folder, &installed.0), Found::Nothing);
        build.put("diskwatch-gui.exe", b"MZ new", 10);
        match look(&folder, &installed.0) {
            Found::Newer(c) => assert_eq!(c.parts.len(), 1),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_change_of_folder_is_looked_at_and_an_empty_one_switches_off() {
        let (build, installed) = (Dir::new(), Dir::new());
        for name in update::FILES {
            installed.put(name, b"MZ old", 1000);
            build.put(name, b"MZ new", 10);
        }
        let watch = Watch::start(installed.0.clone());
        assert_eq!(watch.found(), Found::Off);
        watch.set_folder(&build.0.to_string_lossy());
        assert_eq!(watch.found(), Found::Checking);
        let start = Instant::now();
        loop {
            if matches!(watch.found(), Found::Newer(_)) {
                break;
            }
            assert!(
                start.elapsed() < Duration::from_secs(20),
                "{:?}",
                watch.found()
            );
            std::thread::sleep(Duration::from_millis(50));
        }
        watch.set_folder("");
        assert_eq!(watch.found(), Found::Off);
    }

    #[test]
    fn an_agent_can_ask_only_about_a_newer_build_and_only_once() {
        let (build, installed) = (Dir::new(), Dir::new());
        let watch = Watch::start(installed.0.clone());
        let handle = watch.handle();
        assert_eq!(handle.info().state, "off");
        assert_eq!(handle.ask(), UpdateAnswer::Off);
        for name in update::FILES {
            installed.put(name, b"MZ same", 1000);
            build.put(name, b"MZ same", 10);
        }
        watch.set_folder(&build.0.to_string_lossy());
        assert_eq!(handle.info().state, "checking");
        let start = Instant::now();
        while handle.info().state == "checking" {
            assert!(start.elapsed() < Duration::from_secs(20));
            std::thread::sleep(Duration::from_millis(50));
        }
        // the same bytes are not newer
        assert_eq!(handle.info().state, "none");
        assert_eq!(handle.ask(), UpdateAnswer::NothingNewer);
        assert!(!watch.asked());
        // a newer one
        build.put("diskwatch-gui.exe", b"MZ newer", 5);
        // a changed text of the folder is looked at at once (the trailing space is ignored)
        watch.set_folder(&format!("{} ", build.0.display()));
        let start = Instant::now();
        while handle.info().state != "newer" {
            assert!(
                start.elapsed() < Duration::from_secs(20),
                "{:?}",
                handle.info()
            );
            std::thread::sleep(Duration::from_millis(50));
        }
        assert_eq!(handle.info().files, ["diskwatch-gui.exe"]);
        assert_eq!(handle.ask(), UpdateAnswer::Asked);
        assert_eq!(handle.ask(), UpdateAnswer::AlreadyAsked);
        assert!(watch.asked() && handle.info().asked);
        watch.clear_asked();
        assert!(!watch.asked());
        assert_eq!(
            handle.ask(),
            UpdateAnswer::Asked,
            "a new request after the decision"
        );
    }

    #[test]
    fn a_refused_folder_is_not_asked_about() {
        let (build, installed) = (Dir::new(), Dir::new());
        build.put("diskwatch.exe", b"MZ new", 10);
        // the same local folder written as a device path: readable, but refused
        let folder = format!(r"\\.\{}", build.0.display());
        assert!(std::fs::metadata(Path::new(&folder).join("diskwatch.exe")).is_ok());
        assert!(stamp(&folder, &installed.0).iter().all(Option::is_none));
    }

    #[test]
    fn contents_are_read_again_only_when_a_file_time_or_size_changed() {
        let (build, installed) = (Dir::new(), Dir::new());
        let folder = build.0.to_string_lossy().into_owned();
        let missing = stamp(&folder, &installed.0);
        assert_eq!(missing.len(), 4);
        assert!(missing.iter().all(Option::is_none), "nothing there yet");
        for name in update::FILES {
            installed.put(name, b"MZ old", 1000);
            build.put(name, b"MZ new", 10);
        }
        let first = stamp(&folder, &installed.0);
        assert!(first.iter().all(Option::is_some));
        assert_eq!(
            first,
            stamp(&folder, &installed.0),
            "asking twice changes nothing"
        );
        let seen = (folder.clone(), first.clone());
        assert!(unchanged(Some(&seen), &folder, &first, false));
        // a folder the user just typed is looked at whatever the files say
        assert!(!unchanged(Some(&seen), &folder, &first, true));
        assert!(!unchanged(None, &folder, &first, false));
        assert!(!unchanged(Some(&seen), "other", &first, false));
        // a rebuilt file (another time) or a longer one is a change
        build.put("diskwatch.exe", b"MZ new", 5);
        assert!(!unchanged(
            Some(&seen),
            &folder,
            &stamp(&folder, &installed.0),
            false
        ));
        let seen = (folder.clone(), stamp(&folder, &installed.0));
        build.put("diskwatch.exe", b"MZ new and longer", 5);
        assert!(!unchanged(
            Some(&seen),
            &folder,
            &stamp(&folder, &installed.0),
            false
        ));
        // so is a change of the installed file
        let seen = (folder.clone(), stamp(&folder, &installed.0));
        installed.put("diskwatch-gui.exe", b"MZ other", 3);
        assert!(!unchanged(
            Some(&seen),
            &folder,
            &stamp(&folder, &installed.0),
            false
        ));
    }

    #[test]
    fn arguments_are_quoted_for_windows() {
        assert_eq!(quote("plain"), "plain");
        assert_eq!(quote(r"C:\Program Files\x"), r#""C:\Program Files\x""#);
        assert_eq!(quote(""), r#""""#);
        assert_eq!(quote(r#"a"b"#), r#""a\"b""#);
        // backslashes at the end must not escape the closing quote
        assert_eq!(quote(r"D:\my build\"), r#""D:\my build\\""#);
    }

    #[test]
    fn the_installer_gets_the_approved_hashes_and_closes_this_window_first() {
        let (build, installed) = (Dir::new(), Dir::new());
        for name in update::FILES {
            installed.put(name, b"MZ old", 1000);
            build.put(name, b"MZ new", 10);
        }
        let Found::Newer(c) = look(&build.0.to_string_lossy(), &installed.0) else {
            panic!("no update");
        };
        let folder = format!(r"{}\", build.0.display());
        let args = installer_args(&folder, &c, 4242, "vi");
        assert_eq!(&args[..2], ["update", "--from"]);
        assert_eq!(args[2], build.0.to_string_lossy(), "no trailing slash");
        assert_eq!(
            installer_args(r"D:\", &c, 1, "en")[2],
            r"D:\",
            "a drive root"
        );
        let at = Instant::now();
        assert!(!retry_due(None, at + RETRY_ERROR_EVERY));
        assert!(!retry_due(Some(at), at + CHECK_EVERY));
        assert!(retry_due(Some(at), at + RETRY_ERROR_EVERY));
        assert_eq!(args.iter().filter(|a| *a == "--approve").count(), 2);
        assert!(args.contains(&c.approvals()[0]));
        let tail = &args[args.len() - 4..];
        assert_eq!(tail, ["--wait-pid", "4242", "--relaunch-lang", "vi"]);
    }
}
