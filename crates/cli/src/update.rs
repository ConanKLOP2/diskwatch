//! Updating from a build folder on this machine (D113): find a newer `diskwatch.exe` and
//! `diskwatch-gui.exe` there, and replace the installed ones with exactly the bytes the user
//! approved. Nothing here uses the network.
//!
//! Replacing a program that runs with administrator rights by a file from a folder the user can
//! write to is what makes this dangerous, so the install reads each file once, checks the SHA-256
//! of those very bytes against the one that was shown and approved, and writes those bytes: the
//! file cannot change between the check and the copy.

use diskwatch_core::sha256::{is_sha256_hex, sha256_hex};
use std::fs;
use std::path::{Component, Path, PathBuf, Prefix};

/// The two programs of an install, in the order they are replaced.
pub const FILES: [&str; 2] = ["diskwatch.exe", "diskwatch-gui.exe"];

/// Larger than any real build of the two programs; anything bigger is not one.
const MAX_FILE_BYTES: u64 = 256 * 1024 * 1024;

/// One file of a newer build.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Part {
    pub name: &'static str,
    pub sha256: String,
    pub bytes: u64,
}

/// A build in the folder that differs from, and is newer than, what is installed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    /// The files that differ from the installed ones.
    pub parts: Vec<Part>,
}

impl Candidate {
    /// `name=sha256` of each part: what the user approves and the install checks.
    pub fn approvals(&self) -> Vec<String> {
        self.parts
            .iter()
            .map(|p| format!("{}={}", p.name, p.sha256))
            .collect()
    }
}

fn modified_ms(meta: &fs::Metadata) -> Option<u64> {
    meta.modified()
        .ok()
        .and_then(diskwatch_core::buildinfo::unix_ms)
}

/// Read a file of at most `MAX_FILE_BYTES`, refusing anything else.
fn read_limited(path: &Path) -> Result<Vec<u8>, String> {
    let meta = fs::metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("{} is not a file", path.display()));
    }
    if meta.len() > MAX_FILE_BYTES {
        return Err(format!("{} is too large to be diskwatch", path.display()));
    }
    fs::read(path).map_err(|e| format!("{}: {e}", path.display()))
}

/// A Windows program starts with `MZ`.
fn looks_like_a_program(bytes: &[u8]) -> bool {
    bytes.starts_with(b"MZ")
}

/// Look in `folder` for a build newer than the one installed in `installed_dir`.
/// `Ok(None)`: nothing newer (or the same bytes). An error says why the folder cannot be used.
/// Only a file whose time is later than the installed one is read at all, so asking often is cheap.
pub fn check(folder: &Path, installed_dir: &Path) -> Result<Option<Candidate>, String> {
    let meta = fs::metadata(folder).map_err(|e| format!("{}: {e}", folder.display()))?;
    if !meta.is_dir() {
        return Err(format!("{} is not a folder", folder.display()));
    }
    let same_place = match (fs::canonicalize(folder), fs::canonicalize(installed_dir)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    };
    if same_place {
        return Err("the update folder is the install folder".to_string());
    }
    let mut parts = Vec::new();
    for name in FILES {
        let path = folder.join(name);
        let theirs =
            fs::metadata(&path).map_err(|_| format!("{} holds no {name}", folder.display()))?;
        let time = modified_ms(&theirs).unwrap_or(0);
        let installed = fs::metadata(installed_dir.join(name)).ok();
        let older = installed
            .as_ref()
            .and_then(modified_ms)
            .is_some_and(|mine| time <= mine);
        if older {
            continue;
        }
        let bytes = read_limited(&path)?;
        if !looks_like_a_program(&bytes) {
            return Err(format!("{} is not a Windows program", path.display()));
        }
        let sha256 = sha256_hex(&bytes);
        let same = fs::read(installed_dir.join(name))
            .map(|mine| sha256_hex(&mine) == sha256)
            .unwrap_or(false);
        if same {
            continue;
        }
        parts.push(Part {
            name,
            sha256,
            bytes: bytes.len() as u64,
        });
    }
    Ok((!parts.is_empty()).then_some(Candidate { parts }))
}

/// `name=sha256` as written by `Candidate::approvals`; the name must be one of `FILES`.
pub fn parse_approval(text: &str) -> Result<(&'static str, String), String> {
    let (name, hash) = text
        .split_once('=')
        .ok_or_else(|| format!("expected name=sha256, got {text:?}"))?;
    let name = FILES
        .iter()
        .copied()
        .find(|f| f.eq_ignore_ascii_case(name))
        .ok_or_else(|| format!("{name:?} is not a file of diskwatch"))?;
    if !is_sha256_hex(hash) {
        return Err(format!("{hash:?} is not a SHA-256"));
    }
    Ok((name, hash.to_ascii_lowercase()))
}

/// Replace the installed files named in `approved` by the ones in `folder`, if their bytes still
/// hash to what was approved. Each old file is kept next to the new one as `name.<hash>.old`
/// (as earlier installs did) and put back if a later step fails. Returns the files written.
pub fn install(
    folder: &Path,
    dest: &Path,
    approved: &[(&'static str, String)],
) -> Result<Vec<PathBuf>, String> {
    if approved.is_empty() {
        return Err("nothing was approved".to_string());
    }
    // 1. read and check everything first: a refusal leaves the install untouched
    let mut staged = Vec::new();
    for (name, want) in approved {
        let target = dest.join(name);
        if target.exists() && !target.is_file() {
            return Err(format!("{} is not a file", target.display()));
        }
        let bytes = read_limited(&folder.join(name))?;
        let got = sha256_hex(&bytes);
        if &got != want {
            return Err(format!(
                "{name} changed since it was shown: it is {got}, {want} was approved"
            ));
        }
        if !looks_like_a_program(&bytes) {
            return Err(format!("{name} is not a Windows program"));
        }
        staged.push((*name, bytes));
    }
    // 2. write next to the target, so that the final step is a rename on one volume
    let mut written = Vec::new();
    for (name, bytes) in &staged {
        let new = dest.join(format!("{name}.new"));
        if let Err(e) = fs::write(&new, bytes) {
            for p in &written {
                let _ = fs::remove_file(p);
            }
            let _ = fs::remove_file(&new);
            return Err(format!("{}: {e}", new.display()));
        }
        written.push(new);
    }
    // 3. move the old ones away and the new ones in; undo on a failure
    let mut moved: Vec<(PathBuf, PathBuf)> = Vec::new(); // (old placed here, target)
    for (name, _) in &staged {
        let target = dest.join(name);
        let step = (|| -> Result<(), String> {
            if target.exists() {
                let old_hash = fs::read(&target)
                    .map(|b| sha256_hex(&b))
                    .unwrap_or_default();
                let short = old_hash.get(..7).unwrap_or("unknown");
                let old = dest.join(format!("{name}.{short}.old"));
                let _ = fs::remove_file(&old);
                fs::rename(&target, &old).map_err(|e| format!("{}: {e}", target.display()))?;
                moved.push((old, target.clone()));
            }
            fs::rename(dest.join(format!("{name}.new")), &target)
                .map_err(|e| format!("{}: {e}", target.display()))
        })();
        if let Err(e) = step {
            for (old, target) in moved.iter().rev() {
                let _ = fs::remove_file(target);
                let _ = fs::rename(old, target);
            }
            for p in &written {
                let _ = fs::remove_file(p);
            }
            return Err(e);
        }
    }
    Ok(staged.iter().map(|(name, _)| dest.join(name)).collect())
}

/// Wait until process `pid` has ended, at most `timeout_ms`. True when it ended (or cannot be
/// opened, which means it is gone or not ours to wait for).
#[cfg(windows)]
pub fn wait_for_exit(pid: u32, timeout_ms: u32) -> bool {
    use windows::Win32::Foundation::{CloseHandle, WAIT_TIMEOUT};
    use windows::Win32::System::Threading::{
        OpenProcess, WaitForSingleObject, PROCESS_SYNCHRONIZE,
    };
    // SAFETY: only plain values are passed; the handle that is returned is closed below.
    let Ok(process) = (unsafe { OpenProcess(PROCESS_SYNCHRONIZE, false, pid) }) else {
        return true;
    };
    // SAFETY: `process` is a live handle opened with the right to wait on it.
    let result = unsafe { WaitForSingleObject(process, timeout_ms) };
    // SAFETY: `process` was opened above and is closed exactly once.
    let _ = unsafe { CloseHandle(process) };
    result != WAIT_TIMEOUT
}

/// The folder an update looks in, checked for what can be known without reading it: an absolute
/// path on a local drive (not a share, not a relative path that depends on where we were started).
pub fn usable_folder(path: &str) -> Result<PathBuf, String> {
    let p = PathBuf::from(path.trim());
    if !p.is_absolute() {
        return Err("the update folder must be an absolute path".to_string());
    }
    // Only a drive letter (`D:\` or `\\?\D:\`): no share, `\\?\UNC\` or device path, and no
    // letter that stands for a share. The window looks in this folder again and again.
    let letter = match p.components().next() {
        Some(Component::Prefix(prefix)) => match prefix.kind() {
            Prefix::Disk(letter) | Prefix::VerbatimDisk(letter) => Some(letter),
            _ => None,
        },
        _ => None,
    };
    match letter {
        Some(letter) if !is_network(letter) => Ok(p),
        _ => Err("the update folder must be on a local drive, not a network share".to_string()),
    }
}

/// A drive letter mapped to a network share (asks Windows; nothing goes over the network).
#[cfg(windows)]
fn is_network(letter: u8) -> bool {
    diskwatch_etw::volumes::is_network_letter(letter)
}

#[cfg(not(windows))]
fn is_network(_letter: u8) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::time::{Duration, SystemTime};

    /// A folder of its own under the temp folder, removed when dropped.
    struct Dir(PathBuf);
    impl Dir {
        fn new(tag: &str) -> Self {
            static N: AtomicU32 = AtomicU32::new(0);
            let p = std::env::temp_dir().join(format!(
                "diskwatch-update-test-{}-{}-{tag}",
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
        fn read(&self, name: &str) -> Vec<u8> {
            fs::read(self.0.join(name)).unwrap()
        }
    }
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn exe(tag: &str) -> Vec<u8> {
        format!("MZ program {tag}").into_bytes()
    }

    #[test]
    fn a_newer_and_different_build_is_found_with_the_hashes_to_approve() {
        let (build, installed) = (Dir::new("b"), Dir::new("i"));
        installed.put("diskwatch.exe", &exe("old"), 1000);
        installed.put("diskwatch-gui.exe", &exe("old gui"), 1000);
        build.put("diskwatch.exe", &exe("new"), 10);
        build.put("diskwatch-gui.exe", &exe("new gui"), 10);
        let found = check(&build.0, &installed.0).unwrap().expect("newer");
        assert_eq!(found.parts.len(), 2);
        assert_eq!(found.parts[0].sha256, sha256_hex(&exe("new")));
        assert_eq!(found.parts[1].bytes, exe("new gui").len() as u64);
        let approvals = found.approvals();
        assert_eq!(
            approvals[0],
            format!("diskwatch.exe={}", sha256_hex(&exe("new")))
        );
        assert_eq!(
            parse_approval(&approvals[1]).unwrap().0,
            "diskwatch-gui.exe"
        );
    }

    #[test]
    fn the_same_bytes_or_an_older_file_are_not_an_update() {
        let (build, installed) = (Dir::new("b"), Dir::new("i"));
        // same bytes, a newer file time (a rebuild that changed nothing)
        installed.put("diskwatch.exe", &exe("same"), 1000);
        build.put("diskwatch.exe", &exe("same"), 10);
        // different bytes but older than the installed one
        installed.put("diskwatch-gui.exe", &exe("gui newer"), 10);
        build.put("diskwatch-gui.exe", &exe("gui older"), 1000);
        assert_eq!(check(&build.0, &installed.0), Ok(None));
    }

    #[test]
    fn only_the_files_that_changed_are_offered() {
        let (build, installed) = (Dir::new("b"), Dir::new("i"));
        installed.put("diskwatch.exe", &exe("same"), 1000);
        installed.put("diskwatch-gui.exe", &exe("gui old"), 1000);
        build.put("diskwatch.exe", &exe("same"), 10);
        build.put("diskwatch-gui.exe", &exe("gui new"), 10);
        let found = check(&build.0, &installed.0).unwrap().unwrap();
        let names: Vec<_> = found.parts.iter().map(|p| p.name).collect();
        assert_eq!(names, ["diskwatch-gui.exe"]);
    }

    #[test]
    fn a_folder_that_cannot_be_used_says_why() {
        let (build, installed) = (Dir::new("b"), Dir::new("i"));
        let missing = build.0.join("nothing here");
        assert!(check(&missing, &installed.0)
            .unwrap_err()
            .contains("nothing here"));
        build.put("diskwatch.exe", &exe("x"), 10);
        assert!(check(&build.0, &installed.0)
            .unwrap_err()
            .contains("diskwatch-gui.exe"));
        build.put("diskwatch-gui.exe", b"not a program", 10);
        assert!(check(&build.0, &installed.0)
            .unwrap_err()
            .contains("not a Windows program"));
        assert!(check(&installed.0, &installed.0)
            .unwrap_err()
            .contains("install folder"));
        let file = build.0.join("diskwatch.exe");
        assert!(check(&file, &installed.0)
            .unwrap_err()
            .contains("not a folder"));
    }

    #[test]
    fn install_replaces_with_the_approved_bytes_and_keeps_the_old_files() {
        let (build, dest) = (Dir::new("b"), Dir::new("d"));
        dest.put("diskwatch.exe", &exe("old"), 1000);
        build.put("diskwatch.exe", &exe("new"), 10);
        let approved = vec![("diskwatch.exe", sha256_hex(&exe("new")))];
        let written = install(&build.0, &dest.0, &approved).unwrap();
        assert_eq!(written, [dest.0.join("diskwatch.exe")]);
        assert_eq!(dest.read("diskwatch.exe"), exe("new"));
        let short = &sha256_hex(&exe("old"))[..7];
        assert_eq!(dest.read(&format!("diskwatch.exe.{short}.old")), exe("old"));
        assert!(!dest.0.join("diskwatch.exe.new").exists());
    }

    #[test]
    fn a_file_that_changed_after_it_was_shown_is_refused_and_nothing_is_touched() {
        let (build, dest) = (Dir::new("b"), Dir::new("d"));
        dest.put("diskwatch.exe", &exe("old"), 1000);
        dest.put("diskwatch-gui.exe", &exe("old gui"), 1000);
        build.put("diskwatch.exe", &exe("new"), 10);
        build.put("diskwatch-gui.exe", &exe("swapped"), 10);
        let approved = vec![
            ("diskwatch.exe", sha256_hex(&exe("new"))),
            ("diskwatch-gui.exe", sha256_hex(&exe("new gui"))),
        ];
        let err = install(&build.0, &dest.0, &approved).unwrap_err();
        assert!(err.contains("changed since it was shown"), "{err}");
        assert_eq!(dest.read("diskwatch.exe"), exe("old"));
        assert_eq!(dest.read("diskwatch-gui.exe"), exe("old gui"));
        assert_eq!(fs::read_dir(&dest.0).unwrap().count(), 2, "no leftovers");
    }

    #[test]
    fn install_refuses_what_is_not_approved_or_not_a_program() {
        let (build, dest) = (Dir::new("b"), Dir::new("d"));
        assert!(install(&build.0, &dest.0, &[]).is_err());
        build.put("diskwatch.exe", b"text file", 10);
        let hash = sha256_hex(b"text file");
        let err = install(&build.0, &dest.0, &[("diskwatch.exe", hash)]).unwrap_err();
        assert!(err.contains("not a Windows program"), "{err}");
        let err =
            install(&build.0, &dest.0, &[("diskwatch-gui.exe", sha256_hex(b""))]).unwrap_err();
        assert!(err.contains("diskwatch-gui.exe"), "{err}");
    }

    #[test]
    fn an_install_that_fails_midway_puts_the_old_files_back() {
        let (build, dest) = (Dir::new("b"), Dir::new("d"));
        dest.put("diskwatch.exe", &exe("old"), 1000);
        build.put("diskwatch.exe", &exe("new"), 10);
        build.put("diskwatch-gui.exe", &exe("new gui"), 10);
        dest.put("diskwatch-gui.exe", &exe("old gui"), 1000);
        // the place where the old gui is to be kept is taken by a folder with something in it, so
        // that step fails after the first file was already replaced
        let taken = format!(
            "diskwatch-gui.exe.{}.old",
            &sha256_hex(&exe("old gui"))[..7]
        );
        fs::create_dir(dest.0.join(&taken)).unwrap();
        fs::write(dest.0.join(&taken).join("keep"), b"x").unwrap();
        let approved = vec![
            ("diskwatch.exe", sha256_hex(&exe("new"))),
            ("diskwatch-gui.exe", sha256_hex(&exe("new gui"))),
        ];
        assert!(install(&build.0, &dest.0, &approved).is_err());
        assert_eq!(dest.read("diskwatch.exe"), exe("old"));
        assert_eq!(dest.read("diskwatch-gui.exe"), exe("old gui"));
        assert!(!dest.0.join("diskwatch.exe.new").exists());
        assert!(!dest.0.join("diskwatch-gui.exe.new").exists());
    }

    #[test]
    fn a_target_that_is_not_a_file_is_refused_before_anything_changes() {
        let (build, dest) = (Dir::new("b"), Dir::new("d"));
        dest.put("diskwatch.exe", &exe("old"), 1000);
        build.put("diskwatch.exe", &exe("new"), 10);
        build.put("diskwatch-gui.exe", &exe("new gui"), 10);
        fs::create_dir(dest.0.join("diskwatch-gui.exe")).unwrap();
        let approved = vec![
            ("diskwatch.exe", sha256_hex(&exe("new"))),
            ("diskwatch-gui.exe", sha256_hex(&exe("new gui"))),
        ];
        let err = install(&build.0, &dest.0, &approved).unwrap_err();
        assert!(err.contains("is not a file"), "{err}");
        assert_eq!(dest.read("diskwatch.exe"), exe("old"));
        assert_eq!(fs::read_dir(&dest.0).unwrap().count(), 2);
    }

    #[test]
    fn approvals_are_parsed_strictly() {
        let h = sha256_hex(b"x");
        assert_eq!(
            parse_approval(&format!("DiskWatch.exe={}", h.to_uppercase())),
            Ok(("diskwatch.exe", h.clone()))
        );
        for bad in [
            "diskwatch.exe",
            "evil.exe=0000",
            &format!("..\\diskwatch.exe={h}"),
            &format!("diskwatch.exe={}", &h[1..]),
        ] {
            assert!(parse_approval(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_folder_must_be_an_absolute_local_path() {
        assert!(usable_folder(r"D:\build").is_ok());
        assert!(usable_folder(r"  D:\build  ").is_ok());
        assert!(usable_folder(r"build\release").is_err());
        assert!(usable_folder("").is_err());
        assert!(usable_folder(r"\\server\share\build").is_err());
        assert!(usable_folder(r"\\?\D:\build").is_ok());
        for bad in [
            r"\\?\UNC\server\share\build",
            r"\\.\PhysicalDrive0\build",
            r"\\?\Volume{00000000-0000-0000-0000-000000000000}\build",
        ] {
            assert!(usable_folder(bad).is_err(), "{bad}");
        }
    }
}
