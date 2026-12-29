//! "Export history..." (D68): the state of the action and the rules behind it, with no drawing
//! and only the re-check of a refused gate reads the clock, so they are unit tested.
//!
//! Nothing is written until the user presses the button. The path is typed (the repo has no file
//! dialog and adds no dependency for one), so it is validated here: it must be a full path to a
//! regular file name with the extension of the chosen format, in a folder that exists. An
//! existing file is never replaced unless the user switches "Replace" on for that very path.
//! File paths are left out of the export unless the user switches them on.

use crate::i18n::{t, Lang, Text};
use crate::states::fill;
use diskwatch::export::ExportFormat;
use diskwatch_core::fmt::human_bytes;
use std::io::Write;
use std::path::{Path, PathBuf};

/// Why a typed path cannot be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathProblem {
    /// Nothing typed yet (a hint, not an error).
    Empty,
    /// Not a full path on a drive (`C:\...`). Network paths are refused on purpose: the check
    /// runs while the user types and must never wait for a server that does not answer.
    NotAbsolute,
    /// A control character, one of `< > " | ? *`, a device path, a reserved device name or an
    /// alternate data stream.
    BadChars,
    /// The name does not end with the extension of the chosen format.
    WrongExtension,
    /// The folder does not exist.
    NoFolder,
    /// The path is an existing folder.
    IsFolder,
    /// The path is an existing link: never written through.
    IsLink,
}

/// What the Export button may do right now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Gate {
    /// Nothing is collected yet: disabled.
    NoData,
    /// The typed path cannot be used: disabled.
    Invalid(PathProblem),
    /// The file exists and "Replace" is off for this path: disabled.
    NeedsReplace,
    /// Pressing the button writes this file.
    Ready(PathBuf),
}

/// How the last attempt ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Written: the path shown to the user and the number of bytes.
    Saved(String, u64),
    /// Could not write: the operating system's message.
    Failed(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportState {
    pub format: ExportFormat,
    /// Off by default: the export carries no file names.
    pub include_paths: bool,
    /// The path as typed.
    pub path: String,
    /// The path the user agreed to replace (the text as typed when they switched it on).
    replace_for: Option<String>,
    pub last: Option<Outcome>,
    /// The last gate and what it was computed for. The check looks at the disk, so it runs when
    /// the inputs change and not on every frame the sheet is open.
    cache: Option<GateKey>,
}

/// The inputs of a gate and its answer: the typed path, the format, whether there is data,
/// whether "Replace" is on, the gate, and when it was looked (Unix ms).
type GateKey = (String, ExportFormat, bool, bool, Gate, u64);

/// A gate that keeps the button off is looked at again after this long: the user may have fixed
/// the cause outside the program.
const RECHECK_MS: u64 = 1_000;

impl Default for ExportState {
    fn default() -> Self {
        Self {
            format: ExportFormat::Csv,
            include_paths: false,
            path: String::new(),
            replace_for: None,
            last: None,
            cache: None,
        }
    }
}

impl ExportState {
    /// Choose a format. A path that ends with the other format's extension follows the choice
    /// (`a.csv` becomes `a.json`), so a typed name does not have to be retyped.
    pub fn set_format(&mut self, format: ExportFormat) {
        if format == self.format {
            return;
        }
        let old = format!(".{}", self.format.extension());
        let new = format!(".{}", format.extension());
        let typed = self.path.trim_end();
        if typed.len() >= old.len() && typed.to_ascii_lowercase().ends_with(&old) {
            let stem = &typed[..typed.len() - old.len()];
            self.path = format!("{stem}{new}");
        }
        self.format = format;
        self.last = None;
    }

    /// The user agreed (or no longer agrees) to replace the file at the path typed now.
    pub fn set_replace(&mut self, on: bool) {
        self.replace_for = on.then(|| self.path.clone());
    }

    /// True when "Replace" is on for exactly the path typed now: changing even one character
    /// withdraws it.
    pub fn replace_on(&self) -> bool {
        self.replace_for.as_deref() == Some(self.path.as_str())
    }

    /// What the button may do. `has_data` is whether the history holds anything.
    pub fn gate(&self, has_data: bool) -> Gate {
        if !has_data {
            return Gate::NoData;
        }
        let path = match validate_path(&self.path, self.format) {
            Ok(p) => p,
            Err(e) => return Gate::Invalid(e),
        };
        match std::fs::symlink_metadata(&path) {
            Ok(m) if m.file_type().is_symlink() => Gate::Invalid(PathProblem::IsLink),
            Ok(m) if m.is_dir() => Gate::Invalid(PathProblem::IsFolder),
            Ok(_) if self.replace_on() => Gate::Ready(path),
            Ok(_) => Gate::NeedsReplace,
            Err(_) => Gate::Ready(path),
        }
    }

    /// `gate`, remembered while its inputs stay the same (the sheet asks every frame); one
    /// that is not `Ready` only for `RECHECK_MS`.
    pub fn current_gate(&mut self, has_data: bool) -> Gate {
        let replace = self.replace_on();
        let now = crate::clock::now_ms();
        if let Some((path, format, data, rep, gate, at)) = &self.cache {
            let fresh = matches!(gate, Gate::Ready(_)) || now.saturating_sub(*at) < RECHECK_MS;
            if fresh
                && *path == self.path
                && *format == self.format
                && *data == has_data
                && *rep == replace
            {
                return gate.clone();
            }
        }
        let gate = self.gate(has_data);
        self.cache = Some((
            self.path.clone(),
            self.format,
            has_data,
            replace,
            gate.clone(),
            now,
        ));
        gate
    }

    /// Write `text` to the file `gate` approved and remember how it went. The write checks
    /// again (the file may have appeared since): without "Replace" it refuses an existing file.
    pub fn save(&mut self, path: &Path, text: &str) {
        let replace = self.replace_on();
        let outcome = match write_file(path, text, replace) {
            Ok(n) => Outcome::Saved(path.display().to_string(), n),
            Err(e) => Outcome::Failed(e.to_string()),
        };
        if matches!(outcome, Outcome::Saved(..)) {
            self.replace_for = None;
        }
        self.last = Some(outcome);
        // the disk changed: look again
        self.cache = None;
    }
}

/// A line under the Export card: the result of the last attempt, or why the button is off.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    pub text: String,
    /// Shown as a warning (amber) rather than as plain secondary text.
    pub warn: bool,
}

/// The line to show, if any. The last attempt wins over the gate (after a save the file exists,
/// and "already exists" would hide the success). An empty path says nothing: the field's hint
/// already asks for one.
pub fn status(
    lang: Lang,
    gate: &Gate,
    last: Option<&Outcome>,
    format: ExportFormat,
) -> Option<Status> {
    let line = |text: String, warn: bool| Some(Status { text, warn });
    match last {
        Some(Outcome::Saved(path, bytes)) => {
            let size = human_bytes(*bytes as f64);
            return line(fill(t(lang, Text::ExportSaved), &[path, &size]), false);
        }
        Some(Outcome::Failed(why)) => {
            return line(fill(t(lang, Text::ExportFailed), &[why]), true);
        }
        None => {}
    }
    let text = match gate {
        Gate::Ready(_) | Gate::Invalid(PathProblem::Empty) => return None,
        Gate::NoData => return line(t(lang, Text::ExportNoData).to_string(), false),
        Gate::NeedsReplace => t(lang, Text::ExportNeedsReplace).to_string(),
        Gate::Invalid(PathProblem::NotAbsolute) => t(lang, Text::ExportPathRelative).to_string(),
        Gate::Invalid(PathProblem::BadChars) => t(lang, Text::ExportPathBadChars).to_string(),
        Gate::Invalid(PathProblem::WrongExtension) => fill(
            t(lang, Text::ExportPathExt),
            &[&format!(".{}", format.extension())],
        ),
        Gate::Invalid(PathProblem::NoFolder) => t(lang, Text::ExportPathNoFolder).to_string(),
        Gate::Invalid(PathProblem::IsFolder) => t(lang, Text::ExportPathIsFolder).to_string(),
        Gate::Invalid(PathProblem::IsLink) => t(lang, Text::ExportPathLink).to_string(),
    };
    line(text, true)
}

/// Parse and check the typed text. Surrounding spaces and quotes (a path pasted from Explorer's
/// "Copy as path") are ignored.
pub fn validate_path(text: &str, format: ExportFormat) -> Result<PathBuf, PathProblem> {
    let t = text.trim().trim_matches('"').trim();
    if t.is_empty() {
        return Err(PathProblem::Empty);
    }
    let bad = |c: char| c.is_control() || matches!(c, '<' | '>' | '"' | '|' | '?' | '*');
    if t.chars().any(bad) || t.starts_with(r"\\.\") || t.starts_with(r"\\?\") {
        return Err(PathProblem::BadChars);
    }
    // After an optional `C:` no colon may follow (it would name an alternate data stream).
    let bytes = t.as_bytes();
    let drive = bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':';
    let rest = if drive { &t[2..] } else { t };
    if rest.contains(':') {
        return Err(PathProblem::BadChars);
    }
    let on_drive = drive && matches!(bytes.get(2), Some(b'\\' | b'/'));
    if !on_drive {
        return Err(PathProblem::NotAbsolute);
    }
    let path = PathBuf::from(t);
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return Err(PathProblem::IsFolder);
    };
    if is_reserved_name(name) {
        return Err(PathProblem::BadChars);
    }
    if !has_extension(name, format) {
        return Err(PathProblem::WrongExtension);
    }
    match path.parent() {
        Some(dir) if dir.is_dir() => Ok(path),
        _ => Err(PathProblem::NoFolder),
    }
}

fn has_extension(name: &str, format: ExportFormat) -> bool {
    let ext = format!(".{}", format.extension());
    name.len() > ext.len() && name.to_ascii_lowercase().ends_with(&ext)
}

/// `CON`, `NUL`, `COM1`... (with or without an extension): Windows opens a device, not a file.
fn is_reserved_name(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or("").trim_end();
    let up = stem.to_ascii_uppercase();
    matches!(up.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || (up.len() == 4
            && (up.starts_with("COM") || up.starts_with("LPT"))
            && up.as_bytes()[3].is_ascii_digit()
            && up.as_bytes()[3] != b'0')
}

/// Write `text` to `path`. `replace == false` creates the file and fails if it exists (the
/// operating system decides atomically); `replace == true` truncates an existing regular file.
/// A link is never written through. Returns the bytes written.
pub fn write_file(path: &Path, text: &str, replace: bool) -> std::io::Result<u64> {
    if let Ok(m) = std::fs::symlink_metadata(path) {
        if m.file_type().is_symlink() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "the path is a link",
            ));
        }
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true);
    if replace {
        opts.create(true).truncate(true);
    } else {
        opts.create_new(true);
    }
    let mut f = opts.open(path)?;
    f.write_all(text.as_bytes())?;
    f.flush()?;
    Ok(u64::try_from(text.len()).unwrap_or(u64::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    /// A fresh folder under the system temp folder, removed when the guard drops.
    struct Dir(PathBuf);

    impl Dir {
        fn new() -> Self {
            static N: AtomicU32 = AtomicU32::new(0);
            let p = std::env::temp_dir().join(format!(
                "dw-export-ui-{}-{}",
                std::process::id(),
                N.fetch_add(1, Ordering::SeqCst)
            ));
            std::fs::create_dir_all(&p).unwrap();
            Self(p)
        }

        fn file(&self, name: &str) -> String {
            self.0.join(name).to_string_lossy().into_owned()
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn state(path: &str) -> ExportState {
        ExportState {
            path: path.to_string(),
            ..ExportState::default()
        }
    }

    #[test]
    fn defaults_are_safe() {
        let s = ExportState::default();
        assert_eq!(s.format, ExportFormat::Csv);
        assert!(!s.include_paths, "file paths are off by default");
        assert!(s.path.is_empty() && s.last.is_none() && !s.replace_on());
    }

    #[test]
    fn the_button_is_disabled_without_data_whatever_the_path() {
        let d = Dir::new();
        assert_eq!(state(&d.file("a.csv")).gate(false), Gate::NoData);
        assert_eq!(state("").gate(false), Gate::NoData);
        // and with data the same path is fine
        assert!(matches!(state(&d.file("a.csv")).gate(true), Gate::Ready(_)));
    }

    #[test]
    fn path_validation_names_each_problem() {
        let d = Dir::new();
        let v = |t: &str| validate_path(t, ExportFormat::Csv);
        assert_eq!(v(""), Err(PathProblem::Empty));
        assert_eq!(v("   "), Err(PathProblem::Empty));
        assert_eq!(v("\"\""), Err(PathProblem::Empty));
        assert_eq!(v("out.csv"), Err(PathProblem::NotAbsolute));
        assert_eq!(v(r"\out.csv"), Err(PathProblem::NotAbsolute));
        assert_eq!(v(r"C:out.csv"), Err(PathProblem::NotAbsolute));
        assert_eq!(v(r"\\server\share\out.csv"), Err(PathProblem::NotAbsolute));
        assert_eq!(v(r"//server/share/out.csv"), Err(PathProblem::NotAbsolute));
        assert_eq!(v(r"sub\out.csv"), Err(PathProblem::NotAbsolute));
        assert_eq!(v(&d.file("a.json")), Err(PathProblem::WrongExtension));
        assert_eq!(v(&d.file("a")), Err(PathProblem::WrongExtension));
        assert_eq!(v(&d.file(".csv")), Err(PathProblem::WrongExtension));
        assert_eq!(
            v(&d.file("nope\\a.csv")),
            Err(PathProblem::NoFolder),
            "the folder must exist"
        );
        for bad in [
            "a<b.csv", "a>b.csv", "a|b.csv", "a?b.csv", "a*b.csv", "a\tb.csv",
        ] {
            assert_eq!(v(&d.file(bad)), Err(PathProblem::BadChars), "{bad}");
        }
        assert_eq!(v(&d.file("a.csv:evil")), Err(PathProblem::BadChars));
        assert_eq!(
            v(&format!("{}:x.csv", d.file("a"))),
            Err(PathProblem::BadChars)
        );
        // a colon anywhere but right after a drive letter is refused, whatever precedes it
        assert_eq!(v(":x.csv"), Err(PathProblem::BadChars));
        assert_eq!(v("1:x.csv"), Err(PathProblem::BadChars));
        assert_eq!(v("::x.csv"), Err(PathProblem::BadChars));
        assert_eq!(v(r"\\.\PhysicalDrive0"), Err(PathProblem::BadChars));
        assert_eq!(v(r"\\?\C:\x.csv"), Err(PathProblem::BadChars));
        for name in [
            "CON.csv", "nul.csv", "Com1.csv", "LPT9.csv", "aux.csv", "prn.csv",
        ] {
            assert_eq!(v(&d.file(name)), Err(PathProblem::BadChars), "{name}");
        }
        // COM0 and a longer name are ordinary files
        assert!(v(&d.file("COM0.csv")).is_ok());
        assert!(v(&d.file("COM10.csv")).is_ok());
        assert!(v(&d.file("console.csv")).is_ok());
    }

    #[test]
    fn a_good_path_is_accepted_with_quotes_spaces_and_any_case_of_the_extension() {
        let d = Dir::new();
        let plain = d.file("My History.CSV");
        let got = validate_path(&plain, ExportFormat::Csv).unwrap();
        assert_eq!(got, PathBuf::from(&plain));
        let quoted = format!("  \"{plain}\"  ");
        assert_eq!(
            validate_path(&quoted, ExportFormat::Csv).unwrap(),
            PathBuf::from(&plain)
        );
        // the extension has to match the chosen format
        let json = d.file("a.json");
        assert!(validate_path(&json, ExportFormat::Json).is_ok());
        assert_eq!(
            validate_path(&json, ExportFormat::Csv),
            Err(PathProblem::WrongExtension)
        );
    }

    #[test]
    fn invalid_paths_gate_as_invalid_with_the_reason() {
        let d = Dir::new();
        assert_eq!(
            state("").gate(true),
            Gate::Invalid(PathProblem::Empty),
            "an empty box is a hint, not Ready"
        );
        assert_eq!(
            state("x.csv").gate(true),
            Gate::Invalid(PathProblem::NotAbsolute)
        );
        // a folder with a csv-looking name is refused
        std::fs::create_dir(d.0.join("dir.csv")).unwrap();
        assert_eq!(
            state(&d.file("dir.csv")).gate(true),
            Gate::Invalid(PathProblem::IsFolder)
        );
    }

    #[test]
    fn an_existing_file_needs_replace_for_that_exact_path() {
        let d = Dir::new();
        let p = d.file("h.csv");
        std::fs::write(&p, "old").unwrap();
        let mut s = state(&p);
        assert_eq!(s.gate(true), Gate::NeedsReplace);
        s.set_replace(true);
        assert!(s.replace_on());
        assert_eq!(s.gate(true), Gate::Ready(PathBuf::from(&p)));
        // changing the path withdraws the agreement, even back to the old text later is a new
        // typing: the confirmation belongs to the text it was given for
        let other = d.file("g.csv");
        std::fs::write(&other, "other").unwrap();
        s.path = other.clone();
        assert!(!s.replace_on());
        assert_eq!(s.gate(true), Gate::NeedsReplace);
        s.path = p.clone();
        assert!(s.replace_on(), "same text again is the same agreement");
        s.set_replace(false);
        assert_eq!(s.gate(true), Gate::NeedsReplace);
        // a file that does not exist needs no confirmation, replace on or off
        let mut fresh = state(&d.file("new.csv"));
        assert!(matches!(fresh.gate(true), Gate::Ready(_)));
        fresh.set_replace(true);
        assert!(matches!(fresh.gate(true), Gate::Ready(_)));
    }

    #[test]
    fn saving_creates_the_file_and_reports_the_size() {
        let d = Dir::new();
        let p = d.file("h.csv");
        let mut s = state(&p);
        let Gate::Ready(path) = s.gate(true) else {
            panic!("not ready")
        };
        s.save(&path, "a,b\n1,2\n");
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "a,b\n1,2\n");
        assert_eq!(s.last, Some(Outcome::Saved(p.clone(), 8)));
        // the file exists now: the same state needs Replace
        assert_eq!(s.gate(true), Gate::NeedsReplace);
    }

    #[test]
    fn saving_never_overwrites_without_replace_even_if_the_file_appeared_late() {
        let d = Dir::new();
        let p = d.file("h.csv");
        let mut s = state(&p);
        let Gate::Ready(path) = s.gate(true) else {
            panic!("not ready")
        };
        // someone creates the file between the gate and the click
        std::fs::write(&p, "precious").unwrap();
        s.save(&path, "new");
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "precious");
        assert!(matches!(s.last, Some(Outcome::Failed(_))), "{:?}", s.last);
    }

    #[test]
    fn replace_truncates_and_is_then_withdrawn() {
        let d = Dir::new();
        let p = d.file("h.csv");
        std::fs::write(&p, "a much longer old text").unwrap();
        let mut s = state(&p);
        s.set_replace(true);
        let Gate::Ready(path) = s.gate(true) else {
            panic!("not ready")
        };
        s.save(&path, "new");
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "new");
        assert_eq!(s.last, Some(Outcome::Saved(p, 3)));
        assert!(!s.replace_on(), "one agreement, one write");
    }

    #[test]
    fn a_failed_write_keeps_the_agreement_and_says_why() {
        let d = Dir::new();
        let p = d.file("gone\\h.csv"); // folder removed before the click
        let mut s = state(&p);
        s.set_replace(true);
        s.save(Path::new(&p), "x");
        assert!(matches!(&s.last, Some(Outcome::Failed(m)) if !m.is_empty()));
        assert!(s.replace_on(), "nothing was written, the choice stays");
    }

    /// Links to `target_dir` made without any privilege (a junction) and, when the account may
    /// create them, a file symlink to `target_file`. Both count as links for the export.
    fn make_links(d: &Dir, target_dir: &Path, target_file: &Path) -> Vec<PathBuf> {
        let mut links = Vec::new();
        let junction = d.0.join("junction.csv");
        let made = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&junction)
            .arg(target_dir)
            .output()
            .is_ok_and(|o| o.status.success());
        assert!(made, "cannot make a junction in the temp folder");
        links.push(junction);
        let symlink = d.0.join("symlink.csv");
        if std::os::windows::fs::symlink_file(target_file, &symlink).is_ok() {
            links.push(symlink); // needs a privilege on some setups
        }
        links
    }

    #[test]
    fn a_link_is_refused_by_the_gate_and_by_the_write_and_its_target_stays() {
        let d = Dir::new();
        let target_dir = d.0.join("target-dir");
        std::fs::create_dir(&target_dir).unwrap();
        std::fs::write(target_dir.join("inside.txt"), "keep").unwrap();
        let target = d.file("target.csv");
        std::fs::write(&target, "keep").unwrap();
        for link in make_links(&d, &target_dir, Path::new(&target)) {
            for replace in [false, true] {
                let e = write_file(&link, "evil", replace).unwrap_err();
                assert!(e.to_string().contains("link"), "{link:?}: {e}");
                assert_eq!(std::fs::read_to_string(&target).unwrap(), "keep");
                assert_eq!(
                    std::fs::read_to_string(target_dir.join("inside.txt")).unwrap(),
                    "keep"
                );
            }
            let mut s = state(&link.to_string_lossy());
            assert_eq!(s.gate(true), Gate::Invalid(PathProblem::IsLink), "{link:?}");
            s.set_replace(true);
            assert_eq!(s.gate(true), Gate::Invalid(PathProblem::IsLink), "{link:?}");
        }
    }

    #[test]
    fn changing_the_format_rewrites_a_matching_extension_only() {
        let mut s = state(r"C:\x\history.csv");
        s.last = Some(Outcome::Failed("old".into()));
        s.set_format(ExportFormat::Json);
        assert_eq!(s.path, r"C:\x\history.json");
        assert_eq!(s.format, ExportFormat::Json);
        assert!(s.last.is_none(), "a stale message goes away");
        s.set_format(ExportFormat::Csv);
        assert_eq!(s.path, r"C:\x\history.csv");
        // upper case extension and trailing space still follow
        let mut u = state(r"C:\x\H.CSV ");
        u.set_format(ExportFormat::Json);
        assert_eq!(u.path, r"C:\x\H.json");
        // another extension is the user's: left alone, and the gate then says so
        let mut o = state(r"C:\x\history.txt");
        o.set_format(ExportFormat::Json);
        assert_eq!(o.path, r"C:\x\history.txt");
        // same format: nothing happens
        let mut same = state(r"C:\x\a.csv");
        same.last = Some(Outcome::Saved("p".into(), 1));
        same.set_format(ExportFormat::Csv);
        assert_eq!(same.path, r"C:\x\a.csv");
        assert!(same.last.is_some());
        // a name that is only the extension follows too
        let mut e = state(".csv");
        e.set_format(ExportFormat::Json);
        assert_eq!(e.path, ".json");
    }

    #[test]
    fn write_file_reports_bytes_not_characters() {
        let d = Dir::new();
        let p = PathBuf::from(d.file("u.csv"));
        assert_eq!(write_file(&p, "é", false).unwrap(), 2);
        assert_eq!(write_file(&p, "", true).unwrap(), 0);
    }

    #[test]
    fn the_gate_is_remembered_until_an_input_changes() {
        let d = Dir::new();
        let p = d.file("c.csv");
        let mut s = state(&p);
        assert!(matches!(s.current_gate(true), Gate::Ready(_)));
        // the disk changes behind the cache: the old answer is kept (no stat on every frame)...
        std::fs::write(&p, "x").unwrap();
        assert!(matches!(s.current_gate(true), Gate::Ready(_)));
        // ...until an input changes
        assert_eq!(s.current_gate(false), Gate::NoData);
        assert_eq!(s.current_gate(true), Gate::NeedsReplace);
        s.set_replace(true);
        assert!(matches!(s.current_gate(true), Gate::Ready(_)));
        s.set_replace(false);
        assert_eq!(s.current_gate(true), Gate::NeedsReplace);
        s.set_format(ExportFormat::Json);
        assert!(
            matches!(s.current_gate(true), Gate::Ready(_)),
            "c.json is free"
        );
        s.path = d.file("other.json");
        assert!(matches!(s.current_gate(true), Gate::Ready(_)));
        // a save looks at the disk again
        let Gate::Ready(path) = s.current_gate(true) else {
            panic!()
        };
        s.save(&path, "{}");
        assert_eq!(s.current_gate(true), Gate::NeedsReplace);
    }

    #[test]
    fn a_gate_that_keeps_the_button_off_is_looked_at_again() {
        let d = Dir::new();
        let p = d.file("c.csv");
        std::fs::write(&p, "x").unwrap();
        let mut s = state(&p);
        assert_eq!(s.current_gate(true), Gate::NeedsReplace);
        // fixed outside the program: the old answer is kept only for a moment
        std::fs::remove_file(&p).unwrap();
        assert_eq!(s.current_gate(true), Gate::NeedsReplace);
        crate::clock::advance(RECHECK_MS);
        assert!(matches!(s.current_gate(true), Gate::Ready(_)));
    }

    #[test]
    fn status_lines_follow_the_gate_and_the_last_attempt() {
        let csv = ExportFormat::Csv;
        let st = |g: Gate, l: Option<&Outcome>, f| status(Lang::En, &g, l, f);
        assert_eq!(st(Gate::Ready(PathBuf::from("C:\\a.csv")), None, csv), None);
        assert_eq!(st(Gate::Invalid(PathProblem::Empty), None, csv), None);
        let no = st(Gate::NoData, None, csv).unwrap();
        assert_eq!(no.text, "No data collected yet: nothing to export.");
        assert!(!no.warn);
        let cases = [
            (
                Gate::NeedsReplace,
                "That file already exists. Switch on Replace to overwrite it.",
            ),
            (
                Gate::Invalid(PathProblem::NotAbsolute),
                "Type the full path, starting with a drive letter such as C:\\.",
            ),
            (
                Gate::Invalid(PathProblem::BadChars),
                "The path has characters Windows does not allow in a file name.",
            ),
            (
                Gate::Invalid(PathProblem::WrongExtension),
                "The name must end with .csv.",
            ),
            (
                Gate::Invalid(PathProblem::NoFolder),
                "The folder does not exist.",
            ),
            (
                Gate::Invalid(PathProblem::IsFolder),
                "That is a folder, not a file.",
            ),
            (
                Gate::Invalid(PathProblem::IsLink),
                "That file is a link; choose a regular file.",
            ),
        ];
        for (g, text) in cases {
            let got = st(g.clone(), None, csv).unwrap();
            assert_eq!(got.text, text, "{g:?}");
            assert!(got.warn, "{g:?}");
        }
        let json = st(
            Gate::Invalid(PathProblem::WrongExtension),
            None,
            ExportFormat::Json,
        );
        assert_eq!(json.unwrap().text, "The name must end with .json.");
        // the last attempt wins over the gate
        let saved = Outcome::Saved("C:\\x\\a.csv".into(), 2048);
        let got = st(Gate::NeedsReplace, Some(&saved), csv).unwrap();
        assert_eq!(got.text, "Saved C:\\x\\a.csv (2.0 KB).");
        assert!(!got.warn);
        let failed = Outcome::Failed("disk full".into());
        let got = st(Gate::NoData, Some(&failed), csv).unwrap();
        assert_eq!(got.text, "Could not write the file: disk full");
        assert!(got.warn);
    }

    #[test]
    fn every_status_is_translated() {
        let gates = [
            Gate::NoData,
            Gate::NeedsReplace,
            Gate::Invalid(PathProblem::NotAbsolute),
            Gate::Invalid(PathProblem::BadChars),
            Gate::Invalid(PathProblem::WrongExtension),
            Gate::Invalid(PathProblem::NoFolder),
            Gate::Invalid(PathProblem::IsFolder),
            Gate::Invalid(PathProblem::IsLink),
        ];
        for lang in Lang::ALL {
            for g in &gates {
                let en = status(Lang::En, g, None, ExportFormat::Csv).unwrap().text;
                let got = status(lang, g, None, ExportFormat::Csv).unwrap().text;
                assert!(!got.contains("{}"), "{lang:?} {g:?}: {got}");
                if lang != Lang::En {
                    assert_ne!(got, en, "{lang:?} {g:?} is not translated");
                }
            }
            let saved = Outcome::Saved("P".into(), 1);
            let got = status(lang, &Gate::NoData, Some(&saved), ExportFormat::Csv).unwrap();
            assert!(
                got.text.contains('P') && !got.text.contains("{}"),
                "{lang:?}: {}",
                got.text
            );
        }
    }
}
