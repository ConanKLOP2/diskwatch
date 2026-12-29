//! Row selection in the process and file tables (D60): what a selected row IS (an identity, never
//! a row index), which other rows it lights up, the keyboard step among the visible rows, the
//! check on the path handed to Explorer, and where "Go to process" ends up. Pure logic and the
//! per-disk state; the drawing is in `row_ui.rs` and `app.rs`.

use crate::model::parse_or_all;
use diskwatch_core::aggregate::{FileRow, ProcessRow};
use eframe::egui;
use std::sync::Arc;

/// A process row is the process (PID and image name), not its place in the sorted list.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ProcId {
    pub pid: u32,
    /// Shared with the row: an id is made for every row on every frame.
    pub image: Arc<str>,
}

impl ProcId {
    pub fn of(r: &ProcessRow) -> Self {
        Self {
            pid: r.pid,
            image: Arc::clone(&r.process),
        }
    }
}

/// A file row is a path read or written by one process.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct FileId {
    pub path: Arc<str>,
    pub pid: u32,
}

impl FileId {
    pub fn of(r: &FileRow) -> Self {
        Self {
            path: Arc::clone(&r.path),
            pid: r.pid,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Selection {
    Process(ProcId),
    File(FileId),
}

/// How strongly a row is highlighted because of the selection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Link {
    None,
    /// Related to the selected row: a soft tint.
    Soft,
    /// The selected row itself.
    Direct,
}

/// A process row: selected itself, or the process of the selected file.
pub fn process_link(sel: Option<&Selection>, pid: u32, image: &str) -> Link {
    match sel {
        Some(Selection::Process(p)) if p.pid == pid && *p.image == *image => Link::Direct,
        Some(Selection::File(f)) if f.pid == pid => Link::Soft,
        _ => Link::None,
    }
}

/// A file row: selected itself, or read or written by the selected process.
pub fn file_link(sel: Option<&Selection>, path: &str, pid: u32, process: &str) -> Link {
    match sel {
        Some(Selection::File(f)) if f.pid == pid && *f.path == *path => Link::Direct,
        Some(Selection::Process(p)) if p.pid == pid && *p.image == *process => Link::Soft,
        _ => Link::None,
    }
}

/// Up / Down among `len` visible rows. Nothing selected (or the selected row not in view) starts
/// at the first row going down and at the last going up; the ends do not wrap.
pub fn move_index(len: usize, current: Option<usize>, delta: i32) -> Option<usize> {
    let last = len.checked_sub(1)?;
    let Some(cur) = current else {
        return Some(if delta > 0 { 0 } else { last });
    };
    let step = usize::try_from(delta.unsigned_abs()).unwrap_or(usize::MAX);
    let next = if delta > 0 {
        cur.saturating_add(step)
    } else {
        cur.saturating_sub(step)
    };
    Some(next.min(last))
}

/// The one argument for `explorer.exe` that shows `path` selected in its folder, or `None` when
/// the path is not an absolute path on a local drive (`C:\...`): never a UNC or device path
/// (`\\server\share`, `\\?\...`), a relative path, a stream (`C:\a:b`), a wildcard, a quote, or
/// anything with a control character.
pub fn explorer_select_arg(path: &str) -> Option<String> {
    let b = path.as_bytes();
    let drive = b.len() >= 4
        && b.len() <= 32_000
        && b[0].is_ascii_alphabetic()
        && b[1] == b':'
        && b[2] == b'\\';
    if !drive {
        return None;
    }
    let rest = &path[2..];
    let bad =
        |c: char| c.is_control() || matches!(c, '"' | '<' | '>' | '|' | '*' | '?' | '/' | ':');
    if rest.chars().any(bad) {
        return None;
    }
    // no parent-directory tricks, no empty components (`C:\a\\b`), no trailing separator
    if path[3..].split('\\').any(|part| {
        part.is_empty() || part == ".." || part == "." || part.ends_with('.') || part.ends_with(' ')
    }) {
        return None;
    }
    Some(format!("/select,\"{path}\""))
}

/// The file name of a path (what "Copy name" copies from a file row).
pub fn file_name(path: &str) -> &str {
    path.rsplit('\\').next().unwrap_or(path)
}

pub fn is_hidden(hidden: &[String], image: &str) -> bool {
    hidden.iter().any(|h| h.eq_ignore_ascii_case(image))
}

/// Where "Go to process" leads.
#[derive(Debug, PartialEq, Eq)]
pub enum Goto {
    /// The row is in the process table: select it and scroll to it.
    Found(ProcId),
    /// The process has no row in this window's data.
    NotActive,
    /// It has one, but the filter text hides it.
    Filtered(ProcId),
    /// It has one, but the user hid that process from the table.
    Hidden(ProcId),
}

/// Find the process of a file row among ALL the disk's process rows (not only the visible ones).
/// `image` is `None` when only the PID is known.
pub fn goto_process(
    all: &[ProcessRow],
    filter: &str,
    hidden: &[String],
    pid: u32,
    image: Option<&str>,
) -> Goto {
    let Some(row) = all
        .iter()
        .find(|r| r.pid == pid && image.is_none_or(|i| *r.process == *i))
    else {
        return Goto::NotActive;
    };
    let id = ProcId::of(row);
    if is_hidden(hidden, &id.image) {
        Goto::Hidden(id)
    } else if !parse_or_all(filter).matches_process(row.pid, &id.image) {
        Goto::Filtered(id)
    } else {
        Goto::Found(id)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NoticeKind {
    NotActive,
    FilteredOut,
    HiddenOut(String),
    OpenFailed,
}

/// A short message above the tables; it goes away by itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Notice {
    pub kind: NoticeKind,
    pub until_ms: u64,
}

pub const NOTICE_MS: u64 = 8_000;

/// What the right-click menu is about.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MenuTarget {
    Process(ProcId),
    File { file: FileId, process: String },
}

impl MenuTarget {
    /// The selection this target stands for.
    pub fn selection(&self) -> Selection {
        match self {
            MenuTarget::Process(p) => Selection::Process(p.clone()),
            MenuTarget::File { file, .. } => Selection::File(file.clone()),
        }
    }
}

/// The open context menu: its target is a snapshot, so a re-sort under it changes nothing.
#[derive(Clone, Debug)]
pub struct Menu {
    pub target: MenuTarget,
    pub pos: egui::Pos2,
    /// The pass in which it opened (the click that opened it must not close it).
    pub opened_pass: u64,
    /// The row and the whole table as text, for "Copy row" / "Copy table".
    pub row_text: String,
    pub table_text: String,
    /// The full path of the program of a process row, looked up when the menu opens (D132);
    /// `None` for a file row and when it cannot be found.
    pub image_path: Option<String>,
    /// The entry the keyboard is on (Up / Down move it, Enter chooses it); `None` until a key
    /// is pressed after a mouse click opened the menu.
    pub cursor: Option<usize>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Table {
    #[default]
    Process,
    File,
}

/// Selection and friends of one disk's panels (memory only, shared by every panel of the disk).
#[derive(Default)]
pub struct RowState {
    pub sel: Option<Selection>,
    /// Process images hidden from the tables (never from alerts).
    pub hidden: Vec<String>,
    pub notice: Option<Notice>,
    /// The row the next frame of its table scrolls to.
    pub scroll_to: Option<Selection>,
    pub menu: Option<Menu>,
    /// The rows in view, as drawn last (what Up / Down step through).
    pub vis_procs: Vec<ProcId>,
    pub vis_files: Vec<FileId>,
    /// Which table Up / Down start in while nothing is selected.
    pub focus: Table,
    /// Pass of the last interaction: the panel with the highest value owns the keyboard.
    pub touched: u64,
    /// The pane drawing its tables now shows the whole disk, whatever the Volume choice of the
    /// disk panel says (the Processes and Files panes).
    pub drawing_whole: bool,
    /// `drawing_whole` of the pane the selection was made in: what Ctrl+C copies from.
    pub sel_whole: bool,
    /// The pass in which the filter box used Esc (the selection keeps out of it).
    pub esc_pass: u64,
    /// "Go to process" wants the process table brought forward.
    pub reveal_procs: bool,
    /// The filter text that "Show this process on Disk N" set from an alert (D61): the panel
    /// says so and offers "Clear filter" for as long as the filter still is this text.
    pub show_filter: Option<String>,
    /// Shift+F10 asked for the menu of the selected row (D64), in this pass: the table opens it
    /// at that row on the next frame that draws it (the request lapses after a few passes).
    pub open_menu: Option<u64>,
    /// The program path last asked of Windows for a selected process row (D136).
    pub program: Option<(ProcId, Option<String>)>,
}

impl RowState {
    /// A click on a row: select it, or deselect it when it already is the selection.
    pub fn toggle(&mut self, s: Selection, pass: u64) {
        let again = self.sel.as_ref() == Some(&s);
        self.select(s, pass);
        if again {
            self.sel = None;
        }
    }

    pub fn select(&mut self, s: Selection, pass: u64) {
        self.focus = match s {
            Selection::Process(_) => Table::Process,
            Selection::File(_) => Table::File,
        };
        self.sel = Some(s);
        self.sel_whole = self.drawing_whole;
        self.touched = pass;
    }

    pub fn hide(&mut self, image: &str) {
        if !is_hidden(&self.hidden, image) {
            self.hidden.push(image.to_string());
        }
    }

    pub fn unhide(&mut self, image: &str) {
        self.hidden.retain(|h| !h.eq_ignore_ascii_case(image));
    }

    /// Up (`-1`) / Down (`1`) among the rows in view. False when there is nothing to step to.
    pub fn step(&mut self, delta: i32, pass: u64) -> bool {
        let table = match &self.sel {
            Some(Selection::Process(_)) => Table::Process,
            Some(Selection::File(_)) => Table::File,
            None => self.focus,
        };
        let next = match table {
            Table::Process => {
                let cur = match &self.sel {
                    Some(Selection::Process(p)) => self.vis_procs.iter().position(|x| x == p),
                    _ => None,
                };
                move_index(self.vis_procs.len(), cur, delta)
                    .and_then(|i| self.vis_procs.get(i))
                    .map(|p| Selection::Process(p.clone()))
            }
            Table::File => {
                let cur = match &self.sel {
                    Some(Selection::File(f)) => self.vis_files.iter().position(|x| x == f),
                    _ => None,
                };
                move_index(self.vis_files.len(), cur, delta)
                    .and_then(|i| self.vis_files.get(i))
                    .map(|f| Selection::File(f.clone()))
            }
        };
        match next {
            Some(s) => {
                self.scroll_to = Some(s.clone());
                self.select(s, pass);
                true
            }
            None => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use diskwatch_core::Counters;
    use std::sync::Arc;

    fn proc_row(pid: u32, image: &str) -> ProcessRow {
        ProcessRow {
            pid,
            process: Arc::from(image),
            counters: Counters::default(),
        }
    }

    fn p(pid: u32, image: &str) -> Selection {
        Selection::Process(ProcId {
            pid,
            image: image.into(),
        })
    }

    fn f(path: &str, pid: u32) -> Selection {
        Selection::File(FileId {
            path: path.into(),
            pid,
        })
    }

    #[test]
    fn identity_is_pid_and_image_not_a_position() {
        let a = ProcId::of(&proc_row(4, "a.exe"));
        let b = ProcId::of(&proc_row(4, "a.exe"));
        let c = ProcId::of(&proc_row(5, "a.exe"));
        let d = ProcId::of(&proc_row(4, "b.exe"));
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_ne!(a, d);
    }

    #[test]
    fn a_selected_process_lights_its_files_softly_and_itself_strongly() {
        let sel = p(7, "x.exe");
        assert_eq!(process_link(Some(&sel), 7, "x.exe"), Link::Direct);
        assert_eq!(process_link(Some(&sel), 8, "x.exe"), Link::None);
        assert_eq!(file_link(Some(&sel), "C:\\a", 7, "x.exe"), Link::Soft);
        assert_eq!(file_link(Some(&sel), "C:\\a", 8, "x.exe"), Link::None);
        assert_eq!(file_link(Some(&sel), "C:\\a", 7, "y.exe"), Link::None);
    }

    #[test]
    fn a_selected_file_lights_its_process_softly_and_itself_strongly() {
        let sel = f("C:\\a", 7);
        assert_eq!(file_link(Some(&sel), "C:\\a", 7, "x.exe"), Link::Direct);
        // the same path read by another process is another row
        assert_eq!(file_link(Some(&sel), "C:\\a", 9, "x.exe"), Link::None);
        assert_eq!(file_link(Some(&sel), "C:\\b", 7, "x.exe"), Link::None);
        assert_eq!(process_link(Some(&sel), 7, "x.exe"), Link::Soft);
        assert_eq!(process_link(Some(&sel), 9, "x.exe"), Link::None);
        assert_eq!(process_link(None, 7, "x.exe"), Link::None);
    }

    #[test]
    fn up_and_down_stay_inside_the_rows_in_view() {
        assert_eq!(move_index(0, None, 1), None);
        assert_eq!(move_index(3, None, 1), Some(0));
        assert_eq!(move_index(3, None, -1), Some(2));
        assert_eq!(move_index(3, Some(0), 1), Some(1));
        assert_eq!(move_index(3, Some(2), 1), Some(2));
        assert_eq!(move_index(3, Some(0), -1), Some(0));
        assert_eq!(move_index(3, Some(1), -1), Some(0));
        assert_eq!(move_index(3, Some(1), i32::MAX), Some(2));
        assert_eq!(move_index(3, Some(1), i32::MIN), Some(0));
    }

    #[test]
    fn step_follows_the_identity_through_a_resort() {
        let mut s = RowState {
            vis_procs: vec![
                ProcId {
                    pid: 1,
                    image: "a".into(),
                },
                ProcId {
                    pid: 2,
                    image: "b".into(),
                },
                ProcId {
                    pid: 3,
                    image: "c".into(),
                },
            ],
            ..RowState::default()
        };
        s.select(p(2, "b"), 1);
        // the table is re-sorted: b is now last
        s.vis_procs.reverse();
        assert!(s.step(-1, 2));
        assert_eq!(s.sel, Some(p(3, "c")), "the row above b is now c");
        assert!(s.step(1, 3));
        assert_eq!(s.sel, Some(p(2, "b")));
    }

    #[test]
    fn step_without_a_selection_starts_in_the_focused_table() {
        let mut s = RowState {
            vis_procs: vec![ProcId {
                pid: 1,
                image: "a".into(),
            }],
            vis_files: vec![FileId {
                path: "C:\\x".into(),
                pid: 1,
            }],
            focus: Table::File,
            ..RowState::default()
        };
        assert!(s.step(1, 1));
        assert_eq!(s.sel, Some(f("C:\\x", 1)));
        let mut empty = RowState::default();
        assert!(!empty.step(1, 1));
    }

    #[test]
    fn toggle_selects_then_deselects_and_remembers_the_table() {
        let mut s = RowState::default();
        s.toggle(f("C:\\x", 1), 5);
        assert_eq!(s.sel, Some(f("C:\\x", 1)));
        assert_eq!(s.focus, Table::File);
        assert_eq!(s.touched, 5);
        s.toggle(f("C:\\x", 1), 6);
        assert_eq!(s.sel, None);
        s.toggle(p(1, "a"), 7);
        s.toggle(p(2, "b"), 8);
        assert_eq!(s.sel, Some(p(2, "b")));
    }

    #[test]
    fn explorer_gets_only_absolute_local_drive_paths() {
        assert_eq!(
            explorer_select_arg("C:\\Windows\\System32\\a.dll").as_deref(),
            Some("/select,\"C:\\Windows\\System32\\a.dll\"")
        );
        assert!(explorer_select_arg("d:\\a b\\c, d.txt").is_some());
        for bad in [
            "",
            "C:",
            "C:\\",
            "relative\\a.txt",
            "\\\\server\\share\\a.txt",
            "\\\\?\\C:\\a.txt",
            "\\\\.\\PhysicalDrive0",
            "\\Device\\HarddiskVolume3\\a.txt",
            "C:a.txt",
            "C:/Windows/a.txt",
            "C:\\a\u{0}b",
            "C:\\a\nb",
            "C:\\a\tb",
            "C:\\a\u{7f}b",
            "C:\\a\"b",
            "C:\\a*.txt",
            "C:\\a?.txt",
            "C:\\a|b",
            "C:\\a:stream",
            "C:\\a\\..\\b",
            "C:\\a\\\\b",
            "C:\\a\\",
            "C:\\a.",
            "C:\\a \\b.txt",
            "C:\\a\\b.",
            "1:\\a",
            "C:\\a /e,/root",
        ] {
            // the last one is a legal file name with spaces and slashes: the slash is the
            // reason it is refused
            assert_eq!(explorer_select_arg(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn file_name_is_the_last_component() {
        assert_eq!(file_name("C:\\a\\b\\c.txt"), "c.txt");
        assert_eq!(file_name("c.txt"), "c.txt");
    }

    #[test]
    fn go_to_process_tells_why_a_row_is_not_there() {
        let all = vec![proc_row(1, "a.exe"), proc_row(2, "b.exe")];
        let id = |pid, image: &str| ProcId {
            pid,
            image: image.into(),
        };
        assert_eq!(
            goto_process(&all, "", &[], 1, Some("a.exe")),
            Goto::Found(id(1, "a.exe"))
        );
        assert_eq!(
            goto_process(&all, "", &[], 9, Some("a.exe")),
            Goto::NotActive
        );
        // same PID, another image: that is another process
        assert_eq!(
            goto_process(&all, "", &[], 1, Some("z.exe")),
            Goto::NotActive
        );
        assert_eq!(
            goto_process(&all, "b.exe", &[], 1, Some("a.exe")),
            Goto::Filtered(id(1, "a.exe"))
        );
        assert_eq!(
            goto_process(&all, "", &["A.EXE".to_string()], 1, Some("a.exe")),
            Goto::Hidden(id(1, "a.exe"))
        );
        assert_eq!(
            goto_process(&all, "", &[], 2, None),
            Goto::Found(id(2, "b.exe"))
        );
    }

    #[test]
    fn hiding_is_per_image_without_case_and_without_duplicates() {
        let mut s = RowState::default();
        s.hide("Chrome.exe");
        s.hide("chrome.EXE");
        assert_eq!(s.hidden.len(), 1);
        assert!(is_hidden(&s.hidden, "CHROME.exe"));
        s.unhide("chrome.exe");
        assert!(s.hidden.is_empty());
    }
}
