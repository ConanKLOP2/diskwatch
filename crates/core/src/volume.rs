//! Path to volume parsing and volume to disk mapping.

use crate::target::{path_kind, VolumeKind, VolumeNote, VolumeNotes};
use std::collections::HashMap;
use std::sync::Arc;

/// Split a path into a volume key and the rest.
/// `C:\a\b` -> (`C:`, `\a\b`); `\Device\HarddiskVolume3\a` -> (`\device\harddiskvolume3`, `\a`).
/// Returns `None` for paths without a recognisable volume (UNC, relative, empty).
pub fn split_volume(path: &str) -> Option<(String, &str)> {
    let (key, rest) = split_raw(path)?;
    let key = if key.starts_with('\\') {
        key.to_ascii_lowercase()
    } else {
        key.to_ascii_uppercase()
    };
    Some((key, rest))
}

/// `split_volume` with the key as written in the path, so that a lookup (run for every file
/// event) converts its case only once.
fn split_raw(path: &str) -> Option<(&str, &str)> {
    let b = path.as_bytes();
    if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        return Some((&path[..2], &path[2..]));
    }
    const DEV: &str = "\\Device\\";
    if path.len() >= DEV.len()
        && path.is_char_boundary(DEV.len())
        && path[..DEV.len()].eq_ignore_ascii_case(DEV)
    {
        let rest = &path[DEV.len()..];
        let end = rest.find('\\').unwrap_or(rest.len());
        if end == 0 {
            return None;
        }
        let key_len = DEV.len().checked_add(end)?;
        return Some((&path[..key_len], &path[key_len..]));
    }
    None
}

/// Maps a volume key to the disk numbers that back it (case-insensitive keys).
#[derive(Debug, Default, Clone)]
pub struct VolumeMap {
    map: HashMap<String, Vec<u32>>,
    /// Device key (lower case) -> drive letter (`C:`), to show friendly paths.
    letters: HashMap<String, String>,
    /// Normalised key -> shared volume name (`C:` for a drive and for a device whose letter is
    /// known, the lower-case device key otherwise), so events share one allocation per volume.
    names: HashMap<String, Arc<str>>,
    /// Normalised key -> kind of a mapped volume (D70). A key without an entry is `Local`.
    kinds: HashMap<String, VolumeKind>,
    /// Normalised drive letter -> kind, for letters that have no disk behind them (a mapped
    /// network drive, a RAM disk without extents): their I/O is not attributable to a disk.
    unattributed: HashMap<String, VolumeKind>,
    /// Where each volume lies on its disks (D100), to tell a physical I/O's volume from its offset.
    spans: Vec<Span>,
}

/// A stretch of a disk, in bytes from its start, that belongs to one volume.
#[derive(Debug, Clone)]
struct Span {
    disk: u32,
    start: u64,
    end: u64,
    key: String,
}

/// Where an I/O target lives, as far as the map can tell (D70).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Target {
    pub kind: VolumeKind,
    /// True when the path maps to a disk number; false when it is not attributable to any disk.
    pub attributed: bool,
}

/// Everything the map knows about one path, from a single look at its volume key.
#[derive(Debug)]
pub struct Resolved<'a> {
    /// As [`VolumeMap::target`].
    pub target: Target,
    /// As [`VolumeMap::disk_for_path`].
    pub disk: Option<u32>,
    /// As [`VolumeMap::volume_for_path`].
    pub volume: Option<Arc<str>>,
    /// Drive letter and rest of the path when the friendly path differs from the path.
    letter: Option<(&'a str, &'a str)>,
}

impl Resolved<'_> {
    /// As [`VolumeMap::friendly_path`]; `None` when that would return the path unchanged.
    pub fn friendly(&self) -> Option<String> {
        self.letter.map(|(letter, rest)| format!("{letter}{rest}"))
    }
}

/// Longest volume key that is lower-cased on the stack.
const KEY_BUF: usize = 64;

/// `f(normalise(key))` without an allocation for a key of up to `KEY_BUF` bytes.
fn with_normalised<R>(key: &str, f: impl FnOnce(&str) -> R) -> R {
    let mut buf = [0u8; KEY_BUF];
    if let Some(low) = buf.get_mut(..key.len()) {
        low.copy_from_slice(key.as_bytes());
        low.make_ascii_lowercase();
        if let Ok(low) = std::str::from_utf8(low) {
            return f(low);
        }
    }
    f(&normalise(key))
}

impl VolumeMap {
    pub fn new() -> Self {
        Self::default()
    }

    /// `key` is a drive letter (`C:`) or a device name; both are normalised.
    pub fn insert(&mut self, key: &str, disks: Vec<u32>) {
        let key = normalise(key);
        self.names
            .entry(key.clone())
            .or_insert_with(|| Arc::from(volume_name(&key).as_str()));
        self.map.insert(key, disks);
    }

    /// Remember where the volume `key` lies on its disks: `(disk, start offset, length)` of each
    /// extent. A zero length, or one that does not fit in a u64 offset, is ignored.
    pub fn insert_spans(&mut self, key: &str, spans: &[(u32, u64, u64)]) {
        let key = normalise(key);
        for &(disk, start, len) in spans {
            let Some(end) = start.checked_add(len).filter(|_| len > 0) else {
                continue;
            };
            self.spans.push(Span {
                disk,
                start,
                end,
                key: key.clone(),
            });
        }
    }

    /// The volume that holds byte `offset` of `disk` (D100): what tells where a physical I/O went
    /// when no file name is known. `None` when no known volume covers it (unallocated space, a
    /// disk without volumes).
    pub fn volume_at(&self, disk: u32, offset: u64) -> Option<Arc<str>> {
        let span = self
            .spans
            .iter()
            .find(|s| s.disk == disk && s.start <= offset && offset < s.end)?;
        Some(
            self.names
                .get(&span.key)
                .cloned()
                .unwrap_or_else(|| Arc::from(volume_name(&span.key).as_str())),
        )
    }

    /// `insert` plus the kind of the volume (from the drive type).
    pub fn insert_with_kind(&mut self, key: &str, disks: Vec<u32>, kind: VolumeKind) {
        self.kinds.insert(normalise(key), kind);
        self.insert(key, disks);
    }

    /// Remember that the drive letter `letter` (`Z:`) is of `kind` but has no disk behind it
    /// (mapped network drive, RAM disk): events on it are counted as not attributable. Anything
    /// that is not a plain drive letter is ignored.
    pub fn mark_unattributed(&mut self, letter: &str, kind: VolumeKind) {
        let key = normalise(letter);
        if is_drive(&key) {
            self.unattributed.insert(key, kind);
        }
    }

    /// Remember that the device `device` (e.g. `\Device\HarddiskVolume3`) is drive `letter` (`C:`).
    pub fn insert_letter(&mut self, device: &str, letter: &str) {
        let letter = letter.to_ascii_uppercase();
        let shared = self
            .names
            .entry(normalise(&letter))
            .or_insert_with(|| Arc::from(letter.as_str()))
            .clone();
        self.names.insert(normalise(device), shared);
        self.letters.insert(normalise(device), letter);
    }

    /// Volume name of a path: the drive letter (`C:`), or the device key when the device has no
    /// known letter. `None` for UNC, relative, empty or unmapped paths (they stay disk-level).
    pub fn volume_for_path(&self, path: &str) -> Option<Arc<str>> {
        let (key, _) = split_raw(path)?;
        let key = normalise(key);
        if !self.map.contains_key(&key) {
            return None;
        }
        self.names.get(&key).cloned()
    }

    /// `\Device\HarddiskVolume3\a.txt` -> `C:\a.txt` when the drive letter is known;
    /// any other path is returned unchanged.
    pub fn friendly_path(&self, path: &str) -> String {
        if let Some((key, rest)) = split_raw(path) {
            if key.starts_with('\\') {
                if let Some(letter) = self.letters.get(&normalise(key)) {
                    return format!("{letter}{rest}");
                }
            }
        }
        path.to_string()
    }

    /// False when the volume of `path` is mapped to disks and `disk` is none of them: a
    /// transfer seen on `disk` cannot be of that file (D141).
    pub fn path_may_be_on(&self, path: &str, disk: u32) -> bool {
        let Some((key, _)) = split_raw(path) else {
            return true;
        };
        self.map
            .get(&normalise(key))
            .is_none_or(|disks| disks.is_empty() || disks.contains(&disk))
    }

    /// `path_may_be_on`, and the volume of `path` is not another than the one that holds byte
    /// `offset` of `disk`: partitions share a disk number, so only the offset tells a stale name
    /// of `C:` from a transfer on `D:` (D141). True whenever either volume is unknown.
    pub fn path_may_be_at(&self, path: &str, disk: u32, offset: u64) -> bool {
        self.path_may_be_on(path, disk)
            && match (self.volume_for_path(path), self.volume_at(disk, offset)) {
                (Some(named), Some(held)) => named == held,
                _ => true,
            }
    }

    /// Disk for a path: the first extent's disk (D4). `None` if unknown or no extents.
    pub fn disk_for_path(&self, path: &str) -> Option<u32> {
        let (key, _) = split_raw(path)?;
        self.map.get(&normalise(key))?.first().copied()
    }

    /// Kind and attribution of the target of `path`: a mapped volume gives its recorded kind
    /// (`Local` when none was recorded); a drive letter marked unattributed gives its kind;
    /// anything else is judged by the form of the path alone (UNC, redirector, RAM disk).
    pub fn target(&self, path: &str) -> Target {
        let key = split_raw(path).map(|(k, _)| normalise(k));
        self.target_of(key.as_deref(), path)
    }

    /// `target`, `disk_for_path`, `volume_for_path` and `friendly_path` in one go, for the hot
    /// path of the collector: the volume key is split and lower-cased once.
    pub fn resolve<'a>(&'a self, path: &'a str) -> Resolved<'a> {
        let Some((raw, rest)) = split_raw(path) else {
            return Resolved {
                target: self.target_of(None, path),
                disk: None,
                volume: None,
                letter: None,
            };
        };
        with_normalised(raw, |key| {
            let disks = self.map.get(key);
            Resolved {
                target: self.target_of(Some(key), path),
                disk: disks.and_then(|d| d.first().copied()),
                volume: disks.and_then(|_| self.names.get(key).cloned()),
                letter: if raw.starts_with('\\') {
                    self.letters.get(key).map(|l| (l.as_str(), rest))
                } else {
                    None
                },
            }
        })
    }

    /// `target` with the normalised volume key of `path` already at hand.
    fn target_of(&self, key: Option<&str>, path: &str) -> Target {
        if let Some(k) = key {
            if self.map.get(k).is_some_and(|d| !d.is_empty()) {
                return Target {
                    kind: self.kinds.get(k).copied().unwrap_or(VolumeKind::Local),
                    attributed: true,
                };
            }
            if let Some(kind) = self.unattributed.get(k) {
                return Target {
                    kind: *kind,
                    attributed: false,
                };
            }
        }
        Target {
            kind: path_kind(path),
            attributed: false,
        }
    }

    /// Kind and span of every known volume by display name (`C:`, or the device key without a
    /// letter), for the surfaces. Letters without a disk have `spans == 0`.
    pub fn notes(&self) -> VolumeNotes {
        let mut notes = VolumeNotes::new();
        let mut keys: Vec<&String> = self.map.keys().collect();
        keys.sort();
        for key in keys {
            let Some(name) = self.names.get(key) else {
                continue;
            };
            let note = VolumeNote {
                kind: self.kinds.get(key).copied().unwrap_or(VolumeKind::Local),
                spans: u32::try_from(self.map[key].len()).unwrap_or(u32::MAX),
            };
            notes.entry(name.to_string()).or_insert(note);
        }
        let mut letters: Vec<(&String, &VolumeKind)> = self.unattributed.iter().collect();
        letters.sort();
        for (key, kind) in letters {
            notes.entry(volume_name(key)).or_insert(VolumeNote {
                kind: *kind,
                spans: 0,
            });
        }
        notes
    }
}

fn normalise(k: &str) -> String {
    k.to_ascii_lowercase()
}

/// Display name of a normalised key: a drive letter is upper case, a device key stays lower case.
fn volume_name(key: &str) -> String {
    if is_drive(key) {
        key.to_ascii_uppercase()
    } else {
        key.to_string()
    }
}

fn is_drive(k: &str) -> bool {
    let b = k.as_bytes();
    b.len() == 2 && b[0].is_ascii_alphabetic() && b[1] == b':'
}

/// Parse a user supplied volume (`c`, `C:`, `c:\`, `C:/`) into the canonical `C:`.
/// Anything else (paths, several letters, digits, empty) is rejected.
pub fn parse_volume_arg(s: &str) -> Option<String> {
    let t = s.trim();
    let t = t.strip_suffix(['\\', '/']).unwrap_or(t);
    let t = t.strip_suffix(':').unwrap_or(t);
    let mut it = t.chars();
    let c = it.next()?;
    if it.next().is_some() || !c.is_ascii_alphabetic() {
        return None;
    }
    Some(format!("{}:", c.to_ascii_uppercase()))
}

/// True when `canonical_volume(v) == v`, checked without allocating (hot path of the aggregator).
pub(crate) fn is_canonical_volume(v: &str) -> bool {
    let b = v.as_bytes();
    if b.len() == 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        b[0].is_ascii_uppercase()
    } else {
        !b.iter().any(u8::is_ascii_uppercase)
    }
}

/// Canonical form of a volume name for lookups: drive letters upper case, device keys lower case.
pub fn canonical_volume(v: &str) -> String {
    volume_name(&v.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_drive_and_device_paths() {
        assert_eq!(split_volume("c:\\a\\b"), Some(("C:".into(), "\\a\\b")));
        assert_eq!(
            split_volume("\\Device\\HarddiskVolume3\\x.txt"),
            Some(("\\device\\harddiskvolume3".into(), "\\x.txt"))
        );
        assert_eq!(split_volume("\\\\server\\share\\f"), None);
        assert_eq!(split_volume("relative\\f"), None);
        assert_eq!(split_volume("\\Device\\"), None);
        assert_eq!(split_volume(""), None);
    }

    #[test]
    fn non_ascii_path_does_not_panic() {
        assert_eq!(split_volume("é:\\x"), None);
        assert_eq!(split_volume("\\Devicé\\x"), None);
    }

    #[test]
    fn multibyte_char_straddling_the_prefix_does_not_panic() {
        // byte 8 falls inside the second `é`
        assert_eq!(split_volume(r"\Deviéé\x"), None);
    }

    #[test]
    fn friendly_path_uses_the_drive_letter_only_when_known() {
        let mut m = VolumeMap::new();
        m.insert_letter(r"\Device\HarddiskVolume3", "c:");
        assert_eq!(
            m.friendly_path(r"\Device\HarddiskVolume3\Users\a.txt"),
            r"C:\Users\a.txt"
        );
        assert_eq!(m.friendly_path(r"\device\harddiskvolume3\x"), r"C:\x");
        assert_eq!(
            m.friendly_path(r"\Device\HarddiskVolume9\x"),
            r"\Device\HarddiskVolume9\x"
        );
        assert_eq!(m.friendly_path(r"D:\x"), r"D:\x");
        assert_eq!(m.friendly_path(""), "");
    }

    #[test]
    fn maps_to_first_disk_and_notes_the_span() {
        let mut m = VolumeMap::new();
        m.insert("C:", vec![0]);
        m.insert("\\Device\\HarddiskVolume5", vec![2, 3]);
        assert_eq!(m.disk_for_path("C:\\Windows"), Some(0));
        assert_eq!(m.disk_for_path("c:\\x"), Some(0));
        assert_eq!(m.disk_for_path("\\Device\\HarddiskVolume5\\a"), Some(2));
        let notes = m.notes();
        assert_eq!(notes["\\device\\harddiskvolume5"].spans, 2);
        assert_eq!(notes["C:"].spans, 1);
        assert_eq!(m.disk_for_path("D:\\x"), None);
    }

    #[test]
    fn volume_for_path_names_drive_letters_and_mapped_devices() {
        let mut m = VolumeMap::new();
        m.insert("C:", vec![0]);
        m.insert(r"\Device\HarddiskVolume3", vec![0]);
        m.insert_letter(r"\Device\HarddiskVolume3", "c:");
        m.insert(r"\Device\HarddiskVolume9", vec![1]);
        let v = |p: &str| m.volume_for_path(p).map(|a| a.to_string());
        assert_eq!(v(r"c:\x").as_deref(), Some("C:"));
        assert_eq!(v(r"C:\x").as_deref(), Some("C:"));
        // a device with a known letter reports the letter
        assert_eq!(v(r"\Device\HarddiskVolume3\a").as_deref(), Some("C:"));
        assert_eq!(v(r"\DEVICE\harddiskvolume3\a").as_deref(), Some("C:"));
        // a device without a letter reports the device key
        assert_eq!(
            v(r"\Device\HarddiskVolume9\a").as_deref(),
            Some(r"\device\harddiskvolume9")
        );
        // unknown drive, unknown device, UNC, relative, empty, bare device
        assert_eq!(v(r"D:\x"), None);
        assert_eq!(v(r"\Device\HarddiskVolume77\a"), None);
        assert_eq!(v(r"\server\share\f"), None);
        assert_eq!(v(r"\?\UNC\server\share"), None);
        assert_eq!(v(r"rel\f"), None);
        assert_eq!(v(""), None);
        assert_eq!(v(r"\Device\"), None);
    }

    #[test]
    fn letter_registered_before_the_device_still_wins() {
        let mut m = VolumeMap::new();
        m.insert_letter(r"\Device\HarddiskVolume3", "e:");
        m.insert(r"\Device\HarddiskVolume3", vec![2]);
        assert_eq!(
            m.volume_for_path(r"\Device\HarddiskVolume3\f").as_deref(),
            Some("E:")
        );
    }

    #[test]
    fn the_volume_of_a_disk_offset_comes_from_the_extents() {
        let mut m = VolumeMap::new();
        m.insert(r"\Device\HarddiskVolume3", vec![0]);
        m.insert_letter(r"\Device\HarddiskVolume3", "c:");
        m.insert(r"\Device\HarddiskVolume5", vec![0, 1]);
        m.insert_spans(r"\Device\HarddiskVolume3", &[(0, 1_000, 5_000)]);
        m.insert_spans(
            r"\Device\HarddiskVolume5",
            &[(0, 6_000, 4_000), (1, 0, 100)],
        );
        let at = |m: &VolumeMap, d, o| m.volume_at(d, o).map(|v| v.to_string());
        let at = |d, o| at(&m, d, o);
        assert_eq!(at(0, 1_000).as_deref(), Some("C:"));
        assert_eq!(at(0, 5_999).as_deref(), Some("C:"));
        // the end is exclusive, and the next extent starts there; a device without a letter is
        // named by its key
        assert_eq!(at(0, 6_000).as_deref(), Some(r"\device\harddiskvolume5"));
        assert_eq!(at(1, 99).as_deref(), Some(r"\device\harddiskvolume5"));
        assert_eq!(at(0, 999), None, "before the first volume");
        assert_eq!(at(0, 10_000), None, "after the last");
        assert_eq!(at(2, 1_000), None, "another disk");
        // a zero length and an overflowing extent are not kept
        m.insert_spans(
            r"\Device\HarddiskVolume3",
            &[(0, 20_000, 0), (0, u64::MAX, 5)],
        );
        let after = |d, o| m.volume_at(d, o);
        assert_eq!(after(0, 20_000), None);
        assert_eq!(after(0, u64::MAX), None);
    }

    #[test]
    fn a_name_is_not_believed_on_another_partition_of_its_disk() {
        let mut m = VolumeMap::new();
        let (c, d) = (r"\Device\HarddiskVolume3", r"\Device\HarddiskVolume4");
        for (device, letter, start) in [(c, "C:", 1_000), (d, "D:", 2_000)] {
            m.insert(device, vec![0]);
            // the real map holds the letter as a key too
            m.insert(letter, vec![0]);
            m.insert_letter(device, letter);
            m.insert_spans(device, &[(0, start, 1_000)]);
        }
        assert!(m.path_may_be_at(r"\Device\HarddiskVolume3\a", 0, 1_500));
        assert!(!m.path_may_be_at(r"\Device\HarddiskVolume3\a", 0, 2_500));
        assert!(!m.path_may_be_at(r"D:\a", 0, 1_500));
        // outside every extent, or a path of no known volume: nothing to tell them apart by
        assert!(m.path_may_be_at(r"C:\a", 0, 9_000));
        assert!(m.path_may_be_at(r"\\server\share\a", 0, 2_500));
        // another disk altogether
        assert!(!m.path_may_be_at(r"C:\a", 1, 1_500));
    }

    #[test]
    fn volume_names_are_shared_allocations() {
        let mut m = VolumeMap::new();
        m.insert("C:", vec![0]);
        let a = m.volume_for_path(r"C:\a").unwrap();
        let b = m.volume_for_path(r"c:\b").unwrap();
        assert!(Arc::ptr_eq(&a, &b));
    }

    #[test]
    fn parse_volume_arg_accepts_letters_only() {
        for (inp, want) in [
            ("c", "C:"),
            ("C", "C:"),
            ("c:", "C:"),
            (" d: ", "D:"),
            (r"c:\", "C:"),
            ("C:/", "C:"),
            ("z", "Z:"),
        ] {
            assert_eq!(parse_volume_arg(inp).as_deref(), Some(want), "{inp}");
        }
        for bad in [
            "",
            " ",
            ":",
            "1",
            "1:",
            "cd",
            r"c:\x",
            r"C:\Users",
            r"\srv\s",
            "é",
            "é:",
            "c::",
            "/",
        ] {
            assert_eq!(parse_volume_arg(bad), None, "{bad}");
        }
    }

    #[test]
    fn is_canonical_matches_canonical_volume() {
        for v in ["C:", "c:", "", "C", r"\device\x", r"\Device\X", "é:", "ab"] {
            assert_eq!(is_canonical_volume(v), canonical_volume(v) == v, "{v}");
        }
    }

    #[test]
    fn canonical_volume_normalises_case() {
        assert_eq!(canonical_volume("c:"), "C:");
        assert_eq!(canonical_volume("C:"), "C:");
        assert_eq!(
            canonical_volume(r"\Device\HarddiskVolume3"),
            r"\device\harddiskvolume3"
        );
    }

    #[test]
    fn target_uses_the_map_then_the_marked_letters_then_the_path_form() {
        let mut m = VolumeMap::new();
        m.insert_with_kind("C:", vec![0], VolumeKind::Local);
        m.insert_with_kind("E:", vec![2], VolumeKind::Removable);
        m.insert("F:", vec![3]); // no kind recorded: Local
        m.insert_with_kind(r"\Device\HarddiskVolume9", vec![4], VolumeKind::Virtual);
        m.insert_with_kind("G:", vec![], VolumeKind::Local); // no extents: not attributed
        m.mark_unattributed("z:", VolumeKind::Network);
        m.mark_unattributed("R:", VolumeKind::Virtual);
        m.mark_unattributed(r"\Device\x", VolumeKind::Network); // not a letter: ignored
        m.mark_unattributed("", VolumeKind::Network);
        let t = |p: &str| m.target(p);
        let attributed = |kind| Target {
            kind,
            attributed: true,
        };
        let not = |kind| Target {
            kind,
            attributed: false,
        };
        assert_eq!(t(r"c:\Windows"), attributed(VolumeKind::Local));
        assert_eq!(t(r"E:\x"), attributed(VolumeKind::Removable));
        assert_eq!(t(r"f:\x"), attributed(VolumeKind::Local));
        assert_eq!(
            t(r"\DEVICE\harddiskvolume9\a"),
            attributed(VolumeKind::Virtual)
        );
        // a mapped drive and a RAM disk letter with no disk, with and without a trailing slash
        assert_eq!(t(r"Z:\share\f"), not(VolumeKind::Network));
        assert_eq!(t("z:"), not(VolumeKind::Network));
        assert_eq!(t(r"R:\"), not(VolumeKind::Virtual));
        // an empty extent list is not attributed; its kind comes from the path form (unknown)
        assert_eq!(t(r"G:\x"), not(VolumeKind::Unknown));
        // path forms of volumes the map does not know
        assert_eq!(t(r"\\srv\share\f"), not(VolumeKind::Network));
        assert_eq!(t(r"\\?\UNC\srv\share\f"), not(VolumeKind::Network));
        assert_eq!(t(r"\Device\Mup\srv\share"), not(VolumeKind::Network));
        assert_eq!(t(r"\Device\Ramdisk\f"), not(VolumeKind::Virtual));
        assert_eq!(
            t(r"\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}\f"),
            not(VolumeKind::Unknown)
        );
        assert_eq!(t(r"Y:\x"), not(VolumeKind::Unknown));
        assert_eq!(t(r"\Device\HarddiskVolume77\x"), not(VolumeKind::Unknown));
        assert_eq!(t(""), not(VolumeKind::Unknown));
        assert_eq!(t(r"rel\f"), not(VolumeKind::Unknown));
    }

    #[test]
    fn resolve_agrees_with_the_single_lookups() {
        let mut m = VolumeMap::new();
        let long = format!(r"\Device\{}", "V".repeat(KEY_BUF));
        m.insert_with_kind("C:", vec![0], VolumeKind::Local);
        m.insert(r"\Device\HarddiskVolume3", vec![1, 2]);
        m.insert_letter(r"\Device\HarddiskVolume3", "d:");
        m.insert(r"\Device\HarddiskVolume9", vec![]);
        m.insert(&long, vec![5]);
        m.insert_letter(r"\Device\HarddiskVolume7", "e:");
        m.mark_unattributed("Z:", VolumeKind::Network);
        let long_file = format!(r"{long}\f");
        for path in [
            r"c:\a",
            r"C:\a",
            r"\DEVICE\harddiskvolume3\a\b",
            r"\Device\HarddiskVolume9\a",
            r"\Device\HarddiskVolume7\a",
            r"\Device\HarddiskVolume99\a",
            long_file.as_str(),
            r"z:\f",
            r"\\srv\share\f",
            r"rel\f",
            r"\Device\",
            "",
        ] {
            let r = m.resolve(path);
            assert_eq!(r.target, m.target(path), "{path}");
            assert_eq!(r.disk, m.disk_for_path(path), "{path}");
            assert_eq!(r.volume, m.volume_for_path(path), "{path}");
            let friendly = r.friendly().unwrap_or_else(|| path.to_string());
            assert_eq!(friendly, m.friendly_path(path), "{path}");
        }
        assert_eq!(m.resolve(&long_file).disk, Some(5));
    }

    #[test]
    fn notes_give_kind_and_span_per_volume_name() {
        let mut m = VolumeMap::new();
        m.insert_with_kind("C:", vec![0], VolumeKind::Local);
        m.insert_with_kind(r"\Device\HarddiskVolume3", vec![0], VolumeKind::Local);
        m.insert_letter(r"\Device\HarddiskVolume3", "c:");
        m.insert_with_kind("D:", vec![1, 2, 3], VolumeKind::Local);
        m.insert_with_kind(r"\Device\HarddiskVolume9", vec![5], VolumeKind::Virtual);
        m.insert_with_kind("E:", vec![], VolumeKind::Removable);
        m.insert("F:", vec![6]);
        m.mark_unattributed("Z:", VolumeKind::Network);
        let n = m.notes();
        let note = |kind, spans| VolumeNote { kind, spans };
        assert_eq!(n["C:"], note(VolumeKind::Local, 1));
        assert_eq!(n["D:"], note(VolumeKind::Local, 3));
        assert_eq!(n[r"\device\harddiskvolume9"], note(VolumeKind::Virtual, 1));
        assert_eq!(n["E:"], note(VolumeKind::Removable, 0));
        assert_eq!(n["F:"], note(VolumeKind::Local, 1));
        assert_eq!(n["Z:"], note(VolumeKind::Network, 0));
        // the device of C: shares the letter's entry instead of adding its own
        assert_eq!(n.len(), 6, "{n:?}");
        assert!(VolumeMap::new().notes().is_empty());
    }

    #[test]
    fn a_letter_of_the_map_wins_over_an_unattributed_mark() {
        let mut m = VolumeMap::new();
        m.insert_with_kind("D:", vec![1], VolumeKind::Local);
        m.mark_unattributed("D:", VolumeKind::Network);
        assert_eq!(
            m.target(r"D:\x"),
            Target {
                kind: VolumeKind::Local,
                attributed: true
            }
        );
        assert_eq!(m.notes()["D:"].kind, VolumeKind::Local);
    }
}
