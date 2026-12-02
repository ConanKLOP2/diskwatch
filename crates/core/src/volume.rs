//! Path to volume parsing and volume to disk mapping.

use std::collections::HashMap;
use std::sync::Arc;

/// Split a path into a volume key and the rest.
/// `C:\a\b` -> (`C:`, `\a\b`); `\Device\HarddiskVolume3\a` -> (`\device\harddiskvolume3`, `\a`).
/// Returns `None` for paths without a recognisable volume (UNC, relative, empty).
pub fn split_volume(path: &str) -> Option<(String, &str)> {
    let b = path.as_bytes();
    if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        let key = path[..2].to_ascii_uppercase();
        return Some((key, &path[2..]));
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
        return Some((path[..key_len].to_ascii_lowercase(), &path[key_len..]));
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
        let (key, _) = split_volume(path)?;
        let key = normalise(&key);
        if !self.map.contains_key(&key) {
            return None;
        }
        self.names.get(&key).cloned()
    }

    /// `\Device\HarddiskVolume3\a.txt` -> `C:\a.txt` when the drive letter is known;
    /// any other path is returned unchanged.
    pub fn friendly_path(&self, path: &str) -> String {
        if let Some((key, rest)) = split_volume(path) {
            if key.starts_with('\\') {
                if let Some(letter) = self.letters.get(&normalise(&key)) {
                    return format!("{letter}{rest}");
                }
            }
        }
        path.to_string()
    }

    /// Disk for a path: the first extent's disk (D4). `None` if unknown or no extents.
    pub fn disk_for_path(&self, path: &str) -> Option<u32> {
        let (key, _) = split_volume(path)?;
        self.map.get(&normalise(&key))?.first().copied()
    }

    /// True when the volume spans more than one disk (attribution is approximate).
    pub fn is_multi_disk(&self, path: &str) -> bool {
        split_volume(path)
            .and_then(|(k, _)| self.map.get(&normalise(&k)).map(|d| d.len() > 1))
            .unwrap_or(false)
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
pub fn is_canonical_volume(v: &str) -> bool {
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
    fn maps_to_first_disk_and_flags_multi() {
        let mut m = VolumeMap::new();
        m.insert("C:", vec![0]);
        m.insert("\\Device\\HarddiskVolume5", vec![2, 3]);
        assert_eq!(m.disk_for_path("C:\\Windows"), Some(0));
        assert_eq!(m.disk_for_path("c:\\x"), Some(0));
        assert_eq!(m.disk_for_path("\\Device\\HarddiskVolume5\\a"), Some(2));
        assert!(m.is_multi_disk("\\device\\harddiskvolume5\\a"));
        assert!(!m.is_multi_disk("C:\\x"));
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
}
