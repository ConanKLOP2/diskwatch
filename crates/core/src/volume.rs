//! Path to volume parsing and volume to disk mapping.

use std::collections::HashMap;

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
}

impl VolumeMap {
    pub fn new() -> Self {
        Self::default()
    }

    /// `key` is a drive letter (`C:`) or a device name; both are normalised.
    pub fn insert(&mut self, key: &str, disks: Vec<u32>) {
        self.map.insert(normalise(key), disks);
    }

    /// Remember that the device `device` (e.g. `\Device\HarddiskVolume3`) is drive `letter` (`C:`).
    pub fn insert_letter(&mut self, device: &str, letter: &str) {
        self.letters
            .insert(normalise(device), letter.to_ascii_uppercase());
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
}
