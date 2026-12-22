//! What kind of place an I/O target is (D70): a local volume, a network share, a virtual disk, a
//! removable drive, or unknown. Pure: the Windows glue passes in what it learned (drive type,
//! extent count) and this module decides and counts. Nothing here reads the machine.

use crate::fmt::human_bytes;
use std::collections::BTreeMap;

/// The kind of place a file lives on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub enum VolumeKind {
    /// A volume on a fixed local disk.
    Local,
    /// A network share (UNC path, mapped network drive).
    Network,
    /// A virtual volume (RAM disk, mounted virtual disk) that is not a physical disk.
    Virtual,
    /// A removable drive (USB stick, card, optical disc).
    Removable,
    /// The path form or the drive type does not say.
    #[default]
    Unknown,
}

impl VolumeKind {
    /// Every kind, in display order.
    pub const ALL: [VolumeKind; 5] = [
        VolumeKind::Local,
        VolumeKind::Network,
        VolumeKind::Virtual,
        VolumeKind::Removable,
        VolumeKind::Unknown,
    ];

    /// Stable lower-case word used in the CLI, the MCP output and the bridge.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Network => "network",
            Self::Virtual => "virtual",
            Self::Removable => "removable",
            Self::Unknown => "unknown",
        }
    }

    /// True for the kinds whose drive letter can exist with no local disk volume behind it
    /// (mapped network drive, RAM disk, optical or card drive): the volume map marks such
    /// letters so their I/O is counted as not attributable.
    pub fn is_off_disk(self) -> bool {
        matches!(self, Self::Network | Self::Virtual | Self::Removable)
    }

    /// Inverse of `as_str`; `None` for any other text.
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.as_str() == s)
    }
}

/// `GetDriveType` result to a kind: removable and optical drives, fixed disks, remote drives and
/// RAM disks are known; "unknown" and "no root dir" (and anything new) stay unknown.
pub fn kind_from_drive_type(drive_type: u32) -> VolumeKind {
    match drive_type {
        2 | 5 => VolumeKind::Removable, // DRIVE_REMOVABLE, DRIVE_CDROM
        3 => VolumeKind::Local,         // DRIVE_FIXED
        4 => VolumeKind::Network,       // DRIVE_REMOTE
        6 => VolumeKind::Virtual,       // DRIVE_RAMDISK
        _ => VolumeKind::Unknown,
    }
}

/// Kind of a path from its form alone (no machine state). UNC paths (`\\server\share`,
/// `\\?\UNC\...`) and the network redirector devices are `Network`; RAM disk and virtual-disk
/// device names are `Virtual`; everything else, including drive letters and `\\?\Volume{guid}\`,
/// is `Unknown` because only the volume map knows what is behind a letter.
pub fn path_kind(path: &str) -> VolumeKind {
    // `\\?\`, `\\.\` and `\??\` are the same prefix; `UNC\` after it is a network path.
    let rest = ["\\\\?\\", "\\\\.\\", "\\??\\"]
        .iter()
        .find_map(|p| strip_prefix_ci(path, p));
    if let Some(rest) = rest {
        if strip_prefix_ci(rest, "UNC\\").is_some() {
            return VolumeKind::Network;
        }
        return VolumeKind::Unknown;
    }
    if let Some(rest) = path.strip_prefix("\\\\") {
        // `\\server\share`; `\\` alone or `\\\x` has no server and is not a path to a share.
        let server = rest.split('\\').next().unwrap_or("");
        return if server.is_empty() {
            VolumeKind::Unknown
        } else {
            VolumeKind::Network
        };
    }
    if let Some(rest) = strip_prefix_ci(path, "\\Device\\") {
        let device = rest.split('\\').next().unwrap_or("");
        if ["mup", "lanmanredirector", "webdavredirector", "dfsclient"]
            .iter()
            .any(|n| device.eq_ignore_ascii_case(n))
        {
            return VolumeKind::Network;
        }
        if ["ramdisk", "vhdharddisk"]
            .iter()
            .any(|p| strip_prefix_ci(device, p).is_some())
        {
            return VolumeKind::Virtual;
        }
    }
    VolumeKind::Unknown
}

/// `s` without `prefix` (ASCII case-insensitive), or `None`. Safe on any UTF-8 input.
fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let head = s.as_bytes().get(..prefix.len())?;
    if head.eq_ignore_ascii_case(prefix.as_bytes()) {
        // The prefix is ASCII, so a match ends on a character boundary.
        s.get(prefix.len()..)
    } else {
        None
    }
}

/// What the volume map knows about one volume: its kind and how many disks back it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VolumeNote {
    pub kind: VolumeKind,
    /// Number of physical or virtual disks the volume spans (0 = not attributed to any disk).
    /// More than one (Storage Spaces, dynamic or spanned volumes): its I/O is attributed to the
    /// first disk only, so the numbers of that disk are approximate.
    pub spans: u32,
}

impl VolumeNote {
    /// `Some(n)` when the volume spans more than one disk.
    pub fn spans_disks(&self) -> Option<u32> {
        (self.spans > 1).then_some(self.spans)
    }

    /// `local`, `local, spans 2 disks`: the short text used on the text surfaces.
    pub fn label(&self) -> String {
        match self.spans_disks() {
            Some(n) => format!("{}, spans {n} disks", self.kind.as_str()),
            None => self.kind.as_str().to_string(),
        }
    }
}

/// Notes by volume name (`C:`, or the lower-case device key when there is no letter).
pub type VolumeNotes = BTreeMap<String, VolumeNote>;

/// Events and bytes counted for one bucket.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Tally {
    pub events: u64,
    pub bytes: u64,
}

/// A `Tally` per `VolumeKind`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KindTally {
    pub local: Tally,
    pub network: Tally,
    pub virtual_: Tally,
    pub removable: Tally,
    pub unknown: Tally,
}

impl KindTally {
    fn slot(&mut self, kind: VolumeKind) -> &mut Tally {
        match kind {
            VolumeKind::Local => &mut self.local,
            VolumeKind::Network => &mut self.network,
            VolumeKind::Virtual => &mut self.virtual_,
            VolumeKind::Removable => &mut self.removable,
            VolumeKind::Unknown => &mut self.unknown,
        }
    }

    /// Count one event of `bytes` bytes under `kind` (saturating).
    pub fn add(&mut self, kind: VolumeKind, bytes: u64) {
        let t = self.slot(kind);
        t.events = t.events.saturating_add(1);
        t.bytes = t.bytes.saturating_add(bytes);
    }

    pub fn get(&self, kind: VolumeKind) -> Tally {
        match kind {
            VolumeKind::Local => self.local,
            VolumeKind::Network => self.network,
            VolumeKind::Virtual => self.virtual_,
            VolumeKind::Removable => self.removable,
            VolumeKind::Unknown => self.unknown,
        }
    }

    /// All kinds together (saturating).
    pub fn total(&self) -> Tally {
        VolumeKind::ALL.iter().fold(Tally::default(), |acc, k| {
            let t = self.get(*k);
            Tally {
                events: acc.events.saturating_add(t.events),
                bytes: acc.bytes.saturating_add(t.bytes),
            }
        })
    }

    /// `network 12 events (3.0 KB), virtual 1 event (512 B)`: the kinds with events, in display
    /// order; `None` when nothing was counted.
    pub fn summary(&self) -> Option<String> {
        let parts: Vec<String> = VolumeKind::ALL
            .iter()
            .filter_map(|k| {
                let t = self.get(*k);
                (t.events > 0).then(|| {
                    let noun = if t.events == 1 { "event" } else { "events" };
                    // Precision loss above 2^53 is irrelevant for a displayed size.
                    format!(
                        "{} {} {noun} ({})",
                        k.as_str(),
                        t.events,
                        human_bytes(t.bytes as f64)
                    )
                })
            })
            .collect();
        (!parts.is_empty()).then(|| parts.join(", "))
    }

    /// The one-line note of the text surfaces: `not attributable: network 12 events (3.0 KB)`.
    /// `None` when nothing was counted.
    pub fn note(&self) -> Option<String> {
        self.summary().map(|s| format!("not attributable: {s}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_form_table() {
        use VolumeKind::*;
        for (path, want) in [
            // UNC in its three spellings, any case, with and without a trailing slash
            (r"\\server\share\f.txt", Network),
            (r"\\server\share\", Network),
            (r"\\server", Network),
            (r"\\SERVER\Share", Network),
            (r"\\?\UNC\server\share\f", Network),
            (r"\\?\unc\server\share\", Network),
            (r"\\.\UNC\server\share", Network),
            (r"\??\UNC\server\share", Network),
            // redirector devices
            (r"\Device\Mup\server\share\f", Network),
            (r"\Device\Mup", Network),
            (r"\device\mup\", Network),
            (
                r"\Device\LanmanRedirector\;Z:000000\server\share\f",
                Network,
            ),
            (r"\Device\WebDavRedirector\host\dav", Network),
            (r"\Device\DfsClient\corp\root", Network),
            // virtual device names
            (r"\Device\Ramdisk\f", Virtual),
            (r"\Device\RamDisk1\f", Virtual),
            (r"\Device\VhdHardDisk{1234}\f", Virtual),
            (r"\device\vhdharddisk", Virtual),
            (r"\Device\Ramdisk", Virtual),
            // the form alone says nothing about these
            (r"C:\Windows", Unknown),
            (r"c:\windows\", Unknown),
            (r"c:", Unknown),
            (r"Z:\share", Unknown),
            (r"\\?\C:\x", Unknown),
            (
                r"\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}\f",
                Unknown,
            ),
            (r"\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}", Unknown),
            (
                r"\??\Volume{01234567-89ab-cdef-0123-456789abcdef}\f",
                Unknown,
            ),
            (r"\Device\HarddiskVolume3\f", Unknown),
            (r"\Device\HarddiskVolume3", Unknown),
            (r"\Device\", Unknown),
            (r"\Device", Unknown),
            (r"\Device\Mupx\f", Unknown),
            (r"\Device\Mu", Unknown),
            (r"\\", Unknown),
            (r"\\\x", Unknown),
            (r"\\?\", Unknown),
            (r"\\?\UNC", Unknown),
            (r"relative\f", Unknown),
            (r"\rooted", Unknown),
            ("", Unknown),
        ] {
            assert_eq!(path_kind(path), want, "{path}");
        }
    }

    #[test]
    fn non_ascii_and_short_input_never_panic() {
        for p in [
            "é",
            "\\",
            "\\é",
            "\\\\é",
            "\\\\?é",
            "\\\\?\\é",
            "\\Devicé\\x",
            "\\Deviéé\\x",
            "\\\\?\\UNé",
            "\\??\\é\\",
            "日本語",
            "\\Device\\日本",
        ] {
            let _ = path_kind(p);
        }
        // a multi-byte character straddling the prefix length is not a match
        assert_eq!(path_kind("\\Deviéé\\Mup"), VolumeKind::Unknown);
        assert_eq!(path_kind("\\\\é\\s"), VolumeKind::Network);
    }

    #[test]
    fn drive_types_map_to_kinds() {
        use VolumeKind::*;
        for (t, want) in [
            (0, Unknown),
            (1, Unknown),
            (2, Removable),
            (3, Local),
            (4, Network),
            (5, Removable),
            (6, Virtual),
            (7, Unknown),
            (u32::MAX, Unknown),
        ] {
            assert_eq!(kind_from_drive_type(t), want, "{t}");
        }
    }

    #[test]
    fn kind_words_round_trip() {
        for k in VolumeKind::ALL {
            assert_eq!(VolumeKind::parse(k.as_str()), Some(k));
        }
        assert_eq!(VolumeKind::Virtual.as_str(), "virtual");
        for bad in ["", "Local", "net", "network ", "virtual_"] {
            assert_eq!(VolumeKind::parse(bad), None, "{bad}");
        }
        assert_eq!(VolumeKind::default(), VolumeKind::Unknown);
    }

    #[test]
    fn only_kinds_that_can_lack_a_disk_are_marked_off_disk() {
        let off: Vec<VolumeKind> = VolumeKind::ALL
            .into_iter()
            .filter(|k| k.is_off_disk())
            .collect();
        assert_eq!(
            off,
            vec![
                VolumeKind::Network,
                VolumeKind::Virtual,
                VolumeKind::Removable
            ]
        );
    }

    #[test]
    fn note_flags_only_more_than_one_disk() {
        let n = |spans| VolumeNote {
            kind: VolumeKind::Local,
            spans,
        };
        assert_eq!(n(0).spans_disks(), None);
        assert_eq!(n(1).spans_disks(), None);
        assert_eq!(n(2).spans_disks(), Some(2));
        assert_eq!(n(0).label(), "local");
        assert_eq!(n(1).label(), "local");
        assert_eq!(n(3).label(), "local, spans 3 disks");
        assert_eq!(VolumeNote::default().label(), "unknown");
    }

    #[test]
    fn tally_counts_per_kind_and_saturates() {
        let mut t = KindTally::default();
        assert_eq!(t.total(), Tally::default());
        assert_eq!(t.summary(), None);
        assert_eq!(t.note(), None);
        t.add(VolumeKind::Network, 1024);
        t.add(VolumeKind::Network, 512);
        t.add(VolumeKind::Virtual, 1);
        t.add(VolumeKind::Local, 10);
        t.add(VolumeKind::Removable, 20);
        t.add(VolumeKind::Unknown, 30);
        assert_eq!(
            t.get(VolumeKind::Network),
            Tally {
                events: 2,
                bytes: 1536
            }
        );
        assert_eq!(t.get(VolumeKind::Virtual).events, 1);
        assert_eq!(t.get(VolumeKind::Local).bytes, 10);
        assert_eq!(t.get(VolumeKind::Removable).bytes, 20);
        assert_eq!(t.get(VolumeKind::Unknown).bytes, 30);
        assert_eq!(
            t.total(),
            Tally {
                events: 6,
                bytes: 1597
            }
        );
        // overflow: nothing wraps
        t.add(VolumeKind::Network, u64::MAX);
        assert_eq!(t.get(VolumeKind::Network).bytes, u64::MAX);
        assert_eq!(t.total().bytes, u64::MAX);
        let mut full = KindTally::default();
        full.network.events = u64::MAX;
        full.add(VolumeKind::Network, 0);
        assert_eq!(full.network.events, u64::MAX);
        full.unknown.events = 1;
        assert_eq!(full.total().events, u64::MAX);
    }

    #[test]
    fn summary_lists_the_kinds_with_events_in_order() {
        let mut t = KindTally::default();
        t.add(VolumeKind::Virtual, 512);
        t.add(VolumeKind::Network, 3072);
        t.add(VolumeKind::Network, 0);
        assert_eq!(
            t.summary().as_deref(),
            Some("network 2 events (3.0 KB), virtual 1 event (512 B)")
        );
        assert_eq!(
            t.note().as_deref(),
            Some("not attributable: network 2 events (3.0 KB), virtual 1 event (512 B)")
        );
        let mut u = KindTally::default();
        u.add(VolumeKind::Unknown, 1);
        assert_eq!(u.summary().as_deref(), Some("unknown 1 event (1 B)"));
    }
}
