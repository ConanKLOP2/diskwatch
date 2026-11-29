//! Pure conversion of decoded Kernel-File events into core `IoEvent`s.

use crate::names::NameTable;
use diskwatch_core::{IoEvent, IoKind, VolumeMap};
use std::sync::Arc;

/// `Microsoft-Windows-Kernel-File` event ids (checked against the provider manifest).
pub const EVENT_NAME_CREATE: u16 = 10;
pub const EVENT_CREATE: u16 = 12;
pub const EVENT_READ: u16 = 15;
pub const EVENT_WRITE: u16 = 16;

/// Fields already extracted from an ETW record by the Windows glue.
#[derive(Debug, Clone)]
pub enum RawEvent {
    NameCreate {
        file_key: u64,
        name: String,
    },
    Create {
        file_object: u64,
        name: String,
    },
    Io {
        kind: IoKind,
        pid: u32,
        file_object: u64,
        file_key: u64,
        size: u32,
    },
}

/// Counters of events that could not be attributed (shown to the user, never hidden).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct DecodeStats {
    /// I/O whose file name is unknown (handle opened before the trace started).
    pub unnamed: u64,
    /// I/O whose path does not belong to a known volume (network, unmounted, relative).
    pub unmapped: u64,
    /// I/O of zero bytes.
    pub empty: u64,
}

pub struct Decoder {
    names: NameTable,
    volumes: VolumeMap,
    stats: DecodeStats,
}

impl Decoder {
    pub fn new(volumes: VolumeMap, name_cap: usize) -> Self {
        Self {
            names: NameTable::new(name_cap),
            volumes,
            stats: DecodeStats::default(),
        }
    }

    pub fn stats(&self) -> &DecodeStats {
        &self.stats
    }

    pub fn name_evictions(&self) -> u64 {
        self.names.evictions()
    }

    /// Feed one event. Returns an `IoEvent` for a read/write that maps to a disk.
    /// `process` is only called for events that will be returned.
    pub fn feed(
        &mut self,
        ts_ms: u64,
        raw: RawEvent,
        process: impl FnOnce(u32) -> Arc<str>,
    ) -> Option<IoEvent> {
        match raw {
            RawEvent::NameCreate { file_key, name } => {
                self.names.set_key(file_key, Arc::from(name));
                None
            }
            RawEvent::Create { file_object, name } => {
                self.names.set_object(file_object, Arc::from(name));
                None
            }
            RawEvent::Io {
                kind,
                pid,
                file_object,
                file_key,
                size,
            } => {
                if size == 0 {
                    self.stats.empty = self.stats.empty.saturating_add(1);
                    return None;
                }
                let Some(path) = self.names.lookup(file_object, file_key) else {
                    self.stats.unnamed = self.stats.unnamed.saturating_add(1);
                    return None;
                };
                let Some(disk) = self.volumes.disk_for_path(&path) else {
                    self.stats.unmapped = self.stats.unmapped.saturating_add(1);
                    return None;
                };
                Some(IoEvent {
                    ts_ms,
                    disk,
                    pid,
                    process: process(pid),
                    file: Some(Arc::from(self.volumes.friendly_path(&path))),
                    kind,
                    bytes: u64::from(size),
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dec() -> Decoder {
        let mut v = VolumeMap::new();
        v.insert("\\Device\\HarddiskVolume3", vec![1]);
        v.insert("C:", vec![1]);
        Decoder::new(v, 100)
    }

    fn io(kind: IoKind, obj: u64, key: u64, size: u32) -> RawEvent {
        RawEvent::Io {
            kind,
            pid: 42,
            file_object: obj,
            file_key: key,
            size,
        }
    }

    fn who(_: u32) -> Arc<str> {
        Arc::from("x.exe")
    }

    #[test]
    fn name_then_io_gives_event_on_the_right_disk() {
        let mut d = dec();
        assert!(d
            .feed(
                0,
                RawEvent::NameCreate {
                    file_key: 7,
                    name: "\\Device\\HarddiskVolume3\\a.txt".into()
                },
                who
            )
            .is_none());
        let e = d.feed(5000, io(IoKind::Write, 1, 7, 4096), who).unwrap();
        assert_eq!(e.disk, 1);
        assert_eq!(e.bytes, 4096);
        assert_eq!(e.kind, IoKind::Write);
        assert_eq!(e.pid, 42);
        assert_eq!(e.file.as_deref(), Some("\\Device\\HarddiskVolume3\\a.txt"));
        assert_eq!(&*e.process, "x.exe");
    }

    #[test]
    fn event_path_uses_the_drive_letter() {
        let mut v = VolumeMap::new();
        v.insert(r"\Device\HarddiskVolume3", vec![1]);
        v.insert_letter(r"\Device\HarddiskVolume3", "C:");
        let mut d = Decoder::new(v, 10);
        d.feed(
            0,
            RawEvent::NameCreate {
                file_key: 1,
                name: r"\Device\HarddiskVolume3\dir\g.bin".into(),
            },
            who,
        );
        let e = d.feed(0, io(IoKind::Read, 0, 1, 8), who).unwrap();
        assert_eq!(e.file.as_deref(), Some(r"C:\dir\g.bin"));
        assert_eq!(e.disk, 1);
    }

    #[test]
    fn create_by_object_names_the_io() {
        let mut d = dec();
        d.feed(
            0,
            RawEvent::Create {
                file_object: 5,
                name: "C:\\b.bin".into(),
            },
            who,
        );
        let e = d.feed(0, io(IoKind::Read, 5, 99, 10), who).unwrap();
        assert_eq!(e.disk, 1);
        assert_eq!(e.kind, IoKind::Read);
    }

    #[test]
    fn unattributable_events_are_counted_not_dropped_silently() {
        let mut d = dec();
        assert!(d.feed(0, io(IoKind::Read, 1, 1, 10), who).is_none());
        d.feed(
            0,
            RawEvent::Create {
                file_object: 2,
                name: "\\\\server\\share\\f".into(),
            },
            who,
        );
        assert!(d.feed(0, io(IoKind::Read, 2, 2, 10), who).is_none());
        assert!(d.feed(0, io(IoKind::Read, 2, 2, 0), who).is_none());
        assert_eq!(
            d.stats(),
            &DecodeStats {
                unnamed: 1,
                unmapped: 1,
                empty: 1
            }
        );
    }

    #[test]
    fn name_table_evictions_are_reported() {
        let mut d = Decoder::new(VolumeMap::new(), 1);
        assert_eq!(d.name_evictions(), 0);
        for k in 0..3 {
            d.feed(
                0,
                RawEvent::NameCreate {
                    file_key: k,
                    name: "x".into(),
                },
                who,
            );
        }
        assert_eq!(d.name_evictions(), 2);
    }

    #[test]
    fn process_lookup_only_for_returned_events() {
        let mut d = dec();
        let e = d.feed(0, io(IoKind::Read, 1, 1, 10), |_| {
            panic!("process must not be resolved for dropped events")
        });
        assert!(e.is_none());
    }
}
