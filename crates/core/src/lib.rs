//! Pure aggregation of disk I/O events. No Windows dependency.

pub mod activity;
pub mod aggregate;
pub mod alert_log;
pub mod buildinfo;
pub mod cache;
pub mod capped;
pub mod clock;
pub mod delta;
pub mod error_log;
pub mod filter;
pub mod finding_log;
pub mod fmt;
pub mod model;
pub mod profile;
pub mod reconcile;
pub mod report;
pub mod sha256;
pub mod target;
#[cfg(test)]
mod test_child;
pub mod update_info;
pub mod volume;
pub mod watch;
pub mod watch_presets;

pub use aggregate::{Aggregator, Config, Filter, SortBy};
pub use model::{known_pid, pid_text, Counters, DeltaRow, IoEvent, IoKind, Totals, NO_PID};
pub use target::{KindTally, Tally, VolumeKind, VolumeNote, VolumeNotes};
pub use volume::{canonical_volume, parse_volume_arg, split_volume, Target, VolumeMap};
