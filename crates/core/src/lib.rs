//! Pure aggregation of disk I/O events. No Windows dependency.

pub mod aggregate;
pub mod model;
pub mod report;
pub mod volume;

pub use aggregate::{Aggregator, Config, Filter, SortBy};
pub use model::{Counters, IoEvent, IoKind, Totals};
pub use volume::{split_volume, VolumeMap};
