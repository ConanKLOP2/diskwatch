//! Library behind the `diskwatch` binary: formatting, export and the live collector glue.

pub mod compare;
pub mod cumulative;
pub mod duration;
pub mod export;
pub mod filter_args;
pub mod localtime;
pub mod presets;
pub mod proctree;
pub mod reconcile;
pub mod render;
pub mod run;
pub mod update;
pub mod volume;
pub mod watch_config;

#[cfg(windows)]
pub mod bridge_source;
#[cfg(windows)]
pub mod collector;
#[cfg(windows)]
pub mod job;
#[cfg(windows)]
pub mod live;
#[cfg(windows)]
pub mod monitor;
pub mod tui;
