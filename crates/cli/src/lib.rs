//! Library behind the `diskwatch` binary: formatting, export and the live collector glue.

pub mod duration;
pub mod export;
pub mod filter_args;
pub mod localtime;
pub mod reconcile;
pub mod render;
pub mod volume;
pub mod watch_config;

#[cfg(windows)]
pub mod bridge_source;
#[cfg(windows)]
pub mod live;
#[cfg(windows)]
pub mod monitor;
pub mod tui;
