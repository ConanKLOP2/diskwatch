//! ETW collector (M3). Pure decoding lives in `decode`, `diskio`, `lifetimes`
//! and `names`; the Windows glue
//! lives in `volumes`, `elevation`, `services`, `session`, `sessions`, `disktrace` and
//! `rundown`.

pub mod channel;
pub mod decode;
pub mod diskio;
#[cfg(windows)]
mod disktrace;
pub mod lifetimes;
pub mod names;
#[cfg(windows)]
pub mod rundown;

#[cfg(windows)]
pub mod elevation;
#[cfg(windows)]
pub mod services;
#[cfg(windows)]
pub mod session;
#[cfg(windows)]
pub mod sessions;
#[cfg(windows)]
pub mod volumes;
