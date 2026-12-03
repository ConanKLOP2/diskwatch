//! The reverse of the bridge (D75): a headless ELEVATED collector (`diskwatch collector`) traces
//! ETW and hands its per-second rows to ONE unprivileged client, the program that started it.
//!
//! SECURITY MODEL (read before changing anything):
//! - What crosses the pipe is NOT redacted: process names and full file paths of every process,
//!   other users and SYSTEM included.
//! - The collector serves exactly the process named on its command line (pid and creation time,
//!   handle held open), which must run as the same user in the same session, at medium integrity
//!   or above, outside any AppContainer, from `diskwatch.exe` / `diskwatch-gui.exe` in the
//!   collector's own folder. The image check only prevents confusion: it is not a security
//!   boundary (code injected into that process, or a program that runs the genuine one under a
//!   console it owns, sees the data).
//! - The client accepts data only from a pipe owned by Administrators or SYSTEM, served by the
//!   process it started, which runs `diskwatch.exe` from the client's folder.
//! - The pipe: one instance, first-instance flag, local only, a protected DACL for the user and an
//!   explicit medium integrity label that also forbids reading up.
//! - The collector accepts three fixed requests made of integers, writes no file, starts no
//!   process, and ends on the first violation. Nothing is traced before a verified `hello`.

pub mod machine;
pub mod proto;
pub mod wire;

#[cfg(windows)]
mod win;
#[cfg(windows)]
pub use win::{
    client::{run_client, ClientEvent, ClientPolicy, ClientTiming},
    current_user_sid,
    launch::{
        drive_allowed, elevated_launcher, exe_wide, launch_error, new_launch_args, Helper, Launcher,
    },
    server::{check_client, serve, ClientFacts, ServerPolicy, ServerStatus, ServerTiming},
    StopSignal,
};

#[cfg(test)]
mod tests;
#[cfg(all(test, windows))]
mod win_tests;
