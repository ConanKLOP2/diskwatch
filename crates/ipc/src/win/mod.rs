//! Windows named-pipe plumbing. The only place in this crate with `unsafe`.

pub(crate) mod client;
pub(crate) mod io;
pub(crate) mod sec;
pub(crate) mod server;
