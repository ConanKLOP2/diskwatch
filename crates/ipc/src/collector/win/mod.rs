//! Windows side of the collector protocol.

pub(crate) mod client;
pub(crate) mod launch;
pub(crate) mod peer;
pub(crate) mod server;

use crate::win::io::{new_event, set_event, wait_event};
use std::io;
use std::os::windows::io::OwnedHandle;
use std::sync::Arc;
use std::time::Duration;

/// The SID of the user this process runs as, in string form.
pub fn current_user_sid() -> io::Result<String> {
    crate::win::sec::current_user_sid_string()
}

/// A "stop now" flag that pipe waits can watch (a manual-reset event).
#[derive(Clone)]
pub struct StopSignal(Arc<OwnedHandle>);

impl StopSignal {
    pub fn new() -> io::Result<Self> {
        Ok(Self(Arc::new(new_event()?)))
    }

    pub fn set(&self) {
        set_event(&self.0);
    }

    pub fn is_set(&self) -> bool {
        self.wait(Duration::ZERO)
    }

    /// Sleep up to `d`; true when the signal is set.
    pub fn wait(&self, d: Duration) -> bool {
        wait_event(&self.0, d)
    }

    pub(crate) fn handle(&self) -> &OwnedHandle {
        &self.0
    }
}
