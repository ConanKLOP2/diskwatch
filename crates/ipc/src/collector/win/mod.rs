//! Windows side of the collector protocol.

pub(crate) mod client;
pub(crate) mod launch;
pub(crate) mod peer;
pub(crate) mod server;

use crate::win::io::{new_event, raw, set_event};
use std::io;
use std::os::windows::io::OwnedHandle;
use std::sync::Arc;
use std::time::Duration;
use windows::Win32::Foundation::WAIT_OBJECT_0;
use windows::Win32::System::Threading::WaitForSingleObject;

/// The SID of the user this process runs as, in string form.
pub fn current_user_sid() -> io::Result<String> {
    crate::win::sec::current_user_sid_string()
}

/// A wait in the milliseconds Windows takes, never `INFINITE` (`u32::MAX`).
pub(crate) fn wait_millis(d: Duration) -> u32 {
    u32::try_from(d.as_millis()).map_or(u32::MAX - 1, |ms| ms.min(u32::MAX - 1))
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
        // SAFETY: the event handle is valid while `self` holds it.
        unsafe { WaitForSingleObject(raw(&self.0), wait_millis(d)) == WAIT_OBJECT_0 }
    }

    pub(crate) fn handle(&self) -> &OwnedHandle {
        &self.0
    }
}
