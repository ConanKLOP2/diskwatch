//! Which Windows services a process hosts (`svchost.exe` alone says nothing; `camsvc` does).
//!
//! STATUS: interface skeleton, implemented by the services work item. Windows only.

use diskwatch_core::watch::ProcessLabeler;

/// Maps a process id to the names of the services it hosts, using the service control
/// manager. The list is cached and refreshed at most every 30 seconds; a refresh never blocks
/// the caller for long and a failure keeps the previous list.
pub struct ServiceLabeler {
    // state is added by the work item
}

impl ServiceLabeler {
    pub fn new() -> Self {
        Self {}
    }

    /// Names of the services running in process `pid`, e.g. `["camsvc"]` (sorted, may be empty).
    pub fn services_of(&self, _pid: u32) -> Vec<String> {
        Vec::new() // TODO(services work item)
    }
}

impl Default for ServiceLabeler {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessLabeler for ServiceLabeler {
    fn label(&self, _pid: u32, _image: &str) -> Option<String> {
        None // TODO(services work item): only for shared hosts (svchost.exe), `a, b, c`
    }
}
