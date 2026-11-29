//! Data source of `diskwatch mcp`: prefer the running (possibly elevated) diskwatch app through
//! the bridge, and fall back to collecting locally when there is none.
//!
//! Local collection is started lazily and only when needed: a second elevated ETW session would
//! compete with the app's own.

use crate::monitor::LiveSource;
use diskwatch_core::report::Report;
use diskwatch_core::watch::Alert;
use diskwatch_ipc::BridgeClient;
use diskwatch_mcp::ReportSource;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

/// How often a missing bridge is looked for again (the user may switch it on later).
const RECONNECT_EVERY: Duration = Duration::from_secs(5);

pub struct ChainSource {
    use_bridge: bool,
    bridge: Mutex<BridgeState>,
    local: OnceLock<LiveSource>,
}

struct BridgeState {
    client: Option<BridgeClient>,
    last_try: Option<Instant>,
}

impl ChainSource {
    /// `use_bridge == false` never looks for the app (`--no-bridge`).
    pub fn new(use_bridge: bool) -> Self {
        Self {
            use_bridge,
            bridge: Mutex::new(BridgeState {
                client: None,
                last_try: None,
            }),
            local: OnceLock::new(),
        }
    }

    fn local(&self) -> &LiveSource {
        self.local.get_or_init(LiveSource::start)
    }

    /// Run `f` on the bridge client when there is one (connecting when due); `None` means "use
    /// the local source". A failing client is dropped so the next call tries again later.
    fn with_bridge<R>(&self, f: impl FnOnce(&mut BridgeClient) -> Result<R, String>) -> Option<R> {
        if !self.use_bridge {
            return None;
        }
        let mut st = self.bridge.lock().ok()?;
        if st.client.is_none() {
            let due = st.last_try.is_none_or(|t| t.elapsed() >= RECONNECT_EVERY);
            if !due {
                return None;
            }
            st.last_try = Some(Instant::now());
            st.client = connect_client();
        }
        let client = st.client.as_mut()?;
        match f(client) {
            Ok(v) => Some(v),
            Err(_) => {
                st.client = None;
                None
            }
        }
    }
}

impl ReportSource for ChainSource {
    fn report(&self, window_secs: u64) -> Report {
        self.with_bridge(|c| c.report(window_secs))
            .unwrap_or_else(|| self.local().report(window_secs))
    }

    fn alerts(&self) -> Vec<Alert> {
        self.with_bridge(|c| c.alerts())
            .unwrap_or_else(|| self.local().alerts())
    }

    fn status(&self) -> String {
        match self.with_bridge(|c| c.status()) {
            Some(text) => format!("via the running diskwatch app ({text})"),
            None => self.local().status(),
        }
    }
}

/// Connect to the app. DEBUG builds only (never in a release): `DISKWATCH_BRIDGE_PIPE` selects
/// another pipe name and, together with it, the image-name check of the server is skipped, so
/// end-to-end tests can use their own server without touching the real bridge.
fn connect_client() -> Option<BridgeClient> {
    #[cfg(debug_assertions)]
    if let Some(name) = std::env::var_os("DISKWATCH_BRIDGE_PIPE") {
        return BridgeClient::connect_named(&name.to_string_lossy(), false);
    }
    BridgeClient::connect()
}
