//! Data source of `diskwatch mcp`: prefer the running (possibly elevated) diskwatch app through
//! the bridge, and fall back to collecting locally when there is none.
//!
//! Local collection is started lazily and only when needed: a second elevated ETW session would
//! compete with the app's own.

use crate::monitor::LiveSource;
use diskwatch_core::report::Report;
use diskwatch_core::watch::Alert;
use diskwatch_ipc::{BridgeClient, BridgeError};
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

    /// Run `f` on the bridge client when there is one (connecting when due). `Local` means "use
    /// the local source": there is no bridge, or its connection broke (the client is dropped so
    /// the next call tries again later). A `Server` answer means the app is there and refused
    /// this request (busy, over its ceiling): the connection is kept and NO local ETW session is
    /// started, since that would compete with the app's own.
    fn with_bridge<R>(
        &self,
        f: impl FnOnce(&mut BridgeClient) -> Result<R, BridgeError>,
    ) -> Outcome<R> {
        if !self.use_bridge {
            return Outcome::Local;
        }
        let Ok(mut st) = self.bridge.lock() else {
            return Outcome::Local;
        };
        if st.client.is_none() {
            let due = st.last_try.is_none_or(|t| t.elapsed() >= RECONNECT_EVERY);
            if !due {
                return Outcome::Local;
            }
            st.last_try = Some(Instant::now());
            st.client = connect_client();
        }
        let Some(client) = st.client.as_mut() else {
            return Outcome::Local;
        };
        let (outcome, keep) = classify(f(client));
        if !keep {
            st.client = None;
        }
        outcome
    }
}

/// What a bridge call came to.
#[derive(Debug, PartialEq, Eq)]
enum Outcome<R> {
    Ok(R),
    /// The app answered with an error; it is running, so do not collect locally.
    Server(String),
    /// No usable bridge: collect locally.
    Local,
}

/// Map a call result to its outcome and whether the client stays usable. Only a broken
/// connection (`Io`) sends the caller to the local source.
fn classify<R>(res: Result<R, BridgeError>) -> (Outcome<R>, bool) {
    match res {
        Ok(v) => (Outcome::Ok(v), true),
        Err(BridgeError::Server(m)) => (Outcome::Server(m), true),
        Err(BridgeError::Io(_)) => (Outcome::Local, false),
    }
}

impl ReportSource for ChainSource {
    fn report(&self, window_secs: u64) -> Report {
        match self.with_bridge(|c| c.report(window_secs)) {
            Outcome::Ok(r) => r,
            // Refused by the app: an empty report now, the bridge is asked again next time.
            Outcome::Server(_) => Report::default(),
            Outcome::Local => self.local().report(window_secs),
        }
    }

    fn alerts(&self) -> Vec<Alert> {
        match self.with_bridge(|c| c.alerts()) {
            Outcome::Ok(a) => a,
            Outcome::Server(_) => Vec::new(),
            Outcome::Local => self.local().alerts(),
        }
    }

    fn status(&self) -> String {
        match self.with_bridge(|c| c.status()) {
            Outcome::Ok(text) => format!("via the running diskwatch app ({text})"),
            Outcome::Server(m) => format!("the running diskwatch app refused the request ({m})"),
            Outcome::Local => self.local().status(),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_error_keeps_the_bridge_and_never_goes_local() {
        let (o, keep) = classify::<u8>(Err(BridgeError::Server("busy".into())));
        assert_eq!(o, Outcome::Server("busy".into()));
        assert!(keep, "the connection is healthy");
    }

    #[test]
    fn io_error_drops_the_client_and_goes_local() {
        let (o, keep) = classify::<u8>(Err(BridgeError::Io("closed".into())));
        assert_eq!(o, Outcome::Local);
        assert!(!keep);
    }

    #[test]
    fn success_keeps_the_client() {
        let (o, keep) = classify(Ok(7u8));
        assert_eq!(o, Outcome::Ok(7));
        assert!(keep);
    }

    #[test]
    fn disabled_bridge_is_local() {
        let s = ChainSource::new(false);
        assert_eq!(s.with_bridge(|_| Ok(1u8)), Outcome::Local);
    }
}
