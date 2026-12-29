//! Data source of `diskwatch mcp`: prefer the running (possibly elevated) diskwatch app through
//! the bridge, and fall back to collecting locally when there is none.
//!
//! Local collection is started only when there is no app to use (when `diskwatch mcp` starts, so
//! the watchdog has its history, or later if the app goes away): a second elevated ETW session
//! would compete with the app's own.

use crate::live::LiveOptions;
use crate::monitor::LiveSource;
use diskwatch_core::profile::Profile;
use diskwatch_core::report::{PathDetail, Report};
use diskwatch_core::update_info::{UpdateAnswer, UpdateInfo};
use diskwatch_core::watch::Alert;
use diskwatch_ipc::{BridgeClient, BridgeError};
use diskwatch_mcp::ReportSource;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

/// How often a missing bridge is looked for again (the user may switch it on later).
const RECONNECT_EVERY: Duration = Duration::from_secs(5);

pub struct ChainSource {
    use_bridge: bool,
    bridge: Mutex<BridgeState<BridgeClient>>,
    local: OnceLock<LiveSource>,
    /// The file name ceiling of the app's last report; `None` for local data.
    ceiling: Mutex<Option<PathDetail>>,
    /// Why the last report is empty, when the app refused it.
    refusal: Mutex<Option<String>>,
    profile: Profile,
    /// What the lazily started local collection traces (`--disk-io`, D67).
    live_options: LiveOptions,
}

struct BridgeState<C> {
    client: Option<C>,
    last_try: Option<Instant>,
}

impl<C> BridgeState<C> {
    fn new() -> Self {
        Self {
            client: None,
            last_try: None,
        }
    }
}

/// One bridge call with the connection logic, generic over the client and with the clock and
/// the connector injected so it is unit-testable. A connection attempt is made at most once per
/// `RECONNECT_EVERY`, whether or not it succeeded, except that a connection which served an
/// earlier call and broke (the app was closed or restarted) is looked for again at once: its
/// call is then answered by the app that is there now, not by the local source, which would
/// say "no administrator rights" for that one answer.
fn step<C, R>(
    st: &mut BridgeState<C>,
    now: Instant,
    mut connect: impl FnMut() -> Option<C>,
    mut f: impl FnMut(&mut C) -> Result<R, BridgeError>,
) -> Outcome<R> {
    let served_before = st.client.is_some();
    if !served_before {
        let due = st
            .last_try
            .is_none_or(|t| now.saturating_duration_since(t) >= RECONNECT_EVERY);
        if !due {
            return Outcome::Local;
        }
        st.last_try = Some(now);
        st.client = connect();
    }
    let outcome = call(st, &mut f);
    if served_before && matches!(outcome, Outcome::Local) {
        st.last_try = Some(now);
        st.client = connect();
        return call(st, &mut f);
    }
    outcome
}

/// `f` on the client, dropping the client when its connection broke.
fn call<C, R>(
    st: &mut BridgeState<C>,
    f: &mut impl FnMut(&mut C) -> Result<R, BridgeError>,
) -> Outcome<R> {
    let Some(client) = st.client.as_mut() else {
        return Outcome::Local;
    };
    let (outcome, keep) = classify(f(client));
    if !keep {
        st.client = None;
    }
    outcome
}

impl ChainSource {
    /// `use_bridge == false` never looks for the app (`--no-bridge`).
    pub fn new(use_bridge: bool, profile: Profile) -> Self {
        Self {
            use_bridge,
            bridge: Mutex::new(BridgeState::new()),
            local: OnceLock::new(),
            ceiling: Mutex::new(None),
            refusal: Mutex::new(None),
            profile,
            live_options: LiveOptions::default(),
        }
    }

    /// Options for the local collection, should it be started (the bridge's app decides its own).
    pub fn with_live_options(mut self, live_options: LiveOptions) -> Self {
        self.live_options = live_options;
        self
    }

    fn local(&self) -> &LiveSource {
        self.local
            .get_or_init(|| LiveSource::start_with(self.profile, self.live_options))
    }

    /// Run `f` on the bridge client when there is one (connecting when due). `Local` means "use
    /// the local source": there is no bridge, or its connection broke (the client is dropped so
    /// the next call tries again later). A `Server` answer means the app is there and refused
    /// this request (too many connections, an internal error, ...): the connection is kept and NO
    /// local ETW session is started, since that would compete with the app's own.
    fn with_bridge<R>(
        &self,
        f: impl FnMut(&mut BridgeClient) -> Result<R, BridgeError>,
    ) -> Outcome<R> {
        if !self.use_bridge {
            return Outcome::Local;
        }
        let Ok(mut st) = self.bridge.lock() else {
            return Outcome::Local;
        };
        step(&mut st, Instant::now(), connect_client, f)
    }
}

fn refused_status(message: &str) -> String {
    format!("the running diskwatch app refused the request ({message})")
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

/// The alert list of an outcome. A refusal is an empty list and never reaches `local`: an app
/// that predates `ended_alerts` answers "unknown op", and it is still the one collecting.
fn alert_list(outcome: Outcome<Vec<Alert>>, local: impl FnOnce() -> Vec<Alert>) -> Vec<Alert> {
    match outcome {
        Outcome::Ok(a) => a,
        Outcome::Server(_) => Vec::new(),
        Outcome::Local => local(),
    }
}

/// What a report call came to.
struct Answered {
    report: Report,
    ceiling: Option<PathDetail>,
    refusal: Option<String>,
}

/// A refusal is an empty report that says why, and never reaches `local`; the bridge is asked
/// again next time.
fn report_answer(
    outcome: Outcome<(Report, Option<PathDetail>)>,
    local: impl FnOnce() -> Report,
) -> Answered {
    let (report, ceiling, refusal) = match outcome {
        Outcome::Ok((report, ceiling)) => (report, ceiling, None),
        Outcome::Server(m) => {
            let why = format!("{}; nothing was read", refused_status(&m));
            (Report::default(), None, Some(why))
        }
        Outcome::Local => (local(), None, None),
    };
    Answered {
        report,
        ceiling,
        refusal,
    }
}

impl ReportSource for ChainSource {
    fn report(&self, window_secs: u64) -> Report {
        let outcome = self.with_bridge(|c| c.report(window_secs).map(|r| (r, c.path_ceiling())));
        let answer = report_answer(outcome, || self.local().report(window_secs));
        if let Ok(mut c) = self.ceiling.lock() {
            *c = answer.ceiling;
        }
        if let Ok(mut r) = self.refusal.lock() {
            *r = answer.refusal;
        }
        answer.report
    }

    fn refusal(&self) -> Option<String> {
        self.refusal.lock().ok().and_then(|r| r.clone())
    }

    fn source_path_ceiling(&self) -> Option<PathDetail> {
        self.ceiling.lock().ok().and_then(|c| *c)
    }

    fn alerts(&self) -> Vec<Alert> {
        alert_list(self.with_bridge(|c| c.alerts()), || self.local().alerts())
    }

    fn ended_alerts(&self) -> Vec<Alert> {
        alert_list(self.with_bridge(|c| c.ended_alerts()), || {
            self.local().ended_alerts()
        })
    }

    fn update_info(&self) -> UpdateInfo {
        match self.with_bridge(|c| c.update_info()) {
            Outcome::Ok(info) => info,
            // no app, or one that predates updates: nothing to say
            Outcome::Server(_) | Outcome::Local => UpdateInfo::off(),
        }
    }

    fn request_update(&self) -> UpdateAnswer {
        match self.with_bridge(|c| c.request_update()) {
            Outcome::Ok(answer) => answer,
            Outcome::Server(_) | Outcome::Local => UpdateAnswer::Off,
        }
    }

    fn status(&self) -> String {
        match self.with_bridge(|c| c.status()) {
            Outcome::Ok(text) => format!("via the running diskwatch app ({text})"),
            Outcome::Server(m) => refused_status(&m),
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

    /// Fake client: counts the calls it served.
    struct Fake {
        calls: u32,
    }

    fn call_ok(c: &mut Fake) -> Result<u32, BridgeError> {
        c.calls += 1;
        Ok(c.calls)
    }

    #[test]
    fn failed_connect_is_throttled_to_one_try_per_interval() {
        let t0 = Instant::now();
        let mut st = BridgeState::<Fake>::new();
        let tries = std::cell::Cell::new(0);
        let go = |st: &mut BridgeState<Fake>, at: Instant| {
            step(
                st,
                at,
                || {
                    tries.set(tries.get() + 1);
                    None
                },
                call_ok,
            )
        };
        assert_eq!(go(&mut st, t0), Outcome::Local);
        assert_eq!(go(&mut st, t0 + Duration::from_secs(1)), Outcome::Local);
        let just_before = t0 + RECONNECT_EVERY - Duration::from_millis(1);
        assert_eq!(go(&mut st, just_before), Outcome::Local);
        assert_eq!(
            tries.get(),
            1,
            "no new attempt before the interval has passed"
        );
        assert_eq!(go(&mut st, t0 + RECONNECT_EVERY), Outcome::Local);
        assert_eq!(tries.get(), 2, "due again exactly at the interval");
        // the throttle restarts from the last attempt, not from the first
        assert_eq!(
            go(&mut st, t0 + RECONNECT_EVERY + Duration::from_secs(1)),
            Outcome::Local
        );
        assert_eq!(tries.get(), 2);
    }

    #[test]
    fn connects_when_due_and_keeps_the_client_between_calls() {
        let t0 = Instant::now();
        let mut st = BridgeState::<Fake>::new();
        assert_eq!(
            step(&mut st, t0, || Some(Fake { calls: 0 }), call_ok),
            Outcome::Ok(1)
        );
        // connected: the connector is not used again, even long after
        let later = t0 + RECONNECT_EVERY * 10;
        assert_eq!(
            step(&mut st, later, || panic!("must not reconnect"), call_ok),
            Outcome::Ok(2)
        );
    }

    #[test]
    fn server_answer_keeps_the_client_and_is_not_local() {
        let t0 = Instant::now();
        let mut st = BridgeState::<Fake>::new();
        let o = step(
            &mut st,
            t0,
            || Some(Fake { calls: 0 }),
            |_| Err::<u32, _>(BridgeError::Server("busy".into())),
        );
        assert_eq!(o, Outcome::Server("busy".into()));
        assert!(st.client.is_some(), "the app is there, keep the connection");
        // next call needs no reconnect
        assert_eq!(
            step(&mut st, t0, || panic!("must not reconnect"), call_ok),
            Outcome::Ok(1)
        );
    }

    #[test]
    fn io_error_drops_the_client_and_retries_only_after_the_interval() {
        let t0 = Instant::now();
        let mut st = BridgeState::<Fake>::new();
        let o = step(
            &mut st,
            t0,
            || Some(Fake { calls: 0 }),
            |_| Err::<u32, _>(BridgeError::Io("closed".into())),
        );
        assert_eq!(o, Outcome::Local);
        assert!(st.client.is_none());
        // too early: no connect attempt
        let o = step(
            &mut st,
            t0 + Duration::from_secs(1),
            || panic!("throttled"),
            call_ok,
        );
        assert_eq!(o, Outcome::Local);
        // due: reconnects and serves
        let o = step(
            &mut st,
            t0 + RECONNECT_EVERY,
            || Some(Fake { calls: 10 }),
            call_ok,
        );
        assert_eq!(o, Outcome::Ok(11));
    }

    #[test]
    fn a_connection_that_broke_is_replaced_at_once_when_the_app_is_still_there() {
        let t0 = Instant::now();
        let mut st = BridgeState::<Fake>::new();
        // served before, then the pipe died: `calls == 0` stands for a dead connection
        st.client = Some(Fake { calls: 0 });
        st.last_try = Some(t0);
        let later = t0 + RECONNECT_EVERY * 4;
        let o = step(
            &mut st,
            later,
            || Some(Fake { calls: 100 }),
            |c| {
                if c.calls == 0 {
                    return Err(BridgeError::Io("closed".into()));
                }
                call_ok(c)
            },
        );
        assert_eq!(o, Outcome::Ok(101), "the app's answer, not the local one");
        assert!(st.client.is_some());
    }

    #[test]
    fn a_broken_connection_with_no_app_left_goes_local_and_waits_before_trying_again() {
        let t0 = Instant::now();
        let mut st = BridgeState::<Fake>::new();
        st.client = Some(Fake { calls: 0 });
        let tries = std::cell::Cell::new(0);
        let dead = |c: &mut Fake| {
            let _ = c;
            Err::<u32, _>(BridgeError::Io("closed".into()))
        };
        let o = step(
            &mut st,
            t0,
            || {
                tries.set(tries.get() + 1);
                None
            },
            dead,
        );
        assert_eq!((o, tries.get()), (Outcome::Local, 1));
        assert!(st.client.is_none());
        // the look just made counts for the throttle
        let o = step(
            &mut st,
            t0 + Duration::from_secs(1),
            || panic!("throttled"),
            dead,
        );
        assert_eq!(o, Outcome::Local);
    }

    #[test]
    fn a_connection_made_for_this_call_is_not_retried() {
        let t0 = Instant::now();
        let mut st = BridgeState::<Fake>::new();
        let tries = std::cell::Cell::new(0);
        let o = step(
            &mut st,
            t0,
            || {
                tries.set(tries.get() + 1);
                Some(Fake { calls: 0 })
            },
            |_| Err::<u32, _>(BridgeError::Io("closed".into())),
        );
        assert_eq!((o, tries.get()), (Outcome::Local, 1));
    }

    #[test]
    fn without_a_bridge_alerts_and_status_are_those_of_the_local_source() {
        let chain = ChainSource::new(false, Profile::Standard);
        // put in place beforehand: the test starts no sampling and no tracing
        assert!(chain.local.set(LiveSource::about_to_alert()).is_ok());
        chain.local().tick();
        assert_eq!(chain.alerts().len(), 1);
        assert_eq!(chain.status(), chain.local().status());
        assert!(chain.status().starts_with("ETW running"));
    }

    #[test]
    fn an_app_without_the_cleared_alerts_op_never_starts_local_collection() {
        let mut st = BridgeState::<Fake>::new();
        let o = step(
            &mut st,
            Instant::now(),
            || Some(Fake { calls: 0 }),
            |_| Err::<Vec<Alert>, _>(BridgeError::Server("unknown op".into())),
        );
        assert!(alert_list(o, || panic!("must not collect locally")).is_empty());
        assert!(st.client.is_some(), "the connection is kept");
    }

    #[test]
    fn without_a_bridge_cleared_alerts_are_those_of_the_local_source() {
        let chain = ChainSource::new(false, Profile::Standard);
        // put in place beforehand: the test starts no sampling and no tracing
        assert!(chain.local.set(LiveSource::with_a_cleared_alert()).is_ok());
        assert_eq!(chain.ended_alerts().len(), 1);
        assert!(chain.alerts().is_empty());
    }

    #[test]
    fn a_refused_report_says_why_and_never_goes_local() {
        let a = report_answer(Outcome::Server("too many connections".into()), || {
            panic!("must not collect locally")
        });
        assert_eq!(
            a.refusal.as_deref(),
            Some(
                "the running diskwatch app refused the request (too many connections); \
                 nothing was read"
            )
        );
        assert!(a.report.disks.is_empty());
        let a = report_answer(Outcome::Local, Report::default);
        assert_eq!(a.refusal, None);
    }

    #[test]
    fn disabled_bridge_is_local() {
        let s = ChainSource::new(false, Profile::Standard);
        assert_eq!(s.with_bridge(|_| Ok(1u8)), Outcome::Local);
    }
}
