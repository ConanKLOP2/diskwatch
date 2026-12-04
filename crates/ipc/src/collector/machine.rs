//! What the elevated collector does with its one connected client (D75). Pure: the clock and the
//! data source are given by the caller, so every way out is tested without ETW or a pipe.
//!
//! The rule: whenever an exit is decided, the feed is dropped (which stops the ETW session)
//! BEFORE the caller sees the decision.

use super::proto::{
    parse_request, BadRequest, Bucket, ExitReason, Request, FROZEN_GAP, HEALTH_EVERY,
    HELLO_DEADLINE, IDLE_DEADLINE, MAX_ROWS_PER_POLL, SERVER_BURST, SERVER_PER_SEC,
};
use super::wire::{self, Budget, WireStats};
use diskwatch_core::DeltaRow;
use std::time::Duration;

/// One batch of rows taken from the source.
#[derive(Debug, Default)]
pub struct Batch {
    pub rows: Vec<DeltaRow>,
    pub more: bool,
    pub stats: WireStats,
}

/// The data source of the collector. Dropping it must stop whatever it started.
pub trait Feed {
    /// Slow, bounded preparation that starts nothing. Called once, right before `start`; the
    /// caller looks again whether the client is still wanted in between.
    fn prepare(&mut self) {}
    /// Start collecting. Called once, only after the client passed every check and said hello.
    /// False when tracing cannot start.
    fn start(&mut self) -> bool;
    /// False once nothing more will ever arrive (the trace session was stopped, the thread that
    /// reads it ended, or its data is poisoned).
    fn healthy(&mut self) -> bool;
    /// Take at most `max_rows` rows while `fits` accepts them; `None` when the source is broken.
    fn take(&mut self, max_rows: usize, fits: &mut dyn FnMut(&DeltaRow) -> bool) -> Option<Batch>;
}

/// What to do after a request.
#[derive(Debug, Default)]
pub struct Step {
    pub reply: Option<Vec<u8>>,
    /// The collector ends; the feed is already gone.
    pub end: Option<ExitReason>,
}

enum State {
    AwaitHello {
        since: u64,
    },
    Serving {
        next_seq: u64,
        last_request: u64,
        last_health: u64,
    },
    Done(ExitReason),
}

pub struct Machine<F: Feed> {
    feed: Option<F>,
    state: State,
    /// When the deadlines were last looked at.
    seen: u64,
    bucket: Bucket,
    session: u64,
    build: String,
}

fn ms(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

impl<F: Feed> Machine<F> {
    /// A client has just passed the identity checks at `now` (milliseconds on a monotonic clock).
    pub fn connected(feed: F, session: u64, build: String, now: u64) -> Self {
        Self {
            feed: Some(feed),
            state: State::AwaitHello { since: now },
            seen: now,
            bucket: Bucket::new(SERVER_BURST, SERVER_PER_SEC, now),
            session,
            build,
        }
    }

    /// Drop the feed and stay ended. The first reason wins.
    pub fn end(&mut self, reason: ExitReason) -> ExitReason {
        if let State::Done(first) = self.state {
            return first;
        }
        self.state = State::Done(reason);
        self.feed = None;
        reason
    }

    fn finish(&mut self, reason: ExitReason, reply: Option<Vec<u8>>) -> Step {
        Step {
            reply,
            end: Some(self.end(reason)),
        }
    }

    /// The server passes here every few hundred milliseconds. A much longer pause means this
    /// process was frozen (sleep, hibernation; the monotonic clock of Windows runs on): the
    /// client could not be heard, so its deadline starts again.
    fn excuse_pause(&mut self, now: u64) {
        let pause = now.saturating_sub(self.seen);
        self.seen = now;
        if pause <= ms(FROZEN_GAP) {
            return;
        }
        match &mut self.state {
            State::AwaitHello { since } => *since = now,
            State::Serving { last_request, .. } => *last_request = now,
            State::Done(_) => {}
        }
    }

    /// Check the deadlines and the health of the feed. Call it often: see `excuse_pause`.
    pub fn tick(&mut self, now: u64) -> Option<ExitReason> {
        self.excuse_pause(now);
        let due = |since: u64, d: Duration| now.saturating_sub(since) >= ms(d);
        let reason = match &mut self.state {
            State::Done(r) => return Some(*r),
            State::AwaitHello { since } => {
                due(*since, HELLO_DEADLINE).then_some(ExitReason::NoHello)
            }
            State::Serving {
                last_request,
                last_health,
                ..
            } => {
                if due(*last_request, IDLE_DEADLINE) {
                    Some(ExitReason::Idle)
                } else if due(*last_health, HEALTH_EVERY) {
                    *last_health = now;
                    let ok = self.feed.as_mut().is_some_and(Feed::healthy);
                    (!ok).then_some(ExitReason::FeedLost)
                } else {
                    None
                }
            }
        };
        reason.map(|r| self.end(r))
    }

    /// `on_line_unless` with a client that is never lost.
    #[cfg(test)]
    pub(crate) fn on_line(&mut self, line: &[u8], now: u64, wall_ms: u64) -> Step {
        self.on_line_unless(line, now, wall_ms, &|| None)
    }

    /// A complete request line arrived. `wall_ms` is the Unix time sent along with the rows.
    /// `gone` is asked right before tracing would start (the client can be lost while the feed
    /// prepares), and its reason ends the collector instead.
    pub fn on_line_unless(
        &mut self,
        line: &[u8],
        now: u64,
        wall_ms: u64,
        gone: &dyn Fn() -> Option<ExitReason>,
    ) -> Step {
        if let State::Done(r) = self.state {
            return Step {
                reply: None,
                end: Some(r),
            };
        }
        // The deadlines hold even for a line that arrives just after them.
        if let Some(r) = self.tick(now) {
            return Step {
                reply: None,
                end: Some(r),
            };
        }
        let request = match parse_request(line) {
            Ok(r) => r,
            Err(BadRequest::Version) if matches!(self.state, State::AwaitHello { .. }) => {
                return self.finish(ExitReason::VersionMismatch, Some(wire::refusal("version")));
            }
            Err(_) => return self.violation(),
        };
        if !self.bucket.take(now) {
            return self.finish(ExitReason::RateLimited, Some(wire::refusal("rate")));
        }
        let (session, wanted) = (self.session, request);
        match (&mut self.state, wanted) {
            (State::AwaitHello { .. }, Request::Hello) => {
                if let Some(f) = self.feed.as_mut() {
                    f.prepare();
                }
                if let Some(reason) = gone() {
                    return self.finish(reason, None);
                }
                let ok = self.feed.as_mut().is_some_and(|f| f.start() && f.healthy());
                if !ok {
                    return self.finish(ExitReason::EtwFailed, Some(wire::refusal("etw")));
                }
                self.state = State::Serving {
                    next_seq: 1,
                    last_request: now,
                    last_health: now,
                };
                Step {
                    reply: Some(wire::hello_response(&self.build, session)),
                    end: None,
                }
            }
            (
                State::Serving {
                    next_seq,
                    last_request,
                    ..
                },
                Request::Poll { session: s, seq },
            ) if s == session && seq == *next_seq => {
                *next_seq = next_seq.saturating_add(1);
                *last_request = now;
                let mut budget = Budget::default();
                let batch = self.feed.as_mut().and_then(|f| {
                    if !f.healthy() {
                        return None;
                    }
                    f.take(MAX_ROWS_PER_POLL, &mut |r| budget.fits(r))
                });
                match batch {
                    Some(b) => Step {
                        reply: Some(wire::poll_response(seq, wall_ms, &b.rows, b.more, &b.stats)),
                        end: None,
                    },
                    None => self.finish(ExitReason::FeedLost, Some(wire::refusal("feed"))),
                }
            }
            (State::Serving { next_seq, .. }, Request::Bye { session: s, seq })
                if s == session && seq == *next_seq =>
            {
                self.finish(ExitReason::Bye, Some(wire::bye_response()))
            }
            _ => self.violation(),
        }
    }

    /// A request line that cannot even be read (too long).
    pub fn violation(&mut self) -> Step {
        self.finish(ExitReason::Violation, Some(wire::refusal("violation")))
    }
}
