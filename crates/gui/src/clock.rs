//! The wall clock of the GUI. In a normal build it is the process-wide clock of `diskwatch_core`;
//! in a test build it can be moved forward (per thread), so the UI checks (D53) can reach "the
//! demo alert is two minutes old" without waiting for two real minutes.

/// Milliseconds since the Unix epoch.
#[cfg(not(test))]
pub fn now_ms() -> u64 {
    diskwatch_core::clock::now_ms()
}

#[cfg(test)]
thread_local! {
    static SKEW_MS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Milliseconds since the Unix epoch plus the skew of this test thread.
#[cfg(test)]
pub fn now_ms() -> u64 {
    diskwatch_core::clock::now_ms().saturating_add(SKEW_MS.with(std::cell::Cell::get))
}

/// Move this thread's clock forward (tests only).
#[cfg(test)]
pub fn advance(ms: u64) {
    SKEW_MS.with(|s| s.set(s.get().saturating_add(ms)));
}
