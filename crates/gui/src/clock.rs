//! The wall clock of the GUI. In a normal build it is the process-wide clock of `diskwatch_core`.
//!
//! In a test build it is FULLY DETERMINISTIC (D58): a fixed epoch plus a per-thread skew that only
//! `advance` moves. No real time leaks in, so a slow or loaded machine cannot change what a test
//! sees (which alerts exist, whether an undo strip has expired, how old an alert is). The UI
//! checks (D53) reach "the demo alert is two minutes old" in milliseconds with `advance`.

/// Milliseconds since the Unix epoch.
#[cfg(not(test))]
pub fn now_ms() -> u64 {
    diskwatch_core::clock::now_ms()
}

/// When this process started, for the build line (`None` = unknown).
#[cfg(not(test))]
pub fn started_ms() -> Option<u64> {
    diskwatch_core::buildinfo::started_ms()
}

/// The instant every test thread starts at: 2027-01-15 08:00:00 UTC (a Friday), far from any
/// midnight so "today" never changes while a check runs.
#[cfg(test)]
pub const TEST_EPOCH_MS: u64 = 1_800_000_000_000;

#[cfg(test)]
thread_local! {
    static SKEW_MS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// The fixed test epoch plus the skew of this test thread. Never reads the real clock.
#[cfg(test)]
pub fn now_ms() -> u64 {
    TEST_EPOCH_MS.saturating_add(SKEW_MS.with(std::cell::Cell::get))
}

/// The process "started" at the test epoch (not at a real, moving time).
#[cfg(test)]
pub fn started_ms() -> Option<u64> {
    Some(TEST_EPOCH_MS)
}

/// Put this thread's clock back at the test epoch (tests only). With `--test-threads=1` tests
/// share one thread, so every scene starts by resetting it and sees the same time.
#[cfg(test)]
pub fn reset() {
    SKEW_MS.with(|s| s.set(0));
}

/// Move this thread's clock forward (tests only).
#[cfg(test)]
pub fn advance(ms: u64) {
    SKEW_MS.with(|s| s.set(s.get().saturating_add(ms)));
}
