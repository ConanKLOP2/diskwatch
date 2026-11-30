//! Monotonic wall-clock: `SystemTime` is read once, later readings add the `Instant` elapsed.
//! A system clock step (NTP, manual change) then cannot freeze or wipe the aggregator/watchdog.

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Copy)]
pub struct MonoClock {
    base_ms: u64,
    start: Instant,
}

impl Default for MonoClock {
    fn default() -> Self {
        Self::new()
    }
}

impl MonoClock {
    pub fn new() -> Self {
        let base_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|d| u64::try_from(d.as_millis()).ok())
            .unwrap_or(0);
        Self::from_base(base_ms, Instant::now())
    }

    pub fn from_base(base_ms: u64, start: Instant) -> Self {
        Self { base_ms, start }
    }

    /// Milliseconds since the Unix epoch as of the base reading plus the elapsed monotonic time.
    pub fn now_ms(&self) -> u64 {
        self.at(Instant::now())
    }

    pub fn at(&self, now: Instant) -> u64 {
        let el: Duration = now.saturating_duration_since(self.start);
        let el = u64::try_from(el.as_millis()).unwrap_or(u64::MAX);
        self.base_ms.saturating_add(el)
    }
}

/// Process-wide shared clock (one base for the ETW session and the CLI).
pub fn now_ms() -> u64 {
    static CLOCK: std::sync::OnceLock<MonoClock> = std::sync::OnceLock::new();
    CLOCK.get_or_init(MonoClock::new).now_ms()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn advances_from_base_by_elapsed_only() {
        let t0 = Instant::now();
        let c = MonoClock::from_base(1_000_000, t0);
        assert_eq!(c.at(t0), 1_000_000);
        assert_eq!(c.at(t0 + Duration::from_millis(2500)), 1_002_500);
    }

    #[test]
    fn saturates_instead_of_overflowing() {
        let t0 = Instant::now();
        let c = MonoClock::from_base(u64::MAX - 5, t0);
        assert_eq!(c.at(t0 + Duration::from_secs(10)), u64::MAX);
    }

    #[test]
    fn shared_clock_is_non_decreasing() {
        let a = now_ms();
        assert!(a > 0);
        // A frozen clock never gets past `a`: wait (bounded, no fixed sleep) until it advances.
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut prev = a;
        loop {
            let b = now_ms();
            assert!(b >= prev, "clock went backwards");
            prev = b;
            if b > a {
                break;
            }
            assert!(Instant::now() < deadline, "shared clock is frozen");
            std::thread::yield_now();
        }
    }
}
