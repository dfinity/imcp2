//! The clock of shared mode, as a seam: every expiry and age check of
//! `src/shared` reads a [`Clock`], so the multi-instance tests can move time
//! for several in-process nodes at once instead of sleeping.
//!
//! Time is wall-clock (nanoseconds since the Unix epoch), not monotonic: the
//! values it is compared with (II grant expiries, the canister's timestamps,
//! the issue times sealed into codes and tokens) are wall-clock values shared
//! between machines.

#[cfg(test)]
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(test)]
use std::sync::Arc;
#[cfg(test)]
use std::time::Duration;
use std::time::{SystemTime, UNIX_EPOCH};

const NANOS_PER_SEC: u64 = 1_000_000_000;

/// A source of wall-clock time.
pub(crate) trait Clock: Send + Sync + 'static {
    /// Nanoseconds since the Unix epoch.
    fn now_ns(&self) -> u64;

    /// Whole seconds since the Unix epoch.
    fn now_s(&self) -> u64 {
        self.now_ns() / NANOS_PER_SEC
    }
}

/// The system's wall clock: the production [`Clock`].
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct SystemClock;

impl Clock for SystemClock {
    fn now_ns(&self) -> u64 {
        wall_ns()
    }
}

/// The system time in nanoseconds since the Unix epoch: 0 before the epoch and
/// saturating far past it, rather than failing.
fn wall_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| u64::try_from(since.as_nanos()).unwrap_or(u64::MAX))
}

/// A clock that moves only when told to, shared by its clones.
///
/// It starts at the current wall time rather than at zero, because the values
/// tests compare it with are real ones too (II grant expiries a stub derives
/// from it, the canister state's timestamps). It never goes backwards: there
/// is no setter, only [`MockClock::advance`].
#[cfg(test)]
#[derive(Debug, Clone)]
pub(crate) struct MockClock(Arc<AtomicU64>);

#[cfg(test)]
impl MockClock {
    /// A clock at the current wall time.
    pub(crate) fn new() -> Self {
        Self(Arc::new(AtomicU64::new(wall_ns())))
    }

    /// Move the clock (and every clone of it) forward by `by`, saturating.
    pub(crate) fn advance(&self, by: Duration) {
        let by = u64::try_from(by.as_nanos()).unwrap_or(u64::MAX);
        let mut now = self.0.load(Ordering::SeqCst);
        while let Err(current) = self.0.compare_exchange_weak(
            now,
            now.saturating_add(by),
            Ordering::SeqCst,
            Ordering::SeqCst,
        ) {
            now = current;
        }
    }
}

#[cfg(test)]
impl Clock for MockClock {
    fn now_ns(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_system_clock_reads_wall_time() {
        let before = wall_ns();
        let now = SystemClock.now_ns();
        let after = wall_ns();
        assert!(before <= now && now <= after);
        // Sometime after 2025, in nanoseconds.
        assert!(now > 1_735_689_600 * NANOS_PER_SEC);
        let seconds = SystemClock.now_s();
        assert!(seconds >= now / NANOS_PER_SEC && seconds <= wall_ns() / NANOS_PER_SEC);
    }

    // The mock starts at wall time, moves only forward and only when told,
    // moves every clone together, and saturates rather than wrapping around.
    #[test]
    fn the_mock_clock_moves_forward_only_when_told() {
        let before = wall_ns();
        let clock = MockClock::new();
        let other = clock.clone();
        let start = clock.now_ns();
        assert!(before <= start && start <= wall_ns());
        assert_eq!(clock.now_ns(), start, "it does not move on its own");

        other.advance(Duration::from_millis(1_500));
        assert_eq!(clock.now_ns(), start + 1_500_000_000);
        assert_eq!(clock.now_s(), (start + 1_500_000_000) / NANOS_PER_SEC);

        let shared: Arc<dyn Clock> = Arc::new(clock.clone());
        clock.advance(Duration::from_secs(60));
        assert_eq!(shared.now_ns(), start + 61_500_000_000);

        clock.advance(Duration::MAX);
        assert_eq!(other.now_ns(), u64::MAX);
        clock.advance(Duration::from_secs(1));
        assert_eq!(other.now_ns(), u64::MAX);
    }
}
