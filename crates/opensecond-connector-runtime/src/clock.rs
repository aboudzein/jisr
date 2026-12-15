//! Pluggable clock abstraction for wall-clock execution and deterministic simulation.

use std::fmt;
use std::sync::atomic::{AtomicI64, Ordering};

use opensecond_connector_core::Timestamp;

/// Time source used by [`ConnectorRuntime`](crate::ConnectorRuntime) for leases, health, and backoff.
pub trait Clock: Send + Sync + fmt::Debug {
    /// Returns the current UTC timestamp.
    fn now(&self) -> Timestamp;
}

/// Production wall-clock time source backed by [`Timestamp::now`].
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Timestamp {
        Timestamp::now()
    }
}

/// Thread-safe deterministic clock for tests, simulations, and walkthroughs.
#[derive(Debug)]
pub struct ManualClock {
    unix_secs: AtomicI64,
}

impl ManualClock {
    /// Creates a manual clock initialized to `initial`.
    pub const fn new(initial: Timestamp) -> Self {
        Self {
            unix_secs: AtomicI64::new(initial.unix_secs()),
        }
    }

    /// Sets the clock to an exact UTC [`Timestamp`].
    pub fn set(&self, ts: Timestamp) {
        self.unix_secs.store(ts.unix_secs(), Ordering::SeqCst);
    }

    /// Advances (or rewinds) the clock by `secs` seconds and returns the new timestamp.
    pub fn advance_secs(&self, secs: i64) -> Timestamp {
        let prev = self.unix_secs.fetch_add(secs, Ordering::SeqCst);
        Timestamp::from_unix_secs(prev.saturating_add(secs))
    }
}

impl Clock for ManualClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_unix_secs(self.unix_secs.load(Ordering::SeqCst))
    }
}
