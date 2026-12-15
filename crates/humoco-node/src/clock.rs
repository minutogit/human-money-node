//! Injectable UTC clock abstraction for deterministic simulation testing (`no thread::sleep`).

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

/// Time source returning current Unix UTC seconds or milliseconds.
pub trait Clock: Send + Sync {
    /// Current Unix UTC seconds.
    fn now_utc_secs(&self) -> u64;

    /// Current Unix UTC milliseconds.
    fn now_utc_ms(&self) -> u64 {
        self.now_utc_secs().saturating_mul(1_000)
    }
}

/// Real wall-clock backed by `std::time::SystemTime`.
#[derive(Clone, Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_utc_secs(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }

    fn now_utc_ms(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64
    }
}

/// Deterministic controllable clock for unit tests and the 7-node DST harness.
#[derive(Clone, Debug)]
pub struct SimClock {
    now_ms: Arc<AtomicU64>,
}

impl SimClock {
    /// Creates a simulated clock initialized to `initial_utc_secs`.
    pub fn new(initial_utc_secs: u64) -> Self {
        Self {
            now_ms: Arc::new(AtomicU64::new(initial_utc_secs.saturating_mul(1_000))),
        }
    }

    /// Sets the simulated time in UTC seconds.
    pub fn set_secs(&self, utc_secs: u64) {
        self.now_ms
            .store(utc_secs.saturating_mul(1_000), Ordering::SeqCst);
    }

    /// Advances the simulated time by `delta_secs` seconds.
    pub fn advance_secs(&self, delta_secs: u64) {
        self.now_ms
            .fetch_add(delta_secs.saturating_mul(1_000), Ordering::SeqCst);
    }

    /// Advances the simulated time by `delta_ms` milliseconds.
    pub fn advance_ms(&self, delta_ms: u64) {
        self.now_ms.fetch_add(delta_ms, Ordering::SeqCst);
    }
}

impl Clock for SimClock {
    fn now_utc_secs(&self) -> u64 {
        self.now_ms.load(Ordering::SeqCst) / 1_000
    }

    fn now_utc_ms(&self) -> u64 {
        self.now_ms.load(Ordering::SeqCst)
    }
}
