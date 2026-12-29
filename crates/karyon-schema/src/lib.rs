#![cfg_attr(not(test), deny(clippy::unwrap_used))]

pub mod capsule;
pub mod event;
pub mod governance;
pub mod openapi;
pub mod pricing;
pub mod trace;
pub mod validation;
pub mod wire;
pub mod workload;

pub use capsule::*;
pub use event::*;
pub use governance::*;
pub use openapi::*;
pub use pricing::*;
pub use trace::*;
pub use validation::*;
pub use wire::*;
pub use workload::*;

use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Deterministic clock abstraction for Control `StateEngine` and test harnesses (ADR-0004).
pub trait Clock: Send + Sync {
    fn now_ms(&self) -> i64;

    fn now_us(&self) -> i64 { self.now_ms().saturating_mul(1_000) }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_ms(&self) -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0)
    }

    fn now_us(&self) -> i64 {
        SystemTime::now().duration_since(UNIX_EPOCH)
            .map(|d| d.as_micros() as i64).unwrap_or(0)
    }
}

#[derive(Debug)]
pub struct ManualTestClock {
    now_ms: AtomicI64,
}

impl ManualTestClock {
    pub fn new(initial_ms: i64) -> Self {
        Self {
            now_ms: AtomicI64::new(initial_ms),
        }
    }

    pub fn set_ms(&self, ms: i64) {
        self.now_ms.store(ms, Ordering::SeqCst);
    }

    pub fn advance_ms(&self, delta_ms: i64) -> i64 {
        self.now_ms.fetch_add(delta_ms, Ordering::SeqCst) + delta_ms
    }
}

impl Clock for ManualTestClock {
    fn now_ms(&self) -> i64 {
        self.now_ms.load(Ordering::SeqCst)
    }
}
