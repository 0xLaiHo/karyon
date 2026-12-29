use karyon_schema::{Clock, Epoch};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

pub const DEFAULT_NODE_LEASE_TTL_MS: i64 = 20_000;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum FenceState {
    Healthy {
        epoch: Epoch,
        lease_expires_at_ms: i64,
    },
    AdmissionClosedFreezing {
        expired_at_ms: i64,
        pending_cgroups: usize,
    },
    FrozenConfirmed {
        expired_at_ms: i64,
        confirmed_at_ms: i64,
        frozen_cgroups: usize,
    },
}

/// Pluggable cgroup freezer abstraction (ADR-0004, ADR-0008).
/// Production Linux writes `"1"` to `<cgroup>/cgroup.freeze` and reads `<cgroup>/cgroup.events`
/// waiting for `frozen 1`; deterministic tests can inject a mock freezer.
pub trait CgroupFreezer: Send + Sync {
    fn request_freeze(&self, cgroup_path: &Path) -> Result<(), std::io::Error>;
    fn is_frozen_confirmed(&self, cgroup_path: &Path) -> Result<bool, std::io::Error>;
}

/// Real Linux cgroup v2 freezer checking `cgroup.events` for `frozen 1`.
#[derive(Default)]
pub struct LinuxCgroupV2Freezer;

impl CgroupFreezer for LinuxCgroupV2Freezer {
    fn request_freeze(&self, cgroup_path: &Path) -> Result<(), std::io::Error> {
        std::fs::write(cgroup_path.join("cgroup.freeze"), b"1")
    }

    fn is_frozen_confirmed(&self, cgroup_path: &Path) -> Result<bool, std::io::Error> {
        let contents = std::fs::read_to_string(cgroup_path.join("cgroup.events"))?;
        Ok(parse_cgroup_events_frozen(&contents))
    }
}

/// Parses Linux cgroup v2 `cgroup.events` content and returns `true` iff `frozen 1` is reported.
pub fn parse_cgroup_events_frozen(contents: &str) -> bool {
    contents.lines().any(|line| {
        let mut parts = line.split_whitespace();
        matches!((parts.next(), parts.next()), (Some("frozen"), Some("1")))
    })
}

struct FencerInner {
    epoch: Epoch,
    lease_expires_at_ms: i64,
    tracked_cgroups: Vec<PathBuf>,
    state: FenceState,
}

/// Monitors the Node's Control authority lease deadline, immediately closes new local admission on
/// expiry, requests cgroup freeze for active Capsules, and only reports `FrozenConfirmed` once
/// `cgroup.events` reports `frozen 1` for every tracked cgroup (ADR-0004, ADR-0008).
pub struct NodeLeaseFencer {
    clock: Arc<dyn Clock>,
    lease_ttl_ms: i64,
    freezer: Arc<dyn CgroupFreezer>,
    admission_open: AtomicBool,
    inner: Mutex<FencerInner>,
}

impl NodeLeaseFencer {
    pub fn new(
        clock: Arc<dyn Clock>,
        initial_epoch: Epoch,
        lease_ttl_ms: i64,
        freezer: Arc<dyn CgroupFreezer>,
    ) -> Self {
        let now = clock.now_ms();
        let ttl = lease_ttl_ms.max(100);
        let exp = now.saturating_add(ttl);
        Self {
            clock,
            lease_ttl_ms: ttl,
            freezer,
            admission_open: AtomicBool::new(true),
            inner: Mutex::new(FencerInner {
                epoch: initial_epoch,
                lease_expires_at_ms: exp,
                tracked_cgroups: Vec::new(),
                state: FenceState::Healthy {
                    epoch: initial_epoch,
                    lease_expires_at_ms: exp,
                },
            }),
        }
    }

    pub fn is_admission_open(&self) -> bool {
        self.admission_open.load(Ordering::SeqCst)
    }

    pub fn deadline_elapsed(&self) -> bool {
        self.clock.now_ms()
            >= self
                .inner
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .lease_expires_at_ms
    }

    /// Restore only authority previously granted by Control. Starting the daemon cannot renew a Lease.
    pub(crate) fn restore_deadline(&self, epoch: Epoch, expires_at_ms: i64) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.epoch = epoch;
        g.lease_expires_at_ms = expires_at_ms;
        self.admission_open.store(false, Ordering::SeqCst);
    }

    pub(crate) fn accepts_renewal(&self, epoch: Epoch, deadline: i64) -> bool {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        epoch >= g.epoch && deadline > self.clock.now_ms()
    }

    pub fn track_cgroup(&self, cgroup_path: PathBuf) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if !g.tracked_cgroups.contains(&cgroup_path) {
            g.tracked_cgroups.push(cgroup_path);
        }
    }

    pub fn untrack_cgroup(&self, cgroup_path: &Path) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.tracked_cgroups.retain(|p| p != cgroup_path);
    }

    /// Renews the Node's Control lease for `epoch` (rejecting stale lower epochs).
    pub fn renew_lease(&self, epoch: Epoch) -> bool {
        let now = self.clock.now_ms();
        self.renew_until(epoch, now.saturating_add(self.lease_ttl_ms))
    }

    pub fn renew_until(&self, epoch: Epoch, deadline: i64) -> bool {
        let now = self.clock.now_ms();
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if epoch < g.epoch || deadline <= now {
            return false;
        }
        g.epoch = epoch;
        g.lease_expires_at_ms = deadline.min(now.saturating_add(self.lease_ttl_ms));
        g.state = FenceState::Healthy {
            epoch,
            lease_expires_at_ms: g.lease_expires_at_ms,
        };
        self.admission_open.store(true, Ordering::SeqCst);
        true
    }

    /// Evaluates lease health at `clock.now_ms()`. Once expired:
    /// 1. Closes local admission immediately (`is_admission_open() == false`).
    /// 2. Requests freeze on every tracked cgroup.
    /// 3. Polls `is_frozen_confirmed` (`cgroup.events` `frozen 1`); only transitions to
    ///    `FenceState::FrozenConfirmed` after EVERY tracked cgroup confirms frozen.
    pub fn poll(&self) -> FenceState {
        let now = self.clock.now_ms();
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if now < g.lease_expires_at_ms {
            return g.state.clone();
        }

        // Lease expired -> immediately fence new local admission!
        self.admission_open.store(false, Ordering::SeqCst);
        let expired_at = g.lease_expires_at_ms;
        let total = g.tracked_cgroups.len();
        let mut pending = 0usize;
        for cg in &g.tracked_cgroups {
            let _ = self.freezer.request_freeze(cg);
            match self.freezer.is_frozen_confirmed(cg) {
                Ok(true) => {}
                _ => pending += 1,
            }
        }

        if pending == 0 {
            g.state = FenceState::FrozenConfirmed {
                expired_at_ms: expired_at,
                confirmed_at_ms: now,
                frozen_cgroups: total,
            };
        } else {
            g.state = FenceState::AdmissionClosedFreezing {
                expired_at_ms: expired_at,
                pending_cgroups: pending,
            };
        }
        g.state.clone()
    }

    pub fn current_state(&self) -> FenceState {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .state
            .clone()
    }
}
