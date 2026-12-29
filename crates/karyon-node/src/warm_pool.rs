use crate::NodeError;
use karyon_oci::PreparedImage;
use karyon_schema::{CapsuleId, CapsuleSpec};
use karyon_substrate::{CapsuleHandle, Substrate};
#[cfg(target_os = "linux")]
use karyon_substrate::{NetnsSlot, NetnsWarmPool, NetnsWarmPoolStats};
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::Mutex;

pub struct WarmStandby {
    pub standby_id: CapsuleId,
    pub image: String,
    pub handle: CapsuleHandle,
    pub pinned_layer_digests: Vec<String>,
    pub created_at: Instant,
}

/// Maintains a bounded pool of pre-warmed standby Capsule storage branches per image — and on
/// Linux optionally pairs with a `NetnsWarmPool` for sub-millisecond scrub-and-reuse network
/// namespace allocation (`<0.5ms` p95) so hot `acquire` / `fork` requests avoid `rtnl_lock` and
/// `cleanup_net` RCU stalls.
pub struct WarmPool {
    max_per_image: usize,
    standbys: Mutex<HashMap<String, VecDeque<WarmStandby>>>,
    #[cfg(target_os = "linux")]
    netns_pool: std::sync::OnceLock<Arc<NetnsWarmPool>>,
}

impl WarmPool {
    pub fn new(max_per_image: usize) -> Self {
        Self {
            max_per_image: max_per_image.max(1),
            standbys: Mutex::new(HashMap::new()),
            #[cfg(target_os = "linux")]
            netns_pool: std::sync::OnceLock::new(),
        }
    }

    #[cfg(target_os = "linux")]
    pub fn with_netns_pool(self, netns_pool: Arc<NetnsWarmPool>) -> Self {
        let _ = self.netns_pool.set(netns_pool);
        self
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn attach_netns_pool(&self, pool: Arc<NetnsWarmPool>) -> Result<(), NodeError> {
        self.netns_pool
            .set(pool)
            .map_err(|_| std::io::Error::other("WarmPool already running").into())
    }

    #[cfg(target_os = "linux")]
    pub fn netns_pool(&self) -> Option<&Arc<NetnsWarmPool>> {
        self.netns_pool.get()
    }

    pub fn available_count(&self) -> usize {
        #[cfg(target_os = "linux")]
        if let Some(pool) = self.netns_pool.get() {
            return pool.stats().warm_available;
        }
        0
    }

    #[cfg(target_os = "linux")]
    pub fn claim_netns(&self) -> Result<Option<NetnsSlot>, NodeError> {
        let Some(pool) = self.netns_pool() else {
            return Ok(None);
        };
        Ok(Some(pool.claim()?))
    }

    #[cfg(target_os = "linux")]
    pub fn recycle_netns(&self, slot: NetnsSlot) {
        if let Some(pool) = self.netns_pool() {
            pool.recycle(slot);
        }
    }

    #[cfg(target_os = "linux")]
    pub fn netns_stats(&self) -> Option<NetnsWarmPoolStats> {
        self.netns_pool().map(|p| p.stats())
    }

    pub async fn standby_count(&self, image: &str) -> usize {
        self.standbys
            .lock()
            .await
            .get(image)
            .map(VecDeque::len)
            .unwrap_or(0)
    }

    pub async fn total_standbys(&self) -> usize {
        self.standbys.lock().await.values().map(VecDeque::len).sum()
    }

    /// Pre-warms standby branches for `image` up to `target_count` (bounded by `max_per_image`).
    pub async fn prewarm(
        &self,
        substrate: &Arc<dyn Substrate>,
        image_ref: &str,
        prepared: &PreparedImage,
        target_count: usize,
    ) -> Result<usize, NodeError> {
        let cap = target_count.min(self.max_per_image);
        let existing = self.standby_count(image_ref).await;
        if existing >= cap {
            return Ok(0);
        }

        let mut added = 0usize;
        for _ in existing..cap {
            let standby_id = CapsuleId::new(format!("warm_{}", uuid::Uuid::new_v4().simple()));
            let spec = CapsuleSpec::minimal_for_test(image_ref);
            let handle = substrate
                .acquire(standby_id.clone(), &spec, prepared)
                .await?;
            let entry = WarmStandby {
                standby_id,
                image: image_ref.to_owned(),
                handle,
                pinned_layer_digests: prepared.layer_digests.clone(),
                created_at: Instant::now(),
            };
            self.standbys
                .lock()
                .await
                .entry(image_ref.to_owned())
                .or_default()
                .push_back(entry);
            added += 1;
        }
        Ok(added)
    }

    /// Claims one pre-warmed standby branch for `image` in O(1), returning `None` on miss.
    pub async fn take_warm(&self, image: &str) -> Option<WarmStandby> {
        let mut map = self.standbys.lock().await;
        map.get_mut(image).and_then(VecDeque::pop_front)
    }

    /// Releases all unused standby branches cleanly on Node shutdown.
    pub async fn drain_and_release(&self, substrate: &Arc<dyn Substrate>) -> usize {
        let all: Vec<WarmStandby> = {
            let mut map = self.standbys.lock().await;
            map.drain().flat_map(|(_, q)| q.into_iter()).collect()
        };
        let count = all.len();
        for item in all {
            let _ = substrate.release(&item.handle).await;
        }
        count
    }
}
