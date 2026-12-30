#[path = "fork_many_activation.rs"]
mod fork_many_activation;
#[path = "verification.rs"]
mod verification;
#[path = "workload_driver.rs"]
mod workload_driver;
use crate::NodeError;
#[path = "runtime.rs"]
mod runtime;
use runtime::NodeRuntime;
use crate::activity::ActivityTracker;
#[cfg(unix)]
use crate::shim::{DetachedShimClient, ShimBootstrapConfig};
use crate::shim::{CapsuleShim, ContainerExecTarget};
use crate::warm_pool::WarmPool;
use crate::watermarks::{ResourceUsageSample, WatermarkMonitor, WatermarkStatus};
use karyon_broker::CapsuleBrokerRegistry;
use karyon_control::ws_pty::{ARCHIVE_CHUNK_BYTES, ARCHIVE_STREAM_CHANNEL_CAPACITY};
use karyon_drivers::{BranchContext, QuiesceFaultMode};
use karyon_hub::CapsuleHubRegistry;
use karyon_oci::ImageStore;
use karyon_schema::{
    BudgetPoolId, CapabilityGrant, CapsuleId, CapsuleLifecycle, CapsuleSpec, ControlToNodeFrame,
    DriverCheckpoint, Epoch, ExecuteForkGrant, ExecuteForkManyGrant, ForkDecisionStatus, ForkKey,
    ForkManyStorageReceipt, ForkStageTimingsUs, ForkStorageReceipt, KaryonEvent,
    KaryonEventPayload, Namespace, NodeId, NodeToControlFrame, validate_fork_mounts,
};
use karyon_substrate::{
    BranchStorageInfo, CapsuleHandle, ForkManyPhase, JournalCapsuleRecord, JournalForkManyRecord, JournalForkRecord,
    NodeOperationalJournal, Substrate,
};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{Mutex, Notify, RwLock};

/// Deterministic fault hooks for verifying Gate 4B/4C failure & concurrency windows.
#[derive(Default)]
pub struct NodeFaultHooks {
    /// When set, `ExecuteFork` pauses right after staging before sending `ForkPrepared` until
    /// `release_stage_hold` is called — allowing tests to enqueue a 2nd Fork for the same parent
    /// and verify FIFO serialization & queue wait timing!
    pub hold_next_fork_stage: AtomicBool,
    pub stage_hold_reached: Notify,
    pub stage_hold_release: Notify,
    /// When set, drops the outgoing `ForkPrepared` frame AFTER journaling it locally (simulating
    /// disconnect before Commit).
    pub drop_next_fork_prepared: AtomicBool,
    /// When set, drops the outgoing `ForkReady` frame AFTER activating (simulating disconnect
    /// after Commit before READY confirmation).
    pub drop_next_fork_ready: AtomicBool,
    /// When set, simulates a `NodeOperationalJournal` write error (e.g. ENOSPC/EIO) during Fork
    /// staging so tests verify Node NEVER sends `ForkPrepared` without durable local staging.
    pub fail_next_fork_journal: AtomicBool,
    /// When set, simulates a post-COMMIT child activation failure so tests verify Node reports
    /// `ForkActivationFailed` rather than silently hanging callers.
    pub fail_next_fork_activation: AtomicBool,
    /// One-based child ordinal at which to interrupt a committed batch activation once.
    pub fail_fork_many_child: AtomicUsize,
    /// Optional artificial delay injected into `do_run_turn` (for RPC timeout / disconnect tests).
    pub delay_next_turn_ms: AtomicU64,
}

struct LiveCapsuleState {
    handle: CapsuleHandle,
    spec: CapsuleSpec,
    namespace: Namespace,
    budget_pool_id: BudgetPoolId,
    epoch: Epoch,
    lifecycle: CapsuleLifecycle,
    admission_open: bool,
    in_flight_ops: u64,
    shim: Arc<CapsuleShim>,
    last_checkpoint: Option<DriverCheckpoint>,
    pinned_layer_digests: Vec<String>,
}

struct StagedForkState {
    fork_key: ForkKey,
    parent_id: CapsuleId,
    child_id: CapsuleId,
    parent_epoch: Epoch,
    child_epoch: Epoch,
    budget_pool_id: BudgetPoolId,
    namespace: Namespace,
    parent_spec: CapsuleSpec,
    parent_branch: BranchStorageInfo,
    child_branch: BranchStorageInfo,
    checkpoint: DriverCheckpoint,
    queue_wait_us: u64,
    quiesce_us: u64,
    sync_seal_us: u64,
    stage_mount_us: u64,
    journal_us: u64,
    commit_sent_at: Instant,
}

/// Configuration enabling `KaryonNode` to spawn real detached `setsid` `karyon internal-shim`
/// OS processes per Capsule (Ticket 06, ADR-0005).
#[derive(Clone, Debug)]
pub struct DetachedShimRuntimeConfig {
    pub shim_bin: PathBuf,
    pub drivers_root: PathBuf,
    pub custom_manifest_dir: Option<PathBuf>,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct NodeReadinessSnapshot {
    pub ready: bool,
    pub role: String,
    pub node_id: String,
    pub connected: bool,
    pub lease_valid: bool,
    pub drained: bool,
    pub isolation_ready: bool,
    pub shutting_down: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

struct ControlConnectionGuard(Arc<KaryonNode>);

impl Drop for ControlConnectionGuard {
    fn drop(&mut self) {
        self.0.control_connected.store(false, Ordering::SeqCst);
        if let Some(rt) = self.0.runtime.get() {
            rt.connect(None);
        }
    }
}

/// Core Karyon Node daemon driving `Substrate`, `NodeOperationalJournal`, `CapsuleShim`,
/// per-Capsule `Broker`/`Hub` origins, and the Control-authoritative Fork protocol (ADR-0013).
pub struct KaryonNode {
    // Fields drop in declaration order. Keep runtime before substrate and journal so
    // its SqliteSliceJournal closes before the last NodeOperationalJournal owner drops.
    runtime: std::sync::OnceLock<NodeRuntime>,
    control_connected: AtomicBool,
    shutting_down: AtomicBool,
    isolation_ready: AtomicBool,
    capsule_updates: RwLock<()>,
    detaching_shims: AtomicBool,
    node_id: NodeId,
    instance_id: String,
    runtime_dir: PathBuf,
    substrate: Arc<dyn Substrate>,
    image_store: Arc<dyn ImageStore>,
    deferred_pins: std::sync::Mutex<HashMap<CapsuleId, Vec<String>>>,
    journal: Arc<NodeOperationalJournal>,
    broker: Arc<CapsuleBrokerRegistry>,
    hub: Arc<CapsuleHubRegistry>,
    worker_bin: Option<PathBuf>,
    detached_shim_cfg: std::sync::Mutex<Option<DetachedShimRuntimeConfig>>,
    registered_volumes: std::sync::RwLock<HashMap<String, karyon_schema::RegisteredHostVolume>>,
    enforce_registered_volumes: AtomicBool,
    capsules: RwLock<HashMap<CapsuleId, LiveCapsuleState>>,
    /// First enqueue-notice monotonic timestamp per `(Namespace, request_id)` — NEVER reset!
    fork_enqueue_times: Mutex<HashMap<String, Instant>>,
    job_locks: Mutex<HashMap<String,std::sync::Weak<Mutex<()>>>>,
    staged_forks: Mutex<HashMap<String, StagedForkState>>,
    batch_stage_timing: Mutex<HashMap<ForkKey, (Instant, u64)>>,
    warm_pool: Arc<WarmPool>,
    activity: Arc<ActivityTracker>,
    watermarks: std::sync::Mutex<WatermarkMonitor>,
    event_ring_capacity: AtomicUsize,
    metrics: Arc<crate::NodeMetrics>,
    faults: Arc<NodeFaultHooks>,
}

impl KaryonNode {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        node_id: NodeId,
        runtime_dir: PathBuf,
        substrate: Arc<dyn Substrate>,
        image_store: Arc<dyn ImageStore>,
        journal: Arc<NodeOperationalJournal>,
        broker: Arc<CapsuleBrokerRegistry>,
        hub: Arc<CapsuleHubRegistry>,
        worker_bin: Option<PathBuf>,
    ) -> Result<Arc<Self>, NodeError> {
        std::fs::create_dir_all(runtime_dir.join("shims"))?;
        Ok(Arc::new(Self {
            runtime: std::sync::OnceLock::new(),
            control_connected: AtomicBool::new(false),
            shutting_down: AtomicBool::new(false),
            isolation_ready: AtomicBool::new(true),
            capsule_updates: RwLock::new(()),
            detaching_shims: AtomicBool::new(false),
            node_id,
            instance_id: journal.execution_disk_id()?,
            runtime_dir,
            substrate,
            image_store,
            deferred_pins: Default::default(),
            journal,
            broker,
            hub,
            worker_bin,
            detached_shim_cfg: std::sync::Mutex::new(None),
            registered_volumes: std::sync::RwLock::new(HashMap::new()),
            enforce_registered_volumes: AtomicBool::new(false),
            capsules: RwLock::new(HashMap::new()),
            fork_enqueue_times: Mutex::new(HashMap::new()),
            job_locks: Mutex::default(),
            staged_forks: Mutex::new(HashMap::new()),
            batch_stage_timing: Mutex::default(),
            warm_pool: Arc::new(WarmPool::new(4)),
            activity: Arc::new(ActivityTracker::new()),
            watermarks: std::sync::Mutex::new(WatermarkMonitor::default()),
            event_ring_capacity: AtomicUsize::new(256),
            metrics: Arc::new(crate::NodeMetrics::new()),
            faults: Arc::new(NodeFaultHooks::default()),
        }))
    }

    pub fn metrics(&self) -> &Arc<crate::NodeMetrics> {
        &self.metrics
    }

    pub fn set_isolation_ready(&self, ready: bool) {
        self.isolation_ready.store(ready, Ordering::SeqCst);
    }

    pub fn begin_shutdown(&self) {
        self.shutting_down.store(true, Ordering::SeqCst);
        self.control_connected.store(false, Ordering::SeqCst);
    }

    pub fn readiness_snapshot(&self) -> NodeReadinessSnapshot {
        let shutting_down = self.shutting_down.load(Ordering::SeqCst);
        let isolation_ready = self.isolation_ready.load(Ordering::SeqCst);
        let connected = self.control_connected.load(Ordering::SeqCst);
        let admission_ok = self.runtime.get().is_some_and(|rt| {
            rt.fencer.is_admission_open()
                && !rt.fencer.deadline_elapsed()
                && self
                    .check_runtime_admission(&CapsuleId::new("__karyon_readyz__"))
                    .is_ok()
        });
        let drained = !admission_ok
            && self
                .journal
                .runtime_warm_pool()
                .ok()
                .flatten()
                .is_some_and(|pool| pool.paused);
        let reason = if shutting_down {
            Some("shutting_down")
        } else if !isolation_ready {
            Some("isolation_not_ready")
        } else if drained {
            Some("drained")
        } else if !connected {
            Some("control_disconnected")
        } else if !admission_ok {
            Some("lease_invalid_or_expired")
        } else {
            None
        };
        NodeReadinessSnapshot {
            ready: reason.is_none(),
            role: "node".into(),
            node_id: self.node_id.0.clone(),
            connected,
            lease_valid: admission_ok,
            drained,
            isolation_ready,
            shutting_down,
            reason: reason.map(str::to_owned),
        }
    }

    pub async fn graceful_shutdown(&self) {
        self.begin_shutdown();
        if let Some(rt) = self.runtime.get() {
            rt.connect(None);
        }
        // Let a durable activation publish its shim before taking the live Capsule map.
        // An image pull can outlast the drain, so its handler also detaches on completion.
        let _drained =
            tokio::time::timeout(Duration::from_secs(1), self.capsule_updates.write()).await;
        self.detaching_shims.store(true, Ordering::SeqCst);
        self.stop_for_restart().await;
        if let Some(rt) = self.runtime.get() {
            rt.shutdown().await;
        }
    }

    pub fn set_event_ring_capacity(&self, capacity: usize) {
        self.event_ring_capacity
            .store(capacity.max(1), Ordering::SeqCst);
    }

    /// Registers an admin-approved host volume on this Node (K04 defense-in-depth).
    pub fn register_host_volume(&self, volume: karyon_schema::RegisteredHostVolume) {
        self.registered_volumes
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(volume.name.clone(), volume);
    }

    /// Loads registered host volumes from `<state_dir>/volumes.json` if present.
    pub fn load_host_volumes_from_file(&self, path: &std::path::Path) -> Result<(), NodeError> {
        if !path.exists() {
            return Ok(());
        }
        let raw = std::fs::read(path)?;
        let vols: Vec<karyon_schema::RegisteredHostVolume> = serde_json::from_slice(&raw)
            .map_err(|e| NodeError::Shim(format!("parse volumes.json: {e}")))?;
        for vol in vols {
            self.register_host_volume(vol);
        }
        Ok(())
    }

    /// When enabled, `do_acquire` rejects any `spec.mounts` or `spec.agent_code` entry that does
    /// not match a Node-registered host volume authorized for `spec.namespace` (K04).
    pub fn set_enforce_registered_volumes(&self, enforce: bool) {
        self.enforce_registered_volumes
            .store(enforce, Ordering::SeqCst);
    }

    fn verify_and_resolve_host_mounts(&self, spec: &mut CapsuleSpec) -> Result<(), NodeError> {
        let enforce = self.enforce_registered_volumes.load(Ordering::SeqCst);
        if spec.mounts.is_empty() && spec.agent_code.is_none() {
            return Ok(());
        }
        let vols = self
            .registered_volumes
            .read()
            .unwrap_or_else(|e| e.into_inner());

        let verify_one = |m: &mut karyon_schema::ExtraMountSpec, force_ro: bool| -> Result<(), NodeError> {
            if let Some(ref vname) = m.volume_name {
                let vol = vols.get(vname).ok_or_else(|| {
                    NodeError::Shim(format!(
                        "host volume '{vname}' is not registered on node '{}'",
                        self.node_id.0
                    ))
                })?;
                if !vol.allowed_namespaces.is_empty()
                    && !vol.allowed_namespaces.contains(&spec.namespace)
                {
                    return Err(NodeError::Shim(format!(
                        "namespace '{}' is not authorized for host volume '{vname}' on node",
                        spec.namespace.0
                    )));
                }
                if !m.read_only && !vol.allow_rw {
                    return Err(NodeError::Shim(format!(
                        "host volume '{vname}' is read-only on node"
                    )));
                }
                if force_ro {
                    m.read_only = true;
                }
                // Canonicalize registered host directory and reject symlinks at the volume path!
                let meta = std::fs::symlink_metadata(&vol.host_path).map_err(|e| {
                    NodeError::Shim(format!("registered volume '{vname}' unreadable: {e}"))
                })?;
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(NodeError::Shim(format!(
                        "registered volume '{vname}' path '{}' must be a real non-symlink directory",
                        vol.host_path
                    )));
                }
                let canonical = std::fs::canonicalize(&vol.host_path)?;
                m.host_path = canonical.to_string_lossy().into_owned();
                return Ok(());
            }
            if enforce {
                return Err(NodeError::Shim(format!(
                    "unregistered raw host_path '{}' rejected by node volume policy",
                    m.host_path
                )));
            }
            Ok(())
        };

        if let Some(ref mut agent_code) = spec.agent_code {
            verify_one(agent_code, true)?;
        }
        for m in &mut spec.mounts {
            verify_one(m, false)?;
        }
        Ok(())
    }

    /// Configures this Node to spawn real detached `setsid` `internal-shim` OS processes per
    /// Capsule (and re-attach on hot upgrade).
    pub fn enable_detached_shims(&self, cfg: DetachedShimRuntimeConfig) {
        *self
            .detached_shim_cfg
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(cfg);
    }

    /// Returns the active `CapsuleShim` handle for `capsule_id` if registered on this Node.
    pub async fn capsule_shim(&self, capsule_id: &CapsuleId) -> Option<Arc<CapsuleShim>> {
        self.capsules
            .read()
            .await
            .get(capsule_id)
            .map(|c| c.shim.clone())
    }

    #[allow(clippy::too_many_arguments)]
    async fn start_or_attach_capsule_shim(
        &self,
        capsule_id: CapsuleId,
        namespace: Namespace,
        epoch: Epoch,
        driver_name: &str,
        workspace_dir: PathBuf,
        home_dir: PathBuf,
        shim_dir: &std::path::Path,
        try_reattach_existing: bool,
    ) -> Result<Arc<CapsuleShim>, NodeError> {
        let ring_capacity = self.event_ring_capacity.load(Ordering::SeqCst);
        #[cfg(unix)]
        {
            if try_reattach_existing {
                let sock_path = shim_dir.join("shim.sock");
                let attached = match DetachedShimClient::attach_existing(
                    sock_path, &capsule_id, Some(epoch), None,
                ).await {
                    Ok(client) => Some(client),
                    Err(NodeError::Io(e)) if matches!(e.kind(),
                        std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
                    ) => None,
                    Err(err) => return Err(err),
                };
                if let Some(client) = attached {
                    let status = client.initial_status();
                    if status.namespace != namespace.0 || status.driver_name.as_deref() != Some(driver_name) {
                        return Err(NodeError::Shim(format!("live shim identity differs from journal for {capsule_id}")));
                    }
                    return CapsuleShim::from_detached(
                        client,
                        namespace,
                        workspace_dir,
                        home_dir,
                        self.worker_bin.clone(),
                    );
                }
            }
            let detached_cfg = self
                .detached_shim_cfg
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            if let Some(dcfg) = detached_cfg {
                let bootstrap = ShimBootstrapConfig {
                    shim_instance_id: format!("shim_{}", uuid::Uuid::new_v4().simple()),
                    capsule_id: capsule_id.clone(),
                    namespace: namespace.clone(),
                    epoch,
                    workspace_dir: workspace_dir.clone(),
                    home_dir: home_dir.clone(),
                    shim_dir: shim_dir.to_path_buf(),
                    driver_name: driver_name.to_owned(),
                    drivers_root: dcfg.drivers_root,
                    custom_manifest_dir: dcfg.custom_manifest_dir,
                    ring_capacity,
                    worker_bin: self.worker_bin.clone(),
                };
                let cgroup = self.substrate.capsule_cgroup(&capsule_id);
                let enrollment = self.runtime.get().and(cgroup.as_deref());
                let client = DetachedShimClient::spawn_for_capsule(
                    &dcfg.shim_bin,
                    bootstrap,
                    enrollment,
                    cgroup.is_some(),
                    #[cfg(target_os = "linux")]
                    enrollment.map(|_| self.journal.db_path()),
                )
                .await?;
                return CapsuleShim::from_detached(
                    client,
                    namespace,
                    workspace_dir,
                    home_dir,
                    self.worker_bin.clone(),
                );
            }
        }
        #[cfg(not(unix))]
        {
            let _ = (driver_name, try_reattach_existing);
        }
        let shim = CapsuleShim::start_with_ring_capacity(
            capsule_id,
            namespace,
            epoch,
            workspace_dir,
            home_dir,
            shim_dir,
            self.worker_bin.clone(),
            ring_capacity,
        )?;
        #[cfg(target_os = "linux")]
        shim.set_local_drivers_root(self.runtime_dir.join("drivers"));
        Ok(shim)
    }

    pub fn warm_pool(&self) -> &Arc<WarmPool> {
        &self.warm_pool
    }

    pub fn activity(&self) -> &Arc<ActivityTracker> {
        &self.activity
    }

    pub fn evaluate_watermarks(&self, sample: ResourceUsageSample) -> WatermarkStatus {
        let mut g = self.watermarks.lock().unwrap_or_else(|e| e.into_inner());
        g.evaluate(sample)
    }

    pub fn node_id(&self) -> &NodeId {
        &self.node_id
    }

    pub fn instance_id(&self) -> &str {
        &self.instance_id
    }

    pub fn faults(&self) -> &Arc<NodeFaultHooks> {
        &self.faults
    }

    pub fn broker(&self) -> &Arc<CapsuleBrokerRegistry> {
        &self.broker
    }

    pub fn hub(&self) -> &Arc<CapsuleHubRegistry> {
        &self.hub
    }

    pub fn journal(&self) -> &Arc<NodeOperationalJournal> {
        &self.journal
    }

    pub fn issue_local_grant(&self, grant: CapabilityGrant) {
        if let Some(rt) = self.runtime.get() {
            rt.grant_synced(&grant);
        }
        self.hub.issue_grant(grant);
    }

    pub async fn set_capsule_quiesce_fault(&self, capsule_id: &CapsuleId, mode: QuiesceFaultMode) {
        if let Some(cap) = self.capsules.read().await.get(capsule_id) {
            cap.shim.set_quiesce_fault_mode(mode).await;
        }
    }

    pub async fn set_capsule_busy_for_test(&self, capsule_id: &CapsuleId, busy: bool) {
        if let Some(cap) = self.capsules.write().await.get_mut(capsule_id) {
            cap.in_flight_ops = if busy { 1 } else { 0 };
        }
    }

    pub async fn capsule_branch(&self, capsule_id: &CapsuleId) -> Option<BranchStorageInfo> {
        self.capsules
            .read()
            .await
            .get(capsule_id)
            .map(|c| c.handle.branch.clone())
    }

    /// Reconstructs all committed live Capsules from `NodeOperationalJournal` after a Node
    /// process restart, preserving every post-Fork persisted write, keeping Released Capsules
    /// closed, re-pinning active OCI lower layers BEFORE re-arming LRU eviction, and returning
    /// unresolved `ForkKey`s to query against Control authority.
    pub async fn recover_from_journal(&self) -> Result<Vec<ForkKey>, NodeError> {
        // Pause CAS LRU eviction until every surviving Capsule's lower layers are pinned!
        self.image_store.set_eviction_paused(true);
        let res = self.recover_from_journal_inner().await;
        self.image_store.set_eviction_paused(false);
        res
    }

    async fn recover_from_journal_inner(&self) -> Result<Vec<ForkKey>, NodeError> {
        let records = self.journal.load_capsules()?;
        for rec in records {
            if rec.lifecycle == CapsuleLifecycle::Released {
                // Ensure released capsule remains closed and never reopened!
                self.broker.remove_capsule_origin(&rec.capsule_id).await;
                self.hub.release_capsule_hub(&rec.capsule_id).await;
                continue;
            }
            // A frozen detached shim cannot answer an attach RPC. Preserve the fence on restart;
            // Control can still release the branch through its durable journal record.
            if self.runtime.get().is_some()
                && (self.journal.runtime_fenced(&rec.capsule_id)? ||
                    self.substrate.capsule_cgroup(&rec.capsule_id)
                    .and_then(|cg|std::fs::read_to_string(cg.join("cgroup.freeze")).ok()).is_some_and(|s|s.trim()=="1"))
            {
                self.hold_recovery_pins(&rec);
                if rec.lifecycle == CapsuleLifecycle::Ready && !rec.capsule_id.0.starts_with("verifier_job_")
                    && let Some(rt) = self.runtime.get() {
                    rt.note_boot_fence(rec.capsule_id);
                }
                continue;
            }
            if rec.capsule_id.0.starts_with("verifier_job_") {
                // Never reconstruct a Verifier as an agent with a Broker origin or Hub.
                // Stop a verification interrupted by daemon restart before replaying its receipt.
                if let Some(path)=self.substrate.capsule_cgroup(&rec.capsule_id) {
                    let kill=path.join("cgroup.kill");
                    if kill.exists(){std::fs::write(kill,"1")?}
                    if let Some(rt)=self.runtime.get(){rt.fencer.track_cgroup(path);}
                }
                self.substrate.recover_branch(&rec.branch).await?;
                continue;
            }
            if self.journal.runtime_spec(&rec.capsule_id)?.is_none() {
                self.hold_recovery_pins(&rec);
                tracing::error!(capsule=%rec.capsule_id, "Capsule remains closed: original runtime specification is unavailable");
                continue;
            }
            let open = rec.lifecycle == CapsuleLifecycle::Ready;
            self.restore_capsule_record(rec, open, true).await?;
        }

        // Replay any Draining GC permits interrupted before restart
        for permit in self.journal.list_pending_draining_permits()? {
            let _ = self.substrate.drain_and_delete_generation(&permit).await;
        }

        let unresolved = self.journal.list_unresolved_fork_ops()?;
        Ok(unresolved.into_iter().map(|r| r.fork_key).collect())
    }

    fn hold_recovery_pins(&self, rec: &JournalCapsuleRecord) {
        self.deferred_pins.lock().unwrap_or_else(|e| e.into_inner()).entry(rec.capsule_id.clone())
            .or_insert_with(||self.image_store.pin_layers_by_paths(&rec.branch.lower_dirs_top_first));
    }

    async fn restore_capsule_record(&self, rec: JournalCapsuleRecord, open: bool, reattach: bool) -> Result<(), NodeError> {
        let spec = self.journal.runtime_spec(&rec.capsule_id)?.ok_or_else(||
            NodeError::Shim(format!("missing original CapsuleSpec for {}", rec.capsule_id)))?;
        if spec.namespace != rec.namespace {
            return Err(NodeError::Shim("stored CapsuleSpec Namespace differs from the branch".into()));
        }
        self.substrate.restore_resource_limits(&rec.capsule_id, &spec)?;
        let handle = self.substrate.recover_branch(&rec.branch).await?;
        self.hold_recovery_pins(&rec);
        let shim_dir = self.runtime_dir.join("shims").join(&rec.capsule_id.0);
        let shim = self
            .start_or_attach_capsule_shim(
                rec.capsule_id.clone(),
                rec.namespace.clone(),
                rec.epoch,
                &spec.agent.driver,
                handle.branch.workspace_dir.clone(),
                handle.branch.home_dir.clone(),
                &shim_dir,
                reattach,
            )
            .await?;
        #[cfg(target_os = "linux")]
        let adopted = self.adopt_resident(&handle, &spec, &shim).await?;
        #[cfg(not(target_os = "linux"))]
        let adopted = false;
        let endpoints = async {
            self.bind_recovered_capsule_runtime(&handle, &spec, adopted).await?;
            if shim.is_detached() {
                let container = self
                    .branch_exec_target(&handle, &spec, &shim, self.runtime.get().is_some())
                    .await?;
                shim.set_container_target(container).await?;
            }
            self.broker.stage_capsule_origin(
                rec.capsule_id.clone(), rec.namespace.clone(), rec.budget_pool_id.clone(),
                rec.epoch, open,
            ).await?;
            self.stage_hub_and_egress(&rec.capsule_id, &spec, rec.epoch, open).await
        }.await;
        if let Err(err) = endpoints {
            if reattach {
                shim.detach();
            } else {
                shim.shutdown();
            }
            self.broker.remove_capsule_origin(&rec.capsule_id).await;
            self.hub.release_capsule_hub(&rec.capsule_id).await;
            if adopted {
                #[cfg(target_os = "linux")]
                self.preserve_resident_network(&rec.capsule_id).await;
            } else {
                self.unbind_capsule_runtime(&rec.capsule_id).await;
            }
            return Err(err);
        }
        self.activity.register(rec.capsule_id.clone(), now_ms());

        let pinned_layer_digests = self.deferred_pins.lock().unwrap_or_else(|e| e.into_inner())
            .remove(&rec.capsule_id).unwrap_or_default();
        self.capsules.write().await.insert(
            rec.capsule_id.clone(),
            LiveCapsuleState {
                handle,
                spec,
                namespace: rec.namespace,
                budget_pool_id: rec.budget_pool_id,
                epoch: rec.epoch,
                lifecycle: rec.lifecycle,
                admission_open: open,
                in_flight_ops: 0,
                shim,
                last_checkpoint: rec.last_checkpoint,
                pinned_layer_digests,
            },
        );
        Ok(())
    }

    /// Shuts down in-memory tasks/listeners for a clean simulated Node process restart while
    /// preserving SQLite `NodeOperationalJournal`, surviving detached `internal-shim` processes,
    /// and OverlayFS/branch state on disk.
    pub async fn stop_for_restart(&self) {
        let mut caps = self.capsules.write().await;
        for (cid, state) in caps.drain() {
            state.shim.detach();
            let resident = state.shim.is_detached()
                && self.substrate.capsule_container_info(&cid).await.is_some();
            if !resident {
                let _ = self.substrate.stop_capsule_container(&cid).await;
            }
            self.broker.remove_capsule_origin(&cid).await;
            self.hub.release_capsule_hub(&cid).await;
            #[cfg(target_os = "linux")]
            if resident {
                self.preserve_resident_network(&cid).await;
            } else {
                self.forget_network_for_restart(&cid).await;
            }
        }
    }

    /// Runs the Node control loop over either an in-process channel (4B) or mTLS/Yamux (4C).
    pub fn spawn_control_loop(
        self: &Arc<Self>,
        tx_to_control: tokio::sync::mpsc::UnboundedSender<NodeToControlFrame>,
        mut rx_from_control: tokio::sync::mpsc::UnboundedReceiver<ControlToNodeFrame>,
        unresolved_forks_to_query: Vec<ForkKey>,
    ) -> tokio::task::JoinHandle<()> {
        let node = Arc::clone(self);
        tokio::spawn(async move {
            if node.shutting_down.load(Ordering::SeqCst) {
                return;
            }
            let _connection = ControlConnectionGuard(Arc::clone(&node));
            node.control_connected.store(true, Ordering::SeqCst);
            if let Some(rt) = node.runtime.get() {
                rt.connect(Some(tx_to_control.clone()));
            }
            // A concurrent shutdown can race with installing the sender above.
            if node.shutting_down.load(Ordering::SeqCst) {
                return;
            }
            // Reconcile any unresolved Prepared/Committed forks from journal on reconnect
            for fk in unresolved_forks_to_query {
                let _ = tx_to_control.send(NodeToControlFrame::QueryForkDecision { fork_key: fk });
            }

            let mut interrupted_batches = match node.journal.pending_fork_many() {
                Ok(batches) => batches,
                Err(e) => {
                    tracing::error!("unable to read pending fork-many decisions: {e}");
                    return;
                }
            };
            let mut recovery_epoch = None;
            let mut unconfirmed = std::collections::HashSet::new();
            let mut heartbeat = tokio::time::interval(Duration::from_secs(1));
            heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut embedded_recovery = false;
            loop {
                let frame = tokio::select! {
                    frame = rx_from_control.recv() => match frame { Some(frame) => frame, None => break },
                    _ = heartbeat.tick(), if embedded_recovery => {
                        if let Err(err) = node.report_telemetry_to(&tx_to_control).await {
                            tracing::warn!("embedded Node telemetry: {err}");
                        }
                        continue;
                    }
                };
                if node.shutting_down.load(Ordering::SeqCst) {
                    break;
                }
                let n = node.clone();
                let tx = tx_to_control.clone();
                match frame {
                    ControlToNodeFrame::RegisterAck { .. } => {
                        embedded_recovery = n.runtime.get().is_none()
                            && (!interrupted_batches.is_empty() || !n.capsules.read().await.is_empty());
                    }
                    ControlToNodeFrame::LeaseRenewed { epoch, expires_at_ms, warm_pool } => {
                        n.renew_runtime_lease(epoch, expires_at_ms).await;
                        if recovery_epoch != Some(epoch) {
                            match n.journal.load_capsules() {
                                Ok(records) => {
                                    unconfirmed = records.into_iter().filter(|r| r.lifecycle != CapsuleLifecycle::Released
                                        && !r.capsule_id.0.starts_with("verifier_job_")).map(|r|r.capsule_id).collect();
                                    recovery_epoch = Some(epoch);
                                }
                                Err(e) => tracing::warn!("unable to enumerate recovering Capsules: {e}"),
                            }
                        }
                        interrupted_batches.retain(|batch| {
                            let receipt = &batch.receipt;
                            match n.journal.fork_many_batch(&receipt.fork_key) {
                                Ok(Some((_, ForkManyPhase::Prepared | ForkManyPhase::Ready))) => {
                                    let _ = tx.send(NodeToControlFrame::QueryForkManyDecision {
                                        disk_lease: n.batch_disk_lease(batch, epoch).unwrap_or(None),
                                        receipt: Box::new(receipt.clone()),
                                        fork_key: receipt.fork_key.clone(), parent_id:receipt.parent_id.clone(), parent_epoch:receipt.parent_epoch,
                                        child_ids:receipt.child_ids.clone(), child_epochs:batch.child_epochs.clone(),
                                    });
                                    true
                                }
                                Err(err) => { tracing::warn!("cannot read interrupted batch: {err}"); true }
                                _ => false
                            }
                        });
                        if let Err(e) = n.publish_disk_recovery(epoch, &tx, &mut unconfirmed).await {
                            tracing::debug!("disk recovery remains pending: {e}");
                        }
                        if let Some(state) = warm_pool
                            && let Err(e) = n.apply_pool_state(state).await {
                            tracing::warn!("WarmPool reconciliation: {e}");
                        }
                    }
                    ControlToNodeFrame::CapsuleDiskReadyAck { recovery } => {
                        if recovery_epoch == Some(recovery.lease_epoch) && recovery.disk_id == n.instance_id {
                            unconfirmed.remove(&recovery.capsule_id);
                        }
                    }
                    ControlToNodeFrame::ForkManyReadyAck { fork_key } => {
                        if let Err(e) = n.journal.acknowledge_fork_many(&fork_key) {
                            tracing::warn!(%e, "failed to persist batch Ready acknowledgement");
                        } else {
                            interrupted_batches.retain(|b| b.receipt.fork_key != fork_key);
                        }
                    }
                    ControlToNodeFrame::SliceDecision { request_id, result } => {
                        if let Some(rt) = n.runtime.get() { rt.slices.resolve(&request_id, result); }
                    }
                    // Handle EnqueueForkNotice immediately on the loop thread so monotonic clock
                    // starts BEFORE any task scheduling delay!
                    ControlToNodeFrame::EnqueueForkNotice {
                        fork_key,
                        execute,
                        ..
                    } => {
                        {
                            let mut timers = n.fork_enqueue_times.lock().await;
                            timers.entry(fork_key.canonical_key()).or_insert_with(Instant::now);
                        }
                        if let Some(grant) = execute {
                            tokio::spawn(async move {
                                n.handle_execute_fork(grant, &tx).await;
                            });
                        }
                    }
                    ControlToNodeFrame::Ping {
                        request_id,
                        sent_at_us,
                    } => {
                        let _ = tx.send(NodeToControlFrame::Pong {
                            request_id,
                            sent_at_us,
                        });
                    }
                    ControlToNodeFrame::ExecuteFork { grant } => {
                        {
                            let mut timers = n.fork_enqueue_times.lock().await;
                            timers
                                .entry(grant.fork_key.canonical_key())
                                .or_insert_with(Instant::now);
                        }
                        tokio::spawn(async move {
                            n.handle_execute_fork(grant, &tx).await;
                        });
                    }
                    ControlToNodeFrame::ExecuteForkMany { grant } => {
                        tokio::spawn(async move {
                            n.handle_execute_fork_many(grant, &tx).await;
                        });
                    }
                    // Preserve wire order when reconnect restores grants just before a revoke.
                    ControlToNodeFrame::SyncGrant { .. } | ControlToNodeFrame::RevokeGrant { .. } => {
                        n.handle_other_frame(frame, &tx).await;
                    }
                    other => {
                        tokio::spawn(async move {
                            n.handle_other_frame(other, &tx).await;
                        });
                    }
                }
            }
        })
    }

    async fn handle_other_frame(
        &self,
        frame: ControlToNodeFrame,
        tx: &tokio::sync::mpsc::UnboundedSender<NodeToControlFrame>,
    ) {
        let update = if matches!(
            &frame,
            ControlToNodeFrame::AcquireCapsule { .. }
                | ControlToNodeFrame::AuthorizeCapsuleDiskRecovery { .. }
                | ControlToNodeFrame::ForkDecision { .. }
                | ControlToNodeFrame::ForkManyDecision { .. }
        ) {
            Some(self.capsule_updates.read().await)
        } else {
            None
        };
        if self.shutting_down.load(Ordering::SeqCst) {
            return;
        }
        match frame {
            ControlToNodeFrame::AuthorizeCapsuleDiskRecovery { recovery, capsule_token } => {
                if let Err(err) = self.restore_fenced_capsule(&recovery, &capsule_token).await {
                    tracing::warn!(capsule=%recovery.capsule_id, "disk recovery is still fenced: {err}");
                } else {
                    let _ = tx.send(NodeToControlFrame::CapsuleDiskReady { recovery });
                }
            }
            ControlToNodeFrame::JobStep { request_id, job_id, capsule_id,epoch,operation } => {
                let result=self.perform_job_step(&job_id,&capsule_id,epoch,operation).await.map_err(|e|e.to_string());
                let _=tx.send(NodeToControlFrame::JobStepResult{request_id,result});
            }
            ControlToNodeFrame::SetWarmPoolPaused { request_id, state } => {
                let result = self.apply_pool_state(state).await;
                let _ = tx.send(NodeToControlFrame::GrantAck {
                    request_id, ok: result.is_ok(), error: result.err().map(|e|e.to_string()),
                });
            }
            ControlToNodeFrame::AcquireCapsule {
                request_id,
                capsule_id,
                budget_pool_id,
                epoch,
                spec,
                capsule_token,
            } => {
                let t0 = Instant::now();
                let release = self.job_lock(format!("release:{}", capsule_id.0)).await;
                let _guard = release.lock().await;
                let res = match self.install_capsule_token(&capsule_id, &capsule_token) {
                    Ok(()) => self.do_acquire(capsule_id.clone(), budget_pool_id, epoch, *spec).await,
                    Err(err) => Err(err),
                };
                if res.is_err() { self.release_endpoints(&capsule_id).await; }
                let elapsed_us = t0.elapsed().as_micros() as u64;
                let reply = match res {
                    Ok((gen_id, base_id)) => NodeToControlFrame::AcquireResult {
                        request_id,
                        capsule_id,
                        ok: true,
                        generation_id: Some(gen_id),
                        family_baseline_id: Some(base_id),
                        error: None,
                        elapsed_us,
                    },
                    Err(e) => NodeToControlFrame::AcquireResult {
                        request_id,
                        capsule_id,
                        ok: false,
                        generation_id: None,
                        family_baseline_id: None,
                        error: Some(e.to_string()),
                        elapsed_us,
                    },
                };
                let _ = tx.send(reply);
            }
            ControlToNodeFrame::ForkDecision {
                outcome,
                child_token,
                ..
            } => {
                self.handle_fork_decision(outcome, child_token, tx).await;
            }
            ControlToNodeFrame::ForkManyDecision {
                fork_key,
                parent_id,
                parent_epoch,
                committed,
                child_ids, child_epochs, child_tokens, disk_recovery, ..
            } => {
                self.handle_fork_many_decision(fork_key, parent_id, parent_epoch, committed, child_ids, child_epochs, child_tokens, disk_recovery, tx)
                    .await;
            }
            ControlToNodeFrame::RunTurn {
                request_id,
                capsule_id,
                prompt,
                write_file,
                service_delivery,
                recover_result,
            } => {
                if let Some(delivery) = service_delivery {
                    let result = self
                        .run_workload_driver(&capsule_id, delivery.epoch, &prompt, true)
                        .await;
                    let (ok, output, error) = match result {
                        Ok(out) => (true, Some(out.response), None),
                        Err(e) => (false, None, Some(e.to_string())),
                    };
                    let _ = tx.send(NodeToControlFrame::TurnResult {
                        request_id,
                        ok,
                        turn_seq: delivery.through,
                        session_id: None,
                        workspace_digest: None,
                        output,
                        error,
                        error_code: None,
                    });
                    return;
                }
                let res = self
                    .execute_turn(
                        &capsule_id,
                        &prompt,
                        write_file,
                        None,
                        recover_result.then_some((request_id.as_str(), tx)),
                    )
                    .await;
                let _ = tx.send(Self::turn_result(request_id, res));
            }
            ControlToNodeFrame::RecoverTurn {
                request_id,
                capsule_id,
                epoch,
            } => {
                let res = self.recover_turn(&capsule_id, epoch, &request_id).await;
                let _ = tx.send(Self::turn_result(request_id, res));
            }
            ControlToNodeFrame::ReadFile {
                request_id,
                capsule_id,
                rel_path,
            } => {
                let res = self.do_read_file(&capsule_id, &rel_path).await;
                let reply = match res {
                    Ok(bytes) => NodeToControlFrame::FileOpResult {
                        request_id,
                        ok: true,
                        contents: Some(bytes),
                        error: None,
                    },
                    Err(e) => NodeToControlFrame::FileOpResult {
                        request_id,
                        ok: false,
                        contents: None,
                        error: Some(e.to_string()),
                    },
                };
                let _ = tx.send(reply);
            }
            ControlToNodeFrame::WriteFile {
                request_id,
                capsule_id,
                rel_path,
                contents,
            } => {
                let res = self.do_write_file(&capsule_id, &rel_path, &contents).await;
                let reply = match res {
                    Ok(()) => NodeToControlFrame::FileOpResult {
                        request_id,
                        ok: true,
                        contents: None,
                        error: None,
                    },
                    Err(e) => NodeToControlFrame::FileOpResult {
                        request_id,
                        ok: false,
                        contents: None,
                        error: Some(e.to_string()),
                    },
                };
                let _ = tx.send(reply);
            }
            ControlToNodeFrame::ReleaseCapsule {
                request_id,
                capsule_id,
                ..
            } => {
                let t0 = Instant::now();
                let res = self.do_release(&capsule_id).await;
                let elapsed_us = t0.elapsed().as_micros() as u64;
                let reply = match res {
                    Ok(unpinned) => NodeToControlFrame::ReleaseResult {
                        request_id,
                        capsule_id,
                        ok: true,
                        locally_unpinned_generations: unpinned,
                        elapsed_us,
                        error: None,
                    },
                    Err(e) => NodeToControlFrame::ReleaseResult {
                        request_id,
                        capsule_id,
                        ok: false,
                        locally_unpinned_generations: Vec::new(),
                        elapsed_us,
                        error: Some(e.to_string()),
                    },
                };
                let _ = tx.send(reply);
            }
            ControlToNodeFrame::VerifyGovernance {
                request_id,
                capsule_id,
                presented_token,
                required_grant_capability,
            } => {
                let reply = self
                    .do_verify_governance(
                        request_id,
                        &capsule_id,
                        &presented_token,
                        required_grant_capability.as_deref(),
                    )
                    .await;
                let _ = tx.send(reply);
            }
            ControlToNodeFrame::AuthorizeGc { permit } => {
                if let Ok(evidence) = self.substrate.drain_and_delete_generation(&permit).await {
                    let _ = self.journal.mark_deletion_reported(&evidence.generation_id);
                    let _ = tx.send(NodeToControlFrame::GcCompleted { evidence });
                }
            }
            ControlToNodeFrame::SyncGrant { request_id, grant } => {
                self.issue_local_grant(*grant);
                if let Some(req_id) = request_id {
                    let _ = tx.send(NodeToControlFrame::GrantAck {
                        request_id: req_id,
                        ok: true,
                        error: None,
                    });
                }
            }
            ControlToNodeFrame::RevokeGrant {
                request_id,
                grant_id,
            } => {
                self.hub.grants().revoke_grant(&grant_id);
                if let Some(req_id) = request_id {
                    let _ = tx.send(NodeToControlFrame::GrantAck {
                        request_id: req_id,
                        ok: true,
                        error: None,
                    });
                }
            }
            ControlToNodeFrame::ReadEvents {
                request_id,
                capsule_id,
                after_seq,
            } => {
                let res = self.do_read_events(&capsule_id, after_seq).await;
                let reply = match res {
                    Ok(events) => NodeToControlFrame::EventsResult {
                        request_id,
                        ok: true,
                        events,
                        error: None,
                    },
                    Err(e) => NodeToControlFrame::EventsResult {
                        request_id,
                        ok: false,
                        events: Vec::new(),
                        error: Some(e.to_string()),
                    },
                };
                let _ = tx.send(reply);
            }
            ControlToNodeFrame::ExecCommand {
                request_id,
                capsule_id,
                command,
            } => {
                let res = self.do_exec_command(&capsule_id, &command).await;
                let reply = match res {
                    Ok((exit_code, stdout, stderr)) => NodeToControlFrame::ExecResult {
                        request_id,
                        ok: true,
                        exit_code,
                        stdout,
                        stderr,
                        error: None,
                    },
                    Err(e) => NodeToControlFrame::ExecResult {
                        request_id,
                        ok: false,
                        exit_code: -1,
                        stdout: String::new(),
                        stderr: String::new(),
                        error: Some(e.to_string()),
                    },
                };
                let _ = tx.send(reply);
            }
            ControlToNodeFrame::ExportArchive {
                request_id,
                capsule_id,
            } => {
                let reply = self
                    .do_export_archive_legacy_bounded(&capsule_id, &request_id)
                    .await
                    .unwrap_or_else(|err| NodeToControlFrame::ArchiveResult {
                        request_id,
                        ok: false,
                        tar_gz: Vec::new(),
                        error: Some(err.to_string()),
                    });
                let _ = tx.send(reply);
            }
            ControlToNodeFrame::RegisterAck { .. }
            | ControlToNodeFrame::CapsuleDiskReadyAck { .. }
            | ControlToNodeFrame::ForkManyReadyAck { .. }
            | ControlToNodeFrame::LeaseRenewed { .. }
            | ControlToNodeFrame::SliceDecision { .. }
            | ControlToNodeFrame::EnqueueForkNotice { .. }
            | ControlToNodeFrame::Ping { .. }
            | ControlToNodeFrame::ExecuteFork { .. }
            | ControlToNodeFrame::ExecuteForkMany { .. }
            | ControlToNodeFrame::BudgetDecision { .. } => {}
        }
        if update.is_some() && self.detaching_shims.load(Ordering::SeqCst) {
            self.stop_for_restart().await;
        }
    }

    async fn do_acquire(
        &self,
        capsule_id: CapsuleId,
        budget_pool_id: BudgetPoolId,
        epoch: Epoch,
        mut spec: CapsuleSpec,
    ) -> Result<(String, String), NodeError> {
        self.check_runtime_admission(&capsule_id)?;
        if spec.security.require_hard_disk_quota && !self.substrate.supports_hard_disk_quota() {
            return Err(NodeError::Substrate(karyon_substrate::SubstrateError::Quota(
                "Capsule requires hard disk quota enforcement, but this Node uses DirectoryTracked without dm-thin/project-quota/loopback backing (K14)".into(),
            )));
        }
        self.verify_and_resolve_host_mounts(&mut spec)?;
        let image = self.image_store.prepare_image(&spec.image).await?;
        let layer_pin = self.image_store.acquire_layer_pin(&image.layer_digests);
        let handle = match self
            .substrate
            .acquire(capsule_id.clone(), &spec, &image)
            .await
        {
            Ok(h) => h,
            Err(e) => {
                self.image_store.release_layer_pin(&layer_pin.layer_digests);
                return Err(e.into());
            }
        };

        if let Err(e) = self.bind_capsule_runtime(&handle, &spec).await {
            let _ = self.substrate.release(&handle).await;
            self.image_store.release_layer_pin(&layer_pin.layer_digests);
            return Err(e);
        }

        let shim_dir = self.runtime_dir.join("shims").join(&capsule_id.0);
        let shim = match self
            .start_or_attach_capsule_shim(
                capsule_id.clone(),
                spec.namespace.clone(),
                epoch,
                &spec.agent.driver,
                handle.branch.workspace_dir.clone(),
                handle.branch.home_dir.clone(),
                &shim_dir,
                false,
            )
            .await
        {
            Ok(s) => s,
            Err(e) => {
                let _ = self.substrate.release(&handle).await;
                self.image_store.release_layer_pin(&layer_pin.layer_digests);
                return Err(e);
            }
        };

        // Bind real per-Capsule Broker and Hub origins with admission open
        if shim.is_detached() && self.substrate.capsule_cgroup(&capsule_id).is_some() {
            let configured = async {
                if let Some(target) = self
                    .branch_exec_target(&handle, &spec, &shim, self.runtime.get().is_some())
                    .await?
                {
                    shim.set_container_target(Some(target)).await?;
                }
                Ok::<_, NodeError>(())
            }
            .await;
            if let Err(err) = configured {
                shim.shutdown();
                self.unbind_capsule_runtime(&capsule_id).await;
                let _ = self.substrate.release(&handle).await;
                self.image_store.release_layer_pin(&layer_pin.layer_digests);
                return Err(err);
            }
        }
        if let Err(e) = self
            .broker
            .stage_capsule_origin(
                capsule_id.clone(),
                spec.namespace.clone(),
                budget_pool_id.clone(),
                epoch,
                true,
            )
            .await
        {
            self.broker.remove_capsule_origin(&capsule_id).await;
            shim.shutdown();
            let _ = self.substrate.release(&handle).await;
            self.image_store.release_layer_pin(&layer_pin.layer_digests);
            return Err(e.into());
        }
        if let Err(e) = self
            .stage_hub_and_egress(&capsule_id, &spec, epoch, true)
            .await
        {
            self.broker.remove_capsule_origin(&capsule_id).await;
            self.hub.release_capsule_hub(&capsule_id).await;
            shim.shutdown();
            let _ = self.substrate.release(&handle).await;
            self.image_store.release_layer_pin(&layer_pin.layer_digests);
            return Err(e);
        }

        let gen_id = handle.branch.generation_id.clone();
        let base_id = handle.branch.family_baseline_id.clone();

        if let Err(e) = self.journal.upsert_capsule_with_spec(&JournalCapsuleRecord {
            capsule_id: capsule_id.clone(),
            namespace: spec.namespace.clone(),
            epoch,
            budget_pool_id: budget_pool_id.clone(),
            lifecycle: CapsuleLifecycle::Ready,
            branch: handle.branch.clone(),
            last_checkpoint: None,
        }, &spec) {
            self.hub.release_capsule_hub(&capsule_id).await;
            self.broker.remove_capsule_origin(&capsule_id).await;
            shim.shutdown();
            let _ = self.substrate.release(&handle).await;
            self.image_store.release_layer_pin(&layer_pin.layer_digests);
            return Err(e.into());
        }

        self.capsules.write().await.insert(
            capsule_id,
            LiveCapsuleState {
                handle,
                namespace: spec.namespace.clone(),
                spec,
                budget_pool_id,
                epoch,
                lifecycle: CapsuleLifecycle::Ready,
                admission_open: true,
                in_flight_ops: 0,
                shim,
                last_checkpoint: None,
                pinned_layer_digests: layer_pin.layer_digests,
            },
        );

        Ok((gen_id, base_id))
    }

    async fn handle_execute_fork(
        &self,
        grant: ExecuteForkGrant,
        tx: &tokio::sync::mpsc::UnboundedSender<NodeToControlFrame>,
    ) {
        let key_str = grant.fork_key.canonical_key();
        let fork_lock = self.job_lock(format!("fork:{key_str}")).await;
        let _fork_guard = fork_lock.lock().await;

        // Outbox replay can arrive before lease renewal. Only new cuts need admission.
        let journal_failure = match self.journal.get_fork_op(&grant.fork_key) {
            Ok(None) => None,
            Ok(Some(record)) => {
                let same_fork = record.parent_id == grant.parent_id
                    && record.child_id == grant.child_id
                    && record.parent_epoch == grant.parent_epoch;
                if same_fork
                    && record.stage == "PREPARED"
                    && let Some(raw) = record.receipt_json.as_deref()
                    && let Ok(receipt) = serde_json::from_str::<ForkStorageReceipt>(raw)
                {
                    let _ = tx.send(NodeToControlFrame::ForkPrepared {
                        receipt: Box::new(receipt),
                    });
                    return;
                }
                if same_fork && record.stage == "READY" {
                    let _ = tx.send(NodeToControlFrame::QueryForkDecision {
                        fork_key: grant.fork_key,
                    });
                    return;
                }
                Some((
                    409,
                    "fork key already belongs to a different or aborted fork".into(),
                ))
            }
            Err(err) => Some((500, format!("NodeOperationalJournal read failed: {err}"))),
        };
        if let Some((code, reason)) = journal_failure {
            let parent_recovered = self
                .capsules
                .read()
                .await
                .get(&grant.parent_id)
                .is_some_and(|cap| cap.lifecycle == CapsuleLifecycle::Ready && cap.admission_open);
            let _ = tx.send(NodeToControlFrame::ForkStageFailed {
                fork_key: grant.fork_key,
                parent_id: grant.parent_id,
                parent_epoch: grant.parent_epoch,
                code,
                reason,
                parent_recovered,
            });
            return;
        }
        if let Err(err) = self.check_runtime_admission(&grant.parent_id) {
            let _ = tx.send(NodeToControlFrame::ForkStageFailed {fork_key:grant.fork_key,
                parent_id:grant.parent_id, parent_epoch:grant.parent_epoch, code:409, reason:err.to_string(), parent_recovered:false});
            return;
        }
        let enqueue_at = {
            let mut timers = self.fork_enqueue_times.lock().await;
            *timers.entry(key_str.clone()).or_insert_with(Instant::now)
        };
        let queue_wait_us = enqueue_at.elapsed().as_micros() as u64;

        // 1. Atomically inspect parent mounts, lifecycle, and active writers; close parent admission!
        let (parent_handle, parent_spec, parent_shim, parent_ns) = {
            let mut caps = self.capsules.write().await;
            let Some(cap) = caps.get_mut(&grant.parent_id) else {
                let _ = tx.send(NodeToControlFrame::ForkStageFailed {
                    fork_key: grant.fork_key,
                    parent_id: grant.parent_id,
                    parent_epoch: grant.parent_epoch,
                    code: 404,
                    reason: "parent capsule not found on node".into(),
                    parent_recovered: true,
                });
                return;
            };
            if cap.lifecycle == CapsuleLifecycle::Released {
                let _ = tx.send(NodeToControlFrame::ForkStageFailed {
                    fork_key: grant.fork_key,
                    parent_id: grant.parent_id,
                    parent_epoch: grant.parent_epoch,
                    code: 409,
                    reason: "parent already released".into(),
                    parent_recovered: false,
                });
                return;
            }
            if cap.lifecycle != CapsuleLifecycle::Ready || !cap.admission_open {
                let _ = tx.send(NodeToControlFrame::ForkStageFailed {
                    fork_key: grant.fork_key,
                    parent_id: grant.parent_id,
                    parent_epoch: grant.parent_epoch,
                    code: 409,
                    reason: "parent is not ready or admission is closed".into(),
                    parent_recovered: false,
                });
                return;
            }
            // Validate mounts BEFORE closing or mutating parent (ADR-0006, ADR-0012)
            if let Err(e) = validate_fork_mounts(&cap.spec) {
                let _ = tx.send(NodeToControlFrame::ForkStageFailed {
                    fork_key: grant.fork_key,
                    parent_id: grant.parent_id,
                    parent_epoch: grant.parent_epoch,
                    code: 400,
                    reason: e.to_string(),
                    parent_recovered: true,
                });
                return;
            }
            if cap.in_flight_ops > 0 {
                let reason = format!(
                    "409 CapsuleBusy: parent '{}' has {} active operation(s)",
                    grant.parent_id, cap.in_flight_ops
                );
                let _ = tx.send(NodeToControlFrame::ForkStageFailed {
                    fork_key: grant.fork_key,
                    parent_id: grant.parent_id,
                    parent_epoch: grant.parent_epoch,
                    code: 409,
                    reason,
                    parent_recovered: true,
                });
                return;
            }
            cap.admission_open = false;
            cap.lifecycle = CapsuleLifecycle::Forking;
            (
                cap.handle.clone(),
                cap.spec.clone(),
                cap.shim.clone(),
                cap.namespace.clone(),
            )
        };

        let _ = self.broker.set_admission_open(&grant.parent_id, false).await;
        let _ = self.hub.set_admission_open(&grant.parent_id, false).await;

        // 2. Driver quiesce_for_fork(timeout) — NEVER force-kill and seal on timeout!
        let t_q = Instant::now();
        let ckpt = match parent_shim
            .quiesce_for_fork(Duration::from_millis(grant.timeout_ms))
            .await
        {
            Ok(c) => c,
            Err(err) => {
                // Abort without sealing: restore parent from last valid checkpoint & reopen ONLY
                // if parent has not been Released!
                let recovered = parent_shim.abort_and_recover_parent().await.is_ok();
                if recovered {
                    let mut reopen = false;
                    if let Some(cap) = self.capsules.write().await.get_mut(&grant.parent_id)
                        && cap.lifecycle != CapsuleLifecycle::Released
                    {
                        cap.lifecycle = CapsuleLifecycle::Ready;
                        cap.admission_open = true;
                        reopen = true;
                    }
                    if reopen {
                        let _ = self.broker.set_admission_open(&grant.parent_id, true).await;
                        let _ = self.hub.set_admission_open(&grant.parent_id, true).await;
                    }
                }
                let _ = tx.send(NodeToControlFrame::ForkStageFailed {
                    fork_key: grant.fork_key,
                    parent_id: grant.parent_id,
                    parent_epoch: grant.parent_epoch,
                    code: 504,
                    reason: err.to_string(),
                    parent_recovered: recovered,
                });
                return;
            }
        };
        let quiesce_us = t_q.elapsed().as_micros() as u64;

        // 3. Stage storage cut (sync, seal Gen0->Gen1, mount parent & child with `index=off`)
        let branched = match self
            .substrate
            .stage_fork(
                &grant.fork_key,
                &parent_handle,
                &parent_spec,
                &grant.child_id,
                &ckpt,
            )
            .await
        {
            Ok(b) => b,
            Err(err) => {
                // Never blindly assume parent mount survived a failed `stage_fork`: verify/recover
                // parent branch mount AND driver state before reopening admission!
                let parent_recovered = self
                    .recover_parent_after_stage_failure(
                        &grant.parent_id,
                        &parent_handle.branch,
                        &parent_shim,
                    )
                    .await;
                let _ = tx.send(NodeToControlFrame::ForkStageFailed {
                    fork_key: grant.fork_key,
                    parent_id: grant.parent_id,
                    parent_epoch: grant.parent_epoch,
                    code: 500,
                    reason: err.to_string(),
                    parent_recovered,
                });
                return;
            }
        };

        // Keep the child's physical origins closed through the Raft Commit.
        let staged_endpoints = async {
            self.broker.stage_capsule_origin(
                grant.child_id.clone(),
                parent_ns.clone(),
                grant.budget_pool_id.clone(),
                grant.child_epoch,
                false,
            ).await?;
            self.install_capsule_token(&grant.child_id,&grant.child_token)?;
            self.stage_hub_and_egress(&grant.child_id,&parent_spec,grant.child_epoch,false).await
        }.await;
        if let Err(stage_err) = staged_endpoints {
            self.broker.remove_capsule_origin(&grant.child_id).await;
            self.hub.release_capsule_hub(&grant.child_id).await;
            let _ = self
                .substrate
                .release(&CapsuleHandle {
                    capsule_id: grant.child_id.clone(),
                    branch: branched.child_branch.clone(),
                })
                .await;
            let parent_recovered = self
                .recover_parent_after_stage_failure(
                    &grant.parent_id,
                    &branched.parent_branch,
                    &parent_shim,
                )
                .await;
            let _ = tx.send(NodeToControlFrame::ForkStageFailed {
                fork_key: grant.fork_key,
                parent_id: grant.parent_id,
                parent_epoch: grant.parent_epoch,
                code: 500,
                reason: stage_err.to_string(),
                parent_recovered,
            });
            return;
        }

        let digest = ForkStorageReceipt::compute_digest(
            &grant.fork_key,
            &grant.parent_id,
            &grant.child_id,
            grant.parent_generation,
            grant.parent_epoch,
            &branched.sealed_generation_id,
            &branched.parent_branch.generation_id,
            &branched.child_branch.generation_id,
            &ckpt,
        );
        let receipt = ForkStorageReceipt {
            fork_key: grant.fork_key.clone(),
            parent_id: grant.parent_id.clone(),
            child_id: grant.child_id.clone(),
            parent_generation: grant.parent_generation,
            parent_epoch: grant.parent_epoch,
            node_id: self.node_id.clone(),
            sealed_generation_id: branched.sealed_generation_id.clone(),
            parent_next_generation_id: branched.parent_branch.generation_id.clone(),
            child_generation_id: branched.child_branch.generation_id.clone(),
            family_baseline_id: branched.parent_branch.family_baseline_id.clone(),
            backend_kind: self.substrate.backend_kind().as_str().to_owned(),
            effective_mount_options: branched.effective_mount_options.clone(),
            checkpoint: ckpt.clone(),
            receipt_digest: digest,
        };

        // 5. Persist staged ForkPrepared receipt AND staged Recovering child / Forking parent in
        //    NodeOperationalJournal (WAL FULL). NEVER send ForkPrepared if local persistence fails!
        let t_j = Instant::now();
        let receipt_json = match serde_json::to_string(&receipt) {
            Ok(s) => s,
            Err(err) => {
                self.cleanup_failed_stage_and_notify(
                    &grant,
                    &branched.parent_branch,
                    &branched.child_branch,
                    &parent_shim,
                    format!("failed to serialize fork receipt: {err}"),
                    tx,
                )
                .await;
                return;
            }
        };
        let parent_jrec = JournalCapsuleRecord {
            capsule_id: grant.parent_id.clone(),
            namespace: parent_ns.clone(),
            epoch: grant.parent_epoch,
            budget_pool_id: grant.budget_pool_id.clone(),
            lifecycle: CapsuleLifecycle::Forking,
            branch: branched.parent_branch.clone(),
            last_checkpoint: Some(ckpt.clone()),
        };
        let child_jrec = JournalCapsuleRecord {
            capsule_id: grant.child_id.clone(),
            namespace: parent_ns.clone(),
            epoch: grant.child_epoch,
            budget_pool_id: grant.budget_pool_id.clone(),
            lifecycle: CapsuleLifecycle::Recovering,
            branch: branched.child_branch.clone(),
            last_checkpoint: Some(ckpt.clone()),
        };
        let fork_jrec = JournalForkRecord {
            fork_key: grant.fork_key.clone(),
            parent_id: grant.parent_id.clone(),
            child_id: grant.child_id.clone(),
            parent_epoch: grant.parent_epoch,
            sealed_generation_id: Some(branched.sealed_generation_id.clone()),
            parent_next_generation_id: Some(branched.parent_branch.generation_id.clone()),
            child_generation_id: Some(branched.child_branch.generation_id.clone()),
            stage: "PREPARED".to_owned(),
            receipt_json: Some(receipt_json),
        };
        let journal_res = if self
            .faults
            .fail_next_fork_journal
            .swap(false, Ordering::SeqCst)
        {
            Err("injected NodeOperationalJournal write failure (simulated ENOSPC)".to_owned())
        } else {
            self.journal
                .record_fork_state_with_spec(Some(&parent_jrec), Some(&child_jrec), &fork_jrec, Some(&parent_spec))
                .map_err(|e| format!("NodeOperationalJournal write failed: {e}"))
        };
        if let Err(reason) = journal_res {
            self.cleanup_failed_stage_and_notify(
                &grant,
                &branched.parent_branch,
                &branched.child_branch,
                &parent_shim,
                reason,
                tx,
            )
            .await;
            return;
        }
        let journal_us = t_j.elapsed().as_micros() as u64;

        // Update parent handle branch immediately (admission still CLOSED until Control decision!)
        if let Some(cap) = self.capsules.write().await.get_mut(&grant.parent_id) {
            cap.handle.branch = branched.parent_branch.clone();
            cap.last_checkpoint = Some(ckpt.clone());
        }

        // Optional deterministic hold for FIFO queue wait test
        if self.faults.hold_next_fork_stage.swap(false, Ordering::SeqCst) {
            self.faults.stage_hold_reached.notify_waiters();
            self.faults.stage_hold_release.notified().await;
        }

        let commit_sent_at = Instant::now();
        self.staged_forks.lock().await.insert(
            key_str,
            StagedForkState {
                fork_key: grant.fork_key,
                parent_id: grant.parent_id,
                child_id: grant.child_id,
                parent_epoch: grant.parent_epoch,
                child_epoch: grant.child_epoch,
                budget_pool_id: grant.budget_pool_id,
                namespace: parent_ns,
                parent_spec,
                parent_branch: branched.parent_branch,
                child_branch: branched.child_branch,
                checkpoint: ckpt,
                queue_wait_us,
                quiesce_us,
                sync_seal_us: branched.timings_us.sync_seal_us,
                stage_mount_us: branched.timings_us.stage_mount_us,
                journal_us,
                commit_sent_at,
            },
        );

        // Optional fault hook: drop outgoing ForkPrepared before Control commits
        if self
            .faults
            .drop_next_fork_prepared
            .swap(false, Ordering::SeqCst)
        {
            return;
        }

        let _ = tx.send(NodeToControlFrame::ForkPrepared {
            receipt: Box::new(receipt),
        });
    }

    async fn handle_execute_fork_many(
        &self,
        grant: ExecuteForkManyGrant,
        tx: &tokio::sync::mpsc::UnboundedSender<NodeToControlFrame>,
    ) {
        if let Err(err) = self.check_runtime_admission(&grant.parent_id) {
            let _ = tx.send(NodeToControlFrame::ForkManyStageFailed {fork_key:grant.fork_key,
                parent_id:grant.parent_id, parent_epoch:grant.parent_epoch, code:409, reason:err.to_string()});
            return;
        }
        let lock = self.job_lock(format!("fork-many:{}", grant.fork_key.canonical_key())).await;
        let _batch_guard = lock.lock().await;
        match self.journal.fork_many_batch(&grant.fork_key) {
            Ok(Some((batch, phase))) if phase != ForkManyPhase::Aborted
                && batch.receipt.parent_id == grant.parent_id
                && batch.receipt.parent_epoch == grant.parent_epoch
                && batch.receipt.child_ids == grant.child_ids
                && batch.child_epochs == grant.child_epochs => {
                let _ = tx.send(NodeToControlFrame::ForkManyPrepared { receipt: Box::new(batch.receipt) });
                return;
            }
            Ok(None) => {}
            other => {
                let reason = other.err().map_or_else(|| "fork-many key already belongs to a different or aborted batch".into(), |e| e.to_string());
                let _ = tx.send(NodeToControlFrame::ForkManyStageFailed {
                    fork_key: grant.fork_key, parent_id: grant.parent_id, parent_epoch: grant.parent_epoch, code: 409, reason,
                });
                return;
            }
        }
        let (parent_handle, parent_spec, parent_shim, parent_ns) = {
            let mut caps = self.capsules.write().await;
            let Some(cap) = caps.get_mut(&grant.parent_id) else {
                let _ = tx.send(NodeToControlFrame::ForkManyStageFailed {
                    fork_key: grant.fork_key,
                    parent_id: grant.parent_id,
                    parent_epoch: grant.parent_epoch,
                    code: 404,
                    reason: "parent capsule not resident on node".into(),
                });
                return;
            };
            if cap.lifecycle != CapsuleLifecycle::Ready || !cap.admission_open || cap.in_flight_ops > 0
                || cap.epoch != grant.parent_epoch || cap.namespace != grant.fork_key.namespace
                || cap.budget_pool_id != grant.budget_pool_id || grant.child_ids.is_empty()
                || grant.child_epochs.len() != grant.child_ids.len() || grant.child_tokens.len() != grant.child_ids.len() {
                let reason = format!(
                    "parent '{}' unavailable for fork-many (lifecycle={:?}, in_flight={})",
                    grant.parent_id, cap.lifecycle, cap.in_flight_ops
                );
                let _ = tx.send(NodeToControlFrame::ForkManyStageFailed {
                    fork_key: grant.fork_key,
                    parent_id: grant.parent_id,
                    parent_epoch: grant.parent_epoch,
                    code: 409,
                    reason,
                });
                return;
            }
            cap.admission_open = false;
            cap.lifecycle = CapsuleLifecycle::Forking;
            (
                cap.handle.clone(),
                cap.spec.clone(),
                cap.shim.clone(),
                cap.namespace.clone(),
            )
        };

        let _ = self.broker.set_admission_open(&grant.parent_id, false).await;
        let _ = self.hub.set_admission_open(&grant.parent_id, false).await;

        let t_q = Instant::now();
        let ckpt = match parent_shim
            .quiesce_for_fork(Duration::from_millis(grant.timeout_ms))
            .await
        {
            Ok(c) => c,
            Err(err) => {
                let _ = parent_shim.abort_and_recover_parent().await;
                if let Some(cap) = self.capsules.write().await.get_mut(&grant.parent_id)
                    && cap.lifecycle != CapsuleLifecycle::Released
                {
                    cap.lifecycle = CapsuleLifecycle::Ready;
                    cap.admission_open = true;
                }
                let _ = self.broker.set_admission_open(&grant.parent_id, true).await;
                let _ = self.hub.set_admission_open(&grant.parent_id, true).await;
                let _ = tx.send(NodeToControlFrame::ForkManyStageFailed {
                    fork_key: grant.fork_key,
                    parent_id: grant.parent_id,
                    parent_epoch: grant.parent_epoch,
                    code: 504,
                    reason: err.to_string(),
                });
                return;
            }
        };
        let quiesce_us = t_q.elapsed().as_micros() as u64;

        let branched = match self
            .substrate
            .stage_fork_many(
                &grant.fork_key,
                &parent_handle,
                &parent_spec,
                &grant.child_ids,
                &ckpt,
            )
            .await
        {
            Ok(b) => b,
            Err(err) => {
                let _ = self
                    .recover_parent_after_stage_failure(
                        &grant.parent_id,
                        &parent_handle.branch,
                        &parent_shim,
                    )
                    .await;
                let _ = tx.send(NodeToControlFrame::ForkManyStageFailed {
                    fork_key: grant.fork_key,
                    parent_id: grant.parent_id,
                    parent_epoch: grant.parent_epoch,
                    code: 500,
                    reason: err.to_string(),
                });
                return;
            }
        };

        // Stage per-Capsule Broker & Hub endpoints for all N children with admission CLOSED!
        for ((cid, &cep), token) in grant.child_ids.iter().zip(&grant.child_epochs).zip(&grant.child_tokens) {
            let staged = async {
                self.broker.stage_capsule_origin(cid.clone(), parent_ns.clone(), grant.budget_pool_id.clone(), cep, false).await?;
                self.install_capsule_token(cid,token)?;
                self.stage_hub_and_egress(cid, &parent_spec, cep, false).await
            }.await;
            if let Err(err) = staged {
                for branch in &branched.child_branches {
                    let id = &branch.capsule_id;
                    self.release_endpoints(id).await;
                    self.broker.remove_capsule_origin(id).await;
                    self.hub.release_capsule_hub(id).await;
                    let _ = self.substrate.release(&CapsuleHandle {capsule_id:id.clone(),branch:branch.clone()}).await;
                }
                self.recover_parent_after_stage_failure(&grant.parent_id,&branched.parent_branch,&parent_shim).await;
                let _ = tx.send(NodeToControlFrame::ForkManyStageFailed { fork_key:grant.fork_key,
                    parent_id:grant.parent_id,parent_epoch:grant.parent_epoch,code:500,reason:err.to_string() });
                return;
            }
        }

        let t_j = Instant::now();
        let parent_jrec = JournalCapsuleRecord {
            capsule_id: grant.parent_id.clone(),
            namespace: parent_ns.clone(),
            epoch: grant.parent_epoch,
            budget_pool_id: grant.budget_pool_id.clone(),
            lifecycle: CapsuleLifecycle::Forking,
            branch: branched.parent_branch.clone(),
            last_checkpoint: Some(ckpt.clone()),
        };
        let mut records = vec![parent_jrec];
        for (cb, &epoch) in branched.child_branches.iter().zip(&grant.child_epochs) {
            records.push(JournalCapsuleRecord {
                capsule_id: cb.capsule_id.clone(), namespace: parent_ns.clone(), epoch,
                budget_pool_id: grant.budget_pool_id.clone(), lifecycle: CapsuleLifecycle::Recovering,
                branch: cb.clone(), last_checkpoint: Some(ckpt.clone()),
            });
        }

        let journal_us = t_j.elapsed().as_micros() as u64;

        if let Some(cap) = self.capsules.write().await.get_mut(&grant.parent_id) {
            cap.handle.branch = branched.parent_branch.clone();
            cap.last_checkpoint = Some(ckpt.clone());
        }

        let timings_us = ForkStageTimingsUs {
            queue_wait_us: 0,
            quiesce_us,
            sync_seal_us: branched.timings_us.sync_seal_us,
            stage_mount_us: branched.timings_us.stage_mount_us,
            journal_us,
            control_commit_rtt_us: 0,
            activate_us: 0,
            total_node_us: quiesce_us
                + branched.timings_us.sync_seal_us
                + branched.timings_us.stage_mount_us
                + journal_us,
        };
        let receipt = ForkManyStorageReceipt {
            fork_key: grant.fork_key.clone(),
            parent_id: grant.parent_id.clone(),
            child_ids: grant.child_ids.clone(),
            parent_generation: grant.parent_generation,
            parent_epoch: grant.parent_epoch,
            sealed_generation_id: branched.sealed_generation_id.clone(),
            parent_next_generation_id: branched.parent_branch.generation_id.clone(),
            child_generation_ids: branched
                .child_branches
                .iter()
                .map(|b| b.generation_id.clone())
                .collect(),
            ancestor_generation_ids: branched.parent_branch.ancestor_generation_ids.clone(),
            effective_mount_options: branched.effective_mount_options.clone(),
            checkpoint: ckpt.clone(),
            timings_us,
        };

        let batch = JournalForkManyRecord { receipt: receipt.clone(), child_epochs: grant.child_epochs };
        if let Err(err) = self.journal.prepare_fork_many(&batch, &records, &parent_spec) {
            for branch in &branched.child_branches {
                let id = &branch.capsule_id;
                self.release_endpoints(id).await;
                self.broker.remove_capsule_origin(id).await;
                self.hub.release_capsule_hub(id).await;
                let _ = self.substrate.release(&CapsuleHandle { capsule_id:id.clone(), branch:branch.clone() }).await;
            }
            self.recover_parent_after_stage_failure(&grant.parent_id, &branched.parent_branch, &parent_shim).await;
            let _ = tx.send(NodeToControlFrame::ForkManyStageFailed {
                fork_key: grant.fork_key, parent_id: grant.parent_id, parent_epoch: grant.parent_epoch,
                code: 500, reason: err.to_string(),
            });
            return;
        }
        self.batch_stage_timing.lock().await.insert(receipt.fork_key.clone(),
            (Instant::now(), t_j.elapsed().as_micros() as u64));
        if self.faults.drop_next_fork_prepared.swap(false, Ordering::SeqCst) {
            return;
        }
        let _ = tx.send(NodeToControlFrame::ForkManyPrepared { receipt: Box::new(receipt) });
    }

    async fn recover_parent_after_stage_failure(
        &self,
        parent_id: &CapsuleId,
        expected_branch: &BranchStorageInfo,
        parent_shim: &Arc<CapsuleShim>,
    ) -> bool {
        let release = self.job_lock(format!("release:{}", parent_id.0)).await;
        let _release = release.lock().await;
        if !self.capsules.read().await.contains_key(parent_id) {
            return false;
        }
        let mount_ok = match self.substrate.recover_branch(expected_branch).await {
            Ok(recovered_handle) => {
                if recovered_handle.branch.workspace_dir.exists() {
                    if let Some(cap) = self.capsules.write().await.get_mut(parent_id) {
                        cap.handle = recovered_handle;
                    }
                    true
                } else {
                    false
                }
            }
            Err(_) => false,
        };
        let driver_ok = parent_shim.abort_and_recover_parent().await.is_ok();
        let fully_recovered =
            mount_ok && driver_ok && self.bind_live_capsule_runtime(parent_id).await.is_ok();
        self.finish_parent_recovery(parent_id, fully_recovered).await
    }

    async fn finish_parent_recovery(&self, parent_id: &CapsuleId, fully_recovered: bool) -> bool {
        let mut reopen = false;
        let mut persist_rec: Option<JournalCapsuleRecord> = None;
        if let Some(cap) = self.capsules.write().await.get_mut(parent_id)
            && cap.lifecycle != CapsuleLifecycle::Released
        {
            if fully_recovered {
                cap.lifecycle = CapsuleLifecycle::Ready;
                cap.admission_open = true;
                reopen = true;
            } else {
                cap.lifecycle = CapsuleLifecycle::Faulted;
                cap.admission_open = false;
            }
            persist_rec = Some(JournalCapsuleRecord {
                capsule_id: parent_id.clone(),
                namespace: cap.namespace.clone(),
                epoch: cap.epoch,
                budget_pool_id: cap.budget_pool_id.clone(),
                lifecycle: cap.lifecycle,
                branch: cap.handle.branch.clone(),
                last_checkpoint: cap.last_checkpoint.clone(),
            });
        }
        if let Some(rec) = persist_rec {
            let _ = self.journal.upsert_capsule(&rec);
        }
        let _ = self.broker.set_admission_open(parent_id, reopen).await;
        let _ = self.hub.set_admission_open(parent_id, reopen).await;
        reopen
    }

    async fn cleanup_failed_stage_and_notify(
        &self,
        grant: &ExecuteForkGrant,
        parent_branch: &BranchStorageInfo,
        child_branch: &BranchStorageInfo,
        parent_shim: &Arc<CapsuleShim>,
        reason: String,
        tx: &tokio::sync::mpsc::UnboundedSender<NodeToControlFrame>,
    ) {
        self.broker.remove_capsule_origin(&grant.child_id).await;
        self.hub.release_capsule_hub(&grant.child_id).await;
        let _ = self
            .substrate
            .release(&CapsuleHandle {
                capsule_id: grant.child_id.clone(),
                branch: child_branch.clone(),
            })
            .await;
        let parent_recovered = self
            .recover_parent_after_stage_failure(&grant.parent_id, parent_branch, parent_shim)
            .await;
        let _ = tx.send(NodeToControlFrame::ForkStageFailed {
            fork_key: grant.fork_key.clone(),
            parent_id: grant.parent_id.clone(),
            parent_epoch: grant.parent_epoch,
            code: 500,
            reason,
            parent_recovered,
        });
    }

    #[allow(clippy::too_many_arguments)]
    async fn report_fork_activation_failed(
        &self,
        fork_key: ForkKey,
        parent_id: CapsuleId,
        child_id: CapsuleId,
        parent_epoch: Epoch,
        reason: String,
        tx: &tokio::sync::mpsc::UnboundedSender<NodeToControlFrame>,
    ) {
        // Close and mark child Faulted locally so it never serves traffic on a broken branch.
        let child_fault_jrec = {
            let mut caps = self.capsules.write().await;
            if let Some(child) = caps.get_mut(&child_id) {
                child.shim.shutdown();
                if child.lifecycle != CapsuleLifecycle::Released {
                    child.lifecycle = CapsuleLifecycle::Faulted;
                    child.admission_open = false;
                }
                Some(JournalCapsuleRecord {
                    capsule_id: child_id.clone(),
                    namespace: child.namespace.clone(),
                    epoch: child.epoch,
                    budget_pool_id: child.budget_pool_id.clone(),
                    lifecycle: child.lifecycle,
                    branch: child.handle.branch.clone(),
                    last_checkpoint: child.last_checkpoint.clone(),
                })
            } else {
                None
            }
        };
        let _ = self.broker.set_admission_open(&child_id, false).await;
        let _ = self.hub.set_admission_open(&child_id, false).await;
        self.unbind_capsule_runtime(&child_id).await;
        if let Some(jrec) = child_fault_jrec {
            let _ = self.journal.upsert_capsule(&jrec);
        } else if let Ok(Some(mut jrec)) = self.journal.get_capsule(&child_id)
            && jrec.lifecycle != CapsuleLifecycle::Released
        {
            jrec.lifecycle = CapsuleLifecycle::Faulted;
            let _ = self.journal.upsert_capsule(&jrec);
        }
        let _ = self.journal.upsert_fork_op(&JournalForkRecord {
            fork_key: fork_key.clone(),
            parent_id: parent_id.clone(),
            child_id: child_id.clone(),
            parent_epoch,
            sealed_generation_id: None,
            parent_next_generation_id: None,
            child_generation_id: None,
            stage: "FAULTED".to_owned(),
            receipt_json: None,
        });
        let _ = tx.send(NodeToControlFrame::ForkActivationFailed {
            fork_key,
            parent_id,
            child_id,
            parent_epoch,
            reason,
        });
    }

    async fn verify_child_broker_ready(
        &self,
        child_id: &CapsuleId,
        child_token: Option<&str>,
    ) -> bool {
        if let Some(tok) = child_token {
            #[cfg(unix)]
            {
                self.broker
                    .probe_uds_origin(child_id, tok)
                    .await
                    .is_ok_and(|r| r.status == 200)
            }
            #[cfg(not(unix))]
            {
                self.broker
                    .authenticate_on_origin(child_id, tok, now_ms())
                    .await
                    .is_ok()
            }
        } else {
            true
        }
    }

    async fn handle_fork_decision(
        &self,
        outcome: karyon_schema::ForkOutcome,
        child_token: Option<String>,
        tx: &tokio::sync::mpsc::UnboundedSender<NodeToControlFrame>,
    ) {
        // Keep release and duplicate decisions from replacing the branch during activation.
        let mut ids = [&outcome.parent_id, &outcome.child_id];
        ids.sort();
        let first = self.job_lock(format!("release:{}", ids[0].0)).await;
        let _first = first.lock().await;
        let second = self.job_lock(format!("release:{}", ids[1].0)).await;
        let _second = if ids[0] != ids[1] { Some(second.lock().await) } else { None };
        let key_str = outcome.fork_key.canonical_key();
        let staged_opt = self.staged_forks.lock().await.remove(&key_str);

        if outcome.status == ForkDecisionStatus::Aborted {
            let parent_id = outcome.parent_id.clone();
            let child_id = outcome.child_id.clone();
            let parent_epoch = staged_opt
                .as_ref()
                .map(|s| s.parent_epoch)
                .or_else(|| {
                    self.journal
                        .get_fork_op(&outcome.fork_key)
                        .ok()
                        .flatten()
                        .map(|r| r.parent_epoch)
                })
                .unwrap_or(Epoch(1));

            let staged_child_handle = staged_opt.as_ref().map(|s| CapsuleHandle {
                capsule_id: s.child_id.clone(),
                branch: s.child_branch.clone(),
            });
            let removed_child_handle =
                if let Some(removed_child) = self.capsules.write().await.remove(&child_id) {
                    removed_child.shim.shutdown();
                    self.image_store
                        .release_layer_pin(&removed_child.pinned_layer_digests);
                    Some(removed_child.handle)
                } else {
                    None
                };
            self.broker.remove_capsule_origin(&child_id).await;
            self.hub.release_capsule_hub(&child_id).await;
            // Unmount any staged child overlay branch so aborted forks never leak kernel mounts!
            if let Some(h) = staged_child_handle.or(removed_child_handle) {
                let _ = self.substrate.release(&h).await;
            }
            self.release_endpoints(&child_id).await;
            let _ = self.journal.upsert_fork_op(&JournalForkRecord {
                fork_key: outcome.fork_key,
                parent_id: parent_id.clone(),
                child_id,
                parent_epoch,
                sealed_generation_id: None,
                parent_next_generation_id: None,
                child_generation_id: None,
                stage: "ABORTED".to_owned(),
                receipt_json: None,
            });
            if outcome.parent_lifecycle != CapsuleLifecycle::Released {
                let bound = self.bind_live_capsule_runtime(&parent_id).await.is_ok();
                self.finish_parent_recovery(&parent_id, bound).await;
            }
            self.fork_enqueue_times.lock().await.remove(&key_str);
            return;
        }

        // Complete lost-`ForkPrepared` recovery loop: if Control still reports `PREPARED` after
        // reconnect, re-submit our locally journaled `ForkStorageReceipt` to drive Commit; if we
        // have no local receipt (Node crashed before completing staging), report `ForkStageFailed`
        // so Control cleanly aborts and unblocks the queue!
        if outcome.status == ForkDecisionStatus::Prepared {
            if let Some(staged) = staged_opt {
                self.staged_forks.lock().await.insert(key_str.clone(), staged);
            }
            if let Ok(Some(jrec)) = self.journal.get_fork_op(&outcome.fork_key)
                && jrec.stage == "PREPARED"
                && let Some(raw) = jrec.receipt_json
                && let Ok(receipt) = serde_json::from_str::<ForkStorageReceipt>(&raw)
            {
                let _ = tx.send(NodeToControlFrame::ForkPrepared {
                    receipt: Box::new(receipt),
                });
                return;
            }
            // No local staged receipt: recover parent if present and abort stuck PREPARED head.
            let parent_bound = self.bind_live_capsule_runtime(&outcome.parent_id).await.is_ok();
            let (parent_epoch, parent_recovered) = {
                let mut caps = self.capsules.write().await;
                if let Some(p) = caps.get_mut(&outcome.parent_id) {
                    let ep = p.epoch;
                    let ok = if parent_bound && p.lifecycle != CapsuleLifecycle::Released
                        && p.handle.branch.workspace_dir.exists()
                    {
                        p.lifecycle = CapsuleLifecycle::Ready;
                        p.admission_open = true;
                        true
                    } else {
                        false
                    };
                    (ep, ok)
                } else {
                    (Epoch(1), false)
                }
            };
            if parent_recovered {
                let _ = self.broker.set_admission_open(&outcome.parent_id, true).await;
                let _ = self.hub.set_admission_open(&outcome.parent_id, true).await;
            }
            let _ = tx.send(NodeToControlFrame::ForkStageFailed {
                fork_key: outcome.fork_key,
                parent_id: outcome.parent_id,
                parent_epoch,
                code: 500,
                reason: "node recovered without staged ForkStorageReceipt for PREPARED fork".into(),
                parent_recovered,
            });
            return;
        }

        if outcome.status != ForkDecisionStatus::Committed {
            return;
        }

        // Recover staged details either from live in-memory staged map or after restart from journal
        let staged = match staged_opt {
            Some(s) => s,
            None => {
                // Post-restart (or duplicate decision) recovery of a COMMITTED fork:
                // resolve authoritative `parent_epoch` from live parent OR journal `fork_ops`!
                let journal_fork = self.journal.get_fork_op(&outcome.fork_key).ok().flatten();
                let mut parent_epoch = journal_fork
                    .as_ref()
                    .map(|f| f.parent_epoch)
                    .unwrap_or(Epoch(1));

                // Rebuild both live branches before acknowledging a replay, including a lost READY.
                let bindings = async {
                    if outcome.parent_lifecycle != CapsuleLifecycle::Released {
                        let released = self.journal.get_capsule(&outcome.parent_id)?
                            .is_some_and(|rec| rec.lifecycle == CapsuleLifecycle::Released);
                        if !released
                            && let Err(err) = self.bind_live_capsule_runtime(&outcome.parent_id).await
                        {
                            self.finish_parent_recovery(&outcome.parent_id, false).await;
                            return Err(err);
                        }
                    }
                    self.bind_live_capsule_runtime(&outcome.child_id).await
                }.await;
                if let Err(e) = bindings {
                    self.report_fork_activation_failed(
                        outcome.fork_key, outcome.parent_id, outcome.child_id, parent_epoch,
                        format!("failed to bind recovered fork runtime: {e}"), tx,
                    ).await;
                    return;
                }

                // Fast-path idempotency: if already READY locally and child is Ready, re-emit READY!
                if journal_fork.as_ref().is_some_and(|f| f.stage == "READY") {
                    if let Some(p) = self.capsules.read().await.get(&outcome.parent_id) {
                        parent_epoch = p.epoch;
                    }
                    let _ = tx.send(NodeToControlFrame::ForkReady {
                        fork_key: outcome.fork_key,
                        parent_id: outcome.parent_id,
                        child_id: outcome.child_id,
                        parent_epoch,
                        timings_us: ForkStageTimingsUs {
                            queue_wait_us: 0,
                            quiesce_us: 0,
                            sync_seal_us: 0,
                            stage_mount_us: 0,
                            journal_us: 0,
                            control_commit_rtt_us: 0,
                            activate_us: 0,
                            total_node_us: 0,
                        },
                    });
                    return;
                }

                let mut child_ready_ok = false;
                let mut child_fs_ok = false;
                let mut child_resume_err: Option<String> = None;
                let mut child_jrec_opt: Option<JournalCapsuleRecord> = None;
                let mut parent_jrec_opt: Option<JournalCapsuleRecord> = None;
                let mut parent_reopen_ok = false;
                {
                    let mut caps = self.capsules.write().await;
                    if let Some(child) = caps.get_mut(&outcome.child_id)
                        && child.lifecycle != CapsuleLifecycle::Released
                    {
                        if let Some(ckpt) = child.last_checkpoint.clone()
                            && let Err(e) = child
                                .shim
                                .resume(
                                    &ckpt,
                                    &BranchContext {
                                        capsule_id: outcome.child_id.clone(),
                                        epoch: child.epoch,
                                        workspace_dir: child.handle.branch.workspace_dir.clone(),
                                        home_dir: child.handle.branch.home_dir.clone(),
                                    },
                                )
                                .await
                        {
                            child_resume_err = Some(format!("child resume failed: {e}"));
                        }
                        if child_resume_err.is_none() {
                            child.lifecycle = CapsuleLifecycle::Ready;
                            child.admission_open = true;
                            child_fs_ok = child.handle.branch.workspace_dir.exists();
                            child_ready_ok = true;
                            child_jrec_opt = Some(JournalCapsuleRecord {
                                capsule_id: outcome.child_id.clone(),
                                namespace: child.namespace.clone(),
                                epoch: child.epoch,
                                budget_pool_id: child.budget_pool_id.clone(),
                                lifecycle: CapsuleLifecycle::Ready,
                                branch: child.handle.branch.clone(),
                                last_checkpoint: child.last_checkpoint.clone(),
                            });
                        }
                    }
                    if let Some(parent) = caps.get_mut(&outcome.parent_id) {
                        parent_epoch = parent.epoch;
                        if parent.lifecycle != CapsuleLifecycle::Released
                            && outcome.parent_lifecycle != CapsuleLifecycle::Released
                        {
                            parent.lifecycle = CapsuleLifecycle::Ready;
                            parent.admission_open = true;
                            parent_reopen_ok = true;
                            parent_jrec_opt = Some(JournalCapsuleRecord {
                                capsule_id: outcome.parent_id.clone(),
                                namespace: parent.namespace.clone(),
                                epoch: parent.epoch,
                                budget_pool_id: parent.budget_pool_id.clone(),
                                lifecycle: CapsuleLifecycle::Ready,
                                branch: parent.handle.branch.clone(),
                                last_checkpoint: parent.last_checkpoint.clone(),
                            });
                        }
                    }
                }
                if parent_reopen_ok {
                    let _ = self.broker.set_admission_open(&outcome.parent_id, true).await;
                    let _ = self.hub.set_admission_open(&outcome.parent_id, true).await;
                }
                if let Some(err_msg) = child_resume_err {
                    self.report_fork_activation_failed(
                        outcome.fork_key,
                        outcome.parent_id,
                        outcome.child_id,
                        parent_epoch,
                        err_msg,
                        tx,
                    )
                    .await;
                    return;
                }
                if child_ready_ok {
                    if let Err(e) = self.broker.set_admission_open(&outcome.child_id, true).await {
                        self.report_fork_activation_failed(
                            outcome.fork_key,
                            outcome.parent_id,
                            outcome.child_id,
                            parent_epoch,
                            format!("failed to open child broker admission: {e}"),
                            tx,
                        )
                        .await;
                        return;
                    }
                    if let Err(e) = self.hub.set_admission_open(&outcome.child_id, true).await {
                        self.report_fork_activation_failed(
                            outcome.fork_key,
                            outcome.parent_id,
                            outcome.child_id,
                            parent_epoch,
                            format!("failed to open child hub admission: {e}"),
                            tx,
                        )
                        .await;
                        return;
                    }
                    let broker_ready = self
                        .verify_child_broker_ready(&outcome.child_id, child_token.as_deref())
                        .await;
                    if !child_fs_ok || !broker_ready {
                        self.report_fork_activation_failed(
                            outcome.fork_key,
                            outcome.parent_id,
                            outcome.child_id,
                            parent_epoch,
                            format!(
                                "post-restart child readiness failed (fs_ready={child_fs_ok}, broker_ready={broker_ready})"
                            ),
                            tx,
                        )
                        .await;
                        return;
                    }
                }

                let fork_jrec = JournalForkRecord {
                    fork_key: outcome.fork_key.clone(),
                    parent_id: outcome.parent_id.clone(),
                    child_id: outcome.child_id.clone(),
                    parent_epoch,
                    sealed_generation_id: None,
                    parent_next_generation_id: None,
                    child_generation_id: None,
                    stage: "READY".to_owned(),
                    receipt_json: None,
                };
                if let Err(e) = self.journal.record_fork_state_atomic(
                    parent_jrec_opt.as_ref(),
                    child_jrec_opt.as_ref(),
                    &fork_jrec,
                ) {
                    self.report_fork_activation_failed(
                        outcome.fork_key,
                        outcome.parent_id,
                        outcome.child_id,
                        parent_epoch,
                        format!("journal write failed during post-restart activation: {e}"),
                        tx,
                    )
                    .await;
                    return;
                }
                let _ = tx.send(NodeToControlFrame::ForkReady {
                    fork_key: outcome.fork_key,
                    parent_id: outcome.parent_id,
                    child_id: outcome.child_id,
                    parent_epoch,
                    timings_us: ForkStageTimingsUs {
                        queue_wait_us: 0,
                        quiesce_us: 0,
                        sync_seal_us: 0,
                        stage_mount_us: 0,
                        journal_us: 0,
                        control_commit_rtt_us: 0,
                        activate_us: 0,
                        total_node_us: 0,
                    },
                });
                return;
            }
        };

        let control_commit_rtt_us = staged.commit_sent_at.elapsed().as_micros() as u64;
        let t_act = Instant::now();

        // Resume & reopen parent first if still live, so even if child activation faults, parent
        // does not remain wedged!
        let mut parent_is_live = false;
        let parent_shim_opt = {
            let mut caps = self.capsules.write().await;
            if let Some(p) = caps.get_mut(&staged.parent_id)
                && p.lifecycle != CapsuleLifecycle::Released
                && outcome.parent_lifecycle != CapsuleLifecycle::Released
            {
                p.handle.branch = staged.parent_branch.clone();
                parent_is_live = true;
                Some(p.shim.clone())
            } else {
                None
            }
        };
        let child_handle = CapsuleHandle {
            capsule_id: staged.child_id.clone(),
            branch: staged.child_branch.clone(),
        };
        let restore_parent = async {
            if let Some(shim) = parent_shim_opt {
                self.bind_live_capsule_runtime(&staged.parent_id).await?;
                let target = self
                    .container_exec_target(&staged.parent_id, self.runtime.get().is_some())
                    .await?;
                shim.resume_with_target(
                    &staged.checkpoint,
                    &BranchContext {
                        capsule_id: staged.parent_id.clone(),
                        epoch: staged.parent_epoch,
                        workspace_dir: staged.parent_branch.workspace_dir.clone(),
                        home_dir: staged.parent_branch.home_dir.clone(),
                    },
                    target,
                )
                .await?;
                if let Some(p) = self.capsules.write().await.get_mut(&staged.parent_id) {
                    p.lifecycle = CapsuleLifecycle::Ready;
                    p.admission_open = true;
                }
                self.broker
                    .set_admission_open(&staged.parent_id, true)
                    .await?;
                self.hub.set_admission_open(&staged.parent_id, true).await?;
            }
            Ok::<_, NodeError>(())
        };
        let start_child = async {
            if self
                .faults
                .fail_next_fork_activation
                .swap(false, Ordering::SeqCst)
            {
                return Err(NodeError::Shim(
                    "injected post-COMMIT child activation failure".into(),
                ));
            }
            let shim_dir = self.runtime_dir.join("shims").join(&staged.child_id.0);
            // The staged child owns its cgroup. Start its shim while binding the new init.
            let (bound, started) = tokio::join!(
                self.bind_capsule_runtime(&child_handle, &staged.parent_spec),
                self.start_or_attach_capsule_shim(
                    staged.child_id.clone(),
                    staged.namespace.clone(),
                    staged.child_epoch,
                    &staged.parent_spec.agent.driver,
                    staged.child_branch.workspace_dir.clone(),
                    staged.child_branch.home_dir.clone(),
                    &shim_dir,
                    false,
                )
            );
            let shim = started?;
            let resumed = async {
                bound?;
                let target = self
                    .branch_exec_target(
                        &child_handle,
                        &staged.parent_spec,
                        &shim,
                        self.runtime.get().is_some(),
                    )
                    .await?;
                shim.resume_fork_child(
                    &staged.checkpoint,
                    &BranchContext {
                        capsule_id: staged.child_id.clone(),
                        epoch: staged.child_epoch,
                        workspace_dir: staged.child_branch.workspace_dir.clone(),
                        home_dir: staged.child_branch.home_dir.clone(),
                    },
                    target,
                    &staged.fork_key,
                )
                .await
            }
            .await;
            if let Err(err) = resumed {
                shim.shutdown();
                return Err(err);
            }
            Ok(shim)
        };
        // Always finish reopening the parent, including on child activation failure.
        let (parent_result, child_result) = tokio::join!(restore_parent, start_child);
        if let Err(err) = parent_result {
            if let Ok(shim) = child_result {
                shim.shutdown();
            }
            self.finish_parent_recovery(&staged.parent_id, false).await;
            self.report_fork_activation_failed(
                staged.fork_key,
                staged.parent_id,
                staged.child_id,
                staged.parent_epoch,
                format!("failed to activate parent: {err}"),
                tx,
            )
            .await;
            return;
        }
        let child_shim = match child_result {
            Ok(shim) => shim,
            Err(err) => {
                self.report_fork_activation_failed(
                    staged.fork_key,
                    staged.parent_id,
                    staged.child_id,
                    staged.parent_epoch,
                    format!("failed to activate child: {err}"),
                    tx,
                )
                .await;
                return;
            }
        };

        self.activity.register(staged.child_id.clone(), now_ms());

        // Pin child's OCI lower layers so CAS LRU eviction cannot evict them even after parent release
        let child_pinned_layers = self
            .image_store
            .pin_layers_by_paths(&staged.child_branch.lower_dirs_top_first);

        // Insert child into live capsules with admission open
        self.capsules.write().await.insert(
            staged.child_id.clone(),
            LiveCapsuleState {
                handle: child_handle,
                spec: staged.parent_spec.clone(),
                namespace: staged.namespace.clone(),
                budget_pool_id: staged.budget_pool_id.clone(),
                epoch: staged.child_epoch,
                lifecycle: CapsuleLifecycle::Ready,
                admission_open: true,
                in_flight_ops: 0,
                shim: child_shim,
                last_checkpoint: Some(staged.checkpoint.clone()),
                pinned_layer_digests: child_pinned_layers,
            },
        );

        // 2. Open Broker & Hub admissions on child ONLY after Control COMMITTED!
        if let Err(e) = self.broker.set_admission_open(&staged.child_id, true).await {
            self.report_fork_activation_failed(
                staged.fork_key,
                staged.parent_id,
                staged.child_id,
                staged.parent_epoch,
                format!("failed to open child broker admission: {e}"),
                tx,
            )
            .await;
            return;
        }
        if let Err(e) = self.hub.set_admission_open(&staged.child_id, true).await {
            self.report_fork_activation_failed(
                staged.fork_key,
                staged.parent_id,
                staged.child_id,
                staged.parent_epoch,
                format!("failed to open child hub admission: {e}"),
                tx,
            )
            .await;
            return;
        }

        // 3. Actually verify child filesystem + Broker UDS origin readiness before reporting READY!
        let fs_ready = staged.child_branch.workspace_dir.exists()
            && (!parent_is_live || staged.parent_branch.workspace_dir.exists());
        let broker_ready = self
            .verify_child_broker_ready(&staged.child_id, child_token.as_deref())
            .await;
        if !fs_ready || !broker_ready {
            self.report_fork_activation_failed(
                staged.fork_key,
                staged.parent_id,
                staged.child_id,
                staged.parent_epoch,
                format!(
                    "child readiness verification failed (fs_ready={fs_ready}, broker_ready={broker_ready})"
                ),
                tx,
            )
            .await;
            return;
        }

        // 4. Atomically persist READY capsules and fork_op state in ONE NodeOperationalJournal tx
        let parent_jrec = parent_is_live.then(|| JournalCapsuleRecord {
            capsule_id: staged.parent_id.clone(),
            namespace: staged.namespace.clone(),
            epoch: staged.parent_epoch,
            budget_pool_id: staged.budget_pool_id.clone(),
            lifecycle: CapsuleLifecycle::Ready,
            branch: staged.parent_branch,
            last_checkpoint: Some(staged.checkpoint.clone()),
        });
        let child_jrec = JournalCapsuleRecord {
            capsule_id: staged.child_id.clone(),
            namespace: staged.namespace,
            epoch: staged.child_epoch,
            budget_pool_id: staged.budget_pool_id,
            lifecycle: CapsuleLifecycle::Ready,
            branch: staged.child_branch,
            last_checkpoint: Some(staged.checkpoint),
        };
        let fork_jrec = JournalForkRecord {
            fork_key: staged.fork_key.clone(),
            parent_id: staged.parent_id.clone(),
            child_id: staged.child_id.clone(),
            parent_epoch: staged.parent_epoch,
            sealed_generation_id: None,
            parent_next_generation_id: None,
            child_generation_id: None,
            stage: "READY".to_owned(),
            receipt_json: None,
        };
        if let Err(e) = self.journal.record_fork_state_atomic(
            parent_jrec.as_ref(),
            Some(&child_jrec),
            &fork_jrec,
        ) {
            self.report_fork_activation_failed(
                staged.fork_key,
                staged.parent_id,
                staged.child_id,
                staged.parent_epoch,
                format!("journal READY commit failed: {e}"),
                tx,
            )
            .await;
            return;
        }

        let activate_us = t_act.elapsed().as_micros() as u64;
        let enqueue_at = self
            .fork_enqueue_times
            .lock()
            .await
            .remove(&key_str)
            .unwrap_or(staged.commit_sent_at);
        let total_node_us = enqueue_at.elapsed().as_micros() as u64;

        if self
            .faults
            .drop_next_fork_ready
            .swap(false, Ordering::SeqCst)
        {
            return;
        }

        let _ = tx.send(NodeToControlFrame::ForkReady {
            fork_key: staged.fork_key,
            parent_id: staged.parent_id,
            child_id: staged.child_id,
            parent_epoch: staged.parent_epoch,
            timings_us: ForkStageTimingsUs {
                queue_wait_us: staged.queue_wait_us,
                quiesce_us: staged.quiesce_us,
                sync_seal_us: staged.sync_seal_us,
                stage_mount_us: staged.stage_mount_us,
                journal_us: staged.journal_us,
                control_commit_rtt_us,
                activate_us,
                total_node_us,
            },
        });
    }

    fn turn_result(
        request_id: String,
        result: Result<karyon_drivers::TurnOutput, NodeError>,
    ) -> NodeToControlFrame {
        match result {
            Ok(out) => NodeToControlFrame::TurnResult {
                request_id,
                ok: true,
                turn_seq: out.turn_seq,
                session_id: Some(out.session_id),
                workspace_digest: Some(out.workspace_digest),
                output: Some(out.response),
                error: None,
                error_code: None,
            },
            Err(e) => NodeToControlFrame::TurnResult {
                request_id,
                ok: false,
                turn_seq: 0,
                session_id: None,
                workspace_digest: None,
                output: None,
                error: Some(e.to_string()),
                error_code: matches!(e, NodeError::TurnOutcomeUnknown)
                    .then_some(karyon_schema::TurnErrorCode::OutcomeUnknown),
            },
        }
    }

    async fn recover_turn(
        &self,
        capsule_id: &CapsuleId,
        epoch: Epoch,
        request_id: &str,
    ) -> Result<karyon_drivers::TurnOutput, NodeError> {
        let check = |cap: &LiveCapsuleState| {
            self.check_runtime_admission(capsule_id)?;
            if !cap.admission_open
                || cap.lifecycle == CapsuleLifecycle::Released
                || cap.epoch != epoch
                || cap.shim.epoch() != epoch
                || cap.shim.capsule_id() != capsule_id
            {
                return Err(NodeError::AdmissionClosed(capsule_id.0.clone()));
            }
            Ok(())
        };
        // Account for a still-running driver during idle reaping and fork admission.
        let shim = {
            let mut caps = self.capsules.write().await;
            let cap = caps
                .get_mut(capsule_id)
                .ok_or_else(|| NodeError::NotFound(capsule_id.0.clone()))?;
            check(cap)?;
            cap.in_flight_ops += 1;
            self.activity.begin_op(capsule_id, now_ms());
            cap.shim.clone()
        };
        // Lookup only. Never re-issue a prompt or write a file after losing the original RPC.
        let result = shim.recover_turn(request_id).await;
        let mut caps = self.capsules.write().await;
        let cap = caps
            .get_mut(capsule_id)
            .filter(|cap| Arc::ptr_eq(&shim, &cap.shim))
            .ok_or_else(|| NodeError::AdmissionClosed(capsule_id.0.clone()))?;
        cap.in_flight_ops = cap.in_flight_ops.saturating_sub(1);
        self.activity.end_op(capsule_id, false, now_ms());
        check(cap)?;
        result
    }

    async fn execute_turn(
        &self,
        capsule_id: &CapsuleId,
        prompt: &str,
        write_file: Option<(String, Vec<u8>)>,
        workload: Option<&workload_driver::WorkloadTurn>,
        request: Option<(
            &str,
            &tokio::sync::mpsc::UnboundedSender<NodeToControlFrame>,
        )>,
    ) -> Result<karyon_drivers::TurnOutput, NodeError> {
        self.check_runtime_admission(capsule_id)?;
        let (shim, agent) = {
            let mut caps = self.capsules.write().await;
            let cap = caps
                .get_mut(capsule_id)
                .ok_or_else(|| NodeError::NotFound(capsule_id.0.clone()))?;
            if !cap.admission_open
                || cap.lifecycle == CapsuleLifecycle::Released
                || workload.is_some_and(|turn| cap.epoch != turn.epoch)
            {
                return Err(NodeError::AdmissionClosed(capsule_id.0.clone()));
            }
            cap.in_flight_ops += 1;
            self.activity.begin_op(capsule_id, now_ms());
            match workload {
                Some(turn) => (turn.shim(&cap.shim), turn.agent.clone()),
                None => (cap.shim.clone(), cap.spec.agent.clone()),
            }
        };

        let delay_ms = self.faults.delay_next_turn_ms.swap(0, Ordering::SeqCst);
        if delay_ms > 0 {
            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
        }

        let wf_ref = write_file.as_ref().map(|(p, b)| (p.as_str(), b.as_slice()));
        let res = async {
            let has_detached = shim.is_detached();
            let want_container = has_detached
                || workload.is_some()
                || (self.runtime.get().is_some()
                    && self.substrate.capsule_cgroup(capsule_id).is_some()
                    && write_file.is_none());
            let container = if want_container {
                self.container_exec_target(capsule_id, true).await?
            } else {
                None
            };
            if workload.is_some() && container.is_none() {
                return Err(NodeError::Shim(
                    "Linux-native Capsule container unavailable".into(),
                ));
            }
            if !has_detached && container.is_none() {
                return shim.run_turn(prompt, wf_ref).await;
            }
            let cfg = self
                .detached_shim_cfg
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            let (drivers_root, manifests) = cfg
                .map(|cfg| (cfg.drivers_root, cfg.custom_manifest_dir))
                .unwrap_or_else(|| (self.runtime_dir.join("drivers"), None));
            let override_args = workload
                .and_then(|turn| workload_driver::exec_args(&agent, prompt, turn.batch_data));
            if has_detached && let Some((request_id, tx)) = request {
                tx.send(NodeToControlFrame::TurnRecoverable {
                    request_id: request_id.to_owned(),
                    capsule_id: capsule_id.clone(),
                    epoch: shim.epoch(),
                })
                .map_err(|_| NodeError::Transport("disconnected before starting turn".into()))?;
            }
            shim.run_turn_for_request(
                request.map(|(id, _)| id),
                prompt,
                &agent.driver,
                agent.model.as_deref(),
                &agent.args,
                override_args.as_deref(),
                wf_ref,
                BTreeMap::new(),
                Some(Duration::from_secs(300)),
                container,
                &drivers_root,
                manifests.as_deref(),
            )
            .await
        }
        .await;

        if let Some(cap) = self.capsules.write().await.get_mut(capsule_id) {
            cap.in_flight_ops = cap.in_flight_ops.saturating_sub(1);
        }
        self.activity.end_op(capsule_id, res.is_ok(), now_ms());
        res
    }

    pub(super) async fn container_exec_target(
        &self,
        id: &CapsuleId,
        ensure_if_missing: bool,
    ) -> Result<Option<ContainerExecTarget>, NodeError> {
        #[cfg(target_os = "linux")]
        if self.substrate.capsule_cgroup(id).is_some() {
            let (handle, spec, shim) = self
                .capsules
                .read()
                .await
                .get(id)
                .map(|cap| (cap.handle.clone(), cap.spec.clone(), cap.shim.clone()))
                .ok_or_else(|| NodeError::NotFound(id.0.clone()))?;
            return self
                .branch_exec_target(&handle, &spec, &shim, ensure_if_missing)
                .await;
        }
        #[cfg(not(target_os = "linux"))]
        let _ = (id, ensure_if_missing);
        Ok(None)
    }

    #[cfg(target_os = "linux")]
    async fn adopt_resident(
        &self,
        handle: &CapsuleHandle,
        spec: &CapsuleSpec,
        shim: &CapsuleShim,
    ) -> Result<bool, NodeError> {
        let Some(client) = shim.detached_client() else {
            return Ok(false);
        };
        let Some(resident) = client.initial_status().resident.as_deref() else {
            return Ok(false);
        };
        if !resident.is_live()? {
            return Ok(false);
        }
        let id = &handle.capsule_id;
        if resident.generation_id != handle.branch.generation_id {
            return Err(NodeError::Shim(format!("resident generation mismatch for {id}")));
        }
        let (sockets, netns) = match (self.runtime.get(), resident.network.as_ref()) {
            (Some(rt), Some(net)) => {
                let sockets = Self::prepare_sockets_dir(rt, id)?;
                let netns = self.recover_resident_network(id, resident.pid1_host, net).await?;
                (Some(sockets), Some(netns))
            }
            (None, None) => (None, None),
            _ => return Err(NodeError::Shim(format!("resident network mismatch for {id}"))),
        };
        let adoption = async {
            self.substrate
                .adopt_capsule_container(
                    handle, spec, netns, sockets.as_deref(), resident.pid1_host, resident.pid_ns_inode,
                )
                .await?;
            if let Some((network, links)) = self.capture_resident_network(id).await? {
                if Some(&network) != resident.network.as_ref() {
                    return Err(NodeError::Shim(format!("resident network changed for {id}")));
                }
                client.hold_container(resident.clone(), None, Some(links)).await?;
            }
            Ok(())
        }.await;
        if adoption.is_err() {
            self.preserve_resident_network(id).await;
        }
        adoption?;
        Ok(true)
    }

    async fn branch_exec_target(
        &self,
        handle: &CapsuleHandle,
        spec: &CapsuleSpec,
        shim: &CapsuleShim,
        ensure_if_missing: bool,
    ) -> Result<Option<ContainerExecTarget>, NodeError> {
        #[cfg(target_os = "linux")]
        if let Some(cgroup) = self.substrate.capsule_cgroup(&handle.capsule_id) {
            let id = &handle.capsule_id;
            let mut info = self.substrate.capsule_container_info(id).await;
            if info.is_none() && ensure_if_missing {
                if self.runtime.get().is_some() {
                    self.bind_capsule_runtime(handle, spec).await?;
                } else {
                    self.substrate
                        .ensure_capsule_container(handle, spec, None, None, None)
                        .await?;
                }
                info = self.substrate.capsule_container_info(id).await;
            }
            let Some(info) = info else {
                return if ensure_if_missing {
                    Err(NodeError::Shim(format!(
                        "Linux-native Capsule container unavailable for {id}"
                    )))
                } else {
                    Ok(None)
                };
            };
            if let Some(client) = shim.detached_client()
                && let Some(fd) = self.substrate.clone_container_keepalive(id, info.pid_ns_inode).await?
            {
                let (network, links) = self.capture_resident_network(id).await?.unzip();
                let resident = crate::shim::ResidentContainer {
                    generation_id: handle.branch.generation_id.clone(),
                    pid1_host: info.pid1_host,
                    pid_ns_inode: info.pid_ns_inode,
                    network,
                };
                client.hold_container(resident, Some(fd), links).await?;
                self.substrate.confirm_container_handoff(id, info.pid_ns_inode).await?;
            }
            let init_binary = self
                .detached_shim_cfg
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .as_ref()
                .map(|cfg| cfg.shim_bin.clone())
                .or_else(|| self.worker_bin.clone())
                .or_else(|| self.substrate.init_binary())
                .map_or_else(std::env::current_exe, Ok)?;
            let managed = BTreeMap::from([
                ("HOME".into(), "/home/agent".into()),
                ("KARYON_CAPSULE_ID".into(), id.0.clone()),
                ("KARYON_NAMESPACE".into(), spec.namespace.0.clone()),
            ]);
            let base_env =
                karyon_schema::resolve_effective_env(&BTreeMap::new(), &spec.env, &managed)
                    .map_err(karyon_substrate::SubstrateError::from)?;
            return Ok(Some(ContainerExecTarget {
                init_binary,
                cgroup_slice: cgroup
                    .parent()
                    .and_then(|p| p.file_name())
                    .and_then(|s| s.to_str())
                    .unwrap_or(karyon_substrate::DEFAULT_CGROUP_SLICE)
                    .to_owned(),
                capsule_id: id.0.clone(),
                pid1_host: info.pid1_host,
                pid_ns_inode: info.pid_ns_inode,
                allow_guest_root: info.allow_guest_root,
                uid: info.uid,
                gid: info.gid,
                guest_cwd: spec.workspace.guest_path.clone(),
                base_env,
            }));
        }
        #[cfg(not(target_os = "linux"))]
        let _ = (handle, spec, shim, ensure_if_missing);
        Ok(None)
    }

    async fn do_read_file(
        &self,
        capsule_id: &CapsuleId,
        rel_path: &str,
    ) -> Result<Vec<u8>, NodeError> {
        let handle = {
            let caps = self.capsules.read().await;
            let cap = caps
                .get(capsule_id)
                .ok_or_else(|| NodeError::NotFound(capsule_id.0.clone()))?;
            if !cap.admission_open || cap.lifecycle == CapsuleLifecycle::Released {
                return Err(NodeError::AdmissionClosed(capsule_id.0.clone()));
            }
            cap.handle.clone()
        };
        Ok(self.substrate.read_file(&handle, rel_path).await?)
    }

    async fn do_write_file(
        &self,
        capsule_id: &CapsuleId,
        rel_path: &str,
        contents: &[u8],
    ) -> Result<(), NodeError> {
        let handle = {
            let mut caps = self.capsules.write().await;
            let cap = caps
                .get_mut(capsule_id)
                .ok_or_else(|| NodeError::NotFound(capsule_id.0.clone()))?;
            if !cap.admission_open || cap.lifecycle == CapsuleLifecycle::Released {
                return Err(NodeError::AdmissionClosed(capsule_id.0.clone()));
            }
            cap.in_flight_ops += 1;
            cap.handle.clone()
        };
        let res = self.substrate.write_file(&handle, rel_path, contents).await;
        if let Some(cap) = self.capsules.write().await.get_mut(capsule_id) {
            cap.in_flight_ops = cap.in_flight_ops.saturating_sub(1);
        }
        Ok(res?)
    }

    async fn do_release(&self, capsule_id: &CapsuleId) -> Result<Vec<String>, NodeError> {
        let lock=self.job_lock(format!("release:{}",capsule_id.0)).await;
        let _release=lock.lock().await;
        let _verifier=self.close_verifier(capsule_id).await?;
        let removed = self.capsules.write().await.remove(capsule_id);
        let (handle, pinned_layers) = match removed {
            Some(state) => {
                state.shim.shutdown();
                (state.handle, state.pinned_layer_digests)
            }
            None => {
                // Handle Faulted / staged capsules persisted in journal that never entered
                // `self.capsules` (e.g. post-COMMIT activation failure before shim start).
                let Some(jrec) = self.journal.get_capsule(capsule_id)? else {
                    return Ok(Vec::new());
                };
                if jrec.lifecycle == CapsuleLifecycle::Released {
                    return Ok(Vec::new());
                }
                (
                    CapsuleHandle {
                        capsule_id: capsule_id.clone(),
                        branch: jrec.branch,
                    },
                    Vec::new(),
                )
            }
        };
        // Immediately close governance origins
        self.broker.remove_capsule_origin(capsule_id).await;
        self.hub.release_capsule_hub(capsule_id).await;

        // Retire guest processes before the network slot can be recycled for another Capsule.
        self.substrate.stop_capsule_container(capsule_id).await?;
        self.release_endpoints(capsule_id).await;
        // Substrate release atomically marks capsule `Released`, removes active mounts, and
        // decrements generation refs to `LocallyUnpinned` in ONE SQLite WAL FULL transaction!
        let unpinned = self.substrate.release(&handle).await?;
        if let Some(pins) = self.deferred_pins.lock().unwrap_or_else(|e|e.into_inner()).remove(capsule_id) {
            self.image_store.release_layer_pin(&pins);
        }
        if let Some(rt) = self.runtime.get() {
            rt.forget_capsule(capsule_id);
            if let Some(path) = self.substrate.capsule_cgroup(capsule_id) { rt.fencer.untrack_cgroup(&path); }
        }
        self.activity.remove(capsule_id);
        if !pinned_layers.is_empty() {
            self.image_store.release_layer_pin(&pinned_layers);
        }
        Ok(unpinned)
    }

    async fn do_read_events(
        &self,
        capsule_id: &CapsuleId,
        after_seq: u64,
    ) -> Result<Vec<KaryonEvent>, NodeError> {
        let shim = {
            let caps = self.capsules.read().await;
            let cap = caps
                .get(capsule_id)
                .ok_or_else(|| NodeError::NotFound(capsule_id.0.clone()))?;
            cap.shim.clone()
        };
        shim.read_events_since_async(after_seq).await
    }

    async fn do_exec_command(
        &self,
        capsule_id: &CapsuleId,
        command: &[String],
    ) -> Result<(i32, String, String), NodeError> {
        if command.is_empty() {
            return Err(NodeError::Shim("exec command cannot be empty".into()));
        }
        let (handle, spec) = {
            let mut caps = self.capsules.write().await;
            let cap = caps
                .get_mut(capsule_id)
                .ok_or_else(|| NodeError::NotFound(capsule_id.0.clone()))?;
            if !cap.admission_open || cap.lifecycle == CapsuleLifecycle::Released {
                return Err(NodeError::AdmissionClosed(capsule_id.0.clone()));
            }
            cap.in_flight_ops += 1;
            self.activity.begin_op(capsule_id, now_ms());
            (cap.handle.clone(), cap.spec.clone())
        };

        let req = karyon_substrate::IsolatedExecRequest {
            program: command[0].clone(),
            args: command[1..].to_vec(),
            cwd: None,
            env: Default::default(),
            image_env: Default::default(),
            timeout_ms: Some(30_000),
            max_output_bytes: None,
        };
        let out_res = self.exec_runtime(&handle, &spec, &req).await;

        if let Some(cap) = self.capsules.write().await.get_mut(capsule_id) {
            cap.in_flight_ops = cap.in_flight_ops.saturating_sub(1);
        }
        self.activity.end_op(capsule_id, false, now_ms());

        let out = out_res?;
        Ok((out.exit_code, out.stdout, out.stderr))
    }

    async fn do_export_archive_legacy_bounded(
        &self,
        capsule_id: &CapsuleId,
        request_id: &str,
    ) -> Result<NodeToControlFrame, NodeError> {
        let ws_dir = {
            let caps = self.capsules.read().await;
            let cap = caps
                .get(capsule_id)
                .ok_or_else(|| NodeError::NotFound(capsule_id.0.clone()))?;
            if cap.lifecycle == CapsuleLifecycle::Released {
                return Err(NodeError::AdmissionClosed(capsule_id.0.clone()));
            }
            cap.handle.branch.workspace_dir.clone()
        };

        let request_id = request_id.to_owned();
        tokio::task::spawn_blocking(move || {
            let limit = karyon_schema::MAX_CONTROL_FRAME_BYTES;
            let cancel = AtomicBool::new(false);
            let mut bytes = Vec::with_capacity(limit);
            stream_workspace_dir_no_follow_bounded(&ws_dir, &mut bytes, limit, &cancel)?;
            let frame = NodeToControlFrame::ArchiveResult {
                request_id,
                ok: true,
                tar_gz: bytes,
                error: None,
            };
            // MessagePack encodes this legacy Vec<u8> as an array of integers.
            // Count the complete envelope before the tunnel allocates its wire buffer.
            let mut counter = BoundedCountingWriter {
                inner: io::sink(),
                written: 0,
                max_bytes: limit as u64,
                cancel: &cancel,
            };
            rmp_serde::encode::write_named(&mut counter, &karyon_schema::WireEnvelope::v1(&frame))
                .map_err(|err| NodeError::Transport(format!("legacy archive frame: {err}")))?;
            Ok(frame)
        })
        .await
        .map_err(|e| NodeError::Shim(format!("archive join error: {e}")))?
    }

    async fn do_verify_governance(
        &self,
        request_id: String,
        capsule_id: &CapsuleId,
        presented_token: &str,
        required_grant_capability: Option<&str>,
    ) -> NodeToControlFrame {
        let (broker_status, budget_pool_id, detail) = {
            #[cfg(unix)]
            {
                match self
                    .broker
                    .probe_uds_origin(capsule_id, presented_token)
                    .await
                {
                    Ok(r) => (
                        r.status,
                        r.budget_pool_id.map(BudgetPoolId::new),
                        r.detail,
                    ),
                    Err(e) => (503, None, e.to_string()),
                }
            }
            #[cfg(not(unix))]
            {
                match self
                    .broker
                    .authenticate_on_origin(capsule_id, presented_token, now_ms())
                    .await
                {
                    Ok(ok) => (200, Some(ok.budget_pool_id), "ok".to_owned()),
                    Err(karyon_broker::BrokerError::OriginMismatch { .. })
                    | Err(karyon_broker::BrokerError::StaleEpoch { .. }) => {
                        (403, None, "origin mismatch".to_owned())
                    }
                    Err(e) => (401, None, e.to_string()),
                }
            }
        };

        let hub_grant_allowed = if let Some(cap_id) = required_grant_capability {
            #[cfg(unix)]
            {
                self.hub
                    .probe_uds_grant(capsule_id, cap_id)
                    .await
                    .is_ok_and(|r| r.allowed)
            }
            #[cfg(not(unix))]
            {
                self.hub
                    .check_capability_on_origin(capsule_id, cap_id, now_ms())
                    .await
                    .unwrap_or(false)
            }
        } else {
            false
        };

        NodeToControlFrame::GovernanceCheckResult {
            request_id,
            broker_status,
            hub_grant_allowed,
            budget_pool_id,
            detail,
        }
    }
}

/// Exports `ws_dir` as a gzipped tar archive without ever following symlinks or escaping the
/// workspace root even under concurrent guest renames (K02).
pub fn pack_workspace_dir_no_follow(ws_dir: &std::path::Path) -> Result<Vec<u8>, NodeError> {
    let mut bytes = Vec::new();
    stream_workspace_dir_no_follow(ws_dir, &mut bytes, &AtomicBool::new(false))?;
    Ok(bytes)
}

/// Writes the compressed archive to `writer` and returns its size in bytes.
pub fn stream_workspace_dir_no_follow<W: Write>(
    ws_dir: &std::path::Path,
    writer: W,
    cancel: &AtomicBool,
) -> Result<u64, NodeError> {
    stream_workspace_dir_no_follow_bounded(
        ws_dir,
        writer,
        karyon_control::MAX_SNAPSHOT_UPLOAD_BYTES,
        cancel,
    )
}

fn check_archive_cancelled(cancel: &AtomicBool) -> io::Result<()> {
    if cancel.load(Ordering::Relaxed) {
        return Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "archive export cancelled",
        ));
    }
    Ok(())
}

struct BoundedCountingWriter<'a, W> {
    inner: W,
    written: u64,
    max_bytes: u64,
    cancel: &'a AtomicBool,
}

impl<W: Write> Write for BoundedCountingWriter<'_, W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        check_archive_cancelled(self.cancel)?;
        if bytes.len() as u64 > self.max_bytes - self.written {
            return Err(io::Error::other(
                "compressed workspace exceeds archive limit",
            ));
        }
        let count = self.inner.write(bytes)?;
        self.written += count as u64;
        Ok(count)
    }

    fn flush(&mut self) -> io::Result<()> {
        check_archive_cancelled(self.cancel)?;
        self.inner.flush()
    }
}

struct CancellableRead<'a, R> {
    inner: R,
    cancel: &'a AtomicBool,
}

impl<R: Read> Read for CancellableRead<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        check_archive_cancelled(self.cancel)?;
        self.inner.read(buf)
    }
}

fn stream_workspace_dir_no_follow_bounded<W: Write>(
    ws_dir: &std::path::Path,
    writer: W,
    max_bytes: usize,
    cancel: &AtomicBool,
) -> Result<u64, NodeError> {
    let bounded = BoundedCountingWriter {
        inner: writer,
        written: 0,
        max_bytes: max_bytes as u64,
        cancel,
    };
    let enc = flate2::write::GzEncoder::new(bounded, flate2::Compression::fast());
    let mut tar = tar::Builder::new(std::io::BufWriter::with_capacity(ARCHIVE_CHUNK_BYTES, enc));
    tar.follow_symlinks(false);

    #[cfg(unix)]
    {
        use std::ffi::{CStr, CString, OsStr};
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        use std::os::unix::ffi::OsStrExt;

        #[allow(
            clippy::unnecessary_cast,
            reason = "mode_t has different widths across Unix targets"
        )]
        fn append_dir_fd<W: std::io::Write>(
            tar: &mut tar::Builder<W>,
            dir_fd: &OwnedFd,
            rel_prefix: &std::path::Path,
            expected_dir: Option<&libc::stat>,
            cancel: &AtomicBool,
        ) -> Result<(), NodeError> {
            // SAFETY: zero is valid for the stat output buffer passed to fstat below.
            let mut before_dir: libc::stat = unsafe { std::mem::zeroed() };
            // SAFETY: the owned descriptor remains live throughout the directory walk.
            if unsafe { libc::fstat(dir_fd.as_raw_fd(), &mut before_dir) } != 0 {
                return Err(NodeError::Io(std::io::Error::last_os_error()));
            }
            if let Some(expected) = expected_dir
                && (before_dir.st_dev != expected.st_dev || before_dir.st_ino != expected.st_ino)
            {
                return Err(NodeError::Shim(
                    "workspace directory changed during export".into(),
                ));
            }
            // SAFETY: `dup` creates an independent descriptor for `fdopendir`, which takes ownership.
            let dup_fd = unsafe { libc::dup(dir_fd.as_raw_fd()) };
            if dup_fd < 0 {
                return Err(NodeError::Io(std::io::Error::last_os_error()));
            }
            // SAFETY: Valid duplicated directory FD.
            let dir_ptr = unsafe { libc::fdopendir(dup_fd) };
            if dir_ptr.is_null() {
                let err = std::io::Error::last_os_error();
                // SAFETY: failed fdopendir leaves ownership of dup_fd with the caller.
                unsafe {
                    libc::close(dup_fd);
                }
                return Err(NodeError::Io(err));
            }
            struct DirGuard(*mut libc::DIR);
            impl Drop for DirGuard {
                fn drop(&mut self) {
                    // SAFETY: Owned DIR* from fdopendir.
                    unsafe {
                        libc::closedir(self.0);
                    }
                }
            }
            let guard = DirGuard(dir_ptr);
            let mut names: Vec<Vec<u8>> = Vec::new();
            loop {
                check_archive_cancelled(cancel)?;
                #[cfg(target_os = "linux")]
                // SAFETY: errno is thread-local and readdir distinguishes EOF via errno.
                unsafe {
                    *libc::__errno_location() = 0;
                }
                // SAFETY: Valid DIR* owned by `guard`.
                let ent = unsafe { libc::readdir(guard.0) };
                if ent.is_null() {
                    #[cfg(target_os = "linux")]
                    {
                        let error = std::io::Error::last_os_error();
                        if error.raw_os_error() != Some(0) {
                            return Err(error.into());
                        }
                    }
                    break;
                }
                // SAFETY: `d_name` is NUL-terminated inside `dirent`.
                let cname = unsafe { CStr::from_ptr((*ent).d_name.as_ptr()) };
                let bytes = cname.to_bytes();
                if bytes == b"." || bytes == b".." {
                    continue;
                }
                names.push(bytes.to_vec());
            }
            drop(guard);
            names.sort();

            for name_bytes in names {
                check_archive_cancelled(cancel)?;
                let cname = CString::new(name_bytes.clone())
                    .map_err(|_| NodeError::Shim("invalid workspace entry name".into()))?;
                // SAFETY: libc::stat accepts a zero-initialized output buffer.
                let mut st: libc::stat = unsafe { std::mem::zeroed() };
                // SAFETY: Valid dirfd, single NUL-terminated entry name, AT_SYMLINK_NOFOLLOW.
                if unsafe {
                    libc::fstatat(
                        dir_fd.as_raw_fd(),
                        cname.as_ptr(),
                        &mut st,
                        libc::AT_SYMLINK_NOFOLLOW,
                    )
                } != 0
                {
                    return Err(NodeError::Io(std::io::Error::last_os_error()));
                }
                let entry_os = OsStr::from_bytes(&name_bytes);
                let rel_path = if rel_prefix.as_os_str().is_empty() {
                    PathBuf::from(entry_os)
                } else {
                    rel_prefix.join(entry_os)
                };
                let ftype = st.st_mode & libc::S_IFMT;
                if ftype == libc::S_IFDIR {
                    // SAFETY: Open child directory with O_DIRECTORY | O_NOFOLLOW to prevent symlink escape.
                    let child_raw = unsafe {
                        libc::openat(
                            dir_fd.as_raw_fd(),
                            cname.as_ptr(),
                            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                        )
                    };
                    if child_raw < 0 {
                        return Err(NodeError::Io(std::io::Error::last_os_error()));
                    }
                    // SAFETY: openat returned this new directory descriptor.
                    let child_fd = unsafe { OwnedFd::from_raw_fd(child_raw) };
                    let mut hdr = tar::Header::new_gnu();
                    hdr.set_entry_type(tar::EntryType::Directory);
                    hdr.set_size(0);
                    hdr.set_mode((st.st_mode & 0o7777) as u32);
                    hdr.set_mtime(st.st_mtime.max(0) as u64);
                    hdr.set_cksum();
                    tar.append_data(&mut hdr, &rel_path, std::io::empty())?;
                    append_dir_fd(tar, &child_fd, &rel_path, Some(&st), cancel)?;
                } else if ftype == libc::S_IFREG {
                    // SAFETY: Open regular file with O_NOFOLLOW; verify fstat on opened FD.
                    let file_raw = unsafe {
                        libc::openat(
                            dir_fd.as_raw_fd(),
                            cname.as_ptr(),
                            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
                        )
                    };
                    if file_raw < 0 {
                        return Err(NodeError::Io(std::io::Error::last_os_error()));
                    }
                    // SAFETY: openat returned this new file descriptor.
                    let file_fd = unsafe { OwnedFd::from_raw_fd(file_raw) };
                    // SAFETY: libc::stat accepts a zero-initialized output buffer.
                    let mut fst: libc::stat = unsafe { std::mem::zeroed() };
                    // SAFETY: file_fd remains live and fst is writable for the call.
                    if unsafe { libc::fstat(file_fd.as_raw_fd(), &mut fst) } != 0
                        || (fst.st_mode & libc::S_IFMT) != libc::S_IFREG
                        || fst.st_dev != st.st_dev
                        || fst.st_ino != st.st_ino
                    {
                        return Err(NodeError::Shim(
                            "workspace entry changed during export".into(),
                        ));
                    }
                    let mut f = std::fs::File::from(file_fd);
                    let expected = fst.st_size.max(0) as u64;
                    let mut reader = CancellableRead {
                        inner: (&mut f).take(expected),
                        cancel,
                    };
                    let mut hdr = tar::Header::new_gnu();
                    hdr.set_entry_type(tar::EntryType::Regular);
                    hdr.set_size(expected);
                    hdr.set_mode((fst.st_mode & 0o7777) as u32);
                    hdr.set_mtime(fst.st_mtime.max(0) as u64);
                    hdr.set_cksum();
                    tar.append_data(&mut hdr, &rel_path, &mut reader)?;
                    if reader.inner.limit() != 0 {
                        return Err(NodeError::Shim("short read during workspace export".into()));
                    }
                    // SAFETY: libc::stat accepts a zero-initialized output buffer.
                    let mut after: libc::stat = unsafe { std::mem::zeroed() };
                    // SAFETY: f still owns the descriptor used for the complete archive entry.
                    if unsafe { libc::fstat(f.as_raw_fd(), &mut after) } != 0 {
                        return Err(NodeError::Io(std::io::Error::last_os_error()));
                    }
                    if after.st_size != fst.st_size
                        || after.st_mtime != fst.st_mtime
                        || after.st_ctime != fst.st_ctime
                    {
                        return Err(NodeError::Shim(
                            "workspace file changed during export".into(),
                        ));
                    }
                    #[cfg(target_os = "linux")]
                    if after.st_mtime_nsec != fst.st_mtime_nsec
                        || after.st_ctime_nsec != fst.st_ctime_nsec
                    {
                        return Err(NodeError::Shim(
                            "workspace file changed during export".into(),
                        ));
                    }
                } else if ftype == libc::S_IFLNK {
                    // Record the raw symlink target WITHOUT ever opening or following it!
                    let mut buf = vec![0u8; 4096];
                    // SAFETY: Valid dirfd, entry name, and output buffer.
                    let n = unsafe {
                        libc::readlinkat(
                            dir_fd.as_raw_fd(),
                            cname.as_ptr(),
                            buf.as_mut_ptr().cast::<libc::c_char>(),
                            buf.len(),
                        )
                    };
                    if n <= 0 || n as usize == buf.len() {
                        return Err(NodeError::Shim(
                            "could not read complete workspace symlink".into(),
                        ));
                    }
                    buf.truncate(n as usize);
                    let target = std::path::Path::new(OsStr::from_bytes(&buf));
                    let mut hdr = tar::Header::new_gnu();
                    hdr.set_entry_type(tar::EntryType::Symlink);
                    hdr.set_size(0);
                    hdr.set_mode(0o777);
                    hdr.set_mtime(st.st_mtime.max(0) as u64);
                    tar.append_link(&mut hdr, &rel_path, target)?;
                } else {
                    return Err(NodeError::Shim(
                        "unsupported special file in workspace archive".into(),
                    ));
                }
            }
            // SAFETY: libc::stat accepts a zero-initialized output buffer.
            let mut after_dir: libc::stat = unsafe { std::mem::zeroed() };
            // SAFETY: dir_fd still owns the directory and after_dir is writable.
            if unsafe { libc::fstat(dir_fd.as_raw_fd(), &mut after_dir) } != 0 {
                return Err(NodeError::Io(std::io::Error::last_os_error()));
            }
            if before_dir.st_size != after_dir.st_size
                || before_dir.st_mtime != after_dir.st_mtime
                || before_dir.st_ctime != after_dir.st_ctime
            {
                return Err(NodeError::Shim(
                    "workspace directory changed during export".into(),
                ));
            }
            #[cfg(target_os = "linux")]
            if before_dir.st_mtime_nsec != after_dir.st_mtime_nsec
                || before_dir.st_ctime_nsec != after_dir.st_ctime_nsec
            {
                return Err(NodeError::Shim(
                    "workspace directory changed during export".into(),
                ));
            }
            Ok(())
        }

        {
            let root_c = CString::new(ws_dir.as_os_str().as_bytes())
                .map_err(|_| NodeError::Shim("invalid workspace path".into()))?;
            // SAFETY: Open workspace root as a directory descriptor with O_NOFOLLOW.
            let root_raw = unsafe {
                libc::open(
                    root_c.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if root_raw < 0 {
                return Err(NodeError::Io(std::io::Error::last_os_error()));
            }
            // SAFETY: open returned this new workspace root descriptor.
            let root_fd = unsafe { OwnedFd::from_raw_fd(root_raw) };
            append_dir_fd(&mut tar, &root_fd, std::path::Path::new(""), None, cancel)?;
        }
    }

    #[cfg(not(unix))]
    {
        fn append_dir_non_unix<W: std::io::Write>(
            tar: &mut tar::Builder<W>,
            root: &std::path::Path,
            dir: &std::path::Path,
            cancel: &AtomicBool,
        ) -> Result<(), NodeError> {
            for ent in std::fs::read_dir(dir)? {
                check_archive_cancelled(cancel)?;
                let path = ent?.path();
                let meta = std::fs::symlink_metadata(&path)?;
                let rel = path
                    .strip_prefix(root)
                    .map_err(|e| NodeError::Shim(e.to_string()))?;
                if meta.file_type().is_symlink() {
                    let target = std::fs::read_link(&path)?;
                    let mut hdr = tar::Header::new_gnu();
                    hdr.set_entry_type(tar::EntryType::Symlink);
                    hdr.set_size(0);
                    tar.append_link(&mut hdr, rel, target)?;
                } else if meta.is_dir() {
                    tar.append_dir(rel, &path)?;
                    append_dir_non_unix(tar, root, &path, cancel)?;
                } else if meta.is_file() {
                    let file = std::fs::File::open(&path)?;
                    let mut reader = CancellableRead {
                        inner: file.take(meta.len()),
                        cancel,
                    };
                    let mut hdr = tar::Header::new_gnu();
                    hdr.set_metadata(&meta);
                    tar.append_data(&mut hdr, rel, &mut reader)?;
                    if reader.inner.limit() != 0 {
                        return Err(NodeError::Shim("short read during workspace export".into()));
                    }
                } else {
                    return Err(NodeError::Shim(
                        "unsupported special file in workspace archive".into(),
                    ));
                }
            }
            Ok(())
        }
        append_dir_non_unix(&mut tar, ws_dir, ws_dir, cancel)?;
    }

    let enc = tar
        .into_inner()?
        .into_inner()
        .map_err(|e| NodeError::Io(e.into_error()))?;
    let mut bounded = enc.finish()?;
    bounded.flush()?;
    Ok(bounded.written)
}

struct ChannelChunkWriter {
    tx: tokio::sync::mpsc::Sender<Vec<u8>>,
    recycle_rx: tokio::sync::mpsc::Receiver<Vec<u8>>,
    pending: Vec<u8>,
    hasher: Sha256,
    total_bytes: u64,
}

// Named MessagePack V1 envelope through the Chunk variant's "data" key.
const CANONICAL_CHUNK_PREFIX: &[u8] =
    b"\x82\xb0protocol_version\x01\xa7payload\x82\xa4kind\xa5chunk\xa4data";

#[cfg(test)]
fn encode_chunk_frame(chunk: &[u8]) -> io::Result<Vec<u8>> {
    let mut frame = Vec::new();
    encode_chunk_frame_into(chunk, &mut frame)?;
    Ok(frame)
}

fn encode_chunk_frame_into(chunk: &[u8], frame: &mut Vec<u8>) -> io::Result<()> {
    use karyon_schema::MAX_DATA_FRAME_BYTES;

    let count = u32::try_from(chunk.len())
        .map_err(|_| io::Error::other("wire frame exceeds u32 length"))?;
    let [a, b, c, d] = count.to_be_bytes();
    let array_header: &[u8] = match count {
        0..=15 => &[0x90 | d],
        16..=0xffff => &[0xdc, c, d],
        _ => &[0xdd, a, b, c, d],
    };
    let high_bytes: usize = chunk.iter().map(|&b| usize::from(b >= 0x80)).sum();
    let payload_len = (chunk.len() + high_bytes)
        .saturating_add(CANONICAL_CHUNK_PREFIX.len() + array_header.len());
    if payload_len > MAX_DATA_FRAME_BYTES {
        return Err(io::Error::other(format!(
            "wire frame {payload_len} bytes exceeds limit {MAX_DATA_FRAME_BYTES} bytes"
        )));
    }
    let frame_len = u32::try_from(payload_len)
        .map_err(|_| io::Error::other("wire frame exceeds u32 length"))?;
    frame.clear();
    frame.resize(4 + payload_len, 0);
    let envelope_end = 4 + CANONICAL_CHUNK_PREFIX.len();
    let prefix_end = envelope_end + array_header.len();
    frame[..4].copy_from_slice(&frame_len.to_be_bytes());
    frame[4..envelope_end].copy_from_slice(CANONICAL_CHUNK_PREFIX);
    frame[envelope_end..prefix_end].copy_from_slice(array_header);

    let dst = &mut frame[prefix_end..];
    let mut pos = 0usize;
    for &byte in chunk {
        // Each input has one output slot, plus a marker slot reserved for every high byte.
        let high = usize::from(byte >= 0x80);
        dst[pos] = 0xcc;
        dst[pos + high] = byte;
        pos += 1 + high;
    }
    debug_assert_eq!(pos, dst.len());
    Ok(())
}

impl Write for ChannelChunkWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let count = bytes.len().min(ARCHIVE_CHUNK_BYTES - self.pending.len());
        self.pending.extend_from_slice(&bytes[..count]);
        if self.pending.len() == ARCHIVE_CHUNK_BYTES {
            self.flush()?;
        }
        Ok(count)
    }

    fn flush(&mut self) -> io::Result<()> {
        if !self.pending.is_empty() {
            let mut frame = self.recycle_rx.try_recv().unwrap_or_default();
            encode_chunk_frame_into(&self.pending, &mut frame)?;
            self.tx.blocking_send(frame).map_err(|_| {
                io::Error::new(io::ErrorKind::BrokenPipe, "archive export stream closed")
            })?;
            self.hasher.update(&self.pending);
            self.total_bytes = self.total_bytes.saturating_add(self.pending.len() as u64);
            self.pending.clear();
        }
        Ok(())
    }
}

struct CancelArchiveOnDrop(Arc<AtomicBool>);

impl Drop for CancelArchiveOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

async fn send_workspace_archive<S>(stream: S, workspace: PathBuf)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use karyon_control::{read_framed_envelope_bounded, write_framed_envelope_bounded};
    use karyon_schema::{DataPlaneMessage, MAX_DATA_FRAME_BYTES};
    use tokio::io::AsyncWriteExt;

    let cancel = CancelArchiveOnDrop(Arc::new(AtomicBool::new(false)));
    let cancel_pack = Arc::clone(&cancel.0);
    let (tx, mut rx) = tokio::sync::mpsc::channel(ARCHIVE_STREAM_CHANNEL_CAPACITY);
    let (recycle_tx, recycle_rx) =
        tokio::sync::mpsc::channel::<Vec<u8>>(ARCHIVE_STREAM_CHANNEL_CAPACITY);
    let pack_handle = tokio::task::spawn_blocking(move || -> Result<_, NodeError> {
        let mut writer = ChannelChunkWriter {
            tx,
            recycle_rx,
            pending: Vec::with_capacity(ARCHIVE_CHUNK_BYTES),
            hasher: Sha256::new(),
            total_bytes: 0,
        };
        stream_workspace_dir_no_follow(&workspace, &mut writer, &cancel_pack)?;
        Ok((hex::encode(writer.hasher.finalize()), writer.total_bytes))
    });

    let (mut rd, mut wr) = tokio::io::split(stream);
    // Keep one framed read alive even while a chunk write waits on the Yamux window.
    let peer_closed = async {
        while let Ok(Some(frame)) =
            read_framed_envelope_bounded::<_, DataPlaneMessage>(&mut rd, MAX_DATA_FRAME_BYTES).await
        {
            if matches!(
                frame,
                DataPlaneMessage::Error { .. } | DataPlaneMessage::Eof { .. }
            ) {
                break;
            }
        }
    };
    tokio::pin!(peer_closed);
    let drained = tokio::select! {
        biased;
        () = &mut peer_closed => false,
        sent = async {
            while let Some(frame) = rx.recv().await {
                wr.write_all(&frame).await?;
                if frame.capacity() <= 256 * 1024 {
                    let _ = recycle_tx.try_send(frame);
                }
            }
            Ok::<(), io::Error>(())
        } => sent.is_ok(),
    };
    drop(cancel);
    drop(rx); // Wake a packer blocked in blocking_send before waiting for it.
    let result = pack_handle.await;
    if !drained {
        return;
    }
    let terminal = match result {
        Ok(Ok((sha256, total_bytes))) => DataPlaneMessage::Eof {
            sha256: Some(sha256),
            total_bytes,
        },
        Ok(Err(err)) => DataPlaneMessage::Error {
            message: err.to_string(),
        },
        Err(err) => DataPlaneMessage::Error {
            message: format!("archive task failed: {err}"),
        },
    };
    tokio::select! {
        () = peer_closed => {}
        () = async {
            let _ = write_framed_envelope_bounded(&mut wr, &terminal, MAX_DATA_FRAME_BYTES).await;
            let _ = wr.shutdown().await;
        } => {}
    }
}

impl KaryonNode {
    /// Serves archive, PTY and port-forward requests on independent Data-Plane Yamux streams.
    pub fn spawn_data_plane_loop(
        self: &Arc<Self>,
        mut inbound: tokio::sync::mpsc::UnboundedReceiver<tokio_yamux::StreamHandle>,
    ) -> tokio::task::JoinHandle<()> {
        let node = Arc::clone(self);
        tokio::spawn(async move {
            while let Some(stream) = inbound.recv().await {
                let n = Arc::clone(&node);
                tokio::spawn(async move {
                    n.handle_data_plane_stream(stream).await;
                });
            }
        })
    }

    /// Returns a `LocalDataStreamOpener` for single-host in-process `karyon up` so PTY and TCP
    /// `port-forward` work identically without a loopback Yamux hop.
    pub fn local_data_plane_opener(self: &Arc<Self>) -> karyon_control::LocalDataStreamOpener {
        let node = Arc::downgrade(self);
        Arc::new(move || {
            let (client_end, server_end) = tokio::io::duplex(64 * 1024);
            if node.strong_count() > 0 {
                let node = node.clone();
                tokio::spawn(Self::serve_data_plane_stream(server_end, move || node.upgrade()));
            }
            Box::new(client_end)
        })
    }

    /// Serves one bidirectional Data-Plane stream framed with `DataPlaneMessage` envelopes.
    pub async fn handle_data_plane_stream<S>(self: Arc<Self>, stream: S)
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        Self::serve_data_plane_stream(stream, move || Some(self)).await;
    }

    async fn serve_data_plane_stream<S>(mut stream: S, get_node: impl FnOnce() -> Option<Arc<Self>>)
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        use karyon_control::{read_framed_envelope_bounded, write_framed_envelope_bounded};
        use karyon_schema::{DataPlaneMessage, DataStreamKind, MAX_DATA_FRAME_BYTES};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let Ok(Some(DataPlaneMessage::StreamHeader {
            stream_kind,
            capsule_id: Some(cid),
            target_port,
            pty_command,
            pty_cols,
            pty_rows,
            ..
        })) = read_framed_envelope_bounded::<_, DataPlaneMessage>(
            &mut stream,
            MAX_DATA_FRAME_BYTES,
        )
        .await
        else {
            return;
        };

        // A local client may remain idle before sending its first frame.
        let Some(node) = get_node() else {
            return;
        };
        if node.shutting_down.load(Ordering::SeqCst) {
            return;
        }
        if let Err(e) = node.check_runtime_admission(&cid) {
            drop(node);
            let _ = write_framed_envelope_bounded(
                &mut stream,
                &DataPlaneMessage::Error {
                    message: e.to_string(),
                },
                MAX_DATA_FRAME_BYTES,
            )
            .await;
            let _ = stream.shutdown().await;
            return;
        }

        let caps = node.capsules.read().await;
        let Some(cap) = caps.get(&cid) else {
            drop(caps);
            drop(node);
            let _ = write_framed_envelope_bounded(
                &mut stream,
                &DataPlaneMessage::Error {
                    message: format!("capsule '{}' not found on node", cid.0),
                },
                MAX_DATA_FRAME_BYTES,
            )
            .await;
            let _ = stream.shutdown().await;
            return;
        };

        let metrics = Arc::clone(&node.metrics);
        match stream_kind {
            DataStreamKind::Pty => {
                let shim = Arc::clone(&cap.shim);
                drop(caps);
                // Each shim owns one PTY master. Keep its I/O and final ClosePty
                // paired with the same stream even when two clients connect together.
                let slot = node.job_lock(format!("pty:{}", cid.0)).await;
                let mut replaced = shim.replace_pty_stream();
                let _stream_owner = slot.lock_owned().await;
                if replaced.try_recv().is_ok() {
                    return;
                }
                let admitted = {
                    let mut caps = node.capsules.write().await;
                    if let Some(cap) = caps.get_mut(&cid)
                        && Arc::ptr_eq(&cap.shim, &shim)
                        && cap.admission_open
                    {
                        cap.in_flight_ops += 1;
                        node.activity.begin_op(&cid, now_ms());
                        true
                    } else {
                        false
                    }
                };
                if !admitted {
                    let _ = write_framed_envelope_bounded(
                        &mut stream,
                        &DataPlaneMessage::Error {
                            message: NodeError::AdmissionClosed(cid.0.clone()).to_string(),
                        },
                        MAX_DATA_FRAME_BYTES,
                    )
                    .await;
                    return;
                }
                let owner = Arc::downgrade(&node);
                let container = node.container_exec_target(&cid, true).await;
                drop(node);
                metrics.active_pty_streams.fetch_add(1, Ordering::Relaxed);
                let (program, args) = if let Some((first, rest)) = pty_command.split_first() {
                    (first.clone(), rest.to_vec())
                } else {
                    ("/bin/sh".to_owned(), Vec::new())
                };
                let cols = pty_cols.unwrap_or(80).max(1);
                let rows = pty_rows.unwrap_or(24).max(1);
                let opened = async {
                    shim.open_pty_with_target(
                        program,
                        args,
                        cols,
                        rows,
                        BTreeMap::new(),
                        container?,
                    )
                    .await
                }
                .await;
                if let Err(e) = opened {
                    let _ = write_framed_envelope_bounded(
                        &mut stream,
                        &DataPlaneMessage::Error {
                            message: e.to_string(),
                        },
                        MAX_DATA_FRAME_BYTES,
                    )
                    .await;
                } else {
                    let (mut rd, mut wr) = tokio::io::split(stream);
                    let shim_in = shim.clone();
                    let mut in_task = tokio::spawn(async move {
                        while let Ok(Some(msg)) =
                            read_framed_envelope_bounded::<_, DataPlaneMessage>(
                                &mut rd,
                                MAX_DATA_FRAME_BYTES,
                            )
                            .await
                        {
                            match msg {
                                DataPlaneMessage::Chunk { data } => {
                                    if shim_in.pty_write(data).await.is_err() {
                                        break;
                                    }
                                }
                                DataPlaneMessage::PtyResize { cols, rows } => {
                                    let _ = shim_in.pty_resize(cols, rows).await;
                                }
                                DataPlaneMessage::Eof { .. } | DataPlaneMessage::Error { .. } => {
                                    break;
                                }
                                DataPlaneMessage::StreamHeader { .. } => {}
                            }
                        }
                    });

                    let shim_out = shim.clone();
                    let mut out_task = tokio::spawn(async move {
                        let mut total = 0u64;
                        while let Ok((data, eof)) = shim_out.pty_read(8192, 15).await {
                            if !data.is_empty() {
                                total = total.saturating_add(data.len() as u64);
                                if write_framed_envelope_bounded(
                                    &mut wr,
                                    &DataPlaneMessage::Chunk { data },
                                    MAX_DATA_FRAME_BYTES,
                                )
                                .await
                                .is_err()
                                {
                                    break;
                                }
                            }
                            if eof {
                                let _ = write_framed_envelope_bounded(
                                    &mut wr,
                                    &DataPlaneMessage::Eof {
                                        sha256: None,
                                        total_bytes: total,
                                    },
                                    MAX_DATA_FRAME_BYTES,
                                )
                                .await;
                                break;
                            }
                            tokio::time::sleep(Duration::from_millis(5)).await;
                        }
                    });

                    tokio::select! {
                        _ = &mut in_task => {
                            out_task.abort();
                            let _ = out_task.await;
                        }
                        _ = &mut out_task => {
                            in_task.abort();
                            let _ = in_task.await;
                        }
                        _ = replaced => {
                            in_task.abort();
                            out_task.abort();
                            let _ = tokio::join!(in_task, out_task);
                        }
                    }
                    let _ = shim.close_pty_async().await;
                }
                if let Some(node) = owner.upgrade() {
                    let mut caps = node.capsules.write().await;
                    if let Some(cap) = caps.get_mut(&cid)
                        && Arc::ptr_eq(&cap.shim, &shim)
                    {
                        cap.in_flight_ops = cap.in_flight_ops.saturating_sub(1);
                        node.activity.end_op(&cid, false, now_ms());
                    }
                }
                metrics.active_pty_streams.fetch_sub(1, Ordering::Relaxed);
            }
            DataStreamKind::PortForward => {
                drop(caps);
                let port = target_port.unwrap_or(8080);
                let tcp = match node.dial_capsule_port(&cid, port).await {
                    Ok(s) => s,
                    Err(e) => {
                        let _ = write_framed_envelope_bounded(
                            &mut stream,
                            &DataPlaneMessage::Error {
                                message: e.to_string(),
                            },
                            MAX_DATA_FRAME_BYTES,
                        )
                        .await;
                        return;
                    }
                };
                drop(node);
                metrics
                    .active_port_forward_streams
                    .fetch_add(1, Ordering::Relaxed);
                let (mut tcp_rd, mut tcp_wr) = tcp.into_split();
                let (mut st_rd, mut st_wr) = tokio::io::split(stream);

                let to_tcp = async {
                    while let Ok(Some(msg)) = read_framed_envelope_bounded::<_, DataPlaneMessage>(
                        &mut st_rd,
                        MAX_DATA_FRAME_BYTES,
                    )
                    .await
                    {
                        match msg {
                            DataPlaneMessage::Chunk { data }
                                if tcp_wr.write_all(&data).await.is_err() =>
                            {
                                break;
                            }
                            DataPlaneMessage::Eof { .. } | DataPlaneMessage::Error { .. } => {
                                let _ = tcp_wr.shutdown().await;
                                break;
                            }
                            _ => {}
                        }
                    }
                };

                let from_tcp = async {
                    let mut buf = vec![0u8; 16 * 1024];
                    let mut total = 0u64;
                    loop {
                        match tcp_rd.read(&mut buf).await {
                            Ok(0) => {
                                let _ = write_framed_envelope_bounded(
                                    &mut st_wr,
                                    &DataPlaneMessage::Eof {
                                        sha256: None,
                                        total_bytes: total,
                                    },
                                    MAX_DATA_FRAME_BYTES,
                                )
                                .await;
                                break;
                            }
                            Ok(n) => {
                                total = total.saturating_add(n as u64);
                                if write_framed_envelope_bounded(
                                    &mut st_wr,
                                    &DataPlaneMessage::Chunk {
                                        data: buf[..n].to_vec(),
                                    },
                                    MAX_DATA_FRAME_BYTES,
                                )
                                .await
                                .is_err()
                                {
                                    break;
                                }
                            }
                            Err(_) => break,
                        }
                    }
                };

                tokio::select! {
                    _ = to_tcp => {},
                    _ = from_tcp => {},
                }
                metrics
                    .active_port_forward_streams
                    .fetch_sub(1, Ordering::Relaxed);
            }
            DataStreamKind::ExportArchive => {
                let workspace = (cap.lifecycle != CapsuleLifecycle::Released)
                    .then(|| cap.handle.branch.workspace_dir.clone());
                drop(caps);
                drop(node);
                if let Some(workspace) = workspace {
                    send_workspace_archive(stream, workspace).await;
                } else {
                    let _ = write_framed_envelope_bounded(
                        &mut stream,
                        &DataPlaneMessage::Error {
                            message: format!("capsule '{}' released", cid.0),
                        },
                        MAX_DATA_FRAME_BYTES,
                    ).await;
                    let _ = stream.shutdown().await;
                }
            }
            DataStreamKind::SnapshotTransfer => {}
        }
    }
}

#[cfg(not(unix))]
fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

#[cfg(unix)]
#[allow(dead_code)]
fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
#[test]
fn chunk_frame_matches_named_envelope_at_array_boundaries() {
    use karyon_schema::{DataPlaneMessage, WireEnvelope};

    for len in [0, 1, 15, 16, 256, 65_535, 65_536] {
        let alternating = [0x80, 0x00, 0xcc, 0x7f, 0xff, 0x00];
        for data in [
            (0..=u8::MAX).cycle().take(len).collect::<Vec<_>>(),
            alternating.into_iter().cycle().take(len).collect(),
        ] {
            let frame = encode_chunk_frame(&data).unwrap();
            let payload = WireEnvelope::v1(&DataPlaneMessage::Chunk { data })
                .encode_named()
                .unwrap();
            assert_eq!(&frame[..4], &(payload.len() as u32).to_be_bytes());
            assert_eq!(&frame[4..], payload.as_slice(), "chunk length {len}");
        }
    }
}

#[test]
fn archive_chunk_writer_preserves_wire_bytes_and_payload_digest() {
    use karyon_schema::{DataPlaneMessage, WireEnvelope};

    let (tx, mut rx) = tokio::sync::mpsc::channel(4);
    let (recycle_tx, recycle_rx) = tokio::sync::mpsc::channel(4);
    let mut writer = ChannelChunkWriter {
        tx,
        recycle_rx,
        pending: Vec::new(),
        hasher: Sha256::new(),
        total_bytes: 0,
    };
    let mut data = vec![0xff; ARCHIVE_CHUNK_BYTES];
    data.extend_from_slice(b"tail");
    writer.write_all(&data).unwrap();

    for chunk in data.chunks(ARCHIVE_CHUNK_BYTES) {
        let frame = rx.try_recv().unwrap();
        let expected = WireEnvelope::v1(&DataPlaneMessage::Chunk {
            data: chunk.to_vec(),
        })
        .encode_named()
        .unwrap();
        assert_eq!(&frame[..4], &(expected.len() as u32).to_be_bytes());
        assert_eq!(&frame[4..], expected.as_slice());
        // The full chunk flushed during write_all; its buffer can now carry the short tail.
        recycle_tx.try_send(frame).unwrap();
        writer.flush().unwrap();
    }
    assert!(rx.try_recv().is_err());
    assert_eq!(writer.total_bytes, data.len() as u64);
    assert_eq!(writer.hasher.finalize(), Sha256::digest(&data));
}
