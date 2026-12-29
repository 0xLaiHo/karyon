#[path = "disk_recovery.rs"]
mod disk_recovery;
use super::workload_driver::{CapsuleBrokerEnvFile, assert_no_vault_secret_leak};
use super::*;
use crate::fencer::{DEFAULT_NODE_LEASE_TTL_MS, LinuxCgroupV2Freezer, NodeLeaseFencer};
use crate::slice_client::SliceClient;
use karyon_broker::{
    BrokerProxyConfig, BrokerProxyServer, ControlBudgetClient, QuotaSliceConfig, QuotaSliceManager,
    SqliteSliceJournal, Vault,
};
use karyon_hub::{
    GitObjectFormat, GitRemoteConfig, GitSmartHttpGuard, GrantManager, LinuxToolsLayerMounter,
};
use karyon_schema::{NodeTelemetry, SystemClock};
#[cfg(target_os = "linux")]
pub use karyon_substrate::ResidentNetwork;
use std::{collections::HashSet, path::Path, sync::Mutex as StdMutex};
use tokio::sync::mpsc::UnboundedSender;

#[cfg(target_os = "linux")]
struct NetworkBinding {
    pool: Arc<karyon_substrate::NetnsWarmPool>,
    slot: Option<karyon_substrate::NetnsSlot>,
    policy: karyon_substrate::EbpfPolicyEngine,
    // A cancelled setup must unlink its pins before another binding can use the same path.
    unpublished: bool,
    // A port-forward can outlive the map entry. The last owner must honor handoff.
    preserve: AtomicBool,
}
#[cfg(target_os = "linux")]
impl Drop for NetworkBinding {
    fn drop(&mut self) {
        if *self.preserve.get_mut() {
            if let Some(slot) = self.slot.take() {
                slot.relinquish_to_pid1();
            }
            return;
        }
        if self.unpublished {
            self.policy.detach_and_unpin();
        }
        if let Some(slot) = self.slot.take() {
            self.pool.recycle(slot);
        }
    }
}

pub(super) struct NodeRuntime {
    registered_tools_stages: StdMutex<HashMap<CapsuleId, (u64, PathBuf)>>,
    sockets_root: PathBuf,
    vault: Arc<Vault>,
    // Serialize token rotation with read/modify/write of the per-shim environment.
    broker_env_update: StdMutex<()>,
    #[cfg(target_os = "linux")]
    broker_port: u16,
    #[cfg(target_os = "linux")]
    networks: Arc<Mutex<HashMap<CapsuleId, Arc<NetworkBinding>>>>,
    pub slices: Arc<SliceClient>,
    quota: Arc<QuotaSliceManager>,
    _broker: Arc<BrokerProxyServer>,
    pub fencer: NodeLeaseFencer,
    state: StdMutex<LeaseState>,
    lease_update: Mutex<()>,
    maintenance: Mutex<Option<karyon_schema::WarmPoolDirective>>,
    connection: StdMutex<Option<UnboundedSender<NodeToControlFrame>>>,
}

#[derive(Default)]
struct LeaseState {
    drained: bool,
    open: bool,
    expired: HashSet<CapsuleId>,
    boot_fenced: HashSet<CapsuleId>,
}

impl NodeRuntime {
    pub fn connect(&self, connection: Option<UnboundedSender<NodeToControlFrame>>) {
        self.quota.set_online(connection.is_some());
        self.slices.connect(connection.clone());
        *self.connection.lock().unwrap_or_else(|e| e.into_inner()) = connection;
    }
    pub fn forget_capsule(&self, id: &CapsuleId) {
        self.registered_tools_stages
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(id);
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.expired.remove(id);
        state.boot_fenced.remove(id);
    }

    pub(super) fn note_boot_fence(&self, id: CapsuleId) {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .boot_fenced
            .insert(id);
    }
}

impl KaryonNode {
    fn private_sockets_root(state_dir: &Path) -> Result<PathBuf, NodeError> {
        let sockets = state_dir.join("run/capsules");
        std::fs::create_dir_all(&sockets)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&sockets, std::fs::Permissions::from_mode(0o700))?;
        }
        Ok(sockets)
    }

    /// The host supplies trusted bare repositories in git-remotes.json as { "logical-name": "/absolute/path" }.
    pub fn production_hub(state_dir: &Path) -> Result<Arc<CapsuleHubRegistry>, NodeError> {
        let grants = Arc::new(GrantManager::new());
        let guard = Arc::new(GitSmartHttpGuard::open(
            &state_dir.join("git-operations.sqlite"),
            grants.clone(),
        )?);
        let config = state_dir.join("git-remotes.json");
        if config.exists() {
            let repos: HashMap<String, PathBuf> =
                serde_json::from_slice(&std::fs::read(config)?).map_err(std::io::Error::other)?;
            for (name, repo) in repos {
                let path = repo.canonicalize()?;
                let format = std::process::Command::new("git")
                    .arg("--git-dir")
                    .arg(&path)
                    .args(["rev-parse", "--show-object-format"])
                    .output()?;
                let object_format = match format.stdout.trim_ascii() {
                    b"sha1" if format.status.success() => GitObjectFormat::Sha1,
                    b"sha256" if format.status.success() => GitObjectFormat::Sha256,
                    _ => {
                        return Err(std::io::Error::other(format!(
                            "invalid configured Git remote {name}"
                        ))
                        .into());
                    }
                };
                guard.register_remote(GitRemoteConfig {
                    canonical_repo: name,
                    bare_repo_path: path,
                    object_format,
                    host_auth_secret: None,
                });
            }
        }
        let sockets = Self::private_sockets_root(state_dir)?;
        let layers_root = std::env::var_os("KARYON_CAPABILITY_LAYERS_DIR")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| state_dir.join("capabilities"));
        Ok(Arc::new(CapsuleHubRegistry::with_components(
            sockets,
            grants,
            Arc::new(LinuxToolsLayerMounter::new(layers_root)),
            Some(guard),
        )?))
    }

    pub async fn start_runtime(
        self: &Arc<Self>,
        state_dir: &Path,
        vault_key: [u8; 32],
    ) -> Result<(), NodeError> {
        let vault = Arc::new(Vault::open(&state_dir.join("vault.sqlite"), vault_key)?);
        let slices = Arc::new(SliceClient::default());
        let journal = SqliteSliceJournal::open(self.journal.db_path())
            .map_err(karyon_broker::BrokerError::from)?;
        let quota = QuotaSliceManager::open(
            self.node_id.clone(),
            slices.clone(),
            Arc::new(journal),
            QuotaSliceConfig::default(),
        )
        .map_err(karyon_broker::BrokerError::from)?;
        quota.set_online(false);
        let routes = BrokerProxyConfig::load_from_env_and_dir(state_dir)?;
        let proxy = Arc::new(BrokerProxyServer::new(
            self.broker.clone(),
            vault.clone(),
            ControlBudgetClient::new(Arc::new(quota.clone())),
            routes,
        )?);
        let listen = std::env::var("KARYON_BROKER_LISTEN").unwrap_or_else(|_| "0.0.0.0:0".into());
        let addr = proxy
            .start_transparent_tcp(listen.parse().map_err(std::io::Error::other)?)
            .await?;
        tracing::info!("Broker listening at {addr}");
        std::fs::write(state_dir.join("run/broker.addr"), addr.to_string())?;
        self.broker.attach_proxy(&proxy)?;
        self.broker.set_node_admission(false);
        self.hub.set_node_admission(false);
        let saved_pool = self.journal.runtime_warm_pool()?;
        #[cfg(target_os = "linux")]
        if self
            .substrate
            .capsule_cgroup(&CapsuleId::new("probe"))
            .is_some()
        {
            let mut config = karyon_substrate::NetnsWarmPoolConfig::new(state_dir.join("netns"));
            use sha2::{Digest, Sha256};
            config.base_prefix_b = 64 + Sha256::digest(self.node_id.0.as_bytes())[0] % 64;
            self.warm_pool
                .attach_netns_pool(karyon_substrate::NetnsWarmPool::start_fd_backed(
                    config,
                    saved_pool.is_some_and(|p| p.paused),
                )?)?;
        };
        self.runtime
            .set(NodeRuntime {
                registered_tools_stages: StdMutex::default(),
                sockets_root: Self::private_sockets_root(state_dir)?,
                vault,
                broker_env_update: StdMutex::new(()),
                #[cfg(target_os = "linux")]
                networks: Arc::default(),
                #[cfg(target_os = "linux")]
                broker_port: addr.port(),
                fencer: NodeLeaseFencer::new(
                    Arc::new(SystemClock),
                    Epoch(0),
                    DEFAULT_NODE_LEASE_TTL_MS,
                    Arc::new(LinuxCgroupV2Freezer),
                ),
                quota,
                slices,
                _broker: proxy,
                state: StdMutex::new(LeaseState::default()),
                lease_update: Mutex::new(()),
                maintenance: Mutex::new(None),
                connection: StdMutex::new(None),
            })
            .map_err(|_| std::io::Error::other("Node runtime already started"))?;
        let rt = self
            .runtime
            .get()
            .ok_or_else(|| std::io::Error::other("missing Node runtime"))?;
        let (epoch, deadline) = self.journal.runtime_lease()?.unwrap_or((Epoch(0), 0));
        rt.fencer.restore_deadline(epoch, deadline);
        for record in self.journal.load_capsules()? {
            if record.lifecycle != CapsuleLifecycle::Released
                && let Some(path) = self.substrate.capsule_cgroup(&record.capsule_id)
            {
                rt.fencer.track_cgroup(path);
            }
        }
        self.enforce_expiry(rt).await?;
        if let Some(state) = saved_pool {
            self.apply_pool_state(state).await?;
        }
        *self.watermarks.lock().unwrap_or_else(|e| e.into_inner()) = WatermarkMonitor::production();

        let weak = Arc::downgrade(self);
        let handle = tokio::runtime::Handle::current();
        std::thread::Builder::new()
            .name("karyon-lease-fencer".into())
            .spawn(move || {
                while let Some(node) = weak.upgrade() {
                    handle.block_on(node.poll_runtime_fence());
                    drop(node);
                    std::thread::sleep(Duration::from_millis(250));
                }
            })?;
        let weak = Arc::downgrade(self);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(1));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                interval.tick().await;
                let Some(node) = weak.upgrade() else { break };
                if let Err(err) = node.report_telemetry().await {
                    tracing::warn!("Node telemetry: {err}");
                }
            }
        });
        let weak = Arc::downgrade(self);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(1)).await;
                let Some(node) = weak.upgrade() else { break };
                if let Some(rt) = node.runtime.get() {
                    let _ = rt.quota.reconcile_pending().await;
                }
                if let Some(guard) = node.hub.git_guard().cloned() {
                    let _ = tokio::task::spawn_blocking(move || guard.reconcile_unknown()).await;
                }
            }
        });
        Ok(())
    }

    pub(super) async fn renew_runtime_lease(&self, epoch: Epoch, deadline: i64) {
        if let Some(rt) = self.runtime.get() {
            let _updating = rt.lease_update.lock().await;
            if let Err(e) = self.enforce_expiry(rt).await {
                tracing::error!("Node fencing failed: {e}");
                return;
            }
            if !rt.fencer.accepts_renewal(epoch, deadline) {
                return;
            }
            if let Err(e) = self.journal.save_runtime_lease(epoch, deadline) {
                tracing::error!("Node Lease persistence failed: {e}");
                return;
            }
            let mut state = rt.state.lock().unwrap_or_else(|e| e.into_inner());
            if rt.fencer.renew_until(epoch, deadline) {
                state.open = true;
                self.broker.set_node_admission(true);
                self.hub.set_node_admission(true);
            }
        }
    }

    async fn poll_runtime_fence(&self) {
        let Some(rt) = self.runtime.get() else {
            return;
        };
        let _updating = rt.lease_update.lock().await;
        if let Err(e) = self.enforce_expiry(rt).await {
            tracing::error!("Node fencing failed: {e}");
        }
    }

    async fn enforce_expiry(&self, rt: &NodeRuntime) -> Result<(), NodeError> {
        if !rt.fencer.deadline_elapsed() {
            return Ok(());
        }
        // Close every local admission path before potentially slow kernel freezer operations.
        self.broker.set_node_admission(false);
        self.hub.set_node_admission(false);
        rt.state.lock().unwrap_or_else(|e| e.into_inner()).open = false;
        let mut ids = self.broker.capsule_ids().await;
        let journal_error = match self.journal.fence_live_capsules() {
            Ok(fenced) => {
                ids.extend(fenced);
                None
            }
            Err(e) => Some(e),
        };
        ids.sort();
        ids.dedup();
        for id in &ids {
            if let Some(path) = self.substrate.capsule_cgroup(id) {
                rt.fencer.track_cgroup(path);
            }
        }
        {
            let mut state = rt.state.lock().unwrap_or_else(|e| e.into_inner());
            rt.fencer.poll();
            state.expired.extend(ids.iter().cloned());
        }
        for id in ids {
            self.broker.fence_capsule(&id).await;
            self.hub.fence_capsule(&id).await;
        }
        if let Some(err) = journal_error {
            return Err(err.into());
        }
        Ok(())
    }

    pub(super) fn check_runtime_admission(&self, id: &CapsuleId) -> Result<(), NodeError> {
        if let Some(rt) = self.runtime.get() {
            let state = rt.state.lock().unwrap_or_else(|e| e.into_inner());
            if !state.open
                || state.drained
                || state.expired.contains(id)
                || rt.fencer.deadline_elapsed()
            {
                return Err(NodeError::AdmissionClosed(id.0.clone()));
            }
        }
        Ok(())
    }

    pub(super) async fn lock_activation_lease(
        &self,
        id: &CapsuleId,
    ) -> Result<Option<tokio::sync::MutexGuard<'_, ()>>, NodeError> {
        let Some(rt) = self.runtime.get() else {
            return Ok(None);
        };
        self.check_runtime_admission(id)?;
        self.bind_live_capsule_runtime(id).await?;
        let guard = rt.lease_update.lock().await;
        self.check_runtime_admission(id)?;
        Ok(Some(guard))
    }

    pub(super) async fn apply_pool_state(
        &self,
        state: karyon_schema::WarmPoolDirective,
    ) -> Result<(), NodeError> {
        let Some(rt) = self.runtime.get() else {
            return Ok(());
        };
        let mut current = rt.maintenance.lock().await;
        if current.is_some_and(|known| known.revision > state.revision) {
            return Err(NodeError::Shim(
                "stale WarmPool maintenance revision".into(),
            ));
        }
        if *current == Some(state) {
            return Ok(());
        }
        let paused = state.paused;
        if paused && !self.capsules.read().await.is_empty() {
            return Err(NodeError::Shim(
                "cannot drain WarmPool with active Capsules".into(),
            ));
        }
        self.journal.save_runtime_warm_pool(state)?;
        rt.state.lock().unwrap_or_else(|e| e.into_inner()).drained = paused;
        #[cfg(target_os = "linux")]
        if let Some(pool) = self.warm_pool.netns_pool().cloned() {
            tokio::task::spawn_blocking(move || pool.set_paused(paused))
                .await
                .map_err(std::io::Error::other)?;
        }
        if paused {
            self.warm_pool.drain_and_release(&self.substrate).await;
        }
        *current = Some(state);
        Ok(())
    }

    pub(super) async fn stage_hub_and_egress(
        &self,
        id: &CapsuleId,
        spec: &CapsuleSpec,
        epoch: Epoch,
        open: bool,
    ) -> Result<(), NodeError> {
        self.broker.configure_egress(id, &spec.security).await?;
        self.hub
            .stage_capsule_hub_with_policy(
                id.clone(),
                spec.namespace.clone(),
                epoch,
                open,
                spec.security.capabilities.clone(),
            )
            .await?;
        if let Some(rt) = self.runtime.get() {
            rt.quota.set_capsule_limit(
                id,
                spec.resources
                    .max_cost_usd
                    .map(|d| (d * 1_000_000.0).round() as u64),
            );
        }
        Ok(())
    }

    pub(super) fn install_capsule_token(
        &self,
        id: &CapsuleId,
        token: &str,
    ) -> Result<(), NodeError> {
        if let Some(rt) = self.runtime.get() {
            let _guard = rt
                .broker_env_update
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let sockets = Self::prepare_sockets_dir(rt, id)?;
            let token = token.trim();
            CapsuleBrokerEnvFile::install_token(
                &self.capsule_shim_dir(id),
                &sockets,
                token,
                |file| {
                    if let Some(spec) = self.journal.runtime_spec(id)? {
                        // A capsule can have been bound before its first token arrived.
                        *file = self.broker_env_for_token(&spec, &rt.vault, Some(token))?;
                    } else {
                        let claims = self.broker.verifier().verify(token, now_ms())?;
                        let values = file
                            .env
                            .values()
                            .map(String::as_str)
                            .chain(std::iter::once(token));
                        assert_no_vault_secret_leak(&rt.vault, &claims.namespace, values)?;
                    }
                    Ok(())
                },
            )?;
        }
        Ok(())
    }

    pub(super) fn refresh_capsule_broker_env(
        &self,
        id: &CapsuleId,
        spec: &CapsuleSpec,
    ) -> Result<(), NodeError> {
        if let Some(rt) = self.runtime.get() {
            let _guard = rt
                .broker_env_update
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            self.governed_broker_env(id, spec, &rt.vault, &rt.sockets_root)?
                .write(&self.capsule_shim_dir(id))?;
        }
        Ok(())
    }

    pub(super) fn prepare_sockets_dir(
        rt: &NodeRuntime,
        id: &CapsuleId,
    ) -> Result<PathBuf, NodeError> {
        let dir = rt.sockets_root.join(&id.0);
        let tools = dir.join("tools");
        std::fs::create_dir_all(&tools)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for path in [&dir, &tools] {
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755))?;
            }
        }
        Ok(dir)
    }

    pub(super) async fn bind_capsule_runtime(
        &self,
        handle: &CapsuleHandle,
        spec: &CapsuleSpec,
    ) -> Result<(), NodeError> {
        self.bind_recovered_capsule_runtime(handle, spec, false)
            .await
    }

    pub(super) async fn bind_recovered_capsule_runtime(
        &self,
        handle: &CapsuleHandle,
        spec: &CapsuleSpec,
        adopted: bool,
    ) -> Result<(), NodeError> {
        self.refresh_capsule_broker_env(&handle.capsule_id, spec)?;
        if let Some(rt) = self.runtime.get()
            && self.substrate.capsule_cgroup(&handle.capsule_id).is_some()
        {
            let path = self.ensure_network_binding(&handle.capsule_id).await?;
            let initialized = async {
                let sockets = Self::prepare_sockets_dir(rt, &handle.capsule_id)?;
                let info = self
                    .substrate
                    .ensure_capsule_container(handle, spec, path, None, Some(&sockets))
                    .await?;
                if let Some(info) = info.filter(|info| !info.tools_stage_dir.as_os_str().is_empty())
                {
                    // ensure_capsule_container also returns an existing live container. Preserve
                    // its on-demand mounts across repeated binds, even when the stage path is reused.
                    {
                        let mut bound = rt
                            .registered_tools_stages
                            .lock()
                            .unwrap_or_else(|e| e.into_inner());
                        let stage = (info.pid_ns_inode, info.tools_stage_dir);
                        // Restart drops the Hub registration even when this
                        // runtime and the resident's stage inode are unchanged.
                        if adopted || bound.get(&handle.capsule_id) != Some(&stage) {
                            self.hub
                                .register_capsule_tools_stage(&handle.capsule_id, stage.1.clone());
                            bound.insert(handle.capsule_id.clone(), stage);
                        }
                    }
                    for capability in &spec.security.capabilities.pre_mounted {
                        self.hub
                            .mounter()
                            .mount_readonly_layer(&handle.capsule_id, capability)
                            .map_err(NodeError::Shim)?;
                    }
                }
                Ok::<_, NodeError>(())
            }
            .await;
            if let Err(err) = initialized {
                // The detached shim still owns an adopted PID1. The recovery
                // caller will roll back endpoint registration and retry later.
                if !adopted {
                    self.unbind_capsule_runtime(&handle.capsule_id).await;
                }
                return Err(err);
            }
        }
        Ok(())
    }

    pub(super) async fn unbind_capsule_runtime(&self, id: &CapsuleId) {
        if let Some(rt) = self.runtime.get() {
            rt.registered_tools_stages
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(id);
        }
        self.hub.unregister_capsule_tools_stage(id);
        let _ = self.substrate.stop_capsule_container(id).await;
        #[cfg(target_os = "linux")]
        self.release_network_binding(id).await;
    }

    pub(super) async fn bind_live_capsule_runtime(&self, id: &CapsuleId) -> Result<(), NodeError> {
        let (handle, spec) = self
            .capsules
            .read()
            .await
            .get(id)
            .filter(|cap| cap.lifecycle != CapsuleLifecycle::Released)
            .map(|cap| (cap.handle.clone(), cap.spec.clone()))
            .ok_or_else(|| NodeError::NotFound(id.0.clone()))?;
        self.bind_capsule_runtime(&handle, &spec).await
    }

    async fn ensure_network_binding(&self, id: &CapsuleId) -> Result<Option<PathBuf>, NodeError> {
        #[cfg(target_os = "linux")]
        {
            self.bind_network(id, None).await
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = id;
            Ok(None)
        }
    }

    #[cfg(target_os = "linux")]
    pub(super) async fn capture_resident_network(
        &self,
        id: &CapsuleId,
    ) -> Result<Option<(ResidentNetwork, [std::os::fd::OwnedFd; 2])>, NodeError> {
        let Some(rt) = self.runtime.get() else {
            return Ok(None);
        };
        let bindings = rt.networks.lock().await;
        let binding = bindings.get(id)
            .ok_or_else(|| NodeError::Shim("resident has no network binding".into()))?;
        let slot = binding.slot.as_ref()
            .ok_or_else(|| NodeError::Shim("resident network binding was released".into()))?;
        Ok(Some((slot.resident_network()?, binding.policy.clone_policy_links()?)))
    }

    #[cfg(target_os = "linux")]
    pub(super) async fn recover_resident_network(
        &self,
        id: &CapsuleId,
        pid1: u32,
        net: &ResidentNetwork,
    ) -> Result<PathBuf, NodeError> {
        self.bind_network(id, Some((pid1, net.clone())))
            .await?
            .ok_or_else(|| NodeError::Shim("resident network requires a live cgroup".into()))
    }

    #[cfg(target_os = "linux")]
    async fn bind_network(
        &self,
        id: &CapsuleId,
        resident: Option<(u32, ResidentNetwork)>,
    ) -> Result<Option<PathBuf>, NodeError> {
        if let (Some(rt), Some(cgroup)) = (self.runtime.get(), self.substrate.capsule_cgroup(id)) {
            let bindings = rt.networks.clone().lock_owned().await;
            if let Some(binding) = bindings.get(id) {
                if let Some((pid1, net)) = resident {
                    let slot = binding.slot.as_ref().ok_or_else(|| {
                        NodeError::Shim("resident network binding was released".into())
                    })?;
                    net.validate(pid1, slot)?;
                    self.broker
                        .register_source_ip_origin(slot.guest_ip.into(), id.clone())
                        .await;
                }
                return Ok(binding.slot.as_ref().map(|slot| slot.netns_path.clone()));
            }
            let pool = self.warm_pool.netns_pool().cloned().ok_or_else(|| {
                NodeError::Shim("Linux network namespace pool is unavailable".into())
            })?;
            let pin_dir = karyon_substrate::ebpf_pin_dir_for_capsule(&id.0);
            let broker_port = rt.broker_port;
            let mut pending = tokio::task::spawn_blocking(move || {
                let inode = karyon_substrate::cgroup_inode_id(&cgroup)?;
                let recovering = resident.is_some();
                let slot = match resident {
                    Some((pid1, net)) => net.reopen(pid1)?,
                    None => pool.claim()?,
                };
                let policy = match karyon_substrate::EbpfPolicyEngine::attach_to_cgroup(&cgroup) {
                    Ok(policy) => policy,
                    Err(err) => {
                        if recovering {
                            slot.relinquish_to_pid1();
                        } else {
                            pool.recycle(slot);
                        }
                        return Err(err);
                    }
                };
                let path = slot.netns_path.clone();
                let ip = slot.guest_ip;
                let host_ip = slot.host_ip;
                let mut binding = NetworkBinding {
                    pool,
                    slot: Some(slot),
                    policy,
                    unpublished: true,
                    preserve: AtomicBool::new(recovering),
                };
                let mut rules =
                    karyon_substrate::CapsuleNetPolicy::default_deny_with_dns(ip, host_ip, 0);
                rules.flags = 1;
                binding.policy.set_capsule_policy(inode, rules)?;
                binding.policy.steer_destination_ip(
                    inode,
                    std::net::Ipv4Addr::new(198, 18, 0, 1),
                    host_ip,
                    broker_port,
                    0,
                )?;
                // Missing entries permit unmanaged traffic. Do not replace a live
                // resident's pins until default deny and steering are installed.
                binding.policy.pin_links(&pin_dir)?;
                // Tuple fields drop in order. Cancellation rolls back fresh slots but
                // leaves residents intact while the map is still locked.
                Ok::<_, karyon_substrate::SubstrateError>((binding, bindings, path, ip))
            })
            .await
            .map_err(std::io::Error::other)??;
            let (binding, _, _, ip) = &mut pending;
            self.broker
                .register_source_ip_origin((*ip).into(), id.clone())
                .await;
            binding.unpublished = false;
            *binding.preserve.get_mut() = false;
            let (binding, mut bindings, path, _) = pending;
            bindings.insert(id.clone(), Arc::new(binding));
            return Ok(Some(path));
        }
        Ok(None)
    }

    pub(super) async fn exec_runtime(
        &self,
        handle: &CapsuleHandle,
        spec: &CapsuleSpec,
        request: &karyon_substrate::IsolatedExecRequest,
    ) -> Result<karyon_substrate::IsolatedExecOutput, NodeError> {
        let Some(rt) = self.runtime.get() else {
            return Ok(self.substrate.exec_isolated(handle, spec, request).await?);
        };
        let id = &handle.capsule_id;
        self.check_runtime_admission(id)?;
        let governed = self.governed_broker_env(id, spec, &rt.vault, &rt.sockets_root)?;
        let mut request = request.clone();
        // Effective-env normalization trims names. Remove aliases of managed keys as well.
        let mut spec = spec.clone();
        spec.env.retain(|k, _| !governed.env.contains_key(k.trim()));
        request
            .env
            .retain(|k, _| !governed.env.contains_key(k.trim()));
        request.env.extend(governed.env);
        let path = self.ensure_network_binding(id).await?;
        Ok(self
            .substrate
            .exec_with_endpoints(handle, &spec, &request, path, &rt.sockets_root.join(&id.0))
            .await?)
    }

    pub(super) async fn dial_capsule_port(
        &self,
        id: &CapsuleId,
        port: u16,
    ) -> Result<tokio::net::TcpStream, NodeError> {
        let refused = || {
            NodeError::Shim(format!(
                "port-forward refused: capsule '{}' has no bound Linux NetnsSlot",
                id.0
            ))
        };
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd;
            let rt = self.runtime.get().ok_or_else(refused)?;
            let binding = rt
                .networks
                .lock()
                .await
                .get(id)
                .cloned()
                .ok_or_else(refused)?;
            let enter_bin = std::env::current_exe()?;
            let tcp = tokio::task::spawn_blocking(move || {
                let slot = binding.slot.as_ref().ok_or_else(|| {
                    NodeError::Shim("bound network namespace was released".into())
                })?;
                let tcp = karyon_substrate::dial_guest_netns_tcp(
                    &enter_bin,
                    &slot.netns_path,
                    slot.netns_fd.as_ref().map(AsRawFd::as_raw_fd),
                    Some(slot.guest_ip),
                    port,
                    Duration::from_secs(3),
                )?;
                tcp.set_nonblocking(true)?;
                Ok::<_, NodeError>(tcp)
            })
            .await
            .map_err(std::io::Error::other)??;
            Ok(tokio::net::TcpStream::from_std(tcp)?)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = port;
            Err(refused())
        }
    }

    /// Returns the assigned guest IPv4 inside the Capsule's Linux `netns` if network isolation is active.
    pub async fn capsule_guest_ip(&self, id: &CapsuleId) -> Option<std::net::Ipv4Addr> {
        #[cfg(target_os = "linux")]
        if let Some(rt) = self.runtime.get() {
            let nets = rt.networks.lock().await;
            return nets
                .get(id)
                .and_then(|b| b.slot.as_ref())
                .map(|s| s.guest_ip);
        }
        #[cfg(not(target_os = "linux"))]
        let _ = id;
        None
    }

    pub(super) async fn release_endpoints(&self, id: &CapsuleId) {
        if let Some(rt) = self.runtime.get() {
            let dir = rt.sockets_root.join(&id.0);
            {
                let _guard = rt
                    .broker_env_update
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                for path in [
                    self.capsule_shim_dir(id)
                        .join(crate::shim::BROKER_ENV_FILENAME),
                    dir.join("capsule.token"),
                ] {
                    if let Err(e) = std::fs::remove_file(&path)
                        && e.kind() != std::io::ErrorKind::NotFound
                    {
                        tracing::warn!("Could not remove {}: {e}", path.display());
                    }
                }
            }
            let _ = std::fs::remove_dir(dir.join("tools"));
            let _ = std::fs::remove_dir(&dir);
            #[cfg(target_os = "linux")]
            self.release_network_binding(id).await;
        }
    }

    #[cfg(target_os = "linux")]
    pub(super) async fn preserve_resident_network(&self, id: &CapsuleId) {
        if let Some(rt) = self.runtime.get()
            && let Some(binding) = rt.networks.lock().await.remove(id)
        {
            binding.preserve.store(true, Ordering::Release);
        }
    }

    #[cfg(target_os = "linux")]
    pub(super) async fn forget_network_for_restart(&self, id: &CapsuleId) {
        if let Some(rt) = self.runtime.get() {
            // Detached shims survive restart. Their pinned cgroup policy survives until recovery
            // attaches its replacement. A new binding will register the new source IP.
            rt.networks.lock().await.remove(id);
        }
    }

    #[cfg(target_os = "linux")]
    async fn release_network_binding(&self, id: &CapsuleId) {
        if let Some(rt) = self.runtime.get() {
            let mut bindings = rt.networks.lock().await;
            if let Some(slot) = bindings.get(id).and_then(|binding| binding.slot.as_ref()) {
                self.broker
                    .remove_source_ip_origin(&slot.guest_ip.into())
                    .await;
            }
            let pin_dir = karyon_substrate::ebpf_pin_dir_for_capsule(&id.0);
            karyon_substrate::EbpfPolicyEngine::unpin_capsule_dir(&pin_dir);
            bindings.remove(id);
        }
    }

    async fn report_telemetry(&self) -> Result<(), NodeError> {
        let Some(rt) = self.runtime.get() else {
            return Ok(());
        };
        let Some(tx) = rt
            .connection
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
        else {
            return Ok(());
        };
        self.report_telemetry_to(&tx).await
    }

    pub(super) async fn report_telemetry_to(
        &self,
        tx: &UnboundedSender<NodeToControlFrame>,
    ) -> Result<(), NodeError> {
        let rt = self.runtime.get();
        let (sample, inode_pct, thin) = crate::watermarks::sample_node(&self.runtime_dir)?;
        let meta = thin
            .as_ref()
            .map(|s| (s.metadata_usage_ratio() * 100.0) as u8);
        let data = thin.as_ref().map(|s| (s.data_usage_ratio() * 100.0) as u8);
        let usage = self
            .watermarks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .evaluate_storage(sample, inode_pct, data, meta);
        let caps_guard = self.capsules.read().await;
        let active_capsules = caps_guard.len() as u64;
        let cached_repos = caps_guard
            .values()
            .filter_map(|cap| cap.spec.workspace.snapshot_id.clone())
            .collect();
        drop(caps_guard);
        let warm_pool_available = self.warm_pool.available_count() as u64;
        let ebpf_drops_total = {
            #[cfg(target_os = "linux")]
            {
                if let Some(rt) = rt {
                    rt.networks
                        .lock()
                        .await
                        .values()
                        .map(|b| b.policy.stats().dropped_total)
                        .sum::<u64>()
                } else {
                    0
                }
            }
            #[cfg(not(target_os = "linux"))]
            {
                0
            }
        };
        if let (Some(d), Some(m)) = (data, meta) {
            self.metrics.set_dmthin_usage(d, m);
        }
        self.metrics.set_warm_pool_available(warm_pool_available);
        self.metrics.set_ebpf_drops_total(ebpf_drops_total);
        let telemetry = NodeTelemetry {
            warm_pool_paused: rt
                .is_some_and(|r| r.state.lock().unwrap_or_else(|e| e.into_inner()).drained),
            cached_images: self.image_store.cached_images(),
            cached_repos,
            storage_backend: self.substrate.backend_kind().as_str().into(),
            supports_hard_disk_quota: self.substrate.supports_hard_disk_quota(),
            free_memory_mb: sample.mem_total_mb.saturating_sub(sample.mem_used_mb),
            total_memory_mb: sample.mem_total_mb,
            disk_available_pct: 100 - usage.disk_pct,
            thin_metadata_available_pct: meta.map(|n| 100 - n),
            thin_data_available_pct: data.map(|n| 100 - n),
            taints: usage.taints.iter().map(|t| format!("{t:?}")).collect(),
            warm_pool_available,
            ebpf_drops_total,
            active_capsules,
        };
        let _ = tx.send(NodeToControlFrame::Telemetry { sample: telemetry });
        if usage.should_evict_cold_cache {
            self.image_store.evict_cold_layers()?;
            for generation_id in self.journal.unpinned_generations()? {
                let _ = tx.send(NodeToControlFrame::RequestGenerationGc { generation_id });
            }
        }
        Ok(())
    }
}
