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
    ApprovalBridgeSink, GitHttpAuthScheme, GitObjectFormat, GitSmartHttpGuard, GitUpstreamTarget,
    GrantManager, HostSecretResolver, HubError, LinuxToolsLayerMounter, UpstreamMcpServerConfig,
};
use karyon_schema::{ApprovalRequest, ApprovalStatus, NodeTelemetry, SystemClock};
#[cfg(target_os = "linux")]
pub use karyon_substrate::ResidentNetwork;
use std::{
    collections::{HashSet, VecDeque},
    path::Path,
    sync::{Condvar, Mutex as StdMutex},
};
use tokio::sync::mpsc::UnboundedSender;

struct VaultSecretResolver(Arc<Vault>);

impl HostSecretResolver for VaultSecretResolver {
    fn resolve_git_secret(
        &self,
        namespace: &Namespace,
        credential_id: &str,
    ) -> Result<Option<String>, HubError> {
        let Some((mut material, _)) = self
            .0
            .get_secret(namespace, credential_id)
            .map_err(|_| HubError::Git("Git credential lookup failed".into()))?
        else {
            return Ok(None);
        };
        if material
            .expires_at_ms
            .is_some_and(|expiry| expiry <= now_ms())
        {
            return Err(HubError::Git("Git credential expired".into()));
        }
        // All providers store the active key, password or access token in this field.
        // Move it into the caller's zeroizing wrapper and let Vault scrub the refresh token.
        Ok(Some(std::mem::take(&mut material.secret)))
    }
}

#[derive(serde::Deserialize)]
#[serde(untagged)]
enum McpServers {
    List(Vec<UpstreamMcpServerConfig>),
    Named(BTreeMap<String, serde_json::Map<String, serde_json::Value>>),
}

impl McpServers {
    fn register(self, hub: &CapsuleHubRegistry) -> Result<(), NodeError> {
        match self {
            Self::List(servers) => {
                for server in servers {
                    hub.register_upstream_mcp(server)?;
                }
            }
            Self::Named(servers) => {
                for (name, mut fields) in servers {
                    fields.entry("name").or_insert_with(|| name.clone().into());
                    let server: UpstreamMcpServerConfig =
                        serde_json::from_value(fields.into()).map_err(std::io::Error::other)?;
                    if server.name != name {
                        return Err(
                            std::io::Error::other("MCP server name differs from map key").into(),
                        );
                    }
                    hub.register_upstream_mcp(server)?;
                }
            }
        }
        Ok(())
    }
}

#[derive(serde::Deserialize)]
#[serde(untagged, rename_all_fields = "camelCase", deny_unknown_fields)]
enum GitRemoteEntry {
    Legacy(PathBuf),
    Local {
        bare_repo_path: PathBuf,
        object_format: Option<GitObjectFormat>,
    },
    Https {
        url: String,
        vault_credential_id: Option<String>,
        username: Option<String>,
        #[serde(default)]
        auth_scheme: GitHttpAuthScheme,
        object_format: Option<GitObjectFormat>,
        ca_cert_path: Option<PathBuf>,
        #[serde(default)]
        allow_private_network: bool,
    },
}

impl GitRemoteEntry {
    fn register(self, name: String, guard: &GitSmartHttpGuard) -> Result<(), NodeError> {
        let (repo, expected_format) = match self {
            Self::Legacy(path) => (path, None),
            Self::Local {
                bare_repo_path,
                object_format,
            } => (bare_repo_path, object_format),
            Self::Https {
                url,
                vault_credential_id,
                username,
                auth_scheme,
                object_format,
                ca_cert_path,
                allow_private_network,
            } => {
                guard.register_upstream(
                    name,
                    object_format.unwrap_or(GitObjectFormat::Sha1),
                    GitUpstreamTarget::RemoteHttps {
                        url,
                        vault_credential_id,
                        username,
                        auth_scheme,
                        ca_cert_path,
                        allow_private_network,
                    },
                )?;
                return Ok(());
            }
        };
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
                return Err(
                    std::io::Error::other(format!("invalid configured Git remote {name}")).into(),
                );
            }
        };
        if expected_format.is_some_and(|expected| expected != object_format) {
            return Err(std::io::Error::other(format!(
                "object format mismatch for Git remote {name}"
            ))
            .into());
        }
        guard.register_upstream(name, object_format, GitUpstreamTarget::LocalBare(path))?;
        Ok(())
    }
}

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

const MAX_PENDING_APPROVALS: usize = 256;

#[derive(Default)]
struct TunnelState {
    sender: Option<UnboundedSender<NodeToControlFrame>>,
    pending: VecDeque<ApprovalRequest>,
}

/// Sending a frame does not imply that Control committed it. Keep the original request
/// IDs for reconnect and serialize sender replacement with parking and release.
struct ApprovalBridge {
    grants: Arc<GrantManager>,
    tunnel: StdMutex<TunnelState>,
}

impl ApprovalBridge {
    fn new(grants: Arc<GrantManager>) -> Self {
        Self {
            grants,
            tunnel: StdMutex::default(),
        }
    }

    fn forward(tx: &UnboundedSender<NodeToControlFrame>, approval: &ApprovalRequest) {
        let _ = tx.send(NodeToControlFrame::ParkApproval {
            approval: Box::new(approval.clone()),
        });
    }

    fn connect(&self, sender: Option<UnboundedSender<NodeToControlFrame>>) {
        let mut tunnel = self.tunnel.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(tx) = &sender {
            for approval in &tunnel.pending {
                Self::forward(tx, approval);
            }
        }
        tunnel.sender = sender;
    }

    fn sender(&self) -> Option<UnboundedSender<NodeToControlFrame>> {
        self.tunnel
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .sender
            .clone()
    }

    fn grant_synced(&self, grant: &CapabilityGrant) {
        if grant.is_active(now_ms()) {
            self.tunnel
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .pending
                .retain(|req| {
                    req.capsule_id != grant.capsule_id
                        || req.namespace != grant.namespace
                        || req.capability_id != grant.capability_id
                        || req.scope != grant.scope
                });
        }
    }
}

impl ApprovalBridgeSink for ApprovalBridge {
    fn on_approval_parked(&self, approval: &ApprovalRequest) {
        let mut tunnel = self.tunnel.lock().unwrap_or_else(|e| e.into_inner());
        // A concurrent release can cancel the Hub request before this callback runs.
        if approval.status != ApprovalStatus::Pending
            || !self.grants.is_capsule_live(&approval.capsule_id)
        {
            return;
        }
        if !tunnel
            .pending
            .iter()
            .any(|req| req.approval_id == approval.approval_id)
        {
            if tunnel.pending.len() == MAX_PENDING_APPROVALS
                && let Some(oldest) = tunnel.pending.pop_front()
            {
                tracing::warn!(approval_id = %oldest.approval_id, "approval replay queue full, evicting oldest request");
            }
            tunnel.pending.push_back(approval.clone());
        }
        if let Some(tx) = &tunnel.sender {
            Self::forward(tx, approval);
        }
    }

    fn on_capsule_released(&self, capsule_id: &CapsuleId) {
        self.tunnel
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pending
            .retain(|req| &req.capsule_id != capsule_id);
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
    broker: Arc<BrokerProxyServer>,
    workers: Mutex<RuntimeWorkers>,
    pub fencer: NodeLeaseFencer,
    state: StdMutex<LeaseState>,
    lease_update: Mutex<()>,
    maintenance: Mutex<Option<karyon_schema::WarmPoolDirective>>,
    connection: Arc<ApprovalBridge>,
}

#[derive(Default)]
struct RuntimeWorkers {
    tasks: tokio::task::JoinSet<()>,
    fencer_stop: Arc<(StdMutex<bool>, Condvar)>,
    fencer_thread: Option<std::thread::JoinHandle<()>>,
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
        self.connection.connect(connection);
    }

    pub(super) async fn shutdown(&self) {
        self.connect(None);
        self.broker.shutdown().await;
        let mut workers = self.workers.lock().await;
        workers.tasks.shutdown().await;

        let (stop, wake) = &*workers.fencer_stop;
        *stop.lock().unwrap_or_else(|e| e.into_inner()) = true;
        wake.notify_one();
        if let Some(thread) = workers.fencer_thread.take() {
            let _ = tokio::task::spawn_blocking(move || thread.join()).await;
        }
    }

    pub(super) fn grant_synced(&self, grant: &CapabilityGrant) {
        self.connection.grant_synced(grant);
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

    /// Load host-managed targets from git-remotes.json and mcp-servers.json.
    /// Vault references are resolved per namespace when the guard dispatches a request.
    pub fn production_hub(state_dir: &Path) -> Result<Arc<CapsuleHubRegistry>, NodeError> {
        let grants = Arc::new(GrantManager::new());
        let guard = Arc::new(GitSmartHttpGuard::open(
            &state_dir.join("git-operations.sqlite"),
            grants.clone(),
        )?);
        let config = state_dir.join("git-remotes.json");
        if config.try_exists()? {
            let repos: HashMap<String, GitRemoteEntry> =
                serde_json::from_slice(&std::fs::read(config)?).map_err(std::io::Error::other)?;
            for (name, repo) in repos {
                repo.register(name, &guard)?;
            }
        }
        let sockets = Self::private_sockets_root(state_dir)?;
        let layers_root = std::env::var_os("KARYON_CAPABILITY_LAYERS_DIR")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| state_dir.join("capabilities"));
        let hub = CapsuleHubRegistry::with_components(
            sockets,
            grants,
            Arc::new(LinuxToolsLayerMounter::new(layers_root)),
            Some(guard),
        )?;
        let config = state_dir.join("mcp-servers.json");
        if config.try_exists()? {
            let servers: McpServers =
                serde_json::from_slice(&std::fs::read(config)?).map_err(std::io::Error::other)?;
            servers.register(&hub)?;
        }
        Ok(Arc::new(hub))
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
                broker: proxy,
                workers: Mutex::default(),
                state: StdMutex::new(LeaseState::default()),
                lease_update: Mutex::new(()),
                maintenance: Mutex::new(None),
                connection: Arc::new(ApprovalBridge::new(self.hub.grants().clone())),
            })
            .map_err(|_| std::io::Error::other("Node runtime already started"))?;
        let rt = self
            .runtime
            .get()
            .ok_or_else(|| std::io::Error::other("missing Node runtime"))?;
        let resolver = Arc::new(VaultSecretResolver(rt.vault.clone()));
        if let Some(guard) = self.hub.git_guard() {
            guard.set_secret_resolver(resolver.clone());
        }
        self.hub.set_mcp_secret_resolver(resolver);
        self.hub.set_approval_sink(rt.connection.clone());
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

        let mut workers = rt.workers.lock().await;
        if self.shutting_down.load(Ordering::SeqCst) {
            return Err(std::io::Error::other("Node is shutting down").into());
        }
        let weak = Arc::downgrade(self);
        let handle = tokio::runtime::Handle::current();
        let fencer_stop = workers.fencer_stop.clone();
        let fencer_thread = std::thread::Builder::new()
            .name("karyon-lease-fencer".into())
            .spawn(move || {
                let (stop, wake) = &*fencer_stop;
                while let Some(node) = weak.upgrade() {
                    handle.block_on(node.poll_runtime_fence());
                    drop(node);
                    let stopped = stop.lock().unwrap_or_else(|e| e.into_inner());
                    let (stopped, _) = wake
                        .wait_timeout_while(stopped, Duration::from_millis(250), |stop| !*stop)
                        .unwrap_or_else(|e| e.into_inner());
                    if *stopped {
                        break;
                    }
                }
            })?;
        workers.fencer_thread = Some(fencer_thread);
        let weak = Arc::downgrade(self);
        workers.tasks.spawn(async move {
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
        workers.tasks.spawn(async move {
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
                        // MCP tools are served over hub.sock and have no on-disk layer.
                        if capability.starts_with("mcp:") {
                            continue;
                        }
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
        let Some(tx) = rt.connection.sender() else {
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

#[cfg(test)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn graceful_shutdown_joins_workers_and_truncates_node_wal() -> Result<(), NodeError> {
    use karyon_broker::CapsuleTokenSigner;
    use karyon_oci::{CasImageStore, CountingFakeRegistry};
    use karyon_substrate::FakeMemorySubstrate;

    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let wal = root.join("node-journal.sqlite-wal");
    let images = Arc::new(CasImageStore::new(
        root.join("cas"),
        1 << 20,
        vec![],
        Arc::new(CountingFakeRegistry::empty()),
    )?);
    for cycle in 1..=10 {
        let journal = Arc::new(NodeOperationalJournal::open(
            &root.join("node-journal.sqlite"),
        )?);
        let node = KaryonNode::new(
            NodeId::new("shutdown-test"),
            root.join("runtime"),
            Arc::new(FakeMemorySubstrate::new(
                root.join("substrate"),
                journal.clone(),
            )?),
            images.clone(),
            journal,
            Arc::new(CapsuleBrokerRegistry::new(
                CapsuleTokenSigner::generate(),
                root.join("run/capsules"),
            )?),
            KaryonNode::production_hub(root)?,
            None,
        )?;
        node.start_runtime(root, [7; 32]).await?;
        node.journal().save_runtime_lease(Epoch(cycle), 0)?;
        assert!(wal.metadata()?.len() > 0);

        node.graceful_shutdown().await;
        assert_eq!(Arc::strong_count(&node), 1);
        assert_eq!(Arc::weak_count(&node), 0, "runtime workers still alive");
        drop(node);
        match wal.metadata() {
            Ok(meta) => assert_eq!(meta.len(), 0, "uncheckpointed WAL on cycle {cycle}"),
            Err(e) => assert_eq!(e.kind(), io::ErrorKind::NotFound),
        }
    }
    Ok(())
}

#[cfg(test)]
mod mcp_tests {
    use super::*;
    use karyon_schema::GrantScope;
    use serde_json::json;
    use tokio::sync::mpsc;

    #[test]
    fn production_hub_registers_named_and_array_servers_and_rejects_invalid_entries() {
        let state = tempfile::tempdir().expect("state");
        let path = state.path().join("mcp-servers.json");
        let server = json!({
            "name":"prom", "url":"https://127.0.0.1/mcp", "allowPrivateNetwork":true,
            "tools":[{"name":"query", "mode":"on_demand"}]
        });
        let mut unnamed = server.clone();
        unnamed.as_object_mut().expect("server").remove("name");
        for config in [
            json!([server]),
            json!({"prom": unnamed}),
            json!({"prom": server}),
        ] {
            std::fs::write(&path, config.to_string()).expect("config");
            let hub = KaryonNode::production_hub(state.path()).expect("valid config");
            let duplicate = serde_json::from_value(server.clone()).expect("server");
            assert!(hub.register_upstream_mcp(duplicate).is_err());
        }
        for config in [
            json!({"other":server}),
            json!([{"name":"prom","url":"http://example.com"}]),
            json!({"prom":{"url":"https://example.com","hostAuthSecret":"inline"}}),
        ] {
            std::fs::write(&path, config.to_string()).expect("config");
            assert!(KaryonNode::production_hub(state.path()).is_err());
        }
    }

    fn park(grants: &GrantManager, id: &str) -> ApprovalRequest {
        grants
            .request_approval(
                CapsuleId::new(id),
                Namespace::new("team"),
                "mcp:ops.ack",
                GrantScope::Generic {
                    resource: "ops.ack".into(),
                    actions: vec!["tools/call".into()],
                },
                now_ms(),
            )
            .expect("park")
    }

    #[tokio::test]
    async fn reconnect_replays_only_outstanding_approvals_with_original_ids() {
        let state = tempfile::tempdir().expect("state");
        let hub = CapsuleHubRegistry::new(state.path().join("hub")).expect("hub");
        let bridge = Arc::new(ApprovalBridge::new(hub.grants().clone()));
        hub.set_approval_sink(bridge.clone());
        let parent = park(hub.grants(), "parent");
        let child = park(hub.grants(), "child");
        let frame = |request: &ApprovalRequest| NodeToControlFrame::ParkApproval {
            approval: Box::new(request.clone()),
        };
        bridge.on_approval_parked(&parent);
        bridge.on_approval_parked(&parent);
        let (tx, mut rx) = mpsc::unbounded_channel();
        bridge.connect(Some(tx));
        assert_eq!(rx.try_recv().expect("offline replay"), frame(&parent));
        bridge.on_approval_parked(&child);
        assert_eq!(rx.try_recv().expect("live"), frame(&child));
        bridge.connect(None);

        let grant = hub
            .grants()
            .approve_request(&parent.approval_id, None, now_ms())
            .expect("approve");
        bridge.grant_synced(&grant);
        let (tx, mut rx) = mpsc::unbounded_channel();
        bridge.connect(Some(tx));
        assert_eq!(rx.try_recv().expect("child replay"), frame(&child));
        assert!(rx.is_empty());

        hub.release_capsule_hub(&child.capsule_id).await;
        bridge.on_approval_parked(&child);
        assert!(rx.is_empty());
        let (tx, rx) = mpsc::unbounded_channel();
        bridge.connect(Some(tx));
        assert!(rx.is_empty());
    }

    #[test]
    fn offline_approval_replay_is_bounded() {
        let grants = Arc::new(GrantManager::new());
        let bridge = ApprovalBridge::new(grants.clone());
        for _ in 0..=MAX_PENDING_APPROVALS {
            bridge.on_approval_parked(&park(&grants, "capsule"));
        }
        let (tx, rx) = mpsc::unbounded_channel();
        bridge.connect(Some(tx));
        assert_eq!(rx.len(), MAX_PENDING_APPROVALS);
    }
}

#[cfg(test)]
mod git_remote_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn production_hub_loads_mixed_local_and_https_remotes() {
        let state = tempfile::tempdir().expect("state");
        let repo = state.path().join("test.git");
        assert!(
            std::process::Command::new("git")
                .args(["init", "--quiet", "--bare", "--object-format=sha1"])
                .arg(&repo)
                .status()
                .expect("git init")
                .success()
        );
        let config = json!({
            "legacy": repo,
            "local": { "bareRepoPath": repo },
            "remote": {
                "url": "https://127.0.0.1/team/repo.git",
                "vaultCredentialId": "bot",
                "authScheme": "bearer",
                "objectFormat": "sha256",
                "allowPrivateNetwork": true
            }
        });
        std::fs::write(state.path().join("git-remotes.json"), config.to_string()).expect("config");
        let hub = KaryonNode::production_hub(state.path()).expect("mixed remotes");
        let guard = hub.git_guard().expect("guard");
        for repo in ["legacy", "local"] {
            guard.advertise_receive_pack_refs(repo).expect("local refs");
        }
    }

    #[test]
    fn git_remotes_reject_ambiguous_targets_and_inline_secrets() {
        for invalid in [
            json!({"url": "https://example.com", "bareRepoPath": "/repo"}),
            json!({"url": "https://example.com", "hostAuthSecret": "inline"}),
        ] {
            assert!(serde_json::from_value::<GitRemoteEntry>(invalid).is_err());
        }
        assert!(matches!(
            serde_json::from_value::<GitRemoteEntry>(json!({"url": "https://example.com"})),
            Ok(GitRemoteEntry::Https {
                auth_scheme: GitHttpAuthScheme::Basic,
                allow_private_network: false,
                ..
            })
        ));
    }

    #[test]
    fn git_vault_resolution_observes_namespace_rotation_and_expiry() {
        let dir = tempfile::tempdir().expect("state");
        let vault =
            Arc::new(Vault::open(&dir.path().join("vault.sqlite"), [9; 32]).expect("vault"));
        let resolver = VaultSecretResolver(vault.clone());
        let ns = Namespace::new("team");
        for secret in ["access", "rotated"] {
            vault
                .put_secret(&ns, "bot", "oauth", secret, Some("refresh"), None)
                .expect("write");
            assert_eq!(
                resolver
                    .resolve_git_secret(&ns, "bot")
                    .expect("resolve")
                    .as_deref(),
                Some(secret)
            );
        }
        assert!(
            resolver
                .resolve_git_secret(&Namespace::new("other"), "bot")
                .expect("lookup")
                .is_none()
        );
        vault
            .put_secret(&ns, "bot", "oauth", "expired", Some("refresh"), Some(0))
            .expect("expire");
        assert!(resolver.resolve_git_secret(&ns, "bot").is_err());
    }
}
