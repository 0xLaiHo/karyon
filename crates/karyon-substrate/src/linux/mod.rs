pub mod capabilities;
pub mod cgroup;
pub mod dns_guard;
pub mod ebpf_policy;
pub mod netkit;
pub mod netns_pool;
pub mod overlay;
pub mod sandbox_init;
pub mod seccomp;
mod workspace_file;
pub mod xfs_quota;

pub use cgroup::{CgroupV2Controller, LinuxEnvironmentManifest};
pub use dns_guard::{
    CapsuleDnsBinding, HostDnsGuard, SteeredEndpoint, SystemUpstreamDnsResolver,
    UpstreamDnsResolver, domain_matches_pattern, is_forbidden_dns_ipv4,
};
pub use ebpf_policy::{
    CapsuleNetPolicy, EbpfPolicyEngine, EbpfPolicyStats, KARYON_BPFFS_ROOT, cgroup_inode_id,
    ebpf_pin_dir_for_capsule, is_bpffs_mounted, kernel_monotonic_ns,
};
pub use netkit::{
    DatapathLinkKind, add_default_ipv4_route, configure_ipv4_link_up, create_pair_into_netns,
    delete_link, destroy_all_inet_sockets_in_current_netns, flush_ipv4_neighbors_in_current_netns,
    probe_datapath_link_kind,
};
pub use netns_pool::{
    NetnsSlot, NetnsWarmPool, NetnsWarmPoolConfig, NetnsWarmPoolStats, ResidentNetwork,
};
pub use overlay::{
    OverlayFsBackend, fsync_dir, fsync_tree, hot_mount_readonly_dir, is_mount_point,
    read_effective_mount_options, unmount_path,
};
pub use sandbox_init::{
    CapsuleEnterConfig, CapsuleEnterMode, CapsuleInitConfig, CapsuleRoBindMount,
    DEFAULT_CGROUP_SLICE, INTERNAL_CAPSULE_ENTER_ARG, INTERNAL_CAPSULE_INIT_ARG,
    IsolationPreflightReport, PersistentCapsuleContainer, dial_guest_netns_tcp,
    exec_entered_via_init_bounded, exec_isolated_via_init, exec_isolated_via_init_bounded,
    maybe_run_capsule_enter_from_cli_args, maybe_run_capsule_init_from_cli_args, preflight_check,
    preflight_check_with_options, prepare_tools_stage_dir, spawn_entered_pty_process,
    spawn_persistent_capsule_container,
};
pub use xfs_quota::{
    apply_directory_project_quota, get_path_project_id, get_project_quota_usage,
    resolve_mount_block_device, set_dir_project_id, set_project_quota_limit,
};

use crate::backend::{
    BranchStorageInfo, BranchedManyStorageResult, BranchedStorageResult, StorageBackend,
    StorageBackendKind, WorkspaceDiffEntry,
};
use crate::journal::NodeOperationalJournal;
use crate::volume_pool::QuotaBackingMode;
use crate::{
    CapsuleContainerInfo, CapsuleHandle, IsolatedExecOutput, IsolatedExecRequest, Substrate,
    SubstrateError,
};
use async_trait::async_trait;
use karyon_oci::PreparedImage;
use karyon_schema::{
    CapsuleId, CapsuleSpec, DriverCheckpoint, ForkKey, GcCompletionEvidence, GcPermit,
    resolve_effective_env, validate_fork_mounts,
};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::{Mutex, OwnedMutexGuard, RwLock};

#[derive(PartialEq, Eq)]
struct ContainerKey {
    merged_root: PathBuf,
    allow_guest_root: bool,
    netns_path: Option<PathBuf>,
    dns_nameserver: Option<String>,
    extra_ro_mounts: Vec<CapsuleRoBindMount>,
}

impl From<&CapsuleInitConfig> for ContainerKey {
    fn from(config: &CapsuleInitConfig) -> Self {
        Self {
            merged_root: config.merged_root.clone(),
            allow_guest_root: config.allow_guest_root,
            netns_path: config.netns_path.clone(),
            dns_nameserver: config.dns_nameserver.clone(),
            extra_ro_mounts: config.extra_ro_mounts.clone(),
        }
    }
}

struct ManagedCapsuleContainer {
    container: PersistentCapsuleContainer,
    key: ContainerKey,
}

type ContainerMap = HashMap<CapsuleId, ManagedCapsuleContainer>;

fn matching_container<'a>(
    containers: &'a mut ContainerMap,
    id: &CapsuleId,
    inode: u64,
) -> Result<&'a mut PersistentCapsuleContainer, SubstrateError> {
    let managed = containers
        .get_mut(id)
        .ok_or_else(|| SubstrateError::NotFound(id.0.clone()))?;
    if managed.container.info.pid_ns_inode != inode || !managed.container.is_alive() {
        return Err(SubstrateError::Isolation(
            "container changed during handoff".into(),
        ));
    }
    Ok(&mut managed.container)
}

fn require_same_inode(actual: &Path, expected: &Path) -> Result<(), SubstrateError> {
    let a = fs::metadata(actual)?;
    let b = fs::metadata(expected)?;
    if (a.dev(), a.ino()) != (b.dev(), b.ino()) {
        return Err(SubstrateError::Isolation(format!(
            "resident identity mismatch at {}",
            actual.display()
        )));
    }
    Ok(())
}

fn validate_resident(
    info: &CapsuleContainerInfo,
    cgroup: &Path,
    merged_root: &Path,
    sockets: Option<&Path>,
) -> Result<(), SubstrateError> {
    let proc = PathBuf::from(format!("/proc/{}", info.pid1_host));
    let status = fs::read_to_string(proc.join("status"))?;
    let pid = info.pid1_host.to_string();
    if info.pid1_host <= 1
        || info.pid_ns_inode == 0
        || !status.lines().any(|line| {
            line.strip_prefix("NSpid:")
                .is_some_and(|pids| pids.split_whitespace().next_back() == Some("1"))
        })
        || !fs::read_to_string(cgroup.join("cgroup.procs"))?
            .lines()
            .any(|line| line == pid)
        || fs::metadata(proc.join("ns/pid"))?.ino() != info.pid_ns_inode
    {
        return Err(SubstrateError::Isolation(
            "resident PID 1, namespace or cgroup mismatch".into(),
        ));
    }
    let root = proc.join("root");
    require_same_inode(&root, merged_root)?;
    if let Some(path) = &info.netns_path {
        require_same_inode(&proc.join("ns/net"), path)?;
    }
    if let Some(sockets) = sockets {
        require_same_inode(&root.join("run/karyon"), sockets)?;
    }
    if overlay::current_mount(&info.tools_stage_dir)?.is_none() {
        return Err(SubstrateError::Mount("resident tools stage missing".into()));
    }
    require_same_inode(&root.join("run/karyon/tools"), &info.tools_stage_dir)
}

fn sockets_mount(sockets: &Path) -> karyon_schema::ExtraMountSpec {
    karyon_schema::ExtraMountSpec {
        host_path: sockets.to_string_lossy().into_owned(),
        volume_name: None,
        guest_path: "/run/karyon".into(),
        read_only: true,
        forkable_hint: false,
    }
}

/// Real Linux `Substrate` backed by `OverlayFsBackend` (`index=off`), `NodeOperationalJournal`
/// (`WAL FULL`), strict fail-closed `cgroup v2`, and `karyon internal-capsule-init` container
/// containment (`CLONE_NEWPID|NEWNS|NEWNET|NEWIPC|NEWUTS`, `pivot_root`, `uid=1000`, 0 Caps,
/// BPF `seccomp`).
pub struct LinuxNamespaceAdapter<B = OverlayFsBackend> {
    backend: B,
    root_dir: PathBuf,
    journal: Arc<NodeOperationalJournal>,
    cgroup: CgroupV2Controller,
    init_binary: Option<PathBuf>,
    active_writers: RwLock<HashMap<CapsuleId, u64>>,
    containers: Arc<Mutex<ContainerMap>>,
}

impl LinuxNamespaceAdapter {
    /// Strict production constructor: enforces Fail-Closed Linux isolation preflight (root,
    /// OverlayFS, cgroup v2 delegation, namespaces, seccomp, native FS) before initializing.
    pub fn new(
        root_dir: PathBuf,
        journal: Arc<NodeOperationalJournal>,
        quota_mode: QuotaBackingMode,
    ) -> Result<Self, SubstrateError> {
        Self::new_with_init_binary(
            root_dir,
            journal,
            quota_mode,
            DEFAULT_CGROUP_SLICE,
            std::env::current_exe().ok(),
        )
    }

    pub fn new_with_init_binary(
        root_dir: PathBuf,
        journal: Arc<NodeOperationalJournal>,
        quota_mode: QuotaBackingMode,
        cgroup_slice: &str,
        init_binary: Option<PathBuf>,
    ) -> Result<Self, SubstrateError> {
        preflight_check(&root_dir, cgroup_slice).ensure_ready()?;
        let cgroup = CgroupV2Controller::open_strict(cgroup_slice)?;
        let backend = OverlayFsBackend::new(root_dir.clone(), journal.clone(), quota_mode)?;
        Ok(Self {
            backend,
            root_dir,
            journal,
            cgroup,
            init_binary,
            active_writers: RwLock::new(HashMap::new()),
            containers: Arc::default(),
        })
    }

    pub fn overlay(&self) -> &OverlayFsBackend {
        &self.backend
    }
}

impl LinuxNamespaceAdapter<crate::DmThinBackend> {
    pub fn new_dm_thin(
        root_dir: PathBuf,
        journal: Arc<NodeOperationalJournal>,
        pool: String,
    ) -> Result<Self, SubstrateError> {
        preflight_check_with_options(&root_dir, DEFAULT_CGROUP_SLICE, false).ensure_ready()?;
        let cgroup = CgroupV2Controller::open_strict(DEFAULT_CGROUP_SLICE)?;
        let config = crate::DmThinConfig::new(pool, root_dir.clone());
        let backend = crate::DmThinBackend::open(config, journal.clone())?;
        Ok(Self {
            backend,
            root_dir,
            journal,
            cgroup,
            init_binary: Some(std::env::current_exe()?),
            active_writers: RwLock::new(HashMap::new()),
            containers: Arc::default(),
        })
    }
}

impl<B: StorageBackend> LinuxNamespaceAdapter<B> {
    pub fn cgroup(&self) -> &CgroupV2Controller {
        &self.cgroup
    }

    pub fn journal(&self) -> &Arc<NodeOperationalJournal> {
        &self.journal
    }

    pub async fn mark_writer_active(&self, id: &CapsuleId, active: bool) {
        let mut map = self.active_writers.write().await;
        let count = map.entry(id.clone()).or_insert(0);
        if active {
            *count += 1;
        } else {
            *count = count.saturating_sub(1);
        }
    }

    pub fn collect_environment_manifest(&self) -> Result<LinuxEnvironmentManifest, SubstrateError> {
        LinuxEnvironmentManifest::collect(&self.root_dir)
    }

    /// Executes `req` inside an isolated Linux Capsule joined to an optional pre-warmed
    /// `NetnsWarmPool` network namespace (`netns_path`) with `/etc/resolv.conf` pinned to
    /// `dns_nameserver` (Ticket 03).
    pub async fn exec_isolated_in_netns(
        &self,
        handle: &CapsuleHandle,
        spec: &CapsuleSpec,
        req: &IsolatedExecRequest,
        netns_path: Option<PathBuf>,
        dns_nameserver: Option<String>,
    ) -> Result<IsolatedExecOutput, SubstrateError> {
        self.exec_with_protected_mounts(handle, spec, req, netns_path, dns_nameserver, &[])
            .await
    }

    async fn exec_with_protected_mounts(
        &self,
        handle: &CapsuleHandle,
        spec: &CapsuleSpec,
        req: &IsolatedExecRequest,
        netns_path: Option<PathBuf>,
        dns_nameserver: Option<String>,
        protected_mounts: &[karyon_schema::ExtraMountSpec],
    ) -> Result<IsolatedExecOutput, SubstrateError> {
        let request = self.effective_request(handle, spec, req)?;
        let config =
            self.container_config(handle, spec, netns_path, dns_nameserver, protected_mounts);
        let info = self
            .ensure_capsule_container_with_mounts(handle, spec, config)
            .await?;
        exec_entered_via_init_bounded(self.init_binary_path()?, &self.cgroup, &info, &request).await
    }

    fn init_binary_path(&self) -> Result<&Path, SubstrateError> {
        self.init_binary.as_deref().ok_or_else(|| {
            SubstrateError::Isolation("internal capsule helper binary path unavailable".into())
        })
    }

    fn effective_request(
        &self,
        handle: &CapsuleHandle,
        spec: &CapsuleSpec,
        req: &IsolatedExecRequest,
    ) -> Result<IsolatedExecRequest, SubstrateError> {
        if req.program.is_empty() {
            return Err(SubstrateError::Isolation(
                "exec program cannot be empty".into(),
            ));
        }
        let mut merged = spec.env.clone();
        merged.extend(req.env.clone());
        let managed = BTreeMap::from([
            ("HOME".into(), "/home/agent".into()),
            ("KARYON_CAPSULE_ID".into(), handle.capsule_id.0.clone()),
            ("KARYON_NAMESPACE".into(), spec.namespace.0.clone()),
        ]);
        Ok(IsolatedExecRequest {
            env: resolve_effective_env(&req.image_env, &merged, &managed)?,
            cwd: Some(
                req.cwd
                    .clone()
                    .unwrap_or_else(|| spec.workspace.guest_path.clone()),
            ),
            ..req.clone()
        })
    }

    fn container_config(
        &self,
        handle: &CapsuleHandle,
        spec: &CapsuleSpec,
        netns_path: Option<PathBuf>,
        dns_nameserver: Option<String>,
        protected_mounts: &[karyon_schema::ExtraMountSpec],
    ) -> CapsuleInitConfig {
        let mut extra_ro_mounts: Vec<_> = protected_mounts
            .iter()
            .map(|mount| CapsuleRoBindMount {
                host_src: PathBuf::from(&mount.host_path),
                guest_dst: mount.guest_path.clone(),
            })
            .collect();
        if let Some(agent_code) = &spec.agent_code {
            extra_ro_mounts.push(CapsuleRoBindMount {
                host_src: PathBuf::from(&agent_code.host_path),
                guest_dst: agent_code.guest_path.clone(),
            });
        }
        let short_id: String = handle
            .capsule_id
            .0
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
            .take(24)
            .collect();
        CapsuleInitConfig {
            capsule_id: handle.capsule_id.0.clone(),
            merged_root: handle.branch.merged_root.clone(),
            hostname: format!("karyon-{short_id}"),
            allow_guest_root: spec.security.allow_guest_root,
            uid: 1000,
            gid: 1000,
            extra_ro_mounts,
            program: String::new(),
            args: Vec::new(),
            cwd: String::new(),
            env: BTreeMap::new(),
            netns_path,
            dns_nameserver,
            persistent: false,
            tools_stage_dir: None,
        }
    }

    fn tools_stage_dir(&self, id: &CapsuleId) -> PathBuf {
        self.root_dir
            .join("branches")
            .join(&id.0)
            .join("tools-stage")
    }

    async fn ensure_capsule_container_with_mounts(
        &self,
        handle: &CapsuleHandle,
        spec: &CapsuleSpec,
        mut config: CapsuleInitConfig,
    ) -> Result<CapsuleContainerInfo, SubstrateError> {
        let id = &handle.capsule_id;
        let mut containers = self.containers.clone().lock_owned().await;
        // Read the current branch under the same lock as storage cuts and release.
        config.merged_root = self
            .backend
            .current_branch(id)
            .await
            .ok_or_else(|| SubstrateError::NotFound(id.0.clone()))?
            .merged_root;
        let key = ContainerKey::from(&config);
        if let Some(existing) = containers.get_mut(id)
            && existing.key == key
            && existing.container.is_alive()
        {
            return Ok(existing.container.info.clone());
        }
        self.restore_resource_limits(id, spec)?;
        config.persistent = true;
        config.tools_stage_dir = Some(self.tools_stage_dir(id));
        let binary = self.init_binary_path()?.to_owned();
        let cg = self.cgroup.clone();
        let id = id.clone();
        // Move the lock into the blocking operation. Cancelling the awaiting future
        // cannot start a second init against the same tools stage during cleanup.
        tokio::task::spawn_blocking(move || {
            if let Some(stale) = containers.get_mut(&id) {
                stale.container.stop_checked()?;
                containers.remove(&id);
            }
            let container = spawn_persistent_capsule_container(&binary, &cg, config)?;
            let info = container.info.clone();
            containers.insert(id, ManagedCapsuleContainer { container, key });
            Ok(info)
        })
        .await
        .map_err(|e| SubstrateError::Isolation(format!("starting persistent init: {e}")))?
    }

    /// Storage cuts hold the returned guard until the new branch is visible.
    async fn stop_container(
        &self,
        id: &CapsuleId,
    ) -> Result<OwnedMutexGuard<ContainerMap>, SubstrateError> {
        let mut containers = self.containers.clone().lock_owned().await;
        if !containers.contains_key(id) {
            return Ok(containers);
        }
        let id = id.clone();
        tokio::task::spawn_blocking(move || {
            if let Some(managed) = containers.get_mut(&id) {
                managed.container.stop_checked()?;
                containers.remove(&id);
            }
            Ok(containers)
        })
        .await
        .map_err(|e| SubstrateError::Isolation(format!("stopping persistent init: {e}")))?
    }
}

#[async_trait]
impl<B: StorageBackend> Substrate for LinuxNamespaceAdapter<B> {
    fn init_binary(&self) -> Option<PathBuf> {
        self.init_binary.clone()
    }

    async fn ensure_capsule_container(
        &self,
        handle: &CapsuleHandle,
        spec: &CapsuleSpec,
        netns: Option<PathBuf>,
        dns_nameserver: Option<String>,
        sockets: Option<&Path>,
    ) -> Result<Option<CapsuleContainerInfo>, SubstrateError> {
        let mount = sockets.map(sockets_mount);
        let cfg = self.container_config(handle, spec, netns, dns_nameserver, mount.as_slice());
        self.ensure_capsule_container_with_mounts(handle, spec, cfg)
            .await
            .map(Some)
    }

    async fn stop_capsule_container(&self, id: &CapsuleId) -> Result<(), SubstrateError> {
        drop(self.stop_container(id).await?);
        Ok(())
    }

    async fn clone_container_keepalive(
        &self,
        id: &CapsuleId,
        inode: u64,
    ) -> Result<Option<std::os::fd::OwnedFd>, SubstrateError> {
        let mut containers = self.containers.lock().await;
        matching_container(&mut containers, id, inode)?.clone_keepalive()
    }

    async fn confirm_container_handoff(
        &self,
        id: &CapsuleId,
        inode: u64,
    ) -> Result<(), SubstrateError> {
        let mut containers = self.containers.lock().await;
        matching_container(&mut containers, id, inode)?.confirm_handoff();
        Ok(())
    }

    async fn adopt_capsule_container(
        &self,
        handle: &CapsuleHandle,
        spec: &CapsuleSpec,
        netns: Option<PathBuf>,
        sockets: Option<&Path>,
        pid1_host: u32,
        pid_ns_inode: u64,
    ) -> Result<(), SubstrateError> {
        let id = &handle.capsule_id;
        let mut containers = self.containers.lock().await;
        let current = self
            .backend
            .current_branch(id)
            .await
            .ok_or_else(|| SubstrateError::NotFound(id.0.clone()))?;
        if current.capsule_id != *id
            || current.generation_id != handle.branch.generation_id
            || current.merged_root != handle.branch.merged_root
        {
            return Err(SubstrateError::Isolation(
                "branch changed during resident adoption".into(),
            ));
        }
        let mount = sockets.map(sockets_mount);
        let config = self.container_config(handle, spec, netns, None, mount.as_slice());
        let key = ContainerKey::from(&config);
        let info = CapsuleContainerInfo {
            capsule_id: config.capsule_id,
            pid1_host,
            pid_ns_inode,
            allow_guest_root: config.allow_guest_root,
            uid: config.uid,
            gid: config.gid,
            tools_stage_dir: self.tools_stage_dir(id),
            netns_path: config.netns_path,
        };
        validate_resident(
            &info,
            &self.cgroup.capsule_cgroup_dir(&id.0),
            &current.merged_root,
            sockets,
        )?;
        if let Some(existing) = containers.get_mut(id) {
            // Reattachment in the same process must retain the original Child to
            // reap Stage-0. Only the local pathname of its namespace fd may change.
            if existing.container.info.pid1_host != pid1_host
                || existing.container.info.pid_ns_inode != pid_ns_inode
                || !existing.container.is_alive()
                || existing.key.merged_root != key.merged_root
                || existing.key.allow_guest_root != key.allow_guest_root
                || existing.key.dns_nameserver != key.dns_nameserver
                || existing.key.extra_ro_mounts != key.extra_ro_mounts
            {
                return Err(SubstrateError::Isolation(
                    "resident conflicts with managed container".into(),
                ));
            }
            existing.key = key;
            existing.container.info = info;
            existing.container.confirm_handoff();
        } else {
            let mut container = PersistentCapsuleContainer::adopted(info);
            if !container.is_alive() {
                return Err(SubstrateError::Isolation(
                    "resident exited during adoption".into(),
                ));
            }
            containers.insert(id.clone(), ManagedCapsuleContainer { container, key });
        }
        Ok(())
    }

    async fn capsule_container_info(&self, id: &CapsuleId) -> Option<CapsuleContainerInfo> {
        let mut containers = self.containers.lock().await;
        let managed = containers.get_mut(id)?;
        managed
            .container
            .is_alive()
            .then(|| managed.container.info.clone())
    }

    async fn exec_with_endpoints(
        &self,
        handle: &CapsuleHandle,
        spec: &CapsuleSpec,
        req: &IsolatedExecRequest,
        netns: Option<PathBuf>,
        sockets: &Path,
    ) -> Result<IsolatedExecOutput, SubstrateError> {
        let mount = sockets_mount(sockets);
        self.exec_with_protected_mounts(handle, spec, req, netns, None, &[mount])
            .await
    }
    fn capsule_cgroup(&self, id: &CapsuleId) -> Option<PathBuf> {
        Some(self.cgroup.capsule_cgroup_dir(&id.0))
    }
    fn restore_resource_limits(
        &self,
        id: &CapsuleId,
        spec: &CapsuleSpec,
    ) -> Result<(), SubstrateError> {
        self.cgroup.ensure_capsule_cgroup_strict(
            &id.0,
            spec.resources.cpu_millicores,
            spec.resources.memory_mb,
            spec.resources.max_pids,
        )?;
        Ok(())
    }
    fn backend_kind(&self) -> StorageBackendKind {
        self.backend.kind()
    }
    fn supports_hard_disk_quota(&self) -> bool {
        self.backend.supports_hard_disk_quota()
    }

    async fn acquire(
        &self,
        id: CapsuleId,
        spec: &CapsuleSpec,
        image: &PreparedImage,
    ) -> Result<CapsuleHandle, SubstrateError> {
        // Fail-Closed: create and enforce cgroup v2 resource limits BEFORE exposing Capsule!
        self.cgroup.ensure_capsule_cgroup_strict(
            &id.0,
            spec.resources.cpu_millicores,
            spec.resources.memory_mb,
            spec.resources.max_pids,
        )?;
        let branch = match self.backend.prepare_root(&id, spec, image).await {
            Ok(b) => b,
            Err(e) => {
                self.cgroup.remove_capsule_cgroup(&id.0)?;
                return Err(e);
            }
        };
        Ok(CapsuleHandle {
            capsule_id: id,
            branch,
        })
    }

    async fn stage_fork(
        &self,
        fork_key: &ForkKey,
        parent: &CapsuleHandle,
        parent_spec: &CapsuleSpec,
        child_id: &CapsuleId,
        checkpoint: &DriverCheckpoint,
    ) -> Result<BranchedStorageResult, SubstrateError> {
        validate_fork_mounts(parent_spec)?;
        let active = self
            .active_writers
            .read()
            .await
            .get(&parent.capsule_id)
            .copied()
            .unwrap_or(0);
        if active > 0 {
            return Err(SubstrateError::CapsuleBusy(format!(
                "capsule '{}' has {active} active writer(s)",
                parent.capsule_id
            )));
        }
        // Fail-Closed: enforce child cgroup v2 limits strictly
        self.cgroup.ensure_capsule_cgroup_strict(
            &child_id.0,
            parent_spec.resources.cpu_millicores,
            parent_spec.resources.memory_mb,
            parent_spec.resources.max_pids,
        )?;
        let result = async {
            let _containers = self.stop_container(&parent.capsule_id).await?;
            let current = self
                .backend
                .current_branch(&parent.capsule_id)
                .await
                .unwrap_or_else(|| parent.branch.clone());
            self.backend
                .branch_quiesced(fork_key, &current, child_id, checkpoint)
                .await
        }
        .await;
        if result.is_err() {
            self.cgroup.remove_capsule_cgroup(&child_id.0)?;
        }
        result
    }

    async fn stage_fork_many(
        &self,
        fork_key: &ForkKey,
        parent: &CapsuleHandle,
        parent_spec: &CapsuleSpec,
        child_ids: &[CapsuleId],
        checkpoint: &DriverCheckpoint,
    ) -> Result<BranchedManyStorageResult, SubstrateError> {
        validate_fork_mounts(parent_spec)?;
        let active = self
            .active_writers
            .read()
            .await
            .get(&parent.capsule_id)
            .copied()
            .unwrap_or(0);
        if active > 0 {
            return Err(SubstrateError::CapsuleBusy(format!(
                "capsule '{}' has {active} active writer(s)",
                parent.capsule_id
            )));
        }
        for (index, cid) in child_ids.iter().enumerate() {
            if let Err(err) = self.cgroup.ensure_capsule_cgroup_strict(
                &cid.0,
                parent_spec.resources.cpu_millicores,
                parent_spec.resources.memory_mb,
                parent_spec.resources.max_pids,
            ) {
                for staged in &child_ids[..=index] {
                    self.cgroup.remove_capsule_cgroup(&staged.0)?;
                }
                return Err(err);
            }
        }
        let result = async {
            let _containers = self.stop_container(&parent.capsule_id).await?;
            let current = self
                .backend
                .current_branch(&parent.capsule_id)
                .await
                .unwrap_or_else(|| parent.branch.clone());
            self.backend
                .branch_many_quiesced(fork_key, &current, child_ids, checkpoint)
                .await
        }
        .await;
        if result.is_err() {
            for cid in child_ids {
                self.cgroup.remove_capsule_cgroup(&cid.0)?;
            }
        }
        result
    }

    async fn mount_readonly_layer(
        &self,
        handle: &CapsuleHandle,
        host_src: &Path,
        guest_dst_rel: &Path,
    ) -> Result<u64, SubstrateError> {
        let current = self
            .backend
            .current_branch(&handle.capsule_id)
            .await
            .unwrap_or_else(|| handle.branch.clone());
        self.backend
            .mount_readonly_layer(&current, host_src, guest_dst_rel)
            .await
    }

    async fn read_file(
        &self,
        handle: &CapsuleHandle,
        rel_path: &str,
    ) -> Result<Vec<u8>, SubstrateError> {
        let current = self
            .backend
            .current_branch(&handle.capsule_id)
            .await
            .unwrap_or_else(|| handle.branch.clone());
        workspace_file::read(&current.workspace_dir, Path::new(rel_path))
    }

    async fn write_file(
        &self,
        handle: &CapsuleHandle,
        rel_path: &str,
        contents: &[u8],
    ) -> Result<(), SubstrateError> {
        let current = self
            .backend
            .current_branch(&handle.capsule_id)
            .await
            .unwrap_or_else(|| handle.branch.clone());
        workspace_file::write(&current.workspace_dir, Path::new(rel_path), contents)
    }

    async fn diff_workspace(
        &self,
        handle: &CapsuleHandle,
    ) -> Result<Vec<WorkspaceDiffEntry>, SubstrateError> {
        let current = self
            .backend
            .current_branch(&handle.capsule_id)
            .await
            .unwrap_or_else(|| handle.branch.clone());
        self.backend.diff_workspace(&current).await
    }

    async fn exec_verifier(
        &self,
        handle: &CapsuleHandle,
        spec: &CapsuleSpec,
        request: &IsolatedExecRequest,
        protected_mounts: &[karyon_schema::ExtraMountSpec],
    ) -> Result<IsolatedExecOutput, SubstrateError> {
        let req = self.effective_request(handle, spec, request)?;
        self.restore_resource_limits(&handle.capsule_id, spec)?;
        let mut config = self.container_config(handle, spec, None, None, protected_mounts);
        if let Some(current) = self.backend.current_branch(&handle.capsule_id).await {
            config.merged_root = current.merged_root;
        }
        config.program = req.program;
        config.args = req.args;
        config.cwd = req.cwd.unwrap_or_default();
        config.env = req.env;
        exec_isolated_via_init_bounded(
            self.init_binary_path()?,
            &self.cgroup,
            config,
            req.timeout_ms,
            req.max_output_bytes
                .unwrap_or(crate::DEFAULT_MAX_EXEC_OUTPUT_BYTES),
        )
        .await
    }

    async fn exec_isolated(
        &self,
        handle: &CapsuleHandle,
        spec: &CapsuleSpec,
        req: &IsolatedExecRequest,
    ) -> Result<IsolatedExecOutput, SubstrateError> {
        self.exec_isolated_in_netns(handle, spec, req, None, None)
            .await
    }

    async fn release(&self, handle: &CapsuleHandle) -> Result<Vec<String>, SubstrateError> {
        let _containers = self.stop_container(&handle.capsule_id).await?;
        let current = self
            .backend
            .current_branch(&handle.capsule_id)
            .await
            .unwrap_or_else(|| handle.branch.clone());
        self.cgroup.remove_capsule_cgroup(&handle.capsule_id.0)?;
        // A fenced capsule can be released after restart without ever adopting
        // its dead or frozen PID1. The shared tools mount still lives on the host.
        sandbox_init::remove_tools_stage(&self.tools_stage_dir(&handle.capsule_id))?;
        self.backend.release_branch(&current).await
    }

    async fn recover_branch(
        &self,
        branch: &BranchStorageInfo,
    ) -> Result<CapsuleHandle, SubstrateError> {
        let recovered = self.backend.recover_branch(branch).await?;
        Ok(CapsuleHandle {
            capsule_id: recovered.capsule_id.clone(),
            branch: recovered,
        })
    }

    async fn drain_and_delete_generation(
        &self,
        permit: &GcPermit,
    ) -> Result<GcCompletionEvidence, SubstrateError> {
        self.backend.drain_and_delete_generation(permit).await
    }
}
