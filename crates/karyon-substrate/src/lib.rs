#![cfg_attr(not(test), deny(clippy::unwrap_used))]

pub mod backend;
pub mod dmthin;
pub mod fake;
pub mod journal;
pub mod volume_pool;

#[cfg(target_os = "linux")]
pub mod linux;

pub use backend::{
    BranchStorageInfo, BranchedManyStorageResult, BranchedStorageResult, GcState, StorageBackend,
    StorageBackendKind, StorageBranchTimingsUs, WorkspaceChangeKind, WorkspaceDiffEntry,
};
pub use dmthin::{DmThinBackend, DmThinConfig, ThinPoolStatus, validate_thin_pool_watermarks};
#[cfg(target_os = "linux")]
pub use dmthin::LoopbackDmThinPool;
pub use fake::{FakeMemorySubstrate, compute_workspace_diff, copy_tree_overwrite, safe_join_under};
pub use journal::{
    ForkManyPhase, GenerationRecord, JournalCapsuleRecord, JournalDurabilityInfo, JournalForkManyRecord, JournalForkRecord,
    NodeOperationalJournal,
};
pub use volume_pool::{AllocatedWritableRoot, QuotaBackingMode, VolumePool};

#[cfg(target_os = "linux")]
pub use linux::{
    CapsuleEnterConfig, CapsuleEnterMode, INTERNAL_CAPSULE_ENTER_ARG, PersistentCapsuleContainer,
    dial_guest_netns_tcp, exec_entered_via_init_bounded, maybe_run_capsule_enter_from_cli_args,
    prepare_tools_stage_dir, spawn_entered_pty_process, spawn_persistent_capsule_container,
    CapsuleDnsBinding, CapsuleInitConfig, CapsuleNetPolicy, CapsuleRoBindMount,
    CgroupV2Controller, DEFAULT_CGROUP_SLICE, DatapathLinkKind, EbpfPolicyEngine, EbpfPolicyStats,
    HostDnsGuard, INTERNAL_CAPSULE_INIT_ARG, IsolationPreflightReport, KARYON_BPFFS_ROOT,
    LinuxEnvironmentManifest, LinuxNamespaceAdapter, NetnsSlot, NetnsWarmPool, NetnsWarmPoolConfig,
    NetnsWarmPoolStats, OverlayFsBackend, ResidentNetwork, SteeredEndpoint, SystemUpstreamDnsResolver,
    UpstreamDnsResolver, apply_directory_project_quota, cgroup_inode_id, domain_matches_pattern,
    ebpf_pin_dir_for_capsule, exec_isolated_via_init, exec_isolated_via_init_bounded,
    get_path_project_id, get_project_quota_usage, is_bpffs_mounted, is_forbidden_dns_ipv4,
    kernel_monotonic_ns, maybe_run_capsule_init_from_cli_args, preflight_check,
    preflight_check_with_options, probe_datapath_link_kind, resolve_mount_block_device,
    set_dir_project_id, set_project_quota_limit,
};

use async_trait::async_trait;
use karyon_oci::PreparedImage;
use karyon_schema::{
    CapsuleId, CapsuleSpec, DriverCheckpoint, ForkKey, GcCompletionEvidence, GcPermit, SchemaError,
};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum SubstrateError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("schema error: {0}")]
    Schema(#[from] SchemaError),
    #[error("journal error: {0}")]
    Journal(String),
    #[error("unsupported storage backend: {0}")]
    UnsupportedBackend(String),
    #[error("isolation error: {0}")]
    Isolation(String),
    #[error("mount error: {0}")]
    Mount(String),
    #[error("quota/volume error: {0}")]
    Quota(String),
    #[error("invalid path: {0}")]
    InvalidPath(String),
    #[error("capsule busy: {0}")]
    CapsuleBusy(String),
    #[error("fork rejected: writable external mount '{0}' blocks Fork in v0.1")]
    WritableExternalMountBlocksFork(String),
    #[error("generation '{0}' is closed for new references")]
    GenerationClosed(String),
    #[error("GC denied: {0}")]
    GcDenied(String),
    #[error("not found: {0}")]
    NotFound(String),
}

#[derive(Clone, Debug)]
pub struct CapsuleHandle {
    pub capsule_id: CapsuleId,
    pub branch: BranchStorageInfo,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapsuleContainerInfo {
    pub capsule_id: String,
    pub pid1_host: u32,
    pub pid_ns_inode: u64,
    pub allow_guest_root: bool,
    pub uid: u32,
    pub gid: u32,
    pub tools_stage_dir: PathBuf,
    pub netns_path: Option<PathBuf>,
}

/// Default per-stream cap on captured stdout/stderr bytes from isolated guest exec (`K15`).
pub const DEFAULT_MAX_EXEC_OUTPUT_BYTES: usize = 1024 * 1024;

#[derive(Clone, Debug, Default)]
pub struct IsolatedExecRequest {
    pub program: String,
    pub args: Vec<String>,
    pub cwd: Option<String>,
    pub env: BTreeMap<String, String>,
    pub image_env: BTreeMap<String, String>,
    pub timeout_ms: Option<u64>,
    /// Maximum bytes retained per stdout/stderr stream (`None` defaults to `DEFAULT_MAX_EXEC_OUTPUT_BYTES`).
    pub max_output_bytes: Option<usize>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IsolatedExecOutput {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub truncated: bool,
}

#[async_trait]
pub trait Substrate: Send + Sync {
    fn init_binary(&self) -> Option<PathBuf> {
        None
    }

    async fn ensure_capsule_container(
        &self,
        _handle: &CapsuleHandle,
        _spec: &CapsuleSpec,
        _netns: Option<PathBuf>,
        _dns_nameserver: Option<String>,
        _sockets: Option<&Path>,
    ) -> Result<Option<CapsuleContainerInfo>, SubstrateError> {
        Ok(None)
    }

    async fn stop_capsule_container(&self, _id: &CapsuleId) -> Result<(), SubstrateError> {
        Ok(())
    }

    /// Duplicate the init supervisor's write end without giving up ownership before shim ACK.
    #[cfg(target_os = "linux")]
    async fn clone_container_keepalive(
        &self,
        _id: &CapsuleId,
        _inode: u64,
    ) -> Result<Option<std::os::fd::OwnedFd>, SubstrateError> {
        Err(SubstrateError::Isolation(
            "container handoff unavailable".into(),
        ))
    }

    #[cfg(target_os = "linux")]
    async fn confirm_container_handoff(
        &self,
        _id: &CapsuleId,
        _inode: u64,
    ) -> Result<(), SubstrateError> {
        Err(SubstrateError::Isolation(
            "container handoff unavailable".into(),
        ))
    }

    #[cfg(target_os = "linux")]
    async fn adopt_capsule_container(
        &self,
        _handle: &CapsuleHandle,
        _spec: &CapsuleSpec,
        _netns: Option<PathBuf>,
        _sockets: Option<&Path>,
        _pid1_host: u32,
        _pid_ns_inode: u64,
    ) -> Result<(), SubstrateError> {
        Err(SubstrateError::Isolation(
            "container adoption unavailable".into(),
        ))
    }

    async fn capsule_container_info(&self, _id: &CapsuleId) -> Option<CapsuleContainerInfo> {
        None
    }

    fn backend_kind(&self) -> StorageBackendKind;
    fn supports_hard_disk_quota(&self) -> bool {
        false
    }
    fn capsule_cgroup(&self, _id: &CapsuleId) -> Option<std::path::PathBuf> { None }
    fn restore_resource_limits(&self, _id: &CapsuleId, _spec: &CapsuleSpec) -> Result<(), SubstrateError> { Ok(()) }

    async fn acquire(
        &self,
        id: CapsuleId,
        spec: &CapsuleSpec,
        image: &PreparedImage,
    ) -> Result<CapsuleHandle, SubstrateError>;

    async fn stage_fork(
        &self,
        fork_key: &ForkKey,
        parent: &CapsuleHandle,
        parent_spec: &CapsuleSpec,
        child_id: &CapsuleId,
        checkpoint: &DriverCheckpoint,
    ) -> Result<BranchedStorageResult, SubstrateError>;

    async fn stage_fork_many(
        &self,
        fork_key: &ForkKey,
        parent: &CapsuleHandle,
        parent_spec: &CapsuleSpec,
        child_ids: &[CapsuleId],
        checkpoint: &DriverCheckpoint,
    ) -> Result<BranchedManyStorageResult, SubstrateError>;

    async fn mount_readonly_layer(
        &self,
        handle: &CapsuleHandle,
        host_src: &Path,
        guest_dst_rel: &Path,
    ) -> Result<u64, SubstrateError>;

    async fn read_file(
        &self,
        handle: &CapsuleHandle,
        rel_path: &str,
    ) -> Result<Vec<u8>, SubstrateError>;

    async fn write_file(
        &self,
        handle: &CapsuleHandle,
        rel_path: &str,
        contents: &[u8],
    ) -> Result<(), SubstrateError>;

    async fn diff_workspace(
        &self,
        handle: &CapsuleHandle,
    ) -> Result<Vec<WorkspaceDiffEntry>, SubstrateError>;

    async fn exec_isolated(
        &self,
        handle: &CapsuleHandle,
        spec: &CapsuleSpec,
        req: &IsolatedExecRequest,
    ) -> Result<IsolatedExecOutput, SubstrateError>;

    async fn exec_with_endpoints(&self, handle: &CapsuleHandle, spec: &CapsuleSpec,
        req: &IsolatedExecRequest, _netns: Option<std::path::PathBuf>, _sockets: &Path
    ) -> Result<IsolatedExecOutput, SubstrateError> {
        self.exec_isolated(handle, spec, req).await
    }

    /// Only a kernel-isolated implementation may execute a Verifier. The default fails closed,
    /// including when a Node was explicitly started in development mode.
    async fn exec_verifier(&self, _handle: &CapsuleHandle, _spec: &CapsuleSpec,
        _request: &IsolatedExecRequest, _protected_mounts: &[karyon_schema::ExtraMountSpec])
        -> Result<IsolatedExecOutput,SubstrateError> {
        Err(SubstrateError::Isolation("Verifier requires Linux-native containment".into()))
    }

    async fn release(&self, handle: &CapsuleHandle) -> Result<Vec<String>, SubstrateError>;

    async fn recover_branch(
        &self,
        branch: &BranchStorageInfo,
    ) -> Result<CapsuleHandle, SubstrateError>;

    async fn drain_and_delete_generation(
        &self,
        permit: &GcPermit,
    ) -> Result<GcCompletionEvidence, SubstrateError>;
}
