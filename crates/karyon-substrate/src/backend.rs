use crate::SubstrateError;
use async_trait::async_trait;
use karyon_oci::PreparedImage;
use karyon_schema::{
    CapsuleId, CapsuleSpec, DriverCheckpoint, ExtraMountSpec, ForkKey, GcCompletionEvidence,
    GcPermit,
};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum StorageBackendKind {
    OverlayFs,
    DmThin,
}

impl StorageBackendKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OverlayFs => "overlayfs",
            Self::DmThin => "dm-thin",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum GcState {
    Active,
    LocallyUnpinned,
    Draining,
    Deleted,
}

impl GcState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "Active",
            Self::LocallyUnpinned => "LocallyUnpinned",
            Self::Draining => "Draining",
            Self::Deleted => "Deleted",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "Active" => Some(Self::Active),
            "LocallyUnpinned" => Some(Self::LocallyUnpinned),
            "Draining" => Some(Self::Draining),
            "Deleted" => Some(Self::Deleted),
            _ => None,
        }
    }
}

fn default_disk_quota_mb() -> u64 {
    512
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct BranchStorageInfo {
    pub capsule_id: CapsuleId,
    pub generation_id: String,
    pub family_baseline_id: String,
    pub family_baseline_path: PathBuf,
    /// Ordered top-first lower directories for OverlayFS.
    pub lower_dirs_top_first: Vec<PathBuf>,
    pub upper_dir: PathBuf,
    pub work_dir: PathBuf,
    pub merged_root: PathBuf,
    pub workspace_dir: PathBuf,
    pub home_dir: PathBuf,
    pub effective_mount_options: String,
    pub readonly_mounts: Vec<ExtraMountSpec>,
    pub quota_volume_path: Option<PathBuf>,
    pub ancestor_generation_ids: Vec<String>,
    #[serde(default = "default_disk_quota_mb")]
    pub disk_quota_mb: u64,
    #[serde(default)]
    pub dm_thin_id: Option<u32>,
    #[serde(default)]
    pub dm_device_name: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct StorageBranchTimingsUs {
    pub sync_seal_us: u64,
    pub stage_mount_us: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct BranchedStorageResult {
    pub sealed_generation_id: String,
    pub sealed_layer_path: PathBuf,
    pub parent_branch: BranchStorageInfo,
    pub child_branch: BranchStorageInfo,
    pub effective_mount_options: String,
    pub timings_us: StorageBranchTimingsUs,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct BranchedManyStorageResult {
    pub sealed_generation_id: String,
    pub sealed_layer_path: PathBuf,
    pub parent_branch: BranchStorageInfo,
    pub child_branches: Vec<BranchStorageInfo>,
    pub effective_mount_options: String,
    pub timings_us: StorageBranchTimingsUs,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct WorkspaceDiffEntry {
    pub rel_path: String,
    pub change: WorkspaceChangeKind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum WorkspaceChangeKind {
    Added,
    Modified,
    Deleted,
}

/// Seam 1 internal storage backend abstraction (ADR-0012).
/// Both Linux storage engines expose the current writable generation after Fork.
#[async_trait]
pub trait StorageBackend: Send + Sync {
    fn kind(&self) -> StorageBackendKind;

    /// Returns `true` when this backend enforces kernel-level hard disk quotas (`dm-thin`,
    /// XFS/ext4 project quota, or per-Capsule sparse ext4 loopback) rather than soft directory
    /// tracking (`K14`).
    fn supports_hard_disk_quota(&self) -> bool {
        false
    }

    async fn current_branch(&self, _id: &CapsuleId) -> Option<BranchStorageInfo> { None }

    async fn prepare_root(
        &self,
        capsule_id: &CapsuleId,
        spec: &CapsuleSpec,
        image: &PreparedImage,
    ) -> Result<BranchStorageInfo, SubstrateError>;

    async fn branch_quiesced(
        &self,
        fork_key: &ForkKey,
        parent: &BranchStorageInfo,
        child_id: &CapsuleId,
        checkpoint: &DriverCheckpoint,
    ) -> Result<BranchedStorageResult, SubstrateError>;

    /// Native single-seal fan-out: seals the quiescent parent generation ONCE and produces `N`
    /// independent writable child branches sharing the exact sealed snapshot cut.
    async fn branch_many_quiesced(
        &self,
        fork_key: &ForkKey,
        parent: &BranchStorageInfo,
        child_ids: &[CapsuleId],
        checkpoint: &DriverCheckpoint,
    ) -> Result<BranchedManyStorageResult, SubstrateError>;

    async fn mount_readonly_layer(
        &self,
        branch: &BranchStorageInfo,
        host_src: &Path,
        guest_dst_rel: &Path,
    ) -> Result<u64, SubstrateError>;

    async fn diff_workspace(
        &self,
        branch: &BranchStorageInfo,
    ) -> Result<Vec<WorkspaceDiffEntry>, SubstrateError>;

    async fn release_branch(
        &self,
        branch: &BranchStorageInfo,
    ) -> Result<Vec<String>, SubstrateError>;

    async fn recover_branch(
        &self,
        branch: &BranchStorageInfo,
    ) -> Result<BranchStorageInfo, SubstrateError>;

    async fn drain_and_delete_generation(
        &self,
        permit: &GcPermit,
    ) -> Result<GcCompletionEvidence, SubstrateError>;
}
