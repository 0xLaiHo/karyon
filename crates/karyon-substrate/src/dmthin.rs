//! Production Linux `dm-thin` (LVM / device-mapper thin provisioning) + direct `ext4`
//! `StorageBackend` providing $O(1)$ (`1–4ms`) snapshots independent of repository size or Fork
//! generation depth, strict thin-pool metadata/data watermark protection, and native single-seal
//! `branch_many_quiesced(N)`.

use crate::SubstrateError;
use crate::backend::{
    BranchStorageInfo, BranchedManyStorageResult, BranchedStorageResult, StorageBackend,
    StorageBackendKind, StorageBranchTimingsUs, WorkspaceDiffEntry,
};
use crate::journal::NodeOperationalJournal;
use async_trait::async_trait;
use karyon_oci::PreparedImage;
use karyon_schema::{
    CapsuleId, CapsuleSpec, DriverCheckpoint, ForkKey, GcCompletionEvidence, GcPermit,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::RwLock;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DmThinConfig {
    /// Name of the active device-mapper thin pool (e.g. `"karyon-thin-pool"` -> `/dev/mapper/karyon-thin-pool`).
    pub pool_name: String,
    /// Host directory storing mountpoints, family baselines, and metadata.
    pub root_dir: PathBuf,
    /// Default volume size in MiB when a CapsuleSpec specifies `disk_quota_mb == 0`.
    pub default_volume_mb: u64,
    /// Hard metadata usage percentage above which new Acquire/Fork allocations fail closed with
    /// `ThinPoolMetadataPressure` to prevent kernel read-only thin-pool lockup (default: 85%).
    pub metadata_watermark_pct: u8,
    /// Hard data usage percentage above which new allocations fail closed (default: 90%).
    pub data_watermark_pct: u8,
}

impl DmThinConfig {
    pub fn new(pool_name: impl Into<String>, root_dir: PathBuf) -> Self {
        Self {
            pool_name: pool_name.into(),
            root_dir,
            default_volume_mb: 512,
            metadata_watermark_pct: 85,
            data_watermark_pct: 90,
        }
    }
}

/// Snapshot of kernel `dmsetup status <pool_name>` counters.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ThinPoolStatus {
    pub pool_name: String,
    pub transaction_id: u64,
    pub used_metadata_blocks: u64,
    pub total_metadata_blocks: u64,
    pub used_data_blocks: u64,
    pub total_data_blocks: u64,
    pub mode: String,
}

impl ThinPoolStatus {
    pub fn metadata_usage_ratio(&self) -> f64 {
        if self.total_metadata_blocks == 0 {
            return 1.0;
        }
        (self.used_metadata_blocks as f64) / (self.total_metadata_blocks as f64)
    }

    pub fn data_usage_ratio(&self) -> f64 {
        if self.total_data_blocks == 0 {
            return 1.0;
        }
        (self.used_data_blocks as f64) / (self.total_data_blocks as f64)
    }

    pub fn is_read_only(&self) -> bool {
        matches!(self.mode.as_str(), "ro" | "fail" | "out_of_data_space")
    }

    /// Parses standard Linux kernel `dmsetup status <pool>` output:
    /// `<start> <len> thin-pool <tx_id> <used_meta>/<total_meta> <used_data>/<total_data> <held_meta> <mode> ...`
    pub fn parse_dmsetup_status(pool_name: &str, line: &str) -> Result<Self, SubstrateError> {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 8 || parts[2] != "thin-pool" {
            return Err(SubstrateError::Quota(format!(
                "unexpected dmsetup thin-pool status for '{pool_name}': '{line}'"
            )));
        }
        let transaction_id = parts[3]
            .parse::<u64>()
            .map_err(|_| SubstrateError::Quota(format!("invalid thin-pool tx_id: '{}'", parts[3])))?;
        let (used_meta, total_meta) = parse_slash_pair(parts[4])?;
        let (used_data, total_data) = parse_slash_pair(parts[5])?;
        let mode = parts[7].to_owned();
        Ok(Self {
            pool_name: pool_name.to_owned(),
            transaction_id,
            used_metadata_blocks: used_meta,
            total_metadata_blocks: total_meta,
            used_data_blocks: used_data,
            total_data_blocks: total_data,
            mode,
        })
    }
}

fn parse_slash_pair(raw: &str) -> Result<(u64, u64), SubstrateError> {
    let (a, b) = raw
        .split_once('/')
        .ok_or_else(|| SubstrateError::Quota(format!("expected used/total pair, got '{raw}'")))?;
    let used = a
        .parse::<u64>()
        .map_err(|_| SubstrateError::Quota(format!("invalid used blocks '{a}'")))?;
    let total = b
        .parse::<u64>()
        .map_err(|_| SubstrateError::Quota(format!("invalid total blocks '{b}'")))?;
    Ok((used, total))
}

#[allow(dead_code)]
struct DmThinInner {
    cfg: DmThinConfig,
    journal: Arc<NodeOperationalJournal>,
    next_thin_id: AtomicU32,
    seq: AtomicU64,
    /// Cached read-only base thin volume IDs keyed by `(manifest_digest, volume_sectors)`.
    image_bases: Mutex<HashMap<(String, u64), u32>>,
    branches: RwLock<HashMap<CapsuleId, BranchStorageInfo>>,
}

/// Dual-mode `DmThinBackend`:
/// - `DmThinBackend::open(cfg, journal)` operates a live Linux `dm-thin` pool with $O(1)$ snapshots.
/// - `DmThinBackend::unconfigured()` / `Default` explicitly reports `UnsupportedBackend` (fail-closed).
#[derive(Clone, Default)]
pub struct DmThinBackend {
    inner: Option<Arc<DmThinInner>>,
}

impl std::fmt::Debug for DmThinBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DmThinBackend")
            .field("configured", &self.inner.is_some())
            .finish()
    }
}

impl DmThinBackend {
    pub fn unconfigured() -> Self {
        Self { inner: None }
    }

    pub fn unsupported_err() -> SubstrateError {
        SubstrateError::UnsupportedBackend(
            "dm-thin backend is not configured with an active Linux device-mapper thin pool"
                .to_owned(),
        )
    }

    #[cfg(not(target_os = "linux"))]
    pub fn open(
        _cfg: DmThinConfig,
        _journal: Arc<NodeOperationalJournal>,
    ) -> Result<Self, SubstrateError> {
        Err(Self::unsupported_err())
    }

    #[cfg(target_os = "linux")]
    pub fn open(
        cfg: DmThinConfig,
        journal: Arc<NodeOperationalJournal>,
    ) -> Result<Self, SubstrateError> {
        std::fs::create_dir_all(cfg.root_dir.join("mounts"))?;
        std::fs::create_dir_all(cfg.root_dir.join("baselines"))?;
        std::fs::create_dir_all(cfg.root_dir.join("staging"))?;

        // Probe thin-pool immediately (Fail-Closed if missing or invalid)
        let _status = linux_dm::query_pool_status(&cfg.pool_name)?;
        let max_id = journal.max_dm_thin_id(&cfg.pool_name)?;
        let start_id = max_id.max(9).saturating_add(1);

        Ok(Self {
            inner: Some(Arc::new(DmThinInner {
                cfg,
                journal,
                next_thin_id: AtomicU32::new(start_id),
                seq: AtomicU64::new(1),
                image_bases: Mutex::new(HashMap::new()),
                branches: RwLock::new(HashMap::new()),
            })),
        })
    }

    pub fn pool_status(&self) -> Result<ThinPoolStatus, SubstrateError> {
        let Some(_inner) = &self.inner else {
            return Err(Self::unsupported_err());
        };
        #[cfg(target_os = "linux")]
        {
            linux_dm::query_pool_status(&_inner.cfg.pool_name)
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err(Self::unsupported_err())
        }
    }

    pub fn check_watermarks(&self) -> Result<ThinPoolStatus, SubstrateError> {
        let Some(inner) = &self.inner else {
            return Err(Self::unsupported_err());
        };
        let status = self.pool_status()?;
        validate_thin_pool_watermarks(&status, &inner.cfg)?;
        Ok(status)
    }

    pub async fn get_branch(&self, id: &CapsuleId) -> Option<BranchStorageInfo> {
        let inner = self.inner.as_ref()?;
        inner.branches.read().await.get(id).cloned()
    }
}

/// Validates thin-pool mode, metadata watermark (`<85%`), and data watermark (`<90%`).
pub fn validate_thin_pool_watermarks(
    status: &ThinPoolStatus,
    cfg: &DmThinConfig,
) -> Result<(), SubstrateError> {
    if status.is_read_only() {
        return Err(SubstrateError::Quota(format!(
            "ThinPoolMetadataPressure: thin-pool '{}' entered mode '{}' (refusing allocations)",
            status.pool_name, status.mode
        )));
    }
    let meta_pct = status.metadata_usage_ratio() * 100.0;
    if meta_pct >= f64::from(cfg.metadata_watermark_pct) {
        return Err(SubstrateError::Quota(format!(
            "ThinPoolMetadataPressure: thin-pool '{}' metadata at {:.1}% >= {}% watermark ({}/{} blocks)",
            status.pool_name,
            meta_pct,
            cfg.metadata_watermark_pct,
            status.used_metadata_blocks,
            status.total_metadata_blocks
        )));
    }
    let data_pct = status.data_usage_ratio() * 100.0;
    if data_pct >= f64::from(cfg.data_watermark_pct) {
        return Err(SubstrateError::Quota(format!(
            "ThinPoolDataPressure: thin-pool '{}' data at {:.1}% >= {}% watermark ({}/{} blocks)",
            status.pool_name,
            data_pct,
            cfg.data_watermark_pct,
            status.used_data_blocks,
            status.total_data_blocks
        )));
    }
    Ok(())
}

#[async_trait]
impl StorageBackend for DmThinBackend {
    #[cfg(target_os = "linux")]
    async fn current_branch(&self, id: &CapsuleId) -> Option<BranchStorageInfo> {
        self.get_branch(id).await
    }

    fn kind(&self) -> StorageBackendKind {
        StorageBackendKind::DmThin
    }

    fn supports_hard_disk_quota(&self) -> bool {
        self.inner.is_some()
    }

    async fn prepare_root(
        &self,
        capsule_id: &CapsuleId,
        spec: &CapsuleSpec,
        image: &PreparedImage,
    ) -> Result<BranchStorageInfo, SubstrateError> {
        let Some(inner) = &self.inner else {
            return Err(Self::unsupported_err());
        };
        #[cfg(target_os = "linux")]
        {
            linux_dm::prepare_root_impl(inner, capsule_id, spec, image).await
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (inner, capsule_id, spec, image);
            Err(Self::unsupported_err())
        }
    }

    async fn branch_quiesced(
        &self,
        fork_key: &ForkKey,
        parent: &BranchStorageInfo,
        child_id: &CapsuleId,
        checkpoint: &DriverCheckpoint,
    ) -> Result<BranchedStorageResult, SubstrateError> {
        let many = self
            .branch_many_quiesced(fork_key, parent, std::slice::from_ref(child_id), checkpoint)
            .await?;
        let child_branch = many.child_branches.into_iter().next().ok_or_else(|| {
            SubstrateError::Mount("dm-thin branch_many returned empty child list".into())
        })?;
        Ok(BranchedStorageResult {
            sealed_generation_id: many.sealed_generation_id,
            sealed_layer_path: many.sealed_layer_path,
            parent_branch: many.parent_branch,
            child_branch,
            effective_mount_options: many.effective_mount_options,
            timings_us: many.timings_us,
        })
    }

    async fn branch_many_quiesced(
        &self,
        fork_key: &ForkKey,
        parent: &BranchStorageInfo,
        child_ids: &[CapsuleId],
        checkpoint: &DriverCheckpoint,
    ) -> Result<BranchedManyStorageResult, SubstrateError> {
        let Some(inner) = &self.inner else {
            return Err(Self::unsupported_err());
        };
        #[cfg(target_os = "linux")]
        {
            linux_dm::branch_many_impl(inner, fork_key, parent, child_ids, checkpoint).await
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (inner, fork_key, parent, child_ids, checkpoint);
            Err(Self::unsupported_err())
        }
    }

    async fn mount_readonly_layer(
        &self,
        branch: &BranchStorageInfo,
        host_src: &Path,
        guest_dst_rel: &Path,
    ) -> Result<u64, SubstrateError> {
        if self.inner.is_none() {
            return Err(Self::unsupported_err());
        }
        #[cfg(target_os = "linux")]
        {
            let target = crate::fake::safe_join_under(&branch.merged_root, guest_dst_rel)?;
            std::fs::create_dir_all(&target)?;
            let t0 = std::time::Instant::now();
            crate::linux::overlay::hot_mount_readonly_dir(host_src, &target)?;
            Ok(t0.elapsed().as_micros() as u64)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (branch, host_src, guest_dst_rel);
            Err(Self::unsupported_err())
        }
    }

    async fn diff_workspace(
        &self,
        branch: &BranchStorageInfo,
    ) -> Result<Vec<WorkspaceDiffEntry>, SubstrateError> {
        if self.inner.is_none() {
            return Err(Self::unsupported_err());
        }
        crate::fake::compute_workspace_diff(&branch.family_baseline_path, &branch.workspace_dir)
    }

    async fn release_branch(
        &self,
        branch: &BranchStorageInfo,
    ) -> Result<Vec<String>, SubstrateError> {
        let Some(inner) = &self.inner else {
            return Err(Self::unsupported_err());
        };
        #[cfg(target_os = "linux")]
        {
            linux_dm::release_branch_impl(inner, branch).await
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (inner, branch);
            Err(Self::unsupported_err())
        }
    }

    async fn recover_branch(
        &self,
        branch: &BranchStorageInfo,
    ) -> Result<BranchStorageInfo, SubstrateError> {
        let Some(inner) = &self.inner else {
            return Err(Self::unsupported_err());
        };
        #[cfg(target_os = "linux")]
        {
            linux_dm::recover_branch_impl(inner, branch).await
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (inner, branch);
            Err(Self::unsupported_err())
        }
    }

    async fn drain_and_delete_generation(
        &self,
        permit: &GcPermit,
    ) -> Result<GcCompletionEvidence, SubstrateError> {
        let Some(inner) = &self.inner else {
            return Err(Self::unsupported_err());
        };
        #[cfg(target_os = "linux")]
        {
            linux_dm::drain_and_delete_impl(inner, permit).await
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (inner, permit);
            Err(Self::unsupported_err())
        }
    }
}

#[cfg(target_os = "linux")]
mod linux_dm {
    use super::*;
    use crate::fake::{copy_tree_overwrite, safe_join_under};
    use crate::linux::overlay::{
        current_mount, fsync_tree, hot_mount_readonly_dir, is_mount_point, read_effective_mount_options,
        restore_external_mounts, unmount_path,
    };
    use std::ffi::CString;
    use std::fs::{self, File, OpenOptions};
    use std::io;
    use std::os::fd::AsRawFd;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
    use std::process::Command;
    use std::time::Instant;

    // ------------------------------------------------------------------------
    // Direct Linux `/dev/mapper/control` ioctl fast path (zero `dmsetup` fork+exec)
    // ------------------------------------------------------------------------
    const DM_VERSION_MAJOR: u32 = 4;
    const DM_VERSION_MINOR: u32 = 0;
    const DM_VERSION_PATCHLEVEL: u32 = 0;
    const DM_IOCTL_STRUCT_SIZE: u32 = 312;
    const DM_BUF_SIZE: usize = 16 * 1024;
    const DM_DEV_CREATE_IOCTL: libc::c_ulong = 0xc138_fd03;
    const DM_DEV_REMOVE_IOCTL: libc::c_ulong = 0xc138_fd04;
    const DM_DEV_SUSPEND_IOCTL: libc::c_ulong = 0xc138_fd06;
    const DM_DEV_STATUS_IOCTL: libc::c_ulong = 0xc138_fd07;
    const DM_TABLE_LOAD_IOCTL: libc::c_ulong = 0xc138_fd09;
    const DM_TABLE_STATUS_IOCTL: libc::c_ulong = 0xc138_fd0c;
    const DM_TARGET_MSG_IOCTL: libc::c_ulong = 0xc138_fd0e;

    #[repr(C)]
    struct DmIoctlHeader {
        version: [u32; 3],
        data_size: u32,
        data_start: u32,
        target_count: u32,
        open_count: i32,
        flags: u32,
        event_nr: u32,
        padding: u32,
        dev: u64,
        name: [u8; 128],
        uuid: [u8; 129],
        data: [u8; 7],
    }

    #[repr(C)]
    struct DmTargetSpec {
        sector_start: u64,
        length: u64,
        status: i32,
        next: u32,
        target_type: [u8; 16],
    }

    #[repr(C, align(8))]
    struct DmIoctlBuf([u8; DM_BUF_SIZE]);

    impl DmIoctlBuf {
        fn new(dev_name: &str) -> Result<Self, SubstrateError> {
            let mut buf = Self([0u8; DM_BUF_SIZE]);
            let hdr = buf.header_mut();
            hdr.version = [DM_VERSION_MAJOR, DM_VERSION_MINOR, DM_VERSION_PATCHLEVEL];
            hdr.data_size = DM_BUF_SIZE as u32;
            hdr.data_start = DM_IOCTL_STRUCT_SIZE;
            let bytes = dev_name.as_bytes();
            if bytes.len() >= hdr.name.len() {
                return Err(SubstrateError::Mount(format!(
                    "dm device name '{dev_name}' exceeds 127 bytes"
                )));
            }
            hdr.name[..bytes.len()].copy_from_slice(bytes);
            Ok(buf)
        }

        fn header(&self) -> &DmIoctlHeader {
            // SAFETY: `DmIoctlBuf` is `align(8)` and `DM_BUF_SIZE >= size_of::<DmIoctlHeader>()`.
            unsafe { &*(self.0.as_ptr().cast::<DmIoctlHeader>()) }
        }

        fn header_mut(&mut self) -> &mut DmIoctlHeader {
            // SAFETY: `DmIoctlBuf` is `align(8)` and `DM_BUF_SIZE >= size_of::<DmIoctlHeader>()`.
            unsafe { &mut *(self.0.as_mut_ptr().cast::<DmIoctlHeader>()) }
        }
    }

    fn dm_control_fd() -> Result<i32, SubstrateError> {
        static CONTROL_FD: std::sync::OnceLock<Result<std::fs::File, String>> =
            std::sync::OnceLock::new();
        let res = CONTROL_FD.get_or_init(|| {
            OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(libc::O_CLOEXEC)
                .open("/dev/mapper/control")
                .map_err(|e| e.to_string())
        });
        match res {
            Ok(f) => Ok(f.as_raw_fd()),
            Err(e) => Err(SubstrateError::Mount(format!(
                "open /dev/mapper/control failed: {e}"
            ))),
        }
    }

    fn dm_ioctl_call(req: libc::c_ulong, buf: &mut DmIoctlBuf) -> Result<(), SubstrateError> {
        let fd = dm_control_fd()?;
        // SAFETY: Valid `/dev/mapper/control` fd and 8-byte aligned `dm_ioctl` buffer sized `DM_BUF_SIZE`.
        let rc = unsafe { libc::ioctl(fd, req, buf.0.as_mut_ptr()) };
        if rc != 0 {
            return Err(SubstrateError::Io(io::Error::last_os_error()));
        }
        Ok(())
    }

    fn decode_huge_dev(dev: u64) -> (u32, u32) {
        let major = ((dev >> 8) & 0xfff) as u32;
        let minor = ((dev & 0xff) | ((dev >> 12) & 0xfff00)) as u32;
        (major, minor)
    }

    fn dmsetup_bin() -> &'static Path {
        let p = Path::new("/usr/sbin/dmsetup");
        if p.exists() {
            p
        } else {
            Path::new("/sbin/dmsetup")
        }
    }

    fn mkfs_ext4_bin() -> &'static Path {
        let p = Path::new("/usr/sbin/mkfs.ext4");
        if p.exists() {
            p
        } else {
            Path::new("/sbin/mkfs.ext4")
        }
    }

    fn run_dmsetup(args: &[&str]) -> Result<String, SubstrateError> {
        let out = Command::new(dmsetup_bin()).args(args).output()?;
        if !out.status.success() {
            return Err(SubstrateError::Mount(format!(
                "dmsetup {} failed: {}",
                args.join(" "),
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    pub fn query_pool_status(pool_name: &str) -> Result<ThinPoolStatus, SubstrateError> {
        if let Ok(mut buf) = DmIoctlBuf::new(pool_name)
            && dm_ioctl_call(DM_TABLE_STATUS_IOCTL, &mut buf).is_ok()
        {
            let hdr = buf.header();
            let start = hdr.data_start as usize;
            let spec_sz = std::mem::size_of::<DmTargetSpec>();
            if hdr.target_count >= 1 && start + spec_sz < DM_BUF_SIZE {
                // SAFETY: `start` is 8-byte aligned (`312`) and bounds-checked.
                let spec = unsafe { &*(buf.0.as_ptr().add(start).cast::<DmTargetSpec>()) };
                let param_start = start + spec_sz;
                let param_end = buf.0[param_start..]
                    .iter()
                    .position(|&b| b == 0)
                    .map(|p| param_start + p)
                    .unwrap_or(DM_BUF_SIZE);
                let target_end = spec
                    .target_type
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(spec.target_type.len());
                let target_type = String::from_utf8_lossy(&spec.target_type[..target_end]);
                let params = String::from_utf8_lossy(&buf.0[param_start..param_end]);
                let line = format!(
                    "{} {} {target_type} {params}",
                    spec.sector_start, spec.length
                );
                if let Ok(parsed) = ThinPoolStatus::parse_dmsetup_status(pool_name, &line) {
                    return Ok(parsed);
                }
            }
        }
        let out = run_dmsetup(&["status", pool_name])?;
        let line = out.lines().next().unwrap_or("");
        ThinPoolStatus::parse_dmsetup_status(pool_name, line)
    }

    fn dm_pool_path(pool_name: &str) -> String {
        format!("/dev/mapper/{pool_name}")
    }

    fn dm_dev_name(pool_name: &str, thin_id: u32) -> String {
        format!("{pool_name}-t{thin_id}")
    }

    fn dm_dev_path(dm_name: &str) -> PathBuf {
        PathBuf::from(format!("/dev/mapper/{dm_name}"))
    }

    fn dm_message(pool_name: &str, msg: &str) -> Result<(), SubstrateError> {
        if dm_ioctl_message(pool_name, msg).is_ok() {
            return Ok(());
        }
        run_dmsetup(&["message", pool_name, "0", msg])?;
        Ok(())
    }

    fn dm_ioctl_message(pool_name: &str, msg: &str) -> Result<(), SubstrateError> {
        let mut buf = DmIoctlBuf::new(pool_name)?;
        let start = DM_IOCTL_STRUCT_SIZE as usize;
        let msg_bytes = msg.as_bytes();
        if start + 8 + msg_bytes.len() < DM_BUF_SIZE {
            // `struct dm_target_msg { u64 sector; char message[]; }`
            buf.0[start..start + 8].copy_from_slice(&0u64.to_ne_bytes());
            buf.0[start + 8..start + 8 + msg_bytes.len()].copy_from_slice(msg_bytes);
            buf.0[start + 8 + msg_bytes.len()] = 0;
            buf.header_mut().data_size =
                ((start + 8 + msg_bytes.len() + 1 + 7) & !7) as u32;
            return dm_ioctl_call(DM_TARGET_MSG_IOCTL, &mut buf);
        }
        Err(SubstrateError::Mount("dm message exceeds ioctl buffer".into()))
    }

    fn active_dm_device(name: &str) -> Result<Option<PathBuf>, SubstrateError> {
        let mut buf = DmIoctlBuf::new(name)?;
        match dm_ioctl_call(DM_DEV_STATUS_IOCTL, &mut buf) {
            Ok(()) => {
                let (major, minor) = decode_huge_dev(buf.header().dev);
                let path = PathBuf::from(format!("/dev/dm-{minor}"));
                let path = if path.try_exists()? { path } else { dm_dev_path(name) };
                let meta = fs::metadata(&path)?;
                if !meta.file_type().is_block_device() || meta.rdev() != libc::makedev(major, minor) {
                    return Err(SubstrateError::Mount(format!("wrong device node for dm mapping {name}")));
                }
                Ok(Some(path))
            }
            Err(SubstrateError::Io(err)) if err.raw_os_error() == Some(libc::ENXIO) => Ok(None),
            Err(err) => Err(err),
        }
    }

    fn dm_activate_thin(
        pool_name: &str,
        dm_name: &str,
        thin_id: u32,
        sectors: u64,
    ) -> Result<PathBuf, SubstrateError> {
        // Fast path: pure kernel `/dev/mapper/control` ioctl (`DM_DEV_CREATE` + `DM_TABLE_LOAD` + `DM_DEV_SUSPEND(resume)`)
        if let Ok(path) = dm_ioctl_activate_thin(pool_name, dm_name, thin_id, sectors) {
            return Ok(path);
        }
        let table = format!("0 {sectors} thin {} {thin_id}", dm_pool_path(pool_name));
        let _ = run_dmsetup(&[
            "create",
            dm_name,
            "--noudevsync",
            "--noudevrules",
            "--table",
            &table,
        ])?;
        let dev_path = dm_dev_path(dm_name);
        if !dev_path.exists() {
            let _ = run_dmsetup(&["mknodes", dm_name]);
        }
        Ok(dev_path)
    }

    fn dm_ioctl_activate_thin(
        pool_name: &str,
        dm_name: &str,
        thin_id: u32,
        sectors: u64,
    ) -> Result<PathBuf, SubstrateError> {
        // 1. DM_DEV_CREATE
        let mut create_buf = DmIoctlBuf::new(dm_name)?;
        create_buf.header_mut().data_size = DM_IOCTL_STRUCT_SIZE;
        dm_ioctl_call(DM_DEV_CREATE_IOCTL, &mut create_buf)?;
        let (major, minor) = decode_huge_dev(create_buf.header().dev);

        // 2. DM_TABLE_LOAD with `0 <sectors> thin /dev/mapper/<pool_name> <thin_id>`
        let mut load_buf = DmIoctlBuf::new(dm_name)?;
        let start = DM_IOCTL_STRUCT_SIZE as usize;
        let spec_sz = std::mem::size_of::<DmTargetSpec>();
        let params = format!("{} {thin_id}", dm_pool_path(pool_name));
        let param_bytes = params.as_bytes();
        let total = (start + spec_sz + param_bytes.len() + 1 + 7) & !7;
        if total > DM_BUF_SIZE {
            let _ = dm_ioctl_remove(dm_name);
            return Err(SubstrateError::Mount("dm table exceeds ioctl buffer".into()));
        }
        {
            let hdr = load_buf.header_mut();
            hdr.target_count = 1;
            hdr.data_size = total as u32;
        }
        let mut target_type = [0u8; 16];
        target_type[..4].copy_from_slice(b"thin");
        let spec = DmTargetSpec {
            sector_start: 0,
            length: sectors,
            status: 0,
            next: (total - start) as u32,
            target_type,
        };
        // SAFETY: `start` is 8-byte aligned and `start + spec_sz <= total <= DM_BUF_SIZE`.
        unsafe {
            std::ptr::write(load_buf.0.as_mut_ptr().add(start).cast::<DmTargetSpec>(), spec);
        }
        load_buf.0[start + spec_sz..start + spec_sz + param_bytes.len()]
            .copy_from_slice(param_bytes);
        load_buf.0[start + spec_sz + param_bytes.len()] = 0;
        if let Err(e) = dm_ioctl_call(DM_TABLE_LOAD_IOCTL, &mut load_buf) {
            let _ = dm_ioctl_remove(dm_name);
            return Err(e);
        }

        // 3. DM_DEV_SUSPEND with flags=0 => RESUME (activates loaded table!)
        let mut resume_buf = DmIoctlBuf::new(dm_name)?;
        resume_buf.header_mut().data_size = DM_IOCTL_STRUCT_SIZE;
        resume_buf.header_mut().flags = 0;
        if let Err(e) = dm_ioctl_call(DM_DEV_SUSPEND_IOCTL, &mut resume_buf) {
            let _ = dm_ioctl_remove(dm_name);
            return Err(e);
        }

        // 4. Resolve block device node without spawning `dmsetup mknodes`:
        //    Prefer `/dev/dm-<minor>` (created synchronously by kernel devtmpfs), or `mknod` `/dev/mapper/<dm_name>`.
        let dm_minor_path = PathBuf::from(format!("/dev/dm-{minor}"));
        if dm_minor_path.exists() {
            return Ok(dm_minor_path);
        }
        let mapper_path = dm_dev_path(dm_name);
        if !mapper_path.exists() {
            let c_path = CString::new(mapper_path.as_os_str().as_bytes())
                .map_err(|_| SubstrateError::Mount("invalid mapper path".into()))?;
            let dev_t = libc::makedev(major, minor);
            // SAFETY: Valid NUL-terminated path for block device node matching kernel dm major:minor.
            let _ = unsafe { libc::mknod(c_path.as_ptr(), libc::S_IFBLK | 0o600, dev_t) };
        }
        if mapper_path.exists() {
            Ok(mapper_path)
        } else {
            Err(SubstrateError::Mount(format!(
                "block device node missing for dm '{dm_name}' ({major}:{minor})"
            )))
        }
    }

    fn dm_ioctl_remove(dm_name: &str) -> Result<(), SubstrateError> {
        let mut buf = DmIoctlBuf::new(dm_name)?;
        buf.header_mut().data_size = DM_IOCTL_STRUCT_SIZE;
        dm_ioctl_call(DM_DEV_REMOVE_IOCTL, &mut buf)?;
        let mapper_path = dm_dev_path(dm_name);
        if mapper_path.exists() {
            let _ = fs::remove_file(&mapper_path);
        }
        Ok(())
    }

    fn dm_remove_if_exists(dm_name: &str) {
        if dm_ioctl_remove(dm_name).is_err() {
            let _ = run_dmsetup(&["remove", "--noudevsync", "--noudevrules", dm_name]);
        }
    }

    fn mount_ext4(dev: &Path, target: &Path) -> Result<String, SubstrateError> {
        fs::create_dir_all(target)?;
        let src_c = CString::new(dev.as_os_str().as_bytes())
            .map_err(|_| SubstrateError::Mount("invalid block device path".into()))?;
        let dst_c = CString::new(target.as_os_str().as_bytes())
            .map_err(|_| SubstrateError::Mount("invalid mount target path".into()))?;
        let fs_c = CString::new("ext4").map_err(|_| SubstrateError::Mount("invalid fs".into()))?;

        // SAFETY: Valid NUL-terminated C strings passed to Linux `mount(2)`.
        // Note: `rw` / `relatime` are `mountflags` (`MS_RELATIME`), NOT ext4 string data options.
        let rc = unsafe {
            libc::mount(
                src_c.as_ptr(),
                dst_c.as_ptr(),
                fs_c.as_ptr(),
                libc::MS_RELATIME,
                std::ptr::null(),
            )
        };
        if rc != 0 {
            return Err(SubstrateError::Mount(format!(
                "mount ext4 '{}' -> '{}' failed: {}",
                dev.display(),
                target.display(),
                io::Error::last_os_error()
            )));
        }
        read_effective_mount_options(target)
    }

    fn syncfs_dir(path: &Path) -> Result<(), SubstrateError> {
        let f = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
            .open(path)?;
        // SAFETY: `syncfs(fd)` flushes dirty buffers for the mounted filesystem containing `fd`.
        if unsafe { libc::syncfs(f.as_raw_fd()) } != 0 {
            return Err(SubstrateError::Io(io::Error::last_os_error()));
        }
        Ok(())
    }

    /// Optional RAII guard for suspending a live non-quiesced dm device (`--nolockfs` avoids
    /// double-freezing when `syncfs` has already flushed the quiesced filesystem).
    #[allow(dead_code)]
    struct DmSuspendGuard<'a> {
        dm_name: &'a str,
        active: bool,
    }

    #[allow(dead_code)]
    impl<'a> DmSuspendGuard<'a> {
        fn suspend(dm_name: &'a str) -> Result<Self, SubstrateError> {
            let _ = run_dmsetup(&[
                "suspend",
                "--nolockfs",
                "--noudevsync",
                "--noudevrules",
                dm_name,
            ])?;
            Ok(Self {
                dm_name,
                active: true,
            })
        }

        fn resume(mut self) -> Result<(), SubstrateError> {
            self.active = false;
            let _ = run_dmsetup(&["resume", "--noudevsync", "--noudevrules", self.dm_name])?;
            Ok(())
        }
    }

    impl Drop for DmSuspendGuard<'_> {
        fn drop(&mut self) {
            if self.active {
                let _ = run_dmsetup(&["resume", "--noudevsync", "--noudevrules", self.dm_name]);
            }
        }
    }

    fn next_id(inner: &DmThinInner, prefix: &str) -> String {
        let n = inner.seq.fetch_add(1, Ordering::SeqCst);
        format!("{prefix}_{n}_{}", uuid::Uuid::new_v4().simple())
    }

    fn ensure_image_base_thin(
        inner: &DmThinInner,
        image: &PreparedImage,
        sectors: u64,
    ) -> Result<u32, SubstrateError> {
        let cache_key = (image.manifest_digest.clone(), sectors);
        {
            let guard = inner
                .image_bases
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(&thin_id) = guard.get(&cache_key) {
                return Ok(thin_id);
            }
        }

        let base_thin_id = inner.next_thin_id.fetch_add(1, Ordering::SeqCst);
        dm_message(&inner.cfg.pool_name, &format!("create_thin {base_thin_id}"))?;
        let dm_name = format!("{}-base-{base_thin_id}", inner.cfg.pool_name);
        let dev_path = dm_activate_thin(&inner.cfg.pool_name, &dm_name, base_thin_id, sectors)?;

        // Format once as direct ext4 (skip journal & lazy init for ultra-fast thin snapshots)
        let mkfs_out = Command::new(mkfs_ext4_bin())
            .args([
                "-q",
                "-F",
                "-b",
                "4096",
                "-O",
                "^has_journal",
                "-E",
                "lazy_itable_init=0,nodiscard",
            ])
            .arg(&dev_path)
            .output()?;
        if !mkfs_out.status.success() {
            dm_remove_if_exists(&dm_name);
            let _ = dm_message(&inner.cfg.pool_name, &format!("delete {base_thin_id}"));
            return Err(SubstrateError::Mount(format!(
                "mkfs.ext4 on thin base failed: {}",
                String::from_utf8_lossy(&mkfs_out.stderr)
            )));
        }

        let stage_mnt = inner
            .cfg
            .root_dir
            .join("staging")
            .join(format!("base-{base_thin_id}"));
        let populate_res: Result<(), SubstrateError> = (|| {
            let _ = mount_ext4(&dev_path, &stage_mnt)?;
            // Apply OCI layers bottom-to-top into the base ext4 filesystem
            for lower in image.lower_dirs_top_first.iter().rev() {
                if lower.exists() {
                    copy_tree_overwrite(lower, &stage_mnt)?;
                }
            }
            fs::create_dir_all(stage_mnt.join("workspace"))?;
            fs::create_dir_all(stage_mnt.join("home/agent"))?;
            fs::create_dir_all(stage_mnt.join("tmp"))?;
            syncfs_dir(&stage_mnt)?;
            unmount_path(&stage_mnt)?;
            Ok(())
        })();

        let _ = fs::remove_dir_all(&stage_mnt);
        dm_remove_if_exists(&dm_name);

        if let Err(e) = populate_res {
            let _ = dm_message(&inner.cfg.pool_name, &format!("delete {base_thin_id}"));
            return Err(e);
        }

        inner
            .image_bases
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(cache_key, base_thin_id);
        Ok(base_thin_id)
    }

    pub async fn prepare_root_impl(
        inner: &Arc<DmThinInner>,
        capsule_id: &CapsuleId,
        spec: &CapsuleSpec,
        image: &PreparedImage,
    ) -> Result<BranchStorageInfo, SubstrateError> {
        let status = query_pool_status(&inner.cfg.pool_name)?;
        validate_thin_pool_watermarks(&status, &inner.cfg)?;

        let quota_mb = if spec.resources.disk_quota_mb == 0 {
            inner.cfg.default_volume_mb
        } else {
            spec.resources.disk_quota_mb
        };
        let sectors = quota_mb
            .checked_mul(2048)
            .ok_or_else(|| SubstrateError::Quota("disk_quota_mb sectors overflow".into()))?;

        let base_thin_id = ensure_image_base_thin(inner, image, sectors)?;
        let thin_id = inner.next_thin_id.fetch_add(1, Ordering::SeqCst);
        let dm_name = dm_dev_name(&inner.cfg.pool_name, thin_id);

        dm_message(
            &inner.cfg.pool_name,
            &format!("create_snap {thin_id} {base_thin_id}"),
        )?;
        let dev_path = match dm_activate_thin(&inner.cfg.pool_name, &dm_name, thin_id, sectors) {
            Ok(p) => p,
            Err(e) => {
                let _ = dm_message(&inner.cfg.pool_name, &format!("delete {thin_id}"));
                return Err(e);
            }
        };

        let gen_id = next_id(inner, "dmgen");
        let baseline_id = next_id(inner, "dmbase");
        let baseline_path = inner.cfg.root_dir.join("baselines").join(&baseline_id);
        let merged_root = inner.cfg.root_dir.join("mounts").join(&capsule_id.0);

        let effective_opts = match mount_ext4(&dev_path, &merged_root) {
            Ok(o) => o,
            Err(e) => {
                dm_remove_if_exists(&dm_name);
                let _ = dm_message(&inner.cfg.pool_name, &format!("delete {thin_id}"));
                return Err(e);
            }
        };

        let workspace_dir = merged_root.join("workspace");
        let home_dir = merged_root.join("home/agent");
        fs::create_dir_all(&workspace_dir)?;
        fs::create_dir_all(&home_dir)?;
        fs::create_dir_all(&baseline_path)?;
        copy_tree_overwrite(&workspace_dir, &baseline_path)?;
        fsync_tree(&baseline_path)?;

        for m in &spec.mounts {
            let target = safe_join_under(&merged_root, Path::new(&m.guest_path))?;
            fs::create_dir_all(&target)?;
            if m.read_only {
                hot_mount_readonly_dir(Path::new(&m.host_path), &target)?;
            } else {
                // Writable mount attached at acquire, blocks Fork deterministically
                let src_c = CString::new(m.host_path.as_bytes())
                    .map_err(|_| SubstrateError::Mount("invalid host_path".into()))?;
                let dst_c = CString::new(target.as_os_str().as_bytes())
                    .map_err(|_| SubstrateError::Mount("invalid guest_path".into()))?;
                // SAFETY: Valid NUL-terminated paths for bind mount.
                if unsafe {
                    libc::mount(
                        src_c.as_ptr(),
                        dst_c.as_ptr(),
                        std::ptr::null(),
                        libc::MS_BIND | libc::MS_REC,
                        std::ptr::null(),
                    )
                } != 0
                {
                    return Err(SubstrateError::Mount(format!(
                        "bind mount failed: {}",
                        io::Error::last_os_error()
                    )));
                }
            }
        }

        let after_status = query_pool_status(&inner.cfg.pool_name).unwrap_or(status);
        inner.journal.record_root_prepared(
            capsule_id,
            &baseline_id,
            &baseline_path,
            &gen_id,
            &dev_path,
            &merged_root,
            &effective_opts,
        )?;
        inner.journal.record_dm_thin_volume(
            &gen_id,
            &inner.cfg.pool_name,
            thin_id,
            &dm_name,
            after_status.transaction_id,
            sectors,
        )?;

        let info = BranchStorageInfo {
            capsule_id: capsule_id.clone(),
            generation_id: gen_id,
            family_baseline_id: baseline_id,
            family_baseline_path: baseline_path,
            lower_dirs_top_first: Vec::new(),
            upper_dir: merged_root.clone(),
            work_dir: merged_root.clone(),
            merged_root,
            workspace_dir,
            home_dir,
            effective_mount_options: effective_opts,
            readonly_mounts: spec.mounts.clone(),
            quota_volume_path: Some(dev_path),
            ancestor_generation_ids: Vec::new(),
            disk_quota_mb: quota_mb,
            dm_thin_id: Some(thin_id),
            dm_device_name: Some(dm_name),
        };
        inner
            .branches
            .write()
            .await
            .insert(capsule_id.clone(), info.clone());
        Ok(info)
    }

    pub async fn branch_many_impl(
        inner: &Arc<DmThinInner>,
        _fork_key: &ForkKey,
        parent: &BranchStorageInfo,
        child_ids: &[CapsuleId],
        _checkpoint: &DriverCheckpoint,
    ) -> Result<BranchedManyStorageResult, SubstrateError> {
        if child_ids.is_empty() {
            return Err(SubstrateError::InvalidPath(
                "branch_many_quiesced requires at least 1 child_id".into(),
            ));
        }
        for m in &parent.readonly_mounts {
            if !m.read_only {
                return Err(SubstrateError::WritableExternalMountBlocksFork(
                    m.guest_path.clone(),
                ));
            }
        }

        let status = query_pool_status(&inner.cfg.pool_name)?;
        validate_thin_pool_watermarks(&status, &inner.cfg)?;

        let parent_thin_id = parent.dm_thin_id.ok_or_else(|| {
            SubstrateError::Mount("parent branch missing dm_thin_id".into())
        })?;
        let _parent_dm_name = parent.dm_device_name.as_deref().ok_or_else(|| {
            SubstrateError::Mount("parent branch missing dm_device_name".into())
        })?;
        let sectors = parent.disk_quota_mb.max(1).saturating_mul(2048);

        // 1. O(1) Quiesced Cut: `CapsuleShim` already confirmed zero active writers, so `syncfs`
        //    flushes dirty ext4 buffers cleanly (~0.5ms) followed by instant `dm-thin` `create_snap`
        //    for all N children (~1.5ms each) without a 70ms `freeze_bdev` RCU stall!
        let t_seal = Instant::now();
        syncfs_dir(&parent.merged_root)?;
        let mut child_thin_ids = Vec::with_capacity(child_ids.len());
        for _ in child_ids {
            let cid_thin = inner.next_thin_id.fetch_add(1, Ordering::SeqCst);
            dm_message(
                &inner.cfg.pool_name,
                &format!("create_snap {cid_thin} {parent_thin_id}"),
            )?;
            child_thin_ids.push(cid_thin);
        }
        let sync_seal_us = t_seal.elapsed().as_micros() as u64;

        // 2. Activate & mount all N child thin volumes concurrently so kernel RCU grace periods
        //    inside `DM_TABLE_LOAD` coalesce across all children in `branch_many(N)`!
        let t_stage = Instant::now();
        let sealed_gen_id = parent.generation_id.clone();
        let mut new_ancestors = parent.ancestor_generation_ids.clone();
        new_ancestors.push(sealed_gen_id.clone());

        let mut activate_tasks = Vec::with_capacity(child_ids.len());
        for (child_id, &child_thin_id) in child_ids.iter().zip(child_thin_ids.iter()) {
            let child_id = child_id.clone();
            let child_gen = next_id(inner, "dmgen");
            let pool_name = inner.cfg.pool_name.clone();
            let child_dm = dm_dev_name(&pool_name, child_thin_id);
            let child_merged = inner.cfg.root_dir.join("mounts").join(&child_id.0);
            let ro_mounts = parent.readonly_mounts.clone();
            activate_tasks.push(tokio::task::spawn_blocking(move || {
                let child_dev = dm_activate_thin(&pool_name, &child_dm, child_thin_id, sectors)?;
                let child_opts = mount_ext4(&child_dev, &child_merged)?;
                for m in &ro_mounts {
                    let target = safe_join_under(&child_merged, Path::new(&m.guest_path))?;
                    fs::create_dir_all(&target)?;
                    hot_mount_readonly_dir(Path::new(&m.host_path), &target)?;
                }
                Ok::<_, SubstrateError>((
                    child_id,
                    child_gen,
                    child_thin_id,
                    child_dm,
                    child_dev,
                    child_merged,
                    child_opts,
                ))
            }));
        }

        let mut child_branches = Vec::with_capacity(child_ids.len());
        let mut journal_children = Vec::with_capacity(child_ids.len());
        let mut child_dm_meta = Vec::with_capacity(child_ids.len());
        for task in activate_tasks {
            let (child_id, child_gen, child_thin_id, child_dm, child_dev, child_merged, child_opts) =
                task.await.map_err(|e| {
                    SubstrateError::Mount(format!("dm-thin activate join error: {e}"))
                })??;
            journal_children.push((
                child_id.clone(),
                child_gen.clone(),
                child_dev.clone(),
                child_merged.clone(),
                child_opts.clone(),
            ));
            child_dm_meta.push((child_gen.clone(), child_thin_id, child_dm.clone()));
            child_branches.push(BranchStorageInfo {
                capsule_id: child_id,
                generation_id: child_gen,
                family_baseline_id: parent.family_baseline_id.clone(),
                family_baseline_path: parent.family_baseline_path.clone(),
                lower_dirs_top_first: Vec::new(),
                upper_dir: child_merged.clone(),
                work_dir: child_merged.clone(),
                merged_root: child_merged.clone(),
                workspace_dir: child_merged.join("workspace"),
                home_dir: child_merged.join("home/agent"),
                effective_mount_options: child_opts,
                readonly_mounts: parent.readonly_mounts.clone(),
                quota_volume_path: Some(child_dev),
                ancestor_generation_ids: new_ancestors.clone(),
                disk_quota_mb: parent.disk_quota_mb,
                dm_thin_id: Some(child_thin_id),
                dm_device_name: Some(child_dm),
            });
        }

        // 3. Persist all children + thin IDs + pool transaction_id in ONE atomic NodeOperationalJournal WAL FULL tx
        inner.journal.record_fork_many_branched_with_dm_thin(
            &parent.capsule_id,
            &sealed_gen_id,
            &parent.family_baseline_id,
            &parent.ancestor_generation_ids,
            None,
            &journal_children,
            &inner.cfg.pool_name,
            status.transaction_id,
            sectors,
            &child_dm_meta,
        )?;

        let mut branches = inner.branches.write().await;
        branches.insert(parent.capsule_id.clone(), parent.clone());
        for cb in &child_branches {
            branches.insert(cb.capsule_id.clone(), cb.clone());
        }
        let stage_mount_us = t_stage.elapsed().as_micros() as u64;

        Ok(BranchedManyStorageResult {
            sealed_generation_id: sealed_gen_id,
            sealed_layer_path: parent
                .quota_volume_path
                .clone()
                .unwrap_or_else(|| parent.merged_root.clone()),
            parent_branch: parent.clone(),
            child_branches,
            effective_mount_options: parent.effective_mount_options.clone(),
            timings_us: StorageBranchTimingsUs {
                sync_seal_us,
                stage_mount_us,
            },
        })
    }

    pub async fn release_branch_impl(
        inner: &Arc<DmThinInner>,
        branch: &BranchStorageInfo,
    ) -> Result<Vec<String>, SubstrateError> {
        let actual = current_mount(&branch.merged_root)?;
        if let Some(mount) = &actual {
            let name = branch.dm_device_name.as_deref().ok_or_else(|| SubstrateError::Mount("missing dm device identity".into()))?;
            let device = active_dm_device(name)?.ok_or_else(|| SubstrateError::Mount(format!("missing active dm device {name}")))?;
            if mount.fs_type != "ext4" || mount.root != "/" || fs::metadata(device)?.rdev() != fs::metadata(&branch.merged_root)?.dev() {
                return Err(SubstrateError::Mount(format!("cannot release unexpected mount at {}", branch.merged_root.display())));
            }
        }
        for m in branch.readonly_mounts.iter().rev() {
            if let Ok(target) = safe_join_under(&branch.merged_root, Path::new(&m.guest_path))
                && is_mount_point(&target)
            {
                let _ = unmount_path(&target);
            }
        }
        if actual.is_some() {
            unmount_path(&branch.merged_root)?;
        }
        if let Some(dm_name) = &branch.dm_device_name {
            dm_remove_if_exists(dm_name);
        }

        let mut gids: Vec<&str> = Vec::with_capacity(branch.ancestor_generation_ids.len() + 2);
        gids.push(&branch.generation_id);
        for anc in &branch.ancestor_generation_ids {
            gids.push(anc.as_str());
        }
        gids.push(&branch.family_baseline_id);
        let unpinned = inner
            .journal
            .record_branch_released(&branch.capsule_id, &gids)?;
        inner.branches.write().await.remove(&branch.capsule_id);
        Ok(unpinned)
    }

    pub async fn recover_branch_impl(
        inner: &Arc<DmThinInner>,
        branch: &BranchStorageInfo,
    ) -> Result<BranchStorageInfo, SubstrateError> {
        let volume = inner.journal.get_dm_thin_volume(&branch.generation_id)?
            .ok_or_else(|| SubstrateError::NotFound(format!("missing dm-thin generation {}", branch.generation_id)))?;
        if volume.pool_name != inner.cfg.pool_name
            || branch.dm_thin_id != Some(volume.thin_id)
            || branch.dm_device_name.as_deref() != Some(volume.dm_device_name.as_str())
            || volume.sectors != branch.disk_quota_mb.max(1).saturating_mul(2048)
            || !fs::symlink_metadata(&branch.family_baseline_path)?.is_dir()
        {
            return Err(SubstrateError::Mount(format!("dm-thin branch metadata disagrees with journal for {}", branch.capsule_id)));
        }
        // dm-N minors can change across boots; resolve the current device by its
        // kernel name even when the host has not materialized /dev/mapper symlinks.
        let device = match active_dm_device(&volume.dm_device_name)? {
            Some(path) => path,
            None => dm_activate_thin(&volume.pool_name, &volume.dm_device_name, volume.thin_id, volume.sectors)?,
        };
        let pool = fs::metadata(dm_pool_path(&volume.pool_name))?;
        let pool_id = format!("{}:{}", libc::major(pool.rdev()), libc::minor(pool.rdev()));
        let table = run_dmsetup(&["table", &volume.dm_device_name])?;
        let expected = format!("0 {} thin {} {}", volume.sectors, pool_id, volume.thin_id);
        if !pool.file_type().is_block_device() || table.split_whitespace().ne(expected.split_whitespace()) {
            return Err(SubstrateError::Mount(format!("active dm table disagrees with generation {}", branch.generation_id)));
        }
        let meta = fs::metadata(&device)?;
        if !meta.file_type().is_block_device() {
            return Err(SubstrateError::Mount(format!("{} is not a block device", device.display())));
        }
        if current_mount(&branch.merged_root)?.is_none() {
            mount_ext4(&device, &branch.merged_root)?;
        }
        let actual = current_mount(&branch.merged_root)?.ok_or_else(|| SubstrateError::Mount("missing restored ext4 mount".into()))?;
        if actual.fs_type != "ext4" || actual.root != "/" || actual.options.split(',').next() != Some("rw")
            || meta.rdev() != fs::metadata(&branch.merged_root)?.dev() {
            return Err(SubstrateError::Mount(format!("mounted filesystem is not generation {}", branch.generation_id)));
        }
        restore_external_mounts(branch)?;
        let mut restored = branch.clone();
        restored.effective_mount_options = actual.options;
        restored.quota_volume_path = Some(device);
        inner
            .branches
            .write()
            .await
            .insert(branch.capsule_id.clone(), restored.clone());
        Ok(restored)
    }

    pub async fn drain_and_delete_impl(
        inner: &Arc<DmThinInner>,
        permit: &GcPermit,
    ) -> Result<GcCompletionEvidence, SubstrateError> {
        let Some(storage_path) = inner.journal.begin_gc_drain(permit)? else {
            return inner.journal.record_deletion_complete(permit);
        };
        if let Some(rec) = inner.journal.get_dm_thin_volume(&permit.generation_id)? {
            if rec.pool_name != inner.cfg.pool_name || rec.dm_device_name != dm_dev_name(&rec.pool_name, rec.thin_id) {
                return Err(SubstrateError::GcDenied("thin volume belongs to a different pool or device".into()));
            }
            query_pool_status(&rec.pool_name)?;
            if active_dm_device(&rec.dm_device_name)?.is_some() {
                dm_ioctl_remove(&rec.dm_device_name)?;
            }
            // Replay after a crash between delete and journal commit. ENODATA is returned
            // by the thin metadata store for an ID which is already absent.
            match dm_ioctl_message(&rec.pool_name, &format!("delete {}", rec.thin_id)) {
                Ok(()) => {}
                Err(SubstrateError::Io(err)) if err.raw_os_error() == Some(libc::ENODATA) => {}
                Err(err) => return Err(err),
            }
        } else if permit.generation_id.starts_with("dmgen_") {
            return Err(SubstrateError::GcDenied("missing thin device identity for generation".into()));
        } else if storage_path.try_exists()? {
            fs::remove_dir_all(&storage_path)?;
        }
        inner.journal.record_deletion_complete(permit)
    }

    /// Helper for creating an ephemeral loopback-backed Linux kernel `dm-thin-pool` for
    /// real-kernel integration tests and dev qualification, tearing down all dm devices and loop
    /// attachments cleanly on `Drop`.
    pub struct LoopbackDmThinPool {
        pub pool_name: String,
        meta_loop: String,
        data_loop: String,
    }

    impl LoopbackDmThinPool {
        pub fn create(
            dir: &Path,
            pool_name: &str,
            data_mb: u64,
            meta_mb: u64,
        ) -> Result<Self, SubstrateError> {
            // Ensure dm-thin-pool kernel module is loaded
            let _ = Command::new("modprobe").arg("dm-thin-pool").output();

            let meta_img = dir.join(format!("{pool_name}-meta.img"));
            let data_img = dir.join(format!("{pool_name}-data.img"));
            {
                let f = File::create(&meta_img)?;
                f.set_len(meta_mb.max(4) * 1024 * 1024)?;
                f.sync_all()?;
            }
            {
                let f = File::create(&data_img)?;
                f.set_len(data_mb.max(64) * 1024 * 1024)?;
                f.sync_all()?;
            }

            let losetup = |img: &Path| -> Result<String, SubstrateError> {
                let out = Command::new("/usr/sbin/losetup")
                    .args(["-f", "--show"])
                    .arg(img)
                    .output()?;
                if !out.status.success() {
                    return Err(SubstrateError::Mount(format!(
                        "losetup failed: {}",
                        String::from_utf8_lossy(&out.stderr)
                    )));
                }
                Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
            };

            let meta_loop = losetup(&meta_img)?;
            let data_loop = match losetup(&data_img) {
                Ok(l) => l,
                Err(e) => {
                    let _ = Command::new("/usr/sbin/losetup").args(["-d", &meta_loop]).output();
                    return Err(e);
                }
            };

            let data_sectors = data_mb.max(64) * 2048;
            let table = format!(
                "0 {data_sectors} thin-pool {meta_loop} {data_loop} 128 0 1 skip_block_zeroing"
            );
            if let Err(e) = run_dmsetup(&["create", pool_name, "--noudevsync", "--table", &table]) {
                let _ = Command::new("/usr/sbin/losetup").args(["-d", &data_loop]).output();
                let _ = Command::new("/usr/sbin/losetup").args(["-d", &meta_loop]).output();
                return Err(e);
            }
            let _ = run_dmsetup(&["mknodes", pool_name]);

            Ok(Self {
                pool_name: pool_name.to_owned(),
                meta_loop,
                data_loop,
            })
        }
    }

    impl Drop for LoopbackDmThinPool {
        fn drop(&mut self) {
            // Remove any lingering thin devices belonging to this test pool first
            if let Ok(out) = run_dmsetup(&["ls"]) {
                let prefix = format!("{}-", self.pool_name);
                for line in out.lines() {
                    if let Some(name) = line.split_whitespace().next()
                        && name.starts_with(&prefix)
                    {
                        // Kernel reference release after umount can lag. The ephemeral
                        // test pool owns these mappings and must outlive their removal.
                        let _ = run_dmsetup(&["remove", "--retry", "--noudevsync", "--noudevrules", name]);
                    }
                }
            }
            let _ = run_dmsetup(&["remove", "--retry", "--noudevsync", "--noudevrules", &self.pool_name]);
            let _ = Command::new("/usr/sbin/losetup")
                .args(["-d", &self.data_loop])
                .output();
            let _ = Command::new("/usr/sbin/losetup")
                .args(["-d", &self.meta_loop])
                .output();
        }
    }
}

#[cfg(target_os = "linux")]
pub use linux_dm::LoopbackDmThinPool;
