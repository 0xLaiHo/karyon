use crate::SubstrateError;
use crate::backend::{
    BranchStorageInfo, BranchedManyStorageResult, BranchedStorageResult, StorageBackend,
    StorageBackendKind, StorageBranchTimingsUs, WorkspaceDiffEntry,
};
use crate::fake::{compute_workspace_diff, copy_tree_overwrite, safe_join_under};
use crate::journal::NodeOperationalJournal;
use crate::volume_pool::{AllocatedWritableRoot, QuotaBackingMode, VolumePool};
use async_trait::async_trait;
use karyon_oci::PreparedImage;
use karyon_schema::{
    CapsuleId, CapsuleSpec, DriverCheckpoint, ExtraMountSpec, ForkKey, GcCompletionEvidence,
    GcPermit,
};
use std::collections::HashMap;
use std::ffi::{CString, OsString};
use std::fs::{self, File};
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;
use tokio::sync::RwLock;

#[path = "overlay_recovery.rs"]
mod recovery;
pub(crate) use recovery::restore_external_mounts;

/// Real Linux `OverlayFsBackend` implementing ADR-0012:
/// - Explicitly mounts every managed writable generation with `index=off`.
/// - Reads actual kernel-effective mount options from `/proc/self/mountinfo`.
/// - Seals GenN upper dir as Gen(N+1) top lower dir with separate new upper/work dirs for parent
///   and child.
/// - Mounts cached read-only Capability layers via `open_tree(OPEN_TREE_CLONE)` +
///   `mount_setattr(MOUNT_ATTR_RDONLY | MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV)` + `move_mount`.
pub struct OverlayFsBackend {
    root_dir: PathBuf,
    journal: Arc<NodeOperationalJournal>,
    volume_pool: VolumePool,
    branches: RwLock<HashMap<CapsuleId, BranchStorageInfo>>,
    allocated_volumes: RwLock<HashMap<String, AllocatedWritableRoot>>,
    seq: AtomicU64,
}

impl OverlayFsBackend {
    pub fn new(
        root_dir: PathBuf,
        journal: Arc<NodeOperationalJournal>,
        quota_mode: QuotaBackingMode,
    ) -> Result<Self, SubstrateError> {
        fs::create_dir_all(root_dir.join("generations"))?;
        fs::create_dir_all(root_dir.join("baselines"))?;
        fs::create_dir_all(root_dir.join("branches"))?;
        fs::create_dir_all(root_dir.join("empty-lower"))?;
        let volume_pool = VolumePool::new(root_dir.join("volumes"), quota_mode)?;
        Ok(Self {
            root_dir,
            journal,
            volume_pool,
            branches: RwLock::new(HashMap::new()),
            allocated_volumes: RwLock::new(HashMap::new()),
            seq: AtomicU64::new(1),
        })
    }

    pub fn journal(&self) -> &Arc<NodeOperationalJournal> {
        &self.journal
    }

    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    pub fn generation_path(&self, generation_id: &str) -> PathBuf {
        self.root_dir.join("generations").join(generation_id)
    }

    pub async fn get_branch(&self, id: &CapsuleId) -> Option<BranchStorageInfo> {
        self.branches.read().await.get(id).cloned()
    }

    fn next_id(&self, prefix: &str) -> String {
        let n = self.seq.fetch_add(1, Ordering::SeqCst);
        format!("{prefix}_{n}_{}", uuid::Uuid::new_v4().simple())
    }

    fn mount_overlay_explicit(
        lower_dirs_top_first: &[PathBuf],
        upper_dir: &Path,
        work_dir: &Path,
        merged_dir: &Path,
        index_on: bool,
    ) -> Result<String, SubstrateError> {
        fs::create_dir_all(work_dir)?;
        if let Some(parent) = upper_dir.parent() {
            fs::create_dir_all(parent)?;
        }
        // Overlay exposes the upper inode as the guest's /. Its parent belongs to the Node.
        match fs::create_dir(upper_dir) {
            Ok(()) => {
                let upper = super::workspace_file::directory_at(upper_dir, Path::new(""), false)?;
                upper.set_permissions(fs::Permissions::from_mode(0o755))?;
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e.into()),
        }
        fs::create_dir_all(merged_dir)?;

        let index_opt = if index_on { "index=on" } else { "index=off" };
        attach_overlay(
            lower_dirs_top_first,
            upper_dir,
            work_dir,
            merged_dir,
            index_opt,
        )?;

        let effective = read_effective_mount_options(merged_dir).inspect_err(|_| {
            let _ = unmount_path(merged_dir);
        })?;
        if !index_on && effective.split(',').any(|o| o == "index=on") {
            let _ = unmount_path(merged_dir);
            return Err(SubstrateError::Mount(format!(
                "kernel unexpectedly enabled index=on despite explicit index=off: {effective}"
            )));
        }
        Ok(effective)
    }

    /// Exposed exclusively for the Task 4A `index=off` vs `index=on` hard-link regression control.
    /// Production code ALWAYS passes `index=off`.
    pub fn mount_overlay_for_index_control_test(
        lower_dirs_top_first: &[PathBuf],
        upper_dir: &Path,
        work_dir: &Path,
        merged_dir: &Path,
        index_on: bool,
    ) -> Result<String, SubstrateError> {
        Self::mount_overlay_explicit(lower_dirs_top_first, upper_dir, work_dir, merged_dir, index_on)
    }

    fn mount_extra_readonly_mounts(
        merged_root: &Path,
        mounts: &[ExtraMountSpec],
    ) -> Result<(), SubstrateError> {
        for m in mounts {
            if !m.read_only {
                return Err(SubstrateError::WritableExternalMountBlocksFork(
                    m.guest_path.clone(),
                ));
            }
            let target = safe_join_under(merged_root, Path::new(&m.guest_path))?;
            fs::create_dir_all(&target)?;
            hot_mount_readonly_dir(Path::new(&m.host_path), &target)?;
        }
        Ok(())
    }

    fn unmount_extra_mounts(merged_root: &Path, mounts: &[ExtraMountSpec]) {
        for m in mounts.iter().rev() {
            if let Ok(target) = safe_join_under(merged_root, Path::new(&m.guest_path))
                && is_mount_point(&target)
            {
                let _ = unmount_path(&target);
            }
        }
    }
}

// fsopen returns one diagnostic per read and ENODATA as soon as the queue is empty.
fn mount_context_error(fsfd: &OwnedFd, op: &str, target: &Path, err: rustix::io::Errno) -> String {
    let mut message = format!("overlay {op} for {} failed: {err}", target.display());
    let mut buf = [0u8; 8192];
    while let Ok(n) = rustix::io::read(fsfd, &mut buf[..]) {
        if n == 0 {
            break;
        }
        message.push_str(": ");
        message.push_str(String::from_utf8_lossy(&buf[..n]).trim_end());
    }
    message
}

fn attach_overlay(
    lowers: &[PathBuf],
    upper: &Path,
    work: &Path,
    target: &Path,
    index_opt: &str,
) -> Result<(), SubstrateError> {
    use rustix::fs::CWD;
    use rustix::io::Errno;
    use rustix::mount::{
        FsMountFlags, FsOpenFlags, MountAttrFlags, MountFlags, MoveMountFlags, fsconfig_create,
        fsconfig_set_string, fsmount, fsopen, mount, move_mount,
    };

    let fsfd = fsopen("overlay", FsOpenFlags::FSOPEN_CLOEXEC).map_err(|e| {
        SubstrateError::Mount(format!(
            "fsopen(overlay) for {} failed: {e}",
            target.display()
        ))
    })?;
    let failure = |op: &str, e| SubstrateError::Mount(mount_context_error(&fsfd, op, target, e));
    fsconfig_set_string(&fsfd, "source", "overlay").map_err(|e| failure("fsconfig(source)", e))?;
    // Each lowerdir+ goes underneath the previous one. Once one succeeds, a later
    // failure is an error with that layer, not a kernel missing lowerdir+ support.
    for (i, lower) in lowers.iter().enumerate() {
        if let Err(e) = fsconfig_set_string(&fsfd, "lowerdir+", lower.as_path()) {
            let op = format!("fsconfig(lowerdir+={})", lower.display());
            let reason = mount_context_error(&fsfd, &op, target, e);
            if i != 0 || !matches!(e, Errno::INVAL | Errno::OPNOTSUPP) {
                return Err(SubstrateError::Mount(reason));
            }
            // A joined list can exceed fsconfig's per-string limit even below one page.
            let data = legacy_overlay_options(lowers, upper, work, index_opt)
                .map_err(|err| SubstrateError::Mount(format!("{reason}. {err}")))?;
            return mount(
                "overlay",
                target,
                "overlay",
                MountFlags::empty(),
                data.as_c_str(),
            )
            .map_err(|err| SubstrateError::Mount(format!("{reason}. Legacy mount failed: {err}")));
        }
    }
    fsconfig_set_string(&fsfd, "upperdir", upper).map_err(|e| failure("fsconfig(upperdir)", e))?;
    fsconfig_set_string(&fsfd, "workdir", work).map_err(|e| failure("fsconfig(workdir)", e))?;
    fsconfig_set_string(&fsfd, "index", index_opt.trim_start_matches("index="))
        .map_err(|e| failure("fsconfig(index)", e))?;
    fsconfig_create(&fsfd).map_err(|e| failure("fsconfig(CREATE)", e))?;
    let mfd = fsmount(
        &fsfd,
        FsMountFlags::FSMOUNT_CLOEXEC,
        MountAttrFlags::empty(),
    )
    .map_err(|e| failure("fsmount", e))?;
    move_mount(
        &mfd,
        "",
        CWD,
        target,
        MoveMountFlags::MOVE_MOUNT_F_EMPTY_PATH,
    )
    .map_err(|e| failure("move_mount", e))
}

fn legacy_overlay_options(
    lowers: &[PathBuf],
    upper: &Path,
    work: &Path,
    index_opt: &str,
) -> Result<CString, String> {
    let mut data = OsString::from("lowerdir=");
    for (i, lower) in lowers.iter().enumerate() {
        if i != 0 {
            data.push(":");
        }
        data.push(lower);
    }
    data.push(",upperdir=");
    data.push(upper);
    data.push(",workdir=");
    data.push(work);
    data.push(",");
    data.push(index_opt);
    if data.len() > 4000 {
        return Err(format!(
            "overlay options are {} bytes, exceeding the 4000-byte safety bound for the \
             4096-byte kernel mount(2) limit. Linux 6.8+ with lowerdir+ is required",
            data.len()
        ));
    }
    // Never reinterpret a path as extra mount options or additional layers.
    let ambiguous = |p: &Path| {
        let bytes = p.as_os_str().as_bytes();
        bytes.contains(&b',') || bytes.contains(&b'\\')
    };
    if ambiguous(upper)
        || ambiguous(work)
        || lowers
            .iter()
            .any(|p| ambiguous(p) || p.as_os_str().as_bytes().contains(&b':'))
    {
        return Err("ambiguous path in legacy overlay options".into());
    }
    CString::new(data.as_bytes()).map_err(|_| "invalid overlay mount options".into())
}

#[async_trait]
impl StorageBackend for OverlayFsBackend {
    #[cfg(target_os = "linux")]
    async fn current_branch(&self, id: &CapsuleId) -> Option<BranchStorageInfo> {
        self.get_branch(id).await
    }

    fn kind(&self) -> StorageBackendKind {
        StorageBackendKind::OverlayFs
    }

    fn supports_hard_disk_quota(&self) -> bool {
        !matches!(self.volume_pool.mode(), QuotaBackingMode::DirectoryTracked)
    }

    async fn prepare_root(
        &self,
        capsule_id: &CapsuleId,
        spec: &CapsuleSpec,
        image: &PreparedImage,
    ) -> Result<BranchStorageInfo, SubstrateError> {
        let gen_id = self.next_id("gen");
        let baseline_id = self.next_id("base");
        let baseline_path = self.root_dir.join("baselines").join(&baseline_id);
        let gen_dir = self.root_dir.join("generations").join(&gen_id);
        let merged_root = self.root_dir.join("branches").join(&capsule_id.0).join("merged");

        let alloc = self
            .volume_pool
            .allocate_writable_root(&gen_id, spec.resources.disk_quota_mb)?;
        let (upper_dir, work_dir, quota_vol_path) = match &alloc.backing_mode {
            QuotaBackingMode::DirectoryTracked => {
                (gen_dir.join("upper"), gen_dir.join("work"), None)
            }
            QuotaBackingMode::SparseExt4Loop => (
                alloc.mount_dir.join("upper"),
                alloc.mount_dir.join("work"),
                alloc.image_file.clone(),
            ),
            QuotaBackingMode::XfsProjectQuota { .. } => (
                alloc.mount_dir.join("upper"),
                alloc.mount_dir.join("work"),
                Some(alloc.mount_dir.clone()),
            ),
        };
        fs::create_dir_all(&baseline_path)?;
        let mut lowers = image.lower_dirs_top_first.clone();
        if lowers.is_empty() {
            lowers.push(self.root_dir.join("empty-lower"));
        }

        let effective_opts =
            Self::mount_overlay_explicit(&lowers, &upper_dir, &work_dir, &merged_root, false)?;

        let workspace_dir = merged_root.join("workspace");
        let home_dir = merged_root.join("home/agent");
        super::workspace_file::directory_at(&merged_root, Path::new("workspace"), true)?;
        super::workspace_file::directory_at(&merged_root, Path::new("home/agent"), true)?;

        // Copy initial workspace files into the immutable family baseline for hook-free diff.
        copy_tree_overwrite(&workspace_dir, &baseline_path)?;
        fsync_tree(&baseline_path)?;

        // Attach external read-only mounts (writable external mounts are allowed at acquire,
        // and deterministically reject Fork later before touching parent).
        for m in &spec.mounts {
            let target = safe_join_under(&merged_root, Path::new(&m.guest_path))?;
            fs::create_dir_all(&target)?;
            if m.read_only {
                hot_mount_readonly_dir(Path::new(&m.host_path), &target)?;
            } else {
                bind_mount_rw(Path::new(&m.host_path), &target)?;
            }
        }

        self.journal.record_root_prepared(
            capsule_id,
            &baseline_id,
            &baseline_path,
            &gen_id,
            if matches!(alloc.backing_mode, QuotaBackingMode::DirectoryTracked) { &gen_dir } else { &alloc.mount_dir },
            &merged_root,
            &effective_opts,
        )?;

        if !matches!(alloc.backing_mode, QuotaBackingMode::DirectoryTracked) {
            self.allocated_volumes
                .write()
                .await
                .insert(gen_id.clone(), alloc);
        }

        let info = BranchStorageInfo {
            capsule_id: capsule_id.clone(),
            generation_id: gen_id,
            family_baseline_id: baseline_id,
            family_baseline_path: baseline_path,
            lower_dirs_top_first: lowers,
            upper_dir,
            work_dir,
            merged_root,
            workspace_dir,
            home_dir,
            effective_mount_options: effective_opts,
            readonly_mounts: spec.mounts.clone(),
            quota_volume_path: quota_vol_path,
            ancestor_generation_ids: Vec::new(),
            disk_quota_mb: spec.resources.disk_quota_mb,
            dm_thin_id: None,
            dm_device_name: None,
        };
        self.branches
            .write()
            .await
            .insert(capsule_id.clone(), info.clone());
        Ok(info)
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
            SubstrateError::Mount("overlay branch_many returned empty child list".into())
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
        // Reject EVERY writable external mount before mutating parent.
        for m in &parent.readonly_mounts {
            if !m.read_only {
                return Err(SubstrateError::WritableExternalMountBlocksFork(
                    m.guest_path.clone(),
                ));
            }
        }

        let cut = crate::journal::PendingOverlayCut {
            sealed_generation: parent.generation_id.clone(),
            next_generation: self.next_id("gen"),
            children: child_ids.iter().map(|id| (id.clone(), self.next_id("gen"))).collect(),
        };
        self.journal.begin_overlay_cut(&parent.capsule_id, &cut)?;
        let t_seal = Instant::now();
        // 1. Synchronize all writable files and directories in the parent's current upper layer.
        fsync_tree(&parent.upper_dir)?;

        // 2. Unmount submounts then parent's old merged root strictly without MNT_DETACH so any
        //    un-drained writer FD triggers EBUSY rather than silently sealing a live writer.
        Self::unmount_extra_mounts(&parent.merged_root, &parent.readonly_mounts);
        if is_mount_point(&parent.merged_root) {
            unmount_path(&parent.merged_root)?;
        }

        // 3. Seal parent's old upper_dir ONCE as the top read-only lower layer for Gen(N+1).
        let sealed_gen_id = parent.generation_id.clone();
        let sealed_layer_path = parent.upper_dir.clone();
        let sync_seal_us = t_seal.elapsed().as_micros() as u64;

        let t_stage = Instant::now();
        let quota_mb = parent.disk_quota_mb.max(1);
        let alloc_slot = |gen_id: &str| -> Result<(PathBuf, PathBuf, PathBuf, Option<PathBuf>, Option<AllocatedWritableRoot>), SubstrateError> {
            let gen_dir = self.root_dir.join("generations").join(gen_id);
            let alloc = self.volume_pool.allocate_writable_root(gen_id, quota_mb)?;
            match &alloc.backing_mode {
                QuotaBackingMode::DirectoryTracked => {
                    Ok((gen_dir.clone(), gen_dir.join("upper"), gen_dir.join("work"), None, None))
                }
                QuotaBackingMode::SparseExt4Loop => Ok((
                    alloc.mount_dir.clone(),
                    alloc.mount_dir.join("upper"),
                    alloc.mount_dir.join("work"),
                    alloc.image_file.clone(),
                    Some(alloc),
                )),
                QuotaBackingMode::XfsProjectQuota { .. } => Ok((
                    alloc.mount_dir.clone(),
                    alloc.mount_dir.join("upper"),
                    alloc.mount_dir.join("work"),
                    Some(alloc.mount_dir.clone()),
                    Some(alloc),
                )),
            }
        };

        let mut new_lowers = Vec::with_capacity(parent.lower_dirs_top_first.len() + 1);
        new_lowers.push(sealed_layer_path.clone());
        new_lowers.extend(parent.lower_dirs_top_first.clone());

        let mut new_ancestors = parent.ancestor_generation_ids.clone();
        new_ancestors.push(sealed_gen_id.clone());

        // 4. Re-mount parent on its fresh writable generation
        let parent_next_gen = cut.next_generation;
        let (parent_gen_dir, parent_upper, parent_work, parent_qvol, parent_alloc) =
            alloc_slot(&parent_next_gen)?;
        let parent_opts = Self::mount_overlay_explicit(
            &new_lowers,
            &parent_upper,
            &parent_work,
            &parent.merged_root,
            false,
        )?;
        Self::mount_extra_readonly_mounts(&parent.merged_root, &parent.readonly_mounts)?;

        // 5. Mount all N independent children sharing the single sealed lower layer!
        let mut child_branches = Vec::with_capacity(child_ids.len());
        let mut journal_children = Vec::with_capacity(child_ids.len());
        let mut new_allocs: Vec<(String, AllocatedWritableRoot)> = Vec::new();
        if let Some(a) = parent_alloc {
            new_allocs.push((parent_next_gen.clone(), a));
        }

        for (child_id, child_gen) in &cut.children {
            let (child_gen_dir, child_upper, child_work, child_qvol, child_alloc) =
                alloc_slot(child_gen)?;
            let child_merged = self.root_dir.join("branches").join(&child_id.0).join("merged");
            let child_opts = Self::mount_overlay_explicit(
                &new_lowers,
                &child_upper,
                &child_work,
                &child_merged,
                false,
            )?;
            Self::mount_extra_readonly_mounts(&child_merged, &parent.readonly_mounts)?;

            if let Some(a) = child_alloc {
                new_allocs.push((child_gen.clone(), a));
            }
            journal_children.push((
                child_id.clone(),
                child_gen.clone(),
                child_gen_dir,
                child_merged.clone(),
                child_opts.clone(),
            ));
            child_branches.push(BranchStorageInfo {
                capsule_id: child_id.clone(),
                generation_id: child_gen.clone(),
                family_baseline_id: parent.family_baseline_id.clone(),
                family_baseline_path: parent.family_baseline_path.clone(),
                lower_dirs_top_first: new_lowers.clone(),
                upper_dir: child_upper,
                work_dir: child_work,
                merged_root: child_merged.clone(),
                workspace_dir: child_merged.join("workspace"),
                home_dir: child_merged.join("home/agent"),
                effective_mount_options: child_opts,
                readonly_mounts: parent.readonly_mounts.clone(),
                quota_volume_path: child_qvol,
                ancestor_generation_ids: new_ancestors.clone(),
                disk_quota_mb: parent.disk_quota_mb,
                dm_thin_id: None,
                dm_device_name: None,
            });
        }

        let parent_branch = BranchStorageInfo {
            capsule_id: parent.capsule_id.clone(),
            generation_id: parent_next_gen,
            family_baseline_id: parent.family_baseline_id.clone(),
            family_baseline_path: parent.family_baseline_path.clone(),
            lower_dirs_top_first: new_lowers,
            upper_dir: parent_upper,
            work_dir: parent_work,
            merged_root: parent.merged_root.clone(),
            workspace_dir: parent.merged_root.join("workspace"),
            home_dir: parent.merged_root.join("home/agent"),
            effective_mount_options: parent_opts.clone(),
            readonly_mounts: parent.readonly_mounts.clone(),
            quota_volume_path: parent_qvol,
            ancestor_generation_ids: new_ancestors,
            disk_quota_mb: parent.disk_quota_mb,
            dm_thin_id: None,
            dm_device_name: None,
        };

        // Keep the descriptor used at daemon startup in the same commit as the
        // physical generation transition. Later Node receipts add the child lifecycle.
        self.journal.commit_overlay_generations(
            &parent.capsule_id,
            &sealed_gen_id,
            &parent.family_baseline_id,
            &parent.ancestor_generation_ids,
            Some((&parent_branch.generation_id, &parent_gen_dir, &parent.merged_root, &parent_opts)),
            &journal_children,
            Some(&parent_branch),
        )?;

        if !new_allocs.is_empty() {
            self.allocated_volumes.write().await.extend(new_allocs);
        }

        let mut branches = self.branches.write().await;
        branches.insert(parent.capsule_id.clone(), parent_branch.clone());
        for cb in &child_branches {
            branches.insert(cb.capsule_id.clone(), cb.clone());
        }

        let stage_mount_us = t_stage.elapsed().as_micros() as u64;
        Ok(BranchedManyStorageResult {
            sealed_generation_id: sealed_gen_id,
            sealed_layer_path,
            parent_branch,
            child_branches,
            effective_mount_options: parent_opts,
            timings_us: StorageBranchTimingsUs {
                sync_seal_us,
                stage_mount_us,
            },
        })
    }

    async fn mount_readonly_layer(
        &self,
        branch: &BranchStorageInfo,
        host_src: &Path,
        guest_dst_rel: &Path,
    ) -> Result<u64, SubstrateError> {
        let target = safe_join_under(&branch.merged_root, guest_dst_rel)?;
        fs::create_dir_all(&target)?;
        let t0 = Instant::now();
        hot_mount_readonly_dir(host_src, &target)?;
        Ok(t0.elapsed().as_micros() as u64)
    }

    async fn diff_workspace(
        &self,
        branch: &BranchStorageInfo,
    ) -> Result<Vec<WorkspaceDiffEntry>, SubstrateError> {
        compute_workspace_diff(&branch.family_baseline_path, &branch.workspace_dir)
    }

    async fn release_branch(
        &self,
        branch: &BranchStorageInfo,
    ) -> Result<Vec<String>, SubstrateError> {
        // A missing mount permits a release replay. An ambiguous or different
        // live mount cannot authorize unpinning the recorded storage layers.
        if let Some(actual) = current_mount(&branch.merged_root)? {
            if !recovery::matches_layers(&actual, &branch.upper_dir, &branch.work_dir, &branch.lower_dirs_top_first) {
                return Err(SubstrateError::Mount(format!("cannot release unexpected mount at {}", branch.merged_root.display())));
            }
            unmount_all_under(&branch.merged_root);
            unmount_path(&branch.merged_root)?;
        }

        if let Some(alloc) = self
            .allocated_volumes
            .write()
            .await
            .remove(&branch.generation_id)
        {
            let _ = self.volume_pool.release_writable_root(&alloc);
        }

        let mut gids: Vec<&str> = Vec::with_capacity(branch.ancestor_generation_ids.len() + 2);
        gids.push(&branch.generation_id);
        for anc in &branch.ancestor_generation_ids {
            gids.push(anc.as_str());
        }
        gids.push(&branch.family_baseline_id);
        let unpinned = self
            .journal
            .record_branch_released(&branch.capsule_id, &gids)?;
        self.branches.write().await.remove(&branch.capsule_id);
        Ok(unpinned)
    }

    async fn recover_branch(
        &self,
        branch: &BranchStorageInfo,
    ) -> Result<BranchStorageInfo, SubstrateError> {
        let recovered = self.restore_overlay(branch)?;
        if let QuotaBackingMode::XfsProjectQuota { backing_mount } = self.volume_pool.mode() {
            let slot = self.slot_root(&branch.generation_id);
            let (project_id, inherit) = super::xfs_quota::get_path_project_id(&slot)?;
            let (_, hard_limit) = super::xfs_quota::get_project_quota_usage(backing_mount, project_id)?;
            if !inherit || project_id == 0 || hard_limit != branch.disk_quota_mb.max(1).saturating_mul(1 << 20) {
                return Err(SubstrateError::Quota(format!("quota mismatch on recovered slot {}", slot.display())));
            }
            self.allocated_volumes.write().await.insert(branch.generation_id.clone(), AllocatedWritableRoot {
                backing_mode: self.volume_pool.mode().clone(),
                disk_quota_mb: branch.disk_quota_mb,
                mount_dir: slot,
                image_file: None,
                project_id: Some(project_id),
            });
        }
        self.branches
            .write()
            .await
            .insert(recovered.capsule_id.clone(), recovered.clone());
        Ok(recovered)
    }

    async fn drain_and_delete_generation(
        &self,
        permit: &GcPermit,
    ) -> Result<GcCompletionEvidence, SubstrateError> {
        if let Some(storage_path) = self.journal.begin_gc_drain(permit)? {
            if permit.generation_id.starts_with("gen_") {
                let record = self.journal.get_generation(&permit.generation_id)?
                    .ok_or_else(|| SubstrateError::NotFound(permit.generation_id.clone()))?;
                let slot = self.slot_root(&permit.generation_id);
                // Older XFS roots recorded the directory-mode location in storage_path.
                // The actual upper in mount_options still identifies the allocated quota slot.
                let upper = record.effective_mount_options.split(',').find_map(|o| o.strip_prefix("upperdir="))
                    .map(unescape_mountinfo_path).map(PathBuf::from);
                if upper.as_deref() != Some(slot.join("upper").as_path()) {
                    return Err(SubstrateError::GcDenied("recorded OverlayFS backing slot differs from configured pool".into()));
                }
                self.discard_slot(&permit.generation_id)?;
                self.allocated_volumes.write().await.remove(&permit.generation_id);
            } else if storage_path.try_exists()? {
                fs::remove_dir_all(&storage_path)?;
            }
        }
        self.journal.record_deletion_complete(permit)
    }
}

/// Mounts `host_src` read-only (`RDONLY | NOSUID | NODEV`) onto `target` using the modern Linux
/// mount API: `open_tree(OPEN_TREE_CLONE)` + `mount_setattr` + `move_mount` (<1ms target).
pub fn hot_mount_readonly_dir(host_src: &Path, target: &Path) -> Result<(), SubstrateError> {
    use rustix::fs::CWD;
    use rustix::mount::{MoveMountFlags, OpenTreeFlags, move_mount, open_tree};
    use std::os::fd::AsRawFd;

    #[repr(C)]
    struct KernelMountAttr {
        attr_set: u64,
        attr_clr: u64,
        propagation: u64,
        userns_fd: u64,
    }
    const MOUNT_ATTR_RDONLY: u64 = 0x0000_0001;
    const MOUNT_ATTR_NOSUID: u64 = 0x0000_0002;
    const MOUNT_ATTR_NODEV: u64 = 0x0000_0004;
    const AT_RECURSIVE: libc::c_uint = 0x8000;

    let tree_fd = open_tree(
        CWD,
        host_src,
        OpenTreeFlags::OPEN_TREE_CLONE
            | OpenTreeFlags::OPEN_TREE_CLOEXEC
            | OpenTreeFlags::AT_RECURSIVE,
    )
    .map_err(|e| {
        SubstrateError::Mount(format!("open_tree({}) failed: {e}", host_src.display()))
    })?;

    let attr = KernelMountAttr {
        attr_set: MOUNT_ATTR_RDONLY | MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV,
        attr_clr: 0,
        propagation: 0,
        userns_fd: 0,
    };
    let empty = c"";
    // SAFETY: Linux mount_setattr(2) UAPI with valid fd, NUL-terminated empty path, and repr(C) struct.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_mount_setattr,
            tree_fd.as_raw_fd(),
            empty.as_ptr(),
            (libc::AT_EMPTY_PATH as libc::c_uint) | AT_RECURSIVE,
            &attr as *const KernelMountAttr,
            std::mem::size_of::<KernelMountAttr>(),
        )
    };
    if rc != 0 {
        let err = io::Error::last_os_error();
        return Err(SubstrateError::Mount(format!(
            "mount_setattr(RDONLY|NOSUID|NODEV) on {} failed: {err}",
            host_src.display()
        )));
    }

    move_mount(
        &tree_fd,
        "",
        CWD,
        target,
        MoveMountFlags::MOVE_MOUNT_F_EMPTY_PATH,
    )
    .map_err(|e| {
        SubstrateError::Mount(format!(
            "move_mount({} -> {}) failed: {e}",
            host_src.display(),
            target.display()
        ))
    })?;

    Ok(())
}

fn bind_mount_rw(host_src: &Path, target: &Path) -> Result<(), SubstrateError> {
    let src_c = CString::new(host_src.as_os_str().as_bytes())
        .map_err(|_| SubstrateError::Mount("invalid bind src".into()))?;
    let dst_c = CString::new(target.as_os_str().as_bytes())
        .map_err(|_| SubstrateError::Mount("invalid bind dst".into()))?;
    // SAFETY: valid C strings.
    let rc = unsafe {
        libc::mount(
            src_c.as_ptr(),
            dst_c.as_ptr(),
            std::ptr::null(),
            libc::MS_BIND | libc::MS_REC,
            std::ptr::null(),
        )
    };
    if rc != 0 {
        return Err(SubstrateError::Mount(format!(
            "bind mount {} -> {} failed: {}",
            host_src.display(),
            target.display(),
            io::Error::last_os_error()
        )));
    }
    Ok(())
}

pub fn unmount_path(path: &Path) -> Result<(), SubstrateError> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| SubstrateError::Mount("invalid unmount path".into()))?;
    // SAFETY: valid NUL-terminated path, strict umount2 with flags=0 (no MNT_DETACH masking!).
    let rc = unsafe { libc::umount2(c_path.as_ptr(), 0) };
    if rc != 0 {
        let err = io::Error::last_os_error();
        return Err(SubstrateError::Mount(format!(
            "umount2({}) failed: {err}",
            path.display()
        )));
    }
    Ok(())
}

pub fn is_mount_point(path: &Path) -> bool {
    read_mountinfo_entry(path).is_some()
}

pub fn read_effective_mount_options(mount_point: &Path) -> Result<String, SubstrateError> {
    read_mountinfo_entry(mount_point).ok_or_else(|| {
        SubstrateError::Mount(format!(
            "mount point '{}' not found in /proc/self/mountinfo",
            mount_point.display()
        ))
    })
}

fn read_mountinfo_entry(mount_point: &Path) -> Option<String> {
    current_mount(mount_point).ok().flatten().map(|m| m.options)
}

pub(crate) struct CurrentMount {
    pub fs_type: String,
    pub root: String,
    pub options: String,
}

pub(crate) fn current_mount(mount_point: &Path) -> Result<Option<CurrentMount>, SubstrateError> {
    let canonical = match fs::canonicalize(mount_point) {
        Ok(path) => path,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err.into()),
    };
    let target_str = canonical.to_string_lossy();
    let content = fs::read_to_string("/proc/self/mountinfo")?;
    let mut matched = None;
    for line in content.lines() {
        let Some((left, right)) = line.split_once(" - ") else {
            continue;
        };
        let fields: Vec<&str> = left.split_whitespace().collect();
        if fields.len() < 6 {
            continue;
        }
        let mp = unescape_mountinfo_path(fields[4]);
        if mp == target_str.as_ref() {
            let right_fields: Vec<&str> = right.split_whitespace().collect();
            let super_opts = right_fields.get(2).copied().unwrap_or("");
            let mount_opts = fields[5];
            if matched.is_some() {
                return Err(SubstrateError::Mount(format!("multiple mounts at {}", canonical.display())));
            }
            matched = Some(CurrentMount {
                fs_type: right_fields.first().copied().unwrap_or("").to_owned(),
                root: unescape_mountinfo_path(fields[3]),
                options: format!("{mount_opts},{super_opts}"),
            });
        }
    }
    Ok(matched)
}

fn unmount_all_under(prefix: &Path) {
    let canonical = fs::canonicalize(prefix).unwrap_or_else(|_| prefix.to_path_buf());
    let Ok(content) = fs::read_to_string("/proc/self/mountinfo") else {
        return;
    };
    let mut submounts: Vec<PathBuf> = Vec::new();
    for line in content.lines() {
        let Some((left, _)) = line.split_once(" - ") else {
            continue;
        };
        let fields: Vec<&str> = left.split_whitespace().collect();
        if fields.len() < 5 {
            continue;
        }
        let mp = unescape_mountinfo_path(fields[4]);
        if Path::new(&mp) != canonical && Path::new(&mp).starts_with(&canonical) {
            submounts.push(PathBuf::from(mp));
        }
    }
    // Unmount deepest mount points first
    submounts.sort_by_key(|p| std::cmp::Reverse(p.as_os_str().len()));
    for mp in submounts {
        let _ = unmount_path(&mp);
    }
}

fn unescape_mountinfo_path(raw: &str) -> String {
    raw.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\054", ",")
        .replace("\\072", ":")
        .replace("\\134", "\\")
}

/// Recursively `fsync`s all regular files and directories under `root`, plus `root`'s parent dir.
pub fn fsync_tree(root: &Path) -> Result<(), SubstrateError> {
    if !root.exists() {
        return Ok(());
    }
    for entry_res in fs::read_dir(root)? {
        let entry = entry_res?;
        let path = entry.path();
        let ft = entry.file_type()?;
        if ft.is_dir() {
            fsync_tree(&path)?;
        } else if ft.is_file() {
            let f = File::open(&path)?;
            f.sync_all()?;
        }
    }
    fsync_dir(root)?;
    if let Some(parent) = root.parent() {
        fsync_dir(parent)?;
    }
    Ok(())
}

pub fn fsync_dir(dir: &Path) -> Result<(), SubstrateError> {
    let d = File::open(dir)?;
    d.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_overlay_budget_counts_the_entire_option_string() {
        let options = |lower: &str| {
            legacy_overlay_options(
                &[PathBuf::from("/top"), PathBuf::from(lower)],
                Path::new("/upper"),
                Path::new("/work"),
                "index=off",
            )
        };
        let prefix = options("/").unwrap();
        assert_eq!(
            prefix.to_bytes(),
            b"lowerdir=/top:/,upperdir=/upper,workdir=/work,index=off"
        );
        let mut lower = format!("/{}", "x".repeat(4000 - prefix.to_bytes().len()));
        assert_eq!(options(&lower).unwrap().to_bytes().len(), 4000);
        lower.push('x');
        let error = options(&lower).unwrap_err();
        assert!(error.contains("4096") && error.contains("Linux 6.8+ with lowerdir+"));
        assert!(options("/second:/third").is_err());
        assert!(options("/second,index=on").is_err());
    }

    #[test]
    fn recovery_requires_one_exact_ordered_lower_stack() {
        let lowers = [PathBuf::from("/top layer"), PathBuf::from("/a,b:c")];
        let matches = |layers: &str| {
            let mount = CurrentMount {
                fs_type: "overlay".into(),
                root: "/".into(),
                options: format!("rw,{layers},upperdir=/upper,workdir=/work"),
            };
            recovery::matches_layers(&mount, Path::new("/upper"), Path::new("/work"), &lowers)
        };
        let joined = r"lowerdir=/top\040layer:/a\054b\072c";
        let added = r"lowerdir+=/top\040layer,lowerdir+=/a\054b:c";
        assert!(matches(joined));
        assert!(matches(added));
        assert!(!matches(r"lowerdir=/top\040layer:/a\054b:c"));
        assert!(!matches(r"lowerdir+=/a\054b:c,lowerdir+=/top\040layer"));
        assert!(!matches(&format!("{joined},{joined}")));
        assert!(!matches(&format!("{joined},{added}")));
        assert!(!matches(&format!("{added},lowerdir+=/extra")));
        assert!(!matches(&format!("{added},datadir+=/extra")));
        assert!(!matches(&format!("{added},index=on")));
    }
}
