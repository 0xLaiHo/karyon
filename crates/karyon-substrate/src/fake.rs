use crate::backend::{
    BranchStorageInfo, BranchedManyStorageResult, BranchedStorageResult, GcState, StorageBackend,
    StorageBackendKind, StorageBranchTimingsUs, WorkspaceChangeKind, WorkspaceDiffEntry,
};
use crate::journal::NodeOperationalJournal;
use crate::{CapsuleHandle, IsolatedExecOutput, IsolatedExecRequest, Substrate, SubstrateError};
use async_trait::async_trait;
use karyon_oci::PreparedImage;
use karyon_schema::{
    CapsuleId, CapsuleSpec, DriverCheckpoint, ForkKey, GcCompletionEvidence, GcPermit,
    validate_fork_mounts,
};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;
use tokio::sync::RwLock;

/// Cross-platform deterministic filesystem-backed `FakeMemorySubstrate` that implements the exact
/// same `StorageBackend` + `NodeOperationalJournal` ref-counting, `LocallyUnpinned` -> Control GC
/// permit -> drain -> delete protocol, and `CapsuleBusy` admission fencing as Linux OverlayFS.
pub struct FakeMemorySubstrate {
    root_dir: PathBuf,
    journal: Arc<NodeOperationalJournal>,
    branches: RwLock<HashMap<CapsuleId, BranchStorageInfo>>,
    active_writers: RwLock<HashMap<CapsuleId, u64>>,
    seq: AtomicU64,
}

impl FakeMemorySubstrate {
    pub fn new(root_dir: PathBuf, journal: Arc<NodeOperationalJournal>) -> Result<Self, SubstrateError> {
        fs::create_dir_all(root_dir.join("generations"))?;
        fs::create_dir_all(root_dir.join("baselines"))?;
        fs::create_dir_all(root_dir.join("branches"))?;
        Ok(Self {
            root_dir,
            journal,
            branches: RwLock::new(HashMap::new()),
            active_writers: RwLock::new(HashMap::new()),
            seq: AtomicU64::new(1),
        })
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

    pub async fn get_branch(&self, id: &CapsuleId) -> Option<BranchStorageInfo> {
        self.branches.read().await.get(id).cloned()
    }

    pub async fn register_recovered_branch(&self, branch: BranchStorageInfo) {
        self.branches
            .write()
            .await
            .insert(branch.capsule_id.clone(), branch);
    }

    pub fn generation_storage_exists(&self, generation_id: &str) -> bool {
        self.root_dir
            .join("generations")
            .join(generation_id)
            .exists()
    }

    pub fn generation_gc_state(&self, generation_id: &str) -> Result<Option<GcState>, SubstrateError> {
        Ok(self
            .journal
            .get_generation(generation_id)?
            .map(|r| r.gc_state))
    }

    fn next_id(&self, prefix: &str) -> String {
        let n = self.seq.fetch_add(1, Ordering::SeqCst);
        format!("{prefix}_{n}_{}", uuid::Uuid::new_v4().simple())
    }
}

#[async_trait]
impl StorageBackend for FakeMemorySubstrate {
    fn kind(&self) -> StorageBackendKind {
        StorageBackendKind::OverlayFs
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
        let merged = self.root_dir.join("branches").join(&capsule_id.0).join("merged");
        let upper = gen_dir.join("upper");
        let work = gen_dir.join("work");
        fs::create_dir_all(&baseline_path)?;
        fs::create_dir_all(&upper)?;
        fs::create_dir_all(&work)?;
        fs::create_dir_all(&merged)?;

        // Seed merged root from OCI layers (bottom-to-top)
        for lower in image.lower_dirs_top_first.iter().rev() {
            if lower.exists() {
                copy_tree_overwrite(lower, &merged)?;
            }
        }
        let workspace_dir = merged.join("workspace");
        let home_dir = merged.join("home/agent");
        fs::create_dir_all(&workspace_dir)?;
        fs::create_dir_all(&home_dir)?;

        // Pin immutable family initial workspace baseline
        copy_tree_overwrite(&workspace_dir, &baseline_path)?;

        self.journal.register_generation(
            &baseline_id,
            None,
            &baseline_id,
            &baseline_path,
            1,
            "fake-baseline",
        )?;
        self.journal.register_generation(
            &gen_id,
            None,
            &baseline_id,
            &gen_dir,
            1,
            "fake-overlay,index=off",
        )?;
        self.journal.record_active_mount(
            &format!("mnt_{}", capsule_id.0),
            capsule_id,
            &gen_id,
            &merged,
            "fake-overlay,index=off",
            false,
        )?;

        let info = BranchStorageInfo {
            capsule_id: capsule_id.clone(),
            generation_id: gen_id,
            family_baseline_id: baseline_id,
            family_baseline_path: baseline_path,
            lower_dirs_top_first: image.lower_dirs_top_first.clone(),
            upper_dir: upper,
            work_dir: work,
            merged_root: merged,
            workspace_dir,
            home_dir,
            effective_mount_options: "fake-overlay,index=off".to_owned(),
            readonly_mounts: spec.mounts.clone(),
            quota_volume_path: None,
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
        _fork_key: &ForkKey,
        parent: &BranchStorageInfo,
        child_id: &CapsuleId,
        _checkpoint: &DriverCheckpoint,
    ) -> Result<BranchedStorageResult, SubstrateError> {
        // Reject any writable external mount before sealing!
        for m in &parent.readonly_mounts {
            if !m.read_only {
                return Err(SubstrateError::WritableExternalMountBlocksFork(
                    m.guest_path.clone(),
                ));
            }
        }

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

        let t0 = Instant::now();
        // Seal current parent state into immutable sealed generation directory
        let sealed_gen_id = self.next_id("sealed");
        let sealed_path = self.root_dir.join("generations").join(&sealed_gen_id);
        fs::create_dir_all(&sealed_path)?;
        copy_tree_overwrite(&parent.merged_root, &sealed_path)?;
        let sync_seal_us = t0.elapsed().as_micros() as u64;

        let t1 = Instant::now();
        let parent_next_gen = self.next_id("gen");
        let child_gen = self.next_id("gen");
        let parent_gen_dir = self.root_dir.join("generations").join(&parent_next_gen);
        let child_gen_dir = self.root_dir.join("generations").join(&child_gen);
        let child_merged = self.root_dir.join("branches").join(&child_id.0).join("merged");
        fs::create_dir_all(parent_gen_dir.join("upper"))?;
        fs::create_dir_all(parent_gen_dir.join("work"))?;
        fs::create_dir_all(child_gen_dir.join("upper"))?;
        fs::create_dir_all(child_gen_dir.join("work"))?;
        fs::create_dir_all(&child_merged)?;
        copy_tree_overwrite(&sealed_path, &child_merged)?;

        // Register sealed generation with 2 refs (parent + child), plus increment baseline & ancestors
        self.journal.register_generation(
            &sealed_gen_id,
            Some(&parent.generation_id),
            &parent.family_baseline_id,
            &sealed_path,
            2,
            "fake-overlay,index=off",
        )?;
        self.journal
            .increment_generation_ref(&parent.family_baseline_id)?;
        for anc in &parent.ancestor_generation_ids {
            self.journal.increment_generation_ref(anc)?;
        }
        // Previous parent generation stays pinned as ancestor of sealed generation (ref for child)
        self.journal.increment_generation_ref(&parent.generation_id)?;

        self.journal.register_generation(
            &parent_next_gen,
            Some(&sealed_gen_id),
            &parent.family_baseline_id,
            &parent_gen_dir,
            1,
            "fake-overlay,index=off",
        )?;
        self.journal.register_generation(
            &child_gen,
            Some(&sealed_gen_id),
            &parent.family_baseline_id,
            &child_gen_dir,
            1,
            "fake-overlay,index=off",
        )?;

        self.journal
            .remove_active_mounts_for_capsule(&parent.capsule_id)?;
        self.journal.record_active_mount(
            &format!("mnt_{}", parent.capsule_id.0),
            &parent.capsule_id,
            &parent_next_gen,
            &parent.merged_root,
            "fake-overlay,index=off",
            false,
        )?;
        self.journal.record_active_mount(
            &format!("mnt_{}", child_id.0),
            child_id,
            &child_gen,
            &child_merged,
            "fake-overlay,index=off",
            false,
        )?;

        let mut new_ancestors = parent.ancestor_generation_ids.clone();
        new_ancestors.push(parent.generation_id.clone());
        new_ancestors.push(sealed_gen_id.clone());

        let mut new_lowers = vec![sealed_path.clone()];
        new_lowers.extend(parent.lower_dirs_top_first.clone());

        let parent_branch = BranchStorageInfo {
            capsule_id: parent.capsule_id.clone(),
            generation_id: parent_next_gen,
            family_baseline_id: parent.family_baseline_id.clone(),
            family_baseline_path: parent.family_baseline_path.clone(),
            lower_dirs_top_first: new_lowers.clone(),
            upper_dir: parent_gen_dir.join("upper"),
            work_dir: parent_gen_dir.join("work"),
            merged_root: parent.merged_root.clone(),
            workspace_dir: parent.workspace_dir.clone(),
            home_dir: parent.home_dir.clone(),
            effective_mount_options: "fake-overlay,index=off".to_owned(),
            readonly_mounts: parent.readonly_mounts.clone(),
            quota_volume_path: None,
            ancestor_generation_ids: new_ancestors.clone(),
            disk_quota_mb: parent.disk_quota_mb,
            dm_thin_id: None,
            dm_device_name: None,
        };

        let child_branch = BranchStorageInfo {
            capsule_id: child_id.clone(),
            generation_id: child_gen,
            family_baseline_id: parent.family_baseline_id.clone(),
            family_baseline_path: parent.family_baseline_path.clone(),
            lower_dirs_top_first: new_lowers,
            upper_dir: child_gen_dir.join("upper"),
            work_dir: child_gen_dir.join("work"),
            merged_root: child_merged.clone(),
            workspace_dir: child_merged.join("workspace"),
            home_dir: child_merged.join("home/agent"),
            effective_mount_options: "fake-overlay,index=off".to_owned(),
            readonly_mounts: parent.readonly_mounts.clone(),
            quota_volume_path: None,
            ancestor_generation_ids: new_ancestors,
            disk_quota_mb: parent.disk_quota_mb,
            dm_thin_id: None,
            dm_device_name: None,
        };

        let mut branches = self.branches.write().await;
        branches.insert(parent.capsule_id.clone(), parent_branch.clone());
        branches.insert(child_id.clone(), child_branch.clone());

        let stage_mount_us = t1.elapsed().as_micros() as u64;
        Ok(BranchedStorageResult {
            sealed_generation_id: sealed_gen_id,
            sealed_layer_path: sealed_path,
            parent_branch,
            child_branch,
            effective_mount_options: "fake-overlay,index=off".to_owned(),
            timings_us: StorageBranchTimingsUs {
                sync_seal_us,
                stage_mount_us,
            },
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
        for m in &parent.readonly_mounts {
            if !m.read_only {
                return Err(SubstrateError::WritableExternalMountBlocksFork(
                    m.guest_path.clone(),
                ));
            }
        }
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

        let t0 = Instant::now();
        let sealed_gen_id = self.next_id("sealed");
        let sealed_path = self.root_dir.join("generations").join(&sealed_gen_id);
        fs::create_dir_all(&sealed_path)?;
        copy_tree_overwrite(&parent.merged_root, &sealed_path)?;
        let sync_seal_us = t0.elapsed().as_micros() as u64;

        let t1 = Instant::now();
        let parent_next_gen = self.next_id("gen");
        let parent_gen_dir = self.root_dir.join("generations").join(&parent_next_gen);
        fs::create_dir_all(parent_gen_dir.join("upper"))?;
        fs::create_dir_all(parent_gen_dir.join("work"))?;

        // Register sealed generation with 1 ref for parent + N refs for children
        let n_children = child_ids.len() as u64;
        self.journal.register_generation(
            &sealed_gen_id,
            Some(&parent.generation_id),
            &parent.family_baseline_id,
            &sealed_path,
            1 + n_children,
            "fake-overlay,index=off",
        )?;
        for _ in 0..child_ids.len() {
            self.journal
                .increment_generation_ref(&parent.family_baseline_id)?;
            for anc in &parent.ancestor_generation_ids {
                self.journal.increment_generation_ref(anc)?;
            }
            self.journal.increment_generation_ref(&parent.generation_id)?;
        }

        self.journal.register_generation(
            &parent_next_gen,
            Some(&sealed_gen_id),
            &parent.family_baseline_id,
            &parent_gen_dir,
            1,
            "fake-overlay,index=off",
        )?;
        self.journal
            .remove_active_mounts_for_capsule(&parent.capsule_id)?;
        self.journal.record_active_mount(
            &format!("mnt_{}", parent.capsule_id.0),
            &parent.capsule_id,
            &parent_next_gen,
            &parent.merged_root,
            "fake-overlay,index=off",
            false,
        )?;

        let mut new_ancestors = parent.ancestor_generation_ids.clone();
        new_ancestors.push(parent.generation_id.clone());
        new_ancestors.push(sealed_gen_id.clone());
        let mut new_lowers = vec![sealed_path.clone()];
        new_lowers.extend(parent.lower_dirs_top_first.clone());

        let mut child_branches = Vec::with_capacity(child_ids.len());
        for child_id in child_ids {
            let child_gen = self.next_id("gen");
            let child_gen_dir = self.root_dir.join("generations").join(&child_gen);
            let child_merged = self.root_dir.join("branches").join(&child_id.0).join("merged");
            fs::create_dir_all(child_gen_dir.join("upper"))?;
            fs::create_dir_all(child_gen_dir.join("work"))?;
            fs::create_dir_all(&child_merged)?;
            copy_tree_overwrite(&sealed_path, &child_merged)?;

            self.journal.register_generation(
                &child_gen,
                Some(&sealed_gen_id),
                &parent.family_baseline_id,
                &child_gen_dir,
                1,
                "fake-overlay,index=off",
            )?;
            self.journal.record_active_mount(
                &format!("mnt_{}", child_id.0),
                child_id,
                &child_gen,
                &child_merged,
                "fake-overlay,index=off",
                false,
            )?;

            child_branches.push(BranchStorageInfo {
                capsule_id: child_id.clone(),
                generation_id: child_gen,
                family_baseline_id: parent.family_baseline_id.clone(),
                family_baseline_path: parent.family_baseline_path.clone(),
                lower_dirs_top_first: new_lowers.clone(),
                upper_dir: child_gen_dir.join("upper"),
                work_dir: child_gen_dir.join("work"),
                merged_root: child_merged.clone(),
                workspace_dir: child_merged.join("workspace"),
                home_dir: child_merged.join("home/agent"),
                effective_mount_options: "fake-overlay,index=off".to_owned(),
                readonly_mounts: parent.readonly_mounts.clone(),
                quota_volume_path: None,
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
            upper_dir: parent_gen_dir.join("upper"),
            work_dir: parent_gen_dir.join("work"),
            merged_root: parent.merged_root.clone(),
            workspace_dir: parent.workspace_dir.clone(),
            home_dir: parent.home_dir.clone(),
            effective_mount_options: "fake-overlay,index=off".to_owned(),
            readonly_mounts: parent.readonly_mounts.clone(),
            quota_volume_path: None,
            ancestor_generation_ids: new_ancestors,
            disk_quota_mb: parent.disk_quota_mb,
            dm_thin_id: None,
            dm_device_name: None,
        };

        let mut branches = self.branches.write().await;
        branches.insert(parent.capsule_id.clone(), parent_branch.clone());
        for cb in &child_branches {
            branches.insert(cb.capsule_id.clone(), cb.clone());
        }

        let stage_mount_us = t1.elapsed().as_micros() as u64;
        Ok(BranchedManyStorageResult {
            sealed_generation_id: sealed_gen_id,
            sealed_layer_path: sealed_path,
            parent_branch,
            child_branches,
            effective_mount_options: "fake-overlay,index=off".to_owned(),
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
        let t0 = Instant::now();
        let target = safe_join_under(&branch.merged_root, guest_dst_rel)?;
        fs::create_dir_all(&target)?;
        copy_tree_overwrite(host_src, &target)?;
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
        self.branches.write().await.remove(&branch.capsule_id);
        let mut gids: Vec<&str> = Vec::with_capacity(branch.ancestor_generation_ids.len() + 2);
        gids.push(&branch.generation_id);
        for anc in &branch.ancestor_generation_ids {
            gids.push(anc.as_str());
        }
        gids.push(&branch.family_baseline_id);
        let unpinned = self
            .journal
            .record_branch_released(&branch.capsule_id, &gids)?;
        Ok(unpinned)
    }

    async fn recover_branch(
        &self,
        branch: &BranchStorageInfo,
    ) -> Result<BranchStorageInfo, SubstrateError> {
        if !branch.merged_root.exists() {
            return Err(SubstrateError::NotFound(format!(
                "merged root missing for capsule '{}'",
                branch.capsule_id
            )));
        }
        self.branches
            .write()
            .await
            .insert(branch.capsule_id.clone(), branch.clone());
        Ok(branch.clone())
    }

    async fn drain_and_delete_generation(
        &self,
        permit: &GcPermit,
    ) -> Result<GcCompletionEvidence, SubstrateError> {
        if let Some(storage_path) = self.journal.begin_gc_drain(permit)?
            && storage_path.exists()
        {
            fs::remove_dir_all(&storage_path)?;
        }
        self.journal.record_deletion_complete(permit)
    }
}

#[async_trait]
impl Substrate for FakeMemorySubstrate {
    fn backend_kind(&self) -> StorageBackendKind {
        StorageBackendKind::OverlayFs
    }

    async fn acquire(
        &self,
        id: CapsuleId,
        spec: &CapsuleSpec,
        image: &PreparedImage,
    ) -> Result<CapsuleHandle, SubstrateError> {
        let branch = self.prepare_root(&id, spec, image).await?;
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
        let current = self
            .get_branch(&parent.capsule_id)
            .await
            .unwrap_or_else(|| parent.branch.clone());
        self.branch_quiesced(fork_key, &current, child_id, checkpoint)
            .await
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
        let current = self
            .get_branch(&parent.capsule_id)
            .await
            .unwrap_or_else(|| parent.branch.clone());
        self.branch_many_quiesced(fork_key, &current, child_ids, checkpoint)
            .await
    }

    async fn mount_readonly_layer(
        &self,
        handle: &CapsuleHandle,
        host_src: &Path,
        guest_dst_rel: &Path,
    ) -> Result<u64, SubstrateError> {
        StorageBackend::mount_readonly_layer(self, &handle.branch, host_src, guest_dst_rel).await
    }

    async fn read_file(
        &self,
        handle: &CapsuleHandle,
        rel_path: &str,
    ) -> Result<Vec<u8>, SubstrateError> {
        let branch = self
            .get_branch(&handle.capsule_id)
            .await
            .unwrap_or_else(|| handle.branch.clone());
        let p = safe_join_under(&branch.workspace_dir, Path::new(rel_path))?;
        Ok(fs::read(p)?)
    }

    async fn write_file(
        &self,
        handle: &CapsuleHandle,
        rel_path: &str,
        contents: &[u8],
    ) -> Result<(), SubstrateError> {
        let branch = self
            .get_branch(&handle.capsule_id)
            .await
            .unwrap_or_else(|| handle.branch.clone());
        let p = safe_join_under(&branch.workspace_dir, Path::new(rel_path))?;
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut f = fs::File::create(&p)?;
        std::io::Write::write_all(&mut f, contents)?;
        f.sync_all()?;
        Ok(())
    }

    async fn diff_workspace(
        &self,
        handle: &CapsuleHandle,
    ) -> Result<Vec<WorkspaceDiffEntry>, SubstrateError> {
        let branch = self
            .get_branch(&handle.capsule_id)
            .await
            .unwrap_or_else(|| handle.branch.clone());
        StorageBackend::diff_workspace(self, &branch).await
    }

    async fn exec_isolated(
        &self,
        handle: &CapsuleHandle,
        _spec: &CapsuleSpec,
        req: &IsolatedExecRequest,
    ) -> Result<IsolatedExecOutput, SubstrateError> {
        use tokio::io::AsyncReadExt;

        if req.program.is_empty() {
            return Err(SubstrateError::Isolation(
                "exec program cannot be empty".into(),
            ));
        }
        let branch = self
            .get_branch(&handle.capsule_id)
            .await
            .unwrap_or_else(|| handle.branch.clone());
        let max_bytes = req
            .max_output_bytes
            .unwrap_or(crate::DEFAULT_MAX_EXEC_OUTPUT_BYTES);
        let mut cmd = tokio::process::Command::new(&req.program);
        cmd.args(&req.args)
            .current_dir(&branch.workspace_dir)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        for (k, v) in &req.env {
            cmd.env(k, v);
        }
        let mut child = cmd.spawn()?;
        let stdout_pipe = child.stdout.take();
        let stderr_pipe = child.stderr.take();

        async fn drain_bounded<R: tokio::io::AsyncRead + Unpin>(
            pipe: Option<R>,
            cap: usize,
        ) -> (Vec<u8>, bool) {
            let Some(mut r) = pipe else {
                return (Vec::new(), false);
            };
            let mut kept = Vec::new();
            let mut truncated = false;
            let mut chunk = [0u8; 8192];
            while let Ok(n) = r.read(&mut chunk).await {
                if n == 0 {
                    break;
                }
                let rem = cap.saturating_sub(kept.len());
                if rem > 0 {
                    let take = rem.min(n);
                    kept.extend_from_slice(&chunk[..take]);
                    if take < n {
                        truncated = true;
                    }
                } else {
                    truncated = true;
                }
            }
            (kept, truncated)
        }

        let stdout_task = tokio::spawn(drain_bounded(stdout_pipe, max_bytes));
        let stderr_task = tokio::spawn(drain_bounded(stderr_pipe, max_bytes));

        let status = if let Some(ms) = req.timeout_ms {
            match tokio::time::timeout(
                std::time::Duration::from_millis(ms.max(50)),
                child.wait(),
            )
            .await
            {
                Ok(res) => res?,
                Err(_) => {
                    let _ = child.kill().await;
                    let _ = child.wait().await;
                    let _ = stdout_task.await;
                    let _ = stderr_task.await;
                    return Err(SubstrateError::Isolation(format!(
                        "isolated capsule exec timed out after {ms}ms (killed and reaped)"
                    )));
                }
            }
        } else {
            child.wait().await?
        };
        let (out_bytes, out_trunc) = stdout_task.await.unwrap_or_default();
        let (err_bytes, err_trunc) = stderr_task.await.unwrap_or_default();
        Ok(IsolatedExecOutput {
            exit_code: status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&out_bytes).into_owned(),
            stderr: String::from_utf8_lossy(&err_bytes).into_owned(),
            truncated: out_trunc || err_trunc,
        })
    }

    async fn release(&self, handle: &CapsuleHandle) -> Result<Vec<String>, SubstrateError> {
        let branch = self
            .get_branch(&handle.capsule_id)
            .await
            .unwrap_or_else(|| handle.branch.clone());
        StorageBackend::release_branch(self, &branch).await
    }

    async fn recover_branch(
        &self,
        branch: &BranchStorageInfo,
    ) -> Result<CapsuleHandle, SubstrateError> {
        let recovered = StorageBackend::recover_branch(self, branch).await?;
        Ok(CapsuleHandle {
            capsule_id: recovered.capsule_id.clone(),
            branch: recovered,
        })
    }

    async fn drain_and_delete_generation(
        &self,
        permit: &GcPermit,
    ) -> Result<GcCompletionEvidence, SubstrateError> {
        StorageBackend::drain_and_delete_generation(self, permit).await
    }
}

pub fn safe_join_under(root: &Path, rel: &Path) -> Result<PathBuf, SubstrateError> {
    let mut out = root.to_path_buf();
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => out.push(seg),
            Component::CurDir => {}
            Component::RootDir => {
                // Allow leading slash for guest-relative destinations like `/plugins/foo`
            }
            Component::ParentDir | Component::Prefix(_) => {
                return Err(SubstrateError::InvalidPath(rel.display().to_string()));
            }
        }
    }
    if !out.starts_with(root) {
        return Err(SubstrateError::InvalidPath(rel.display().to_string()));
    }
    Ok(out)
}

pub fn copy_tree_overwrite(src: &Path, dst: &Path) -> Result<(), SubstrateError> {
    fs::create_dir_all(dst)?;
    for entry_res in fs::read_dir(src)? {
        let entry = entry_res?;
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());
        let ft = entry.file_type()?;
        if ft.is_dir() {
            copy_tree_overwrite(&src_path, &dst_path)?;
        } else if ft.is_file() {
            if let Some(parent) = dst_path.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::copy(&src_path, &dst_path)?;
        }
    }
    Ok(())
}

/// Pure file-tree comparison against the pinned family initial workspace baseline.
/// NEVER invokes git or reads/executes `.git/config` or `.git/hooks` (ADR-0012).
pub fn compute_workspace_diff(
    baseline_dir: &Path,
    current_dir: &Path,
) -> Result<Vec<WorkspaceDiffEntry>, SubstrateError> {
    let mut base_files = BTreeMap::new();
    let mut curr_files = BTreeMap::new();
    if baseline_dir.exists() {
        collect_file_bytes(baseline_dir, baseline_dir, &mut base_files)?;
    }
    if current_dir.exists() {
        collect_file_bytes(current_dir, current_dir, &mut curr_files)?;
    }

    let mut diffs = Vec::new();
    for (rel, curr_bytes) in &curr_files {
        match base_files.get(rel) {
            None => diffs.push(WorkspaceDiffEntry {
                rel_path: rel.clone(),
                change: WorkspaceChangeKind::Added,
            }),
            Some(base_bytes) if base_bytes != curr_bytes => diffs.push(WorkspaceDiffEntry {
                rel_path: rel.clone(),
                change: WorkspaceChangeKind::Modified,
            }),
            _ => {}
        }
    }
    for rel in base_files.keys() {
        if !curr_files.contains_key(rel) {
            diffs.push(WorkspaceDiffEntry {
                rel_path: rel.clone(),
                change: WorkspaceChangeKind::Deleted,
            });
        }
    }
    Ok(diffs)
}

fn collect_file_bytes(
    root: &Path,
    dir: &Path,
    out: &mut BTreeMap<String, Vec<u8>>,
) -> Result<(), SubstrateError> {
    for entry_res in fs::read_dir(dir)? {
        let entry = entry_res?;
        let path = entry.path();
        let ft = entry.file_type()?;
        if ft.is_dir() {
            collect_file_bytes(root, &path, out)?;
        } else if ft.is_file() {
            let rel = path
                .strip_prefix(root)
                .map(|p| p.to_string_lossy().replace('\\', "/"))
                .unwrap_or_default();
            out.insert(rel, fs::read(&path)?);
        }
    }
    Ok(())
}
