use super::*;
use std::os::unix::fs::MetadataExt;

fn option<'a>(opts: &'a str, key: &str) -> Option<&'a str> {
    opts.split(',').find_map(|v| v.strip_prefix(key))
}

fn matches_lowers(opts: &str, lowers: &[PathBuf]) -> bool {
    if lowers.is_empty() || opts.split(',').any(|o| o.starts_with("datadir+=")) {
        return false;
    }
    // OverlayFS reports either one colon-separated list or one lowerdir+ per layer.
    // Split before unescaping so a literal colon or comma cannot change the stack.
    let mut joined = opts.split(',').filter_map(|o| o.strip_prefix("lowerdir="));
    let mut added = opts.split(',').filter_map(|o| o.strip_prefix("lowerdir+="));
    let decode = |s: &str| OsString::from(unescape_mountinfo_path(s));
    let expected = lowers.iter().map(|p| p.as_os_str());
    if let Some(value) = joined.next() {
        joined.next().is_none()
            && added.next().is_none()
            && value.split(':').map(decode).eq(expected)
    } else {
        added.map(decode).eq(expected)
    }
}

pub(super) fn matches_layers(mount: &CurrentMount, upper: &Path, work: &Path, lowers: &[PathBuf]) -> bool {
    mount.fs_type == "overlay"
        && mount.root == "/"
        && mount.options.split(',').next() == Some("rw")
        && option(&mount.options, "upperdir=")
            .map(unescape_mountinfo_path)
            .as_deref()
            == upper.to_str()
        && option(&mount.options, "workdir=")
            .map(unescape_mountinfo_path)
            .as_deref()
            == work.to_str()
        && matches_lowers(&mount.options, lowers)
        && !mount.options.split(',').any(|o| o == "index=on")
}

pub(crate) fn restore_external_mounts(branch: &BranchStorageInfo) -> Result<(), SubstrateError> {
    for mount in &branch.readonly_mounts {
        let guest_path = Path::new(&mount.guest_path);
        let target = safe_join_under(&branch.merged_root, guest_path)?;
        let pinned =
            crate::linux::workspace_file::directory_at(&branch.merged_root, guest_path, false)?;
        let source = Path::new(&mount.host_path);
        let src = fs::metadata(source)?;
        match current_mount(&target)? {
            Some(existing) => {
                let dst = pinned.metadata()?;
                let readonly = existing.options.split(',').next() == Some("ro");
                if src.dev() != dst.dev() || src.ino() != dst.ino() || readonly != mount.read_only {
                    return Err(SubstrateError::Mount(format!(
                        "external mount identity mismatch at {}",
                        target.display()
                    )));
                }
            }
            None if mount.read_only => hot_mount_readonly_dir(source, &target)?,
            None => bind_mount_rw(source, &target)?,
        }
    }
    Ok(())
}

impl OverlayFsBackend {
    pub(super) fn slot_root(&self, generation: &str) -> PathBuf {
        match self.volume_pool.mode() {
            QuotaBackingMode::DirectoryTracked => self.generation_path(generation),
            QuotaBackingMode::SparseExt4Loop => {
                self.root_dir.join("volumes/volumes").join(generation)
            }
            QuotaBackingMode::XfsProjectQuota { backing_mount } => {
                backing_mount.join("karyon-prjquota").join(generation)
            }
        }
    }

    fn undo_staged_mount(
        &self,
        merged: &Path,
        generation: &str,
        lowers: &[PathBuf],
        external: &[ExtraMountSpec],
    ) -> Result<(), SubstrateError> {
        if let Some(actual) = current_mount(merged)? {
            let slot = self.slot_root(generation);
            if !matches_layers(&actual, &slot.join("upper"), &slot.join("work"), lowers) {
                return Err(SubstrateError::Mount(format!(
                    "refusing to roll back unexpected mount at {}",
                    merged.display()
                )));
            }
            Self::unmount_extra_mounts(merged, external);
            unmount_path(merged)?;
        }
        Ok(())
    }

    fn discard_uncommitted_slot(&self, generation: &str) -> Result<(), SubstrateError> {
        if !generation.starts_with("gen_")
            || generation.contains('/')
            || self.journal.get_generation(generation)?.is_some()
        {
            return Err(SubstrateError::Journal(format!(
                "unexpected rollback generation {generation}"
            )));
        }
        self.discard_slot(generation)
    }

    pub(super) fn discard_slot(&self, generation: &str) -> Result<(), SubstrateError> {
        let slot = self.slot_root(generation);
        let loop_image = slot.with_extension("ext4");
        if let Some(mount) = current_mount(&slot)? {
            if !matches!(self.volume_pool.mode(), QuotaBackingMode::SparseExt4Loop)
                || mount.fs_type != "ext4"
            {
                return Err(SubstrateError::Mount(format!(
                    "unexpected mount on staging slot {}",
                    slot.display()
                )));
            }
            let dev = fs::metadata(&slot)?.dev();
            let sys_path = format!(
                "/sys/dev/block/{}:{}/loop/backing_file",
                libc::major(dev),
                libc::minor(dev)
            );
            let backing = fs::read_to_string(sys_path)?;
            if fs::canonicalize(backing.trim_end())? != fs::canonicalize(&loop_image)? {
                return Err(SubstrateError::Mount(format!(
                    "unexpected loop image on staging slot {}",
                    slot.display()
                )));
            }
            unmount_path(&slot)?;
        }
        if slot.try_exists()? {
            if let QuotaBackingMode::XfsProjectQuota { backing_mount } = self.volume_pool.mode() {
                let (projid, inherit) = crate::linux::xfs_quota::get_path_project_id(&slot)?;
                if inherit && projid >= 10_000 {
                    crate::linux::xfs_quota::set_project_quota_limit(backing_mount, projid, 0)?;
                }
            }
            fs::remove_dir_all(&slot)?;
        }
        if matches!(self.volume_pool.mode(), QuotaBackingMode::SparseExt4Loop)
            && loop_image.try_exists()?
        {
            fs::remove_file(loop_image)?;
        }
        if matches!(self.volume_pool.mode(), QuotaBackingMode::DirectoryTracked) {
            let allocation = self.root_dir.join("volumes/volumes").join(generation);
            if allocation.try_exists()? {
                fs::remove_dir(allocation)?;
            }
        }
        Ok(())
    }

    pub(super) fn restore_overlay(
        &self,
        branch: &BranchStorageInfo,
    ) -> Result<BranchStorageInfo, SubstrateError> {
        if branch.upper_dir != self.slot_root(&branch.generation_id).join("upper") {
            return Err(SubstrateError::Mount(format!(
                "configured backing store differs from generation {}",
                branch.generation_id
            )));
        }
        // Never let mount_overlay_explicit create a replacement for a lost upper or lower.
        for path in [&branch.family_baseline_path, &branch.upper_dir]
            .into_iter()
            .chain(&branch.lower_dirs_top_first)
        {
            if !fs::symlink_metadata(path)?.is_dir() {
                return Err(SubstrateError::Mount(format!(
                    "expected stored branch directory at {}",
                    path.display()
                )));
            }
        }
        let intent = self.journal.pending_overlay_cut(&branch.capsule_id)?;
        if let Some(cut) = &intent {
            if cut.sealed_generation != branch.generation_id {
                return Err(SubstrateError::Journal(format!(
                    "overlay cut disagrees with generation {}",
                    branch.generation_id
                )));
            }
            let lowers: Vec<_> = std::iter::once(branch.upper_dir.clone())
                .chain(branch.lower_dirs_top_first.iter().cloned())
                .collect();
            for (child, generation) in &cut.children {
                let merged = self.root_dir.join("branches").join(&child.0).join("merged");
                self.undo_staged_mount(&merged, generation, &lowers, &branch.readonly_mounts)?;
            }
            if let Some(actual) = current_mount(&branch.merged_root)?
                && !matches_layers(
                    &actual,
                    &branch.upper_dir,
                    &branch.work_dir,
                    &branch.lower_dirs_top_first,
                )
            {
                self.undo_staged_mount(
                    &branch.merged_root,
                    &cut.next_generation,
                    &lowers,
                    &branch.readonly_mounts,
                )?;
            }
        }
        let actual = match current_mount(&branch.merged_root)? {
            Some(actual) => actual,
            None => {
                Self::mount_overlay_explicit(
                    &branch.lower_dirs_top_first,
                    &branch.upper_dir,
                    &branch.work_dir,
                    &branch.merged_root,
                    false,
                )?;
                current_mount(&branch.merged_root)?.ok_or_else(|| {
                    SubstrateError::Mount("restored OverlayFS mount missing".into())
                })?
            }
        };
        if !matches_layers(
            &actual,
            &branch.upper_dir,
            &branch.work_dir,
            &branch.lower_dirs_top_first,
        ) {
            return Err(SubstrateError::Mount(format!(
                "OverlayFS layers disagree with generation {}",
                branch.generation_id
            )));
        }
        restore_external_mounts(branch)?;
        if let Some(cut) = intent {
            for (_, generation) in &cut.children {
                self.discard_uncommitted_slot(generation)?;
            }
            self.discard_uncommitted_slot(&cut.next_generation)?;
            self.journal.finish_overlay_rollback(&branch.capsule_id)?;
        }
        let mut restored = branch.clone();
        restored.effective_mount_options = actual.options;
        Ok(restored)
    }
}
