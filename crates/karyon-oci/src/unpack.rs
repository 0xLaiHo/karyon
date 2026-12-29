use crate::OciError;
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};
use tar::{Archive, EntryType};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum WhiteoutMode {
    /// Emits Linux OverlayFS character device (0,0) whiteouts & `trusted.overlay.opaque="y"` xattrs.
    #[cfg_attr(target_os = "linux", default)]
    OverlayNative,
    /// Portable sidecar markers (`.karyon-wh.<name>` / `.karyon-opaque`) for non-privileged tests.
    #[cfg_attr(not(target_os = "linux"), default)]
    SidecarForTest,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UnpackStats {
    pub files_unpacked: usize,
    pub dirs_created: usize,
    pub symlinks_created: usize,
    pub hardlinks_created: usize,
    pub whiteouts_converted: usize,
    pub opaque_dirs_marked: usize,
    pub bytes_written: u64,
}

/// Optional unpacking limits bounding extracted bytes and entry count (K13).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnpackLimits {
    pub max_bytes: u64,
    pub max_entries: usize,
}

impl Default for UnpackLimits {
    fn default() -> Self {
        Self {
            max_bytes: 2 * 1024 * 1024 * 1024, // 2 GiB per layer
            max_entries: 200_000,
        }
    }
}

/// Validates and normalizes an archive entry path, strictly rejecting `..`, absolute paths,
/// Windows prefixes, or NUL bytes.
pub fn sanitize_relative_path(raw: &Path) -> Result<PathBuf, OciError> {
    let mut clean = PathBuf::new();
    for comp in raw.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(seg) => {
                if seg.to_string_lossy().contains('\0') {
                    return Err(OciError::UnsafePath(raw.display().to_string()));
                }
                clean.push(seg);
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(OciError::UnsafePath(raw.display().to_string()));
            }
        }
    }
    Ok(clean)
}

fn verify_symlink_target_safe(
    root: &Path,
    link_path: &Path,
    target: &Path,
) -> Result<(), OciError> {
    // Absolute symlinks inside a container rootfs (like `/bin/busybox` or `/usr/lib/...`)
    // resolve inside the container rootfs when chrooted/pivoted; we still disallow `..` escaping
    // above the virtual rootfs `/`.
    let mut depth: i64 = 0;
    if target.is_absolute() {
        for comp in target.components() {
            match comp {
                Component::RootDir | Component::CurDir => {}
                Component::Normal(_) => depth += 1,
                Component::ParentDir => {
                    depth -= 1;
                    if depth < 0 {
                        return Err(OciError::UnsafePath(format!(
                            "symlink '{}' escapes root via '{}'",
                            link_path.display(),
                            target.display()
                        )));
                    }
                }
                Component::Prefix(_) => {
                    return Err(OciError::UnsafePath(target.display().to_string()));
                }
            }
        }
        return Ok(());
    }

    let parent_rel = link_path
        .parent()
        .and_then(|p| p.strip_prefix(root).ok())
        .ok_or_else(|| OciError::UnsafePath(link_path.display().to_string()))?;
    depth = parent_rel.components().count() as i64;
    for comp in target.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(_) => depth += 1,
            Component::ParentDir => {
                depth -= 1;
                if depth < 0 {
                    return Err(OciError::UnsafePath(format!(
                        "relative symlink '{}' escapes root via '{}'",
                        link_path.display(),
                        target.display()
                    )));
                }
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(OciError::UnsafePath(target.display().to_string()));
            }
        }
    }
    Ok(())
}

#[cfg(unix)]
mod unix_fs {
    use super::*;
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::os::unix::ffi::OsStrExt;

    pub(super) fn open_root_dir(dest_root: &Path) -> Result<OwnedFd, OciError> {
        fs::create_dir_all(dest_root)?;
        let c = CString::new(dest_root.as_os_str().as_bytes())
            .map_err(|_| OciError::UnsafePath(dest_root.display().to_string()))?;
        // SAFETY: Valid NUL-terminated path.
        let fd = unsafe {
            libc::open(
                c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(OciError::Io(io::Error::last_os_error()));
        }
        // SAFETY: Newly opened owned directory FD.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    /// Walks EVERY component of `rel_dir` from `root_fd` with `O_DIRECTORY | O_NOFOLLOW`.
    /// Rejects any symlink or non-directory at ANY segment (including the final component!) — K03.
    pub(super) fn open_dir_strict(
        root_fd: RawFd,
        rel_dir: &Path,
        create: bool,
    ) -> Result<OwnedFd, OciError> {
        // SAFETY: Duplicate root_fd so returned OwnedFd owns its own FD.
        let dup_raw = unsafe { libc::fcntl(root_fd, libc::F_DUPFD_CLOEXEC, 0) };
        if dup_raw < 0 {
            return Err(OciError::Io(io::Error::last_os_error()));
        }
        let mut cur = unsafe { OwnedFd::from_raw_fd(dup_raw) };

        for comp in rel_dir.components() {
            let Component::Normal(seg) = comp else {
                if matches!(comp, Component::CurDir) {
                    continue;
                }
                return Err(OciError::UnsafePath(rel_dir.display().to_string()));
            };
            let seg_c = CString::new(seg.as_bytes())
                .map_err(|_| OciError::UnsafePath(rel_dir.display().to_string()))?;
            let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
            let mut created = false;
            // SAFETY: Valid dirfd and single NUL-terminated component.
            let mut next = unsafe { libc::openat(cur.as_raw_fd(), seg_c.as_ptr(), flags) };
            if next < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::ENOENT) && create {
                    // SAFETY: Valid dirfd and single component.
                    let mk = unsafe { libc::mkdirat(cur.as_raw_fd(), seg_c.as_ptr(), 0o755) };
                    if mk == 0 {
                        created = true;
                    } else {
                        let mk_err = io::Error::last_os_error();
                        if mk_err.raw_os_error() != Some(libc::EEXIST) {
                            return Err(OciError::Io(mk_err));
                        }
                    }
                    // Re-open with O_DIRECTORY | O_NOFOLLOW to defeat concurrent/preexisting symlinks
                    next = unsafe { libc::openat(cur.as_raw_fd(), seg_c.as_ptr(), flags) };
                } else if matches!(err.raw_os_error(), Some(libc::ELOOP) | Some(libc::ENOTDIR)) {
                    return Err(OciError::UnsafePath(format!(
                        "symlink or non-directory component in '{}'",
                        rel_dir.display()
                    )));
                } else {
                    return Err(OciError::Io(err));
                }
            }
            if next < 0 {
                let err = io::Error::last_os_error();
                if matches!(err.raw_os_error(), Some(libc::ELOOP) | Some(libc::ENOTDIR)) {
                    return Err(OciError::UnsafePath(format!(
                        "symlink or non-directory component in '{}'",
                        rel_dir.display()
                    )));
                }
                return Err(OciError::Io(err));
            }
            cur = unsafe { OwnedFd::from_raw_fd(next) };
            // Implicit tar directories must remain searchable by the guest, even when
            // the daemon uses a private umask. Preserve existing archive directories.
            if created && unsafe { libc::fchmod(cur.as_raw_fd(), 0o755) } != 0 {
                return Err(OciError::Io(io::Error::last_os_error()));
            }
        }
        Ok(cur)
    }

    pub(super) fn fchmod_safe(fd: RawFd, mode_bits: u32) {
        // Strip setuid/setgid bits from untrusted OCI archive entries
        let safe_mode = (mode_bits & !0o6000) as libc::mode_t;
        // SAFETY: Valid FD opened without following symlinks.
        unsafe {
            let _ = libc::fchmod(fd, safe_mode);
        }
    }

    pub(super) fn fchown_best_effort(fd: RawFd, uid: u32, gid: u32) {
        // SAFETY: Valid FD opened without following symlinks.
        unsafe {
            let _ = libc::fchown(fd, uid as libc::uid_t, gid as libc::gid_t);
        }
    }

    pub(super) fn unlink_leaf_if_non_dir(parent_fd: RawFd, leaf: &str) -> Result<(), OciError> {
        let leaf_c =
            CString::new(leaf.as_bytes()).map_err(|_| OciError::UnsafePath(leaf.to_owned()))?;
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: Valid dirfd, leaf name, AT_SYMLINK_NOFOLLOW.
        if unsafe { libc::fstatat(parent_fd, leaf_c.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) }
            == 0
        {
            if (st.st_mode & libc::S_IFMT) == libc::S_IFDIR {
                return Err(OciError::UnsafePath(format!(
                    "refusing to overwrite existing directory with non-directory '{leaf}'"
                )));
            }
            // SAFETY: Valid dirfd and leaf name.
            if unsafe { libc::unlinkat(parent_fd, leaf_c.as_ptr(), 0) } != 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() != Some(libc::ENOENT) {
                    return Err(OciError::Io(err));
                }
            }
        }
        Ok(())
    }

    pub(super) fn create_regular_at(parent_fd: RawFd, leaf: &str) -> Result<File, OciError> {
        unlink_leaf_if_non_dir(parent_fd, leaf)?;
        let leaf_c =
            CString::new(leaf.as_bytes()).map_err(|_| OciError::UnsafePath(leaf.to_owned()))?;
        // SAFETY: Valid dirfd, unique non-symlink creation.
        let raw = unsafe {
            libc::openat(
                parent_fd,
                leaf_c.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600,
            )
        };
        if raw < 0 {
            return Err(OciError::Io(io::Error::last_os_error()));
        }
        Ok(unsafe { File::from_raw_fd(raw) })
    }

    pub(super) fn create_symlink_at(
        parent_fd: RawFd,
        leaf: &str,
        target: &Path,
    ) -> Result<(), OciError> {
        unlink_leaf_if_non_dir(parent_fd, leaf)?;
        let leaf_c =
            CString::new(leaf.as_bytes()).map_err(|_| OciError::UnsafePath(leaf.to_owned()))?;
        let target_c = CString::new(target.as_os_str().as_bytes())
            .map_err(|_| OciError::UnsafePath(target.display().to_string()))?;
        // SAFETY: Valid dirfd and NUL-terminated target/leaf strings.
        if unsafe { libc::symlinkat(target_c.as_ptr(), parent_fd, leaf_c.as_ptr()) } != 0 {
            return Err(OciError::Io(io::Error::last_os_error()));
        }
        Ok(())
    }

    pub(super) fn create_hardlink_at(
        src_parent_fd: RawFd,
        src_leaf: &str,
        dst_parent_fd: RawFd,
        dst_leaf: &str,
    ) -> Result<(), OciError> {
        let src_c = CString::new(src_leaf.as_bytes())
            .map_err(|_| OciError::UnsafePath(src_leaf.to_owned()))?;
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe {
            libc::fstatat(
                src_parent_fd,
                src_c.as_ptr(),
                &mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            return Err(OciError::Io(io::Error::last_os_error()));
        }
        if (st.st_mode & libc::S_IFMT) == libc::S_IFLNK {
            return Err(OciError::UnsafePath(format!(
                "refusing to hardlink symlink source '{src_leaf}'"
            )));
        }
        unlink_leaf_if_non_dir(dst_parent_fd, dst_leaf)?;
        let dst_c = CString::new(dst_leaf.as_bytes())
            .map_err(|_| OciError::UnsafePath(dst_leaf.to_owned()))?;
        // SAFETY: `linkat(..., 0)` does not follow symlinks at source or destination.
        if unsafe { libc::linkat(src_parent_fd, src_c.as_ptr(), dst_parent_fd, dst_c.as_ptr(), 0) }
            != 0
        {
            return Err(OciError::Io(io::Error::last_os_error()));
        }
        Ok(())
    }

    pub(super) fn mark_opaque_dir_at(
        root_fd: RawFd,
        parent_rel: &Path,
        mode: WhiteoutMode,
    ) -> Result<(), OciError> {
        let dir_fd = open_dir_strict(root_fd, parent_rel, true)?;
        match mode {
            WhiteoutMode::SidecarForTest => {
                let f = create_regular_at(dir_fd.as_raw_fd(), ".karyon-opaque")?;
                f.sync_all()?;
                Ok(())
            }
            WhiteoutMode::OverlayNative => {
                #[cfg(target_os = "linux")]
                {
                    let attr_name = CString::new("trusted.overlay.opaque")
                        .map_err(|_| OciError::UnsafePath("invalid xattr name".into()))?;
                    let val = b"y";
                    // SAFETY: `fsetxattr` operates strictly on verified non-symlink `dir_fd`.
                    let rc = unsafe {
                        libc::fsetxattr(
                            dir_fd.as_raw_fd(),
                            attr_name.as_ptr(),
                            val.as_ptr().cast(),
                            val.len(),
                            0,
                        )
                    };
                    if rc != 0 {
                        return Err(OciError::Io(io::Error::last_os_error()));
                    }
                    Ok(())
                }
                #[cfg(not(target_os = "linux"))]
                {
                    let f = create_regular_at(dir_fd.as_raw_fd(), ".karyon-opaque")?;
                    f.sync_all()?;
                    Ok(())
                }
            }
        }
    }

    pub(super) fn create_whiteout_at(
        root_fd: RawFd,
        parent_rel: &Path,
        target_name: &str,
        mode: WhiteoutMode,
    ) -> Result<(), OciError> {
        if target_name.is_empty()
            || target_name == "."
            || target_name == ".."
            || target_name.contains('/')
            || target_name.contains('\\')
            || target_name.contains('\0')
        {
            return Err(OciError::UnsafePath(format!(
                "invalid whiteout target '{target_name}'"
            )));
        }
        // Re-verify parent directory strictly via O_DIRECTORY | O_NOFOLLOW at execution time (K03)!
        let parent_fd = open_dir_strict(root_fd, parent_rel, true)?;
        match mode {
            WhiteoutMode::SidecarForTest => {
                let marker = format!(".karyon-wh.{target_name}");
                let f = create_regular_at(parent_fd.as_raw_fd(), &marker)?;
                f.sync_all()?;
                Ok(())
            }
            WhiteoutMode::OverlayNative => {
                #[cfg(target_os = "linux")]
                {
                    unlink_leaf_if_non_dir(parent_fd.as_raw_fd(), target_name)?;
                    let c_name = CString::new(target_name.as_bytes())
                        .map_err(|_| OciError::UnsafePath(target_name.to_owned()))?;
                    let dev = libc::makedev(0, 0);
                    // SAFETY: `mknodat` creates char(0,0) strictly inside verified `parent_fd`.
                    let rc =
                        unsafe { libc::mknodat(parent_fd.as_raw_fd(), c_name.as_ptr(), libc::S_IFCHR, dev) };
                    if rc != 0 {
                        return Err(OciError::Io(io::Error::last_os_error()));
                    }
                    Ok(())
                }
                #[cfg(not(target_os = "linux"))]
                {
                    let marker = format!(".karyon-wh.{target_name}");
                    let f = create_regular_at(parent_fd.as_raw_fd(), &marker)?;
                    f.sync_all()?;
                    Ok(())
                }
            }
        }
    }

    pub(super) fn fsync_fd(fd: RawFd) {
        // SAFETY: Valid FD.
        unsafe {
            let _ = libc::fsync(fd);
        }
    }
}

/// Unpacks a single OCI tar layer stream into `dest_root` with default resource bounds.
pub fn unpack_oci_tar_layer<R: Read>(
    reader: R,
    dest_root: &Path,
    mode: WhiteoutMode,
) -> Result<UnpackStats, OciError> {
    unpack_oci_tar_layer_with_limits(reader, dest_root, mode, UnpackLimits::default())
}

/// Unpacks a single OCI tar layer stream into `dest_root`, strictly anchoring all filesystem
/// mutations (`mkdirat`, `openat`, `fchmod`, `fchown`, `mknodat`, `fsetxattr`, `symlinkat`,
/// `linkat`) to `dest_root` descriptors (`O_NOFOLLOW`) and enforcing byte/entry budgets (K03, K13).
pub fn unpack_oci_tar_layer_with_limits<R: Read>(
    reader: R,
    dest_root: &Path,
    mode: WhiteoutMode,
    limits: UnpackLimits,
) -> Result<UnpackStats, OciError> {
    fs::create_dir_all(dest_root)?;
    let mut archive = Archive::new(reader);
    archive.set_preserve_permissions(true);
    archive.set_preserve_mtime(true);

    let mut stats = UnpackStats::default();
    let mut deferred_whiteouts: Vec<(PathBuf, String)> = Vec::new();
    let mut created_in_layer: HashSet<PathBuf> = HashSet::new();
    let mut dirs_to_sync: HashSet<PathBuf> = HashSet::new();
    let mut entry_count: usize = 0;

    #[cfg(unix)]
    let root_fd = unix_fs::open_root_dir(dest_root)?;

    for entry_res in archive.entries()? {
        entry_count += 1;
        if entry_count > limits.max_entries {
            return Err(OciError::InvalidArchive(format!(
                "OCI layer exceeds maximum entry count ({})",
                limits.max_entries
            )));
        }
        let mut entry = entry_res?;
        let raw_path = entry.path()?.into_owned();
        let rel = sanitize_relative_path(&raw_path)?;
        if rel.as_os_str().is_empty() {
            continue;
        }

        let file_name = rel
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        let parent_rel = rel.parent().map(Path::to_path_buf).unwrap_or_default();

        if file_name == ".wh..wh..opq" {
            #[cfg(unix)]
            {
                use std::os::fd::AsRawFd;
                unix_fs::mark_opaque_dir_at(root_fd.as_raw_fd(), &parent_rel, mode)?;
            }
            #[cfg(not(unix))]
            {
                let parent_abs = dest_root.join(&parent_rel);
                fs::create_dir_all(&parent_abs)?;
                let f = File::create(parent_abs.join(".karyon-opaque"))?;
                f.sync_all()?;
            }
            dirs_to_sync.insert(parent_rel);
            stats.opaque_dirs_marked += 1;
            continue;
        }
        if let Some(wh_target) = file_name.strip_prefix(".wh.") {
            if wh_target.is_empty()
                || wh_target == "."
                || wh_target == ".."
                || wh_target.contains('/')
                || wh_target.contains('\\')
            {
                return Err(OciError::UnsafePath(format!(
                    "invalid whiteout target '{wh_target}'"
                )));
            }
            deferred_whiteouts.push((parent_rel, wh_target.to_owned()));
            continue;
        }

        let entry_type = entry.header().entry_type();
        match entry_type {
            EntryType::Directory => {
                #[cfg(unix)]
                {
                    use std::os::fd::AsRawFd;
                    let dir_fd = unix_fs::open_dir_strict(root_fd.as_raw_fd(), &rel, true)?;
                    if let Ok(mode_bits) = entry.header().mode() {
                        unix_fs::fchmod_safe(dir_fd.as_raw_fd(), mode_bits);
                    }
                    if let (Ok(uid), Ok(gid)) = (entry.header().uid(), entry.header().gid()) {
                        unix_fs::fchown_best_effort(dir_fd.as_raw_fd(), uid as u32, gid as u32);
                    }
                }
                #[cfg(not(unix))]
                {
                    let dst = dest_root.join(&rel);
                    verify_no_symlinks_non_unix(dest_root, &rel)?;
                    fs::create_dir_all(&dst)?;
                }
                dirs_to_sync.insert(rel.clone());
                created_in_layer.insert(rel);
                stats.dirs_created += 1;
            }
            EntryType::Regular | EntryType::Continuous => {
                let remaining = limits.max_bytes.saturating_sub(stats.bytes_written);
                let mut limited = (&mut entry).take(remaining.saturating_add(1));

                #[cfg(unix)]
                let copied = {
                    use std::os::fd::AsRawFd;
                    let parent_fd =
                        unix_fs::open_dir_strict(root_fd.as_raw_fd(), &parent_rel, true)?;
                    let mut out = unix_fs::create_regular_at(parent_fd.as_raw_fd(), &file_name)?;
                    let copied = io::copy(&mut limited, &mut out)?;
                    if copied > remaining {
                        return Err(OciError::InvalidArchive(format!(
                            "OCI layer exceeds maximum unpacked bytes ({})",
                            limits.max_bytes
                        )));
                    }
                    io::Write::flush(&mut out)?;
                    if let Ok(mode_bits) = entry.header().mode() {
                        unix_fs::fchmod_safe(out.as_raw_fd(), mode_bits);
                    }
                    if let (Ok(uid), Ok(gid)) = (entry.header().uid(), entry.header().gid()) {
                        unix_fs::fchown_best_effort(out.as_raw_fd(), uid as u32, gid as u32);
                    }
                    copied
                };
                #[cfg(not(unix))]
                let copied = {
                    verify_no_symlinks_non_unix(dest_root, &rel)?;
                    let dst = dest_root.join(&rel);
                    if let Some(p) = dst.parent() {
                        fs::create_dir_all(p)?;
                    }
                    if fs::symlink_metadata(&dst).is_ok() {
                        let _ = fs::remove_file(&dst);
                    }
                    let mut out = fs::OpenOptions::new()
                        .create(true)
                        .write(true)
                        .truncate(true)
                        .open(&dst)?;
                    let copied = io::copy(&mut limited, &mut out)?;
                    if copied > remaining {
                        return Err(OciError::InvalidArchive(format!(
                            "OCI layer exceeds maximum unpacked bytes ({})",
                            limits.max_bytes
                        )));
                    }
                    io::Write::flush(&mut out)?;
                    copied
                };

                dirs_to_sync.insert(parent_rel);
                created_in_layer.insert(rel);
                stats.files_unpacked += 1;
                stats.bytes_written += copied;
            }
            EntryType::Symlink => {
                let target = entry
                    .link_name()?
                    .ok_or_else(|| OciError::UnsafePath("symlink missing target".into()))?
                    .into_owned();
                let dst_virtual = dest_root.join(&rel);
                verify_symlink_target_safe(dest_root, &dst_virtual, &target)?;
                #[cfg(unix)]
                {
                    use std::os::fd::AsRawFd;
                    let parent_fd =
                        unix_fs::open_dir_strict(root_fd.as_raw_fd(), &parent_rel, true)?;
                    unix_fs::create_symlink_at(parent_fd.as_raw_fd(), &file_name, &target)?;
                }
                #[cfg(not(unix))]
                {
                    verify_no_symlinks_non_unix(dest_root, &parent_rel)?;
                    if let Some(p) = dst_virtual.parent() {
                        fs::create_dir_all(p)?;
                    }
                    if fs::symlink_metadata(&dst_virtual).is_ok() {
                        let _ = fs::remove_file(&dst_virtual);
                    }
                    let mut out = File::create(&dst_virtual)?;
                    io::Write::write_all(&mut out, target.to_string_lossy().as_bytes())?;
                }
                dirs_to_sync.insert(parent_rel);
                created_in_layer.insert(rel);
                stats.symlinks_created += 1;
            }
            EntryType::Link => {
                let raw_link = entry
                    .link_name()?
                    .ok_or_else(|| OciError::UnsafePath("hardlink missing target".into()))?
                    .into_owned();
                let clean_link = sanitize_relative_path(&raw_link)?;
                let src_parent_rel = clean_link
                    .parent()
                    .map(Path::to_path_buf)
                    .unwrap_or_default();
                let src_leaf = clean_link
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .ok_or_else(|| OciError::UnsafePath(raw_link.display().to_string()))?;
                #[cfg(unix)]
                {
                    use std::os::fd::AsRawFd;
                    let src_parent_fd =
                        unix_fs::open_dir_strict(root_fd.as_raw_fd(), &src_parent_rel, false)?;
                    let dst_parent_fd =
                        unix_fs::open_dir_strict(root_fd.as_raw_fd(), &parent_rel, true)?;
                    unix_fs::create_hardlink_at(
                        src_parent_fd.as_raw_fd(),
                        &src_leaf,
                        dst_parent_fd.as_raw_fd(),
                        &file_name,
                    )?;
                }
                #[cfg(not(unix))]
                {
                    verify_no_symlinks_non_unix(dest_root, &clean_link)?;
                    verify_no_symlinks_non_unix(dest_root, &rel)?;
                    let link_src = dest_root.join(&clean_link);
                    let dst = dest_root.join(&rel);
                    if let Some(p) = dst.parent() {
                        fs::create_dir_all(p)?;
                    }
                    if fs::symlink_metadata(&dst).is_ok() {
                        let _ = fs::remove_file(&dst);
                    }
                    fs::hard_link(&link_src, &dst)?;
                }
                dirs_to_sync.insert(parent_rel);
                created_in_layer.insert(rel);
                stats.hardlinks_created += 1;
            }
            EntryType::Char | EntryType::Block | EntryType::Fifo => {
                return Err(OciError::UnsafePath(format!(
                    "device/fifo entry '{}' rejected in OCI layer unpack",
                    raw_path.display()
                )));
            }
            _ => {
                // Ignore PAX/GNU metadata extensions handled internally by `tar` crate
            }
        }
    }

    // Apply deferred whiteouts strictly anchored to `root_fd` — re-verifying every parent segment!
    for (parent_rel, target_name) in deferred_whiteouts {
        let recreated = parent_rel.join(&target_name);
        if !created_in_layer.contains(&recreated) {
            #[cfg(unix)]
            {
                use std::os::fd::AsRawFd;
                unix_fs::create_whiteout_at(root_fd.as_raw_fd(), &parent_rel, &target_name, mode)?;
            }
            #[cfg(not(unix))]
            {
                verify_no_symlinks_non_unix(dest_root, &parent_rel)?;
                let parent_abs = dest_root.join(&parent_rel);
                fs::create_dir_all(&parent_abs)?;
                let marker = parent_abs.join(format!(".karyon-wh.{target_name}"));
                let f = File::create(&marker)?;
                f.sync_all()?;
            }
            dirs_to_sync.insert(parent_rel);
            stats.whiteouts_converted += 1;
        }
    }

    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        for rel_dir in dirs_to_sync {
            if let Ok(fd) = unix_fs::open_dir_strict(root_fd.as_raw_fd(), &rel_dir, false) {
                unix_fs::fsync_fd(fd.as_raw_fd());
            }
        }
        unix_fs::fsync_fd(root_fd.as_raw_fd());
    }

    Ok(stats)
}

#[cfg(not(unix))]
fn verify_no_symlinks_non_unix(root: &Path, rel: &Path) -> Result<(), OciError> {
    let mut cur = root.to_path_buf();
    for comp in rel.components() {
        let Component::Normal(seg) = comp else {
            if matches!(comp, Component::CurDir) {
                continue;
            }
            return Err(OciError::UnsafePath(rel.display().to_string()));
        };
        cur.push(seg);
        if let Ok(meta) = fs::symlink_metadata(&cur)
            && meta.file_type().is_symlink()
        {
            return Err(OciError::UnsafePath(format!(
                "symlink component '{}' in archive unpack",
                cur.display()
            )));
        }
    }
    Ok(())
}

/// Fsyncs a directory so renames/creates inside it survive power loss.
pub fn sync_dir(dir: &Path) -> Result<(), OciError> {
    #[cfg(unix)]
    {
        let f = File::open(dir)?;
        f.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
    Ok(())
}

/// Helper to build a single-file uncompressed tar layer (used by fixtures & unit tests).
pub fn build_tar_with_entry(path: &str, data: &[u8]) -> Vec<u8> {
    build_tar_with_entries(&[(path, data)])
}

/// Helper to construct an in-memory tar with multiple entries, allowing raw paths for tests.
pub fn build_tar_with_entries(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut buf = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut buf);
        for (path, data) in entries {
            let mut header = tar::Header::new_ustar();
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            // Write raw name bytes when path contains `..` or starts with `/` so tests can verify
            // unpacker rejection of malicious tar headers.
            if path.contains("..") || path.starts_with('/') {
                if let Some(ustar) = header.as_ustar_mut() {
                    let bytes = path.as_bytes();
                    let n = bytes.len().min(ustar.name.len());
                    ustar.name[..n].copy_from_slice(&bytes[..n]);
                }
                header.set_cksum();
                let _ = builder.append(&header, *data);
            } else {
                let _ = builder.append_data(&mut header, *path, *data);
            }
        }
        let _ = builder.finish();
    }
    buf
}
