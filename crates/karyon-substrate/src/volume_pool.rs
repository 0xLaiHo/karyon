use crate::SubstrateError;
use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use std::sync::Mutex;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QuotaBackingMode {
    /// Directory-backed writable roots on native ext4 (zero loopback mount overhead for fast
    /// OverlayFS iterations; quota accounting recorded separately).
    DirectoryTracked,
    /// Sparse ext4 loopback volume per Capsule prepared from an offline `mkfs.ext4` template
    /// enforcing strict MiB `diskQuotaMb` across `root_upper`, `ws_upper`, and `home_upper`
    /// (ADR-0011, ADR-0014).
    SparseExt4Loop,
    /// Production kernel project quota (`FS_IOC_FSSETXATTR` `FS_XFLAG_PROJINHERIT` +
    /// `quotactl(Q_XSETQLIM, PRJQUOTA)`) on XFS (`-o prjquota`) or ext4 (`-O project,quota`)
    /// enforcing hard `diskQuotaMb` at native VFS speed with zero loopback double-journaling.
    XfsProjectQuota { backing_mount: PathBuf },
}

#[derive(Clone, Debug)]
pub struct AllocatedWritableRoot {
    pub backing_mode: QuotaBackingMode,
    pub disk_quota_mb: u64,
    pub mount_dir: PathBuf,
    pub image_file: Option<PathBuf>,
    pub project_id: Option<u32>,
}

/// Manages MiB-denominated (`2^20` bytes) writable roots for Capsules.
pub struct VolumePool {
    root_dir: PathBuf,
    mode: QuotaBackingMode,
    #[cfg(target_os = "linux")]
    project_ids: Option<Mutex<rusqlite::Connection>>,
}

impl VolumePool {
    pub fn new(root_dir: PathBuf, mode: QuotaBackingMode) -> Result<Self, SubstrateError> {
        fs::create_dir_all(root_dir.join("templates"))?;
        fs::create_dir_all(root_dir.join("volumes"))?;
        #[cfg(target_os = "linux")]
        let project_ids = if let QuotaBackingMode::XfsProjectQuota { backing_mount } = &mode {
            Some(Mutex::new(open_project_ids(backing_mount)?))
        } else {
            None
        };
        Ok(Self {
            root_dir,
            mode,
            #[cfg(target_os = "linux")]
            project_ids,
        })
    }

    pub fn mode(&self) -> &QuotaBackingMode {
        &self.mode
    }

    /// Prepares an offline sparse ext4 template for `disk_quota_mb` MiB using trusted host
    /// `/usr/sbin/mkfs.ext4` (never called on hot Fork/acquire path once prepared — ADR-0014).
    pub fn ensure_ext4_template(&self, disk_quota_mb: u64) -> Result<PathBuf, SubstrateError> {
        let tpl = self
            .root_dir
            .join("templates")
            .join(format!("ext4-{}mib.img", disk_quota_mb));
        if tpl.exists() {
            return Ok(tpl);
        }

        let size_bytes = disk_quota_mb
            .checked_mul(1024 * 1024)
            .ok_or_else(|| SubstrateError::Quota("diskQuotaMb overflow".into()))?;
        let tmp = self
            .root_dir
            .join("templates")
            .join(format!("ext4-{}mib.tmp", disk_quota_mb));
        let file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp)?;
        file.set_len(size_bytes)?;
        file.sync_all()?;
        drop(file);

        #[cfg(target_os = "linux")]
        {
            let mkfs = Path::new("/usr/sbin/mkfs.ext4");
            let mkfs_bin = if mkfs.exists() {
                mkfs
            } else {
                Path::new("/sbin/mkfs.ext4")
            };
            if !mkfs_bin.exists() {
                let _ = fs::remove_file(&tmp);
                return Err(SubstrateError::Quota(
                    "mkfs.ext4 not found at /usr/sbin/mkfs.ext4 or /sbin/mkfs.ext4".into(),
                ));
            }
            let out = std::process::Command::new(mkfs_bin)
                .args([
                    "-q",
                    "-F",
                    "-b",
                    "4096",
                    "-E",
                    "lazy_itable_init=0,lazy_journal_init=0",
                ])
                .arg(&tmp)
                .output()?;
            if !out.status.success() {
                let _ = fs::remove_file(&tmp);
                return Err(SubstrateError::Quota(format!(
                    "mkfs.ext4 failed: {}",
                    String::from_utf8_lossy(&out.stderr)
                )));
            }
        }

        fs::rename(&tmp, &tpl)?;
        Ok(tpl)
    }

    pub fn allocate_writable_root(
        &self,
        slot_id: &str,
        disk_quota_mb: u64,
    ) -> Result<AllocatedWritableRoot, SubstrateError> {
        let mount_dir = self.root_dir.join("volumes").join(slot_id);
        match &self.mode {
            QuotaBackingMode::DirectoryTracked => {
                fs::create_dir_all(&mount_dir)?;
                Ok(AllocatedWritableRoot {
                    backing_mode: QuotaBackingMode::DirectoryTracked,
                    disk_quota_mb,
                    mount_dir,
                    image_file: None,
                    project_id: None,
                })
            }
            QuotaBackingMode::SparseExt4Loop => {
                fs::create_dir_all(&mount_dir)?;
                let tpl = self.ensure_ext4_template(disk_quota_mb)?;
                let img = self
                    .root_dir
                    .join("volumes")
                    .join(format!("{slot_id}.ext4"));
                clone_or_copy_file(&tpl, &img)?;
                #[cfg(target_os = "linux")]
                {
                    let out = std::process::Command::new("/usr/bin/mount")
                        .args(["-o", "loop,rw,relatime,data=ordered,errors=remount-ro"])
                        .arg(&img)
                        .arg(&mount_dir)
                        .output()?;
                    if !out.status.success() {
                        let _ = fs::remove_file(&img);
                        return Err(SubstrateError::Quota(format!(
                            "loop ext4 mount failed: {}",
                            String::from_utf8_lossy(&out.stderr)
                        )));
                    }
                }
                Ok(AllocatedWritableRoot {
                    backing_mode: QuotaBackingMode::SparseExt4Loop,
                    disk_quota_mb,
                    mount_dir,
                    image_file: Some(img),
                    project_id: None,
                })
            }
            QuotaBackingMode::XfsProjectQuota { backing_mount } => {
                #[cfg(not(target_os = "linux"))]
                {
                    let _ = backing_mount;
                    Err(SubstrateError::UnsupportedBackend(
                        "project quotas require Linux".into(),
                    ))
                }
                #[cfg(target_os = "linux")]
                {
                    let proj_root = backing_mount.join("karyon-prjquota").join(slot_id);
                    fs::create_dir_all(&proj_root)?;
                    let allocator = self.project_ids.as_ref().ok_or_else(|| {
                        SubstrateError::Quota("missing project ID allocator".into())
                    })?;
                    let projid: u32 = {
                        let mut conn = allocator.lock().unwrap_or_else(|e| e.into_inner());
                        let tx = conn
                            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                        let next = tx.query_row("UPDATE project_ids SET last_id=last_id+1 WHERE last_id<4294967295 RETURNING last_id",
                            [], |row| row.get(0))?;
                        tx.commit()?;
                        next
                    };
                    crate::linux::xfs_quota::apply_directory_project_quota(
                        backing_mount,
                        &proj_root,
                        projid,
                        disk_quota_mb.max(1),
                    )?;
                    Ok(AllocatedWritableRoot {
                        backing_mode: QuotaBackingMode::XfsProjectQuota {
                            backing_mount: backing_mount.clone(),
                        },
                        disk_quota_mb,
                        mount_dir: proj_root,
                        image_file: None,
                        project_id: Some(projid),
                    })
                }
            }
        }
    }

    pub fn release_writable_root(
        &self,
        root: &AllocatedWritableRoot,
    ) -> Result<(), SubstrateError> {
        match &root.backing_mode {
            QuotaBackingMode::SparseExt4Loop => {
                #[cfg(target_os = "linux")]
                {
                    let _ = crate::linux::overlay::unmount_path(&root.mount_dir);
                }
                if let Some(img) = &root.image_file
                    && img.exists()
                {
                    let _ = fs::remove_file(img);
                }
            }
            QuotaBackingMode::XfsProjectQuota { backing_mount } => {
                #[cfg(target_os = "linux")]
                if let Some(projid) = root.project_id {
                    let _ =
                        crate::linux::xfs_quota::set_project_quota_limit(backing_mount, projid, 0);
                }
            }
            QuotaBackingMode::DirectoryTracked => {}
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn open_project_ids(backing_mount: &Path) -> Result<rusqlite::Connection, SubstrateError> {
    let root = backing_mount.join("karyon-prjquota");
    fs::create_dir_all(&root)?;
    let mut conn = rusqlite::Connection::open(root.join(".project-ids.sqlite"))?;
    conn.execute_batch("PRAGMA synchronous=FULL;
        CREATE TABLE IF NOT EXISTS project_ids(singleton INTEGER PRIMARY KEY CHECK(singleton=1),last_id INTEGER NOT NULL);")?;
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let initialized: bool =
        tx.query_row("SELECT EXISTS(SELECT 1 FROM project_ids)", [], |r| r.get(0))?;
    if !initialized {
        // Upgrade existing pools before reserving the first ID in the new allocator.
        let mut highest = 9_999;
        for entry in fs::read_dir(&root)? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                let (projid, _) = crate::linux::xfs_quota::get_path_project_id(&entry.path())?;
                highest = highest.max(projid);
            }
        }
        tx.execute("INSERT INTO project_ids VALUES (1,?1)", [highest])?;
    }
    tx.commit()?;
    Ok(conn)
}

fn clone_or_copy_file(src: &Path, dst: &Path) -> Result<(), SubstrateError> {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd;
        const FICLONE: libc::c_ulong = 0x4004_9409;
        let src_f = fs::File::open(src)?;
        let dst_f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(dst)?;
        // Try O(1) reflink FICLONE on XFS/Btrfs; fall back to standard copy on ext4.
        // SAFETY: valid open file descriptors for FICLONE ioctl.
        let rc = unsafe { libc::ioctl(dst_f.as_raw_fd(), FICLONE, src_f.as_raw_fd()) };
        if rc == 0 {
            dst_f.sync_all()?;
            return Ok(());
        }
    }
    fs::copy(src, dst)?;
    Ok(())
}
