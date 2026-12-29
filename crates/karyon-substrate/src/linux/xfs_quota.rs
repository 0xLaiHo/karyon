//! Kernel-enforced project quotas (`FS_IOC_FSSETXATTR` + `quotactl(Q_XSETQLIM, PRJQUOTA)`)
//! for `OverlayFsBackend` writable roots without loopback double-journaling.
//!
//! Works uniformly on both XFS (`mount -o prjquota`) and ext4 (`mkfs.ext4 -O project,quota`,
//! `mount -o prjquota`) because Linux's VFS quota layer handles `Q_XSETQLIM` for all
//! `PRJQUOTA`-enabled filesystems.

use crate::SubstrateError;
use std::ffi::CString;
use std::fs::{self, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

// Linux `<linux/fs.h>` ioctl numbers (architecture-independent fixed constants on Linux)
const FS_IOC_FSGETXATTR: libc::c_ulong = 0x801c_581f;
const FS_IOC_FSSETXATTR: libc::c_ulong = 0x401c_5820;
const FS_XFLAG_PROJINHERIT: u32 = 0x0000_0200;

// Linux `<linux/dqblk_xfs.h>` & `<sys/quota.h>` constants
const PRJQUOTA: i32 = 2;
const Q_XSETQLIM: i32 = 0x5804; // ('X' << 8) + 4
const Q_XGETQUOTA: i32 = 0x5803; // ('X' << 8) + 3
const FS_DQUOT_VERSION: i8 = 1;
const XFS_PROJ_QUOTA: i8 = 1 << 2; // 4
const FS_DQ_BSOFT: i32 = 1 << 2;
const FS_DQ_BHARD: i32 = 1 << 3;

const fn qcmd(cmd: i32, qtype: i32) -> i32 {
    (cmd << 8) | (qtype & 0xFF)
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FsXAttr {
    fsx_xflags: u32,
    fsx_extsize: u32,
    fsx_nextents: u32,
    fsx_projid: u32,
    fsx_cowextsize: u32,
    fsx_pad: [u8; 8],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FsDiskQuota {
    d_version: i8,
    d_flags: i8,
    d_fieldmask: u16,
    d_id: u32,
    d_blk_hardlimit: u64,
    d_blk_softlimit: u64,
    d_ino_hardlimit: u64,
    d_ino_softlimit: u64,
    d_bcount: u64,
    d_icount: u64,
    d_itimer: i32,
    d_btimer: i32,
    d_iwarns: u16,
    d_bwarns: u16,
    d_padding2: i32,
    d_rtb_hardlimit: u64,
    d_rtb_softlimit: u64,
    d_rtbcount: u64,
    d_rtbtimer: i32,
    d_rtbwarns: u16,
    d_padding3: i16,
    d_padding4: [i8; 8],
}

/// Resolves the backing block device (e.g. `/dev/nvme0n1p2` or `/dev/loop0`) for a mounted
/// filesystem path by finding the longest matching mountpoint in `/proc/self/mountinfo`.
pub fn resolve_mount_block_device(path: &Path) -> Result<(PathBuf, String), SubstrateError> {
    let canonical = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let target_str = canonical.to_string_lossy();
    let mountinfo = fs::read_to_string("/proc/self/mountinfo")?;

    let mut best_len = 0usize;
    let mut best: Option<(PathBuf, String)> = None;

    for line in mountinfo.lines() {
        let Some((left, right)) = line.split_once(" - ") else {
            continue;
        };
        let left_parts: Vec<&str> = left.split_whitespace().collect();
        if left_parts.len() < 5 {
            continue;
        }
        let mount_point = unescape_mount_path(left_parts[4]);
        let right_parts: Vec<&str> = right.split_whitespace().collect();
        if right_parts.len() < 2 {
            continue;
        }
        let fstype = right_parts[0];
        let source = right_parts[1];

        let matches = target_str == mount_point
            || (mount_point == "/" && target_str.starts_with('/'))
            || (target_str.starts_with(&mount_point)
                && target_str.as_bytes().get(mount_point.len()) == Some(&b'/'));
        if matches && mount_point.len() >= best_len {
            best_len = mount_point.len();
            best = Some((PathBuf::from(source), fstype.to_owned()));
        }
    }

    best.ok_or_else(|| {
        SubstrateError::Quota(format!(
            "unable to resolve backing block device for '{}'",
            path.display()
        ))
    })
}

/// Assigns `projid` and enables `FS_XFLAG_PROJINHERIT` on `dir` via `FS_IOC_FSSETXATTR` so all
/// child files and subdirectories created beneath it automatically inherit `projid` in the kernel.
pub fn set_dir_project_id(dir: &Path, projid: u32) -> Result<(), SubstrateError> {
    fs::create_dir_all(dir)?;
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
        .open(dir)?;

    let mut attr = FsXAttr::default();
    // SAFETY: `attr` matches kernel `struct fsxattr` (28 bytes) for `FS_IOC_FSGETXATTR`.
    if unsafe { libc::ioctl(f.as_raw_fd(), FS_IOC_FSGETXATTR, &mut attr) } != 0 {
        return Err(SubstrateError::Quota(format!(
            "FS_IOC_FSGETXATTR failed on '{}': {}",
            dir.display(),
            io::Error::last_os_error()
        )));
    }
    attr.fsx_projid = projid;
    attr.fsx_xflags |= FS_XFLAG_PROJINHERIT;
    // SAFETY: `attr` matches kernel `struct fsxattr` for `FS_IOC_FSSETXATTR`.
    if unsafe { libc::ioctl(f.as_raw_fd(), FS_IOC_FSSETXATTR, &attr) } != 0 {
        return Err(SubstrateError::Quota(format!(
            "FS_IOC_FSSETXATTR(projid={projid}, PROJINHERIT) failed on '{}': {}",
            dir.display(),
            io::Error::last_os_error()
        )));
    }
    Ok(())
}

/// Reads the current kernel `projid` and `PROJINHERIT` flag on a directory or file.
pub fn get_path_project_id(path: &Path) -> Result<(u32, bool), SubstrateError> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC)
        .open(path)?;
    let mut attr = FsXAttr::default();
    // SAFETY: `attr` matches kernel `struct fsxattr` for `FS_IOC_FSGETXATTR`.
    if unsafe { libc::ioctl(f.as_raw_fd(), FS_IOC_FSGETXATTR, &mut attr) } != 0 {
        return Err(SubstrateError::Quota(format!(
            "FS_IOC_FSGETXATTR failed on '{}': {}",
            path.display(),
            io::Error::last_os_error()
        )));
    }
    Ok((attr.fsx_projid, (attr.fsx_xflags & FS_XFLAG_PROJINHERIT) != 0))
}

/// Enforces a hard MiB block quota for `projid` on `backing_mount` via kernel `quotactl(Q_XSETQLIM, PRJQUOTA)`.
/// Passing `quota_mb == 0` clears the quota limit for `projid`.
pub fn set_project_quota_limit(
    backing_mount: &Path,
    projid: u32,
    quota_mb: u64,
) -> Result<(), SubstrateError> {
    let (block_dev, fstype) = resolve_mount_block_device(backing_mount)?;
    let dev_c = CString::new(block_dev.as_os_str().as_bytes())
        .map_err(|_| SubstrateError::Quota("invalid block device path".into()))?;

    // `fs_disk_quota` block limits are denominated in 512-byte Basic Blocks (BB).
    // 1 MiB = 1024 * 1024 / 512 = 2048 BBs.
    let hard_bbs = quota_mb.saturating_mul(2048);
    let mut dq = FsDiskQuota {
        d_version: FS_DQUOT_VERSION,
        d_flags: XFS_PROJ_QUOTA,
        d_fieldmask: (FS_DQ_BHARD | FS_DQ_BSOFT) as u16,
        d_id: projid,
        d_blk_hardlimit: hard_bbs,
        d_blk_softlimit: hard_bbs,
        ..Default::default()
    };

    // SAFETY: `dev_c` is NUL-terminated and `dq` matches Linux kernel `struct fs_disk_quota`.
    let rc = unsafe {
        libc::quotactl(
            qcmd(Q_XSETQLIM, PRJQUOTA),
            dev_c.as_ptr(),
            projid as libc::c_int,
            (&mut dq as *mut FsDiskQuota).cast::<libc::c_char>(),
        )
    };
    if rc != 0 {
        let err = io::Error::last_os_error();
        return Err(SubstrateError::Quota(format!(
            "quotactl(Q_XSETQLIM, PRJQUOTA, dev={}, fs={fstype}, projid={projid}, quota_mb={quota_mb}) failed: {err}",
            block_dev.display()
        )));
    }
    Ok(())
}

/// Queries current `(used_bytes, hard_limit_bytes)` for `projid` on `backing_mount`.
pub fn get_project_quota_usage(
    backing_mount: &Path,
    projid: u32,
) -> Result<(u64, u64), SubstrateError> {
    let (block_dev, _) = resolve_mount_block_device(backing_mount)?;
    let dev_c = CString::new(block_dev.as_os_str().as_bytes())
        .map_err(|_| SubstrateError::Quota("invalid block device path".into()))?;
    let mut dq = FsDiskQuota::default();
    // SAFETY: `dev_c` is NUL-terminated and `dq` matches Linux kernel `struct fs_disk_quota`.
    let rc = unsafe {
        libc::quotactl(
            qcmd(Q_XGETQUOTA, PRJQUOTA),
            dev_c.as_ptr(),
            projid as libc::c_int,
            (&mut dq as *mut FsDiskQuota).cast::<libc::c_char>(),
        )
    };
    if rc != 0 {
        return Err(SubstrateError::Quota(format!(
            "quotactl(Q_XGETQUOTA, PRJQUOTA, dev={}, projid={projid}) failed: {}",
            block_dev.display(),
            io::Error::last_os_error()
        )));
    }
    Ok((
        dq.d_bcount.saturating_mul(512),
        dq.d_blk_hardlimit.saturating_mul(512),
    ))
}

/// Applies `projid` + `FS_XFLAG_PROJINHERIT` on `dir` and sets the kernel project quota hard limit.
pub fn apply_directory_project_quota(
    backing_mount: &Path,
    dir: &Path,
    projid: u32,
    quota_mb: u64,
) -> Result<(), SubstrateError> {
    set_dir_project_id(dir, projid)?;
    set_project_quota_limit(backing_mount, projid, quota_mb)?;
    Ok(())
}

fn unescape_mount_path(raw: &str) -> String {
    raw.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}
