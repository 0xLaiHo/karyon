use crate::SubstrateError;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct LinuxEnvironmentManifest {
    pub kernel_release: String,
    pub kernel_version: String,
    pub distro_pretty_name: String,
    pub arch: String,
    pub page_size_bytes: usize,
    pub is_wsl2: bool,
    pub cgroup_v2_mounted: bool,
    pub cgroup_v2_controllers: Vec<String>,
    pub overlayfs_supported: bool,
    pub root_fs_type: String,
    pub state_dir: PathBuf,
    pub state_dir_fs_type: String,
    pub effective_euid: u32,
}

impl LinuxEnvironmentManifest {
    pub fn collect(state_dir: &Path) -> Result<Self, SubstrateError> {
        fs::create_dir_all(state_dir)?;
        let uname = rustix::system::uname();
        let kernel_release = uname.release().to_string_lossy().into_owned();
        let kernel_version = uname.version().to_string_lossy().into_owned();
        let arch = uname.machine().to_string_lossy().into_owned();
        let is_wsl2 = kernel_release.to_ascii_lowercase().contains("wsl");

        let distro_pretty_name = fs::read_to_string("/etc/os-release")
            .ok()
            .and_then(|s| {
                s.lines()
                    .find_map(|l| l.strip_prefix("PRETTY_NAME="))
                    .map(|v| v.trim_matches('"').to_owned())
            })
            .unwrap_or_else(|| "unknown".to_owned());

        // SAFETY: sysconf(_SC_PAGESIZE) has no safety preconditions.
        let page_size_bytes = unsafe { libc::sysconf(libc::_SC_PAGESIZE) }.max(4096) as usize;
        let cgroup_v2_mounted = Path::new("/sys/fs/cgroup/cgroup.controllers").exists();
        let cgroup_v2_controllers = fs::read_to_string("/sys/fs/cgroup/cgroup.controllers")
            .map(|s| s.split_whitespace().map(str::to_owned).collect())
            .unwrap_or_default();

        let overlayfs_supported = fs::read_to_string("/proc/filesystems")
            .map(|s| s.lines().any(|l| l.trim_end().ends_with("overlay")))
            .unwrap_or(false);

        let root_fs_type = statfs_type_name(Path::new("/"));
        let state_dir_fs_type = statfs_type_name(state_dir);
        // SAFETY: geteuid has no invariants.
        let effective_euid = unsafe { libc::geteuid() };

        Ok(Self {
            kernel_release,
            kernel_version,
            distro_pretty_name,
            arch,
            page_size_bytes,
            is_wsl2,
            cgroup_v2_mounted,
            cgroup_v2_controllers,
            overlayfs_supported,
            root_fs_type,
            state_dir: state_dir.to_path_buf(),
            state_dir_fs_type,
            effective_euid,
        })
    }
}

fn statfs_type_name(path: &Path) -> String {
    match rustix::fs::statfs(path) {
        Ok(st) => match st.f_type {
            0xEF53 => "ext4".to_owned(),
            0x5846_5342 => "xfs".to_owned(),
            0x9123_683E => "btrfs".to_owned(),
            0x0102_1994 => "tmpfs".to_owned(),
            0x794C_7630 => "overlayfs".to_owned(),
            0x0102_1997 => "v9fs/drvfs".to_owned(),
            other => format!("0x{other:x}"),
        },
        Err(_) => "unknown".to_owned(),
    }
}

/// Strict production cgroup v2 per-Capsule slice controller enforcing `memory.max`,
/// `memory.swap.max = 0`, `cpu.max`, `pids.max`, `cgroup.procs` enrollment, and `cgroup.freeze`.
#[derive(Clone, Debug)]
pub struct CgroupV2Controller {
    base_dir: PathBuf,
    delegated_controllers: Vec<String>,
}

impl CgroupV2Controller {
    /// Strict production initializer: validates unified cgroup v2 mount, creates `/sys/fs/cgroup/<slice>`,
    /// and delegates `memory`, `pids` (and `cpu` if available) into `<slice>/cgroup.subtree_control`.
    /// Fails closed if `memory` or `pids` delegation cannot be established.
    pub fn open_strict(slice_name: &str) -> Result<Self, SubstrateError> {
        let root = Path::new("/sys/fs/cgroup");
        let root_controllers_path = root.join("cgroup.controllers");
        if !root_controllers_path.exists() {
            return Err(SubstrateError::Isolation(
                "cgroup v2 unified hierarchy not mounted at /sys/fs/cgroup".into(),
            ));
        }

        let root_avail: Vec<String> = fs::read_to_string(&root_controllers_path)?
            .split_whitespace()
            .map(str::to_owned)
            .collect();

        for required in ["memory", "pids"] {
            if !root_avail.iter().any(|c| c == required) {
                return Err(SubstrateError::Isolation(format!(
                    "required cgroup v2 controller '{required}' unavailable in /sys/fs/cgroup/cgroup.controllers ({root_avail:?})"
                )));
            }
        }

        // Ensure root subtree_control exposes required controllers to our slice
        let root_subtree = fs::read_to_string(root.join("cgroup.subtree_control")).unwrap_or_default();
        let mut to_enable_root = Vec::new();
        for ctrl in ["cpu", "memory", "pids"] {
            if root_avail.iter().any(|c| c == ctrl)
                && !root_subtree.split_whitespace().any(|c| c == ctrl)
            {
                to_enable_root.push(format!("+{ctrl}"));
            }
        }
        if !to_enable_root.is_empty() {
            let line = format!("{}\n", to_enable_root.join(" "));
            fs::write(root.join("cgroup.subtree_control"), line).map_err(|e| {
                SubstrateError::Isolation(format!(
                    "failed enabling root cgroup.subtree_control ({to_enable_root:?}): {e}"
                ))
            })?;
        }

        let base_dir = root.join(slice_name);
        fs::create_dir_all(&base_dir).map_err(|e| {
            SubstrateError::Isolation(format!(
                "failed creating cgroup slice {}: {e}",
                base_dir.display()
            ))
        })?;

        let slice_avail: Vec<String> = fs::read_to_string(base_dir.join("cgroup.controllers"))?
            .split_whitespace()
            .map(str::to_owned)
            .collect();
        let slice_subtree =
            fs::read_to_string(base_dir.join("cgroup.subtree_control")).unwrap_or_default();
        let mut to_enable_slice = Vec::new();
        for ctrl in ["cpu", "memory", "pids"] {
            if slice_avail.iter().any(|c| c == ctrl)
                && !slice_subtree.split_whitespace().any(|c| c == ctrl)
            {
                to_enable_slice.push(format!("+{ctrl}"));
            }
        }
        if !to_enable_slice.is_empty() {
            let line = format!("{}\n", to_enable_slice.join(" "));
            fs::write(base_dir.join("cgroup.subtree_control"), line).map_err(|e| {
                SubstrateError::Isolation(format!(
                    "failed enabling {}/cgroup.subtree_control ({to_enable_slice:?}): {e}",
                    base_dir.display()
                ))
            })?;
        }

        let delegated_controllers: Vec<String> =
            fs::read_to_string(base_dir.join("cgroup.subtree_control"))?
                .split_whitespace()
                .map(str::to_owned)
                .collect();

        for required in ["memory", "pids"] {
            if !delegated_controllers.iter().any(|c| c == required) {
                return Err(SubstrateError::Isolation(format!(
                    "cgroup slice '{}' failed delegating required controller '{required}' (got {delegated_controllers:?})",
                    base_dir.display()
                )));
            }
        }

        Ok(Self {
            base_dir,
            delegated_controllers,
        })
    }

    pub fn open_or_none(slice_name: &str) -> Option<Self> {
        Self::open_strict(slice_name).ok()
    }

    pub fn base_dir(&self) -> &Path {
        &self.base_dir
    }

    pub fn delegated_controllers(&self) -> &[String] {
        &self.delegated_controllers
    }

    pub fn capsule_cgroup_dir(&self, capsule_id: &str) -> PathBuf {
        self.base_dir.join(capsule_id)
    }

    /// Creates the Capsule's leaf cgroup and strictly enforces `memory.max`, `memory.swap.max = 0`,
    /// `pids.max`, and `cpu.max`. Fails closed if any required limit write fails.
    pub fn ensure_capsule_cgroup_strict(
        &self,
        capsule_id: &str,
        cpu_millicores: u32,
        memory_mb: u64,
        max_pids: u32,
    ) -> Result<PathBuf, SubstrateError> {
        let dir = self.capsule_cgroup_dir(capsule_id);
        fs::create_dir_all(&dir).map_err(|e| {
            SubstrateError::Isolation(format!(
                "failed creating capsule cgroup {}: {e}",
                dir.display()
            ))
        })?;

        let mem_bytes = memory_mb.max(16).saturating_mul(1024 * 1024);
        fs::write(dir.join("memory.max"), format!("{mem_bytes}\n")).map_err(|e| {
            SubstrateError::Isolation(format!(
                "failed writing {}/memory.max: {e}",
                dir.display()
            ))
        })?;

        let swap_path = dir.join("memory.swap.max");
        if swap_path.exists() {
            fs::write(&swap_path, "0\n").map_err(|e| {
                SubstrateError::Isolation(format!(
                    "failed writing {}: {e}",
                    swap_path.display()
                ))
            })?;
        }

        let pids = max_pids.max(4);
        fs::write(dir.join("pids.max"), format!("{pids}\n")).map_err(|e| {
            SubstrateError::Isolation(format!(
                "failed writing {}/pids.max: {e}",
                dir.display()
            ))
        })?;

        let cpu_path = dir.join("cpu.max");
        if cpu_path.exists() && cpu_millicores > 0 {
            let quota_us = (cpu_millicores as u64).saturating_mul(100).max(1_000);
            fs::write(&cpu_path, format!("{quota_us} 100000\n")).map_err(|e| {
                SubstrateError::Isolation(format!(
                    "failed writing {}: {e}",
                    cpu_path.display()
                ))
            })?;
        }

        Ok(dir)
    }

    pub fn ensure_capsule_cgroup(
        &self,
        capsule_id: &str,
        memory_mb: u64,
        max_pids: u32,
    ) -> Result<PathBuf, SubstrateError> {
        self.ensure_capsule_cgroup_strict(capsule_id, 1_000, memory_mb, max_pids)
    }

    /// Enrolls `pid` into `<slice>/<capsule_id>/cgroup.procs` (fail-closed).
    pub fn enroll_pid(&self, capsule_id: &str, pid: u32) -> Result<(), SubstrateError> {
        let procs = self.capsule_cgroup_dir(capsule_id).join("cgroup.procs");
        fs::write(&procs, format!("{pid}\n")).map_err(|e| {
            SubstrateError::Isolation(format!(
                "failed enrolling pid {pid} into {}: {e}",
                procs.display()
            ))
        })
    }

    pub fn remove_capsule_cgroup(&self, capsule_id: &str) -> Result<(), SubstrateError> {
        let dir = self.capsule_cgroup_dir(capsule_id);
        match fs::write(dir.join("cgroup.kill"), "1\n") {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(err.into()),
        }
        // cgroup.kill delivers SIGKILL asynchronously. A populated cgroup
        // remains EBUSY briefly even when its last task is already exiting.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            match fs::remove_dir(&dir) {
                Ok(()) => return Ok(()),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
                Err(err)
                    if err.raw_os_error() == Some(libc::EBUSY)
                        && std::time::Instant::now() < deadline =>
                {
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
                Err(err) => return Err(err.into()),
            }
        }
    }
}
