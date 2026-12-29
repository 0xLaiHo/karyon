//! Single-binary Linux Capsule containment (`karyon internal-capsule-init`) & Fail-Closed
//! host isolation preflight checks.
//!
//! Executes guest processes inside isolated `CLONE_NEWPID | CLONE_NEWNS | CLONE_NEWNET |
//! CLONE_NEWIPC | CLONE_NEWUTS` (plus mapped `CLONE_NEWUSER` when `allow_guest_root = true`),
//! `cgroup v2` resource limits enrolled before guest execution, `pivot_root` with old-root
//! detach, `uid=1000, gid=1000`, zero Linux capabilities, and BPF `seccomp` filtering.

use crate::SubstrateError;
use crate::linux::capabilities::{drop_credentials, drop_to_unprivileged_guest, set_no_new_privs};
use crate::linux::cgroup::CgroupV2Controller;
use crate::linux::seccomp::{install_capsule_seccomp_filter, probe_seccomp_supported};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub const DEFAULT_CGROUP_SLICE: &str = "karyon.slice";
pub const INTERNAL_CAPSULE_INIT_ARG: &str = "internal-capsule-init";
pub const INTERNAL_CAPSULE_ENTER_ARG: &str = "internal-capsule-enter";

const MIN_LINUX_KERNEL_VERSION: (u32, u32) = (6, 7);
const MSG_ENROLLED_OK: u8 = 0xA1;
const MSG_USERNS_READY: u8 = 0xB2;
const MSG_USERNS_MAPPED_OK: u8 = 0xC3;
const MSG_CONTAINER_READY: u8 = 0xD4;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct IsolationPreflightReport {
    pub effective_euid: u32,
    pub is_root: bool,
    pub kernel_release: String,
    pub kernel_version_ok: bool,
    pub overlayfs_supported: bool,
    pub cgroup_v2_ready: bool,
    pub cgroup_controllers: Vec<String>,
    pub namespaces_ready: bool,
    pub seccomp_ready: bool,
    pub state_dir_fs_type: String,
    pub failures: Vec<String>,
}

impl IsolationPreflightReport {
    pub fn is_ready(&self) -> bool {
        self.failures.is_empty()
    }

    pub fn ensure_ready(&self) -> Result<(), SubstrateError> {
        if self.failures.is_empty() {
            Ok(())
        } else {
            Err(SubstrateError::Isolation(format!(
                "Fail-Closed Linux isolation preflight failed ({} issue(s)): {}",
                self.failures.len(),
                self.failures.join("; ")
            )))
        }
    }
}

fn parse_linux_kernel_version(release: &str) -> Option<(u32, u32)> {
    let mut parts = release.trim().split(['-', '+']).next()?.split('.');
    Some((parts.next()?.parse().ok()?, parts.next()?.parse().ok()?))
}

fn kernel_version_supported(release: &str) -> bool {
    parse_linux_kernel_version(release).is_some_and(|version| version >= MIN_LINUX_KERNEL_VERSION)
}

fn overlayfs_advertised() -> bool {
    fs::read_to_string("/proc/filesystems").is_ok_and(|filesystems| {
        filesystems
            .lines()
            .any(|line| line.split_whitespace().next_back() == Some("overlay"))
    })
}

fn load_overlay_module() {
    let modprobe = if Path::new("/sbin/modprobe").exists() {
        "/sbin/modprobe"
    } else {
        "modprobe"
    };
    // Only the subsequent /proc/filesystems probe establishes support.
    let _ = Command::new(modprobe).arg("overlay").status();
}

fn check_overlayfs(
    require_overlayfs: bool,
    is_root: bool,
    mut advertised: impl FnMut() -> bool,
    load_module: impl FnOnce(),
    failures: &mut Vec<String>,
) -> bool {
    let mut supported = advertised();
    if require_overlayfs && !supported && is_root {
        load_module();
        supported = advertised();
    }
    if require_overlayfs && !supported {
        failures.push("kernel does not advertise 'overlay' in /proc/filesystems".into());
    }
    supported
}

/// Runs production isolation checks for the default OverlayFS backend.
pub fn preflight_check(state_dir: &Path, slice_name: &str) -> IsolationPreflightReport {
    preflight_check_with_options(state_dir, slice_name, true)
}

/// Checks all containment primitives, requiring OverlayFS only for backends that mount it.
pub fn preflight_check_with_options(
    state_dir: &Path,
    slice_name: &str,
    require_overlayfs: bool,
) -> IsolationPreflightReport {
    let mut failures = Vec::new();
    // SAFETY: geteuid has no invariants.
    let effective_euid = unsafe { libc::geteuid() };
    let is_root = effective_euid == 0;
    if !is_root {
        failures.push(format!(
            "root privileges required for linux-native containment (effective euid={effective_euid}; pass --dev-unisolated only for non-production local testing)"
        ));
    }

    let kernel_release = rustix::system::uname()
        .release()
        .to_string_lossy()
        .into_owned();
    let kernel_version_ok = kernel_version_supported(&kernel_release);
    if !kernel_version_ok {
        let (major, minor) = MIN_LINUX_KERNEL_VERSION;
        failures.push(format!(
            "Linux kernel >= {major}.{minor} required (detected release: {kernel_release:?})"
        ));
    }

    let overlayfs_supported = check_overlayfs(
        require_overlayfs,
        is_root,
        overlayfs_advertised,
        load_overlay_module,
        &mut failures,
    );

    let (cgroup_v2_ready, cgroup_controllers) = match CgroupV2Controller::open_strict(slice_name) {
        Ok(cg) => (true, cg.delegated_controllers().to_vec()),
        Err(e) => {
            failures.push(format!("cgroup v2 preflight failed: {e}"));
            (false, Vec::new())
        }
    };

    let namespaces_ready = ["pid", "mnt", "net", "ipc", "uts"]
        .iter()
        .all(|ns| Path::new("/proc/self/ns").join(ns).exists());
    if !namespaces_ready {
        failures.push(
            "required Linux namespace procfs entries (/proc/self/ns/{pid,mnt,net,ipc,uts}) missing"
                .into(),
        );
    }

    let seccomp_ready = probe_seccomp_supported();
    if !seccomp_ready {
        failures.push("kernel seccomp(SECCOMP_MODE_FILTER) unsupported on this host".into());
    }

    let state_dir_fs_type = crate::linux::LinuxEnvironmentManifest::collect(state_dir)
        .map(|m| m.state_dir_fs_type)
        .unwrap_or_else(|_| "unknown".to_owned());
    if state_dir_fs_type == "v9fs/drvfs" {
        failures.push(format!(
            "state_dir '{}' resides on Windows DrvFs/9p; Linux containment requires native ext4/xfs/tmpfs",
            state_dir.display()
        ));
    }

    IsolationPreflightReport {
        effective_euid,
        is_root,
        kernel_release,
        kernel_version_ok,
        overlayfs_supported,
        cgroup_v2_ready,
        cgroup_controllers,
        namespaces_ready,
        seccomp_ready,
        state_dir_fs_type,
        failures,
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CapsuleRoBindMount {
    pub host_src: PathBuf,
    pub guest_dst: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CapsuleInitConfig {
    pub capsule_id: String,
    pub merged_root: PathBuf,
    pub hostname: String,
    pub allow_guest_root: bool,
    pub uid: u32,
    pub gid: u32,
    pub extra_ro_mounts: Vec<CapsuleRoBindMount>,
    pub program: String,
    pub args: Vec<String>,
    pub cwd: String,
    pub env: BTreeMap<String, String>,
    /// Optional pre-warmed network namespace bind-mount path (e.g. from `NetnsWarmPool`).
    /// When `Some`, Stage-0 joins this namespace via `setns(..., CLONE_NEWNET)` instead of
    /// allocating an empty `CLONE_NEWNET`!
    #[serde(default)]
    pub netns_path: Option<PathBuf>,
    /// Optional host controlled DNS nameserver written to `/etc/resolv.conf` inside `merged_root`.
    #[serde(default)]
    pub dns_nameserver: Option<String>,
    #[serde(default)]
    pub persistent: bool,
    #[serde(default)]
    pub tools_stage_dir: Option<PathBuf>,
}

/// Entrypoint invoked at the very start of synchronous `fn main()` BEFORE Tokio spawns any worker
/// threads, guaranteeing 100% single-threaded `unshare(CLONE_NEW*)` + `fork()` safety.
///
/// Returns `Some(exit_code)` if invoked as `internal-capsule-init`, or `None` for normal CLI flow.
pub fn maybe_run_capsule_init_from_cli_args() -> Option<i32> {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some(INTERNAL_CAPSULE_ENTER_ARG) {
        return maybe_run_capsule_enter_from_cli_args();
    }
    if args.get(1).map(String::as_str) != Some(INTERNAL_CAPSULE_INIT_ARG) {
        return None;
    }

    let mut config_fd: Option<RawFd> = None;
    let mut c2p_fd: Option<RawFd> = None;
    let mut p2c_fd: Option<RawFd> = None;
    let mut keepalive_fd: Option<RawFd> = None;

    let mut i = 2;
    while i + 1 < args.len() {
        match args[i].as_str() {
            "--config-fd" => config_fd = args[i + 1].parse::<RawFd>().ok(),
            "--c2p-fd" => c2p_fd = args[i + 1].parse::<RawFd>().ok(),
            "--p2c-fd" => p2c_fd = args[i + 1].parse::<RawFd>().ok(),
            "--keepalive-fd" => keepalive_fd = args[i + 1].parse::<RawFd>().ok(),
            _ => {}
        }
        i += 2;
    }

    let (Some(cfg), Some(c2p), Some(p2c)) = (config_fd, c2p_fd, p2c_fd) else {
        eprintln!("karyon internal-capsule-init: missing --config-fd / --c2p-fd / --p2c-fd");
        return Some(126);
    };
    let fds = [Some(cfg), Some(c2p), Some(p2c), keepalive_fd];
    for (i, fd) in fds.iter().enumerate() {
        // SAFETY: F_GETFD checks whether this numeric descriptor is valid.
        if let Some(fd) = *fd
            && (fd < 3
                || fds[..i].contains(&Some(fd))
                || unsafe { libc::fcntl(fd, libc::F_GETFD) } < 0)
        {
            eprintln!("karyon internal-capsule-init: invalid or duplicate inherited descriptor");
            return Some(126);
        }
    }

    match run_internal_capsule_init_stage0(cfg, c2p, p2c, keepalive_fd) {
        Ok(code) => Some(code),
        Err(err) => {
            eprintln!("karyon internal-capsule-init error: {err}");
            Some(126)
        }
    }
}

/// Host-side runner executing `config` inside an isolated Linux Capsule via `init_binary`
/// (`karyon internal-capsule-init`) with pre-execution `cgroup.procs` enrollment,
/// bounded stdout/stderr draining (`K15`), and synchronous kill+reap on timeout (`K16`).
pub async fn exec_isolated_via_init(
    init_binary: &Path,
    cgroup: &CgroupV2Controller,
    config: CapsuleInitConfig,
    timeout_ms: Option<u64>,
) -> Result<(i32, String, String), SubstrateError> {
    let out = exec_isolated_via_init_bounded(
        init_binary,
        cgroup,
        config,
        timeout_ms,
        crate::DEFAULT_MAX_EXEC_OUTPUT_BYTES,
    )
    .await?;
    Ok((out.exit_code, out.stdout, out.stderr))
}

/// Bounded variant returning `IsolatedExecOutput` including truncation flag (`K15`/`K16`).
pub async fn exec_isolated_via_init_bounded(
    init_binary: &Path,
    cgroup: &CgroupV2Controller,
    config: CapsuleInitConfig,
    timeout_ms: Option<u64>,
    max_output_bytes: usize,
) -> Result<crate::IsolatedExecOutput, SubstrateError> {
    if config.persistent {
        return Err(SubstrateError::Isolation(
            "one-shot exec received persistent init config".into(),
        ));
    }
    let init_bin = init_binary.to_path_buf();
    let cg = cgroup.clone();
    tokio::task::spawn_blocking(move || {
        exec_isolated_blocking(&init_bin, &cg, &config, timeout_ms, max_output_bytes)
    })
    .await
    .map_err(|e| SubstrateError::Isolation(format!("isolated exec join error: {e}")))?
}

fn make_cloexec_pipe() -> Result<(OwnedFd, OwnedFd), SubstrateError> {
    let mut fds = [0i32; 2];
    // SAFETY: `pipe2` writes two new valid file descriptors into `fds`.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(SubstrateError::Io(io::Error::last_os_error()));
    }
    // SAFETY: Both descriptors are freshly created and uniquely owned here.
    unsafe { Ok((OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1]))) }
}

fn clear_cloexec_in_child(fd: RawFd) -> io::Result<()> {
    // SAFETY: `fcntl(F_SETFD, 0)` clears FD_CLOEXEC inside the post-fork child before execve.
    if unsafe { libc::fcntl(fd, libc::F_SETFD, 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn cloexec_nonstandard_fds() -> io::Result<()> {
    // SAFETY: close_range marks this post-fork child's descriptors only, preserving the
    // exec-error pipe and stdio. Only explicitly whitelisted descriptors survive execve.
    if unsafe {
        libc::syscall(
            libc::SYS_close_range,
            3u32,
            u32::MAX,
            libc::CLOSE_RANGE_CLOEXEC,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Spawns a bounded pipe drainer that retains at most `max_bytes` in host RAM and drains any
/// excess bytes to EOF without stalling the guest (`K15`).
fn spawn_bounded_pipe_reader<R: Read + Send + 'static>(
    pipe: Option<R>,
    max_bytes: usize,
) -> std::thread::JoinHandle<(Vec<u8>, bool)> {
    std::thread::spawn(move || {
        let Some(mut r) = pipe else {
            return (Vec::new(), false);
        };
        let mut kept = Vec::new();
        let mut truncated = false;
        let mut buf = [0u8; 8192];
        loop {
            match r.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    let rem = max_bytes.saturating_sub(kept.len());
                    if rem > 0 {
                        let take = rem.min(n);
                        kept.extend_from_slice(&buf[..take]);
                        if take < n {
                            truncated = true;
                        }
                    } else {
                        truncated = true;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        (kept, truncated)
    })
}

fn read_exact_with_deadline(
    file: &mut File,
    buf: &mut [u8],
    deadline: Option<std::time::Instant>,
) -> io::Result<()> {
    let mut filled = 0;
    while filled < buf.len() {
        if let Some(dl) = deadline {
            let now = std::time::Instant::now();
            if now >= dl {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "handshake timed out",
                ));
            }
            let rem_ms = dl
                .saturating_duration_since(now)
                .as_millis()
                .min(i32::MAX as u128) as i32;
            let mut pfd = libc::pollfd {
                fd: file.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: Valid single pollfd pointer.
            let rc = unsafe { libc::poll(&mut pfd, 1, rem_ms.max(1)) };
            if rc == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "handshake timed out",
                ));
            }
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
        }
        match file.read(&mut buf[filled..]) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "unexpected EOF during init handshake",
                ));
            }
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Synchronously terminates Stage-0, its entire process group, and PID 1 of the child PID
/// namespace (triggering Linux `zap_pid_ns_processes()` across all guest descendants), reaps
/// `child`, and joins pipe reader threads before returning (`K16`).
fn kill_and_reap_exec(
    child: &mut std::process::Child,
    pid1_host: Option<u32>,
    stdout_handle: std::thread::JoinHandle<(Vec<u8>, bool)>,
    stderr_handle: std::thread::JoinHandle<(Vec<u8>, bool)>,
) {
    if let Some(pid1) = pid1_host
        && pid1 > 1
    {
        // SAFETY: Killing PID 1 of the child PID namespace atomically SIGKILLs every process
        // inside that namespace before PID 1 can be reaped.
        unsafe {
            libc::kill(pid1 as libc::pid_t, libc::SIGKILL);
        }
    }
    let pgid = child.id() as libc::pid_t;
    if pgid > 1 {
        // SAFETY: Stage-0 called `setpgid(0, 0)` in `pre_exec`, so `-pgid` targets only this exec's group.
        unsafe {
            libc::kill(-pgid, libc::SIGKILL);
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    let _ = stdout_handle.join();
    let _ = stderr_handle.join();
}

struct Stage0 {
    child: std::process::Child,
    config: File,
    reports: File,
    replies: File,
}

fn spawn_stage0(init_binary: &Path, keepalive: Option<&OwnedFd>) -> Result<Stage0, SubstrateError> {
    let (cfg_rd, cfg_wr) = make_cloexec_pipe()?;
    let (c2p_rd, c2p_wr) = make_cloexec_pipe()?;
    let (p2c_rd, p2c_wr) = make_cloexec_pipe()?;

    let cfg_rd_raw = cfg_rd.as_raw_fd();
    let c2p_wr_raw = c2p_wr.as_raw_fd();
    let p2c_rd_raw = p2c_rd.as_raw_fd();

    let mut cmd = Command::new(init_binary);
    cmd.arg(INTERNAL_CAPSULE_INIT_ARG)
        .arg("--config-fd")
        .arg(cfg_rd_raw.to_string())
        .arg("--c2p-fd")
        .arg(c2p_wr_raw.to_string())
        .arg("--p2c-fd")
        .arg(p2c_rd_raw.to_string())
        .stdin(Stdio::null());
    let keepalive_raw = keepalive.map(AsRawFd::as_raw_fd);
    if let Some(fd) = keepalive_raw {
        // PID 1 lives inside the guest's /proc for the lifetime of the Capsule.
        cmd.env_clear()
            .arg("--keepalive-fd")
            .arg(fd.to_string())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit());
    } else {
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    }

    // SAFETY: pre_exec only performs raw descriptor and process-group syscalls.
    unsafe {
        cmd.pre_exec(move || {
            if keepalive_raw.is_some() {
                cloexec_nonstandard_fds()?;
            }
            if libc::setpgid(0, 0) != 0 {
                return Err(io::Error::last_os_error());
            }
            clear_cloexec_in_child(cfg_rd_raw)?;
            clear_cloexec_in_child(c2p_wr_raw)?;
            clear_cloexec_in_child(p2c_rd_raw)?;
            if let Some(fd) = keepalive_raw {
                clear_cloexec_in_child(fd)?;
            }
            Ok(())
        });
    }

    let child = cmd.spawn().map_err(|e| {
        SubstrateError::Isolation(format!(
            "failed spawning internal-capsule-init '{}': {e}",
            init_binary.display()
        ))
    })?;

    Ok(Stage0 {
        child,
        config: File::from(cfg_wr),
        reports: File::from(c2p_rd),
        replies: File::from(p2c_wr),
    })
}

fn exec_isolated_blocking(
    init_binary: &Path,
    cgroup: &CgroupV2Controller,
    config: &CapsuleInitConfig,
    timeout_ms: Option<u64>,
    max_output_bytes: usize,
) -> Result<crate::IsolatedExecOutput, SubstrateError> {
    let deadline = timeout_ms
        .map(|ms| std::time::Instant::now() + std::time::Duration::from_millis(ms.max(50)));
    let cfg_bytes = serde_json::to_vec(config)
        .map_err(|e| SubstrateError::Isolation(format!("serialize CapsuleInitConfig: {e}")))?;
    let Stage0 {
        mut child,
        config: mut cfg_file,
        reports: mut c2p_file,
        replies: mut p2c_file,
    } = spawn_stage0(init_binary, None)?;

    // Start bounded stdout/stderr drain threads BEFORE handshaking so verbose or hung children
    // can never deadlock pipe buffers or exhaust host RAM (K15).
    let stdout_handle = spawn_bounded_pipe_reader(child.stdout.take(), max_output_bytes);
    let stderr_handle = spawn_bounded_pipe_reader(child.stderr.take(), max_output_bytes);

    // Send JSON config and close config writer
    if let Err(e) = cfg_file
        .write_all(&cfg_bytes)
        .and_then(|()| cfg_file.flush())
    {
        kill_and_reap_exec(&mut child, None, stdout_handle, stderr_handle);
        return Err(e.into());
    }

    drop(cfg_file);

    // Wait for Stage-0 to report PID-1's host PID so we enroll it in cgroup.procs BEFORE guest runs
    let mut pid_buf = [0u8; 4];
    if let Err(e) = read_exact_with_deadline(&mut c2p_file, &mut pid_buf, deadline) {
        let is_timeout = e.kind() == io::ErrorKind::TimedOut;
        drop(c2p_file);
        drop(p2c_file);
        if is_timeout {
            kill_and_reap_exec(&mut child, None, stdout_handle, stderr_handle);
            return Err(SubstrateError::Isolation(format!(
                "isolated capsule exec timed out during init handshake after {}ms (killed and reaped)",
                timeout_ms.unwrap_or(0)
            )));
        }
        let _ = child.wait();
        let _ = stdout_handle.join();
        let (err_bytes, _) = stderr_handle.join().unwrap_or_default();
        let stderr = String::from_utf8_lossy(&err_bytes).into_owned();
        return Err(SubstrateError::Isolation(format!(
            "internal-capsule-init exited before reporting PID 1 ({e}): {stderr}"
        )));
    }
    let pid1_host = u32::from_le_bytes(pid_buf);

    if let Err(e) = cgroup.enroll_pid(&config.capsule_id, pid1_host) {
        drop(c2p_file);
        drop(p2c_file);
        kill_and_reap_exec(&mut child, Some(pid1_host), stdout_handle, stderr_handle);
        return Err(e);
    }

    if let Err(e) = p2c_file
        .write_all(&[MSG_ENROLLED_OK])
        .and_then(|()| p2c_file.flush())
    {
        drop(c2p_file);
        drop(p2c_file);
        kill_and_reap_exec(&mut child, Some(pid1_host), stdout_handle, stderr_handle);
        return Err(e.into());
    }

    // If `allow_guest_root = true`, wait for PID 1 to enter `CLONE_NEWUSER` and write uid/gid maps
    if config.allow_guest_root {
        let mut marker = [0u8; 1];
        if let Err(e) = read_exact_with_deadline(&mut c2p_file, &mut marker, deadline) {
            let is_timeout = e.kind() == io::ErrorKind::TimedOut;
            drop(c2p_file);
            drop(p2c_file);
            if is_timeout {
                kill_and_reap_exec(&mut child, Some(pid1_host), stdout_handle, stderr_handle);
                return Err(SubstrateError::Isolation(format!(
                    "isolated capsule exec timed out during userns handshake after {}ms (killed and reaped)",
                    timeout_ms.unwrap_or(0)
                )));
            }
            let _ = child.wait();
            let _ = stdout_handle.join();
            let (err_bytes, _) = stderr_handle.join().unwrap_or_default();
            let stderr = String::from_utf8_lossy(&err_bytes).into_owned();
            return Err(SubstrateError::Isolation(format!(
                "internal-capsule-init failed before userns map handshake ({e}): {stderr}"
            )));
        }
        if marker[0] != MSG_USERNS_READY {
            drop(c2p_file);
            drop(p2c_file);
            kill_and_reap_exec(&mut child, Some(pid1_host), stdout_handle, stderr_handle);
            return Err(SubstrateError::Isolation(format!(
                "unexpected userns handshake byte: 0x{:02x}",
                marker[0]
            )));
        }
        if let Err(e) = write_userns_id_maps(pid1_host, config.uid, config.gid) {
            drop(c2p_file);
            drop(p2c_file);
            kill_and_reap_exec(&mut child, Some(pid1_host), stdout_handle, stderr_handle);
            return Err(e);
        }
        if let Err(e) = p2c_file
            .write_all(&[MSG_USERNS_MAPPED_OK])
            .and_then(|()| p2c_file.flush())
        {
            drop(c2p_file);
            drop(p2c_file);
            kill_and_reap_exec(&mut child, Some(pid1_host), stdout_handle, stderr_handle);
            return Err(e.into());
        }
    }

    drop(c2p_file);
    drop(p2c_file);

    // Wait for completion with hard deadline enforcement: on timeout, kill PID 1 (entire child
    // PID namespace) + Stage-0 process group and reap BEFORE returning (K16).
    let status = if let Some(dl) = deadline {
        loop {
            if let Some(st) = child.try_wait()? {
                break st;
            }
            if std::time::Instant::now() >= dl {
                kill_and_reap_exec(&mut child, Some(pid1_host), stdout_handle, stderr_handle);
                return Err(SubstrateError::Isolation(format!(
                    "isolated capsule exec timed out after {}ms (killed and reaped)",
                    timeout_ms.unwrap_or(0)
                )));
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    } else {
        child.wait()?
    };

    let (out_bytes, out_trunc) = stdout_handle.join().unwrap_or_default();
    let (err_bytes, err_trunc) = stderr_handle.join().unwrap_or_default();
    Ok(crate::IsolatedExecOutput {
        exit_code: status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out_bytes).into_owned(),
        stderr: String::from_utf8_lossy(&err_bytes).into_owned(),
        truncated: out_trunc || err_trunc,
    })
}

pub fn prepare_tools_stage_dir(dir: &Path) -> Result<(), SubstrateError> {
    let parent = dir
        .parent()
        .ok_or_else(|| SubstrateError::InvalidPath(dir.display().to_string()))?;
    let new_parent = !parent.try_exists()?;
    fs::create_dir_all(dir)?;
    if new_parent {
        fs::set_permissions(parent, fs::Permissions::from_mode(0o755))?;
    }
    fs::set_permissions(dir, fs::Permissions::from_mode(0o755))?;
    // Recovery after an unclean host exit may find the previous self-bind still mounted.
    if super::overlay::current_mount(dir)?.is_some() {
        detach_tools_mounts(dir)?;
    }
    mount_raw(Some(dir), dir, None, libc::MS_BIND, None)?;
    let result = mount_raw(None, dir, None, libc::MS_PRIVATE, None)
        .and_then(|()| mount_raw(None, dir, None, libc::MS_SHARED, None));
    if result.is_err() {
        let _ = detach_tools_mounts(dir);
    }
    result
}

fn detach_tools_mounts(dir: &Path) -> Result<(), SubstrateError> {
    let root = dir.canonicalize()?;
    let mountinfo = fs::read("/proc/self/mountinfo")?;
    let mut mounts = Vec::new();
    for line in mountinfo.split(|b| *b == b'\n') {
        if let Some(raw) = line.split(|b| *b == b' ').nth(4) {
            // mountinfo encodes spaces, tabs, newlines and backslashes as octal.
            let mut path = Vec::with_capacity(raw.len());
            let mut i = 0;
            while i < raw.len() {
                match raw.get(i..i + 4) {
                    Some([b'\\', a @ b'0'..=b'3', b @ b'0'..=b'7', c @ b'0'..=b'7']) => {
                        path.push((a - b'0') * 64 + (b - b'0') * 8 + (c - b'0'));
                        i += 4;
                    }
                    _ => {
                        path.push(raw[i]);
                        i += 1;
                    }
                }
            }
            let mp = Path::new(std::ffi::OsStr::from_bytes(&path));
            if mp.starts_with(&root) {
                mounts.push(mp.to_path_buf());
            }
        }
    }
    mounts.sort_by_key(|p| std::cmp::Reverse(p.as_os_str().len()));
    for path in mounts {
        rustix::mount::unmount(&path, rustix::mount::UnmountFlags::DETACH)
            .map_err(io::Error::from)?;
    }
    Ok(())
}

pub(super) fn remove_tools_stage(dir: &Path) -> Result<(), SubstrateError> {
    match fs::symlink_metadata(dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
        Ok(meta) if !meta.is_dir() => {
            return Err(SubstrateError::InvalidPath(dir.display().to_string()));
        }
        Ok(_) => {}
    }
    detach_tools_mounts(dir)?;
    fs::remove_dir_all(dir)?;
    Ok(())
}

enum InitOwner {
    Node(OwnedFd),
    Shim,
    Stopped,
}

pub struct PersistentCapsuleContainer {
    // Only the spawning daemon can wait on the supervisor as its child.
    stage0: Option<std::process::Child>,
    owner: InitOwner,
    pub info: crate::CapsuleContainerInfo,
    tools_stage_mounted: bool,
}

impl PersistentCapsuleContainer {
    pub fn is_alive(&mut self) -> bool {
        !matches!(self.owner, InitOwner::Stopped)
            && self
                .stage0
                .as_mut()
                .is_none_or(|child| matches!(child.try_wait(), Ok(None)))
            && self.pid1_matches().unwrap_or(false)
    }

    pub(super) fn clone_keepalive(&self) -> Result<Option<OwnedFd>, SubstrateError> {
        match &self.owner {
            InitOwner::Node(writer) => Ok(Some(writer.try_clone()?)),
            InitOwner::Shim => Ok(None),
            InitOwner::Stopped => Err(SubstrateError::Isolation("init already stopped".into())),
        }
    }

    pub(super) fn confirm_handoff(&mut self) {
        // Dropping our writer is safe only after the shim has acknowledged its copy.
        self.owner = InitOwner::Shim;
    }

    pub(super) fn adopted(info: crate::CapsuleContainerInfo) -> Self {
        Self {
            stage0: None,
            owner: InitOwner::Shim,
            info,
            tools_stage_mounted: true,
        }
    }

    fn pid1_matches(&self) -> io::Result<bool> {
        if self.info.pid1_host <= 1 || self.info.pid_ns_inode == 0 {
            return Ok(false);
        }
        match fs::metadata(format!("/proc/{}/ns/pid", self.info.pid1_host)) {
            Ok(ns) => Ok(ns.ino() == self.info.pid_ns_inode),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(err) => Err(err),
        }
    }

    fn kill_matching_pid1(&self) -> io::Result<()> {
        if !self.pid1_matches()? {
            return Ok(());
        }
        let pid = self.info.pid1_host as libc::pid_t;
        // SAFETY: opens a stable process handle; flags are zero.
        let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) } as RawFd;
        let rc = if raw >= 0 {
            // SAFETY: this is a fresh process handle.
            let fd = unsafe { OwnedFd::from_raw_fd(raw) };
            if !self.pid1_matches()? {
                return Ok(());
            }
            // SAFETY: fd pins the identity checked above. SIGKILL uses no signal payload.
            unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    fd.as_raw_fd(),
                    libc::SIGKILL,
                    std::ptr::null::<libc::siginfo_t>(),
                    0,
                ) as i32
            }
        } else {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ESRCH) {
                return Ok(());
            }
            if err.raw_os_error() != Some(libc::ENOSYS) {
                return Err(err);
            }
            if !self.pid1_matches()? {
                return Ok(());
            }
            // SAFETY: on kernels without pidfds, recheck the recorded namespace immediately before kill.
            unsafe { libc::kill(pid, libc::SIGKILL) }
        };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::ESRCH) {
                return Err(err);
            }
        }
        Ok(())
    }

    pub fn stop(&mut self) {
        let _ = self.stop_checked();
    }

    pub(super) fn stop_checked(&mut self) -> Result<(), SubstrateError> {
        use std::time::{Duration, Instant};
        if matches!(self.owner, InitOwner::Stopped) && !self.tools_stage_mounted {
            return Ok(());
        }
        if matches!(self.owner, InitOwner::Shim) {
            // The shim may still hold a writer during fork, release or replacement.
            self.kill_matching_pid1()?;
        }
        self.owner = InitOwner::Stopped;
        if let Some(child) = &mut self.stage0 {
            let deadline = Instant::now() + Duration::from_secs(2);
            while child.try_wait()?.is_none() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        // Stage-0 may have died independently. Confirm that its PID namespace is gone too.
        self.kill_matching_pid1()?;
        if let Some(child) = &mut self.stage0
            && child.try_wait()?.is_none()
        {
            child.kill()?;
        }
        let deadline = Instant::now() + Duration::from_secs(1);
        while self.pid1_matches()?
            || self
                .stage0
                .as_mut()
                .map(std::process::Child::try_wait)
                .transpose()?
                == Some(None)
        {
            if Instant::now() >= deadline {
                return Err(SubstrateError::Isolation(
                    "persistent init survived shutdown".into(),
                ));
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        if self.tools_stage_mounted {
            remove_tools_stage(&self.info.tools_stage_dir)?;
            self.tools_stage_mounted = false;
        }
        Ok(())
    }
}

impl Drop for PersistentCapsuleContainer {
    fn drop(&mut self) {
        if !matches!(self.owner, InitOwner::Shim) {
            self.stop();
        }
    }
}

pub fn spawn_persistent_capsule_container(
    init_binary: &Path,
    cgroup: &CgroupV2Controller,
    config: CapsuleInitConfig,
) -> Result<PersistentCapsuleContainer, SubstrateError> {
    let stage_dir = config
        .tools_stage_dir
        .as_ref()
        .filter(|_| config.persistent)
        .ok_or_else(|| {
            SubstrateError::Isolation("persistent init requires a tools stage".into())
        })?;
    let bytes = serde_json::to_vec(&config).map_err(|e| {
        SubstrateError::Isolation(format!("serialize persistent Capsule config: {e}"))
    })?;
    let (keepalive_rd, keepalive_wr) = make_cloexec_pipe()?;
    prepare_tools_stage_dir(stage_dir)?;
    let stage = spawn_stage0(init_binary, Some(&keepalive_rd));
    drop(keepalive_rd);
    let stage = match stage {
        Ok(stage) => stage,
        Err(err) => {
            if detach_tools_mounts(stage_dir).is_ok() {
                let _ = fs::remove_dir_all(stage_dir);
            }
            return Err(err);
        }
    };
    // Construct the owner before any fallible handshake. Its Drop covers startup failures too.
    let mut container = PersistentCapsuleContainer {
        stage0: Some(stage.child),
        owner: InitOwner::Node(keepalive_wr),
        tools_stage_mounted: true,
        info: crate::CapsuleContainerInfo {
            capsule_id: config.capsule_id,
            pid1_host: 0,
            pid_ns_inode: 0,
            allow_guest_root: config.allow_guest_root,
            uid: config.uid,
            gid: config.gid,
            tools_stage_dir: stage_dir.clone(),
            netns_path: config.netns_path,
        },
    };
    // Close the synchronization endpoints before stopping the supervisor on every error path.
    let Stage0 {
        config: mut writer,
        mut reports,
        mut replies,
        ..
    } = stage;
    writer.write_all(&bytes)?;
    drop(writer);
    let deadline = Some(std::time::Instant::now() + std::time::Duration::from_secs(30));
    let mut pid = [0; 4];
    read_exact_with_deadline(&mut reports, &mut pid, deadline)?;
    let pid = u32::from_le_bytes(pid);
    container.info.pid1_host = pid;
    container.info.pid_ns_inode = fs::metadata(format!("/proc/{pid}/ns/pid"))?.ino();
    cgroup.enroll_pid(&container.info.capsule_id, pid)?;
    let _ = fs::write(format!("/proc/{pid}/oom_score_adj"), "-500");
    replies.write_all(&[MSG_ENROLLED_OK])?;
    if config.allow_guest_root {
        expect_init_marker(&mut reports, MSG_USERNS_READY, deadline)?;
        write_userns_id_maps(pid, config.uid, config.gid)?;
        replies.write_all(&[MSG_USERNS_MAPPED_OK])?;
    }
    expect_init_marker(&mut reports, MSG_CONTAINER_READY, deadline)?;
    Ok(container)
}

fn expect_init_marker(
    reader: &mut File,
    expected: u8,
    deadline: Option<std::time::Instant>,
) -> Result<(), SubstrateError> {
    let mut marker = [0];
    read_exact_with_deadline(reader, &mut marker, deadline)?;
    if marker[0] != expected {
        return Err(SubstrateError::Isolation(format!(
            "init handshake expected {expected:#x}, received {:#x}",
            marker[0]
        )));
    }
    Ok(())
}

fn write_userns_id_maps(pid: u32, host_uid: u32, host_gid: u32) -> Result<(), SubstrateError> {
    let proc_dir = PathBuf::from(format!("/proc/{pid}"));
    fs::write(proc_dir.join("setgroups"), "deny\n").map_err(|e| {
        SubstrateError::Isolation(format!("failed writing /proc/{pid}/setgroups: {e}"))
    })?;
    fs::write(proc_dir.join("uid_map"), format!("0 {host_uid} 1\n")).map_err(|e| {
        SubstrateError::Isolation(format!("failed writing /proc/{pid}/uid_map: {e}"))
    })?;
    fs::write(proc_dir.join("gid_map"), format!("0 {host_gid} 1\n")).map_err(|e| {
        SubstrateError::Isolation(format!("failed writing /proc/{pid}/gid_map: {e}"))
    })?;
    Ok(())
}

/// Single-threaded Stage-0 supervisor inside `karyon internal-capsule-init`:
/// enters `CLONE_NEWNS|NEWNET|NEWIPC|NEWUTS|NEWPID`, forks PID 1, coordinates cgroup enrollment
/// and optional user-namespace ID mapping with the host, then waits for PID 1's exit status.
fn run_internal_capsule_init_stage0(
    config_fd: RawFd,
    c2p_fd: RawFd,
    p2c_fd: RawFd,
    keepalive_fd: Option<RawFd>,
) -> Result<i32, SubstrateError> {
    if keepalive_fd.is_none() {
        // The original one-shot path also runs on kernels predating CLOSE_RANGE_CLOEXEC.
        // This helper is already single-threaded, so its procfs fd table is stable.
        for entry in fs::read_dir("/proc/self/fd")? {
            let entry = entry?;
            if let Some(fd) = entry
                .file_name()
                .to_str()
                .and_then(|name| name.parse::<RawFd>().ok())
                && fd > 2
            {
                // SAFETY: fcntl sets only the descriptor flag on a live entry in our fd table.
                if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
                    return Err(io::Error::last_os_error().into());
                }
            }
        }
    }
    // SAFETY: the launcher grants this helper a distinct, owned pipe read end.
    let keepalive = keepalive_fd.map(|fd| unsafe { OwnedFd::from_raw_fd(fd) });
    let signals = if keepalive.is_some() {
        // The last writer (Node before handoff, shim afterwards) owns Stage-0.
        // A parent-death signal here would also kill delegated Capsules on restart.
        // PID 1 still receives SIGKILL if Stage-0 itself exits.
        Some(block_supervisor_signals()?)
    } else {
        None
    };
    let config: CapsuleInitConfig = {
        // SAFETY: `config_fd` is owned by this child process from parent's pipe.
        let mut f = unsafe { File::from_raw_fd(config_fd) };
        let mut raw = Vec::new();
        f.read_to_end(&mut raw)?;
        serde_json::from_slice(&raw).map_err(|e| {
            SubstrateError::Isolation(format!("invalid CapsuleInitConfig JSON: {e}"))
        })?
    };
    if config.persistent != keepalive.is_some() {
        return Err(SubstrateError::Isolation(
            "persistent init requires a keepalive pipe".into(),
        ));
    }

    // Enter isolated mount, IPC, UTS, and PID (for forked child) namespaces, and either join
    // the pre-warmed `NetnsWarmPool` slot via `setns(..., CLONE_NEWNET)` or create a fresh `CLONE_NEWNET`.
    let mut ns_flags =
        libc::CLONE_NEWNS | libc::CLONE_NEWIPC | libc::CLONE_NEWUTS | libc::CLONE_NEWPID;
    if let Some(netns_path) = &config.netns_path {
        let ns_file = File::open(netns_path).map_err(|e| {
            SubstrateError::Isolation(format!(
                "failed opening pre-warmed netns '{}': {e}",
                netns_path.display()
            ))
        })?;
        // SAFETY: Called in a strictly single-threaded process before fork(); `ns_file` is valid.
        if unsafe { libc::setns(ns_file.as_raw_fd(), libc::CLONE_NEWNET) } != 0 {
            return Err(SubstrateError::Isolation(format!(
                "setns('{}', CLONE_NEWNET) failed: {}",
                netns_path.display(),
                io::Error::last_os_error()
            )));
        }
    } else {
        ns_flags |= libc::CLONE_NEWNET;
    }
    // SAFETY: Called in a strictly single-threaded process before any worker threads exist.
    if unsafe { libc::unshare(ns_flags) } != 0 {
        return Err(SubstrateError::Isolation(format!(
            "unshare(ns_flags=0x{ns_flags:x}) failed: {}",
            io::Error::last_os_error()
        )));
    }

    let (in_p2c_rd, in_p2c_wr) = make_cloexec_pipe()?;
    let (in_c2p_rd, in_c2p_wr) = make_cloexec_pipe()?;

    // SAFETY: Process is strictly single-threaded; `fork()` creates PID 1 inside `CLONE_NEWPID`.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(SubstrateError::Isolation(format!(
            "fork() for Capsule PID 1 failed: {}",
            io::Error::last_os_error()
        )));
    }

    if pid == 0 {
        // PID 1 inside the new PID namespace! Close host sync FDs & parent internal pipe ends.
        drop(in_p2c_wr);
        drop(in_c2p_rd);
        drop(keepalive);
        // SAFETY: Closing unused inherited FDs in child.
        unsafe {
            libc::close(c2p_fd);
            libc::close(p2c_fd);
        }
        // SAFETY: protect startup if Stage-0 dies during mount setup. Credential changes
        // later clear this flag, so the ready path re-arms it after dropping privileges.
        if config.persistent && unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) } < 0 {
            // SAFETY: the new namespace init has failed before taking ownership of guest work.
            unsafe { libc::_exit(126) };
        }

        if let Err(err) = run_capsule_pid1(&config, in_p2c_rd, in_c2p_wr) {
            eprintln!("karyon capsule PID 1 setup failed: {err}");
            // SAFETY: Immediate termination without running parent atexit handlers.
            unsafe { libc::_exit(126) };
        }
        // SAFETY: a successful guest command or reaper never returns.
        unsafe { libc::_exit(126) };
    }

    // Stage-0 parent in host PID namespace
    drop(in_p2c_rd);
    drop(in_c2p_wr);

    // SAFETY: Owns inherited sync pipe FDs to host karyon-node.
    let (mut host_c2p, mut host_p2c) =
        unsafe { (File::from_raw_fd(c2p_fd), File::from_raw_fd(p2c_fd)) };
    let mut child_p2c = File::from(in_p2c_wr);
    let mut child_c2p = File::from(in_c2p_rd);
    let mut init = InitChild(Some(pid));
    let mut supervisor = keepalive
        .zip(signals)
        .map(|(pipe, mask)| InitSupervisor::new(pid, pipe, &mask))
        .transpose()?;

    // 1. Report PID-1 host PID -> wait for host cgroup.procs enrollment -> release PID 1
    let pid_u32 = pid as u32;
    host_c2p.write_all(&pid_u32.to_le_bytes())?;
    host_c2p.flush()?;

    read_supervised_marker(&mut supervisor, &mut host_p2c, MSG_ENROLLED_OK)?;
    child_p2c.write_all(&[MSG_ENROLLED_OK])?;
    child_p2c.flush()?;

    // 2. If `allow_guest_root`, relay `CLONE_NEWUSER` ready -> host maps -> resume PID 1
    if config.allow_guest_root {
        read_supervised_marker(&mut supervisor, &mut child_c2p, MSG_USERNS_READY)?;
        host_c2p.write_all(&[MSG_USERNS_READY])?;
        read_supervised_marker(&mut supervisor, &mut host_p2c, MSG_USERNS_MAPPED_OK)?;
        child_p2c.write_all(&[MSG_USERNS_MAPPED_OK])?;
    }

    if config.persistent {
        read_supervised_marker(&mut supervisor, &mut child_c2p, MSG_CONTAINER_READY)?;
        host_c2p.write_all(&[MSG_CONTAINER_READY])?;
    }
    drop(host_c2p);
    drop(host_p2c);
    drop(child_p2c);
    drop(child_c2p);

    if let Some(mut supervisor) = supervisor {
        supervisor.wait(-1)?;
        // SAFETY: pid is the direct child, still owned by init even if already a zombie.
        unsafe { libc::kill(pid, libc::SIGKILL) };
        init.reap()?;
        return Ok(0);
    }
    init.reap()
}

struct InitChild(Option<libc::pid_t>);

impl InitChild {
    fn reap(&mut self) -> Result<i32, SubstrateError> {
        let pid = self
            .0
            .take()
            .ok_or_else(|| SubstrateError::Isolation("init already reaped".into()))?;
        wait_init(pid)
    }
}

impl Drop for InitChild {
    fn drop(&mut self) {
        if let Some(pid) = self.0.take() {
            // SAFETY: this direct child has not been reaped, so its PID cannot be reused.
            unsafe { libc::kill(pid, libc::SIGKILL) };
            let _ = wait_init(pid);
        }
    }
}

fn wait_init(pid: libc::pid_t) -> Result<i32, SubstrateError> {
    let mut status: libc::c_int = 0;
    loop {
        // SAFETY: Waiting for our direct child `pid`.
        let waited = unsafe { libc::waitpid(pid, &mut status, 0) };
        if waited < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(SubstrateError::Io(err));
        }
        break;
    }

    if libc::WIFEXITED(status) {
        Ok(libc::WEXITSTATUS(status))
    } else if libc::WIFSIGNALED(status) {
        Ok(128 + libc::WTERMSIG(status))
    } else {
        Ok(1)
    }
}

fn block_supervisor_signals() -> io::Result<libc::sigset_t> {
    // SAFETY: sigemptyset initializes mask and the signal functions only access it during each call.
    unsafe {
        let mut mask = std::mem::MaybeUninit::uninit();
        if libc::sigemptyset(mask.as_mut_ptr()) < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut mask = mask.assume_init();
        if libc::sigaddset(&mut mask, libc::SIGCHLD) < 0
            || libc::sigaddset(&mut mask, libc::SIGTERM) < 0
            || libc::sigprocmask(libc::SIG_BLOCK, &mask, std::ptr::null_mut()) < 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(mask)
    }
}

fn read_supervised_marker(
    supervisor: &mut Option<InitSupervisor>,
    reader: &mut File,
    marker: u8,
) -> Result<(), SubstrateError> {
    if let Some(supervisor) = supervisor
        && !supervisor.wait(reader.as_raw_fd())?
    {
        return Err(SubstrateError::Isolation(
            "persistent init stopped during startup".into(),
        ));
    }
    expect_init_marker(reader, marker, None)
}

struct InitSupervisor {
    pid: libc::pid_t,
    keepalive: OwnedFd,
    signals: File,
    pidfd: Option<OwnedFd>,
}

impl InitSupervisor {
    fn new(pid: libc::pid_t, keepalive: OwnedFd, mask: &libc::sigset_t) -> io::Result<Self> {
        // The signalfd delivers SIGTERM, and also SIGCHLD on kernels without pidfd_open.
        // SAFETY: mask contains the two signals already blocked before forking.
        let raw = unsafe { libc::signalfd(-1, mask, libc::SFD_CLOEXEC) };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: signalfd just returned a new owned descriptor.
        let signals = unsafe { File::from_raw_fd(raw) };
        // SAFETY: pid is our unreaped child, flags are zero.
        let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) } as RawFd;
        // SAFETY: a successful pidfd_open returned a new owned descriptor.
        let pidfd = (raw >= 0).then(|| unsafe { OwnedFd::from_raw_fd(raw) });
        Ok(Self {
            pid,
            keepalive,
            signals,
            pidfd,
        })
    }

    /// Returns true for a readable handshake pipe and false for shutdown or PID 1 exit.
    fn wait(&mut self, handshake: RawFd) -> io::Result<bool> {
        let mut fds = [
            libc::pollfd {
                fd: self.keepalive.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: self.signals.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: self.pidfd.as_ref().map_or(-1, AsRawFd::as_raw_fd),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: handshake,
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        loop {
            // SAFETY: fds is writable for exactly the given number of entries. poll ignores fd -1.
            if unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, -1) } < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            if fds[2].revents != 0 || fds[0].revents != 0 {
                return Ok(false);
            }
            if fds[1].revents != 0 {
                let mut bytes = [0; std::mem::size_of::<libc::signalfd_siginfo>()];
                self.signals.read_exact(&mut bytes)?;
                // SAFETY: read_exact filled the buffer with a kernel signalfd record.
                let event = unsafe {
                    bytes
                        .as_ptr()
                        .cast::<libc::signalfd_siginfo>()
                        .read_unaligned()
                };
                if event.ssi_signo == libc::SIGTERM as u32 {
                    return Ok(false);
                }
                if self.pidfd.is_none()
                    && event.ssi_pid == self.pid as u32
                    && matches!(
                        event.ssi_code,
                        libc::CLD_EXITED | libc::CLD_KILLED | libc::CLD_DUMPED
                    )
                {
                    return Ok(false);
                }
            }
            if fds[3].revents != 0 {
                return Ok(true);
            }
        }
    }
}

fn run_capsule_pid1(
    config: &CapsuleInitConfig,
    in_p2c_rd: OwnedFd,
    in_c2p_wr: OwnedFd,
) -> Result<(), SubstrateError> {
    let mut p2c = File::from(in_p2c_rd);
    let mut c2p = File::from(in_c2p_wr);

    // Wait until host confirms PID 1 is enrolled in `<slice>/<capsule_id>/cgroup.procs`
    let mut ack = [0u8; 1];
    p2c.read_exact(&mut ack)?;
    if ack[0] != MSG_ENROLLED_OK {
        return Err(SubstrateError::Isolation(
            "invalid cgroup enrollment barrier ack".into(),
        ));
    }

    setup_capsule_root(config)?;
    configure_pid1_credentials(config, &mut c2p, &mut p2c)?;
    if config.persistent {
        // Establish all init signal dispositions before admitting any entered command.
        let mask = block_supervisor_signals()?;
        extern "C" fn wake_reaper(_: libc::c_int) {}
        for signal in [libc::SIGCHLD, libc::SIGTERM] {
            // SAFETY: the handler has the POSIX signal ABI and performs no work.
            // Install explicit dispositions so namespace PID 1 accepts both signals.
            if unsafe { libc::signal(signal, wake_reaper as *const () as libc::sighandler_t) }
                == libc::SIG_ERR
            {
                return Err(io::Error::last_os_error().into());
            }
        }
        // SAFETY: credential transitions may clear PDEATHSIG. Re-arm after the last one.
        if unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) } < 0 {
            return Err(io::Error::last_os_error().into());
        }
        let null = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/null")?;
        c2p.write_all(&[MSG_CONTAINER_READY])?;
        drop(c2p);
        drop(p2c);
        for fd in 0..=2 {
            // SAFETY: null is live; dup2 replaces only one standard stream.
            if unsafe { libc::dup2(null.as_raw_fd(), fd) } < 0 {
                return Err(io::Error::last_os_error().into());
            }
        }
        drop(null);
        loop {
            // SAFETY: reap any exited child without blocking or reading a status.
            while unsafe { libc::waitpid(-1, std::ptr::null_mut(), libc::WNOHANG) } > 0 {}
            let mut signal = 0;
            // SAFETY: mask contains blocked signals, signal is a valid output.
            let err = unsafe { libc::sigwait(&mask, &mut signal) };
            if err != 0 && err != libc::EINTR {
                return Err(io::Error::from_raw_os_error(err).into());
            }
            if signal == libc::SIGTERM {
                // SAFETY: the persistent namespace init has finished its lifetime.
                unsafe { libc::_exit(0) };
            }
        }
    }
    drop(p2c);
    drop(c2p);
    let cwd = if config.cwd.is_empty() {
        "/workspace"
    } else {
        &config.cwd
    };
    std::env::set_current_dir(cwd).map_err(|e| {
        SubstrateError::Isolation(format!("failed chdir('{cwd}') inside pivoted capsule: {e}"))
    })?;
    exec_in_pivoted_root(&config.program, &config.args, &config.env)
}

fn setup_capsule_root(config: &CapsuleInitConfig) -> Result<(), SubstrateError> {
    // 1. Bring up loopback `lo` inside isolated `CLONE_NEWNET`
    bring_up_loopback()?;

    // 2. Set isolated UTS hostname
    set_uts_hostname(&config.hostname)?;

    // 3. Isolate mount propagation (`MS_REC | MS_SLAVE` on `/`)
    mount_raw(
        None,
        Path::new("/"),
        None,
        libc::MS_REC | libc::MS_SLAVE,
        None,
    )?;

    // Ensure `merged_root` is a mountpoint for `pivot_root`
    mount_raw(
        Some(&config.merged_root),
        &config.merged_root,
        None,
        libc::MS_BIND | libc::MS_REC,
        None,
    )?;

    // Ensure writable guest directories exist & are writable by guest uid/gid (without touching RO lowers)
    prepare_guest_writable_dirs(&config.merged_root, config.uid, config.gid)?;

    // Write `/etc/resolv.conf` pinned to HostDnsGuard if configured
    if let Some(nameserver) = &config.dns_nameserver {
        super::workspace_file::write(
            &config.merged_root,
            Path::new("etc/resolv.conf"),
            format!("nameserver {nameserver}\n").as_bytes(),
        )?;
    }

    // 4. Mount private `/tmp` (`tmpfs`, `nosuid,nodev`), minimal `/dev`, `/dev/pts`, and private `/proc`
    let tmp = super::workspace_file::directory_at(&config.merged_root, Path::new("tmp"), true)?;
    let tmp_dir = fd_path(&tmp);
    mount_raw(
        Some(Path::new("tmpfs")),
        &tmp_dir,
        Some("tmpfs"),
        libc::MS_NOSUID | libc::MS_NODEV,
        Some("mode=1777,size=64m"),
    )?;

    setup_minimal_dev(&config.merged_root)?;

    for m in &config.extra_ro_mounts {
        if config.tools_stage_dir.is_some() && m.guest_dst.trim_end_matches('/') == "/run/karyon" {
            let tools = super::workspace_file::directory_at(&m.host_src, Path::new("tools"), true)?;
            tools.set_permissions(fs::Permissions::from_mode(0o755))?;
        }
        let rel = m.guest_dst.trim_start_matches('/');
        if rel.is_empty() || rel.contains("..") {
            return Err(SubstrateError::InvalidPath(format!(
                "invalid extra RO mount guest path '{}'",
                m.guest_dst
            )));
        }
        let target_fd = || -> Result<File, SubstrateError> {
            if m.host_src.is_dir() {
                super::workspace_file::directory_at(&config.merged_root, Path::new(rel), true)
            } else {
                Ok(super::workspace_file::open_file(&config.merged_root, Path::new(rel), true)?.1)
            }
        };
        let target = target_fd()?;
        mount_raw(
            Some(&m.host_src),
            &fd_path(&target),
            None,
            libc::MS_BIND | libc::MS_REC,
            None,
        )?;
        // Reopen the mounted inode. A descriptor opened before MS_BIND still
        // refers to the covered inode, including its old mount flags.
        let mounted = if m.host_src.is_dir() {
            super::workspace_file::directory_at(&config.merged_root, Path::new(rel), false)?
        } else {
            super::workspace_file::open_file(&config.merged_root, Path::new(rel), false)?.1
        };
        {
            let expected = fs::metadata(&m.host_src)?;
            let actual = mounted.metadata()?;
            if (actual.dev(), actual.ino()) != (expected.dev(), expected.ino()) {
                return Err(SubstrateError::Mount(
                    "read-only bind target changed during setup".into(),
                ));
            }
        }
        mount_raw(
            None,
            &fd_path(&mounted),
            None,
            libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV,
            None,
        )?;
    }

    if let Some(stage) = &config.tools_stage_dir {
        let tools = Path::new("run/karyon/tools");
        let open_target =
            |create| super::workspace_file::directory_at(&config.merged_root, tools, create);
        let target = match open_target(false) {
            Err(SubstrateError::Io(e)) if e.kind() == io::ErrorKind::NotFound => open_target(true)?,
            result => result?,
        };
        mount_raw(
            Some(stage),
            &fd_path(&target),
            None,
            libc::MS_BIND | libc::MS_REC,
            None,
        )?;
        let mounted = open_target(false)?;
        let source = fs::metadata(stage)?;
        let actual = mounted.metadata()?;
        if (source.dev(), source.ino()) != (actual.dev(), actual.ino()) {
            return Err(SubstrateError::Mount(
                "tools bind target changed during setup".into(),
            ));
        }
        mount_raw(
            None,
            &fd_path(&mounted),
            None,
            libc::MS_REC | libc::MS_SLAVE,
            None,
        )?;
        mount_raw(
            None,
            &fd_path(&mounted),
            None,
            libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV,
            None,
        )?;
    }

    let proc_target =
        super::workspace_file::directory_at(&config.merged_root, Path::new("proc"), true)?;
    let proc_dir = fd_path(&proc_target);
    mount_raw(
        Some(Path::new("proc")),
        &proc_dir,
        Some("proc"),
        libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
        None,
    )?;

    // 5. Execute `pivot_root` and detach host `/` completely
    super::workspace_file::directory_at(&config.merged_root, Path::new(".karyon_old_root"), true)?;
    std::env::set_current_dir(&config.merged_root)?;

    let dot = CString::new(".").map_err(|_| SubstrateError::Mount("invalid dot".into()))?;
    let old = CString::new(".karyon_old_root")
        .map_err(|_| SubstrateError::Mount("invalid old root".into()))?;
    // SAFETY: Both arguments are valid NUL-terminated paths inside current working directory.
    if unsafe { libc::syscall(libc::SYS_pivot_root, dot.as_ptr(), old.as_ptr()) } != 0 {
        return Err(SubstrateError::Mount(format!(
            "pivot_root({}) failed: {}",
            config.merged_root.display(),
            io::Error::last_os_error()
        )));
    }
    std::env::set_current_dir("/")?;

    let old_abs = CString::new("/.karyon_old_root")
        .map_err(|_| SubstrateError::Mount("invalid old abs".into()))?;
    // SAFETY: Detaches old host root mount tree cleanly from the Capsule mount namespace.
    if unsafe { libc::umount2(old_abs.as_ptr(), libc::MNT_DETACH) } != 0 {
        return Err(SubstrateError::Mount(format!(
            "umount2(/.karyon_old_root, MNT_DETACH) failed: {}",
            io::Error::last_os_error()
        )));
    }
    let _ = fs::remove_dir("/.karyon_old_root");

    Ok(())
}

fn configure_pid1_credentials(
    config: &CapsuleInitConfig,
    c2p: &mut File,
    p2c: &mut File,
) -> Result<(), SubstrateError> {
    if config.allow_guest_root {
        // SAFETY: remove inherited host group access before setgroups is disabled by the map.
        if unsafe { libc::setgroups(0, std::ptr::null()) } != 0 {
            return Err(io::Error::last_os_error().into());
        }
        // SAFETY: Enters isolated user namespace mapped to host unprivileged `(uid, gid)`.
        if unsafe { libc::unshare(libc::CLONE_NEWUSER) } != 0 {
            return Err(SubstrateError::Isolation(format!(
                "unshare(CLONE_NEWUSER) failed: {}",
                io::Error::last_os_error()
            )));
        }
        c2p.write_all(&[MSG_USERNS_READY])?;
        c2p.flush()?;
        let mut mapped = [0u8; 1];
        p2c.read_exact(&mut mapped)?;
        if mapped[0] != MSG_USERNS_MAPPED_OK {
            return Err(SubstrateError::Isolation(
                "host failed writing CLONE_NEWUSER uid/gid maps".into(),
            ));
        }
        drop_credentials(0, 0, false)?;
        set_no_new_privs()?;
        install_capsule_seccomp_filter()?;
    } else {
        drop_to_unprivileged_guest(config.uid, config.gid)?;
        install_capsule_seccomp_filter()?;
    }

    Ok(())
}

fn prepare_guest_writable_dirs(
    merged_root: &Path,
    uid: u32,
    gid: u32,
) -> Result<(), SubstrateError> {
    for rel in [
        "workspace",
        "home",
        "home/agent",
        "home/agent/.karyon-state",
        "run",
        "run/karyon",
    ] {
        let dir = super::workspace_file::directory_at(merged_root, Path::new(rel), true)?;
        if matches!(rel, "workspace" | "home/agent" | "home/agent/.karyon-state") {
            // SAFETY: dir is an open directory below this Capsule's merged root.
            if unsafe { libc::fchown(dir.as_raw_fd(), uid, gid) } != 0 {
                return Err(io::Error::last_os_error().into());
            }
        }
    }
    Ok(())
}

fn fd_path(file: &File) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()))
}

fn setup_minimal_dev(merged_root: &Path) -> Result<(), SubstrateError> {
    let dev = super::workspace_file::directory_at(merged_root, Path::new("dev"), true)?;
    let dev_dir = fd_path(&dev);
    mount_raw(
        Some(Path::new("tmpfs")),
        &dev_dir,
        Some("tmpfs"),
        libc::MS_NOSUID | libc::MS_STRICTATIME,
        Some("mode=755,size=64k"),
    )?;

    let mounted_dev = super::workspace_file::directory_at(merged_root, Path::new("dev"), false)?;
    let dev_dir = fd_path(&mounted_dev);
    for name in ["null", "zero", "full", "random", "urandom", "tty"] {
        let host_dev = Path::new("/dev").join(name);
        if !host_dev.exists() {
            continue;
        }
        let target = dev_dir.join(name);
        File::create(&target)?;
        mount_raw(Some(&host_dev), &target, None, libc::MS_BIND, None)?;
    }

    let pts_dir = dev_dir.join("pts");
    fs::create_dir_all(&pts_dir)?;
    let _ = mount_raw(
        Some(Path::new("devpts")),
        &pts_dir,
        Some("devpts"),
        libc::MS_NOSUID | libc::MS_NOEXEC,
        Some("newinstance,ptmxmode=0666,mode=0620"),
    );
    let ptmx_link = dev_dir.join("ptmx");
    let _ = std::os::unix::fs::symlink("pts/ptmx", &ptmx_link);
    Ok(())
}

fn bring_up_loopback() -> Result<(), SubstrateError> {
    // SAFETY: Opens a datagram socket inside the isolated netns to issue SIOCSIFFLAGS on `lo`.
    let sock = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if sock < 0 {
        return Err(SubstrateError::Isolation(format!(
            "socket(AF_INET) for loopback setup failed: {}",
            io::Error::last_os_error()
        )));
    }
    // SAFETY: socket returned a fresh descriptor owned by this process.
    let _sock_guard = unsafe { OwnedFd::from_raw_fd(sock) };

    // SAFETY: ifreq is a C buffer whose name and flags are filled below.
    let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
    ifr.ifr_name[0] = b'l' as libc::c_char;
    ifr.ifr_name[1] = b'o' as libc::c_char;

    // SAFETY: Standard SIOCGIFFLAGS / SIOCSIFFLAGS ioctl on `lo`.
    if unsafe { libc::ioctl(sock, libc::SIOCGIFFLAGS, &mut ifr) } != 0 {
        return Err(SubstrateError::Isolation(format!(
            "ioctl(SIOCGIFFLAGS, lo) failed: {}",
            io::Error::last_os_error()
        )));
    }
    // SAFETY: SIOCGIFFLAGS initialized the flags member of the ifreq union.
    unsafe {
        ifr.ifr_ifru.ifru_flags |= (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
    }
    // SAFETY: sock is live and ifr contains the interface name and updated flags.
    if unsafe { libc::ioctl(sock, libc::SIOCSIFFLAGS, &ifr) } != 0 {
        return Err(SubstrateError::Isolation(format!(
            "ioctl(SIOCSIFFLAGS, lo, IFF_UP) failed: {}",
            io::Error::last_os_error()
        )));
    }
    Ok(())
}

fn set_uts_hostname(hostname: &str) -> Result<(), SubstrateError> {
    let clean: String = hostname
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '.')
        .take(63)
        .collect();
    let effective = if clean.is_empty() { "capsule" } else { &clean };
    // SAFETY: `sethostname` copies `effective.len()` bytes from the valid string slice.
    if unsafe { libc::sethostname(effective.as_ptr().cast::<libc::c_char>(), effective.len()) } != 0
    {
        return Err(SubstrateError::Isolation(format!(
            "sethostname('{effective}') failed: {}",
            io::Error::last_os_error()
        )));
    }
    Ok(())
}

fn mount_raw(
    source: Option<&Path>,
    target: &Path,
    fstype: Option<&str>,
    flags: libc::c_ulong,
    data: Option<&str>,
) -> Result<(), SubstrateError> {
    let src_c = match source {
        Some(p) => Some(
            CString::new(p.as_os_str().as_bytes())
                .map_err(|_| SubstrateError::Mount("invalid mount source".into()))?,
        ),
        None => None,
    };
    let dst_c = CString::new(target.as_os_str().as_bytes())
        .map_err(|_| SubstrateError::Mount("invalid mount target".into()))?;
    let fs_c = match fstype {
        Some(f) => {
            Some(CString::new(f).map_err(|_| SubstrateError::Mount("invalid fstype".into()))?)
        }
        None => None,
    };
    let data_c = match data {
        Some(d) => {
            Some(CString::new(d).map_err(|_| SubstrateError::Mount("invalid mount data".into()))?)
        }
        None => None,
    };

    // SAFETY: All non-null pointers reference NUL-terminated CStrings living across `mount(2)`.
    let rc = unsafe {
        libc::mount(
            src_c.as_ref().map_or(std::ptr::null(), |c| c.as_ptr()),
            dst_c.as_ptr(),
            fs_c.as_ref().map_or(std::ptr::null(), |c| c.as_ptr()),
            flags,
            data_c
                .as_ref()
                .map_or(std::ptr::null(), |c| c.as_ptr().cast()),
        )
    };
    if rc != 0 {
        return Err(SubstrateError::Mount(format!(
            "mount(target={}, fstype={fstype:?}, flags=0x{flags:x}) failed: {}",
            target.display(),
            io::Error::last_os_error()
        )));
    }
    Ok(())
}

pub use netns_dial::dial_guest_netns_tcp;

mod netns_dial {
    use super::{
        CapsuleEnterConfig, CapsuleEnterMode, INTERNAL_CAPSULE_ENTER_ARG, SubstrateError,
        clear_cloexec_in_child, cloexec_nonstandard_fds, make_cloexec_pipe,
    };
    use std::fs::File;
    use std::io::{self, Read, Write};
    use std::mem::{size_of, size_of_val};
    use std::net::{Ipv4Addr, SocketAddr, TcpStream};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::os::unix::net::UnixStream;
    use std::os::unix::process::CommandExt;
    use std::path::Path;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    pub(super) fn connect_in_namespace(
        ns: OwnedFd,
        port: u16,
        fallback: Option<Ipv4Addr>,
        timeout: Duration,
    ) -> io::Result<TcpStream> {
        use std::os::unix::fs::MetadataExt;
        let ns = File::from(ns);
        let current = std::fs::metadata("/proc/self/ns/net")?;
        let target = ns.metadata()?;
        if (current.dev(), current.ino()) == (target.dev(), target.ino()) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "refusing to dial the host network namespace",
            ));
        }
        // SAFETY: the synchronous helper owns ns and has no other threads. Only a network
        // namespace can satisfy the explicit CLONE_NEWNET check.
        if unsafe { libc::setns(ns.as_raw_fd(), libc::CLONE_NEWNET) } != 0 {
            return Err(io::Error::last_os_error());
        }
        drop(ns);
        let started = Instant::now();
        let connect = |ip| {
            let left = timeout.saturating_sub(started.elapsed());
            if left.is_zero() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            // On Linux connect_timeout uses nonblocking connect, poll and SO_ERROR.
            TcpStream::connect_timeout(&SocketAddr::from((ip, port)), left)
        };
        match connect(Ipv4Addr::LOCALHOST) {
            Err(err) if err.kind() == io::ErrorKind::ConnectionRefused => {
                if let Some(ip) = fallback {
                    connect(ip)
                } else {
                    Err(err)
                }
            }
            result => result,
        }
    }

    pub(super) fn send_connected_fd(sock: &UnixStream, tcp: &TcpStream) -> io::Result<()> {
        let mut status = [0u8];
        let mut data = libc::iovec {
            iov_base: status.as_mut_ptr().cast(),
            iov_len: 1,
        };
        // cmsghdr storage gives CMSG_FIRSTHDR the required alignment on each architecture.
        // SAFETY: zero is valid for cmsghdr/msghdr, storage is large enough for a single fd.
        let (mut storage, mut msg): ([libc::cmsghdr; 2], libc::msghdr) =
            unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut data;
        msg.msg_iovlen = 1;
        msg.msg_control = storage.as_mut_ptr().cast();
        // SAFETY: msg and its buffers outlive sendmsg. The descriptor is borrowed until sendmsg
        // atomically takes a reference for the receiver. No pointer escapes this call.
        unsafe {
            msg.msg_controllen = libc::CMSG_SPACE(size_of::<RawFd>() as _) as _;
            let hdr = libc::CMSG_FIRSTHDR(&msg);
            (*hdr).cmsg_level = libc::SOL_SOCKET;
            (*hdr).cmsg_type = libc::SCM_RIGHTS;
            (*hdr).cmsg_len = libc::CMSG_LEN(size_of::<RawFd>() as _) as _;
            libc::CMSG_DATA(hdr)
                .cast::<RawFd>()
                .write_unaligned(tcp.as_raw_fd());
            loop {
                if libc::sendmsg(sock.as_raw_fd(), &msg, libc::MSG_NOSIGNAL) == 1 {
                    return Ok(());
                }
                let err = io::Error::last_os_error();
                if err.kind() != io::ErrorKind::Interrupted {
                    return Err(err);
                }
            }
        }
    }

    fn receive_socket(sock: &mut UnixStream) -> io::Result<TcpStream> {
        let mut status = [0u8];
        let mut data = libc::iovec {
            iov_base: status.as_mut_ptr().cast(),
            iov_len: 1,
        };
        // SAFETY: both C structs support zero initialization. storage is aligned for cmsghdr.
        let (mut storage, mut msg): ([libc::cmsghdr; 2], libc::msghdr) =
            unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut data;
        msg.msg_iovlen = 1;
        msg.msg_control = storage.as_mut_ptr().cast();
        let mut descriptors = Vec::<OwnedFd>::new();
        // SAFETY: all message buffers are writable and sized for recvmsg. The kernel installs
        // fresh CLOEXEC descriptors. Adopt every delivered fd, including on malformed replies.
        unsafe {
            loop {
                msg.msg_controllen = size_of_val(&storage) as _;
                let n = libc::recvmsg(sock.as_raw_fd(), &mut msg, libc::MSG_CMSG_CLOEXEC);
                if n == 1 {
                    break;
                }
                if n == 0 {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
                let err = io::Error::last_os_error();
                if err.kind() != io::ErrorKind::Interrupted {
                    return Err(err);
                }
            }
            let mut hdr = libc::CMSG_FIRSTHDR(&msg);
            while !hdr.is_null() {
                if (*hdr).cmsg_level == libc::SOL_SOCKET && (*hdr).cmsg_type == libc::SCM_RIGHTS {
                    // Linux libc ABIs differ on the integer width of cmsg_len.
                    #[allow(clippy::unnecessary_cast)]
                    let count = ((*hdr).cmsg_len as usize - libc::CMSG_LEN(0) as usize)
                        / size_of::<RawFd>();
                    let fds = libc::CMSG_DATA(hdr).cast::<RawFd>();
                    for i in 0..count {
                        descriptors.push(OwnedFd::from_raw_fd(fds.add(i).read_unaligned()));
                    }
                }
                hdr = libc::CMSG_NXTHDR(&msg, hdr);
            }
        }
        if status[0] == 1 {
            let mut detail = Vec::new();
            sock.take(4096).read_to_end(&mut detail)?;
            return Err(io::Error::other(
                String::from_utf8_lossy(&detail).into_owned(),
            ));
        }
        if status[0] != 0 || msg.msg_flags & libc::MSG_CTRUNC != 0 || descriptors.len() != 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid netns dial descriptor reply",
            ));
        }
        let fd = descriptors.pop().ok_or(io::ErrorKind::InvalidData)?;
        let mut protocol: libc::c_int = 0;
        let mut len = size_of_val(&protocol) as libc::socklen_t;
        // SAFETY: fd is live, protocol and len are writable and correctly sized.
        if unsafe {
            libc::getsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PROTOCOL,
                (&mut protocol as *mut libc::c_int).cast(),
                &mut len,
            )
        } < 0
        {
            return Err(io::Error::last_os_error());
        }
        let tcp = TcpStream::from(fd);
        if protocol != libc::IPPROTO_TCP || !tcp.peer_addr()?.is_ipv4() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "expected a connected IPv4 TCP socket",
            ));
        }
        Ok(tcp)
    }

    pub fn dial_guest_netns_tcp(
        enter_binary: &Path,
        netns_path: &Path,
        netns_fd: Option<RawFd>,
        fallback_guest_ip: Option<Ipv4Addr>,
        target_port: u16,
        timeout: Duration,
    ) -> Result<TcpStream, SubstrateError> {
        let ns: OwnedFd = match netns_fd {
            Some(fd) => {
                // SAFETY: fcntl duplicates the caller's descriptor, reporting EBADF if invalid.
                let duplicate = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3) };
                if duplicate < 0 {
                    return Err(io::Error::last_os_error().into());
                }
                // SAFETY: only this process owns the newly duplicated descriptor.
                unsafe { OwnedFd::from_raw_fd(duplicate) }
            }
            None => File::open(netns_path)?.into(),
        };
        let config = CapsuleEnterConfig {
            mode: CapsuleEnterMode::NetnsDial {
                target_port,
                fallback_guest_ip,
                connect_timeout_ms: u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX),
            },
        };
        let bytes = serde_json::to_vec(&config)
            .map_err(|err| SubstrateError::Isolation(format!("serialize netns dial: {err}")))?;
        let (cfg_rd, cfg_wr) = make_cloexec_pipe()?;
        let (mut host, helper) = UnixStream::pair()?;
        let (cfg, sock, ns_fd) = (cfg_rd.as_raw_fd(), helper.as_raw_fd(), ns.as_raw_fd());
        let mut cmd = Command::new(enter_binary);
        cmd.arg(INTERNAL_CAPSULE_ENTER_ARG)
            .arg("--config-fd")
            .arg(cfg.to_string())
            .arg("--sock-fd")
            .arg(sock.to_string())
            .arg("--netns-fd")
            .arg(ns_fd.to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        // SAFETY: pre_exec performs only async-signal-safe fcntl calls on live descriptors.
        unsafe {
            cmd.pre_exec(move || {
                cloexec_nonstandard_fds()?;
                clear_cloexec_in_child(cfg)?;
                clear_cloexec_in_child(sock)?;
                clear_cloexec_in_child(ns_fd)
            });
        }
        let mut child = cmd.spawn()?;
        drop((cfg_rd, helper, ns));
        let written = File::from(cfg_wr).write_all(&bytes);
        let result = written.and_then(|()| receive_socket(&mut host));
        drop(host);
        let status = child.wait()?;
        let tcp = result?;
        if !status.success() {
            return Err(SubstrateError::Isolation(format!(
                "netns dial helper exited {status}"
            )));
        }
        Ok(tcp)
    }
}

fn resolve_program_in_path(program: &str, path_env: &str) -> PathBuf {
    if program.contains('/') {
        return PathBuf::from(program);
    }
    for dir in path_env.split(':') {
        if dir.is_empty() {
            continue;
        }
        let candidate = Path::new(dir).join(program);
        if candidate.is_file() {
            return candidate;
        }
    }
    PathBuf::from(program)
}

fn exec_in_pivoted_root(
    program: &str,
    args: &[String],
    env: &BTreeMap<String, String>,
) -> Result<(), SubstrateError> {
    let path_env = env
        .get("PATH")
        .map(String::as_str)
        .unwrap_or("/opt/karyon/drivers/bin:/plugins/bin:/usr/local/bin:/usr/bin:/bin");
    let resolved = resolve_program_in_path(program, path_env);

    let prog_c = CString::new(resolved.as_os_str().as_bytes())
        .map_err(|_| SubstrateError::Isolation("program path contains NUL byte".into()))?;

    let mut argv_c = Vec::with_capacity(args.len() + 1);
    argv_c.push(
        CString::new(program)
            .map_err(|_| SubstrateError::Isolation("argv[0] contains NUL byte".into()))?,
    );
    for a in args {
        argv_c.push(
            CString::new(a.as_str())
                .map_err(|_| SubstrateError::Isolation("exec arg contains NUL byte".into()))?,
        );
    }
    let mut argv_ptrs: Vec<*const libc::c_char> = argv_c.iter().map(|s| s.as_ptr()).collect();
    argv_ptrs.push(std::ptr::null());

    let mut env_c = Vec::with_capacity(env.len());
    for (k, v) in env {
        env_c.push(
            CString::new(format!("{k}={v}"))
                .map_err(|_| SubstrateError::Isolation("env entry contains NUL byte".into()))?,
        );
    }
    let mut env_ptrs: Vec<*const libc::c_char> = env_c.iter().map(|s| s.as_ptr()).collect();
    env_ptrs.push(std::ptr::null());

    // SAFETY: `prog_c`, `argv_ptrs`, and `env_ptrs` are NUL-terminated arrays valid for `execve`.
    unsafe {
        libc::execve(prog_c.as_ptr(), argv_ptrs.as_ptr(), env_ptrs.as_ptr());
    }
    Err(SubstrateError::Isolation(format!(
        "execve('{}') inside capsule failed: {}",
        resolved.display(),
        io::Error::last_os_error()
    )))
}

pub use entry::{
    CapsuleEnterConfig, CapsuleEnterMode, exec_entered_via_init_bounded,
    maybe_run_capsule_enter_from_cli_args, spawn_entered_pty_process,
};

mod entry {
    use super::netns_dial::{connect_in_namespace, send_connected_fd};
    use super::*;
    use crate::{CapsuleContainerInfo, IsolatedExecOutput, IsolatedExecRequest};
    use std::net::Ipv4Addr;
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::net::UnixStream;
    use std::process::Child;
    use std::time::{Duration, Instant};

    #[derive(Debug, Serialize, Deserialize)]
    pub struct CapsuleEnterConfig {
        pub mode: CapsuleEnterMode,
    }

    #[derive(Debug, Serialize, Deserialize)]
    pub enum CapsuleEnterMode {
        Exec {
            target_pid1: u32,
            expected_pid_ns_inode: u64,
            allow_guest_root: bool,
            uid: u32,
            gid: u32,
            program: String,
            args: Vec<String>,
            cwd: String,
            env: BTreeMap<String, String>,
            pty_slave_fd: Option<RawFd>,
        },
        NetnsDial {
            target_port: u16,
            fallback_guest_ip: Option<Ipv4Addr>,
            connect_timeout_ms: u64,
        },
    }

    fn invalid(message: impl Into<String>) -> SubstrateError {
        SubstrateError::Isolation(message.into())
    }

    // Only the single-threaded helper adopts inherited descriptors. Reject stdio,
    // invalid and duplicate descriptors before creating any owning Rust values.
    fn take_fd(raw: RawFd) -> Result<OwnedFd, SubstrateError> {
        // SAFETY: F_GETFD only queries the supplied descriptor number.
        if raw < 3 || unsafe { libc::fcntl(raw, libc::F_GETFD) } < 0 {
            return Err(invalid(format!("invalid inherited descriptor {raw}")));
        }
        // SAFETY: The caller transfers a unique inherited descriptor checked above.
        Ok(unsafe { OwnedFd::from_raw_fd(raw) })
    }

    pub fn maybe_run_capsule_enter_from_cli_args() -> Option<i32> {
        let mut args = std::env::args().skip(1);
        if args.next().as_deref() != Some(INTERNAL_CAPSULE_ENTER_ARG) {
            return None;
        }
        Some(match dispatch(args) {
            Ok(code) => code,
            Err(err) => {
                eprintln!("internal-capsule-enter: {err}");
                126
            }
        })
    }

    fn dispatch(mut args: impl Iterator<Item = String>) -> Result<i32, SubstrateError> {
        let mut descriptors = BTreeMap::new();
        while let Some(flag) = args.next() {
            let fd: RawFd = args
                .next()
                .and_then(|arg| arg.parse().ok())
                .ok_or_else(|| invalid(format!("expected descriptor for {flag}")))?;
            if descriptors.values().any(|other| *other == fd)
                || descriptors.insert(flag, fd).is_some()
            {
                return Err(invalid("duplicate descriptor argument"));
            }
        }
        let required = |name: &str| {
            descriptors
                .get(name)
                .copied()
                .ok_or_else(|| invalid(format!("missing {name}")))
        };
        let cfg = File::from(take_fd(required("--config-fd")?)?);
        let config: CapsuleEnterConfig = serde_json::from_reader(cfg)
            .map_err(|e| invalid(format!("invalid enter config: {e}")))?;
        match &config.mode {
            CapsuleEnterMode::Exec { pty_slave_fd, .. } => {
                if pty_slave_fd.is_some_and(|p| descriptors.values().any(|fd| *fd == p)) {
                    return Err(invalid("PTY overlaps control descriptor"));
                }
                let pty = pty_slave_fd.map(take_fd).transpose()?;
                enter_exec(
                    &config.mode,
                    take_fd(required("--c2p-fd")?)?,
                    take_fd(required("--p2c-fd")?)?,
                    pty,
                )
            }
            CapsuleEnterMode::NetnsDial {
                target_port,
                fallback_guest_ip,
                connect_timeout_ms,
            } => {
                let sock = UnixStream::from(take_fd(required("--sock-fd")?)?);
                let ns = take_fd(required("--netns-fd")?)?;
                let result = connect_in_namespace(
                    ns,
                    *target_port,
                    *fallback_guest_ip,
                    Duration::from_millis(*connect_timeout_ms),
                );
                match result {
                    Ok(tcp) => send_connected_fd(&sock, &tcp)?,
                    Err(error) => {
                        let mut sock = sock;
                        sock.write_all(&[1])?;
                        sock.write_all(error.to_string().as_bytes())?;
                    }
                }
                Ok(0)
            }
        }
    }

    fn join_namespace(fd: RawFd, kind: libc::c_int) -> io::Result<()> {
        // SAFETY: The single-threaded helper holds this namespace descriptor across setns.
        if unsafe { libc::setns(fd, kind) } == -1 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn enter_exec(
        mode: &CapsuleEnterMode,
        c2p: OwnedFd,
        p2c: OwnedFd,
        pty: Option<OwnedFd>,
    ) -> Result<i32, SubstrateError> {
        let CapsuleEnterMode::Exec {
            target_pid1,
            expected_pid_ns_inode,
            allow_guest_root,
            uid,
            gid,
            program,
            args,
            cwd,
            env,
            ..
        } = mode
        else {
            return Err(invalid("expected exec"));
        };
        // Pin procfs for this PID. Relative lookup through its fd cannot resolve to a recycled PID.
        let proc_dir = File::open(format!("/proc/{target_pid1}"))?;
        let base = fd_path(&proc_dir);
        let root = File::open(base.join("root"))?;
        let mut namespaces = Vec::new();
        for (name, kind) in [
            ("net", libc::CLONE_NEWNET),
            ("ipc", libc::CLONE_NEWIPC),
            ("uts", libc::CLONE_NEWUTS),
            ("mnt", libc::CLONE_NEWNS),
            ("pid", libc::CLONE_NEWPID),
            ("user", libc::CLONE_NEWUSER),
        ] {
            if kind == libc::CLONE_NEWUSER && !allow_guest_root {
                break;
            }
            let ns = File::open(base.join("ns").join(name))?;
            if kind == libc::CLONE_NEWPID && ns.metadata()?.ino() != *expected_pid_ns_inode {
                return Err(invalid("target PID namespace inode changed"));
            }
            namespaces.push((kind, ns));
        }
        drop(proc_dir);
        if *allow_guest_root {
            // SAFETY: Clear host supplementary groups before entering a user namespace
            // with setgroups=deny, which makes clearing them afterwards impossible.
            if unsafe { libc::setgroups(0, std::ptr::null()) } == -1 {
                return Err(io::Error::last_os_error().into());
            }
        }
        for (kind, ns) in &namespaces {
            join_namespace(ns.as_raw_fd(), *kind)
                .map_err(|err| invalid(format!("setns({kind:#x}) for PID {target_pid1}: {err}")))?;
            if *kind == libc::CLONE_NEWNS {
                // SAFETY: root pins the checked init's root. Reset root and cwd while CAP_SYS_CHROOT
                // is still available in the owning user namespace, before executing any guest code.
                if unsafe {
                    libc::fchdir(root.as_raw_fd()) == -1 || libc::chroot(c".".as_ptr()) == -1
                } {
                    return Err(io::Error::last_os_error().into());
                }
                std::env::set_current_dir("/")?;
            }
        }
        drop((namespaces, root));
        let (sync_rd, sync_wr) = make_cloexec_pipe()?;
        // SAFETY: Dispatch occurs before Tokio or any other threads start.
        let pid = unsafe { libc::fork() };
        if pid == -1 {
            return Err(io::Error::last_os_error().into());
        }
        if pid == 0 {
            drop((c2p, p2c, sync_wr));
            let result = (|| {
                wait_enrolled(File::from(sync_rd))?;
                // SAFETY: setsid operates on this newly forked child.
                if unsafe { libc::setsid() } == -1 && pty.is_some() {
                    return Err(io::Error::last_os_error().into());
                }
                if let Some(slave) = pty {
                    // SAFETY: slave is the host-supplied PTY, and this child is a session leader.
                    if unsafe { libc::ioctl(slave.as_raw_fd(), libc::TIOCSCTTY, 0) } == -1 {
                        return Err(io::Error::last_os_error().into());
                    }
                    for fd in 0..=2 {
                        // SAFETY: Duplicate the live slave onto standard input/output/error.
                        if unsafe { libc::dup2(slave.as_raw_fd(), fd) } == -1 {
                            return Err(io::Error::last_os_error().into());
                        }
                    }
                }
                if *allow_guest_root {
                    drop_credentials(0, 0, false)?;
                    set_no_new_privs()?;
                } else {
                    drop_to_unprivileged_guest(*uid, *gid)?;
                }
                install_capsule_seccomp_filter()?;
                std::env::set_current_dir("/")?;
                std::env::set_current_dir(cwd)?;
                exec_in_pivoted_root(program, args, env)
            })();
            if let Err(err) = result {
                eprintln!("capsule exec: {err}");
            }
            // SAFETY: Terminate only this forked child without running inherited destructors.
            unsafe { libc::_exit(126) };
        }
        drop((sync_rd, pty));
        let handshake = (|| {
            File::from(c2p).write_all(&(pid as u32).to_le_bytes())?;
            wait_enrolled(File::from(p2c))?;
            File::from(sync_wr).write_all(&[MSG_ENROLLED_OK])?;
            Ok::<_, SubstrateError>(())
        })();
        let status = wait_init(pid)?;
        handshake?;
        Ok(status)
    }

    fn wait_enrolled(mut reader: File) -> Result<(), SubstrateError> {
        let mut ack = [0];
        reader.read_exact(&mut ack)?;
        if ack != [MSG_ENROLLED_OK] {
            return Err(invalid("cgroup enrollment was not acknowledged"));
        }
        Ok(())
    }

    fn spawn_entered_process(
        binary: &Path,
        cgroup: &CgroupV2Controller,
        info: &CapsuleContainerInfo,
        request: &IsolatedExecRequest,
        pty: Option<RawFd>,
        deadline: Option<Instant>,
    ) -> Result<(Child, u32, File), SubstrateError> {
        let config = CapsuleEnterConfig {
            mode: CapsuleEnterMode::Exec {
                target_pid1: info.pid1_host,
                expected_pid_ns_inode: info.pid_ns_inode,
                allow_guest_root: info.allow_guest_root,
                uid: info.uid,
                gid: info.gid,
                program: request.program.clone(),
                args: request.args.clone(),
                cwd: request.cwd.clone().unwrap_or_else(|| "/workspace".into()),
                env: request.env.clone(),
                pty_slave_fd: pty,
            },
        };
        let bytes = serde_json::to_vec(&config).map_err(|e| invalid(e.to_string()))?;
        let (cfg_rd, cfg_wr) = make_cloexec_pipe()?;
        let (pid_rd, pid_wr) = make_cloexec_pipe()?;
        let (ack_rd, ack_wr) = make_cloexec_pipe()?;
        let fds = [cfg_rd.as_raw_fd(), pid_wr.as_raw_fd(), ack_rd.as_raw_fd()];
        let mut cmd = Command::new(binary);
        cmd.env_clear()
            .arg(INTERNAL_CAPSULE_ENTER_ARG)
            .args([
                "--config-fd",
                &fds[0].to_string(),
                "--c2p-fd",
                &fds[1].to_string(),
                "--p2c-fd",
                &fds[2].to_string(),
            ])
            .stdin(Stdio::null())
            .stdout(if pty.is_some() {
                Stdio::null()
            } else {
                Stdio::piped()
            })
            .stderr(if pty.is_some() {
                Stdio::inherit()
            } else {
                Stdio::piped()
            });
        // SAFETY: Only raw syscalls on the child's fd table run between fork and exec.
        // Mark other inherited host handles (including a PTY master) close-on-exec.
        unsafe {
            cmd.pre_exec(move || {
                cloexec_nonstandard_fds()?;
                for fd in fds.into_iter().chain(pty) {
                    clear_cloexec_in_child(fd)?;
                }
                Ok(())
            });
        }
        let mut child = cmd.spawn()?;
        drop((cfg_rd, pid_wr, ack_rd));
        let handshake = (|| {
            write_config(cfg_wr, &bytes, deadline)?;
            let mut host_pid = [0; 4];
            read_exact_with_deadline(&mut File::from(pid_rd), &mut host_pid, deadline)?;
            let pid = u32::from_le_bytes(host_pid);
            if pid <= 1 || pid == info.pid1_host || pid > i32::MAX as u32 {
                return Err(invalid("invalid entered child PID"));
            }
            // Keep procfs identity pinned across the command and pipe-draining lifetime.
            let proc_dir = File::open(format!("/proc/{pid}"))?;
            cgroup.enroll_pid(&info.capsule_id, pid)?;
            File::from(ack_wr).write_all(&[MSG_ENROLLED_OK])?;
            Ok((pid, proc_dir))
        })();
        match handshake {
            Ok((pid, proc_dir)) => Ok((child, pid, proc_dir)),
            Err(error) => {
                // Closing ack_wr and killing the wrapper closes the child's enrollment barrier.
                let _ = child.kill();
                let _ = child.wait();
                let mut diagnostic = String::new();
                if let Some(stderr) = child.stderr.take() {
                    let _ = stderr.take(4096).read_to_string(&mut diagnostic);
                }
                Err(invalid(format!("enter handshake: {error} {diagnostic}")))
            }
        }
    }

    fn poll_fd(fd: RawFd, events: i16, deadline: Instant) -> io::Result<()> {
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            let ms = remaining.as_millis().clamp(1, i32::MAX as u128) as i32;
            let mut pollfd = libc::pollfd {
                fd,
                events,
                revents: 0,
            };
            // SAFETY: pollfd is writable and the caller keeps fd open for this call.
            let rc = unsafe { libc::poll(&mut pollfd, 1, ms) };
            if rc > 0 {
                return Ok(());
            }
            if rc == 0 {
                continue;
            }
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
    }

    fn write_config(fd: OwnedFd, bytes: &[u8], deadline: Option<Instant>) -> io::Result<()> {
        let mut pipe = File::from(fd);
        if let Some(deadline) = deadline {
            // Linux guarantees a single writer can write PIPE_BUF bytes after POLLOUT.
            for chunk in bytes.chunks(4096) {
                poll_fd(pipe.as_raw_fd(), libc::POLLOUT, deadline)?;
                pipe.write_all(chunk)?;
            }
            Ok(())
        } else {
            pipe.write_all(bytes)
        }
    }

    /// The caller retains ownership of the PTY slave. Enrollment finishes before the
    /// guest attaches its terminal and the wrapper reports the guest's exit status.
    pub fn spawn_entered_pty_process(
        init_binary: &Path,
        cgroup: &CgroupV2Controller,
        info: &CapsuleContainerInfo,
        req: &IsolatedExecRequest,
        pty_slave_fd: RawFd,
    ) -> Result<(Child, u32), SubstrateError> {
        if pty_slave_fd < 3 {
            return Err(invalid("expected a PTY descriptor above stdio"));
        }
        spawn_entered_process(
            init_binary,
            cgroup,
            info,
            req,
            Some(pty_slave_fd),
            Some(Instant::now() + Duration::from_secs(10)),
        )
        .map(|(child, pid, _)| (child, pid))
    }

    /// A detached grandchild can inherit the output pipe after its immediate parent
    /// exits. Apply the same deadline to draining as to waiting for the wrapper.
    struct TimedPipe {
        pipe: std::sync::Arc<File>,
        deadline: Option<Instant>,
        expired: std::sync::Arc<std::sync::atomic::AtomicBool>,
    }
    impl Read for TimedPipe {
        fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
            if let Some(deadline) = self.deadline
                && let Err(err) = poll_fd(self.pipe.as_raw_fd(), libc::POLLIN, deadline)
            {
                if err.kind() == io::ErrorKind::TimedOut {
                    self.expired
                        .store(true, std::sync::atomic::Ordering::Release);
                }
                return Err(err);
            }
            self.pipe.as_ref().read(bytes)
        }
    }

    fn descendants(root: u32) -> Vec<u32> {
        let mut pending = vec![root];
        let mut seen = std::collections::HashSet::from([root]);
        let mut pids = Vec::new();
        while let Some(pid) = pending.pop() {
            if let Ok(tasks) = fs::read_dir(format!("/proc/{pid}/task")) {
                for task in tasks.flatten() {
                    if let Ok(children) = fs::read_to_string(task.path().join("children")) {
                        for child in children
                            .split_whitespace()
                            .filter_map(|pid| pid.parse::<u32>().ok())
                        {
                            if seen.insert(child) {
                                pids.push(child);
                                pending.push(child);
                            }
                        }
                    }
                }
            }
        }
        pids
    }

    fn signal_guest_process(pid: u32, proc_dir: &File, pidfd: Option<&OwnedFd>) {
        if let Some(fd) = pidfd {
            // SAFETY: pidfd identifies the same process even if its numeric PID has been reused.
            unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    fd.as_raw_fd(),
                    libc::SIGKILL,
                    std::ptr::null::<libc::siginfo_t>(),
                    0,
                )
            };
        } else if same_proc_entry(pid, proc_dir) {
            // SAFETY: on kernels without pidfds, confirm the pinned procfs identity before signaling.
            unsafe { libc::kill(pid as i32, libc::SIGKILL) };
        }
    }

    fn same_proc_entry(pid: u32, proc_dir: &File) -> bool {
        fs::metadata(format!("/proc/{pid}"))
            .ok()
            .zip(proc_dir.metadata().ok())
            .is_some_and(|(live, pinned)| live.ino() == pinned.ino())
    }

    fn pidfd(pid: u32) -> Option<OwnedFd> {
        // SAFETY: pidfd_open takes a numeric PID and zero flags.
        let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) } as RawFd;
        // SAFETY: on success the syscall returns a new owned descriptor.
        (raw >= 0).then(|| unsafe { OwnedFd::from_raw_fd(raw) })
    }

    fn kill_and_reap_entered_exec(
        child: &mut Child,
        pid: u32,
        proc_dir: &File,
        info: &CapsuleContainerInfo,
        cgroup: &CgroupV2Controller,
        pipes: &[Option<std::sync::Arc<File>>; 2],
    ) {
        let same_leader = same_proc_entry(pid, proc_dir);
        let session_valid = same_leader || !Path::new(&format!("/proc/{pid}")).exists();
        let mut tree = std::collections::HashSet::new();
        if same_leader {
            tree.extend(descendants(pid));
            tree.insert(pid);
        }
        // Retaining the read ends prevents reuse of these pipe identities. They identify
        // a reparented setsid child even after the command leader and wrapper have exited.
        let pipe_links: Vec<_> = pipes
            .iter()
            .flatten()
            .filter_map(|pipe| fs::read_link(fd_path(pipe)).ok())
            .collect();
        let mut candidates = tree.clone();
        if let Ok(members) = fs::read_to_string(
            cgroup
                .capsule_cgroup_dir(&info.capsule_id)
                .join("cgroup.procs"),
        ) {
            candidates.extend(
                members
                    .split_whitespace()
                    .filter_map(|m| m.parse::<u32>().ok()),
            );
        }
        let mut victims = Vec::new();
        let mut has_group = false;
        for member in candidates {
            if member <= 1 || member == info.pid1_host {
                continue;
            }
            let pinned = pidfd(member);
            let Ok(dir) = File::open(format!("/proc/{member}")) else {
                continue;
            };
            let base = fd_path(&dir);
            if !fs::metadata(base.join("ns/pid")).is_ok_and(|ns| ns.ino() == info.pid_ns_inode) {
                continue;
            }
            // SAFETY: getsid only queries the indicated process's session.
            let same_session =
                session_valid && unsafe { libc::getsid(member as i32) } == pid as i32;
            let owns_output = || {
                fs::read_dir(base.join("fd")).is_ok_and(|fds| {
                    fds.flatten()
                        .filter_map(|fd| fs::read_link(fd.path()).ok())
                        .any(|link| pipe_links.contains(&link))
                })
            };
            if tree.contains(&member) || same_session || owns_output() {
                // SAFETY: getpgid only queries the verified session member.
                has_group |= same_session && unsafe { libc::getpgid(member as i32) } == pid as i32;
                victims.push((member, dir, pinned));
            }
        }
        if has_group {
            // SAFETY: this is the verified command session's process group.
            unsafe { libc::kill(-(pid as i32), libc::SIGKILL) };
        }
        for (member, dir, pinned) in &victims {
            signal_guest_process(*member, dir, pinned.as_ref());
        }
        let _ = child.kill();
        let _ = child.wait();
        let until = Instant::now() + Duration::from_secs(1);
        while Instant::now() < until
            && victims
                .iter()
                .any(|(member, dir, _)| same_proc_entry(*member, dir))
        {
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    pub async fn exec_entered_via_init_bounded(
        init_binary: &Path,
        cgroup: &CgroupV2Controller,
        info: &CapsuleContainerInfo,
        req: &IsolatedExecRequest,
    ) -> Result<IsolatedExecOutput, SubstrateError> {
        let (bin, cg, info, req) = (
            init_binary.to_owned(),
            cgroup.clone(),
            info.clone(),
            req.clone(),
        );
        tokio::task::spawn_blocking(move || run_bounded(&bin, &cg, &info, &req))
            .await
            .map_err(|e| invalid(format!("entered exec join failed: {e}")))?
    }

    fn run_bounded(
        binary: &Path,
        cgroup: &CgroupV2Controller,
        info: &CapsuleContainerInfo,
        req: &IsolatedExecRequest,
    ) -> Result<IsolatedExecOutput, SubstrateError> {
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };
        let deadline = req
            .timeout_ms
            .map(|ms| {
                Instant::now()
                    .checked_add(Duration::from_millis(ms))
                    .ok_or_else(|| invalid("exec timeout out of range"))
            })
            .transpose()?;
        let (mut child, pid, proc_dir) =
            spawn_entered_process(binary, cgroup, info, req, None, deadline)?;
        let limit = req
            .max_output_bytes
            .unwrap_or(crate::DEFAULT_MAX_EXEC_OUTPUT_BYTES);
        let expired = Arc::new(AtomicBool::new(false));
        let pipes = [
            child.stdout.take().map(OwnedFd::from),
            child.stderr.take().map(OwnedFd::from),
        ]
        .map(|fd| fd.map(|fd| Arc::new(File::from(fd))));
        let [stdout, stderr] = pipes.each_ref().map(|pipe| {
            spawn_bounded_pipe_reader(
                pipe.as_ref().map(|pipe| TimedPipe {
                    pipe: pipe.clone(),
                    deadline,
                    expired: expired.clone(),
                }),
                limit,
            )
        });
        let status = if let Some(until) = deadline {
            if let Some(wrapper) = pidfd(child.id()) {
                match poll_fd(wrapper.as_raw_fd(), libc::POLLIN, until) {
                    Ok(()) => child.wait().map(Some),
                    Err(e) if e.kind() == io::ErrorKind::TimedOut => child.try_wait(),
                    Err(e) => Err(e),
                }
            } else {
                loop {
                    match child.try_wait() {
                        Ok(None) if Instant::now() < until => {
                            std::thread::sleep(Duration::from_millis(1))
                        }
                        result => break result,
                    }
                }
            }
        } else {
            child.wait().map(Some)
        };
        if !matches!(status, Ok(Some(_))) {
            kill_and_reap_entered_exec(&mut child, pid, &proc_dir, info, cgroup, &pipes);
        }
        let (out, out_truncated) = stdout
            .join()
            .map_err(|_| invalid("stdout reader panicked"))?;
        let (err, err_truncated) = stderr
            .join()
            .map_err(|_| invalid("stderr reader panicked"))?;
        let status = status?;
        if expired.load(Ordering::Acquire) && status.is_some() {
            kill_and_reap_entered_exec(&mut child, pid, &proc_dir, info, cgroup, &pipes);
        }
        let status = status
            .filter(|_| !expired.load(Ordering::Acquire))
            .ok_or_else(|| {
                invalid(format!(
                    "entered capsule exec timed out after {}ms",
                    req.timeout_ms.unwrap_or(0)
                ))
            })?;
        Ok(IsolatedExecOutput {
            exit_code: status.code().unwrap_or(126),
            stdout: String::from_utf8_lossy(&out).into_owned(),
            stderr: String::from_utf8_lossy(&err).into_owned(),
            truncated: out_truncated || err_truncated,
        })
    }
}

#[cfg(test)]
mod preflight_tests {
    use super::{check_overlayfs, kernel_version_supported, parse_linux_kernel_version};

    #[test]
    fn kernel_minimum_compares_numeric_major_and_minor() {
        for (release, version, supported) in [
            ("6.7.0", (6, 7), true),
            ("6.8.0-45-generic", (6, 8), true),
            ("7.0.0-1022-gcp", (7, 0), true),
            ("6.18.58.1-microsoft-standard-WSL2", (6, 18), true),
            ("6.6.99", (6, 6), false),
            ("5.15.0", (5, 15), false),
        ] {
            assert_eq!(
                parse_linux_kernel_version(release),
                Some(version),
                "{release}"
            );
            assert_eq!(kernel_version_supported(release), supported, "{release}");
        }
    }

    #[test]
    fn invalid_kernel_releases_fail_closed() {
        for release in ["", "unknown", "6", "6.", "6.x.0", "x.7", "6.4294967296.0"] {
            assert_eq!(parse_linux_kernel_version(release), None, "{release}");
            assert!(!kernel_version_supported(release), "{release}");
        }
    }

    #[test]
    fn dm_thin_reports_overlayfs_without_requiring_or_loading_it() {
        for present in [false, true] {
            let mut failures = Vec::new();
            let supported = check_overlayfs(
                false,
                true,
                || present,
                || panic!("dm-thin should not load overlay"),
                &mut failures,
            );
            assert_eq!(supported, present);
            assert!(failures.is_empty());
        }
    }

    #[test]
    fn required_overlayfs_is_rechecked_after_module_load() {
        let loaded = std::cell::Cell::new(false);
        let mut failures = Vec::new();
        assert!(check_overlayfs(
            true,
            true,
            || loaded.get(),
            || loaded.set(true),
            &mut failures,
        ));
        assert!(failures.is_empty());
    }

    #[test]
    fn missing_required_overlayfs_fails_closed_even_after_modprobe() {
        for is_root in [false, true] {
            let mut attempted = false;
            let mut failures = Vec::new();
            assert!(!check_overlayfs(
                true,
                is_root,
                || false,
                || attempted = true,
                &mut failures,
            ));
            assert_eq!(attempted, is_root);
            assert_eq!(failures.len(), 1);
        }
    }
}
