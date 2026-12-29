//! Detached `setsid` `karyon internal-shim` per-Capsule supervisor (`containerd-shim` model,
//! ADR-0005, Ticket 06).
//!
//! Provides:
//! - Memory-mapped file-backed gap-aware `EventRingBuffer` (`events.ring`, `MAP_SHARED`) with
//!   explicit `KaryonEventPayload::EvictionGap` markers surviving `karyon-node` `SIGKILL`.
//! - Framed named-field MessagePack RPC protocol over `<shim_dir>/shim.sock` (`Status`,
//!   `StartTurn`, `WaitActiveTurn`, `CancelTurn`, `QuiesceForFork`, `ResumeBranch`, `Exec`,
//!   `OpenPty`/`PtyWrite`/`PtyResize`/`PtyRead`, `ReadEvents`, `Shutdown`).
//! - Detached `setsid()` OS process spawn (`oom_score_adj = -999`, closed parent FDs) and
//!   zero-kill hot-upgrade re-attachment (`DetachedShimClient::attach_existing`).
//! - Real subprocess execution across all 5 built-in + BYO `Driver` manifests via `DriverManager`
//!   with live streaming into `events.ring` and `StallDetector` circuit-breaking.

use crate::NodeError;
use karyon_drivers::{
    AgentDriver, BranchContext, DriverBootstrapCtx, DriverSession, PinnedSessionDriver,
    QuiesceFaultMode, SessionStateFile, SubprocessTurnResult, TurnOutput,
};
#[cfg(unix)]
use karyon_drivers::{DeclarativeDriver, DriverManager, StallDetector};
use karyon_schema::{
    CapsuleId, DriverCheckpoint, Epoch, KaryonAgentEvent, KaryonEvent, KaryonEventPayload,
    Namespace,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::fs;
#[cfg(unix)]
use std::fs::OpenOptions;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

#[cfg(target_os = "linux")]
mod resident;
#[cfg(target_os = "linux")]
pub use resident::ResidentContainer;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
#[cfg(unix)]
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const DEFAULT_RING_CAPACITY: usize = 256;
pub(crate) const BROKER_ENV_FILENAME: &str = "broker-env.json";

#[cfg(any(unix, test))]
fn load_governed_broker_env(shim_dir: &Path) -> io::Result<BTreeMap<String, String>> {
    crate::KaryonNode::read_governed_broker_env(shim_dir)
}

#[cfg(unix)]
const RING_MAGIC: [u8; 8] = *b"KRYRING1";
#[cfg(unix)]
const RING_HEADER_BYTES: usize = 64;
#[cfg(unix)]
const RING_SLOT_BYTES: usize = 4096;
#[cfg(unix)]
const RING_MAX_PAYLOAD_BYTES: usize = RING_SLOT_BYTES - 4;
#[cfg(unix)]
const MAX_SHIM_RPC_BYTES: usize = 16 * 1024 * 1024;

/// Host-side identity of the resident Capsule init and its guest execution context.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ContainerExecTarget {
    pub init_binary: PathBuf,
    pub cgroup_slice: String,
    pub capsule_id: String,
    pub pid1_host: u32,
    pub pid_ns_inode: u64,
    pub allow_guest_root: bool,
    pub uid: u32,
    pub gid: u32,
    pub guest_cwd: String,
    #[serde(default)]
    pub base_env: BTreeMap<String, String>,
}

impl ContainerExecTarget {
    pub fn merged_env(
        &self,
        extra: BTreeMap<String, String>,
    ) -> io::Result<BTreeMap<String, String>> {
        self.merged_env_with_managed(extra, &BTreeMap::new())
    }

    fn merged_env_with_managed(
        &self,
        extra: BTreeMap<String, String>,
        governed: &BTreeMap<String, String>,
    ) -> io::Result<BTreeMap<String, String>> {
        let mut managed: BTreeMap<_, _> = ["HOME", "KARYON_CAPSULE_ID", "KARYON_NAMESPACE"]
            .into_iter()
            .filter_map(|key| self.base_env.get(key).map(|v| (key.to_owned(), v.clone())))
            .collect();
        managed.extend(governed.clone());
        let mut additions =
            karyon_schema::resolve_effective_env(&BTreeMap::new(), &extra, &managed)
                .map_err(io::Error::other)?;
        if let Some(path) = self.base_env.get("PATH") {
            additions.insert("PATH".into(), path.clone());
        }
        let mut env = self.base_env.clone();
        env.extend(additions);
        Ok(env)
    }
}

#[cfg(target_os = "linux")]
impl ContainerExecTarget {
    fn to_container_info(&self) -> karyon_substrate::CapsuleContainerInfo {
        karyon_substrate::CapsuleContainerInfo {
            capsule_id: self.capsule_id.clone(),
            pid1_host: self.pid1_host,
            pid_ns_inode: self.pid_ns_inode,
            allow_guest_root: self.allow_guest_root,
            uid: self.uid,
            gid: self.gid,
            tools_stage_dir: PathBuf::new(),
            netns_path: None,
        }
    }

    fn exec_request_with_managed(
        &self,
        program: String,
        args: Vec<String>,
        cwd: Option<String>,
        env: BTreeMap<String, String>,
        governed: &BTreeMap<String, String>,
    ) -> io::Result<karyon_substrate::IsolatedExecRequest> {
        Ok(karyon_substrate::IsolatedExecRequest {
            program,
            args,
            cwd: cwd.or_else(|| Some(self.guest_cwd.clone())),
            env: self.merged_env_with_managed(env, governed)?,
            ..Default::default()
        })
    }
}

/// Linux `sockaddr_un.sun_path` has 108 bytes, including the terminating NUL.
pub const LINUX_UNIX_PATH_MAX_BYTES: usize = 107;
/// Bytes appended to a state directory for a generated Capsule's shim socket.
pub const SHIM_SOCK_SUFFIX_BYTES: usize =
    "/node-runtime/shims/cap_".len() + 32 + "/shim.sock".len();

/// Checks a filesystem socket address before starting a Linux shim.
pub fn validate_unix_socket_path(sock_path: &Path) -> Result<(), NodeError> {
    let bytes = sock_path.as_os_str().as_encoded_bytes().len();
    if bytes > LINUX_UNIX_PATH_MAX_BYTES {
        return Err(NodeError::Shim(format!(
            "shim socket path '{}' is {bytes} bytes and exceeds the Linux UNIX_PATH_MAX limit of {LINUX_UNIX_PATH_MAX_BYTES} bytes. Use a shorter --state-dir",
            sock_path.display()
        )));
    }
    Ok(())
}

/// Checks the socket path the Node will build for a generated Capsule ID.
pub fn validate_state_dir_for_shims(state_dir: &Path) -> Result<(), NodeError> {
    let sock_path = state_dir
        .join("node-runtime")
        .join("shims")
        .join(format!("cap_{}", uuid::Uuid::nil().simple()))
        .join("shim.sock");
    validate_unix_socket_path(&sock_path)
}

#[cfg(unix)]
struct MmapRegion {
    ptr: *mut u8,
    len: usize,
}

// SAFETY: `MmapRegion` owns an exclusive mapping guarded by `EventRingBuffer`'s `Mutex` and is
// unmapped once on `Drop`.
#[cfg(unix)]
unsafe impl Send for MmapRegion {}
#[cfg(unix)]
unsafe impl Sync for MmapRegion {}

#[cfg(unix)]
impl MmapRegion {
    fn open_or_create(path: &Path, total_len: usize) -> Result<Self, NodeError> {
        use std::os::fd::AsRawFd;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)?;
        let current_len = file.metadata()?.len() as usize;
        if current_len < total_len {
            file.set_len(total_len as u64)?;
        }
        // SAFETY: Valid file descriptor sized to at least `total_len` bytes, mapped `MAP_SHARED`.
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                total_len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                file.as_raw_fd(),
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            return Err(NodeError::Io(io::Error::last_os_error()));
        }
        Ok(Self {
            ptr: ptr.cast::<u8>(),
            len: total_len,
        })
    }

    fn as_slice(&self) -> &[u8] {
        // SAFETY: Valid `MAP_SHARED` mapping of `self.len` bytes for the lifetime of `&self`.
        unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
    }

    fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: Exclusive mutable borrow of `self` over valid `MAP_SHARED` mapping.
        unsafe { std::slice::from_raw_parts_mut(self.ptr, self.len) }
    }

    fn sync_async(&self) {
        // SAFETY: Valid mapped address range.
        unsafe {
            let _ = libc::msync(self.ptr.cast::<libc::c_void>(), self.len, libc::MS_ASYNC);
        }
    }
}

#[cfg(unix)]
impl Drop for MmapRegion {
    fn drop(&mut self) {
        // SAFETY: Valid mapped address range owned solely by this struct.
        unsafe {
            let _ = libc::msync(self.ptr.cast::<libc::c_void>(), self.len, libc::MS_SYNC);
            let _ = libc::munmap(self.ptr.cast::<libc::c_void>(), self.len);
        }
    }
}

/// Bounded, gap-aware event ring buffer hosted inside `CapsuleShim` (ADR-0005, Ticket 06).
///
/// Supports both pure in-memory mode (`EventRingBuffer::new`) and crash-persistent POSIX `mmap`
/// file-backed mode (`EventRingBuffer::open_mmap`, `<shim_dir>/events.ring`). When old events are
/// evicted, readers resuming from an evicted cursor receive an explicit
/// `KaryonEventPayload::EvictionGap` marker rather than silent data loss.
pub struct EventRingBuffer {
    capacity: usize,
    next_seq: u64,
    dropped_before_seq: u64,
    events: VecDeque<KaryonEvent>,
    #[cfg(unix)]
    mmap: Option<MmapRegion>,
}

impl EventRingBuffer {
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            capacity: cap,
            next_seq: 1,
            dropped_before_seq: 0,
            events: VecDeque::with_capacity(cap),
            #[cfg(unix)]
            mmap: None,
        }
    }

    /// Opens or creates a `MAP_SHARED` memory-mapped persistent ring buffer at `path` (`events.ring`).
    /// Rehydrates existing events, `next_seq`, and `dropped_before_seq` cleanly across restarts!
    #[cfg(unix)]
    pub fn open_mmap(path: &Path, capacity: usize) -> Result<Self, NodeError> {
        let cap = capacity.max(1);
        let total_len = RING_HEADER_BYTES + cap * RING_SLOT_BYTES;
        let mut region = MmapRegion::open_or_create(path, total_len)?;

        let mut ring = Self {
            capacity: cap,
            next_seq: 1,
            dropped_before_seq: 0,
            events: VecDeque::with_capacity(cap),
            mmap: None,
        };

        let existing_valid = {
            let buf = region.as_slice();
            buf.len() >= RING_HEADER_BYTES
                && buf[0..8] == RING_MAGIC
                && read_u64_le(buf, 8) as usize == cap
        };

        if existing_valid {
            let buf = region.as_slice();
            ring.next_seq = read_u64_le(buf, 16).max(1);
            ring.dropped_before_seq = read_u64_le(buf, 24);
            let mut loaded = Vec::with_capacity(cap);
            for idx in 0..cap {
                let off = RING_HEADER_BYTES + idx * RING_SLOT_BYTES;
                let plen = u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
                    as usize;
                if plen > 0 && plen <= RING_MAX_PAYLOAD_BYTES {
                    let slice = &buf[off + 4..off + 4 + plen];
                    if let Ok(ev) = serde_json::from_slice::<KaryonEvent>(slice) {
                        loaded.push(ev);
                    }
                }
            }
            loaded.sort_by_key(|e| e.seq);
            for ev in loaded {
                if ev.seq > ring.dropped_before_seq {
                    ring.events.push_back(ev);
                }
            }
        } else {
            let buf = region.as_mut_slice();
            buf[0..RING_HEADER_BYTES].fill(0);
            buf[0..8].copy_from_slice(&RING_MAGIC);
            write_u64_le(buf, 8, cap as u64);
            write_u64_le(buf, 16, 1);
            write_u64_le(buf, 24, 0);
            write_u64_le(buf, 32, 0);
            region.sync_async();
        }

        ring.mmap = Some(region);
        Ok(ring)
    }

    pub fn next_seq(&self) -> u64 {
        self.next_seq
    }

    pub fn dropped_before_seq(&self) -> u64 {
        self.dropped_before_seq
    }

    pub fn push(
        &mut self,
        namespace: &Namespace,
        capsule_id: &CapsuleId,
        epoch: Epoch,
        payload: KaryonEventPayload,
    ) -> u64 {
        let seq = self.next_seq;
        self.next_seq += 1;
        if self.events.len() >= self.capacity
            && let Some(evicted) = self.events.pop_front()
        {
            self.dropped_before_seq = evicted.seq;
        }
        let ev = KaryonEvent {
            seq,
            namespace: namespace.clone(),
            capsule_id: capsule_id.clone(),
            epoch,
            timestamp_ms: now_ms(),
            payload,
        };
        #[cfg(unix)]
        self.persist_event_to_mmap(&ev);
        self.events.push_back(ev);
        seq
    }

    #[cfg(unix)]
    fn persist_event_to_mmap(&mut self, ev: &KaryonEvent) {
        let Some(ref mut region) = self.mmap else {
            return;
        };
        let encoded = match serde_json::to_vec(ev) {
            Ok(bytes) if bytes.len() <= RING_MAX_PAYLOAD_BYTES => bytes,
            _ => {
                // Truncate oversized output text so bounded O(1) slot invariant always holds
                let mut fallback = ev.clone();
                if let KaryonEventPayload::Agent(KaryonAgentEvent::OutputText { ref mut text }) =
                    fallback.payload
                {
                    let keep = text.len().min(RING_MAX_PAYLOAD_BYTES.saturating_sub(256));
                    let mut end = keep;
                    while end > 0 && !text.is_char_boundary(end) {
                        end -= 1;
                    }
                    text.truncate(end);
                    text.push_str("...[truncated]");
                }
                match serde_json::to_vec(&fallback) {
                    Ok(b) if b.len() <= RING_MAX_PAYLOAD_BYTES => b,
                    _ => return,
                }
            }
        };

        let slot_idx = ((ev.seq.saturating_sub(1)) as usize) % self.capacity;
        let off = RING_HEADER_BYTES + slot_idx * RING_SLOT_BYTES;
        let buf = region.as_mut_slice();
        let len_u32 = encoded.len() as u32;
        buf[off..off + 4].copy_from_slice(&len_u32.to_le_bytes());
        buf[off + 4..off + 4 + encoded.len()].copy_from_slice(&encoded);
        write_u64_le(buf, 16, self.next_seq);
        write_u64_le(buf, 24, self.dropped_before_seq);
        let writes = read_u64_le(buf, 32).saturating_add(1);
        write_u64_le(buf, 32, writes);
        region.sync_async();
    }

    pub fn read_since(
        &self,
        after_seq: u64,
        namespace: &Namespace,
        capsule_id: &CapsuleId,
        epoch: Epoch,
    ) -> Vec<KaryonEvent> {
        let mut out = Vec::new();
        if after_seq < self.dropped_before_seq {
            out.push(KaryonEvent {
                seq: self.dropped_before_seq,
                namespace: namespace.clone(),
                capsule_id: capsule_id.clone(),
                epoch,
                timestamp_ms: now_ms(),
                payload: KaryonEventPayload::EvictionGap {
                    dropped_before_seq: self.dropped_before_seq,
                },
            });
        }
        for ev in &self.events {
            if ev.seq > after_seq {
                out.push(ev.clone());
            }
        }
        out
    }
}

#[cfg(unix)]
fn read_u64_le(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}

#[cfg(unix)]
fn write_u64_le(buf: &mut [u8], off: usize, val: u64) {
    buf[off..off + 8].copy_from_slice(&val.to_le_bytes());
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ShimStatusSnapshot {
    pub shim_instance_id: String,
    pub capsule_id: String,
    #[serde(default)]
    pub namespace: String,
    pub epoch: u64,
    pub pid: u32,
    #[serde(default)]
    pub oom_score_adj: Option<i32>,
    #[serde(default)]
    pub active_turn_running: bool,
    #[serde(default)]
    pub driver_name: Option<String>,
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub ring_next_seq: u64,
    #[cfg(target_os = "linux")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resident: Option<Box<ResidentContainer>>,
}

/// Bootstrap configuration persisted to `<shim_dir>/shim-config.json` when spawning a detached
/// `setsid` `karyon internal-shim` OS process.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShimBootstrapConfig {
    pub shim_instance_id: String,
    pub capsule_id: CapsuleId,
    pub namespace: Namespace,
    pub epoch: Epoch,
    pub workspace_dir: PathBuf,
    pub home_dir: PathBuf,
    pub shim_dir: PathBuf,
    pub driver_name: String,
    pub drivers_root: PathBuf,
    pub custom_manifest_dir: Option<PathBuf>,
    pub ring_capacity: usize,
    #[serde(default)]
    pub worker_bin: Option<PathBuf>,
}

/// Node-managed Linux shims may start before storage activation creates the
/// resident container. Remember that their eventual commands must enter it.
#[cfg(unix)]
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PersistedShimConfig<T> {
    #[serde(flatten)]
    config: T,
    #[serde(default)]
    require_container: bool,
    #[cfg(target_os = "linux")]
    #[serde(default)]
    lease: Option<resident::LeaseWatch>,
}

/// Framed MessagePack RPC requests sent by `karyon-node` over `<shim_dir>/shim.sock`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "camelCase")]
pub enum ShimRpcRequest {
    Status,
    #[cfg(target_os = "linux")]
    HoldContainer {
        instance_id: String,
        resident: Box<ResidentContainer>,
    },
    SetContainer {
        container: Option<ContainerExecTarget>,
    },
    StartTurn {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        request_id: Option<String>,
        prompt: String,
        model: Option<String>,
        write_file: Option<(String, Vec<u8>)>,
        extra_env: BTreeMap<String, String>,
        wait_for_completion: bool,
        /// Kept on the wire for older peers. Detached turns always launch a driver.
        use_subprocess: bool,
        #[serde(default)]
        agent_args: Vec<String>,
        #[serde(default)]
        override_args: Option<Vec<String>>,
        #[serde(default)]
        timeout_ms: Option<u64>,
        #[serde(default)]
        container: Option<ContainerExecTarget>,
    },
    WaitActiveTurn {
        timeout_ms: u64,
    },
    // A separate operation makes older shims reject lookup instead of ignoring the identity.
    RecoverTurn {
        request_id: String,
        capsule_id: CapsuleId,
        epoch: Epoch,
        instance_id: String,
        timeout_ms: u64,
    },
    CancelTurn,
    QuiesceForFork {
        timeout_ms: u64,
    },
    AbortAndRecoverParent,
    ResumeBranch {
        saved_checkpoint: Box<DriverCheckpoint>,
        branch_capsule_id: CapsuleId,
        branch_workspace_dir: PathBuf,
        branch_home_dir: PathBuf,
        #[serde(default)]
        container: Option<ContainerExecTarget>,
        #[serde(default)]
        fork_key: Option<karyon_schema::ForkKey>,
    },
    Exec {
        program: String,
        args: Vec<String>,
        cwd: Option<PathBuf>,
        env: BTreeMap<String, String>,
        #[serde(default)]
        container: Option<ContainerExecTarget>,
    },
    OpenPty {
        program: String,
        args: Vec<String>,
        cols: u16,
        rows: u16,
        #[serde(default)]
        env: BTreeMap<String, String>,
        #[serde(default)]
        container: Option<ContainerExecTarget>,
    },
    ClosePty,
    PtyWrite {
        data: Vec<u8>,
    },
    PtyResize {
        cols: u16,
        rows: u16,
    },
    PtyRead {
        max_bytes: usize,
        timeout_ms: u64,
    },
    ReadEvents {
        after_seq: u64,
    },
    Shutdown,
}

/// Framed MessagePack RPC responses returned by `karyon internal-shim` over `shim.sock`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "res", content = "data", rename_all = "camelCase")]
pub enum ShimRpcResponse {
    Status(ShimStatusSnapshot),
    TurnAccepted {
        turn_seq: u64,
    },
    TurnCompleted(TurnOutput),
    TurnSubprocessCompleted(SubprocessTurnResult),
    /// The shim cannot associate a result with the original request ID.
    TurnOutcomeUnknown,
    Cancelled {
        was_running: bool,
    },
    Checkpoint(Box<DriverCheckpoint>),
    Resumed(Box<DriverSession>),
    ExecOutput {
        exit_code: i32,
        stdout: String,
        stderr: String,
    },
    PtyOpened {
        cols: u16,
        rows: u16,
        child_pid: u32,
    },
    PtyData {
        data: Vec<u8>,
        eof: bool,
    },
    Events(Vec<KaryonEvent>),
    Ok,
    Error {
        message: String,
    },
}

#[cfg(unix)]
async fn write_msgpack_frame<W: AsyncWrite + Unpin, T: Serialize>(
    w: &mut W,
    msg: &T,
) -> Result<(), NodeError> {
    let bytes = rmp_serde::to_vec_named(msg)
        .map_err(|e| NodeError::Shim(format!("encode shim msgpack frame: {e}")))?;
    if bytes.len() > MAX_SHIM_RPC_BYTES {
        return Err(NodeError::Shim(format!(
            "shim frame {} bytes exceeds max {}",
            bytes.len(),
            MAX_SHIM_RPC_BYTES
        )));
    }
    let len = bytes.len() as u32;
    w.write_all(&len.to_be_bytes()).await?;
    w.write_all(&bytes).await?;
    w.flush().await?;
    Ok(())
}

#[cfg(unix)]
async fn read_msgpack_frame<R: AsyncRead + Unpin, T: for<'de> Deserialize<'de>>(
    r: &mut R,
) -> Result<Option<T>, NodeError> {
    let mut len_buf = [0u8; 4];
    match r.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(NodeError::Io(e)),
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_SHIM_RPC_BYTES {
        return Err(NodeError::Shim(format!(
            "incoming shim frame {len} bytes exceeds max {MAX_SHIM_RPC_BYTES}"
        )));
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf).await?;
    let val = rmp_serde::from_slice::<T>(&buf)
        .map_err(|e| NodeError::Shim(format!("decode shim msgpack frame: {e}")))?;
    Ok(Some(val))
}

/// Client proxy talking framed MessagePack RPC over `<shim_dir>/shim.sock` to a detached `setsid`
/// `karyon internal-shim` OS process. Survives `karyon-node` `SIGKILL` and hot upgrades!
#[derive(Clone, Debug)]
pub struct DetachedShimClient {
    sock_path: PathBuf,
    status: ShimStatusSnapshot,
}

impl DetachedShimClient {
    /// Spawns a brand-new detached `setsid` `karyon internal-shim` OS process (`oom_score_adj = -999`,
    /// closed parent FDs, mmap `events.ring`) and waits until `shim.sock` serves `Status`.
    #[cfg(unix)]
    pub async fn spawn_detached(
        shim_binary: &Path,
        cfg: ShimBootstrapConfig,
    ) -> Result<Self, NodeError> {
        Self::spawn_detached_in(shim_binary, cfg, None).await
    }

    #[cfg(unix)]
    pub(crate) async fn spawn_detached_in(
        shim_binary: &Path,
        cfg: ShimBootstrapConfig,
        cgroup: Option<&Path>,
    ) -> Result<Self, NodeError> {
        Self::spawn_for_capsule(
            shim_binary, cfg, cgroup, false,
            #[cfg(target_os = "linux")]
            None,
        ).await
    }

    #[cfg(unix)]
    pub(crate) async fn spawn_for_capsule(
        shim_binary: &Path,
        cfg: ShimBootstrapConfig,
        cgroup: Option<&Path>,
        require_container: bool,
        #[cfg(target_os = "linux")] journal: Option<&Path>,
    ) -> Result<Self, NodeError> {
        use std::os::fd::AsRawFd;
        use std::os::unix::process::CommandExt;
        use std::process::{Command, Stdio};

        let sock_path = cfg.shim_dir.join("shim.sock");
        #[cfg(target_os = "linux")]
        validate_unix_socket_path(&sock_path)?;
        fs::create_dir_all(&cfg.shim_dir)?;
        let cfg_path = cfg.shim_dir.join("shim-config.json");
        if sock_path.exists() {
            let _ = fs::remove_file(&sock_path);
        }
        fs::write(
            &cfg_path,
            serde_json::to_vec_pretty(&PersistedShimConfig {
                config: &cfg,
                require_container,
                #[cfg(target_os = "linux")]
                lease: journal.zip(cgroup).map(|(journal, cgroup)| resident::LeaseWatch {
                    journal: journal.to_owned(),
                    cgroup: cgroup.to_owned(),
                }),
            })
            .map_err(|e| NodeError::Shim(format!("serialize ShimBootstrapConfig: {e}")))?,
        )?;

        let mut cmd = Command::new(shim_binary);
        cmd.arg("internal-shim")
            .arg("--capsule")
            .arg(&cfg.capsule_id.0)
            .arg("--epoch")
            .arg(cfg.epoch.0.to_string())
            .arg("--sock")
            .arg(&sock_path)
            .arg("--config")
            .arg(&cfg_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());

        // SAFETY: `setsid()` is async-signal-safe and places the shim into its own OS session &
        // process group so `SIGKILL`ing `karyon-node` NEVER kills the shim or Capsule children.
        let enrollment = cgroup
            .map(|p| {
                fs::OpenOptions::new()
                    .write(true)
                    .open(p.join("cgroup.procs"))
            })
            .transpose()?;
        unsafe {
            cmd.pre_exec(move || {
                if libc::setsid() < 0 {
                    return Err(io::Error::last_os_error());
                }
                if let Some(file) = &enrollment
                    && libc::write(file.as_raw_fd(), b"0".as_ptr().cast(), 1) != 1
                {
                    return Err(io::Error::last_os_error());
                }
                #[cfg(target_os = "linux")]
                if libc::syscall(
                    libc::SYS_close_range,
                    3u32,
                    u32::MAX,
                    libc::CLOSE_RANGE_CLOEXEC,
                ) < 0
                {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }

        let mut child = tokio::process::Command::from(cmd).spawn().map_err(|e| {
            NodeError::Shim(format!(
                "failed spawning detached internal-shim '{}': {e}",
                shim_binary.display()
            ))
        })?;
        // The Node reaps normal exits while detached shims survive a Node process restart.
        tokio::spawn(async move {
            let _ = child.wait().await;
        });

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let mut poll_ms = 1;
        loop {
            if sock_path.exists()
                && let Ok(client) = Self::attach_existing(
                    sock_path.clone(),
                    &cfg.capsule_id,
                    Some(cfg.epoch),
                    Some(&cfg.shim_instance_id),
                )
                .await
            {
                return Ok(client);
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(NodeError::Shim(format!(
                    "timed out waiting for detached internal-shim socket '{}'",
                    sock_path.display()
                )));
            }
            tokio::time::sleep(Duration::from_millis(poll_ms)).await;
            poll_ms = (poll_ms + 1).min(5);
        }
    }

    /// Re-attaches to an already running detached `karyon internal-shim` via `shim.sock`,
    /// verifying `(capsule_id, epoch, shim_instance_id)` without interrupting active turns/PTYs!
    #[cfg(unix)]
    pub async fn attach_existing(
        sock_path: PathBuf,
        expected_capsule_id: &CapsuleId,
        expected_epoch: Option<Epoch>,
        expected_instance_id: Option<&str>,
    ) -> Result<Self, NodeError> {
        let resp = send_shim_rpc(&sock_path, &ShimRpcRequest::Status).await?;
        let ShimRpcResponse::Status(snap) = resp else {
            return Err(NodeError::Shim(format!(
                "unexpected response to Status RPC: {resp:?}"
            )));
        };
        if snap.pid == std::process::id() {
            return Err(NodeError::Shim(format!(
                "refusing to attach to in-process shim socket '{}' owned by current PID {}",
                sock_path.display(),
                snap.pid
            )));
        }
        if snap.capsule_id != expected_capsule_id.0 {
            return Err(NodeError::Shim(format!(
                "shim capsule_id mismatch: expected '{}', got '{}'",
                expected_capsule_id.0, snap.capsule_id
            )));
        }
        if let Some(ep) = expected_epoch
            && snap.epoch != ep.0
        {
            return Err(NodeError::Shim(format!(
                "shim epoch mismatch for '{}': expected {}, got {}",
                expected_capsule_id.0, ep.0, snap.epoch
            )));
        }
        if let Some(inst) = expected_instance_id
            && snap.shim_instance_id != inst
        {
            return Err(NodeError::Shim(format!(
                "shim_instance_id mismatch: expected '{inst}', got '{}'",
                snap.shim_instance_id
            )));
        }
        Ok(Self {
            sock_path,
            status: snap,
        })
    }

    /// Scans `<shims_root>/*/shim.sock` to discover live surviving detached shims on Node startup.
    #[cfg(unix)]
    pub async fn discover_live_shims(shims_root: &Path) -> Vec<(PathBuf, ShimStatusSnapshot)> {
        let mut found = Vec::new();
        let Ok(entries) = fs::read_dir(shims_root) else {
            return found;
        };
        for entry in entries.flatten() {
            let sock = entry.path().join("shim.sock");
            if sock.exists()
                && let Ok(ShimRpcResponse::Status(snap)) =
                    send_shim_rpc(&sock, &ShimRpcRequest::Status).await
            {
                found.push((sock, snap));
            }
        }
        found
    }

    pub fn sock_path(&self) -> &Path {
        &self.sock_path
    }

    pub fn initial_status(&self) -> &ShimStatusSnapshot {
        &self.status
    }

    #[cfg(unix)]
    pub async fn rpc(&self, req: &ShimRpcRequest) -> Result<ShimRpcResponse, NodeError> {
        send_shim_rpc(&self.sock_path, req).await
    }

    #[cfg(unix)]
    pub async fn status(&self) -> Result<ShimStatusSnapshot, NodeError> {
        match self.rpc(&ShimRpcRequest::Status).await? {
            ShimRpcResponse::Status(s) => Ok(s),
            ShimRpcResponse::Error { message } => Err(NodeError::Shim(message)),
            other => Err(NodeError::Shim(format!(
                "unexpected Status reply: {other:?}"
            ))),
        }
    }

    #[cfg(unix)]
    pub async fn start_subprocess_turn_async(
        &self,
        prompt: impl Into<String>,
        model: Option<String>,
        extra_env: BTreeMap<String, String>,
    ) -> Result<u64, NodeError> {
        match self
            .rpc(&ShimRpcRequest::StartTurn {
                request_id: None,
                prompt: prompt.into(),
                model,
                write_file: None,
                extra_env,
                wait_for_completion: false,
                use_subprocess: true,
                agent_args: Vec::new(),
                override_args: None,
                timeout_ms: None,
                container: None,
            })
            .await?
        {
            ShimRpcResponse::TurnAccepted { turn_seq } => Ok(turn_seq),
            ShimRpcResponse::Error { message } => Err(NodeError::Shim(message)),
            other => Err(NodeError::Shim(format!(
                "unexpected StartTurn async reply: {other:?}"
            ))),
        }
    }

    #[cfg(unix)]
    pub async fn run_subprocess_turn_sync(
        &self,
        prompt: impl Into<String>,
        model: Option<String>,
        extra_env: BTreeMap<String, String>,
    ) -> Result<SubprocessTurnResult, NodeError> {
        self.run_turn_with_options(prompt, model, Vec::new(), None, None, extra_env, None, None)
            .await
    }

    #[cfg(unix)]
    pub async fn run_turn_with_options(
        &self,
        prompt: impl Into<String>,
        model: Option<String>,
        agent_args: Vec<String>,
        override_args: Option<Vec<String>>,
        write_file: Option<(String, Vec<u8>)>,
        extra_env: BTreeMap<String, String>,
        timeout: Option<Duration>,
        container: Option<ContainerExecTarget>,
    ) -> Result<SubprocessTurnResult, NodeError> {
        self.run_turn_for_request(
            None,
            prompt,
            model,
            agent_args,
            override_args,
            write_file,
            extra_env,
            timeout,
            container,
        )
        .await
    }

    #[cfg(unix)]
    async fn run_turn_for_request(
        &self,
        request_id: Option<&str>,
        prompt: impl Into<String>,
        model: Option<String>,
        agent_args: Vec<String>,
        override_args: Option<Vec<String>>,
        write_file: Option<(String, Vec<u8>)>,
        extra_env: BTreeMap<String, String>,
        timeout: Option<Duration>,
        container: Option<ContainerExecTarget>,
    ) -> Result<SubprocessTurnResult, NodeError> {
        match self
            .rpc(&ShimRpcRequest::StartTurn {
                request_id: request_id.map(str::to_owned),
                prompt: prompt.into(),
                model,
                write_file,
                extra_env,
                wait_for_completion: true,
                use_subprocess: true,
                agent_args,
                override_args,
                timeout_ms: timeout.map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX)),
                container,
            })
            .await?
        {
            ShimRpcResponse::TurnSubprocessCompleted(res) => Ok(res),
            ShimRpcResponse::Error { message } => Err(NodeError::Shim(message)),
            other => Err(NodeError::Shim(format!(
                "unexpected StartTurn sync reply: {other:?}"
            ))),
        }
    }

    #[cfg(unix)]
    pub async fn wait_active_turn(
        &self,
        timeout: Duration,
    ) -> Result<SubprocessTurnResult, NodeError> {
        match self
            .rpc(&ShimRpcRequest::WaitActiveTurn {
                timeout_ms: timeout.as_millis() as u64,
            })
            .await?
        {
            ShimRpcResponse::TurnSubprocessCompleted(res) => Ok(res),
            ShimRpcResponse::Error { message } => Err(NodeError::Shim(message)),
            other => Err(NodeError::Shim(format!(
                "unexpected WaitActiveTurn reply: {other:?}"
            ))),
        }
    }

    #[cfg(unix)]
    pub async fn cancel_turn(&self) -> Result<bool, NodeError> {
        match self.rpc(&ShimRpcRequest::CancelTurn).await? {
            ShimRpcResponse::Cancelled { was_running } => Ok(was_running),
            ShimRpcResponse::Error { message } => Err(NodeError::Shim(message)),
            other => Err(NodeError::Shim(format!(
                "unexpected CancelTurn reply: {other:?}"
            ))),
        }
    }

    #[cfg(unix)]
    pub async fn quiesce_for_fork(&self, timeout: Duration) -> Result<DriverCheckpoint, NodeError> {
        match self
            .rpc(&ShimRpcRequest::QuiesceForFork {
                timeout_ms: timeout.as_millis() as u64,
            })
            .await?
        {
            ShimRpcResponse::Checkpoint(ckpt) => Ok(*ckpt),
            ShimRpcResponse::Error { message } => Err(NodeError::Shim(message)),
            other => Err(NodeError::Shim(format!(
                "unexpected QuiesceForFork reply: {other:?}"
            ))),
        }
    }

    #[cfg(unix)]
    pub async fn resume_branch(
        &self,
        saved_checkpoint: DriverCheckpoint,
        branch: &BranchContext,
    ) -> Result<DriverSession, NodeError> {
        self.resume_branch_with_target(saved_checkpoint, branch, None, None)
            .await
    }

    #[cfg(unix)]
    async fn resume_branch_with_target(
        &self,
        saved_checkpoint: DriverCheckpoint,
        branch: &BranchContext,
        container: Option<ContainerExecTarget>,
        fork_key: Option<karyon_schema::ForkKey>,
    ) -> Result<DriverSession, NodeError> {
        match self
            .rpc(&ShimRpcRequest::ResumeBranch {
                saved_checkpoint: Box::new(saved_checkpoint),
                branch_capsule_id: branch.capsule_id.clone(),
                branch_workspace_dir: branch.workspace_dir.clone(),
                branch_home_dir: branch.home_dir.clone(),
                container,
                fork_key,
            })
            .await?
        {
            ShimRpcResponse::Resumed(sess) => Ok(*sess),
            ShimRpcResponse::Error { message } => Err(NodeError::Shim(message)),
            other => Err(NodeError::Shim(format!(
                "unexpected ResumeBranch reply: {other:?}"
            ))),
        }
    }

    #[cfg(unix)]
    pub async fn read_events(&self, after_seq: u64) -> Result<Vec<KaryonEvent>, NodeError> {
        match self.rpc(&ShimRpcRequest::ReadEvents { after_seq }).await? {
            ShimRpcResponse::Events(evs) => Ok(evs),
            ShimRpcResponse::Error { message } => Err(NodeError::Shim(message)),
            other => Err(NodeError::Shim(format!(
                "unexpected ReadEvents reply: {other:?}"
            ))),
        }
    }

    #[cfg(unix)]
    pub async fn open_pty(
        &self,
        program: impl Into<String>,
        args: Vec<String>,
        cols: u16,
        rows: u16,
    ) -> Result<u32, NodeError> {
        self.open_pty_with_target(program, args, cols, rows, BTreeMap::new(), None)
            .await
    }

    #[cfg(unix)]
    pub async fn open_pty_with_target(
        &self,
        program: impl Into<String>,
        args: Vec<String>,
        cols: u16,
        rows: u16,
        env: BTreeMap<String, String>,
        container: Option<ContainerExecTarget>,
    ) -> Result<u32, NodeError> {
        match self
            .rpc(&ShimRpcRequest::OpenPty {
                program: program.into(),
                args,
                cols,
                rows,
                env,
                container,
            })
            .await?
        {
            ShimRpcResponse::PtyOpened { child_pid, .. } => Ok(child_pid),
            ShimRpcResponse::Error { message } => Err(NodeError::Shim(message)),
            other => Err(NodeError::Shim(format!(
                "unexpected OpenPty reply: {other:?}"
            ))),
        }
    }

    #[cfg(unix)]
    async fn expect_ok(&self, request: ShimRpcRequest) -> Result<(), NodeError> {
        match self.rpc(&request).await? {
            ShimRpcResponse::Ok => Ok(()),
            ShimRpcResponse::Error { message } => Err(NodeError::Shim(message)),
            other => Err(NodeError::Shim(format!("unexpected shim reply: {other:?}"))),
        }
    }

    #[cfg(unix)]
    pub async fn close_pty(&self) -> Result<(), NodeError> {
        self.expect_ok(ShimRpcRequest::ClosePty).await
    }

    #[cfg(unix)]
    pub async fn set_container(
        &self,
        container: Option<ContainerExecTarget>,
    ) -> Result<(), NodeError> {
        self.expect_ok(ShimRpcRequest::SetContainer { container })
            .await
    }

    #[cfg(unix)]
    pub async fn pty_write(&self, data: Vec<u8>) -> Result<(), NodeError> {
        match self.rpc(&ShimRpcRequest::PtyWrite { data }).await? {
            ShimRpcResponse::Ok => Ok(()),
            ShimRpcResponse::Error { message } => Err(NodeError::Shim(message)),
            other => Err(NodeError::Shim(format!(
                "unexpected PtyWrite reply: {other:?}"
            ))),
        }
    }

    #[cfg(unix)]
    pub async fn pty_resize(&self, cols: u16, rows: u16) -> Result<(), NodeError> {
        match self.rpc(&ShimRpcRequest::PtyResize { cols, rows }).await? {
            ShimRpcResponse::Ok => Ok(()),
            ShimRpcResponse::Error { message } => Err(NodeError::Shim(message)),
            other => Err(NodeError::Shim(format!(
                "unexpected PtyResize reply: {other:?}"
            ))),
        }
    }

    #[cfg(unix)]
    pub async fn pty_read(
        &self,
        max_bytes: usize,
        timeout_ms: u64,
    ) -> Result<(Vec<u8>, bool), NodeError> {
        match self
            .rpc(&ShimRpcRequest::PtyRead {
                max_bytes,
                timeout_ms,
            })
            .await?
        {
            ShimRpcResponse::PtyData { data, eof } => Ok((data, eof)),
            ShimRpcResponse::Error { message } => Err(NodeError::Shim(message)),
            other => Err(NodeError::Shim(format!(
                "unexpected PtyRead reply: {other:?}"
            ))),
        }
    }

    #[cfg(unix)]
    pub async fn shutdown(&self) -> Result<(), NodeError> {
        let _ = self.rpc(&ShimRpcRequest::Shutdown).await;
        Ok(())
    }
}

#[cfg(unix)]
async fn send_shim_rpc(
    sock_path: &Path,
    req: &ShimRpcRequest,
) -> Result<ShimRpcResponse, NodeError> {
    let mut stream = tokio::net::UnixStream::connect(sock_path).await?;
    write_msgpack_frame(&mut stream, req).await?;
    let reply: ShimRpcResponse = read_msgpack_frame(&mut stream)
        .await?
        .ok_or_else(|| NodeError::Shim("shim closed connection before replying".into()))?;
    Ok(reply)
}

/// Per-Capsule supervisor hosting either a local in-process driver/ring (fast unit/dev tests)
/// or an attached detached `setsid` `karyon internal-shim` OS process (`DetachedShimClient`).
pub struct CapsuleShim {
    shim_instance_id: String,
    capsule_id: CapsuleId,
    namespace: Namespace,
    epoch: Epoch,
    #[cfg(unix)]
    workspace_dir: PathBuf,
    sock_path: PathBuf,
    driver: Arc<PinnedSessionDriver>,
    ring: Arc<Mutex<EventRingBuffer>>,
    pty_stream: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
    #[cfg(target_os = "linux")]
    home_dir: PathBuf,
    #[cfg(target_os = "linux")]
    local_driver: Mutex<Option<Arc<DeclarativeDriver>>>,
    #[cfg(target_os = "linux")]
    local_drivers_root: std::sync::OnceLock<PathBuf>,
    #[cfg(target_os = "linux")]
    local_turn: Arc<tokio::sync::Mutex<ActiveTurnState>>,
    #[cfg(unix)]
    container_target: Mutex<Option<ContainerExecTarget>>,
    #[cfg(unix)]
    detached: Option<DetachedShimClient>,
    #[cfg(unix)]
    local_pty: Arc<Mutex<Option<ActivePty>>>,
    #[cfg(unix)]
    listener_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl CapsuleShim {
    #[cfg(unix)]
    fn shim_dir(&self) -> io::Result<&Path> {
        self.sock_path
            .parent()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing shim directory"))
    }

    pub fn start(
        capsule_id: CapsuleId,
        namespace: Namespace,
        epoch: Epoch,
        workspace_dir: PathBuf,
        home_dir: PathBuf,
        shim_dir: &Path,
        worker_bin: Option<PathBuf>,
    ) -> Result<Arc<Self>, NodeError> {
        Self::start_with_ring_capacity(
            capsule_id,
            namespace,
            epoch,
            workspace_dir,
            home_dir,
            shim_dir,
            worker_bin,
            DEFAULT_RING_CAPACITY,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn start_with_ring_capacity(
        capsule_id: CapsuleId,
        namespace: Namespace,
        epoch: Epoch,
        workspace_dir: PathBuf,
        home_dir: PathBuf,
        shim_dir: &Path,
        worker_bin: Option<PathBuf>,
        ring_capacity: usize,
    ) -> Result<Arc<Self>, NodeError> {
        let sock_path = shim_dir.join("shim.sock");
        #[cfg(target_os = "linux")]
        validate_unix_socket_path(&sock_path)?;
        fs::create_dir_all(shim_dir)?;
        let shim_instance_id = format!("shim_{}", uuid::Uuid::new_v4().simple());

        let driver = Arc::new(PinnedSessionDriver::new(
            DriverBootstrapCtx {
                capsule_id: capsule_id.clone(),
                epoch,
                workspace_dir: workspace_dir.clone(),
                home_dir: home_dir.clone(),
            },
            worker_bin,
        )?);

        let ring = EventRingBuffer::new(ring_capacity);

        let shim = Arc::new(Self {
            shim_instance_id: shim_instance_id.clone(),
            capsule_id: capsule_id.clone(),
            namespace: namespace.clone(),
            epoch,
            #[cfg(unix)]
            workspace_dir,
            sock_path: sock_path.clone(),
            driver,
            ring: Arc::new(Mutex::new(ring)),
            pty_stream: Mutex::new(None),
            #[cfg(target_os = "linux")]
            home_dir,
            #[cfg(target_os = "linux")]
            local_driver: Mutex::new(None),
            #[cfg(target_os = "linux")]
            local_drivers_root: Default::default(),
            #[cfg(target_os = "linux")]
            local_turn: Default::default(),
            #[cfg(unix)]
            container_target: Mutex::new(None),
            #[cfg(unix)]
            detached: None,
            #[cfg(unix)]
            local_pty: Default::default(),
            #[cfg(unix)]
            listener_task: Mutex::new(None),
        });

        #[cfg(unix)]
        {
            if sock_path.exists() {
                let _ = fs::remove_file(&sock_path);
            }
            let listener = tokio::net::UnixListener::bind(&sock_path)?;
            let status = ShimStatusSnapshot {
                shim_instance_id,
                capsule_id: capsule_id.0,
                namespace: namespace.0,
                epoch: epoch.0,
                pid: std::process::id(),
                oom_score_adj: read_self_oom_score_adj(),
                active_turn_running: false,
                driver_name: Some("karyon-pinned-session".to_owned()),
                session_id: None,
                ring_next_seq: 1,
                #[cfg(target_os = "linux")]
                resident: None,
            };
            let handle = tokio::spawn(async move {
                loop {
                    let Ok((mut stream, _)) = listener.accept().await else {
                        break;
                    };
                    let snap = status.clone();
                    tokio::spawn(async move {
                        if let Ok(Some(req)) =
                            read_msgpack_frame::<_, ShimRpcRequest>(&mut stream).await
                        {
                            let resp = match req {
                                ShimRpcRequest::Status => ShimRpcResponse::Status(snap),
                                _ => ShimRpcResponse::Ok,
                            };
                            let _ = write_msgpack_frame(&mut stream, &resp).await;
                        }
                    });
                }
            });
            *shim.listener_task.lock().unwrap_or_else(|e| e.into_inner()) = Some(handle);
        }

        Ok(shim)
    }

    /// Wraps a live detached `setsid` `karyon internal-shim` OS process (`DetachedShimClient`),
    /// used during `KaryonNode` hot-upgrade re-attach!
    #[cfg(unix)]
    pub fn from_detached(
        client: DetachedShimClient,
        namespace: Namespace,
        workspace_dir: PathBuf,
        home_dir: PathBuf,
        worker_bin: Option<PathBuf>,
    ) -> Result<Arc<Self>, NodeError> {
        let snap = client.initial_status().clone();
        let capsule_id = CapsuleId::new(snap.capsule_id.clone());
        let epoch = Epoch(snap.epoch);
        let driver = Arc::new(PinnedSessionDriver::new(
            DriverBootstrapCtx {
                capsule_id: capsule_id.clone(),
                epoch,
                workspace_dir: workspace_dir.clone(),
                home_dir: home_dir.clone(),
            },
            worker_bin,
        )?);
        // Detached `internal-shim` is the sole writer to `<shim_dir>/events.ring`; do NOT open
        // or re-initialize the mmap file here so capacity and live writes remain untouched.
        let ring = EventRingBuffer::new(1);
        Ok(Arc::new(Self {
            shim_instance_id: snap.shim_instance_id,
            capsule_id,
            namespace,
            epoch,
            workspace_dir,
            sock_path: client.sock_path().to_path_buf(),
            driver,
            ring: Arc::new(Mutex::new(ring)),
            pty_stream: Mutex::new(None),
            #[cfg(target_os = "linux")]
            home_dir,
            #[cfg(target_os = "linux")]
            local_driver: Mutex::new(None),
            #[cfg(target_os = "linux")]
            local_drivers_root: Default::default(),
            #[cfg(target_os = "linux")]
            local_turn: Default::default(),
            container_target: Mutex::new(None),
            detached: Some(client),
            local_pty: Default::default(),
            listener_task: Mutex::new(None),
        }))
    }

    #[cfg(unix)]
    pub fn detached_client(&self) -> Option<&DetachedShimClient> {
        self.detached.as_ref()
    }

    pub fn is_detached(&self) -> bool {
        #[cfg(unix)]
        {
            self.detached.is_some()
        }
        #[cfg(not(unix))]
        {
            false
        }
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn set_local_drivers_root(&self, root: PathBuf) {
        let _ = self.local_drivers_root.set(root);
    }

    #[cfg(target_os = "linux")]
    fn local_driver(
        &self,
        name: &str,
        root: &Path,
        manifest_dir: Option<&Path>,
        ctx: DriverBootstrapCtx,
    ) -> Result<Arc<DeclarativeDriver>, NodeError> {
        let mut current = self.local_driver.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(driver) = current.as_ref() {
            return Ok(driver.clone());
        }
        let manager =
            DriverManager::new_with_system_dir(root.to_owned(), manifest_dir.map(Path::to_owned))?;
        let name = if name == self.driver.name() {
            "exec"
        } else {
            name
        };
        let driver = Arc::new(manager.instantiate_declarative(name, ctx)?);
        self.set_local_drivers_root(root.to_owned());
        *current = Some(driver.clone());
        Ok(driver)
    }

    pub async fn set_container_target(
        &self,
        container: Option<ContainerExecTarget>,
    ) -> Result<(), NodeError> {
        #[cfg(unix)]
        {
            if let Some(client) = &self.detached {
                return client.set_container(container).await;
            }
            *self
                .container_target
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = container;
        }
        #[cfg(not(unix))]
        if container.is_some() {
            return Err(NodeError::Shim(
                "Capsule container entry requires Linux".into(),
            ));
        }
        Ok(())
    }

    pub async fn cancel_turn(&self) -> Result<bool, NodeError> {
        #[cfg(unix)]
        if let Some(client) = &self.detached {
            return client.cancel_turn().await;
        }
        #[cfg(target_os = "linux")]
        if let Some(cancel) = self.local_turn.lock().await.cancel_tx.take() {
            return Ok(cancel.send(()).is_ok());
        }
        Ok(false)
    }

    pub fn capsule_id(&self) -> &CapsuleId {
        &self.capsule_id
    }

    pub(crate) fn replace_pty_stream(&self) -> tokio::sync::oneshot::Receiver<()> {
        let (sender, receiver) = tokio::sync::oneshot::channel();
        let previous = self
            .pty_stream
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .replace(sender);
        if let Some(previous) = previous {
            let _ = previous.send(());
        }
        receiver
    }

    pub fn epoch(&self) -> Epoch {
        self.epoch
    }

    pub fn shim_instance_id(&self) -> &str {
        &self.shim_instance_id
    }

    pub fn sock_path(&self) -> &Path {
        &self.sock_path
    }

    pub async fn set_quiesce_fault_mode(&self, mode: QuiesceFaultMode) {
        #[cfg(target_os = "linux")]
        let local = self
            .local_driver
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        #[cfg(target_os = "linux")]
        if let Some(driver) = local {
            driver.set_fault_mode(mode).await;
            return;
        }
        self.driver.set_fault_mode(mode).await;
    }

    pub async fn run_turn(
        &self,
        prompt: &str,
        write_file: Option<(&str, &[u8])>,
    ) -> Result<TurnOutput, NodeError> {
        self.run_turn_with_options(
            prompt,
            "exec",
            None,
            &[],
            None,
            write_file,
            BTreeMap::new(),
            None,
            None,
            Path::new("/var/lib/karyon/drivers"),
            None,
        )
        .await
    }

    pub async fn run_turn_with_options(
        &self,
        prompt: &str,
        driver_name: &str,
        model: Option<&str>,
        agent_args: &[String],
        override_args: Option<&[String]>,
        write_file: Option<(&str, &[u8])>,
        extra_env: BTreeMap<String, String>,
        timeout: Option<Duration>,
        container: Option<ContainerExecTarget>,
        drivers_root: &Path,
        custom_manifest_dir: Option<&Path>,
    ) -> Result<TurnOutput, NodeError> {
        self.run_turn_for_request(
            None,
            prompt,
            driver_name,
            model,
            agent_args,
            override_args,
            write_file,
            extra_env,
            timeout,
            container,
            drivers_root,
            custom_manifest_dir,
        )
        .await
    }

    pub(crate) async fn recover_turn(&self, request_id: &str) -> Result<TurnOutput, NodeError> {
        #[cfg(unix)]
        if let Some(client) = &self.detached {
            let request = ShimRpcRequest::RecoverTurn {
                request_id: request_id.to_owned(),
                capsule_id: self.capsule_id.clone(),
                epoch: self.epoch,
                instance_id: self.shim_instance_id.clone(),
                timeout_ms: 30_000,
            };
            let response = tokio::time::timeout(Duration::from_secs(30), client.rpc(&request))
                .await
                .map_err(|_| NodeError::Shim("timed out recovering detached turn".into()))??;
            return match response {
                ShimRpcResponse::TurnSubprocessCompleted(res) => checked_output(res),
                ShimRpcResponse::TurnOutcomeUnknown => Err(NodeError::TurnOutcomeUnknown),
                ShimRpcResponse::Error { message } => Err(NodeError::Shim(message)),
                _ => Err(NodeError::Shim("unexpected RecoverTurn reply".into())),
            };
        }
        #[cfg(not(unix))]
        let _ = request_id;
        Err(NodeError::Shim("detached turn unavailable".into()))
    }

    pub(crate) async fn run_turn_for_request(
        &self,
        request_id: Option<&str>,
        prompt: &str,
        driver_name: &str,
        model: Option<&str>,
        agent_args: &[String],
        override_args: Option<&[String]>,
        write_file: Option<(&str, &[u8])>,
        extra_env: BTreeMap<String, String>,
        timeout: Option<Duration>,
        container: Option<ContainerExecTarget>,
        drivers_root: &Path,
        custom_manifest_dir: Option<&Path>,
    ) -> Result<TurnOutput, NodeError> {
        #[cfg(unix)]
        if let Some(ref client) = self.detached {
            return checked_output(
                client
                    .run_turn_for_request(
                        request_id,
                        prompt,
                        model.map(str::to_owned),
                        agent_args.to_vec(),
                        override_args.map(<[_]>::to_vec),
                        write_file.map(|(p, b)| (p.to_owned(), b.to_vec())),
                        extra_env,
                        timeout,
                        container,
                    )
                    .await?,
            );
        }
        #[cfg(target_os = "linux")]
        if let Some(target) = container {
            let ctx = DriverBootstrapCtx {
                capsule_id: self.capsule_id.clone(),
                epoch: self.epoch,
                workspace_dir: self.workspace_dir.clone(),
                home_dir: self.home_dir.clone(),
            };
            let driver =
                self.local_driver(driver_name, drivers_root, custom_manifest_dir, ctx.clone())?;
            let task = start_driver_turn(
                driver,
                self.ring.clone(),
                self.namespace.clone(),
                ctx,
                self.local_turn.clone(),
                self.shim_dir()?,
                None,
                prompt.to_owned(),
                model.map(str::to_owned),
                agent_args.to_vec(),
                override_args.map(<[_]>::to_vec),
                write_file.map(|(p, b)| (p.to_owned(), b.to_vec())),
                extra_env,
                timeout,
                Some(target),
            )
            .await?;
            return checked_output(
                task.await
                    .map_err(|e| NodeError::Shim(e.to_string()))?
                    .map_err(NodeError::Shim)?,
            );
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (
                request_id,
                driver_name,
                model,
                agent_args,
                override_args,
                drivers_root,
                custom_manifest_dir,
                extra_env,
                timeout,
            );
            if container.is_some() {
                return Err(NodeError::Shim(
                    "Capsule container entry requires Linux".into(),
                ));
            }
        }
        let out = self.driver.run_turn(prompt, write_file).await?;
        let mut ring = self.ring.lock().unwrap_or_else(|e| e.into_inner());
        ring.push(
            &self.namespace,
            &self.capsule_id,
            self.epoch,
            KaryonEventPayload::Agent(KaryonAgentEvent::TurnCompleted {
                turn_seq: out.turn_seq,
                workspace_digest: out.workspace_digest.clone(),
            }),
        );
        Ok(out)
    }

    pub async fn quiesce_for_fork(&self, timeout: Duration) -> Result<DriverCheckpoint, NodeError> {
        #[cfg(unix)]
        if let Some(ref client) = self.detached {
            return client.quiesce_for_fork(timeout).await;
        }
        #[cfg(target_os = "linux")]
        let local = self
            .local_driver
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        #[cfg(target_os = "linux")]
        let ckpt = if let Some(driver) = local {
            driver.quiesce_for_fork(timeout).await?
        } else {
            self.driver.quiesce_for_fork(timeout).await?
        };
        #[cfg(not(target_os = "linux"))]
        let ckpt = self.driver.quiesce_for_fork(timeout).await?;
        let mut ring = self.ring.lock().unwrap_or_else(|e| e.into_inner());
        ring.push(
            &self.namespace,
            &self.capsule_id,
            self.epoch,
            KaryonEventPayload::Agent(KaryonAgentEvent::CheckpointSaved {
                turn_seq: ckpt.turn_seq,
                session_id: ckpt.session_id.clone(),
            }),
        );
        Ok(ckpt)
    }

    pub async fn abort_and_recover_parent(&self) -> Result<DriverCheckpoint, NodeError> {
        #[cfg(unix)]
        if let Some(client) = &self.detached {
            return match client.rpc(&ShimRpcRequest::AbortAndRecoverParent).await? {
                ShimRpcResponse::Checkpoint(ckpt) => Ok(*ckpt),
                ShimRpcResponse::Error { message } => Err(NodeError::Shim(message)),
                other => Err(NodeError::Shim(format!(
                    "unexpected driver recovery reply: {other:?}"
                ))),
            };
        }
        #[cfg(target_os = "linux")]
        let local = self
            .local_driver
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        #[cfg(target_os = "linux")]
        if let Some(driver) = local {
            return Ok(driver.abort_and_recover_parent().await?);
        }
        Ok(self.driver.abort_and_recover_parent().await?)
    }

    pub async fn resume(
        &self,
        saved: &DriverCheckpoint,
        branch: &BranchContext,
    ) -> Result<DriverSession, NodeError> {
        self.resume_with_target(saved, branch, None).await
    }

    pub async fn resume_with_target(
        &self,
        saved: &DriverCheckpoint,
        branch: &BranchContext,
        container: Option<ContainerExecTarget>,
    ) -> Result<DriverSession, NodeError> {
        self.resume_recording_fork(saved, branch, container, None)
            .await
    }

    pub async fn resume_fork_child(
        &self,
        saved: &DriverCheckpoint,
        branch: &BranchContext,
        container: Option<ContainerExecTarget>,
        fork_key: &karyon_schema::ForkKey,
    ) -> Result<DriverSession, NodeError> {
        self.resume_recording_fork(saved, branch, container, Some(fork_key))
            .await
    }

    async fn resume_recording_fork(
        &self,
        saved: &DriverCheckpoint,
        branch: &BranchContext,
        container: Option<ContainerExecTarget>,
        fork_key: Option<&karyon_schema::ForkKey>,
    ) -> Result<DriverSession, NodeError> {
        #[cfg(unix)]
        if let Some(client) = &self.detached {
            return client
                .resume_branch_with_target(saved.clone(), branch, container, fork_key.cloned())
                .await;
        }
        if container.is_some() {
            self.set_container_target(container).await?;
        }
        #[cfg(target_os = "linux")]
        let session = if saved.driver_name == self.driver.name() {
            self.driver.resume(saved, branch).await?
        } else {
            let root = self
                .local_drivers_root
                .get()
                .ok_or_else(|| NodeError::Shim("missing driver catalog for local fork".into()))?;
            let driver = self.local_driver(
                &saved.driver_name,
                root,
                None,
                DriverBootstrapCtx {
                    capsule_id: branch.capsule_id.clone(),
                    epoch: branch.epoch,
                    workspace_dir: branch.workspace_dir.clone(),
                    home_dir: branch.home_dir.clone(),
                },
            )?;
            driver.resume(saved, branch).await?
        };
        #[cfg(not(target_os = "linux"))]
        let session = self.driver.resume(saved, branch).await?;
        if let Some(key) = fork_key {
            self.push_event(KaryonEventPayload::ForkReady {
                fork_key: key.clone(),
                child_id: branch.capsule_id.clone(),
            });
        }
        Ok(session)
    }

    pub fn load_persisted_session(&self) -> Result<SessionStateFile, NodeError> {
        Ok(self.driver.load_persisted_session()?)
    }

    pub fn push_event(&self, payload: KaryonEventPayload) -> u64 {
        let mut ring = self.ring.lock().unwrap_or_else(|e| e.into_inner());
        ring.push(&self.namespace, &self.capsule_id, self.epoch, payload)
    }

    pub fn read_events_since(&self, after_seq: u64) -> Vec<KaryonEvent> {
        let ring = self.ring.lock().unwrap_or_else(|e| e.into_inner());
        ring.read_since(after_seq, &self.namespace, &self.capsule_id, self.epoch)
    }

    pub async fn read_events_since_async(
        &self,
        after_seq: u64,
    ) -> Result<Vec<KaryonEvent>, NodeError> {
        #[cfg(unix)]
        if let Some(ref client) = self.detached {
            return client.read_events(after_seq).await;
        }
        Ok(self.read_events_since(after_seq))
    }

    /// Opens an interactive POSIX PTY (`openpty` + `TIOCSWINSZ`) inside this Capsule's shim,
    /// delegating to detached `internal-shim` when enabled or running an in-process `ActivePty`.
    pub async fn open_pty(
        &self,
        program: impl Into<String>,
        args: Vec<String>,
        cols: u16,
        rows: u16,
    ) -> Result<u32, NodeError> {
        self.open_pty_with_target(program, args, cols, rows, BTreeMap::new(), None)
            .await
    }

    pub async fn open_pty_with_target(
        &self,
        program: impl Into<String>,
        args: Vec<String>,
        cols: u16,
        rows: u16,
        env: BTreeMap<String, String>,
        container: Option<ContainerExecTarget>,
    ) -> Result<u32, NodeError> {
        let program = program.into();
        #[cfg(unix)]
        {
            if let Some(client) = &self.detached {
                return client
                    .open_pty_with_target(program, args, cols, rows, env, container)
                    .await;
            }
            replace_active_pty(
                self.local_pty.clone(),
                program,
                args,
                self.workspace_dir.clone(),
                cols,
                rows,
                env,
                effective_target(&self.container_target, container),
                self.shim_dir()?,
            )
            .await
        }
        #[cfg(not(unix))]
        {
            let _ = (program, args, cols, rows, env, container);
            Err(NodeError::Shim("interactive PTY requires Unix".into()))
        }
    }

    pub async fn pty_write(&self, data: Vec<u8>) -> Result<(), NodeError> {
        #[cfg(unix)]
        {
            if let Some(ref client) = self.detached {
                return client.pty_write(data).await;
            }
            operate_pty(self.local_pty.clone(), move |pty| {
                pty.ok_or_else(no_active_pty)?.write_bytes(&data)
            })
            .await
        }
        #[cfg(not(unix))]
        {
            let _ = data;
            Err(NodeError::Shim("interactive PTY requires Unix".into()))
        }
    }

    pub async fn pty_resize(&self, cols: u16, rows: u16) -> Result<(), NodeError> {
        #[cfg(unix)]
        {
            if let Some(ref client) = self.detached {
                return client.pty_resize(cols, rows).await;
            }
            operate_pty(self.local_pty.clone(), move |pty| {
                pty.ok_or_else(no_active_pty)?
                    .resize(cols.max(1), rows.max(1))
            })
            .await
        }
        #[cfg(not(unix))]
        {
            let _ = (cols, rows);
            Err(NodeError::Shim("interactive PTY requires Unix".into()))
        }
    }

    pub async fn pty_read(
        &self,
        max_bytes: usize,
        timeout_ms: u64,
    ) -> Result<(Vec<u8>, bool), NodeError> {
        #[cfg(unix)]
        {
            if let Some(ref client) = self.detached {
                return client.pty_read(max_bytes, timeout_ms).await;
            }
            operate_pty(self.local_pty.clone(), move |pty| {
                Ok(pty.map_or_else(
                    || (Vec::new(), true),
                    |p| p.read_available(max_bytes, timeout_ms.min(25)),
                ))
            })
            .await
        }
        #[cfg(not(unix))]
        {
            let _ = (max_bytes, timeout_ms);
            Ok((Vec::new(), true))
        }
    }

    pub fn close_pty(&self) {
        #[cfg(unix)]
        {
            if let Some(client) = self.detached.clone() {
                if let Ok(runtime) = tokio::runtime::Handle::try_current() {
                    runtime.spawn(async move {
                        let _ = client.close_pty().await;
                    });
                } else if let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    let _ = runtime.block_on(client.close_pty());
                }
            } else {
                drop(
                    self.local_pty
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .take(),
                );
            }
        }
    }

    pub async fn close_pty_async(&self) -> Result<(), NodeError> {
        #[cfg(unix)]
        {
            if let Some(client) = &self.detached {
                return client.close_pty().await;
            }
            close_active_pty(self.local_pty.clone()).await?;
        }
        Ok(())
    }

    /// Detaches from the shim during a Node hot-upgrade / restart WITHOUT killing a surviving
    /// detached `setsid` `internal-shim` process. In-process shims still stop their local socket
    /// listener so the restarted Node can rebind cleanly.
    pub fn detach(&self) {
        #[cfg(unix)]
        {
            if self.detached.is_some() {
                return;
            }
            if let Some(h) = self
                .listener_task
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take()
            {
                h.abort();
            }
            if self.sock_path.exists() {
                let _ = fs::remove_file(&self.sock_path);
            }
        }
    }

    #[cfg(unix)]
    pub async fn verify_shim_sock(&self) -> Result<ShimStatusSnapshot, NodeError> {
        let resp = send_shim_rpc(&self.sock_path, &ShimRpcRequest::Status).await?;
        let ShimRpcResponse::Status(snap) = resp else {
            return Err(NodeError::Shim(format!(
                "invalid shim status reply: {resp:?}"
            )));
        };
        if snap.capsule_id != self.capsule_id.0 || snap.epoch != self.epoch.0 {
            return Err(NodeError::Shim(format!(
                "shim identity mismatch: expected {}/{} got {}/{}",
                self.capsule_id.0, self.epoch.0, snap.capsule_id, snap.epoch
            )));
        }
        Ok(snap)
    }

    pub fn shutdown(&self) {
        #[cfg(unix)]
        {
            if let Some(ref client) = self.detached {
                let c = client.clone();
                tokio::spawn(async move {
                    let _ = c.shutdown().await;
                });
                return;
            }
            if let Some(h) = self
                .listener_task
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take()
            {
                h.abort();
            }
            if self.sock_path.exists() {
                let _ = fs::remove_file(&self.sock_path);
            }
        }
    }
}

// ============================================================================
// Standalone Detached `karyon internal-shim` OS Daemon + Linux PTY Master
// ============================================================================

#[cfg(unix)]
struct ActivePty {
    master_fd: Option<std::os::fd::OwnedFd>,
    child: std::process::Child,
    child_pid: u32,
    #[cfg(target_os = "linux")]
    guest_cleanup: Option<EnteredGuestCleanup>,
    cols: u16,
    rows: u16,
}

#[cfg(unix)]
fn no_active_pty() -> NodeError {
    NodeError::Shim("no active PTY opened on shim".into())
}

#[cfg(unix)]
async fn operate_pty<T: Send + 'static>(
    slot: Arc<Mutex<Option<ActivePty>>>,
    operation: impl FnOnce(Option<&mut ActivePty>) -> Result<T, NodeError> + Send + 'static,
) -> Result<T, NodeError> {
    // Open, close and read may hold this lock during a bounded kernel wait.
    tokio::task::spawn_blocking(move || {
        operation(slot.lock().unwrap_or_else(|e| e.into_inner()).as_mut())
    })
    .await
    .map_err(|e| NodeError::Shim(format!("PTY task failed: {e}")))?
}

#[cfg(unix)]
async fn replace_active_pty(
    slot: Arc<Mutex<Option<ActivePty>>>,
    program: String,
    args: Vec<String>,
    cwd: PathBuf,
    cols: u16,
    rows: u16,
    env: BTreeMap<String, String>,
    target: Option<ContainerExecTarget>,
    shim_dir: &Path,
) -> Result<u32, NodeError> {
    let governed = match &target {
        Some(_) => load_governed_broker_env(shim_dir)?,
        None => BTreeMap::new(),
    };
    tokio::task::spawn_blocking(move || {
        let mut active = slot.lock().unwrap_or_else(|e| e.into_inner());
        drop(active.take());
        let pty = ActivePty::open_with_target(
            &program,
            &args,
            &cwd,
            cols.max(1),
            rows.max(1),
            env,
            target.as_ref(),
            &governed,
        )?;
        let pid = pty.child_pid;
        *active = Some(pty);
        Ok(pid)
    })
    .await
    .map_err(|e| NodeError::Shim(format!("open PTY task failed: {e}")))?
}

#[cfg(unix)]
async fn close_active_pty(slot: Arc<Mutex<Option<ActivePty>>>) -> Result<(), NodeError> {
    tokio::task::spawn_blocking(move || {
        let mut active = slot.lock().unwrap_or_else(|e| e.into_inner());
        drop(active.take());
    })
    .await
    .map_err(|e| NodeError::Shim(format!("close PTY task failed: {e}")))
}

#[cfg(unix)]
impl ActivePty {
    fn open_with_target(
        program: &str,
        args: &[String],
        cwd: &Path,
        cols: u16,
        rows: u16,
        mut env: BTreeMap<String, String>,
        target: Option<&ContainerExecTarget>,
        governed: &BTreeMap<String, String>,
    ) -> Result<Self, NodeError> {
        use std::ffi::CStr;
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        use std::os::unix::process::CommandExt;
        use std::process::Command;

        // SAFETY: Standard POSIX PTY master allocation (`posix_openpt` + `grantpt` + `unlockpt`).
        let master_raw =
            unsafe { libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC) };
        if master_raw < 0 {
            return Err(NodeError::Io(io::Error::last_os_error()));
        }
        let master_fd = unsafe { OwnedFd::from_raw_fd(master_raw) };

        if unsafe { libc::grantpt(master_fd.as_raw_fd()) } != 0 {
            return Err(NodeError::Io(io::Error::last_os_error()));
        }
        if unsafe { libc::unlockpt(master_fd.as_raw_fd()) } != 0 {
            return Err(NodeError::Io(io::Error::last_os_error()));
        }

        #[cfg(target_os = "linux")]
        let slave_path = {
            let mut name = [0; 256];
            let err =
                unsafe { libc::ptsname_r(master_fd.as_raw_fd(), name.as_mut_ptr(), name.len()) };
            if err != 0 {
                return Err(io::Error::from_raw_os_error(err).into());
            }
            unsafe { CStr::from_ptr(name.as_ptr()) }
                .to_string_lossy()
                .into_owned()
        };
        #[cfg(not(target_os = "linux"))]
        let slave_path = {
            let ptr = unsafe { libc::ptsname(master_fd.as_raw_fd()) };
            if ptr.is_null() {
                return Err(io::Error::last_os_error().into());
            }
            unsafe { CStr::from_ptr(ptr) }
                .to_string_lossy()
                .into_owned()
        };

        // Set non-blocking on master FD for async-friendly polling reads
        let flags = unsafe { libc::fcntl(master_fd.as_raw_fd(), libc::F_GETFL) };
        if flags < 0
            || unsafe {
                libc::fcntl(
                    master_fd.as_raw_fd(),
                    libc::F_SETFL,
                    flags | libc::O_NONBLOCK,
                )
            } < 0
        {
            return Err(io::Error::last_os_error().into());
        }

        let ws = libc::winsize {
            ws_row: rows,
            ws_col: cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        if unsafe { libc::ioctl(master_fd.as_raw_fd(), libc::TIOCSWINSZ, &ws) } < 0 {
            return Err(io::Error::last_os_error().into());
        }

        use std::os::unix::fs::OpenOptionsExt;
        // CRITICAL: Open PTY slave with `O_NOCTTY` so the `setsid()` session-leader
        // `internal-shim` NEVER acquires the PTY as its own controlling terminal (otherwise
        // closing the PTY master would deliver `SIGHUP` to `internal-shim` itself!).
        let slave_file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOCTTY | libc::O_CLOEXEC)
            .open(&slave_path)?;
        let slave_fd = slave_file.as_raw_fd();

        if let Some(target) = target {
            #[cfg(target_os = "linux")]
            {
                let mut req = target.exec_request_with_managed(
                    program.into(),
                    args.to_vec(),
                    None,
                    env,
                    governed,
                )?;
                req.env
                    .entry("TERM".into())
                    .or_insert_with(|| "xterm-256color".into());
                let cg = karyon_substrate::CgroupV2Controller::open_strict(&target.cgroup_slice)?;
                let (mut child, child_pid) = karyon_substrate::spawn_entered_pty_process(
                    &target.init_binary,
                    &cg,
                    &target.to_container_info(),
                    &req,
                    slave_fd,
                )?;
                let cleanup = match EnteredGuestCleanup::after_pty_spawn(
                    target,
                    child_pid,
                    child.id(),
                    &slave_file,
                ) {
                    Ok(cleanup) => cleanup,
                    Err(e) => {
                        drop(master_fd);
                        let _ = child.kill();
                        let _ = child.wait();
                        return Err(e.into());
                    }
                };
                drop(slave_file);
                return Ok(Self {
                    master_fd: Some(master_fd),
                    child,
                    child_pid,
                    guest_cleanup: Some(cleanup),
                    cols,
                    rows,
                });
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = (target, governed);
                return Err(NodeError::Shim(
                    "Capsule container entry requires Linux".into(),
                ));
            }
        }
        env.entry("TERM".into())
            .or_insert_with(|| "xterm-256color".into());
        let mut cmd = Command::new(program);
        cmd.args(args).current_dir(cwd).envs(env);
        // SAFETY: `pre_exec` performs async-signal-safe `setsid`, `TIOCSCTTY`, and `dup2` onto
        // the newly opened PTY slave descriptor.
        unsafe {
            cmd.pre_exec(move || {
                if libc::setsid() < 0 {
                    return Err(io::Error::last_os_error());
                }
                let _ = libc::ioctl(slave_fd, libc::TIOCSCTTY as _, 0);
                if libc::dup2(slave_fd, 0) < 0
                    || libc::dup2(slave_fd, 1) < 0
                    || libc::dup2(slave_fd, 2) < 0
                {
                    return Err(io::Error::last_os_error());
                }
                if slave_fd > 2 {
                    libc::close(slave_fd);
                }
                Ok(())
            });
        }
        let child = cmd.spawn().map_err(|e| {
            NodeError::Shim(format!("failed spawning PTY program '{program}': {e}"))
        })?;
        drop(slave_file);

        Ok(Self {
            master_fd: Some(master_fd),
            child_pid: child.id(),
            #[cfg(target_os = "linux")]
            guest_cleanup: None,
            child,
            cols,
            rows,
        })
    }

    fn master_fd(&self) -> std::os::fd::RawFd {
        self.master_fd
            .as_ref()
            .map_or(-1, std::os::fd::AsRawFd::as_raw_fd)
    }

    fn write_bytes(&self, data: &[u8]) -> Result<(), NodeError> {
        let mut written = 0usize;
        while written < data.len() {
            // SAFETY: Valid PTY master descriptor and slice bounds.
            let n = unsafe {
                libc::write(
                    self.master_fd(),
                    data[written..].as_ptr().cast::<libc::c_void>(),
                    data.len() - written,
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(NodeError::Io(err));
            }
            written += n as usize;
        }
        Ok(())
    }

    fn resize(&mut self, cols: u16, rows: u16) -> Result<(), NodeError> {
        let ws = libc::winsize {
            ws_row: rows,
            ws_col: cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        // SAFETY: Valid `TIOCSWINSZ` ioctl delivering `SIGWINCH` to PTY foreground group.
        if unsafe { libc::ioctl(self.master_fd(), libc::TIOCSWINSZ, &ws) } != 0 {
            return Err(NodeError::Io(io::Error::last_os_error()));
        }
        self.cols = cols;
        self.rows = rows;
        Ok(())
    }

    fn read_available(&self, max_bytes: usize, timeout_ms: u64) -> (Vec<u8>, bool) {
        let mut pfd = libc::pollfd {
            fd: self.master_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: Valid `pollfd` on owned PTY master descriptor.
        let rc = unsafe { libc::poll(&mut pfd, 1, timeout_ms.min(5_000) as libc::c_int) };
        if rc <= 0 {
            return (Vec::new(), false);
        }
        let mut buf = vec![0u8; max_bytes.clamp(64, 65_536)];
        let n = unsafe {
            libc::read(
                self.master_fd(),
                buf.as_mut_ptr().cast::<libc::c_void>(),
                buf.len(),
            )
        };
        if n > 0 {
            buf.truncate(n as usize);
            (buf, false)
        } else if n == 0 {
            (Vec::new(), true)
        } else {
            let err = io::Error::last_os_error();
            let eof = err.raw_os_error() == Some(libc::EIO);
            (Vec::new(), eof)
        }
    }
}

#[cfg(unix)]
impl Drop for ActivePty {
    fn drop(&mut self) {
        drop(self.master_fd.take());
        #[cfg(target_os = "linux")]
        let host_pty = if let Some(cleanup) = &self.guest_cleanup {
            cleanup.kill_and_reap();
            false
        } else {
            true
        };
        #[cfg(not(target_os = "linux"))]
        let host_pty = true;
        if host_pty
            && let Ok(pid) = i32::try_from(self.child.id())
            && pid > 1
        {
            // The unreaped direct child established its own session and process group.
            unsafe {
                libc::kill(-pid, libc::SIGKILL);
            }
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(unix)]
fn set_self_oom_score_adj(score: i32) {
    let _ = fs::write("/proc/self/oom_score_adj", format!("{score}\n"));
}

#[cfg(unix)]
fn read_self_oom_score_adj() -> Option<i32> {
    fs::read_to_string("/proc/self/oom_score_adj")
        .ok()
        .and_then(|s| s.trim().parse::<i32>().ok())
}

#[cfg(unix)]
#[derive(Default)]
struct ActiveTurnState {
    running: bool,
    shutting_down: bool,
    cancel_tx: Option<tokio::sync::oneshot::Sender<()>>,
    request_id: Option<String>,
    last_result: Option<Result<SubprocessTurnResult, String>>,
    notify: Arc<tokio::sync::Notify>,
}

#[cfg(unix)]
async fn wait_for_turn(
    active: &tokio::sync::Mutex<ActiveTurnState>,
    request_id: Option<&str>,
    timeout_ms: u64,
) -> ShimRpcResponse {
    let deadline = tokio::time::Instant::now() + Duration::from_millis(timeout_ms.max(50));
    loop {
        let notify = {
            let state = active.lock().await;
            // Recheck under the same lock as last_result, including after every wakeup.
            if request_id.is_some() && state.request_id.as_deref() != request_id {
                return ShimRpcResponse::TurnOutcomeUnknown;
            }
            if !state.running {
                return match &state.last_result {
                    Some(Ok(res)) => ShimRpcResponse::TurnSubprocessCompleted(res.clone()),
                    Some(Err(msg)) => ShimRpcResponse::Error {
                        message: msg.clone(),
                    },
                    None if request_id.is_some() => ShimRpcResponse::TurnOutcomeUnknown,
                    None => ShimRpcResponse::Error {
                        message: "no active or completed turn recorded".into(),
                    },
                };
            }
            state.notify.clone().notified_owned()
        };
        if tokio::time::timeout_at(deadline, notify).await.is_err() {
            return ShimRpcResponse::Error {
                message: format!("timed out waiting {timeout_ms}ms for active turn"),
            };
        }
    }
}

#[cfg(unix)]
fn effective_target(
    cached: &Mutex<Option<ContainerExecTarget>>,
    target: Option<ContainerExecTarget>,
) -> Option<ContainerExecTarget> {
    let mut cached = cached.lock().unwrap_or_else(|e| e.into_inner());
    if target.is_some() {
        *cached = target;
    }
    cached.clone()
}

#[cfg(unix)]
fn checked_output(res: SubprocessTurnResult) -> Result<TurnOutput, NodeError> {
    if res.stalled {
        return Err(NodeError::Shim(format!(
            "driver stalled: {}",
            res.stall_reason.unwrap_or_default()
        )));
    }
    if res.exit_code != 0 {
        return Err(NodeError::Shim(format!(
            "driver exited with code {}: {}",
            res.exit_code, res.response
        )));
    }
    Ok(TurnOutput {
        turn_seq: res.turn_seq,
        session_id: res.session_id,
        workspace_digest: res.workspace_digest,
        response: res.response,
    })
}

#[cfg(unix)]
async fn start_driver_turn(
    driver: Arc<DeclarativeDriver>,
    ring: Arc<Mutex<EventRingBuffer>>,
    namespace: Namespace,
    ctx: DriverBootstrapCtx,
    active: Arc<tokio::sync::Mutex<ActiveTurnState>>,
    shim_dir: &Path,
    request_id: Option<String>,
    prompt: String,
    model: Option<String>,
    agent_args: Vec<String>,
    override_args: Option<Vec<String>>,
    write_file: Option<(String, Vec<u8>)>,
    extra_env: BTreeMap<String, String>,
    timeout: Option<Duration>,
    target: Option<ContainerExecTarget>,
) -> Result<tokio::task::JoinHandle<Result<SubprocessTurnResult, String>>, NodeError> {
    use karyon_drivers::manifest::{SubprocessTurnOptions, spawn_host_turn_process};
    let governed = match &target {
        Some(_) => load_governed_broker_env(shim_dir)?,
        None => BTreeMap::new(),
    };
    let (cancel_tx, cancel_rx) = tokio::sync::oneshot::channel();
    {
        let mut state = active.lock().await;
        if state.shutting_down {
            return Err(NodeError::Shim("shim is shutting down".into()));
        }
        if state.running {
            return Err(NodeError::Shim(
                "capsule already has an active turn running".into(),
            ));
        }
        if let Some((rel, bytes)) = write_file {
            karyon_drivers::write_atomic_under_root(&ctx.workspace_dir, &rel, &bytes)?;
        }
        state.running = true;
        state.request_id = request_id;
        state.last_result = None;
        state.cancel_tx = Some(cancel_tx);
    }
    Ok(tokio::spawn(async move {
        let guest_cwd = target.as_ref().map(|t| PathBuf::from(&t.guest_cwd));
        let opts = SubprocessTurnOptions {
            model: model.as_deref(),
            agent_args: &agent_args,
            override_args: override_args.as_deref(),
            extra_env: &extra_env,
            guest_home_dir: target.as_ref().map(|_| Path::new("/home/agent")),
            guest_cwd: guest_cwd.as_deref(),
            timeout,
        };
        let mut stall = StallDetector::default();
        let result = driver
            .run_subprocess_turn_with_async_launcher(
                &prompt,
                opts,
                move |spec| async move {
                    if let Some(target) = target {
                        #[cfg(target_os = "linux")]
                        {
                            return tokio::task::spawn_blocking(move || {
                                spawn_entered_streaming_process(&target, spec, &governed)
                            })
                            .await
                            .map_err(|e| {
                                karyon_drivers::DriverError::TurnFailed(format!(
                                    "capsule entry task failed: {e}"
                                ))
                            })?;
                        }
                        #[cfg(not(target_os = "linux"))]
                        {
                            let _ = (target, governed);
                            return Err(karyon_drivers::DriverError::TurnFailed(
                                "Capsule container entry requires Linux".into(),
                            ));
                        }
                    }
                    spawn_host_turn_process(spec)
                },
                Some(&mut stall),
                Some(cancel_rx),
                |event| {
                    ring.lock().unwrap_or_else(|e| e.into_inner()).push(
                        &namespace,
                        &ctx.capsule_id,
                        ctx.epoch,
                        KaryonEventPayload::Agent(event),
                    );
                },
            )
            .await
            .map_err(|e| e.to_string());
        let mut state = active.lock().await;
        state.running = false;
        state.cancel_tx = None;
        state.last_result = Some(result.clone());
        state.notify.notify_waiters();
        result
    }))
}

/// Standalone detached `karyon internal-shim` daemon (legacy 3-arg CLI signature).
pub async fn run_internal_shim_daemon(
    capsule_id: String,
    epoch: u64,
    sock_path: PathBuf,
) -> Result<(), NodeError> {
    run_internal_shim_daemon_with_config(capsule_id, epoch, sock_path, None).await
}

/// Full production detached `karyon internal-shim` daemon (`oom_score_adj = -999`, mmap
/// `events.ring`, framed MessagePack `shim.sock` RPC, real subprocess driver + `StallDetector`,
/// and PTY master ownership — Ticket 06).
pub async fn run_internal_shim_daemon_with_config(
    capsule_id: String,
    epoch: u64,
    sock_path: PathBuf,
    config_path: Option<PathBuf>,
) -> Result<(), NodeError> {
    #[cfg(unix)]
    {
        #[cfg(target_os = "linux")]
        validate_unix_socket_path(&sock_path)?;
        // Detached `setsid` supervisor must ignore `SIGHUP` and protect itself from OOM killer.
        // SAFETY: Setting `SIGHUP` disposition to `SIG_IGN` is standard POSIX daemon practice.
        unsafe {
            libc::signal(libc::SIGHUP, libc::SIG_IGN);
        }
        set_self_oom_score_adj(-999);

        let PersistedShimConfig {
            config: cfg,
            require_container,
            #[cfg(target_os = "linux")]
            lease,
        }: PersistedShimConfig<ShimBootstrapConfig> = if let Some(ref cp) = config_path {
            let raw = fs::read(cp)?;
            serde_json::from_slice(&raw)
                .map_err(|e| NodeError::Shim(format!("parse shim-config.json: {e}")))?
        } else {
            let shim_dir = sock_path
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| PathBuf::from("/tmp"));
            PersistedShimConfig {
                require_container: false,
                #[cfg(target_os = "linux")]
                lease: None,
                config: ShimBootstrapConfig {
                    shim_instance_id: format!("shim_proc_{}", std::process::id()),
                    capsule_id: CapsuleId::new(capsule_id),
                    namespace: Namespace::new("default"),
                    epoch: Epoch(epoch),
                    workspace_dir: shim_dir.join("workspace"),
                    home_dir: shim_dir.join("home"),
                    shim_dir: shim_dir.clone(),
                    driver_name: "exec".to_owned(),
                    drivers_root: shim_dir.join("drivers"),
                    custom_manifest_dir: None,
                    ring_capacity: DEFAULT_RING_CAPACITY,
                    worker_bin: None,
                },
            }
        };

        #[cfg(target_os = "linux")]
        if let Some(watch) = lease {
            watch.start()?;
        }
        if let Some(parent) = sock_path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::create_dir_all(&cfg.workspace_dir)?;
        fs::create_dir_all(&cfg.home_dir)?;

        if sock_path.exists() {
            let _ = fs::remove_file(&sock_path);
        }

        let ring_path = cfg.shim_dir.join("events.ring");
        let ring = Arc::new(Mutex::new(EventRingBuffer::open_mmap(
            &ring_path,
            cfg.ring_capacity,
        )?));

        let drv_mgr = DriverManager::new_with_system_dir(
            cfg.drivers_root.clone(),
            cfg.custom_manifest_dir.clone(),
        )?;
        let decl_name = if cfg.driver_name == "karyon-pinned-session" {
            "exec"
        } else {
            cfg.driver_name.as_str()
        };
        let driver = Arc::new(drv_mgr.instantiate_declarative(
            decl_name,
            DriverBootstrapCtx {
                capsule_id: cfg.capsule_id.clone(),
                epoch: cfg.epoch,
                workspace_dir: cfg.workspace_dir.clone(),
                home_dir: cfg.home_dir.clone(),
            },
        )?);
        let container_target = Arc::new(Mutex::new(None));
        let active_turn: Arc<tokio::sync::Mutex<ActiveTurnState>> = Default::default();
        let active_pty: Arc<Mutex<Option<ActivePty>>> = Arc::new(Mutex::new(None));
        let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);

        let listener = tokio::net::UnixListener::bind(&sock_path)?;
        let cfg_arc = Arc::new(cfg);
        let allow_legacy_json_probe = config_path.is_none();
        #[cfg(target_os = "linux")]
        let keeper = Arc::new(resident::ResidentKeeper::default());

        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                accept_res = listener.accept() => {
                    let Ok((mut stream, _)) = accept_res else {
                        break;
                    };
                    let cfg_c = cfg_arc.clone();
                    let ring_c = ring.clone();
                    let drv_c = driver.clone();
                    let container_c = container_target.clone();
                    let turn_c = active_turn.clone();
                    let pty_c = active_pty.clone();
                    let sd_tx = shutdown_tx.clone();
                    #[cfg(target_os = "linux")]
                    let keeper = keeper.clone();

                    tokio::spawn(async move {
                        if allow_legacy_json_probe {
                            match tokio::time::timeout(
                                Duration::from_millis(40),
                                read_msgpack_frame::<_, ShimRpcRequest>(&mut stream),
                            )
                            .await
                            {
                                Err(_) => {
                                    // Legacy 3-arg CLI smoke probe connects and reads one JSON
                                    // `ShimStatusSnapshot` line without writing a request.
                                    let active = turn_c.lock().await.running;
                                    let sid = drv_c.current_session_id().await;
                                    let ring_next_seq =
                                        ring_c.lock().unwrap_or_else(|e| e.into_inner()).next_seq();
                                    let snap = ShimStatusSnapshot {
                                        shim_instance_id: cfg_c.shim_instance_id.clone(),
                                        capsule_id: cfg_c.capsule_id.0.clone(),
                                        namespace: cfg_c.namespace.0.clone(),
                                        epoch: cfg_c.epoch.0,
                                        pid: std::process::id(),
                                        oom_score_adj: read_self_oom_score_adj(),
                                        active_turn_running: active,
                                        driver_name: Some(cfg_c.driver_name.clone()),
                                        session_id: Some(sid),
                                        ring_next_seq,
                                        #[cfg(target_os = "linux")]
                                        resident: None,
                                    };
                                    if let Ok(mut line) = serde_json::to_string(&snap) {
                                        line.push('\n');
                                        let _ = stream.write_all(line.as_bytes()).await;
                                        let _ = stream.flush().await;
                                    }
                                    return;
                                }
                                Ok(Ok(Some(first_req))) => {
                                    let resp = handle_shim_rpc(
                                        first_req,
                                        &cfg_c,
                                        &ring_c,
                                        &drv_c,
                                        &container_c,
                                        require_container,
                                        &turn_c,
                                        &pty_c,
                                        &sd_tx,
                                    )
                                    .await;
                                    let is_shutdown =
                                        matches!(resp, ShimRpcResponse::Ok) && *sd_tx.borrow();
                                    if write_msgpack_frame(&mut stream, &resp).await.is_err()
                                        || is_shutdown
                                    {
                                        return;
                                    }
                                }
                                Ok(_) => return,
                            }
                        }

                        while let Ok(Some(req)) =
                            read_msgpack_frame::<_, ShimRpcRequest>(&mut stream).await
                        {
                            #[cfg(target_os = "linux")]
                            if let ShimRpcRequest::HoldContainer { instance_id, resident } = req {
                                let response = if instance_id != cfg_c.shim_instance_id {
                                    ShimRpcResponse::Error { message: "stale shim handoff".into() }
                                } else {
                                    match keeper.accept(&stream, resident).await {
                                        Ok(()) => ShimRpcResponse::Ok,
                                        Err(err) => ShimRpcResponse::Error { message: err.to_string() },
                                    }
                                };
                                let _ = write_msgpack_frame(&mut stream, &response).await;
                                break;
                            }
                            let resp = handle_shim_rpc(
                                req,
                                &cfg_c,
                                &ring_c,
                                &drv_c,
                                &container_c,
                                require_container,
                                &turn_c,
                                &pty_c,
                                &sd_tx,
                            )
                            .await;
                            #[cfg(target_os = "linux")]
                            let resp = match resp {
                                ShimRpcResponse::Status(mut snapshot) => {
                                    snapshot.resident = keeper.snapshot();
                                    ShimRpcResponse::Status(snapshot)
                                }
                                other => other,
                            };
                            let is_shutdown = matches!(resp, ShimRpcResponse::Ok)
                                && *sd_tx.borrow();
                            if write_msgpack_frame(&mut stream, &resp).await.is_err()
                                || is_shutdown
                            {
                                break;
                            }
                        }
                    });
                }
            }
        }

        // Clean shutdown: drop active PTY child & remove shim.sock
        close_active_pty(active_pty).await?;
        let _ = fs::remove_file(&sock_path);
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = (capsule_id, epoch, sock_path, config_path);
        Err(NodeError::Shim(
            "internal-shim UDS daemon requires Unix/Linux".into(),
        ))
    }
}

#[cfg(unix)]
fn bind_request_target(
    req: &mut ShimRpcRequest,
    container_target: &Mutex<Option<ContainerExecTarget>>,
    require_container: bool,
) -> Result<(), NodeError> {
    if let ShimRpcRequest::StartTurn { container, .. }
    | ShimRpcRequest::Exec { container, .. }
    | ShimRpcRequest::OpenPty { container, .. } = req
    {
        *container = effective_target(container_target, container.take());
        if require_container && container.is_none() {
            return Err(NodeError::Shim(
                "Linux-native Capsule container unavailable".into(),
            ));
        }
    }
    Ok(())
}

#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
async fn handle_shim_rpc(
    mut req: ShimRpcRequest,
    cfg: &Arc<ShimBootstrapConfig>,
    ring: &Arc<Mutex<EventRingBuffer>>,
    driver: &Arc<DeclarativeDriver>,
    container_target: &Mutex<Option<ContainerExecTarget>>,
    require_container: bool,
    active_turn: &Arc<tokio::sync::Mutex<ActiveTurnState>>,
    active_pty: &Arc<Mutex<Option<ActivePty>>>,
    shutdown_tx: &tokio::sync::watch::Sender<bool>,
) -> ShimRpcResponse {
    if let Err(e) = bind_request_target(&mut req, container_target, require_container) {
        return ShimRpcResponse::Error {
            message: e.to_string(),
        };
    }
    match req {
        #[cfg(target_os = "linux")]
        ShimRpcRequest::HoldContainer { .. } => ShimRpcResponse::Error {
            message: "container handoff requires a detached shim".into(),
        },
        ShimRpcRequest::Status => {
            let active = active_turn.lock().await.running;
            let sid = driver.current_session_id().await;
            let ring_next_seq = ring.lock().unwrap_or_else(|e| e.into_inner()).next_seq();
            ShimRpcResponse::Status(ShimStatusSnapshot {
                shim_instance_id: cfg.shim_instance_id.clone(),
                capsule_id: cfg.capsule_id.0.clone(),
                namespace: cfg.namespace.0.clone(),
                epoch: cfg.epoch.0,
                pid: std::process::id(),
                oom_score_adj: read_self_oom_score_adj(),
                active_turn_running: active,
                driver_name: Some(cfg.driver_name.clone()),
                session_id: Some(sid),
                ring_next_seq,
                #[cfg(target_os = "linux")]
                resident: None,
            })
        }
        ShimRpcRequest::SetContainer { container } => {
            *container_target.lock().unwrap_or_else(|e| e.into_inner()) = container;
            ShimRpcResponse::Ok
        }
        ShimRpcRequest::StartTurn {
            request_id,
            prompt,
            model,
            write_file,
            extra_env,
            wait_for_completion,
            use_subprocess: _,
            agent_args,
            override_args,
            timeout_ms,
            container,
        } => {
            let ctx = DriverBootstrapCtx {
                capsule_id: cfg.capsule_id.clone(),
                epoch: cfg.epoch,
                workspace_dir: cfg.workspace_dir.clone(),
                home_dir: cfg.home_dir.clone(),
            };
            let task = match start_driver_turn(
                driver.clone(),
                ring.clone(),
                cfg.namespace.clone(),
                ctx,
                active_turn.clone(),
                &cfg.shim_dir,
                request_id,
                prompt,
                model,
                agent_args,
                override_args,
                write_file,
                extra_env,
                timeout_ms.map(Duration::from_millis),
                container,
            )
            .await
            {
                Ok(task) => task,
                Err(e) => {
                    return ShimRpcResponse::Error {
                        message: e.to_string(),
                    };
                }
            };
            if !wait_for_completion {
                return ShimRpcResponse::TurnAccepted { turn_seq: 0 };
            }
            match task.await {
                Ok(Ok(res)) => ShimRpcResponse::TurnSubprocessCompleted(res),
                Ok(Err(message)) => ShimRpcResponse::Error { message },
                Err(e) => ShimRpcResponse::Error {
                    message: e.to_string(),
                },
            }
        }
        ShimRpcRequest::WaitActiveTurn { timeout_ms } => {
            wait_for_turn(active_turn, None, timeout_ms).await
        }
        ShimRpcRequest::RecoverTurn {
            request_id,
            capsule_id,
            epoch,
            instance_id,
            timeout_ms,
        } => {
            if capsule_id != cfg.capsule_id
                || epoch != cfg.epoch
                || instance_id != cfg.shim_instance_id
            {
                return ShimRpcResponse::Error {
                    message: "stale detached turn recovery request".into(),
                };
            }
            wait_for_turn(active_turn, Some(&request_id), timeout_ms).await
        }
        ShimRpcRequest::CancelTurn => {
            let mut t = active_turn.lock().await;
            if let Some(tx) = t.cancel_tx.take() {
                let _ = tx.send(());
                ShimRpcResponse::Cancelled { was_running: true }
            } else {
                ShimRpcResponse::Cancelled { was_running: false }
            }
        }
        ShimRpcRequest::QuiesceForFork { timeout_ms } => {
            let timeout = Duration::from_millis(timeout_ms.max(100));
            // Wait briefly if a background subprocess turn is finishing
            let deadline = tokio::time::Instant::now() + timeout;
            loop {
                let notify = {
                    let t = active_turn.lock().await;
                    if !t.running {
                        break;
                    }
                    t.notify.clone().notified_owned()
                };
                let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
                if rem.is_zero() {
                    return ShimRpcResponse::Error {
                        message: format!(
                            "quiesce timed out waiting {timeout_ms}ms for active turn"
                        ),
                    };
                }
                let _ = tokio::time::timeout(rem, notify).await;
            }
            match driver.quiesce_for_fork(timeout).await {
                Ok(ckpt) => {
                    ring.lock().unwrap_or_else(|e| e.into_inner()).push(
                        &cfg.namespace,
                        &cfg.capsule_id,
                        cfg.epoch,
                        KaryonEventPayload::Agent(KaryonAgentEvent::CheckpointSaved {
                            turn_seq: ckpt.turn_seq,
                            session_id: ckpt.session_id.clone(),
                        }),
                    );
                    ShimRpcResponse::Checkpoint(Box::new(ckpt))
                }
                Err(e) => ShimRpcResponse::Error {
                    message: e.to_string(),
                },
            }
        }
        ShimRpcRequest::AbortAndRecoverParent => match driver.abort_and_recover_parent().await {
            Ok(ckpt) => ShimRpcResponse::Checkpoint(Box::new(ckpt)),
            Err(e) => ShimRpcResponse::Error {
                message: e.to_string(),
            },
        },
        ShimRpcRequest::ResumeBranch {
            saved_checkpoint,
            branch_capsule_id,
            branch_workspace_dir,
            branch_home_dir,
            container,
            fork_key,
        } => {
            if let Some(target) = container {
                *container_target.lock().unwrap_or_else(|e| e.into_inner()) = Some(target);
            }
            let branch = BranchContext {
                capsule_id: branch_capsule_id,
                epoch: cfg.epoch,
                workspace_dir: branch_workspace_dir,
                home_dir: branch_home_dir,
            };
            match driver.resume(&saved_checkpoint, &branch).await {
                Ok(sess) => {
                    if let Some(fork_key) = fork_key {
                        ring.lock().unwrap_or_else(|e| e.into_inner()).push(
                            &cfg.namespace,
                            &cfg.capsule_id,
                            cfg.epoch,
                            KaryonEventPayload::ForkReady {
                                fork_key,
                                child_id: branch.capsule_id,
                            },
                        );
                    }
                    ShimRpcResponse::Resumed(Box::new(sess))
                }
                Err(e) => ShimRpcResponse::Error {
                    message: e.to_string(),
                },
            }
        }
        ShimRpcRequest::Exec {
            program,
            args,
            cwd,
            env,
            container,
        } => {
            if let Some(target) = container {
                #[cfg(target_os = "linux")]
                {
                    let result: Result<_, NodeError> = async {
                        let governed = load_governed_broker_env(&cfg.shim_dir)?;
                        let req = target.exec_request_with_managed(
                            program,
                            args,
                            cwd.map(|p| p.to_string_lossy().into_owned()),
                            env,
                            &governed,
                        )?;
                        let cg = karyon_substrate::CgroupV2Controller::open_strict(
                            &target.cgroup_slice,
                        )?;
                        Ok(karyon_substrate::exec_entered_via_init_bounded(
                            &target.init_binary,
                            &cg,
                            &target.to_container_info(),
                            &req,
                        )
                        .await?)
                    }
                    .await;
                    return match result {
                        Ok(out) => ShimRpcResponse::ExecOutput {
                            exit_code: out.exit_code,
                            stdout: out.stdout,
                            stderr: out.stderr,
                        },
                        Err(e) => ShimRpcResponse::Error {
                            message: e.to_string(),
                        },
                    };
                }
                #[cfg(not(target_os = "linux"))]
                {
                    let _ = target;
                    return ShimRpcResponse::Error {
                        message: "Capsule container entry requires Linux".into(),
                    };
                }
            }
            let workdir = cwd.unwrap_or_else(|| cfg.workspace_dir.clone());
            match tokio::process::Command::new(&program)
                .args(&args)
                .current_dir(&workdir)
                .env("HOME", &cfg.home_dir)
                .envs(&env)
                .output()
                .await
            {
                Ok(out) => ShimRpcResponse::ExecOutput {
                    exit_code: out.status.code().unwrap_or(-1),
                    stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
                    stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
                },
                Err(e) => ShimRpcResponse::Error {
                    message: format!("exec '{program}' failed: {e}"),
                },
            }
        }
        ShimRpcRequest::OpenPty {
            program,
            args,
            cols,
            rows,
            env,
            container,
        } => {
            match replace_active_pty(
                active_pty.clone(),
                program,
                args,
                cfg.workspace_dir.clone(),
                cols,
                rows,
                env,
                container,
                &cfg.shim_dir,
            )
            .await
            {
                Ok(child_pid) => ShimRpcResponse::PtyOpened {
                    cols,
                    rows,
                    child_pid,
                },
                Err(e) => ShimRpcResponse::Error {
                    message: e.to_string(),
                },
            }
        }
        ShimRpcRequest::ClosePty => match close_active_pty(active_pty.clone()).await {
            Ok(()) => ShimRpcResponse::Ok,
            Err(e) => ShimRpcResponse::Error {
                message: e.to_string(),
            },
        },
        ShimRpcRequest::PtyWrite { data } => {
            match operate_pty(active_pty.clone(), move |pty| {
                pty.ok_or_else(no_active_pty)?.write_bytes(&data)
            })
            .await
            {
                Ok(()) => ShimRpcResponse::Ok,
                Err(e) => ShimRpcResponse::Error {
                    message: e.to_string(),
                },
            }
        }
        ShimRpcRequest::PtyResize { cols, rows } => {
            match operate_pty(active_pty.clone(), move |pty| {
                pty.ok_or_else(no_active_pty)?.resize(cols, rows)
            })
            .await
            {
                Ok(()) => ShimRpcResponse::Ok,
                Err(e) => ShimRpcResponse::Error {
                    message: e.to_string(),
                },
            }
        }
        ShimRpcRequest::PtyRead {
            max_bytes,
            timeout_ms,
        } => {
            match operate_pty(active_pty.clone(), move |pty| {
                Ok(pty
                    .ok_or_else(no_active_pty)?
                    .read_available(max_bytes, timeout_ms))
            })
            .await
            {
                Ok((data, eof)) => ShimRpcResponse::PtyData { data, eof },
                Err(e) => ShimRpcResponse::Error {
                    message: e.to_string(),
                },
            }
        }
        ShimRpcRequest::ReadEvents { after_seq } => {
            let evs = ring.lock().unwrap_or_else(|e| e.into_inner()).read_since(
                after_seq,
                &cfg.namespace,
                &cfg.capsule_id,
                cfg.epoch,
            );
            ShimRpcResponse::Events(evs)
        }
        ShimRpcRequest::Shutdown => {
            let finished = {
                let mut state = active_turn.lock().await;
                state.shutting_down = true;
                if let Some(cancel) = state.cancel_tx.take() {
                    let _ = cancel.send(());
                }
                state.running.then(|| state.notify.clone().notified_owned())
            };
            if let Some(finished) = finished {
                finished.await;
            }
            let _ = shutdown_tx.send(true);
            ShimRpcResponse::Ok
        }
    }
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

#[cfg(target_os = "linux")]
use entered::{EnteredGuestCleanup, spawn_entered_streaming_process};

#[cfg(target_os = "linux")]
mod entered {
    use super::ContainerExecTarget;
    use karyon_drivers::DriverError;
    use karyon_drivers::manifest::{SpawnedTurnProcess, TurnLaunchSpec};
    use karyon_substrate::{
        CapsuleEnterConfig, CapsuleEnterMode, CgroupV2Controller, INTERNAL_CAPSULE_ENTER_ARG,
    };
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs::{self, File};
    use std::io;
    use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::fs::MetadataExt;
    use std::path::{Path, PathBuf};
    use std::process::Stdio;
    use std::time::{Duration, Instant};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::unix::pipe;

    fn fd_path(fd: &impl AsRawFd) -> PathBuf {
        PathBuf::from(format!("/proc/self/fd/{}", fd.as_raw_fd()))
    }

    fn same_process(pid: u32, dir: &File) -> bool {
        fs::metadata(format!("/proc/{pid}"))
            .ok()
            .zip(dir.metadata().ok())
            .is_some_and(|(live, pinned)| live.ino() == pinned.ino() && live.dev() == pinned.dev())
    }

    #[derive(Debug)]
    pub(super) struct EnteredGuestCleanup {
        guest_pid: u32,
        proc_dir: Option<File>,
        pid1_host: u32,
        pid_ns_inode: u64,
        cgroup_procs: PathBuf,
        output_pipes: Vec<OwnedFd>,
        pty_device: Option<(u64, u64)>,
    }

    impl EnteredGuestCleanup {
        fn new(target: &ContainerExecTarget, guest_pid: u32) -> io::Result<Self> {
            if guest_pid <= 1 || guest_pid == target.pid1_host || guest_pid > i32::MAX as u32 {
                return Err(io::Error::other("invalid entered guest PID"));
            }
            Ok(Self {
                guest_pid,
                proc_dir: None,
                pid1_host: target.pid1_host,
                pid_ns_inode: target.pid_ns_inode,
                cgroup_procs: Path::new("/sys/fs/cgroup")
                    .join(&target.cgroup_slice)
                    .join(&target.capsule_id)
                    .join("cgroup.procs"),
                output_pipes: Vec::new(),
                pty_device: None,
            })
        }

        fn pin(target: &ContainerExecTarget, guest_pid: u32) -> io::Result<Self> {
            let mut cleanup = Self::new(target, guest_pid)?;
            let dir = File::open(format!("/proc/{guest_pid}"))?;
            if fs::metadata(fd_path(&dir).join("ns/pid"))?.ino() != target.pid_ns_inode {
                return Err(io::Error::other("entered guest PID namespace changed"));
            }
            cleanup.proc_dir = Some(dir);
            Ok(cleanup)
        }

        pub(super) fn after_pty_spawn(
            target: &ContainerExecTarget,
            guest_pid: u32,
            wrapper_pid: u32,
            slave: &File,
        ) -> io::Result<Self> {
            let mut cleanup = Self::new(target, guest_pid)?;
            let metadata = slave.metadata()?;
            cleanup.pty_device = Some((metadata.dev(), metadata.ino()));
            // The substrate has already released the barrier. A short-lived command
            // can have exited with output still buffered on the master. Only pin a
            // live child of this particular wrapper; a recycled PID is unrelated.
            let pin = || -> io::Result<Option<File>> {
                let dir = File::open(format!("/proc/{guest_pid}"))?;
                let base = fd_path(&dir);
                let ns = fs::metadata(base.join("ns/pid"))?;
                let (parent, _) = process_family(&base)?;
                Ok((ns.ino() == target.pid_ns_inode && parent == wrapper_pid).then_some(dir))
            };
            cleanup.proc_dir = match pin() {
                Ok(dir) => dir,
                Err(e) if e.kind() == io::ErrorKind::NotFound => None,
                Err(e) => return Err(e),
            };
            Ok(cleanup)
        }

        /// Inspect a snapshot before signaling any leader, so reparenting cannot hide
        /// children in their own sessions. Repeat to catch processes forked during the scan.
        pub(super) fn kill_and_reap(&self) {
            let deadline = Instant::now() + Duration::from_secs(1);
            let pipes: Vec<_> = self
                .output_pipes
                .iter()
                .filter_map(|fd| fs::read_link(fd_path(fd)).ok())
                .collect();
            let mut victims: BTreeMap<u32, File> = BTreeMap::new();
            loop {
                victims.retain(|pid, dir| same_process(*pid, dir));
                let mut selected: BTreeSet<u32> = victims.keys().copied().collect();
                let mut members = Vec::new();
                let procs = fs::read_to_string(&self.cgroup_procs).unwrap_or_default();
                for pid in procs
                    .split_whitespace()
                    .filter_map(|p| p.parse::<u32>().ok())
                {
                    if pid <= 1 || pid == self.pid1_host || pid > i32::MAX as u32 {
                        continue;
                    }
                    let Ok(dir) = File::open(format!("/proc/{pid}")) else {
                        continue;
                    };
                    let base = fd_path(&dir);
                    if !fs::metadata(base.join("ns/pid"))
                        .is_ok_and(|ns| ns.ino() == self.pid_ns_inode)
                    {
                        continue;
                    }
                    let Ok((parent, session)) = process_family(&base) else {
                        continue;
                    };
                    let root_alive = self
                        .proc_dir
                        .as_ref()
                        .is_some_and(|root| same_process(self.guest_pid, root));
                    let session_valid = root_alive
                        || fs::metadata(format!("/proc/{}", self.guest_pid))
                            .is_err_and(|e| e.kind() == io::ErrorKind::NotFound);
                    let owns_pipe = || {
                        !pipes.is_empty()
                            && fs::read_dir(base.join("fd")).is_ok_and(|fds| {
                                fds.flatten()
                                    .filter_map(|fd| fs::read_link(fd.path()).ok())
                                    .any(|link| pipes.contains(&link))
                            })
                    };
                    let owns_terminal = || {
                        self.pty_device.is_some_and(|identity| {
                            session == self.guest_pid
                                && fs::read_dir(base.join("fd")).is_ok_and(|fds| {
                                    fds.flatten().any(|fd| {
                                        fs::metadata(fd.path())
                                            .is_ok_and(|m| (m.dev(), m.ino()) == identity)
                                    })
                                })
                        })
                    };
                    if (pid == self.guest_pid && root_alive)
                        || (session_valid
                            && session == self.guest_pid
                            && (self.proc_dir.is_some() || owns_terminal()))
                        || owns_pipe()
                    {
                        selected.insert(pid);
                    }
                    members.push((pid, parent, dir));
                }
                loop {
                    let before = selected.len();
                    for (pid, parent, _) in &members {
                        if selected.contains(parent) {
                            selected.insert(*pid);
                        }
                    }
                    if selected.len() == before {
                        break;
                    }
                }
                for (pid, _, dir) in members {
                    if selected.contains(&pid) {
                        victims.insert(pid, dir);
                    }
                }
                for (pid, dir) in &victims {
                    // Pin the signal target first, then ensure it is the same procfs
                    // entry whose namespace and relationship we checked.
                    // SAFETY: pidfd_open takes a PID and zero flags and creates an fd.
                    let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, *pid, 0) };
                    if raw < 0 {
                        continue;
                    }
                    // SAFETY: A successful pidfd_open returned an owned descriptor.
                    let pidfd = unsafe { OwnedFd::from_raw_fd(raw as i32) };
                    if same_process(*pid, dir) {
                        // SAFETY: SIGKILL is directed only at the verified pidfd.
                        unsafe {
                            libc::syscall(
                                libc::SYS_pidfd_send_signal,
                                pidfd.as_raw_fd(),
                                libc::SIGKILL,
                                std::ptr::null::<libc::siginfo_t>(),
                                0,
                            );
                        }
                    }
                }
                if victims.is_empty() || Instant::now() >= deadline {
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        }
    }

    fn process_family(base: &Path) -> io::Result<(u32, u32)> {
        // comm can contain non-UTF8 bytes, spaces and parentheses. The fields
        // after its final ')' are state, ppid, pgrp, and session.
        let bytes = fs::read(base.join("stat"))?;
        let stat = String::from_utf8_lossy(&bytes);
        let invalid = || io::Error::other("invalid proc stat");
        let mut fields = stat
            .rsplit_once(')')
            .ok_or_else(invalid)?
            .1
            .split_whitespace();
        let parent = fields
            .nth(1)
            .and_then(|s| s.parse().ok())
            .ok_or_else(invalid)?;
        let session = fields
            .nth(1)
            .and_then(|s| s.parse().ok())
            .ok_or_else(invalid)?;
        Ok((parent, session))
    }

    /// Called on the driver's blocking pool. Async pipe I/O bounds the entire handshake,
    /// including a configuration larger than the kernel pipe buffer.
    pub(super) fn spawn_entered_streaming_process(
        target: &ContainerExecTarget,
        spec: TurnLaunchSpec,
        governed: &BTreeMap<String, String>,
    ) -> Result<SpawnedTurnProcess, DriverError> {
        tokio::runtime::Handle::current()
            .block_on(spawn_entered(target, spec, governed))
            .map_err(|e| DriverError::TurnFailed(format!("capsule enter: {e}")))
    }

    async fn spawn_entered(
        target: &ContainerExecTarget,
        spec: TurnLaunchSpec,
        governed: &BTreeMap<String, String>,
    ) -> io::Result<SpawnedTurnProcess> {
        let cgroup =
            CgroupV2Controller::open_strict(&target.cgroup_slice).map_err(io::Error::other)?;
        let config = serde_json::to_vec(&CapsuleEnterConfig {
            mode: CapsuleEnterMode::Exec {
                target_pid1: target.pid1_host,
                expected_pid_ns_inode: target.pid_ns_inode,
                allow_guest_root: target.allow_guest_root,
                uid: target.uid,
                gid: target.gid,
                program: spec.program,
                args: spec.args,
                cwd: spec.cwd.to_string_lossy().into_owned(),
                env: target.merged_env_with_managed(spec.env, governed)?,
                pty_slave_fd: None,
            },
        })?;
        let (mut cfg_wr, cfg_rd) = pipe::pipe()?;
        let (pid_wr, mut pid_rd) = pipe::pipe()?;
        let (mut ack_wr, ack_rd) = pipe::pipe()?;
        let inherited = [
            cfg_rd.into_blocking_fd()?,
            pid_wr.into_blocking_fd()?,
            ack_rd.into_blocking_fd()?,
        ];
        let fds = inherited.each_ref().map(AsRawFd::as_raw_fd);
        let mut command = tokio::process::Command::new(&target.init_binary);
        command
            .env_clear()
            .arg(INTERNAL_CAPSULE_ENTER_ARG)
            .arg("--config-fd")
            .arg(fds[0].to_string())
            .arg("--c2p-fd")
            .arg(fds[1].to_string())
            .arg("--p2c-fd")
            .arg(fds[2].to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        // SAFETY: The post-fork callback runs only async-signal-safe fd operations.
        unsafe {
            command.pre_exec(move || {
                if libc::syscall(
                    libc::SYS_close_range,
                    3u32,
                    u32::MAX,
                    libc::CLOSE_RANGE_CLOEXEC,
                ) < 0
                {
                    return Err(io::Error::last_os_error());
                }
                for fd in fds {
                    if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                        return Err(io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }
        let mut child = command.spawn()?;
        drop(inherited);
        let handshake = async {
            cfg_wr.write_all(&config).await?;
            drop(cfg_wr);
            let guest_pid = pid_rd.read_u32_le().await?;
            let mut cleanup = EnteredGuestCleanup::pin(target, guest_pid)?;
            cleanup.output_pipes = [
                child.stdout.as_ref().map(AsFd::as_fd),
                child.stderr.as_ref().map(AsFd::as_fd),
            ]
            .into_iter()
            .flatten()
            .map(|fd| fd.try_clone_to_owned())
            .collect::<io::Result<_>>()?;
            cgroup
                .enroll_pid(&target.capsule_id, guest_pid)
                .map_err(io::Error::other)?;
            ack_wr.write_all(&[0xA1]).await?;
            Ok::<_, io::Error>(cleanup)
        };
        let result = tokio::time::timeout(Duration::from_secs(10), handshake)
            .await
            .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()));
        drop(ack_wr);
        match result {
            Ok(cleanup) => Ok(SpawnedTurnProcess {
                child,
                on_terminate: Some(Box::new(move || cleanup.kill_and_reap())),
            }),
            Err(error) => {
                // Closing the enrollment pipe also releases any not-yet-enrolled guest.
                let _ = child.kill().await;
                let _ = child.wait().await;
                Err(error)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[tokio::test]
    async fn recover_turn_never_returns_another_requests_result() {
        let active = tokio::sync::Mutex::new(ActiveTurnState {
            request_id: Some("original".into()),
            running: true,
            ..Default::default()
        });
        let wait = wait_for_turn(&active, Some("original"), 5_000);
        tokio::pin!(wait);
        tokio::select! {
            biased;
            _ = &mut wait => panic!("the requested turn is still running"),
            _ = std::future::ready(()) => {}
        }
        // Another turn was accepted and finished before the waiter reacquired the lock.
        {
            let mut state = active.lock().await;
            state.running = false;
            state.request_id = Some("next".into());
            state.last_result = Some(Err("next turn failed".into()));
            state.notify.notify_waiters();
        }
        assert!(matches!(wait.await, ShimRpcResponse::TurnOutcomeUnknown));
        assert!(matches!(
            wait_for_turn(&active, Some("next"), 50).await,
            ShimRpcResponse::Error { message } if message == "next turn failed"
        ));
        active.lock().await.request_id = None;
        assert!(matches!(
            wait_for_turn(&active, Some("next"), 50).await,
            ShimRpcResponse::TurnOutcomeUnknown
        ));
    }

    #[test]
    fn legacy_start_turn_has_no_recovery_identity() {
        let request: ShimRpcRequest = serde_json::from_value(serde_json::json!({
            "op": "startTurn",
            "prompt": "test",
            "extra_env": {},
            "wait_for_completion": true,
            "use_subprocess": true
        }))
        .expect("legacy StartTurn");
        assert!(matches!(
            request,
            ShimRpcRequest::StartTurn {
                request_id: None,
                ..
            }
        ));
    }

    #[test]
    fn governed_broker_env_overrides_capsule_and_command_env() {
        let governed = BTreeMap::from([
            ("OPENAI_BASE_URL".into(), "http://198.18.0.1/v1".into()),
            ("ANTHROPIC_BASE_URL".into(), "http://198.18.0.1".into()),
            ("OPENAI_API_KEY".into(), "kry_cap_example".into()),
        ]);
        let mut base_env: BTreeMap<_, _> = governed
            .keys()
            .map(|key: &String| (key.clone(), "capsule override".into()))
            .collect();
        base_env.insert("HOME".into(), "/home/agent".into());
        base_env.insert("PATH".into(), "/controlled/bin".into());
        base_env.insert("CAPSULE_ONLY".into(), "kept".into());
        let target = ContainerExecTarget {
            init_binary: "/test/init".into(),
            cgroup_slice: "test".into(),
            capsule_id: "test".into(),
            pid1_host: 123,
            pid_ns_inode: 456,
            allow_guest_root: false,
            uid: 1000,
            gid: 1000,
            guest_cwd: "/workspace".into(),
            base_env,
        };
        let mut extra: BTreeMap<_, _> = governed
            .keys()
            .map(|key| (key.clone(), "command override".into()))
            .collect();
        extra.insert("HOME".into(), "/tmp".into());
        extra.insert("EXEC_ONLY".into(), "kept".into());

        let env = target
            .merged_env_with_managed(extra, &governed)
            .expect("merge");
        for (key, value) in governed {
            assert_eq!(env[&key], value);
        }
        assert_eq!(env["PATH"], "/controlled/bin");
        assert_eq!(env["HOME"], "/home/agent");
        assert_eq!(env["CAPSULE_ONLY"], "kept");
        assert_eq!(env["EXEC_ONLY"], "kept");
    }

    #[test]
    fn shim_rejects_tampered_governed_broker_env() {
        let dir = tempfile::tempdir().expect("shim directory");
        assert!(
            load_governed_broker_env(dir.path())
                .expect("missing file")
                .is_empty()
        );
        for (key, value, token_key) in [
            ("OPENAI_API_KEY", "sk-private", "OPENAI_API_KEY"),
            ("OPENAI_API_KEY", "kry_cap_has space", "OPENAI_API_KEY"),
            ("OPENAI_API_KEY", "kry_cap_ok", "MISSING"),
            ("LD_PRELOAD", "kry_cap_ok", "LD_PRELOAD"),
        ] {
            let content = serde_json::json!({
                "env": { (key): value },
                "token_env_keys": [token_key],
            });
            fs::write(dir.path().join(BROKER_ENV_FILENAME), content.to_string()).expect("write");
            assert!(load_governed_broker_env(dir.path()).is_err());
        }
    }

    #[cfg(unix)]
    #[test]
    fn native_shim_requires_container_before_dispatching_any_guest_command() {
        let cache = Mutex::new(None);
        for mut request in [
            ShimRpcRequest::StartTurn {
                request_id: None,
                prompt: String::new(),
                model: None,
                write_file: None,
                extra_env: BTreeMap::new(),
                agent_args: vec![],
                override_args: None,
                timeout_ms: None,
                container: None,
                wait_for_completion: false,
                use_subprocess: true,
            },
            ShimRpcRequest::Exec {
                program: String::new(),
                args: vec![],
                cwd: None,
                env: BTreeMap::new(),
                container: None,
            },
            ShimRpcRequest::OpenPty {
                program: String::new(),
                args: vec![],
                cols: 80,
                rows: 24,
                env: BTreeMap::new(),
                container: None,
            },
        ] {
            assert!(bind_request_target(&mut request, &cache, true).is_err());
            assert!(bind_request_target(&mut request, &cache, false).is_ok());
        }
        assert!(bind_request_target(&mut ShimRpcRequest::Status, &cache, true).is_ok());
    }

    #[test]
    fn shim_socket_path_limit_counts_encoded_bytes() {
        let mut path = "é".repeat(53);
        path.push('a');
        assert!(validate_unix_socket_path(Path::new(&path)).is_ok());
        path.push('b');
        let error = validate_unix_socket_path(Path::new(&path)).expect_err("108 bytes");
        let NodeError::Shim(message) = error else {
            panic!("expected a shim error, got {error}");
        };
        for detail in [
            "108 bytes",
            "UNIX_PATH_MAX",
            "107 bytes",
            "shorter --state-dir",
        ] {
            assert!(message.contains(detail), "{message}");
        }
    }

    #[test]
    fn state_dir_leaves_room_for_generated_capsule_socket() {
        assert!(validate_state_dir_for_shims(Path::new("/var/tmp/kv/r1/s")).is_ok());
        let mut dir = "s".repeat(LINUX_UNIX_PATH_MAX_BYTES - SHIM_SOCK_SUFFIX_BYTES);
        assert!(validate_state_dir_for_shims(Path::new(&dir)).is_ok());
        dir.push('s');
        assert!(validate_state_dir_for_shims(Path::new(&dir)).is_err());
    }
}
