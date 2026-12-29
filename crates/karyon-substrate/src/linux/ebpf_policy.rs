//! Pure-Rust global Linux kernel eBPF cgroup socket firewall & transparent Broker/Hub redirector
//! (`BPF_PROG_TYPE_CGROUP_SOCK_ADDR`: `BPF_CGROUP_INET4_CONNECT` + `BPF_CGROUP_UDP4_SENDMSG`).
//!
//! Zero clang/LLVM/bpf-linker build dependency: emits verified Linux eBPF instructions directly,
//! attaches ONE global program pair to `/sys/fs/cgroup/karyon.slice`, and enforces per-Capsule
//! allowlists, DNS TTL expiry (`bpf_ktime_get_ns`), IMDS/unapproved-IP `-EPERM` drops, and
//! transparent `connect()` steering via `BPF_MAP_TYPE_HASH` keyed by kernel `cgroup_id` (`st_ino`).

use crate::SubstrateError;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::ffi::CString;
use std::fs::OpenOptions;
use std::io;
use std::mem;
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

// Linux `<linux/bpf.h>` syscall commands
const BPF_MAP_CREATE: libc::c_long = 0;
const BPF_MAP_LOOKUP_ELEM: libc::c_long = 1;
const BPF_MAP_UPDATE_ELEM: libc::c_long = 2;
const BPF_MAP_DELETE_ELEM: libc::c_long = 3;
const BPF_PROG_LOAD: libc::c_long = 5;
const BPF_OBJ_PIN: libc::c_long = 6;
const BPF_PROG_ATTACH: libc::c_long = 8;
const BPF_PROG_DETACH: libc::c_long = 9;
const BPF_LINK_CREATE: libc::c_long = 28;

/// Standard Linux `bpffs` filesystem magic (`BPF_FS_MAGIC`).
const BPF_FS_MAGIC: i64 = 0xCAFE_4A11;

/// Default bpffs root directory for pinned per-Capsule eBPF links (`O1`).
pub const KARYON_BPFFS_ROOT: &str = "/sys/fs/bpf/karyon";

/// Computes the deterministic bpffs pin directory for a Capsule's eBPF links (`O1`).
pub fn ebpf_pin_dir_for_capsule(capsule_id: &str) -> PathBuf {
    let safe: String = capsule_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    Path::new(KARYON_BPFFS_ROOT).join(safe)
}

/// Returns `true` when `/sys/fs/bpf` is mounted as `bpffs`.
pub fn is_bpffs_mounted() -> bool {
    rustix::fs::statfs(Path::new("/sys/fs/bpf"))
        .map(|st| st.f_type == BPF_FS_MAGIC)
        .unwrap_or(false)
}

fn bpf_obj_pin(fd: RawFd, pin_path: &Path) -> Result<(), SubstrateError> {
    use std::os::unix::ffi::OsStrExt;
    let cpath = CString::new(pin_path.as_os_str().as_bytes())
        .map_err(|_| SubstrateError::Isolation("invalid bpffs pin path".into()))?;
    let mut attr = BpfAttrBuf::zeroed();
    attr.write_u64(0, cpath.as_ptr() as u64);
    attr.write_u32(8, fd as u32);
    bpf_syscall(BPF_OBJ_PIN, &mut attr, 24).map_err(|e| {
        SubstrateError::Isolation(format!(
            "bpf(BPF_OBJ_PIN, '{}') failed: {e}",
            pin_path.display()
        ))
    })?;
    Ok(())
}

// Map types
const BPF_MAP_TYPE_HASH: u32 = 1;
const BPF_MAP_TYPE_ARRAY: u32 = 2;

// Program & attach types
const BPF_PROG_TYPE_CGROUP_SOCK_ADDR: u32 = 18;
const BPF_CGROUP_INET4_CONNECT: u32 = 10;
const BPF_CGROUP_UDP4_SENDMSG: u32 = 14;
const BPF_F_ALLOW_MULTI: u32 = 1 << 1;

// eBPF helpers
const BPF_FUNC_MAP_LOOKUP_ELEM: i32 = 1;
const BPF_FUNC_KTIME_GET_NS: i32 = 5;
const BPF_FUNC_GET_CURRENT_CGROUP_ID: i32 = 80;

// eBPF opcodes
const BPF_LD: u8 = 0x00;
const BPF_LDX: u8 = 0x01;
const BPF_ST: u8 = 0x02;
const BPF_STX: u8 = 0x03;
const BPF_ALU: u8 = 0x04;
const BPF_JMP: u8 = 0x05;
const BPF_ALU64: u8 = 0x07;

const BPF_W: u8 = 0x00;
const BPF_DW: u8 = 0x18;
const BPF_IMM: u8 = 0x00;
const BPF_MEM: u8 = 0x60;
const BPF_ATOMIC: u8 = 0xc0;

const BPF_K: u8 = 0x00;
const BPF_X: u8 = 0x08;

const BPF_ADD: u8 = 0x00;
const BPF_AND: u8 = 0x50;
const BPF_MOV: u8 = 0xb0;

const BPF_JA: u8 = 0x00;
const BPF_JEQ: u8 = 0x10;
const BPF_JGT: u8 = 0x20;
const BPF_JNE: u8 = 0x50;
const BPF_CALL: u8 = 0x80;
const BPF_EXIT: u8 = 0x90;

const BPF_PSEUDO_MAP_FD: u8 = 1;

#[repr(C)]
#[derive(Clone, Copy, Debug)]
struct BpfInsn {
    code: u8,
    regs: u8, // low nibble = dst_reg, high nibble = src_reg
    off: i16,
    imm: i32,
}

impl BpfInsn {
    const fn new(code: u8, dst: u8, src: u8, off: i16, imm: i32) -> Self {
        Self {
            code,
            regs: (dst & 0x0F) | ((src & 0x0F) << 4),
            off,
            imm,
        }
    }
}

/// Kernel `bpf_attr` union buffer (160 bytes covers all Linux 5.x–6.x bpf_attr variants).
#[repr(C, align(8))]
struct BpfAttrBuf([u8; 160]);

impl BpfAttrBuf {
    fn zeroed() -> Self {
        Self([0u8; 160])
    }

    fn write_u32(&mut self, offset: usize, val: u32) {
        self.0[offset..offset + 4].copy_from_slice(&val.to_ne_bytes());
    }

    fn write_u64(&mut self, offset: usize, val: u64) {
        self.0[offset..offset + 8].copy_from_slice(&val.to_ne_bytes());
    }
}

fn bpf_syscall(cmd: libc::c_long, attr: &mut BpfAttrBuf, size: usize) -> Result<i64, io::Error> {
    // SAFETY: `attr` is 8-byte aligned kernel `union bpf_attr` buffer of `size` bytes.
    let rc = unsafe { libc::syscall(libc::SYS_bpf, cmd, attr.0.as_mut_ptr(), size) };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(rc as i64)
    }
}

fn create_bpf_map(
    map_type: u32,
    key_size: u32,
    value_size: u32,
    max_entries: u32,
) -> Result<OwnedFd, SubstrateError> {
    let mut attr = BpfAttrBuf::zeroed();
    attr.write_u32(0, map_type);
    attr.write_u32(4, key_size);
    attr.write_u32(8, value_size);
    attr.write_u32(12, max_entries);
    let fd = bpf_syscall(BPF_MAP_CREATE, &mut attr, 48).map_err(|e| {
        SubstrateError::Isolation(format!("bpf(BPF_MAP_CREATE, type={map_type}) failed: {e}"))
    })? as RawFd;
    // SAFETY: Kernel returned a newly allocated BPF map file descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn bpf_map_update<K, V>(map_fd: RawFd, key: &K, val: &V) -> Result<(), SubstrateError> {
    let mut attr = BpfAttrBuf::zeroed();
    attr.write_u32(0, map_fd as u32);
    attr.write_u64(8, (key as *const K) as u64);
    attr.write_u64(16, (val as *const V) as u64);
    attr.write_u64(24, 0); // BPF_ANY
    bpf_syscall(BPF_MAP_UPDATE_ELEM, &mut attr, 32)
        .map_err(|e| SubstrateError::Isolation(format!("bpf(BPF_MAP_UPDATE_ELEM) failed: {e}")))?;
    Ok(())
}

fn bpf_map_delete<K>(map_fd: RawFd, key: &K) -> Result<(), SubstrateError> {
    let mut attr = BpfAttrBuf::zeroed();
    attr.write_u32(0, map_fd as u32);
    attr.write_u64(8, (key as *const K) as u64);
    match bpf_syscall(BPF_MAP_DELETE_ELEM, &mut attr, 16) {
        Ok(_) => Ok(()),
        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => Ok(()),
        Err(e) => Err(SubstrateError::Isolation(format!(
            "bpf(BPF_MAP_DELETE_ELEM) failed: {e}"
        ))),
    }
}

fn bpf_map_lookup<K, V: Default>(map_fd: RawFd, key: &K) -> Result<Option<V>, SubstrateError> {
    let mut val = V::default();
    let mut attr = BpfAttrBuf::zeroed();
    attr.write_u32(0, map_fd as u32);
    attr.write_u64(8, (key as *const K) as u64);
    attr.write_u64(16, (&mut val as *mut V) as u64);
    match bpf_syscall(BPF_MAP_LOOKUP_ELEM, &mut attr, 24) {
        Ok(_) => Ok(Some(val)),
        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => Ok(None),
        Err(e) => Err(SubstrateError::Isolation(format!(
            "bpf(BPF_MAP_LOOKUP_ELEM) failed: {e}"
        ))),
    }
}

fn load_cgroup_sock_addr_prog(
    expected_attach_type: u32,
    insns: &[BpfInsn],
) -> Result<OwnedFd, SubstrateError> {
    let license = CString::new("GPL").map_err(|_| SubstrateError::Isolation("invalid license".into()))?;
    let mut log_buf = vec![0u8; 65536];
    let mut attr = BpfAttrBuf::zeroed();
    // struct bpf_attr anonymous prog_load layout (Linux uapi/linux/bpf.h):
    // 0: prog_type (u32), 4: insn_cnt (u32), 8: insns (u64), 16: license (u64),
    // 24: log_level (u32), 28: log_size (u32), 32: log_buf (u64), 40: kern_version (u32),
    // 44: prog_flags (u32), 48: prog_name ([16]u8), 64: prog_ifindex (u32), 68: expected_attach_type (u32)
    attr.write_u32(0, BPF_PROG_TYPE_CGROUP_SOCK_ADDR);
    attr.write_u32(4, insns.len() as u32);
    attr.write_u64(8, insns.as_ptr() as u64);
    attr.write_u64(16, license.as_ptr() as u64);
    attr.write_u32(24, 1); // log_level = 1 on error
    attr.write_u32(28, log_buf.len() as u32);
    attr.write_u64(32, log_buf.as_mut_ptr() as u64);
    attr.write_u32(68, expected_attach_type);

    match bpf_syscall(BPF_PROG_LOAD, &mut attr, 128) {
        Ok(fd) => {
            // SAFETY: Kernel returned a verified BPF program FD.
            Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
        }
        Err(e) => {
            let end = log_buf.iter().position(|&b| b == 0).unwrap_or(log_buf.len());
            let verifier_log = String::from_utf8_lossy(&log_buf[..end]);
            Err(SubstrateError::Isolation(format!(
                "bpf(BPF_PROG_LOAD, attach={expected_attach_type}) failed ({e}): {verifier_log}"
            )))
        }
    }
}

fn attach_prog_to_cgroup(
    cgroup_fd: RawFd,
    prog_fd: RawFd,
    attach_type: u32,
) -> Result<Option<OwnedFd>, SubstrateError> {
    // Prefer Linux 5.7+ `BPF_LINK_CREATE`: returns a kernel FD that auto-detaches the eBPF
    // program from the cgroup immediately when closed (even on SIGKILL or process crash!).
    let mut link_attr = BpfAttrBuf::zeroed();
    link_attr.write_u32(0, prog_fd as u32);
    link_attr.write_u32(4, cgroup_fd as u32);
    link_attr.write_u32(8, attach_type);
    link_attr.write_u32(12, 0);
    if let Ok(link_fd) = bpf_syscall(BPF_LINK_CREATE, &mut link_attr, 48) {
        // SAFETY: Kernel returned a valid owned `bpf_link` file descriptor.
        return Ok(Some(unsafe { OwnedFd::from_raw_fd(link_fd as RawFd) }));
    }

    // Fallback for older kernels without cgroup `bpf_link` support
    let mut attr = BpfAttrBuf::zeroed();
    attr.write_u32(0, cgroup_fd as u32);
    attr.write_u32(4, prog_fd as u32);
    attr.write_u32(8, attach_type);
    attr.write_u32(12, BPF_F_ALLOW_MULTI);
    bpf_syscall(BPF_PROG_ATTACH, &mut attr, 32).map_err(|e| {
        SubstrateError::Isolation(format!(
            "bpf(BPF_PROG_ATTACH, attach_type={attach_type}) failed: {e}"
        ))
    })?;
    Ok(None)
}

fn detach_prog_from_cgroup(cgroup_fd: RawFd, prog_fd: RawFd, attach_type: u32) {
    let mut attr = BpfAttrBuf::zeroed();
    attr.write_u32(0, cgroup_fd as u32);
    attr.write_u32(4, prog_fd as u32);
    attr.write_u32(8, attach_type);
    let _ = bpf_syscall(BPF_PROG_DETACH, &mut attr, 16);
}

/// Per-Capsule policy value stored in kernel `policy_map` (keyed by `cgroup_id: u64`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CapsuleNetPolicy {
    /// Bit 0 (`1`): enforce default-deny egress; Bit 1 (`2`): allow host DNS `(gateway_ip, dns_port)`.
    pub flags: u32,
    /// Capsule's assigned IPv4 in network byte order.
    pub capsule_ip_be: u32,
    /// Host gateway IPv4 in network byte order (permitted for controlled DNS).
    pub gateway_ip_be: u32,
    /// Controlled DNS port in network byte order (`u16::to_be(port) as u32`).
    pub dns_port_be: u32,
}

impl CapsuleNetPolicy {
    pub fn default_deny_with_dns(
        capsule_ip: Ipv4Addr,
        gateway_ip: Ipv4Addr,
        dns_port: u16,
    ) -> Self {
        Self {
            flags: 0x3,
            capsule_ip_be: u32::from_ne_bytes(capsule_ip.octets()),
            gateway_ip_be: u32::from_ne_bytes(gateway_ip.octets()),
            dns_port_be: u32::from(dns_port.to_be()),
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
struct AllowedIpKey {
    cgroup_id: u64,
    dst_ip_be: u32,
    _pad: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct AllowedIpVal {
    /// Monotonic kernel deadline (`CLOCK_MONOTONIC` ns). `0` means no expiry.
    expires_at_ns: u64,
    /// Non-zero `steer_port_be` triggers transparent kernel `user_ip4`/`user_port` rewrite!
    steer_ip_be: u32,
    steer_port_be: u32,
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct EbpfPolicyStats {
    pub allowed_total: u64,
    pub dropped_total: u64,
    pub steered_total: u64,
}

/// Returns the kernel `cgroup_id` (`st_ino` on cgroup v2) matching `bpf_get_current_cgroup_id()`.
pub fn cgroup_inode_id(cgroup_dir: &Path) -> Result<u64, SubstrateError> {
    let meta = std::fs::metadata(cgroup_dir)?;
    Ok(meta.ino())
}

/// Returns current Linux `CLOCK_MONOTONIC` nanoseconds matching `bpf_ktime_get_ns()`.
pub fn kernel_monotonic_ns() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: Valid `timespec` pointer for `CLOCK_MONOTONIC`.
    unsafe {
        libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts);
    }
    (ts.tv_sec.max(0) as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(ts.tv_nsec.max(0) as u64)
}

/// Emits verified Linux eBPF bytecode for `cgroup/connect4` and `cgroup/sendmsg4`:
/// 1. Lookup `cgroup_id` in `policy_map`; if absent -> ALLOW (host unaffected).
/// 2. If `ctx->user_ip4` is loopback (`127.0.0.0/8`) -> ALLOW.
/// 3. If `ctx->user_ip4 == policy.gateway_ip_be && ctx->user_port == policy.dns_port_be` -> ALLOW.
/// 4. Lookup `(cgroup_id, ctx->user_ip4)` in `allowed_ips_map`:
///    - Missing -> increment `stats_map[1]` (`dropped_total`) & return `0` (`-EPERM`!).
///    - Present -> if `expires_at_ns != 0 && ktime_get_ns() > expires_at_ns` -> DROP (`-EPERM`!).
///    - If `steer_port_be != 0` -> rewrite `ctx->user_ip4 = steer_ip_be`, `ctx->user_port = steer_port_be`, increment `stats_map[2]`.
///    - Increment `stats_map[0]` & return `1` (ALLOW!).
fn assemble_cgroup_egress_prog(
    policy_map_fd: RawFd,
    allowed_map_fd: RawFd,
    stats_map_fd: RawFd,
) -> Vec<BpfInsn> {
    let mut p: Vec<BpfInsn> = Vec::with_capacity(96);

    // Helper closures to keep bytecode emission crystal-clear & exact
    let emit_ld_map_fd = |p: &mut Vec<BpfInsn>, dst: u8, fd: RawFd| {
        p.push(BpfInsn::new(
            BPF_LD | BPF_DW | BPF_IMM,
            dst,
            BPF_PSEUDO_MAP_FD,
            0,
            fd,
        ));
        p.push(BpfInsn::new(0, 0, 0, 0, 0));
    };

    // r6 = r1 (save struct bpf_sock_addr *ctx)
    p.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, 6, 1, 0, 0));

    // r0 = bpf_get_current_cgroup_id(); r7 = r0; *(u64 *)(r10 - 8) = r7
    p.push(BpfInsn::new(
        BPF_JMP | BPF_CALL,
        0,
        0,
        0,
        BPF_FUNC_GET_CURRENT_CGROUP_ID,
    ));
    p.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, 7, 0, 0, 0));
    p.push(BpfInsn::new(BPF_STX | BPF_DW | BPF_MEM, 10, 7, -8, 0));

    // r0 = bpf_map_lookup_elem(policy_map, r10 - 8)
    emit_ld_map_fd(&mut p, 1, policy_map_fd);
    p.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, 2, 10, 0, 0));
    p.push(BpfInsn::new(BPF_ALU64 | BPF_ADD | BPF_K, 2, 0, 0, -8));
    p.push(BpfInsn::new(
        BPF_JMP | BPF_CALL,
        0,
        0,
        0,
        BPF_FUNC_MAP_LOOKUP_ELEM,
    ));

    // if r0 == 0 -> jump to L_ALLOW_UNMANAGED (patched below)
    let j_unmanaged = p.len();
    p.push(BpfInsn::new(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 0, 0));

    // r8 = policy_ptr; r9 = *(u32 *)(r6 + 4) [ctx->user_ip4]
    p.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, 8, 0, 0, 0));
    p.push(BpfInsn::new(BPF_LDX | BPF_W | BPF_MEM, 9, 6, 4, 0));

    // Loopback check (127.0.0.0/8): on little-endian, first IPv4 octet is low byte (0xFF)
    p.push(BpfInsn::new(BPF_ALU | BPF_MOV | BPF_X, 1, 9, 0, 0));
    p.push(BpfInsn::new(BPF_ALU | BPF_AND | BPF_K, 1, 0, 0, 0xFF));
    let j_loopback = p.len();
    p.push(BpfInsn::new(BPF_JMP | BPF_JEQ | BPF_K, 1, 0, 0, 127));

    // Controlled DNS check: if user_ip4 == policy->gateway_ip_be (off 8) && user_port (r6+24) == policy->dns_port_be (off 12) -> ALLOW
    p.push(BpfInsn::new(BPF_LDX | BPF_W | BPF_MEM, 1, 8, 8, 0));
    let j_not_dns_ip = p.len();
    p.push(BpfInsn::new(BPF_JMP | BPF_JNE | BPF_X, 9, 1, 0, 0));
    p.push(BpfInsn::new(BPF_LDX | BPF_W | BPF_MEM, 2, 8, 12, 0));
    p.push(BpfInsn::new(BPF_LDX | BPF_W | BPF_MEM, 3, 6, 24, 0));
    let j_dns_ok = p.len();
    p.push(BpfInsn::new(BPF_JMP | BPF_JEQ | BPF_X, 3, 2, 0, 0));

    let l_check_allowed = p.len();
    p[j_not_dns_ip].off = (l_check_allowed - j_not_dns_ip - 1) as i16;

    // Build AllowedIpKey at fp-24: [u64 cgroup_id at -24, u32 dst_ip_be at -16, u32 0 at -12]
    p.push(BpfInsn::new(BPF_STX | BPF_DW | BPF_MEM, 10, 7, -24, 0));
    p.push(BpfInsn::new(BPF_STX | BPF_W | BPF_MEM, 10, 9, -16, 0));
    p.push(BpfInsn::new(BPF_ST | BPF_W | BPF_MEM, 10, 0, -12, 0));

    // r0 = bpf_map_lookup_elem(allowed_map, fp - 24)
    emit_ld_map_fd(&mut p, 1, allowed_map_fd);
    p.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, 2, 10, 0, 0));
    p.push(BpfInsn::new(BPF_ALU64 | BPF_ADD | BPF_K, 2, 0, 0, -24));
    p.push(BpfInsn::new(
        BPF_JMP | BPF_CALL,
        0,
        0,
        0,
        BPF_FUNC_MAP_LOOKUP_ELEM,
    ));

    // if r0 == 0 -> L_DROP
    let j_drop_missing = p.len();
    p.push(BpfInsn::new(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 0, 0));

    // r8 = AllowedIpVal *val
    p.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, 8, 0, 0, 0));

    // TTL check: r9 = *(u64 *)(r8 + 0) [expires_at_ns]; if r9 == 0 -> L_CHECK_STEER
    p.push(BpfInsn::new(BPF_LDX | BPF_DW | BPF_MEM, 9, 8, 0, 0));
    let j_no_ttl = p.len();
    p.push(BpfInsn::new(BPF_JMP | BPF_JEQ | BPF_K, 9, 0, 0, 0));

    // r0 = bpf_ktime_get_ns(); if r0 > r9 -> L_DROP (expired!)
    p.push(BpfInsn::new(
        BPF_JMP | BPF_CALL,
        0,
        0,
        0,
        BPF_FUNC_KTIME_GET_NS,
    ));
    let j_drop_expired = p.len();
    p.push(BpfInsn::new(BPF_JMP | BPF_JGT | BPF_X, 0, 9, 0, 0));

    let l_check_steer = p.len();
    p[j_no_ttl].off = (l_check_steer - j_no_ttl - 1) as i16;

    // Steer check: r1 = *(u32 *)(r8 + 12) [steer_port_be]; if r1 == 0 -> L_ALLOW_COUNT
    p.push(BpfInsn::new(BPF_LDX | BPF_W | BPF_MEM, 1, 8, 12, 0));
    let j_no_steer = p.len();
    p.push(BpfInsn::new(BPF_JMP | BPF_JEQ | BPF_K, 1, 0, 0, 0));

    // Transparent kernel connect() rewrite: ctx->user_ip4 (off 4) = steer_ip_be; ctx->user_port (off 24) = steer_port_be!
    p.push(BpfInsn::new(BPF_LDX | BPF_W | BPF_MEM, 2, 8, 8, 0));
    p.push(BpfInsn::new(BPF_STX | BPF_W | BPF_MEM, 6, 2, 4, 0));
    p.push(BpfInsn::new(BPF_STX | BPF_W | BPF_MEM, 6, 1, 24, 0));

    // Increment stats_map[2] (steered_total)
    p.push(BpfInsn::new(BPF_ST | BPF_W | BPF_MEM, 10, 0, -28, 2));
    emit_ld_map_fd(&mut p, 1, stats_map_fd);
    p.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, 2, 10, 0, 0));
    p.push(BpfInsn::new(BPF_ALU64 | BPF_ADD | BPF_K, 2, 0, 0, -28));
    p.push(BpfInsn::new(
        BPF_JMP | BPF_CALL,
        0,
        0,
        0,
        BPF_FUNC_MAP_LOOKUP_ELEM,
    ));
    let j_skip_steer_stat = p.len();
    p.push(BpfInsn::new(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 0, 0));
    p.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, 1, 0, 0, 1));
    p.push(BpfInsn::new(BPF_STX | BPF_DW | BPF_ATOMIC, 0, 1, 0, BPF_ADD as i32));

    let l_allow_count = p.len();
    p[j_no_steer].off = (l_allow_count - j_no_steer - 1) as i16;
    p[j_skip_steer_stat].off = (l_allow_count - j_skip_steer_stat - 1) as i16;
    p[j_loopback].off = (l_allow_count - j_loopback - 1) as i16;
    p[j_dns_ok].off = (l_allow_count - j_dns_ok - 1) as i16;

    // Increment stats_map[0] (allowed_total)
    p.push(BpfInsn::new(BPF_ST | BPF_W | BPF_MEM, 10, 0, -28, 0));
    emit_ld_map_fd(&mut p, 1, stats_map_fd);
    p.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, 2, 10, 0, 0));
    p.push(BpfInsn::new(BPF_ALU64 | BPF_ADD | BPF_K, 2, 0, 0, -28));
    p.push(BpfInsn::new(
        BPF_JMP | BPF_CALL,
        0,
        0,
        0,
        BPF_FUNC_MAP_LOOKUP_ELEM,
    ));
    let j_skip_allow_stat = p.len();
    p.push(BpfInsn::new(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 0, 0));
    p.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, 1, 0, 0, 1));
    p.push(BpfInsn::new(BPF_STX | BPF_DW | BPF_ATOMIC, 0, 1, 0, BPF_ADD as i32));

    let l_allow_unmanaged = p.len();
    p[j_unmanaged].off = (l_allow_unmanaged - j_unmanaged - 1) as i16;
    p[j_skip_allow_stat].off = (l_allow_unmanaged - j_skip_allow_stat - 1) as i16;

    // return 1 (ALLOW)
    p.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, 0, 0, 0, 1));
    p.push(BpfInsn::new(BPF_JMP | BPF_EXIT, 0, 0, 0, 0));

    // L_DROP: increment stats_map[1] (dropped_total) and return 0 (-EPERM!)
    let l_drop = p.len();
    p[j_drop_missing].off = (l_drop - j_drop_missing - 1) as i16;
    p[j_drop_expired].off = (l_drop - j_drop_expired - 1) as i16;

    p.push(BpfInsn::new(BPF_ST | BPF_W | BPF_MEM, 10, 0, -28, 1));
    emit_ld_map_fd(&mut p, 1, stats_map_fd);
    p.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, 2, 10, 0, 0));
    p.push(BpfInsn::new(BPF_ALU64 | BPF_ADD | BPF_K, 2, 0, 0, -28));
    p.push(BpfInsn::new(
        BPF_JMP | BPF_CALL,
        0,
        0,
        0,
        BPF_FUNC_MAP_LOOKUP_ELEM,
    ));
    let j_skip_drop_stat = p.len();
    p.push(BpfInsn::new(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 0, 0));
    p.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, 1, 0, 0, 1));
    p.push(BpfInsn::new(BPF_STX | BPF_DW | BPF_ATOMIC, 0, 1, 0, BPF_ADD as i32));

    let l_ret_drop = p.len();
    p[j_skip_drop_stat].off = (l_ret_drop - j_skip_drop_stat - 1) as i16;
    let _ = BPF_JA;

    p.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, 0, 0, 0, 0));
    p.push(BpfInsn::new(BPF_JMP | BPF_EXIT, 0, 0, 0, 0));

    p
}

/// Global eBPF policy controller attached once to a `cgroup v2` slice (e.g. `/sys/fs/cgroup/karyon.slice`),
/// enforcing per-Capsule default-deny egress, DNS TTL allowlists, and transparent `Broker`/`Hub` steering.
pub struct EbpfPolicyEngine {
    cgroup_dir: PathBuf,
    cgroup_fd: OwnedFd,
    policy_map: OwnedFd,
    allowed_map: OwnedFd,
    stats_map: OwnedFd,
    connect4_prog: OwnedFd,
    sendmsg4_prog: OwnedFd,
    connect4_link: Option<OwnedFd>,
    sendmsg4_link: Option<OwnedFd>,
    pin_dir: Option<PathBuf>,
    tracked_ips: Mutex<HashMap<u64, HashSet<u32>>>,
}

impl EbpfPolicyEngine {
    /// Loads and attaches the global `cgroup/connect4` and `cgroup/sendmsg4` eBPF programs onto `cgroup_dir`.
    pub fn attach_to_cgroup(cgroup_dir: &Path) -> Result<Self, SubstrateError> {
        let cg_file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
            .open(cgroup_dir)?;
        let cgroup_fd = OwnedFd::from(cg_file);

        let policy_map = create_bpf_map(
            BPF_MAP_TYPE_HASH,
            mem::size_of::<u64>() as u32,
            mem::size_of::<CapsuleNetPolicy>() as u32,
            4_096,
        )?;
        let allowed_map = create_bpf_map(
            BPF_MAP_TYPE_HASH,
            mem::size_of::<AllowedIpKey>() as u32,
            mem::size_of::<AllowedIpVal>() as u32,
            65_536,
        )?;
        let stats_map = create_bpf_map(
            BPF_MAP_TYPE_ARRAY,
            mem::size_of::<u32>() as u32,
            mem::size_of::<u64>() as u32,
            4,
        )?;

        let insns = assemble_cgroup_egress_prog(
            policy_map.as_raw_fd(),
            allowed_map.as_raw_fd(),
            stats_map.as_raw_fd(),
        );
        let connect4_prog = load_cgroup_sock_addr_prog(BPF_CGROUP_INET4_CONNECT, &insns)?;
        let sendmsg4_prog = load_cgroup_sock_addr_prog(BPF_CGROUP_UDP4_SENDMSG, &insns)?;

        let connect4_link = attach_prog_to_cgroup(
            cgroup_fd.as_raw_fd(),
            connect4_prog.as_raw_fd(),
            BPF_CGROUP_INET4_CONNECT,
        )?;
        let sendmsg4_link = match attach_prog_to_cgroup(
            cgroup_fd.as_raw_fd(),
            sendmsg4_prog.as_raw_fd(),
            BPF_CGROUP_UDP4_SENDMSG,
        ) {
            Ok(link) => link,
            Err(e) => {
                if connect4_link.is_none() {
                    detach_prog_from_cgroup(
                        cgroup_fd.as_raw_fd(),
                        connect4_prog.as_raw_fd(),
                        BPF_CGROUP_INET4_CONNECT,
                    );
                }
                return Err(e);
            }
        };

        Ok(Self {
            cgroup_dir: cgroup_dir.to_path_buf(),
            cgroup_fd,
            policy_map,
            allowed_map,
            stats_map,
            connect4_prog,
            sendmsg4_prog,
            connect4_link,
            sendmsg4_link,
            pin_dir: None,
            tracked_ips: Mutex::new(HashMap::new()),
        })
    }

    /// Loads and attaches the cgroup eBPF programs and, when `/sys/fs/bpf` is mounted as `bpffs`,
    /// pins the kernel `bpf_link`s under `pin_dir` so cgroup egress enforcement survives a
    /// `karyon-node` `SIGKILL`/crash across detached shims until explicit `unpin_capsule_dir` (`O1`).
    pub fn attach_to_cgroup_pinned(
        cgroup_dir: &Path,
        pin_dir: &Path,
    ) -> Result<Self, SubstrateError> {
        let mut engine = Self::attach_to_cgroup(cgroup_dir)?;
        engine.pin_links(pin_dir)?;
        Ok(engine)
    }

    /// Publish a replacement only after its policy maps are populated. The old
    /// hooks keep enforcing policy until each configured replacement is pinned.
    pub fn pin_links(&mut self, pin_dir: &Path) -> Result<(), SubstrateError> {
        if is_bpffs_mounted()
            && let (Some(c4), Some(s4)) = (&self.connect4_link, &self.sendmsg4_link)
        {
            std::fs::create_dir_all(pin_dir)?;
            let connect = pin_dir.join("connect4_link");
            let sendmsg = pin_dir.join("sendmsg4_link");
            let replacing = connect.try_exists()? || sendmsg.try_exists()?;
            let pending = pin_dir.join("pending_link");
            // A crash during rename can leave a staged pin. A live policy is
            // always under its canonical name before a replacement is started.
            let _ = std::fs::remove_file(&pending);
            for (link, dest) in [(c4, connect), (s4, sendmsg)] {
                let result = if replacing {
                    bpf_obj_pin(link.as_raw_fd(), &pending)
                        .and_then(|()| std::fs::rename(&pending, dest).map_err(SubstrateError::Io))
                } else {
                    bpf_obj_pin(link.as_raw_fd(), &dest)
                };
                if let Err(err) = result {
                    if replacing {
                        let _ = std::fs::remove_file(&pending);
                    } else {
                        Self::unpin_capsule_dir(pin_dir);
                    }
                    return Err(err);
                }
            }
            self.pin_dir = Some(pin_dir.to_path_buf());
        }
        Ok(())
    }

    /// A detached shim holds both hooks while its guest runs, including without bpffs.
    pub fn clone_policy_links(&self) -> Result<[OwnedFd; 2], SubstrateError> {
        match (&self.connect4_link, &self.sendmsg4_link) {
            (Some(connect), Some(send)) => Ok([connect.try_clone()?, send.try_clone()?]),
            _ => Err(SubstrateError::Isolation(
                "resident egress requires cgroup BPF links".into(),
            )),
        }
    }

    /// Returns the active bpffs pin directory if `bpf_link`s were pinned (`O1`).
    pub fn pin_dir(&self) -> Option<&Path> {
        self.pin_dir.as_deref()
    }

    /// Explicitly unlinks pinned `bpf_link` files for a Capsule (safe to call even after a Node
    /// restart that lost the original `EbpfPolicyEngine` instance) (`O1`).
    pub fn unpin_capsule_dir(pin_dir: &Path) {
        let _ = std::fs::remove_file(pin_dir.join("pending_link"));
        let _ = std::fs::remove_file(pin_dir.join("connect4_link"));
        let _ = std::fs::remove_file(pin_dir.join("sendmsg4_link"));
        let _ = std::fs::remove_dir(pin_dir);
        if let Some(parent) = pin_dir.parent()
            && parent == Path::new(KARYON_BPFFS_ROOT)
        {
            let _ = std::fs::remove_dir(parent);
        }
    }

    /// Explicitly unpins and detaches this engine's eBPF links (`O1`).
    pub fn detach_and_unpin(&mut self) {
        if let Some(dir) = self.pin_dir.take() {
            Self::unpin_capsule_dir(&dir);
        }
        self.connect4_link.take();
        self.sendmsg4_link.take();
    }

    pub fn cgroup_dir(&self) -> &Path {
        &self.cgroup_dir
    }

    /// Registers a Capsule's default-deny egress policy in the kernel `policy_map`.
    pub fn set_capsule_policy(
        &self,
        cgroup_id: u64,
        policy: CapsuleNetPolicy,
    ) -> Result<(), SubstrateError> {
        bpf_map_update(self.policy_map.as_raw_fd(), &cgroup_id, &policy)
    }

    /// Allows direct IPv4 egress from `cgroup_id` to `dst_ip` until `ttl_secs` (`0` = no expiry).
    pub fn allow_destination_ip(
        &self,
        cgroup_id: u64,
        dst_ip: Ipv4Addr,
        ttl_secs: u64,
    ) -> Result<(), SubstrateError> {
        let dst_be = u32::from_ne_bytes(dst_ip.octets());
        let key = AllowedIpKey {
            cgroup_id,
            dst_ip_be: dst_be,
            _pad: 0,
        };
        let expires_at_ns = if ttl_secs == 0 {
            0
        } else {
            kernel_monotonic_ns().saturating_add(ttl_secs.saturating_mul(1_000_000_000))
        };
        let val = AllowedIpVal {
            expires_at_ns,
            steer_ip_be: 0,
            steer_port_be: 0,
        };
        bpf_map_update(self.allowed_map.as_raw_fd(), &key, &val)?;
        self.tracked_ips
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(cgroup_id)
            .or_default()
            .insert(dst_be);
        Ok(())
    }

    /// Installs a transparent kernel `connect()` redirect for `cgroup_id`: any socket connecting
    /// to `virtual_dst_ip` is transparently steered in kernel space to `(target_ip, target_port)`.
    pub fn steer_destination_ip(
        &self,
        cgroup_id: u64,
        virtual_dst_ip: Ipv4Addr,
        target_ip: Ipv4Addr,
        target_port: u16,
        ttl_secs: u64,
    ) -> Result<(), SubstrateError> {
        let dst_be = u32::from_ne_bytes(virtual_dst_ip.octets());
        let key = AllowedIpKey {
            cgroup_id,
            dst_ip_be: dst_be,
            _pad: 0,
        };
        let expires_at_ns = if ttl_secs == 0 {
            0
        } else {
            kernel_monotonic_ns().saturating_add(ttl_secs.saturating_mul(1_000_000_000))
        };
        let val = AllowedIpVal {
            expires_at_ns,
            steer_ip_be: u32::from_ne_bytes(target_ip.octets()),
            steer_port_be: u32::from(target_port.to_be()),
        };
        bpf_map_update(self.allowed_map.as_raw_fd(), &key, &val)?;
        self.tracked_ips
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(cgroup_id)
            .or_default()
            .insert(dst_be);
        Ok(())
    }

    /// Removes a Capsule's policy and all associated allowed/steered IP entries from kernel eBPF maps.
    pub fn remove_capsule_policy(&self, cgroup_id: u64) -> Result<(), SubstrateError> {
        bpf_map_delete(self.policy_map.as_raw_fd(), &cgroup_id)?;
        let ips = self
            .tracked_ips
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&cgroup_id)
            .unwrap_or_default();
        for dst_ip_be in ips {
            let key = AllowedIpKey {
                cgroup_id,
                dst_ip_be,
                _pad: 0,
            };
            let _ = bpf_map_delete(self.allowed_map.as_raw_fd(), &key);
        }
        Ok(())
    }

    /// Reads live kernel eBPF counters (`allowed_total`, `dropped_total`, `steered_total`).
    pub fn stats(&self) -> EbpfPolicyStats {
        let fd = self.stats_map.as_raw_fd();
        EbpfPolicyStats {
            allowed_total: bpf_map_lookup::<u32, u64>(fd, &0u32).ok().flatten().unwrap_or(0),
            dropped_total: bpf_map_lookup::<u32, u64>(fd, &1u32).ok().flatten().unwrap_or(0),
            steered_total: bpf_map_lookup::<u32, u64>(fd, &2u32).ok().flatten().unwrap_or(0),
        }
    }
}

impl Drop for EbpfPolicyEngine {
    fn drop(&mut self) {
        if self.connect4_link.take().is_none() {
            detach_prog_from_cgroup(
                self.cgroup_fd.as_raw_fd(),
                self.connect4_prog.as_raw_fd(),
                BPF_CGROUP_INET4_CONNECT,
            );
        }
        if self.sendmsg4_link.take().is_none() {
            detach_prog_from_cgroup(
                self.cgroup_fd.as_raw_fd(),
                self.sendmsg4_prog.as_raw_fd(),
                BPF_CGROUP_UDP4_SENDMSG,
            );
        }
    }
}
