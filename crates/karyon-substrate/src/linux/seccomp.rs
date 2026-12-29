//! Pure-syscall Linux BPF `seccomp` filter (`SECCOMP_MODE_FILTER`) blocking host-escape,
//! kernel-module, namespace-manipulation, and tracing syscalls inside Capsules.

use crate::SubstrateError;
use std::io;

// Classic BPF instruction opcodes & constants (linux/filter.h & linux/seccomp.h)
const BPF_LD: u16 = 0x00;
const BPF_W: u16 = 0x00;
const BPF_ABS: u16 = 0x20;
const BPF_JMP: u16 = 0x05;
const BPF_JEQ: u16 = 0x10;
const BPF_K: u16 = 0x00;
const BPF_RET: u16 = 0x06;

const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
const SECCOMP_RET_ALLOW: u32 = 0x7FFF_0000;

// Offsets inside `struct seccomp_data`
const OFFSET_NR: u32 = 0;
const OFFSET_ARCH: u32 = 4;

#[cfg(target_arch = "x86_64")]
const EXPECTED_AUDIT_ARCH: u32 = 0xC000_003E; // AUDIT_ARCH_X86_64

#[cfg(target_arch = "aarch64")]
const EXPECTED_AUDIT_ARCH: u32 = 0xC000_00B7; // AUDIT_ARCH_AARCH64

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
const EXPECTED_AUDIT_ARCH: u32 = 0;

const fn bpf_stmt(code: u16, k: u32) -> libc::sock_filter {
    libc::sock_filter {
        code,
        jt: 0,
        jf: 0,
        k,
    }
}

const fn bpf_jump(code: u16, k: u32, jt: u8, jf: u8) -> libc::sock_filter {
    libc::sock_filter { code, jt, jf, k }
}

/// Returns the list of blocked Linux syscall numbers for the current target architecture.
pub fn denied_syscall_numbers() -> Vec<u32> {
    let mut syscalls: Vec<i64> = vec![
        libc::SYS_mount,
        libc::SYS_umount2,
        libc::SYS_pivot_root,
        libc::SYS_chroot,
        libc::SYS_unshare,
        libc::SYS_setns,
        libc::SYS_bpf,
        libc::SYS_kexec_load,
        libc::SYS_perf_event_open,
        libc::SYS_open_by_handle_at,
        libc::SYS_init_module,
        libc::SYS_finit_module,
        libc::SYS_delete_module,
        libc::SYS_swapon,
        libc::SYS_swapoff,
        libc::SYS_acct,
        libc::SYS_settimeofday,
        libc::SYS_clock_settime,
        libc::SYS_keyctl,
        libc::SYS_add_key,
        libc::SYS_request_key,
        libc::SYS_userfaultfd,
        libc::SYS_ptrace,
        libc::SYS_reboot,
        libc::SYS_syslog,
    ];

    #[cfg(target_arch = "x86_64")]
    {
        syscalls.push(libc::SYS_kexec_file_load);
        syscalls.push(libc::SYS_ioperm);
        syscalls.push(libc::SYS_iopl);
    }

    #[cfg(target_arch = "aarch64")]
    {
        syscalls.push(libc::SYS_kexec_file_load);
    }

    syscalls
        .into_iter()
        .filter_map(|nr| u32::try_from(nr).ok())
        .collect()
}

/// Probes whether the running Linux kernel supports `PR_GET_SECCOMP` / seccomp filters.
pub fn probe_seccomp_supported() -> bool {
    if EXPECTED_AUDIT_ARCH == 0 {
        return false;
    }
    // SAFETY: PR_GET_SECCOMP takes no pointer arguments and returns 0/1/2 on supported kernels.
    unsafe { libc::prctl(libc::PR_GET_SECCOMP, 0, 0, 0, 0) >= 0 }
}

/// Builds the classic BPF program enforcing architecture validation and returning `EPERM` on all
/// denied syscalls.
pub fn build_seccomp_bpf_program() -> Result<Vec<libc::sock_filter>, SubstrateError> {
    if EXPECTED_AUDIT_ARCH == 0 {
        return Err(SubstrateError::Isolation(
            "unsupported CPU architecture for seccomp BPF audit arch".into(),
        ));
    }

    let denied = denied_syscall_numbers();
    // Program layout:
    //   [0] LD arch
    //   [1] JEQ EXPECTED_AUDIT_ARCH -> jt=1 (skip kill), jf=0 (kill)
    //   [2] RET KILL_PROCESS
    //   [3] LD nr
    //   [4 .. 4+N) JEQ denied[i] -> jt = (N - 1 - i) + 1 (jump over remaining JEQs + ALLOW to EPERM)
    //   [4+N] RET ALLOW
    //   [5+N] RET ERRNO(EPERM)
    let count = denied.len();
    if count > 240 {
        return Err(SubstrateError::Isolation(format!(
            "seccomp denied syscall list too long for 8-bit jump offset: {count}"
        )));
    }

    let mut prog = Vec::with_capacity(count + 6);
    prog.push(bpf_stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_ARCH));
    prog.push(bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, EXPECTED_AUDIT_ARCH, 1, 0));
    prog.push(bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS));
    prog.push(bpf_stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_NR));

    for (idx, nr) in denied.iter().enumerate() {
        let remaining_checks = count - 1 - idx;
        // Skip `remaining_checks` + 1 (`RET ALLOW`) instructions to land on `RET ERRNO(EPERM)`
        let jt = (remaining_checks + 1) as u8;
        prog.push(bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, *nr, jt, 0));
    }

    prog.push(bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
    prog.push(bpf_stmt(
        BPF_RET | BPF_K,
        SECCOMP_RET_ERRNO | (libc::EPERM as u32),
    ));
    Ok(prog)
}

/// Installs the Capsule BPF `seccomp` filter on the calling thread/process.
/// Caller MUST have already called `PR_SET_NO_NEW_PRIVS = 1`.
pub fn install_capsule_seccomp_filter() -> Result<(), SubstrateError> {
    let mut filter = build_seccomp_bpf_program()?;
    let len = u16::try_from(filter.len())
        .map_err(|_| SubstrateError::Isolation("seccomp BPF program exceeds u16 length".into()))?;
    let prog = libc::sock_fprog {
        len,
        filter: filter.as_mut_ptr(),
    };
    // SAFETY: `prog` points to a valid `sock_filter` slice for the duration of the syscall.
    let rc = unsafe {
        libc::prctl(
            libc::PR_SET_SECCOMP,
            libc::SECCOMP_MODE_FILTER as libc::c_ulong,
            &prog as *const libc::sock_fprog as libc::c_ulong,
            0,
            0,
        )
    };
    if rc != 0 {
        return Err(SubstrateError::Isolation(format!(
            "prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER) failed: {}",
            io::Error::last_os_error()
        )));
    }
    Ok(())
}
