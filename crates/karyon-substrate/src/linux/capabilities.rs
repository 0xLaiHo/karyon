//! Pure-syscall Linux capability dropping & privilege reduction (`#[deny(clippy::unwrap_used)]`).
//!
//! Uses Linux capability API v3 (`capset` + `PR_CAPBSET_DROP` + `PR_CAP_AMBIENT_CLEAR_ALL` +
//! `PR_SET_NO_NEW_PRIVS`) with zero external C library dependencies (`libcap`-free).

use crate::SubstrateError;
use std::fs;
use std::io;

const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;

#[repr(C)]
struct CapUserHeader {
    version: u32,
    pid: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct CapUserData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

fn read_cap_last_cap() -> u32 {
    fs::read_to_string("/proc/sys/kernel/cap_last_cap")
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
        .unwrap_or(40)
        .min(63)
}

/// Drops every capability from the process's bounding set (`CapBnd`). Must be invoked BEFORE
/// dropping `uid=0` / `CAP_SETPCAP`.
pub fn drop_bounding_capabilities() -> Result<(), SubstrateError> {
    let last_cap = read_cap_last_cap();
    for cap in 0..=last_cap {
        // SAFETY: PR_CAPBSET_DROP takes a single integer capability index.
        let rc = unsafe { libc::prctl(libc::PR_CAPBSET_DROP, cap as libc::c_ulong, 0, 0, 0) };
        if rc != 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINVAL) {
                continue;
            }
            return Err(SubstrateError::Isolation(format!(
                "prctl(PR_CAPBSET_DROP, {cap}) failed: {err}"
            )));
        }
    }
    Ok(())
}

/// Clears ambient capabilities (`CapAmb`) and zeroes effective, permitted, and inheritable sets
/// via `capset(2)` v3.
pub fn clear_process_capabilities() -> Result<(), SubstrateError> {
    // SAFETY: Clearing all ambient capabilities takes no pointer arguments.
    let amb_rc = unsafe {
        libc::prctl(
            libc::PR_CAP_AMBIENT,
            libc::PR_CAP_AMBIENT_CLEAR_ALL as libc::c_ulong,
            0,
            0,
            0,
        )
    };
    if amb_rc != 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EINVAL) {
            return Err(SubstrateError::Isolation(format!(
                "prctl(PR_CAP_AMBIENT_CLEAR_ALL) failed: {err}"
            )));
        }
    }

    let hdr = CapUserHeader {
        version: LINUX_CAPABILITY_VERSION_3,
        pid: 0,
    };
    let data = [CapUserData::default(); 2];
    // SAFETY: `hdr` and `data` match Linux kernel `__user_cap_header_struct` /
    // `__user_cap_data_struct` layout for `_LINUX_CAPABILITY_VERSION_3`.
    let rc = unsafe { libc::syscall(libc::SYS_capset, &hdr, data.as_ptr()) };
    if rc != 0 {
        return Err(SubstrateError::Isolation(format!(
            "capset(v3, 0) failed: {}",
            io::Error::last_os_error()
        )));
    }
    Ok(())
}

/// Sets `PR_SET_NO_NEW_PRIVS = 1` so `execve` cannot gain privileges via setuid/filecaps and
/// unprivileged `seccomp(SECCOMP_SET_MODE_FILTER)` is permitted.
pub fn set_no_new_privs() -> Result<(), SubstrateError> {
    // SAFETY: PR_SET_NO_NEW_PRIVS takes constant integer arguments.
    let rc = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
    if rc != 0 {
        return Err(SubstrateError::Isolation(format!(
            "prctl(PR_SET_NO_NEW_PRIVS) failed: {}",
            io::Error::last_os_error()
        )));
    }
    Ok(())
}

/// Transitions process credentials permanently to `(uid, gid)` and clears supplementary groups
/// (when `clear_groups` is true).
pub fn drop_credentials(uid: u32, gid: u32, clear_groups: bool) -> Result<(), SubstrateError> {
    if clear_groups {
        // SAFETY: Passing size 0 with null pointer clears all supplementary groups.
        let rc = unsafe { libc::setgroups(0, std::ptr::null()) };
        if rc != 0 {
            return Err(SubstrateError::Isolation(format!(
                "setgroups(0) failed: {}",
                io::Error::last_os_error()
            )));
        }
    }

    // SAFETY: `setresgid` / `setresuid` permanently set real, effective, and saved IDs.
    if unsafe { libc::setresgid(gid, gid, gid) } != 0 {
        return Err(SubstrateError::Isolation(format!(
            "setresgid({gid}) failed: {}",
            io::Error::last_os_error()
        )));
    }
    if unsafe { libc::setresuid(uid, uid, uid) } != 0 {
        return Err(SubstrateError::Isolation(format!(
            "setresuid({uid}) failed: {}",
            io::Error::last_os_error()
        )));
    }
    Ok(())
}

/// Full default non-root Capsule privilege reduction:
/// 1. Drop every bounding capability (`CapBnd = 0`) while still holding `CAP_SETPCAP`.
/// 2. Clear supplementary groups and drop permanently to `uid=1000, gid=1000`.
/// 3. Clear ambient, inheritable, permitted, and effective capability sets (`Cap* = 0`).
/// 4. Lock `PR_SET_NO_NEW_PRIVS = 1`.
pub fn drop_to_unprivileged_guest(uid: u32, gid: u32) -> Result<(), SubstrateError> {
    drop_bounding_capabilities()?;
    drop_credentials(uid, gid, true)?;
    clear_process_capabilities()?;
    set_no_new_privs()?;
    Ok(())
}
