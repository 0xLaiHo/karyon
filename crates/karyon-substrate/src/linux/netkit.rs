//! Pure-Rust Linux Netlink (`NETLINK_ROUTE` + `NETLINK_SOCK_DIAG`) datapath primitives for
//! `BPF_NETKIT` L3 (Linux 6.8+) with transparent `veth` L3 fallback, single-`rtnl_lock`
//! `IFLA_NET_NS_FD` peer placement, neighbor flushing, and `SOCK_DESTROY` socket scrubbing.

use crate::SubstrateError;
use serde::{Deserialize, Serialize};
use std::io;
use std::mem;
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

// Netlink header & common constants
const NETLINK_ROUTE: i32 = 0;
const NETLINK_SOCK_DIAG: i32 = 4;

const NLM_F_REQUEST: u16 = 0x0001;
const NLM_F_ACK: u16 = 0x0004;
const NLM_F_ROOT: u16 = 0x0100;
const NLM_F_MATCH: u16 = 0x0200;
const NLM_F_DUMP: u16 = NLM_F_ROOT | NLM_F_MATCH;
const NLM_F_EXCL: u16 = 0x0200;
const NLM_F_CREATE: u16 = 0x0400;
const NLM_F_REPLACE: u16 = 0x0100;
const NLA_F_NESTED: u16 = 0x8000;

const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;

const RTM_NEWLINK: u16 = 16;
const RTM_DELLINK: u16 = 17;
const RTM_NEWADDR: u16 = 20;
const RTM_NEWROUTE: u16 = 24;
const RTM_NEWNEIGH: u16 = 28;
const RTM_DELNEIGH: u16 = 29;
const RTM_GETNEIGH: u16 = 30;

const SOCK_DIAG_BY_FAMILY: u16 = 20;
const SOCK_DESTROY: u16 = 21;

// Link attributes
const IFLA_IFNAME: u16 = 3;
const IFLA_LINKINFO: u16 = 18;
const IFLA_NET_NS_FD: u16 = 28;
const IFLA_INFO_KIND: u16 = 1;
const IFLA_INFO_DATA: u16 = 2;

// Veth attributes
const VETH_INFO_PEER: u16 = 1;

// Netkit attributes (`<linux/if_link.h>` Linux 6.8+)
const IFLA_NETKIT_PEER_INFO: u16 = 1;
const IFLA_NETKIT_PRIMARY: u16 = 2;
const IFLA_NETKIT_POLICY: u16 = 3;
const IFLA_NETKIT_PEER_POLICY: u16 = 4;
const IFLA_NETKIT_MODE: u16 = 5;
const IFLA_NETKIT_SCRUB: u16 = 6;
const IFLA_NETKIT_PEER_SCRUB: u16 = 7;

const NETKIT_L3: u32 = 1;
const NETKIT_PASS: u32 = 0;
const NETKIT_SCRUB_DEFAULT: u32 = 1;

// Addr attributes
const IFA_LOCAL: u16 = 2;
const IFA_ADDRESS: u16 = 1;

// Route attributes
const RTA_DST: u16 = 1;
const RTA_OIF: u16 = 4;
const RTA_GATEWAY: u16 = 5;
const RT_TABLE_MAIN: u8 = 254;
const RTPROT_BOOT: u8 = 3;
const RT_SCOPE_UNIVERSE: u8 = 0;
const RTN_UNICAST: u8 = 1;

// Neighbor attributes
const NDA_DST: u16 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DatapathLinkKind {
    /// Linux 6.8+ `BPF_NETKIT` L3 point-to-point (zero L2 Ethernet/ARP framing overhead).
    NetkitL3,
    /// Universal Linux `veth` L3 point-to-point fallback for kernels `< 6.8` or without `CONFIG_NETKIT`.
    VethL3,
}

impl DatapathLinkKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NetkitL3 => "bpf-netkit-l3",
            Self::VethL3 => "veth-l3",
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct NlMsgHdr {
    nlmsg_len: u32,
    nlmsg_type: u16,
    nlmsg_flags: u16,
    nlmsg_seq: u32,
    nlmsg_pid: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct IfInfoMsg {
    ifi_family: u8,
    _pad: u8,
    ifi_type: u16,
    ifi_index: i32,
    ifi_flags: u32,
    ifi_change: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct IfAddrMsg {
    ifa_family: u8,
    ifa_prefixlen: u8,
    ifa_flags: u8,
    ifa_scope: u8,
    ifa_index: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct RtMsg {
    rtm_family: u8,
    rtm_dst_len: u8,
    rtm_src_len: u8,
    rtm_tos: u8,
    rtm_table: u8,
    rtm_protocol: u8,
    rtm_scope: u8,
    rtm_type: u8,
    rtm_flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct NdMsg {
    ndm_family: u8,
    _pad1: u8,
    _pad2: u16,
    ndm_ifindex: i32,
    ndm_state: u16,
    ndm_flags: u8,
    ndm_type: u8,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct InetDiagSockId {
    idiag_sport: u16,
    idiag_dport: u16,
    idiag_src: [u32; 4],
    idiag_dst: [u32; 4],
    idiag_if: u32,
    idiag_cookie: [u32; 2],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct InetDiagReqV2 {
    sdiag_family: u8,
    sdiag_protocol: u8,
    idiag_ext: u8,
    pad: u8,
    idiag_states: u32,
    id: InetDiagSockId,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct InetDiagMsg {
    idiag_family: u8,
    idiag_state: u8,
    idiag_timer: u8,
    idiag_retrans: u8,
    id: InetDiagSockId,
    idiag_expires: u32,
    idiag_rqueue: u32,
    idiag_wqueue: u32,
    idiag_uid: u32,
    idiag_inode: u32,
}

fn align4(len: usize) -> usize {
    (len + 3) & !3
}

struct NlBuf {
    buf: Vec<u8>,
}

impl NlBuf {
    fn new() -> Self {
        Self {
            buf: Vec::with_capacity(256),
        }
    }

    fn push_struct<T: Copy>(&mut self, val: &T) {
        let len = mem::size_of::<T>();
        // SAFETY: `val` is a plain-old-data `#[repr(C)]` struct with no padding invariants violated for reading bytes.
        let slice = unsafe { std::slice::from_raw_parts((val as *const T).cast::<u8>(), len) };
        self.buf.extend_from_slice(slice);
    }

    fn pad4(&mut self) {
        let aligned = align4(self.buf.len());
        self.buf.resize(aligned, 0);
    }

    fn put_attr(&mut self, nla_type: u16, payload: &[u8]) {
        let total_len = (4 + payload.len()) as u16;
        self.buf.extend_from_slice(&total_len.to_ne_bytes());
        self.buf.extend_from_slice(&nla_type.to_ne_bytes());
        self.buf.extend_from_slice(payload);
        self.pad4();
    }

    fn put_attr_str(&mut self, nla_type: u16, s: &str) {
        let mut bytes = Vec::with_capacity(s.len() + 1);
        bytes.extend_from_slice(s.as_bytes());
        bytes.push(0);
        self.put_attr(nla_type, &bytes);
    }

    fn put_attr_u32(&mut self, nla_type: u16, val: u32) {
        self.put_attr(nla_type, &val.to_ne_bytes());
    }

    fn put_attr_i32(&mut self, nla_type: u16, val: i32) {
        self.put_attr(nla_type, &val.to_ne_bytes());
    }

    fn start_nested(&mut self, nla_type: u16) -> usize {
        let pos = self.buf.len();
        self.buf.extend_from_slice(&0u16.to_ne_bytes());
        self.buf
            .extend_from_slice(&(nla_type | NLA_F_NESTED).to_ne_bytes());
        pos
    }

    fn end_nested(&mut self, start_pos: usize) {
        let len = (self.buf.len() - start_pos) as u16;
        self.buf[start_pos..start_pos + 2].copy_from_slice(&len.to_ne_bytes());
        self.pad4();
    }

    fn finalize_msg(&mut self) {
        let len = self.buf.len() as u32;
        self.buf[0..4].copy_from_slice(&len.to_ne_bytes());
    }
}

fn open_netlink_socket(protocol: i32) -> Result<OwnedFd, SubstrateError> {
    // SAFETY: Standard Linux `AF_NETLINK` raw datagram socket creation.
    let fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            protocol,
        )
    };
    if fd < 0 {
        return Err(SubstrateError::Io(io::Error::last_os_error()));
    }
    // SAFETY: `fd` is a newly created valid socket descriptor.
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };

    let mut sa: libc::sockaddr_nl = unsafe { mem::zeroed() };
    sa.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    // SAFETY: Binding netlink socket to kernel-assigned pid (0).
    let rc = unsafe {
        libc::bind(
            owned.as_raw_fd(),
            (&sa as *const libc::sockaddr_nl).cast::<libc::sockaddr>(),
            mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(SubstrateError::Io(io::Error::last_os_error()));
    }
    Ok(owned)
}

fn netlink_send_and_ack(fd: RawFd, msg: &[u8]) -> Result<(), io::Error> {
    // SAFETY: `msg` is a valid buffer sent to the bound netlink socket.
    let sent = unsafe { libc::send(fd, msg.as_ptr().cast(), msg.len(), 0) };
    if sent < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut rbuf = vec![0u8; 8192];
    loop {
        // SAFETY: `rbuf` is valid writable memory for receiving Netlink ACK.
        let n = unsafe { libc::recv(fd, rbuf.as_mut_ptr().cast(), rbuf.len(), 0) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(err);
        }
        let n = n as usize;
        if n < mem::size_of::<NlMsgHdr>() {
            return Err(io::Error::other("short netlink reply"));
        }
        let mut offset = 0usize;
        while offset + mem::size_of::<NlMsgHdr>() <= n {
            // SAFETY: Bounds checked above; reading unaligned header safely.
            let hdr: NlMsgHdr = unsafe {
                std::ptr::read_unaligned(rbuf.as_ptr().add(offset).cast::<NlMsgHdr>())
            };
            if hdr.nlmsg_len < mem::size_of::<NlMsgHdr>() as u32 {
                break;
            }
            if hdr.nlmsg_type == NLMSG_ERROR {
                if offset + mem::size_of::<NlMsgHdr>() + 4 > n {
                    return Err(io::Error::other("truncated NLMSG_ERROR"));
                }
                let errno_neg = i32::from_ne_bytes([
                    rbuf[offset + 16],
                    rbuf[offset + 17],
                    rbuf[offset + 18],
                    rbuf[offset + 19],
                ]);
                if errno_neg == 0 {
                    return Ok(());
                }
                return Err(io::Error::from_raw_os_error(-errno_neg));
            }
            if hdr.nlmsg_type == NLMSG_DONE {
                return Ok(());
            }
            offset += align4(hdr.nlmsg_len as usize);
        }
    }
}

fn if_nametoindex(ifname: &str) -> Result<u32, SubstrateError> {
    let c = std::ffi::CString::new(ifname)
        .map_err(|_| SubstrateError::Isolation(format!("invalid ifname '{ifname}'")))?;
    // SAFETY: `c` is NUL-terminated.
    let idx = unsafe { libc::if_nametoindex(c.as_ptr()) };
    if idx == 0 {
        return Err(SubstrateError::Isolation(format!(
            "interface '{ifname}' not found: {}",
            io::Error::last_os_error()
        )));
    }
    Ok(idx)
}

/// Probes whether this kernel supports `BPF_NETKIT` L3 (`CONFIG_NETKIT=y`, Linux >= 6.8).
/// Falls back cleanly to `DatapathLinkKind::VethL3` when unsupported.
pub fn probe_datapath_link_kind() -> DatapathLinkKind {
    let probe_a = format!("knp{}a", std::process::id() % 10_000);
    let probe_b = format!("knp{}b", std::process::id() % 10_000);
    match create_netkit_pair_raw(&probe_a, &probe_b, None) {
        Ok(()) => {
            let _ = delete_link(&probe_a);
            DatapathLinkKind::NetkitL3
        }
        Err(_) => DatapathLinkKind::VethL3,
    }
}

fn create_netkit_pair_raw(
    host_if: &str,
    guest_if: &str,
    guest_netns_fd: Option<RawFd>,
) -> Result<(), io::Error> {
    let sock = open_netlink_socket(NETLINK_ROUTE)
        .map_err(|e| io::Error::other(e.to_string()))?;
    let mut b = NlBuf::new();
    b.push_struct(&NlMsgHdr {
        nlmsg_len: 0,
        nlmsg_type: RTM_NEWLINK,
        nlmsg_flags: NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
        nlmsg_seq: 1,
        nlmsg_pid: 0,
    });
    b.push_struct(&IfInfoMsg {
        ifi_family: libc::AF_UNSPEC as u8,
        ..Default::default()
    });
    b.put_attr_str(IFLA_IFNAME, host_if);

    let li = b.start_nested(IFLA_LINKINFO);
    b.put_attr_str(IFLA_INFO_KIND, "netkit");
    let data = b.start_nested(IFLA_INFO_DATA);
    b.put_attr_u32(IFLA_NETKIT_MODE, NETKIT_L3);
    b.put_attr_u32(IFLA_NETKIT_POLICY, NETKIT_PASS);
    b.put_attr_u32(IFLA_NETKIT_PEER_POLICY, NETKIT_PASS);
    b.put_attr_u32(IFLA_NETKIT_SCRUB, NETKIT_SCRUB_DEFAULT);
    b.put_attr_u32(IFLA_NETKIT_PEER_SCRUB, NETKIT_SCRUB_DEFAULT);
    let _ = IFLA_NETKIT_PRIMARY;

    let peer = b.start_nested(IFLA_NETKIT_PEER_INFO);
    b.push_struct(&IfInfoMsg {
        ifi_family: libc::AF_UNSPEC as u8,
        ..Default::default()
    });
    b.put_attr_str(IFLA_IFNAME, guest_if);
    if let Some(ns_fd) = guest_netns_fd {
        b.put_attr_i32(IFLA_NET_NS_FD, ns_fd);
    }
    b.end_nested(peer);
    b.end_nested(data);
    b.end_nested(li);
    b.finalize_msg();

    netlink_send_and_ack(sock.as_raw_fd(), &b.buf)
}

fn create_veth_pair_raw(
    host_if: &str,
    guest_if: &str,
    guest_netns_fd: Option<RawFd>,
) -> Result<(), io::Error> {
    let sock = open_netlink_socket(NETLINK_ROUTE)
        .map_err(|e| io::Error::other(e.to_string()))?;
    let mut b = NlBuf::new();
    b.push_struct(&NlMsgHdr {
        nlmsg_len: 0,
        nlmsg_type: RTM_NEWLINK,
        nlmsg_flags: NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
        nlmsg_seq: 1,
        nlmsg_pid: 0,
    });
    b.push_struct(&IfInfoMsg {
        ifi_family: libc::AF_UNSPEC as u8,
        ..Default::default()
    });
    b.put_attr_str(IFLA_IFNAME, host_if);

    let li = b.start_nested(IFLA_LINKINFO);
    b.put_attr_str(IFLA_INFO_KIND, "veth");
    let data = b.start_nested(IFLA_INFO_DATA);
    let peer = b.start_nested(VETH_INFO_PEER);
    b.push_struct(&IfInfoMsg {
        ifi_family: libc::AF_UNSPEC as u8,
        ..Default::default()
    });
    b.put_attr_str(IFLA_IFNAME, guest_if);
    if let Some(ns_fd) = guest_netns_fd {
        b.put_attr_i32(IFLA_NET_NS_FD, ns_fd);
    }
    b.end_nested(peer);
    b.end_nested(data);
    b.end_nested(li);
    b.finalize_msg();

    netlink_send_and_ack(sock.as_raw_fd(), &b.buf)
}

/// Creates a `netkit` L3 or `veth` L3 pair placing `guest_if` directly into `guest_netns_fd`
/// in ONE atomic `RTM_NEWLINK` (`IFLA_NET_NS_FD`, single `rtnl_lock` acquisition).
pub fn create_pair_into_netns(
    kind: DatapathLinkKind,
    host_if: &str,
    guest_if: &str,
    guest_netns_fd: RawFd,
) -> Result<(), SubstrateError> {
    let res = match kind {
        DatapathLinkKind::NetkitL3 => {
            create_netkit_pair_raw(host_if, guest_if, Some(guest_netns_fd))
        }
        DatapathLinkKind::VethL3 => create_veth_pair_raw(host_if, guest_if, Some(guest_netns_fd)),
    };
    res.map_err(|e| {
        SubstrateError::Isolation(format!(
            "RTM_NEWLINK({kind:?}, host={host_if}, guest={guest_if}) failed: {e}"
        ))
    })
}

/// Deletes a network link by name via `RTM_DELLINK` (automatically tearing down its peer).
pub fn delete_link(ifname: &str) -> Result<(), SubstrateError> {
    let idx = if_nametoindex(ifname)?;
    let sock = open_netlink_socket(NETLINK_ROUTE)?;
    let mut b = NlBuf::new();
    b.push_struct(&NlMsgHdr {
        nlmsg_len: 0,
        nlmsg_type: RTM_DELLINK,
        nlmsg_flags: NLM_F_REQUEST | NLM_F_ACK,
        nlmsg_seq: 1,
        nlmsg_pid: 0,
    });
    b.push_struct(&IfInfoMsg {
        ifi_family: libc::AF_UNSPEC as u8,
        ifi_index: idx as i32,
        ..Default::default()
    });
    b.finalize_msg();
    netlink_send_and_ack(sock.as_raw_fd(), &b.buf).map_err(|e| {
        SubstrateError::Isolation(format!("RTM_DELLINK('{ifname}') failed: {e}"))
    })
}

/// Brings `ifname` UP (`IFF_UP`) and optionally assigns an IPv4 CIDR address (`RTM_NEWADDR`).
pub fn configure_ipv4_link_up(
    ifname: &str,
    ip_prefix: Option<(Ipv4Addr, u8)>,
) -> Result<u32, SubstrateError> {
    let idx = if_nametoindex(ifname)?;
    let sock = open_netlink_socket(NETLINK_ROUTE)?;

    // 1. Add IPv4 address if requested
    if let Some((ip, prefix_len)) = ip_prefix {
        let mut ab = NlBuf::new();
        ab.push_struct(&NlMsgHdr {
            nlmsg_len: 0,
            nlmsg_type: RTM_NEWADDR,
            nlmsg_flags: NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
            nlmsg_seq: 1,
            nlmsg_pid: 0,
        });
        ab.push_struct(&IfAddrMsg {
            ifa_family: libc::AF_INET as u8,
            ifa_prefixlen: prefix_len,
            ifa_flags: 0,
            ifa_scope: RT_SCOPE_UNIVERSE,
            ifa_index: idx,
        });
        let octets = ip.octets();
        ab.put_attr(IFA_LOCAL, &octets);
        ab.put_attr(IFA_ADDRESS, &octets);
        ab.finalize_msg();
        netlink_send_and_ack(sock.as_raw_fd(), &ab.buf).map_err(|e| {
            SubstrateError::Isolation(format!(
                "RTM_NEWADDR({ifname}, {ip}/{prefix_len}) failed: {e}"
            ))
        })?;
    }

    // 2. Set link IFF_UP
    let mut lb = NlBuf::new();
    lb.push_struct(&NlMsgHdr {
        nlmsg_len: 0,
        nlmsg_type: RTM_NEWLINK,
        nlmsg_flags: NLM_F_REQUEST | NLM_F_ACK,
        nlmsg_seq: 2,
        nlmsg_pid: 0,
    });
    lb.push_struct(&IfInfoMsg {
        ifi_family: libc::AF_UNSPEC as u8,
        ifi_index: idx as i32,
        ifi_flags: libc::IFF_UP as u32,
        ifi_change: libc::IFF_UP as u32,
        ..Default::default()
    });
    lb.finalize_msg();
    netlink_send_and_ack(sock.as_raw_fd(), &lb.buf).map_err(|e| {
        SubstrateError::Isolation(format!("RTM_NEWLINK({ifname} UP) failed: {e}"))
    })?;
    Ok(idx)
}

/// Installs an IPv4 default route (`0.0.0.0/0 via gateway dev oif_index`) in the current netns.
pub fn add_default_ipv4_route(gateway: Ipv4Addr, oif_index: u32) -> Result<(), SubstrateError> {
    let sock = open_netlink_socket(NETLINK_ROUTE)?;
    let mut b = NlBuf::new();
    b.push_struct(&NlMsgHdr {
        nlmsg_len: 0,
        nlmsg_type: RTM_NEWROUTE,
        nlmsg_flags: NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
        nlmsg_seq: 1,
        nlmsg_pid: 0,
    });
    b.push_struct(&RtMsg {
        rtm_family: libc::AF_INET as u8,
        rtm_dst_len: 0,
        rtm_src_len: 0,
        rtm_tos: 0,
        rtm_table: RT_TABLE_MAIN,
        rtm_protocol: RTPROT_BOOT,
        rtm_scope: RT_SCOPE_UNIVERSE,
        rtm_type: RTN_UNICAST,
        rtm_flags: 0,
    });
    b.put_attr(RTA_GATEWAY, &gateway.octets());
    b.put_attr_u32(RTA_OIF, oif_index);
    let _ = RTA_DST;
    b.finalize_msg();

    netlink_send_and_ack(sock.as_raw_fd(), &b.buf).map_err(|e| {
        SubstrateError::Isolation(format!("RTM_NEWROUTE(default via {gateway}) failed: {e}"))
    })
}

/// Flushes stale IPv4 neighbor (ARP) table entries in the current network namespace during slot scrub.
pub fn flush_ipv4_neighbors_in_current_netns() -> Result<usize, SubstrateError> {
    let sock = open_netlink_socket(NETLINK_ROUTE)?;
    let mut req = NlBuf::new();
    req.push_struct(&NlMsgHdr {
        nlmsg_len: 0,
        nlmsg_type: RTM_GETNEIGH,
        nlmsg_flags: NLM_F_REQUEST | NLM_F_DUMP,
        nlmsg_seq: 1,
        nlmsg_pid: 0,
    });
    req.push_struct(&NdMsg {
        ndm_family: libc::AF_INET as u8,
        ..Default::default()
    });
    req.finalize_msg();

    // SAFETY: Valid netlink request buffer.
    let sent = unsafe { libc::send(sock.as_raw_fd(), req.buf.as_ptr().cast(), req.buf.len(), 0) };
    if sent < 0 {
        return Err(SubstrateError::Io(io::Error::last_os_error()));
    }

    let mut targets: Vec<(i32, [u8; 4])> = Vec::new();
    let mut rbuf = vec![0u8; 16384];
    'recv_loop: loop {
        // SAFETY: Valid receive buffer.
        let n = unsafe { libc::recv(sock.as_raw_fd(), rbuf.as_mut_ptr().cast(), rbuf.len(), 0) };
        if n <= 0 {
            break;
        }
        let n = n as usize;
        let mut offset = 0usize;
        while offset + mem::size_of::<NlMsgHdr>() <= n {
            let hdr: NlMsgHdr = unsafe {
                std::ptr::read_unaligned(rbuf.as_ptr().add(offset).cast::<NlMsgHdr>())
            };
            let msg_len = hdr.nlmsg_len as usize;
            if msg_len < mem::size_of::<NlMsgHdr>() || offset + msg_len > n {
                break;
            }
            if hdr.nlmsg_type == NLMSG_DONE || hdr.nlmsg_type == NLMSG_ERROR {
                break 'recv_loop;
            }
            if hdr.nlmsg_type == RTM_NEWNEIGH
                && msg_len >= mem::size_of::<NlMsgHdr>() + mem::size_of::<NdMsg>()
            {
                let ndm: NdMsg = unsafe {
                    std::ptr::read_unaligned(
                        rbuf.as_ptr()
                            .add(offset + mem::size_of::<NlMsgHdr>())
                            .cast::<NdMsg>(),
                    )
                };
                // Walk attributes to extract NDA_DST (IPv4)
                let mut aoff = offset + mem::size_of::<NlMsgHdr>() + mem::size_of::<NdMsg>();
                let end = offset + msg_len;
                while aoff + 4 <= end {
                    let alen = u16::from_ne_bytes([rbuf[aoff], rbuf[aoff + 1]]) as usize;
                    let atype = u16::from_ne_bytes([rbuf[aoff + 2], rbuf[aoff + 3]]) & 0x3FFF;
                    if alen < 4 || aoff + alen > end {
                        break;
                    }
                    if atype == NDA_DST && alen >= 8 {
                        let ip = [
                            rbuf[aoff + 4],
                            rbuf[aoff + 5],
                            rbuf[aoff + 6],
                            rbuf[aoff + 7],
                        ];
                        targets.push((ndm.ndm_ifindex, ip));
                    }
                    aoff += align4(alen);
                }
            }
            offset += align4(msg_len);
        }
    }

    let mut flushed = 0usize;
    for (ifindex, ip) in targets {
        let mut del = NlBuf::new();
        del.push_struct(&NlMsgHdr {
            nlmsg_len: 0,
            nlmsg_type: RTM_DELNEIGH,
            nlmsg_flags: NLM_F_REQUEST | NLM_F_ACK,
            nlmsg_seq: 2,
            nlmsg_pid: 0,
        });
        del.push_struct(&NdMsg {
            ndm_family: libc::AF_INET as u8,
            ndm_ifindex: ifindex,
            ..Default::default()
        });
        del.put_attr(NDA_DST, &ip);
        del.finalize_msg();
        if netlink_send_and_ack(sock.as_raw_fd(), &del.buf).is_ok() {
            flushed += 1;
        }
    }
    Ok(flushed)
}

/// Destroys all lingering IPv4 TCP sockets in the current network namespace via Netlink
/// `NETLINK_SOCK_DIAG` (`SOCK_DIAG_BY_FAMILY` + `SOCK_DESTROY`, requiring `CONFIG_INET_DIAG_DESTROY`),
/// allowing instant `netns` scrub-and-reuse without synchronous `cleanup_net` RCU teardown!
pub fn destroy_all_inet_sockets_in_current_netns() -> Result<usize, SubstrateError> {
    let sock = open_netlink_socket(NETLINK_SOCK_DIAG)?;
    let mut req = NlBuf::new();
    req.push_struct(&NlMsgHdr {
        nlmsg_len: 0,
        nlmsg_type: SOCK_DIAG_BY_FAMILY,
        nlmsg_flags: NLM_F_REQUEST | NLM_F_DUMP,
        nlmsg_seq: 1,
        nlmsg_pid: 0,
    });
    req.push_struct(&InetDiagReqV2 {
        sdiag_family: libc::AF_INET as u8,
        sdiag_protocol: libc::IPPROTO_TCP as u8,
        idiag_ext: 0,
        pad: 0,
        idiag_states: 0xFFFF_FFFF,
        id: InetDiagSockId::default(),
    });
    req.finalize_msg();

    // SAFETY: Valid netlink dump buffer.
    let sent = unsafe { libc::send(sock.as_raw_fd(), req.buf.as_ptr().cast(), req.buf.len(), 0) };
    if sent < 0 {
        return Err(SubstrateError::Io(io::Error::last_os_error()));
    }

    let mut found: Vec<(u8, InetDiagSockId)> = Vec::new();
    let mut rbuf = vec![0u8; 16384];
    'recv_loop: loop {
        // SAFETY: Valid receive buffer.
        let n = unsafe { libc::recv(sock.as_raw_fd(), rbuf.as_mut_ptr().cast(), rbuf.len(), 0) };
        if n <= 0 {
            break;
        }
        let n = n as usize;
        let mut offset = 0usize;
        while offset + mem::size_of::<NlMsgHdr>() <= n {
            let hdr: NlMsgHdr = unsafe {
                std::ptr::read_unaligned(rbuf.as_ptr().add(offset).cast::<NlMsgHdr>())
            };
            let msg_len = hdr.nlmsg_len as usize;
            if msg_len < mem::size_of::<NlMsgHdr>() || offset + msg_len > n {
                break;
            }
            if hdr.nlmsg_type == NLMSG_DONE || hdr.nlmsg_type == NLMSG_ERROR {
                break 'recv_loop;
            }
            if hdr.nlmsg_type == SOCK_DIAG_BY_FAMILY
                && msg_len >= mem::size_of::<NlMsgHdr>() + mem::size_of::<InetDiagMsg>()
            {
                let diag: InetDiagMsg = unsafe {
                    std::ptr::read_unaligned(
                        rbuf.as_ptr()
                            .add(offset + mem::size_of::<NlMsgHdr>())
                            .cast::<InetDiagMsg>(),
                    )
                };
                found.push((diag.idiag_state, diag.id));
            }
            offset += align4(msg_len);
        }
    }

    let mut destroyed = 0usize;
    for (state, sock_id) in found {
        let mut kill = NlBuf::new();
        kill.push_struct(&NlMsgHdr {
            nlmsg_len: 0,
            nlmsg_type: SOCK_DESTROY,
            nlmsg_flags: NLM_F_REQUEST | NLM_F_ACK,
            nlmsg_seq: 2,
            nlmsg_pid: 0,
        });
        kill.push_struct(&InetDiagReqV2 {
            sdiag_family: libc::AF_INET as u8,
            sdiag_protocol: libc::IPPROTO_TCP as u8,
            idiag_ext: 0,
            pad: 0,
            idiag_states: 1u32 << (state as u32),
            id: sock_id,
        });
        kill.finalize_msg();
        if netlink_send_and_ack(sock.as_raw_fd(), &kill.buf).is_ok() {
            destroyed += 1;
        }
    }
    Ok(destroyed)
}
