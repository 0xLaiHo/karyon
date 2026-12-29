//! Host controlled DNS listener with anti-DNS-rebinding IP filtering and dynamic kernel eBPF
//! `allowed_ips_map` / transparent steering population.
//!
//! Pure-Rust RFC 1035 DNS A-record wire parser/encoder (zero external DNS crate dependencies).

use crate::SubstrateError;
use crate::linux::ebpf_policy::EbpfPolicyEngine;
use async_trait::async_trait;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, RwLock};
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;

const DNS_TYPE_A: u16 = 1;
const DNS_CLASS_IN: u16 = 1;
const RCODE_OK: u16 = 0;
const RCODE_FORMERR: u16 = 1;
const RCODE_NXDOMAIN: u16 = 3;
const RCODE_REFUSED: u16 = 5;

/// Pluggable upstream DNS resolver (defaults to system `tokio::net::lookup_host`; tests can
/// inject deterministic public and malicious private/IMDS rebinding answers).
#[async_trait]
pub trait UpstreamDnsResolver: Send + Sync {
    async fn resolve_a(&self, domain: &str) -> Result<Vec<(Ipv4Addr, u32)>, String>;
}

pub struct SystemUpstreamDnsResolver;

#[async_trait]
impl UpstreamDnsResolver for SystemUpstreamDnsResolver {
    async fn resolve_a(&self, domain: &str) -> Result<Vec<(Ipv4Addr, u32)>, String> {
        let addrs = tokio::net::lookup_host((domain, 443))
            .await
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for sa in addrs {
            if let IpAddr::V4(v4) = sa.ip() {
                out.push((v4, 60));
            }
        }
        Ok(out)
    }
}

/// Steering target for managed endpoints (e.g. LLM APIs -> host Broker, Git forges -> host Hub).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SteeredEndpoint {
    pub domain_pattern: String,
    /// Non-routable RFC 2544 benchmark VIP returned to the Capsule DNS client (e.g. `198.18.0.10`).
    pub virtual_ip: Ipv4Addr,
    /// Actual host gateway IP rewritten by kernel eBPF `cgroup/connect4`.
    pub target_ip: Ipv4Addr,
    /// Actual host Broker/Hub TCP port rewritten by kernel eBPF `cgroup/connect4`.
    pub target_port: u16,
}

/// Per-Capsule DNS authorization binding keyed by source Capsule IPv4 (`100.64.x.2`).
#[derive(Clone, Debug)]
pub struct CapsuleDnsBinding {
    pub capsule_id: String,
    pub cgroup_id: u64,
    /// Exact hosts (`example.com`) or suffix wildcards (`*.crates.io`).
    pub allowed_domains: Vec<String>,
    /// Managed endpoints transparently steered at `connect()` time into host Broker/Hub.
    pub steered_endpoints: Vec<SteeredEndpoint>,
    /// Optional flag for local loopback testing: when false (production default), ALL private,
    /// loopback, link-local, IMDS (`169.254.169.254`), and CGNAT (`100.64.0.0/10`) IPs are blocked.
    pub block_private_answers: bool,
}

/// Returns `true` if `ip` is a forbidden non-global IPv4 address (anti-DNS-rebinding / SSRF):
/// RFC 1918 (`10/8`, `172.16/12`, `192.168/16`), loopback (`127/8`), link-local / cloud IMDS
/// (`169.254/16`), CGNAT (`100.64/10`), unspecified (`0/8`), multicast (`224/4`), reserved (`240/4`).
pub fn is_forbidden_dns_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_multicast()
        || ip.is_unspecified()
        || a == 0
        || (a == 100 && (64..=127).contains(&b)) // RFC 6598 CGNAT 100.64.0.0/10
        || a >= 224
}

pub fn domain_matches_pattern(domain: &str, pattern: &str) -> bool {
    let d = domain.trim_end_matches('.').to_ascii_lowercase();
    let p = pattern.trim_end_matches('.').to_ascii_lowercase();
    if let Some(suffix) = p.strip_prefix("*.") {
        d == suffix || (d.ends_with(suffix) && d.as_bytes().get(d.len() - suffix.len() - 1) == Some(&b'.'))
    } else {
        d == p
    }
}

/// Host controlled DNS server translating Capsule domain queries into TTL-bounded kernel eBPF
/// allowlist and transparent steering rules.
pub struct HostDnsGuard {
    listen_addr: SocketAddr,
    bindings: Arc<RwLock<HashMap<Ipv4Addr, CapsuleDnsBinding>>>,
    task: JoinHandle<()>,
}

impl HostDnsGuard {
    pub async fn start(
        bind_addr: SocketAddr,
        ebpf: Option<Arc<EbpfPolicyEngine>>,
        upstream: Arc<dyn UpstreamDnsResolver>,
    ) -> Result<Self, SubstrateError> {
        let sock = Arc::new(UdpSocket::bind(bind_addr).await?);
        let listen_addr = sock.local_addr()?;
        let bindings: Arc<RwLock<HashMap<Ipv4Addr, CapsuleDnsBinding>>> =
            Arc::new(RwLock::new(HashMap::new()));

        let bindings_bg = bindings.clone();
        let sock_bg = sock.clone();
        let task = tokio::spawn(async move {
            let mut buf = [0u8; 1500];
            loop {
                let Ok((len, peer)) = sock_bg.recv_from(&mut buf).await else {
                    break;
                };
                let packet = buf[..len].to_vec();
                let sock_reply = sock_bg.clone();
                let bindings_r = bindings_bg.clone();
                let ebpf_r = ebpf.clone();
                let upstream_r = upstream.clone();

                tokio::spawn(async move {
                    let response = handle_dns_packet(
                        &packet,
                        peer,
                        &bindings_r,
                        ebpf_r.as_deref(),
                        upstream_r.as_ref(),
                    )
                    .await;
                    if let Some(resp_bytes) = response {
                        let _ = sock_reply.send_to(&resp_bytes, peer).await;
                    }
                });
            }
        });

        Ok(Self {
            listen_addr,
            bindings,
            task,
        })
    }

    pub fn listen_addr(&self) -> SocketAddr {
        self.listen_addr
    }

    pub fn register_capsule(&self, capsule_ip: Ipv4Addr, binding: CapsuleDnsBinding) {
        self.bindings
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(capsule_ip, binding);
    }

    pub fn remove_capsule(&self, capsule_ip: Ipv4Addr) {
        self.bindings
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&capsule_ip);
    }

    pub fn shutdown(&self) {
        self.task.abort();
    }
}

impl Drop for HostDnsGuard {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct ParsedDnsQuery {
    txid: u16,
    rd: bool,
    qname: String,
    qtype: u16,
    qclass: u16,
    question_end: usize,
}

fn parse_dns_query(pkt: &[u8]) -> Option<ParsedDnsQuery> {
    if pkt.len() < 12 {
        return None;
    }
    let txid = u16::from_be_bytes([pkt[0], pkt[1]]);
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    let rd = (flags & 0x0100) != 0;
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    if qdcount == 0 {
        return None;
    }

    let mut labels = Vec::new();
    let mut pos = 12usize;
    loop {
        if pos >= pkt.len() {
            return None;
        }
        let len = pkt[pos] as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        if (len & 0xC0) != 0 || pos + len > pkt.len() {
            return None;
        }
        let label = std::str::from_utf8(&pkt[pos..pos + len]).ok()?;
        labels.push(label.to_ascii_lowercase());
        pos += len;
    }
    if pos + 4 > pkt.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
    let qclass = u16::from_be_bytes([pkt[pos + 2], pkt[pos + 3]]);
    let question_end = pos + 4;
    Some(ParsedDnsQuery {
        txid,
        rd,
        qname: labels.join("."),
        qtype,
        qclass,
        question_end,
    })
}

fn build_dns_response(
    req_pkt: &[u8],
    q: &ParsedDnsQuery,
    rcode: u16,
    answers: &[(Ipv4Addr, u32)],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(q.question_end + answers.len() * 16);
    out.extend_from_slice(&q.txid.to_be_bytes());
    let mut flags: u16 = 0x8000 | 0x0080 | (rcode & 0x000F); // QR=1, RA=1
    if q.rd {
        flags |= 0x0100;
    }
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    out.extend_from_slice(&(answers.len() as u16).to_be_bytes()); // ANCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    out.extend_from_slice(&req_pkt[12..q.question_end]);

    for &(ip, ttl) in answers {
        // Name pointer back to offset 12 (0xC00C)
        out.extend_from_slice(&0xC00Cu16.to_be_bytes());
        out.extend_from_slice(&DNS_TYPE_A.to_be_bytes());
        out.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        out.extend_from_slice(&ttl.to_be_bytes());
        out.extend_from_slice(&4u16.to_be_bytes());
        out.extend_from_slice(&ip.octets());
    }
    out
}

/// Encodes a minimal RFC 1035 DNS A-record query packet (useful for direct probing & tests).
pub fn encode_dns_a_query(txid: u16, domain: &str) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&txid.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // Standard query, RD=1
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    for label in domain.trim_end_matches('.').split('.') {
        if !label.is_empty() {
            pkt.push(label.len() as u8);
            pkt.extend_from_slice(label.as_bytes());
        }
    }
    pkt.push(0);
    pkt.extend_from_slice(&DNS_TYPE_A.to_be_bytes());
    pkt.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
    pkt
}

/// Decodes `(rcode, Vec<Ipv4Addr>)` from a DNS response packet.
pub fn decode_dns_a_response(pkt: &[u8]) -> Option<(u16, Vec<Ipv4Addr>)> {
    if pkt.len() < 12 {
        return None;
    }
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    let rcode = flags & 0x000F;
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]);
    let mut pos = 12usize;
    for _ in 0..qdcount {
        while pos < pkt.len() {
            let l = pkt[pos] as usize;
            pos += 1;
            if l == 0 {
                break;
            }
            pos += l;
        }
        pos += 4;
    }
    let mut ips = Vec::new();
    for _ in 0..ancount {
        if pos >= pkt.len() {
            break;
        }
        if (pkt[pos] & 0xC0) == 0xC0 {
            pos += 2;
        } else {
            while pos < pkt.len() {
                let l = pkt[pos] as usize;
                pos += 1;
                if l == 0 {
                    break;
                }
                pos += l;
            }
        }
        if pos + 10 > pkt.len() {
            break;
        }
        let rtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
        let rdlen = u16::from_be_bytes([pkt[pos + 8], pkt[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > pkt.len() {
            break;
        }
        if rtype == DNS_TYPE_A && rdlen == 4 {
            ips.push(Ipv4Addr::new(
                pkt[pos],
                pkt[pos + 1],
                pkt[pos + 2],
                pkt[pos + 3],
            ));
        }
        pos += rdlen;
    }
    Some((rcode, ips))
}

async fn handle_dns_packet(
    pkt: &[u8],
    peer: SocketAddr,
    bindings: &RwLock<HashMap<Ipv4Addr, CapsuleDnsBinding>>,
    ebpf: Option<&EbpfPolicyEngine>,
    upstream: &dyn UpstreamDnsResolver,
) -> Option<Vec<u8>> {
    let q = parse_dns_query(pkt)?;
    if q.qclass != DNS_CLASS_IN {
        return Some(build_dns_response(pkt, &q, RCODE_FORMERR, &[]));
    }

    let IpAddr::V4(src_v4) = peer.ip() else {
        return Some(build_dns_response(pkt, &q, RCODE_REFUSED, &[]));
    };

    let binding = {
        let g = bindings.read().unwrap_or_else(|e| e.into_inner());
        g.get(&src_v4).cloned()
    };
    let Some(binding) = binding else {
        return Some(build_dns_response(pkt, &q, RCODE_REFUSED, &[]));
    };

    // Only A records are populated; AAAA returns empty NOERROR so dual-stack clients immediately use A!
    if q.qtype != DNS_TYPE_A {
        return Some(build_dns_response(pkt, &q, RCODE_OK, &[]));
    }

    // 1. Check transparent steered endpoints FIRST (e.g., managed LLM Broker / Git Hub)
    for steer in &binding.steered_endpoints {
        if domain_matches_pattern(&q.qname, &steer.domain_pattern) {
            if let Some(eng) = ebpf
                && eng
                    .steer_destination_ip(
                        binding.cgroup_id,
                        steer.virtual_ip,
                        steer.target_ip,
                        steer.target_port,
                        30,
                    )
                    .is_err()
            {
                return Some(build_dns_response(pkt, &q, RCODE_REFUSED, &[]));
            }
            return Some(build_dns_response(pkt, &q, RCODE_OK, &[(steer.virtual_ip, 30)]));
        }
    }

    // 2. Check egress allowlist
    let allowed = binding
        .allowed_domains
        .iter()
        .any(|pat| domain_matches_pattern(&q.qname, pat));
    if !allowed {
        return Some(build_dns_response(pkt, &q, RCODE_REFUSED, &[]));
    }

    // 3. Resolve upstream and apply anti-DNS-rebinding private/IMDS filter!
    let resolved = match upstream.resolve_a(&q.qname).await {
        Ok(list) => list,
        Err(_) => return Some(build_dns_response(pkt, &q, RCODE_NXDOMAIN, &[])),
    };
    if resolved.is_empty() {
        return Some(build_dns_response(pkt, &q, RCODE_NXDOMAIN, &[]));
    }

    let mut clean_answers = Vec::new();
    for (ip, ttl) in resolved {
        if binding.block_private_answers && is_forbidden_dns_ipv4(ip) {
            // Reject private/loopback/CGNAT/IMDS rebinding answer!
            return Some(build_dns_response(pkt, &q, RCODE_REFUSED, &[]));
        }
        let eff_ttl = ttl.clamp(1, 300);
        if let Some(eng) = ebpf
            && eng
                .allow_destination_ip(binding.cgroup_id, ip, u64::from(eff_ttl))
                .is_err()
        {
            return Some(build_dns_response(pkt, &q, RCODE_REFUSED, &[]));
        }
        clean_answers.push((ip, eff_ttl));
    }

    Some(build_dns_response(pkt, &q, RCODE_OK, &clean_answers))
}
