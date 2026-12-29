use async_trait::async_trait;
use karyon_schema::SecurityPolicy;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use thiserror::Error;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::RwLock;
use tokio::task::JoinHandle;

const PRESET_PACKAGE_REGISTRIES: &[&str] = &[
    "crates.io",
    "static.crates.io",
    "index.crates.io",
    "registry.npmjs.org",
    "pypi.org",
    "files.pythonhosted.org",
    "proxy.golang.org",
    "sum.golang.org",
    "rubygems.org",
    "repo.maven.apache.org",
];

const PRESET_GIT_FORGES: &[&str] = &[
    "github.com",
    "api.github.com",
    "gitlab.com",
    "bitbucket.org",
];

const PRESET_LLM_APIS: &[&str] = &[
    "api.anthropic.com",
    "api.openai.com",
    "generativelanguage.googleapis.com",
];

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum EgressDenyReason {
    #[error("egress policy not yet synced (failing closed)")]
    PolicyNotSynced,
    #[error("invalid CONNECT target '{0}'")]
    InvalidTarget(String),
    #[error("destination host '{0}' is not allowed by SecurityPolicy")]
    HostNotAllowed(String),
    #[error("destination port {0} is not allowed by SecurityPolicy")]
    PortNotAllowed(u16),
    #[error("DNS resolution returned no addresses for '{0}'")]
    NoResolvedAddresses(String),
    #[error("forbidden destination IP {ip}: {reason}")]
    ForbiddenIp { ip: IpAddr, reason: &'static str },
}

/// Pre-DNS policy check validating `policy_ready`, `host:port` syntax, `SecurityPolicy.egress`
/// allowlist, and literal-IP SSRF checks BEFORE any host DNS resolution occurs (`K20`).
pub fn validate_connect_policy(
    target_host_port: &str,
    policy: &SecurityPolicy,
    policy_ready: bool,
) -> Result<(String, u16), EgressDenyReason> {
    if !policy_ready {
        return Err(EgressDenyReason::PolicyNotSynced);
    }

    let (host, port) = parse_host_port(target_host_port)?;
    let host_lower = host.trim_end_matches('.').to_ascii_lowercase();
    if host_lower.is_empty() {
        return Err(EgressDenyReason::InvalidTarget(
            target_host_port.to_owned(),
        ));
    }

    // Verify target host & port against policy allowlist (default deny if empty)
    let mut host_matched = false;
    let mut port_matched = false;
    for rule in &policy.egress {
        match match_egress_rule(rule, &host_lower, port) {
            RuleMatch::HostAndPort => {
                host_matched = true;
                port_matched = true;
                break;
            }
            RuleMatch::HostOnlyWrongPort => {
                host_matched = true;
            }
            RuleMatch::NoMatch => {}
        }
    }
    if !host_matched {
        return Err(EgressDenyReason::HostNotAllowed(host_lower));
    }
    if !port_matched {
        return Err(EgressDenyReason::PortNotAllowed(port));
    }

    if let Ok(ip) = host_lower.parse::<IpAddr>()
        && let Err(reason) = check_public_ip(ip)
    {
        return Err(EgressDenyReason::ForbiddenIp { ip, reason });
    }

    Ok((host_lower, port))
}

/// Validates an `HTTP CONNECT` destination against the active `SecurityPolicy` and pre-resolved
/// DNS IP addresses, returning the exact DNS-pinned `SocketAddr` to dial (ADR-0003).
///
/// - Fails closed whenever `policy_ready == false`.
/// - Checks host & port against `policy.egress` (including `preset:package-registries`,
///   `preset:git-forges`, `preset:llm-apis`, exact hosts, and `*.domain` wildcards).
/// - Rejects ALL private/non-global IPs across EVERY resolved address (RFC 1918, loopback,
///   link-local/cloud IMDS `169.254.169.254`, CGNAT `100.64.0.0/10`, ULA, multicast, and
///   IPv4-mapped IPv6 `::ffff:169.254.169.254` / `::ffff:127.0.0.1`).
pub fn validate_connect_destination(
    target_host_port: &str,
    policy: &SecurityPolicy,
    resolved_ips: &[IpAddr],
    policy_ready: bool,
) -> Result<SocketAddr, EgressDenyReason> {
    let (host_lower, port) = validate_connect_policy(target_host_port, policy, policy_ready)?;

    if resolved_ips.is_empty() {
        return Err(EgressDenyReason::NoResolvedAddresses(host_lower));
    }

    // Reject if ANY resolved address falls inside a forbidden/private/IMDS range (blocks DNS rebinding!)
    for &ip in resolved_ips {
        if let Err(reason) = check_public_ip(ip) {
            return Err(EgressDenyReason::ForbiddenIp { ip, reason });
        }
    }

    Ok(SocketAddr::new(resolved_ips[0], port))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RuleMatch {
    NoMatch,
    HostOnlyWrongPort,
    HostAndPort,
}

fn match_egress_rule(rule: &str, host_lower: &str, port: u16) -> RuleMatch {
    let trimmed = rule.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        return RuleMatch::NoMatch;
    }

    let preset_hosts: Option<&[&str]> = match trimmed.as_str() {
        "preset:package-registries" => Some(PRESET_PACKAGE_REGISTRIES),
        "preset:git-forges" => Some(PRESET_GIT_FORGES),
        "preset:llm-apis" => Some(PRESET_LLM_APIS),
        _ => None,
    };
    if let Some(hosts) = preset_hosts {
        if hosts.contains(&host_lower) {
            return if port == 443 {
                RuleMatch::HostAndPort
            } else {
                RuleMatch::HostOnlyWrongPort
            };
        }
        return RuleMatch::NoMatch;
    }

    let (pattern_host, allowed_port) = if let Some((h, p_str)) = trimmed.rsplit_once(':') {
        if let Ok(p) = p_str.parse::<u16>() {
            (h, p)
        } else {
            (trimmed.as_str(), 443)
        }
    } else {
        (trimmed.as_str(), 443)
    };

    let host_ok = if let Some(suffix) = pattern_host.strip_prefix("*.") {
        !suffix.is_empty()
            && host_lower.len() > suffix.len() + 1
            && host_lower.ends_with(suffix)
            && host_lower.as_bytes()[host_lower.len() - suffix.len() - 1] == b'.'
    } else {
        host_lower == pattern_host
    };

    if !host_ok {
        return RuleMatch::NoMatch;
    }
    if port == allowed_port {
        RuleMatch::HostAndPort
    } else {
        RuleMatch::HostOnlyWrongPort
    }
}

fn parse_host_port(target: &str) -> Result<(&str, u16), EgressDenyReason> {
    let s = target.trim();
    if s.is_empty() || s.contains(char::is_whitespace) {
        return Err(EgressDenyReason::InvalidTarget(target.to_owned()));
    }
    if let Some(rest) = s.strip_prefix('[') {
        let Some((host, port_part)) = rest.split_once("]:") else {
            return Err(EgressDenyReason::InvalidTarget(target.to_owned()));
        };
        let port: u16 = port_part
            .parse()
            .map_err(|_| EgressDenyReason::InvalidTarget(target.to_owned()))?;
        if port == 0 || host.is_empty() {
            return Err(EgressDenyReason::InvalidTarget(target.to_owned()));
        }
        return Ok((host, port));
    }
    let Some((host, port_part)) = s.rsplit_once(':') else {
        return Err(EgressDenyReason::InvalidTarget(target.to_owned()));
    };
    if host.is_empty() || host.contains(':') {
        return Err(EgressDenyReason::InvalidTarget(target.to_owned()));
    }
    let port: u16 = port_part
        .parse()
        .map_err(|_| EgressDenyReason::InvalidTarget(target.to_owned()))?;
    if port == 0 {
        return Err(EgressDenyReason::InvalidTarget(target.to_owned()));
    }
    Ok((host, port))
}

pub fn check_public_ip(ip: IpAddr) -> Result<(), &'static str> {
    match ip {
        IpAddr::V4(v4) => check_public_v4(v4),
        IpAddr::V6(v6) => check_public_v6(v6),
    }
}

fn check_public_v4(ip: Ipv4Addr) -> Result<(), &'static str> {
    let [a, b, c, _d] = ip.octets();
    if a == 0 {
        return Err("unspecified 0.0.0.0/8");
    }
    if a == 10 {
        return Err("RFC1918 private 10.0.0.0/8");
    }
    if a == 100 && (64..=127).contains(&b) {
        return Err("CGNAT shared 100.64.0.0/10");
    }
    if a == 127 {
        return Err("loopback 127.0.0.0/8");
    }
    if a == 169 && b == 254 {
        return Err("link-local / cloud IMDS 169.254.0.0/16");
    }
    if a == 172 && (16..=31).contains(&b) {
        return Err("RFC1918 private 172.16.0.0/12");
    }
    if a == 192 && b == 0 && c == 0 {
        return Err("IETF protocol assignment 192.0.0.0/24");
    }
    if a == 192 && b == 0 && c == 2 {
        return Err("documentation 192.0.2.0/24");
    }
    if a == 192 && b == 168 {
        return Err("RFC1918 private 192.168.0.0/16");
    }
    if a == 198 && (18..=19).contains(&b) {
        return Err("benchmarking 198.18.0.0/15");
    }
    if a == 198 && b == 51 && c == 100 {
        return Err("documentation 198.51.100.0/24");
    }
    if a == 203 && b == 0 && c == 113 {
        return Err("documentation 203.0.113.0/24");
    }
    if a >= 224 {
        return Err("multicast or reserved >= 224.0.0.0/4");
    }
    Ok(())
}

fn check_public_v6(ip: Ipv6Addr) -> Result<(), &'static str> {
    if let Some(mapped) = ip.to_ipv4_mapped() {
        return check_public_v4(mapped);
    }
    let segs = ip.segments();
    // Deprecated IPv4-compatible IPv6 `::a.b.c.d`
    if segs[0..6] == [0, 0, 0, 0, 0, 0] && !(segs[6] == 0 && segs[7] <= 1) {
        let v4 = Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            (segs[6] & 0xff) as u8,
            (segs[7] >> 8) as u8,
            (segs[7] & 0xff) as u8,
        );
        return check_public_v4(v4);
    }
    // Well-known NAT64 prefix `64:ff9b::/96`
    if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2..6] == [0, 0, 0, 0] {
        let v4 = Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            (segs[6] & 0xff) as u8,
            (segs[7] >> 8) as u8,
            (segs[7] & 0xff) as u8,
        );
        return check_public_v4(v4);
    }
    if ip.is_unspecified() {
        return Err("IPv6 unspecified ::");
    }
    if ip.is_loopback() {
        return Err("IPv6 loopback ::1");
    }
    if ip.is_multicast() {
        return Err("IPv6 multicast ff00::/8");
    }
    if (segs[0] & 0xfe00) == 0xfc00 {
        return Err("IPv6 unique local fc00::/7");
    }
    if (segs[0] & 0xffc0) == 0xfe80 {
        return Err("IPv6 link-local fe80::/10");
    }
    if (segs[0] & 0xffc0) == 0xfec0 {
        return Err("IPv6 site-local fec0::/10");
    }
    Ok(())
}

#[async_trait]
pub trait DnsResolver: Send + Sync {
    async fn resolve(&self, host: &str, port: u16) -> Result<Vec<IpAddr>, std::io::Error>;
}

pub struct SystemDnsResolver;

#[async_trait]
impl DnsResolver for SystemDnsResolver {
    async fn resolve(&self, host: &str, port: u16) -> Result<Vec<IpAddr>, std::io::Error> {
        let addrs = tokio::net::lookup_host((host, port)).await?;
        Ok(addrs.map(|sa| sa.ip()).collect())
    }
}

/// Optional outbound dialer hook allowing tests to verify the EXACT DNS-pinned `SocketAddr`
/// without hitting the public internet while still exercising live `HTTP CONNECT` TCP tunneling.
#[async_trait]
pub trait ConnectDialer: Send + Sync {
    async fn connect(&self, pinned_addr: SocketAddr) -> Result<TcpStream, std::io::Error>;
}

pub struct DirectTcpDialer;

#[async_trait]
impl ConnectDialer for DirectTcpDialer {
    async fn connect(&self, pinned_addr: SocketAddr) -> Result<TcpStream, std::io::Error> {
        TcpStream::connect(pinned_addr).await
    }
}

/// DNS-pinned, anti-SSRF `HTTP CONNECT` egress proxy (ADR-0003).
/// Fails closed until `mark_policy_synced(true)` is explicitly called.
pub struct EgressConnectProxy {
    local_addr: SocketAddr,
    policy: Arc<RwLock<SecurityPolicy>>,
    policy_ready: Arc<AtomicBool>,
    task: JoinHandle<()>,
}

impl EgressConnectProxy {
    #[cfg(unix)]
    pub(crate) fn bind_capsule_socket(
        path: &std::path::Path,
        policy: SecurityPolicy,
        ready: Arc<AtomicBool>,
        node_admission: Arc<AtomicBool>,
    ) -> Result<JoinHandle<()>, std::io::Error> {
        if path.exists() { std::fs::remove_file(path)?; }
        let listener = tokio::net::UnixListener::bind(path)?;
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o666))?;
        let policy = Arc::new(RwLock::new(policy));
        Ok(tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let (p, r, gate) = (policy.clone(), ready.clone(), node_admission.clone());
                tokio::spawn(async move {
                    let _ = handle_connect_client(stream, p, r, Some(gate), Arc::new(SystemDnsResolver), Arc::new(DirectTcpDialer)).await;
                });
            }
        }))
    }
    pub async fn start(
        initial_policy: SecurityPolicy,
        policy_ready: bool,
        resolver: Arc<dyn DnsResolver>,
        dialer: Arc<dyn ConnectDialer>,
    ) -> Result<Self, std::io::Error> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let local_addr = listener.local_addr()?;
        let policy = Arc::new(RwLock::new(initial_policy));
        let ready = Arc::new(AtomicBool::new(policy_ready));

        let pol_c = policy.clone();
        let ready_c = ready.clone();
        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let pol = pol_c.clone();
                let rdy = ready_c.clone();
                let res = resolver.clone();
                let dial = dialer.clone();
                tokio::spawn(async move {
                    let _ = handle_connect_client(stream, pol, rdy, None, res, dial).await;
                });
            }
        });

        Ok(Self {
            local_addr,
            policy,
            policy_ready: ready,
            task,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub async fn update_policy(&self, policy: SecurityPolicy, ready: bool) {
        *self.policy.write().await = policy;
        self.policy_ready.store(ready, Ordering::SeqCst);
    }

    pub fn set_policy_ready(&self, ready: bool) {
        self.policy_ready.store(ready, Ordering::SeqCst);
    }
}

impl Drop for EgressConnectProxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn handle_connect_client(
    stream: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    policy: Arc<RwLock<SecurityPolicy>>,
    policy_ready: Arc<AtomicBool>,
    node_admission: Option<Arc<AtomicBool>>,
    resolver: Arc<dyn DnsResolver>,
    dialer: Arc<dyn ConnectDialer>,
) -> Result<(), std::io::Error> {
    let mut reader = BufReader::new(stream);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).await? == 0 {
        return Ok(());
    }
    // Drain request headers until CRLF blank line
    loop {
        let mut hdr = String::new();
        let n = reader.read_line(&mut hdr).await?;
        if n == 0 || hdr == "\r\n" || hdr == "\n" {
            break;
        }
    }

    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let mut client = reader.into_inner();

    if !method.eq_ignore_ascii_case("CONNECT") {
        client
            .write_all(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n")
            .await?;
        return Ok(());
    }

    let admission = || policy_ready.load(Ordering::SeqCst)
        && node_admission.as_ref().is_none_or(|gate| gate.load(Ordering::Acquire));
    let is_ready = admission();
    let current_policy = policy.read().await.clone();

    if !is_ready {
        client
            .write_all(
                b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 27\r\n\r\negress policy not yet ready",
            )
            .await?;
        return Ok(());
    }

    // K20: Enforce host/port allowlist & literal-IP SSRF checks BEFORE calling host DNS resolver
    // so denied domains can NEVER exfiltrate data via DNS queries!
    let (host, port) = match validate_connect_policy(target, &current_policy, true) {
        Ok(hp) => hp,
        Err(reason @ EgressDenyReason::InvalidTarget(_)) => {
            let msg = reason.to_string();
            let resp = format!(
                "HTTP/1.1 400 Bad Request\r\nContent-Length: {}\r\n\r\n{msg}",
                msg.len()
            );
            client.write_all(resp.as_bytes()).await?;
            return Ok(());
        }
        Err(reason) => {
            let msg = reason.to_string();
            let resp = format!(
                "HTTP/1.1 403 Forbidden\r\nContent-Length: {}\r\n\r\n{msg}",
                msg.len()
            );
            client.write_all(resp.as_bytes()).await?;
            return Ok(());
        }
    };

    let resolved = match resolver.resolve(&host, port).await {
        Ok(ips) => ips,
        Err(e) => {
            let msg = format!("DNS resolution failed: {e}");
            let resp = format!(
                "HTTP/1.1 502 Bad Gateway\r\nContent-Length: {}\r\n\r\n{msg}",
                msg.len()
            );
            client.write_all(resp.as_bytes()).await?;
            return Ok(());
        }
    };

    let pinned_addr = match validate_connect_destination(target, &current_policy, &resolved, true) {
        Ok(addr) => addr,
        Err(reason) => {
            let msg = reason.to_string();
            let resp = format!(
                "HTTP/1.1 403 Forbidden\r\nContent-Length: {}\r\n\r\n{msg}",
                msg.len()
            );
            client.write_all(resp.as_bytes()).await?;
            return Ok(());
        }
    };

    if !admission() {
        client.write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n").await?;
        return Ok(());
    }
    let mut upstream = match dialer.connect(pinned_addr).await {
        Ok(s) => s,
        Err(e) => {
            let msg = format!("upstream dial failed: {e}");
            let resp = format!(
                "HTTP/1.1 502 Bad Gateway\r\nContent-Length: {}\r\n\r\n{msg}",
                msg.len()
            );
            client.write_all(resp.as_bytes()).await?;
            return Ok(());
        }
    };

    client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await?;
    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    Ok(())
}
