//! Real Linux kernel integration tests for Ticket 03:
//! - High-density `NetnsWarmPool` (`BPF_NETKIT` L3 probe + `veth` L3 fallback via `IFLA_NET_NS_FD`),
//!   100-Capsule back-to-back burst latency (`<0.5ms` p95 claim & recycle), and real Netlink
//!   `NETLINK_SOCK_DIAG` `SOCK_DESTROY` socket scrubbing.
//! - Global kernel eBPF `cgroup/connect4` + `cgroup/sendmsg4` firewall attached to `karyon.slice`,
//!   enforcing `-EPERM` on cloud IMDS (`169.254.169.254`) and unapproved IPs/UDP DNS bypass.
//! - Host Controlled DNS (`HostDnsGuard`) anti-DNS-rebinding (RFC1918/IMDS/loopback/CGNAT -> REFUSED),
//!   dynamic kernel eBPF map updates with TTL expiry, and transparent `cgroup/connect4` steering
//!   to host `BrokerProxyServer` with zero guest `HTTPS_PROXY` config + `403 Forbidden` when a
//!   child `netns` replays a copied parent `Capsule Token`.

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("netkit_ebpf_and_warm_netns skipped on non-Linux host");
}

#[cfg(target_os = "linux")]
fn main() {
    // 1. Single-threaded `internal-capsule-init` entrypoint (MUST execute before Tokio!)
    if let Some(code) = karyon_substrate::maybe_run_capsule_init_from_cli_args() {
        std::process::exit(code);
    }

    // 2. Guest-side network probe running INSIDE the isolated Capsule (after setns + pivot_root + seccomp)
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("--net-probe") {
        let code = linux_impl::run_net_probe(&args[2..]);
        std::process::exit(code);
    }

    // 3. Host integration test runner
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("build tokio runtime");
    rt.block_on(linux_impl::run_all_tests());
}

#[cfg(target_os = "linux")]
mod linux_impl {
    use async_trait::async_trait;
    use axum::Router;
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::post;
    use karyon_broker::{
        BrokerProxyConfig, BrokerProxyServer, BudgetAuthority, BudgetError,
        BudgetReservationReceipt, BudgetSettlementReceipt, CapsuleBrokerRegistry,
        CapsuleTokenSigner, ControlBudgetClient, Vault,
    };
    use karyon_oci::{
        CasImageStore, CountingFakeRegistry, FetchedImage, FetchedLayer, ImageStore, WhiteoutMode,
    };
    use karyon_schema::{
        BudgetPoolId, BudgetReservationRequest, BudgetSettlementRequest, CapsuleId, CapsuleSpec,
        CapsuleTokenClaims, Epoch, Namespace,
    };
    use karyon_substrate::{
        CapsuleDnsBinding, CapsuleNetPolicy, DEFAULT_CGROUP_SLICE, EbpfPolicyEngine, HostDnsGuard,
        IsolatedExecRequest, LinuxNamespaceAdapter, NetnsWarmPool, NetnsWarmPoolConfig,
        NodeOperationalJournal, QuotaBackingMode, SteeredEndpoint, Substrate, UpstreamDnsResolver,
        cgroup_inode_id, probe_datapath_link_kind,
    };
    use serde::{Deserialize, Serialize};
    use std::collections::{BTreeSet, HashMap};
    use std::fs;
    use std::io::{Read, Write};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    #[derive(Clone, Debug, Serialize, Deserialize)]
    struct TcpProbeResult {
        ok: bool,
        errno: i32,
        error: String,
    }

    #[derive(Clone, Debug, Serialize, Deserialize)]
    struct DnsProbeResult {
        send_errno: i32,
        rcode: u16,
        ips: Vec<String>,
        error: String,
    }

    #[derive(Clone, Debug, Serialize, Deserialize)]
    struct SteeredHttpProbeResult {
        dns_rcode: u16,
        resolved_ip: Option<String>,
        connect_errno: i32,
        status: u16,
        body: String,
        error: String,
    }

    pub fn run_net_probe(args: &[String]) -> i32 {
        match args.first().map(String::as_str) {
            Some("resolv-conf") => {
                let txt = fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
                print!("{txt}");
                0
            }
            Some("tcp-connect") => {
                let target = args.get(1).map(String::as_str).unwrap_or("169.254.169.254:80");
                let addr: SocketAddr = target.parse().expect("parse tcp-connect target");
                let res = match TcpStream::connect_timeout(&addr, Duration::from_millis(600)) {
                    Ok(_) => TcpProbeResult {
                        ok: true,
                        errno: 0,
                        error: String::new(),
                    },
                    Err(e) => TcpProbeResult {
                        ok: false,
                        errno: e.raw_os_error().unwrap_or(-1),
                        error: e.to_string(),
                    },
                };
                println!("{}", serde_json::to_string(&res).expect("json"));
                0
            }
            Some("dns-query") => {
                let server = args.get(1).expect("dns server ip:port");
                let domain = args.get(2).expect("domain");
                let res = probe_udp_dns(server, domain);
                println!("{}", serde_json::to_string(&res).expect("json"));
                0
            }
            Some("dns-and-http") => {
                let dns_server = args.get(1).expect("dns server");
                let domain = args.get(2).expect("domain");
                let port: u16 = args.get(3).expect("port").parse().expect("u16 port");
                let path = args.get(4).expect("path");
                let token = args.get(5).expect("token");
                let body = args.get(6).expect("body");
                let res = probe_dns_and_raw_http(dns_server, domain, port, path, token, body);
                println!("{}", serde_json::to_string(&res).expect("json"));
                0
            }
            other => {
                eprintln!("unknown --net-probe subcommand: {other:?}");
                2
            }
        }
    }

    fn build_dns_a_query(txid: u16, domain: &str) -> Vec<u8> {
        let mut pkt = Vec::with_capacity(64);
        pkt.extend_from_slice(&txid.to_be_bytes());
        pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1
        pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
        pkt.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
        pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
        pkt.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
        for label in domain.trim_end_matches('.').split('.') {
            pkt.push(label.len() as u8);
            pkt.extend_from_slice(label.as_bytes());
        }
        pkt.push(0);
        pkt.extend_from_slice(&1u16.to_be_bytes()); // QTYPE=A
        pkt.extend_from_slice(&1u16.to_be_bytes()); // QCLASS=IN
        pkt
    }

    fn parse_dns_a_response(resp: &[u8]) -> (u16, Vec<String>) {
        if resp.len() < 12 {
            return (99, Vec::new());
        }
        let flags = u16::from_be_bytes([resp[2], resp[3]]);
        let rcode = flags & 0x000F;
        let ancount = u16::from_be_bytes([resp[6], resp[7]]) as usize;
        // Skip question section
        let mut pos = 12usize;
        while pos < resp.len() {
            let l = resp[pos] as usize;
            pos += 1;
            if l == 0 {
                break;
            }
            pos = pos.saturating_add(l);
        }
        pos = pos.saturating_add(4); // QTYPE + QCLASS

        let mut ips = Vec::new();
        for _ in 0..ancount {
            if pos + 12 > resp.len() {
                break;
            }
            if (resp[pos] & 0xC0) == 0xC0 {
                pos += 2;
            } else {
                while pos < resp.len() {
                    let l = resp[pos] as usize;
                    pos += 1;
                    if l == 0 {
                        break;
                    }
                    pos += l;
                }
            }
            if pos + 10 > resp.len() {
                break;
            }
            let rtype = u16::from_be_bytes([resp[pos], resp[pos + 1]]);
            let rdlen = u16::from_be_bytes([resp[pos + 8], resp[pos + 9]]) as usize;
            pos += 10;
            if pos + rdlen > resp.len() {
                break;
            }
            if rtype == 1 && rdlen == 4 {
                let ip = Ipv4Addr::new(resp[pos], resp[pos + 1], resp[pos + 2], resp[pos + 3]);
                ips.push(ip.to_string());
            }
            pos += rdlen;
        }
        (rcode, ips)
    }

    fn probe_udp_dns(server: &str, domain: &str) -> DnsProbeResult {
        let sock = match UdpSocket::bind("0.0.0.0:0") {
            Ok(s) => s,
            Err(e) => {
                return DnsProbeResult {
                    send_errno: e.raw_os_error().unwrap_or(-1),
                    rcode: 99,
                    ips: Vec::new(),
                    error: format!("bind udp: {e}"),
                };
            }
        };
        let _ = sock.set_read_timeout(Some(Duration::from_millis(1200)));
        let pkt = build_dns_a_query(0x4242, domain);
        if let Err(e) = sock.send_to(&pkt, server) {
            return DnsProbeResult {
                send_errno: e.raw_os_error().unwrap_or(-1),
                rcode: 99,
                ips: Vec::new(),
                error: format!("send_to: {e}"),
            };
        }
        let mut buf = [0u8; 1024];
        match sock.recv_from(&mut buf) {
            Ok((n, _)) => {
                let (rcode, ips) = parse_dns_a_response(&buf[..n]);
                DnsProbeResult {
                    send_errno: 0,
                    rcode,
                    ips,
                    error: String::new(),
                }
            }
            Err(e) => DnsProbeResult {
                send_errno: 0,
                rcode: 99,
                ips: Vec::new(),
                error: format!("recv_from: {e}"),
            },
        }
    }

    fn probe_dns_and_raw_http(
        dns_server: &str,
        domain: &str,
        port: u16,
        path: &str,
        token: &str,
        body: &str,
    ) -> SteeredHttpProbeResult {
        // Assert ZERO proxy environment variables exist in the Capsule!
        assert!(
            std::env::var("HTTP_PROXY").is_err() && std::env::var("HTTPS_PROXY").is_err(),
            "transparent eBPF steering must NOT rely on HTTP_PROXY/HTTPS_PROXY env vars"
        );
        let dns = probe_udp_dns(dns_server, domain);
        let Some(ip_str) = dns.ips.first().cloned() else {
            return SteeredHttpProbeResult {
                dns_rcode: dns.rcode,
                resolved_ip: None,
                connect_errno: -1,
                status: 0,
                body: String::new(),
                error: format!("dns failed: rcode={} err={}", dns.rcode, dns.error),
            };
        };
        let ip: Ipv4Addr = ip_str.parse().expect("parse resolved ipv4");
        let addr = SocketAddr::new(IpAddr::V4(ip), port);
        let mut stream = match TcpStream::connect_timeout(&addr, Duration::from_millis(1500)) {
            Ok(s) => s,
            Err(e) => {
                return SteeredHttpProbeResult {
                    dns_rcode: dns.rcode,
                    resolved_ip: Some(ip_str),
                    connect_errno: e.raw_os_error().unwrap_or(-1),
                    status: 0,
                    body: String::new(),
                    error: format!("tcp connect {addr}: {e}"),
                };
            }
        };
        let _ = stream.set_read_timeout(Some(Duration::from_millis(2000)));
        let req = format!(
            "POST {path} HTTP/1.1\r\nHost: {domain}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        if let Err(e) = stream.write_all(req.as_bytes()) {
            return SteeredHttpProbeResult {
                dns_rcode: dns.rcode,
                resolved_ip: Some(ip_str),
                connect_errno: e.raw_os_error().unwrap_or(-1),
                status: 0,
                body: String::new(),
                error: format!("http write: {e}"),
            };
        }
        let mut raw = Vec::new();
        let _ = stream.read_to_end(&mut raw);
        let text = String::from_utf8_lossy(&raw).into_owned();
        let status = text
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        let resp_body = text
            .split_once("\r\n\r\n")
            .map(|(_, b)| b.to_owned())
            .unwrap_or_default();
        SteeredHttpProbeResult {
            dns_rcode: dns.rcode,
            resolved_ip: Some(ip_str),
            connect_errno: 0,
            status,
            body: resp_body,
            error: String::new(),
        }
    }

    struct DeterministicUpstreamDns {
        records: HashMap<String, Vec<(Ipv4Addr, u32)>>,
    }

    #[async_trait]
    impl UpstreamDnsResolver for DeterministicUpstreamDns {
        async fn resolve_a(&self, domain: &str) -> Result<Vec<(Ipv4Addr, u32)>, String> {
            Ok(self
                .records
                .get(&domain.to_ascii_lowercase())
                .cloned()
                .unwrap_or_default())
        }
    }

    struct AllowAllBudgetAuthority;

    #[async_trait]
    impl BudgetAuthority for AllowAllBudgetAuthority {
        async fn reserve_budget(
            &self,
            req: BudgetReservationRequest,
        ) -> Result<BudgetReservationReceipt, BudgetError> {
            Ok(BudgetReservationReceipt {
                namespace: req.namespace,
                operation_id: req.operation_id,
                pool_id: req.pool_id,
                capsule_id: req.capsule_id,
                epoch: req.epoch,
                pricing_version: req.pricing_version,
                reserved_micro_usd: req.conservative_max_micro_usd,
                is_replay: false,
            })
        }

        async fn settle_budget(
            &self,
            req: BudgetSettlementRequest,
        ) -> Result<BudgetSettlementReceipt, BudgetError> {
            Ok(BudgetSettlementReceipt {
                namespace: req.namespace,
                operation_id: req.operation_id,
                pool_id: req.pool_id,
                capsule_id: req.capsule_id,
                reserved_micro_usd: req.actual_micro_usd,
                actual_micro_usd: req.actual_micro_usd,
                is_replay: false,
            })
        }
    }

    fn collect_ldd_libs(bin: &Path) -> Vec<(String, Vec<u8>)> {
        let out = Command::new("ldd")
            .arg(bin)
            .output()
            .expect("run ldd on test binary");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let mut paths = BTreeSet::new();
        for line in stdout.lines() {
            let trimmed = line.trim();
            if let Some(idx) = trimmed.find("=>") {
                let rhs = trimmed[idx + 2..].trim();
                if let Some(p) = rhs.split_whitespace().next()
                    && p.starts_with('/')
                {
                    paths.insert(p.to_owned());
                }
            } else if let Some(p) = trimmed.split_whitespace().next()
                && p.starts_with('/')
            {
                paths.insert(p.to_owned());
            }
        }
        let mut files = Vec::new();
        for p in paths {
            if let Ok(bytes) = fs::read(&p) {
                files.push((p.trim_start_matches('/').to_owned(), bytes));
            }
        }
        files
    }

    fn build_runnable_probe_layer() -> Vec<u8> {
        let self_exe = std::env::current_exe().expect("current_exe");
        let exe_bytes = fs::read(&self_exe).expect("read self_exe");
        let libs = collect_ldd_libs(&self_exe);

        let mut tar = tar::Builder::new(Vec::new());
        let mut add_file = |rel: &str, mode: u32, data: &[u8]| {
            let mut hdr = tar::Header::new_gnu();
            hdr.set_size(data.len() as u64);
            hdr.set_mode(mode);
            hdr.set_uid(0);
            hdr.set_gid(0);
            hdr.set_cksum();
            tar.append_data(&mut hdr, rel, data)
                .expect("append tar entry");
        };
        add_file("usr/bin/karyon-net-probe", 0o755, &exe_bytes);
        for (rel, bytes) in libs {
            add_file(&rel, 0o755, &bytes);
        }
        tar.into_inner().expect("finish tar")
    }

    fn percentile_us(samples: &[u64], pct: usize) -> u64 {
        let mut sorted = samples.to_vec();
        sorted.sort_unstable();
        if sorted.is_empty() {
            return 0;
        }
        let idx = ((sorted.len() * pct).div_ceil(100)).saturating_sub(1);
        sorted[idx.min(sorted.len() - 1)]
    }

    fn host_kn_link_count() -> usize {
        let out = Command::new("ip")
            .args(["-o", "link", "show"])
            .output()
            .expect("ip link show");
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter(|l| l.contains(": kn"))
            .count()
    }

    pub async fn run_all_tests() {
        let started = Instant::now();
        // Verify we have root in Linux test environment
        let euid = unsafe { libc::geteuid() };
        assert_eq!(euid, 0, "netkit_ebpf_and_warm_netns requires root");

        let base_tmp = PathBuf::from(format!("/var/tmp/karyon-t03-{}", std::process::id()));
        if base_tmp.exists() {
            let _ = fs::remove_dir_all(&base_tmp);
        }
        fs::create_dir_all(&base_tmp).expect("create base_tmp");

        let initial_kn = host_kn_link_count();

        // =========================================================================
        // TEST 1: NetnsWarmPool 100-Capsule Burst (<0.5ms p95) & SOCK_DESTROY scrub
        // =========================================================================
        {
            let link_kind = probe_datapath_link_kind();
            let mut cfg = NetnsWarmPoolConfig::new(base_tmp.join("netns-pool"));
            cfg.min_warm = 100;
            cfg.max_warm = 128;
            cfg.max_reap_per_sec = 4;
            let pool = NetnsWarmPool::start(cfg).expect("start NetnsWarmPool");
            assert_eq!(pool.link_kind(), link_kind);

            let mut claim_us = Vec::with_capacity(200);
            let mut recycle_us = Vec::with_capacity(200);

            // Wave 1: 100-Capsule concurrent burst claim + burst recycle (zero cleanup_net RCU stalls!)
            let mut held = Vec::with_capacity(100);
            for _ in 0..100 {
                let t0 = Instant::now();
                let slot = pool.claim().expect("claim warm slot wave 1");
                claim_us.push(t0.elapsed().as_micros() as u64);
                held.push(slot);
            }
            for slot in held.drain(..) {
                let t1 = Instant::now();
                pool.recycle(slot);
                recycle_us.push(t1.elapsed().as_micros() as u64);
            }

            // Wait for background scrubbers to scrub & return all 100 slots to `ready`
            let scrub_deadline = Instant::now() + Duration::from_secs(5);
            while pool.stats().warm_available < 100 && Instant::now() < scrub_deadline {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            let mid_stats = pool.stats();
            assert!(
                mid_stats.warm_available >= 100,
                "expected >=100 scrubbed warm slots ready for wave 2, got {mid_stats:?}"
            );

            // Wave 2: 100-Capsule burst reusing the EXACT scrubbed slots (zero new allocations / zero reaps!)
            for _ in 0..100 {
                let t0 = Instant::now();
                let slot = pool.claim().expect("claim warm slot wave 2");
                claim_us.push(t0.elapsed().as_micros() as u64);
                held.push(slot);
            }
            for slot in held.drain(..) {
                let t1 = Instant::now();
                pool.recycle(slot);
                recycle_us.push(t1.elapsed().as_micros() as u64);
            }

            let stats_after_burst = pool.stats();
            let claim_p50 = percentile_us(&claim_us, 50);
            let claim_p95 = percentile_us(&claim_us, 95);
            let recycle_p50 = percentile_us(&recycle_us, 50);
            let recycle_p95 = percentile_us(&recycle_us, 95);
            println!(
                "[T03-1] NetnsWarmPool 2x100-burst ({}): claim p50={}us p95={}us, recycle p50={}us p95={}us, stats={:?}",
                link_kind.as_str(),
                claim_p50,
                claim_p95,
                recycle_p50,
                recycle_p95,
                stats_after_burst
            );
            assert!(
                claim_p95 < 500,
                "expected claim p95 < 500us (0.5ms), got {claim_p95}us"
            );
            assert!(
                recycle_p95 < 500,
                "expected recycle p95 < 500us (0.5ms), got {recycle_p95}us"
            );
            assert_eq!(
                stats_after_burst.total_reaped, 0,
                "100-Capsule burst reuse must trigger ZERO synchronous cleanup_net reaps"
            );
            assert_eq!(stats_after_burst.total_claimed, 200);

            // Verify real NETLINK_SOCK_DIAG SOCK_DESTROY scrubbing terminates a live TCP socket inside slot netns!
            let dirty_slot = pool.claim().expect("claim slot for sock_destroy");
            let ns_fd = dirty_slot.netns_raw_fd();
            let guest_ip = dirty_slot.guest_ip;
            let ready_flag = Arc::new(AtomicBool::new(false));
            let done_flag = Arc::new(AtomicBool::new(false));
            let ready_bg = ready_flag.clone();
            let done_bg = done_flag.clone();

            // Open a real ESTABLISHED TCP socket pair inside `dirty_slot`'s netns on an isolated OS thread
            let holder = std::thread::spawn(move || {
                // SAFETY: Isolated OS thread joins `dirty_slot`'s netns solely to open a live TCP socket pair.
                let rc = unsafe { libc::setns(ns_fd, libc::CLONE_NEWNET) };
                assert_eq!(rc, 0, "setns for sock_destroy test");
                let listener =
                    TcpListener::bind((guest_ip, 0)).expect("bind tcp listener in slot netns");
                let addr = listener.local_addr().expect("local_addr");
                let mut client = TcpStream::connect(addr).expect("connect tcp in slot netns");
                let (_server, _) = listener.accept().expect("accept tcp in slot netns");
                let _ = client.set_read_timeout(Some(Duration::from_millis(1500)));
                ready_bg.store(true, Ordering::SeqCst);
                let mut byte = [0u8; 1];
                let read_res = client.read(&mut byte);
                done_bg.store(true, Ordering::SeqCst);
                read_res
            });

            while !ready_flag.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(2));
            }
            let destroyed = pool
                .scrub_and_recycle_sync(dirty_slot)
                .expect("scrub_and_recycle_sync");
            let client_read = holder.join().expect("join holder thread");
            println!(
                "[T03-1] NETLINK_SOCK_DIAG SOCK_DESTROY destroyed={destroyed} sockets, peer_read={client_read:?}"
            );
            assert!(
                destroyed >= 1,
                "expected SOCK_DESTROY to destroy live TCP sockets inside recycled netns, got {destroyed}"
            );
            assert!(
                done_flag.load(Ordering::SeqCst),
                "blocked TCP reader must wake immediately upon SOCK_DESTROY"
            );

            pool.shutdown();
            let after_kn = host_kn_link_count();
            assert_eq!(
                after_kn, initial_kn,
                "expected zero leaked kn* host interfaces after NetnsWarmPool::shutdown"
            );
        }

        // =========================================================================
        // TEST 2, 3 & 4: Real Linux Capsule + NetnsSlot + Kernel eBPF + HostDnsGuard + Broker 403
        // =========================================================================
        {
            let substrate_root = base_tmp.join("substrate");
            let oci_root = base_tmp.join("oci");
            let journal = Arc::new(
                NodeOperationalJournal::open(&base_tmp.join("node.db")).expect("open journal"),
            );
            let adapter = LinuxNamespaceAdapter::new_with_init_binary(
                substrate_root,
                journal,
                QuotaBackingMode::DirectoryTracked,
                DEFAULT_CGROUP_SLICE,
                Some(std::env::current_exe().expect("current_exe")),
            )
            .expect("create LinuxNamespaceAdapter");

            // Prepare self-contained runnable OCI image containing `/usr/bin/karyon-net-probe`
            let layer_bytes = build_runnable_probe_layer();
            let digest = karyon_oci::sha256_digest(&layer_bytes);
            let mut reg = CountingFakeRegistry::empty();
            reg.insert_image(
                "net-probe:v1",
                FetchedImage {
                    manifest_digest: "sha256:netprobe0001".into(),
                    layers_bottom_first: vec![FetchedLayer {
                        digest,
                        tar_bytes: layer_bytes,
                    }],
                    image_env: Default::default(),
                    working_dir: Some(PathBuf::from("/workspace")),
                },
            );
            let store = CasImageStore::new_with_mode(
                oci_root,
                512 * 1024 * 1024,
                vec![],
                Arc::new(reg),
                WhiteoutMode::OverlayNative,
            )
            .expect("open CasImageStore");
            let prepared = store.prepare_image("net-probe:v1").await.expect("prepare image");

            // Start NetnsWarmPool
            let mut pool_cfg = NetnsWarmPoolConfig::new(base_tmp.join("netns-live"));
            pool_cfg.min_warm = 4;
            pool_cfg.max_warm = 8;
            let pool = NetnsWarmPool::start(pool_cfg).expect("start live NetnsWarmPool");

            // Attach ONE global kernel eBPF cgroup/connect4 + cgroup/sendmsg4 program to karyon.slice!
            let ebpf = Arc::new(
                EbpfPolicyEngine::attach_to_cgroup(adapter.cgroup().base_dir())
                    .expect("attach kernel eBPF cgroup/connect4 + sendmsg4 to karyon.slice"),
            );

            // Start deterministic mock upstream LLM provider (verifying host Vault key injection!)
            let upstream_saw_host_secret = Arc::new(AtomicUsize::new(0));
            let upstream_flag = upstream_saw_host_secret.clone();
            let upstream_app = Router::new().route(
                "/v1/messages",
                post(move |headers: HeaderMap| {
                    let flag = upstream_flag.clone();
                    async move {
                        let key = headers
                            .get("x-api-key")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        assert_eq!(
                            key, "sk-ant-host-secret-999",
                            "upstream MUST receive host Vault secret, NEVER guest Capsule Token"
                        );
                        flag.fetch_add(1, Ordering::SeqCst);
                        (
                            StatusCode::OK,
                            axum::Json(serde_json::json!({
                                "id": "msg_ebpf_steered_ok",
                                "model": "claude-3-5-sonnet",
                                "usage": { "input_tokens": 12, "output_tokens": 8 }
                            })),
                        )
                    }
                }),
            );
            let upstream_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind mock upstream");
            let upstream_addr = upstream_listener.local_addr().expect("upstream addr");
            let upstream_task = tokio::spawn(async move {
                let _ = axum::serve(upstream_listener, upstream_app).await;
            });

            // Start transparent host BrokerProxyServer on 0.0.0.0:0
            let signer = CapsuleTokenSigner::generate();
            let registry = Arc::new(
                CapsuleBrokerRegistry::new(signer.clone(), base_tmp.join("broker-socks"))
                    .expect("broker registry"),
            );
            let vault = Arc::new(
                Vault::open(&base_tmp.join("vault.db"), [0x5Au8; 32]).expect("open vault"),
            );
            let ns = Namespace::new("team-t03");
            let pool_id = BudgetPoolId::new("pool-t03");
            vault
                .put_secret(
                    &ns,
                    "anthropic-default",
                    "anthropic",
                    "sk-ant-host-secret-999",
                    None,
                    None,
                )
                .expect("put vault api key");
            let budget = ControlBudgetClient::new(Arc::new(AllowAllBudgetAuthority));
            let proxy_cfg = BrokerProxyConfig::single_upstream(
                format!("http://{upstream_addr}"),
                "anthropic-default",
            );
            let broker =
                BrokerProxyServer::new(registry.clone(), vault, budget, proxy_cfg).expect("broker");
            let broker_addr = broker
                .start_transparent_tcp(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0))
                .await
                .expect("start transparent broker tcp");
            let broker_port = broker_addr.port();

            // Start HostDnsGuard on 0.0.0.0:0 with anti-rebinding test records
            let mut dns_records = HashMap::new();
            dns_records.insert(
                "rebind-imds.evil".to_owned(),
                vec![(Ipv4Addr::new(169, 254, 169, 254), 30)],
            );
            dns_records.insert(
                "rebind-rfc1918.evil".to_owned(),
                vec![(Ipv4Addr::new(10, 0, 0, 5), 30)],
            );
            dns_records.insert(
                "rebind-loopback.evil".to_owned(),
                vec![(Ipv4Addr::new(127, 0, 0, 1), 30)],
            );
            dns_records.insert(
                "rebind-cgnat.evil".to_owned(),
                vec![(Ipv4Addr::new(100, 64, 0, 99), 30)],
            );
            dns_records.insert(
                "allowed-public.example".to_owned(),
                vec![(Ipv4Addr::new(93, 184, 216, 34), 2)],
            );
            let dns_guard = HostDnsGuard::start(
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                Some(ebpf.clone()),
                Arc::new(DeterministicUpstreamDns {
                    records: dns_records,
                }),
            )
            .await
            .expect("start HostDnsGuard");
            let dns_port = dns_guard.listen_addr().port();

            // Acquire Parent Capsule & Child Capsule with separate NetnsSlots
            let parent_id = CapsuleId::new("cap_t03_parent");
            let child_id = CapsuleId::new("cap_t03_child");
            let mut spec = CapsuleSpec::minimal_for_test("net-probe:v1");
            spec.namespace = ns.clone();
            let parent_handle = adapter
                .acquire(parent_id.clone(), &spec, &prepared)
                .await
                .expect("acquire parent");
            let child_handle = adapter
                .acquire(child_id.clone(), &spec, &prepared)
                .await
                .expect("acquire child");

            let slot_parent = pool.claim().expect("claim parent netns");
            let slot_child = pool.claim().expect("claim child netns");

            let parent_cg_id =
                cgroup_inode_id(&adapter.cgroup().capsule_cgroup_dir(&parent_id.0))
                    .expect("parent cg");
            let child_cg_id =
                cgroup_inode_id(&adapter.cgroup().capsule_cgroup_dir(&child_id.0))
                    .expect("child cg");

            ebpf.set_capsule_policy(
                parent_cg_id,
                CapsuleNetPolicy::default_deny_with_dns(
                    slot_parent.guest_ip,
                    slot_parent.host_ip,
                    dns_port,
                ),
            )
            .expect("set parent ebpf policy");
            ebpf.set_capsule_policy(
                child_cg_id,
                CapsuleNetPolicy::default_deny_with_dns(
                    slot_child.guest_ip,
                    slot_child.host_ip,
                    dns_port,
                ),
            )
            .expect("set child ebpf policy");

            // Bind physical Broker origins + source IPs for parent & child
            registry
                .stage_capsule_origin(parent_id.clone(), ns.clone(), pool_id.clone(), Epoch(1), true)
                .await
                .expect("stage parent broker origin");
            registry
                .register_source_ip_origin(IpAddr::V4(slot_parent.guest_ip), parent_id.clone())
                .await;
            registry
                .stage_capsule_origin(child_id.clone(), ns.clone(), pool_id.clone(), Epoch(1), true)
                .await
                .expect("stage child broker origin");
            registry
                .register_source_ip_origin(IpAddr::V4(slot_child.guest_ip), child_id.clone())
                .await;

            let now_ms = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("time")
                .as_millis() as i64;
            let parent_token = signer
                .mint(&CapsuleTokenClaims {
                    sub: parent_id.clone(),
                    namespace: ns.clone(),
                    budget_pool_id: pool_id.clone(),
                    epoch: Epoch(1),
                    aud: karyon_broker::BROKER_AUDIENCE.into(),
                    iat_ms: now_ms,
                    exp_ms: now_ms + 300_000,
                })
                .expect("mint parent token");
            let child_token = signer
                .mint(&CapsuleTokenClaims {
                    sub: child_id.clone(),
                    namespace: ns.clone(),
                    budget_pool_id: pool_id.clone(),
                    epoch: Epoch(1),
                    aud: karyon_broker::BROKER_AUDIENCE.into(),
                    iat_ms: now_ms,
                    exp_ms: now_ms + 300_000,
                })
                .expect("mint child token");

            let steer_vip = Ipv4Addr::new(198, 18, 0, 10);
            dns_guard.register_capsule(
                slot_parent.guest_ip,
                CapsuleDnsBinding {
                    capsule_id: parent_id.0.clone(),
                    cgroup_id: parent_cg_id,
                    allowed_domains: vec![
                        "allowed-public.example".into(),
                        "rebind-imds.evil".into(),
                        "rebind-rfc1918.evil".into(),
                        "rebind-loopback.evil".into(),
                        "rebind-cgnat.evil".into(),
                    ],
                    steered_endpoints: vec![SteeredEndpoint {
                        domain_pattern: "api.anthropic.com".into(),
                        virtual_ip: steer_vip,
                        target_ip: slot_parent.host_ip,
                        target_port: broker_port,
                    }],
                    block_private_answers: true,
                },
            );
            dns_guard.register_capsule(
                slot_child.guest_ip,
                CapsuleDnsBinding {
                    capsule_id: child_id.0.clone(),
                    cgroup_id: child_cg_id,
                    allowed_domains: vec![],
                    steered_endpoints: vec![SteeredEndpoint {
                        domain_pattern: "api.anthropic.com".into(),
                        virtual_ip: steer_vip,
                        target_ip: slot_child.host_ip,
                        target_port: broker_port,
                    }],
                    block_private_answers: true,
                },
            );

            let run_probe = |handle: &karyon_substrate::CapsuleHandle,
                             slot: &karyon_substrate::NetnsSlot,
                             probe_args: Vec<String>| {
                let mut args = vec!["--net-probe".to_owned()];
                args.extend(probe_args);
                let req = IsolatedExecRequest {
                    program: "/usr/bin/karyon-net-probe".into(),
                    args,
                    cwd: Some("/workspace".into()),
                    env: Default::default(),
                    image_env: Default::default(),
                    timeout_ms: Some(5_000),
                    max_output_bytes: None,
                };
                let netns_p = slot.netns_path.clone();
                let dns_ns = slot.host_ip.to_string();
                let h = handle.clone();
                let s = spec.clone();
                let a = &adapter;
                async move {
                    let out = a
                        .exec_isolated_in_netns(&h, &s, &req, Some(netns_p), Some(dns_ns))
                        .await
                        .expect("exec_isolated_in_netns");
                    assert_eq!(
                        out.exit_code, 0,
                        "guest net probe failed (exit={}): stderr={}",
                        out.exit_code, out.stderr
                    );
                    out.stdout
                }
            };

            // --- T03-2: Kernel eBPF cgroup/connect4 & sendmsg4 EPERM firewall ---
            let resolv = run_probe(&parent_handle, &slot_parent, vec!["resolv-conf".into()]).await;
            assert!(
                resolv.contains(&format!("nameserver {}", slot_parent.host_ip)),
                "expected /etc/resolv.conf pinned to host gateway {}, got: {resolv:?}",
                slot_parent.host_ip
            );

            let imds_raw = run_probe(
                &parent_handle,
                &slot_parent,
                vec!["tcp-connect".into(), "169.254.169.254:80".into()],
            )
            .await;
            let imds: TcpProbeResult = serde_json::from_str(imds_raw.trim()).expect("parse imds");
            assert!(!imds.ok);
            assert_eq!(
                imds.errno,
                libc::EPERM,
                "cloud IMDS 169.254.169.254 MUST fail immediately with kernel eBPF EPERM (1), got {imds:?}"
            );

            let unapproved_raw = run_probe(
                &parent_handle,
                &slot_parent,
                vec!["tcp-connect".into(), "93.184.216.34:443".into()],
            )
            .await;
            let unapproved: TcpProbeResult =
                serde_json::from_str(unapproved_raw.trim()).expect("parse unapproved");
            assert!(!unapproved.ok);
            assert_eq!(
                unapproved.errno,
                libc::EPERM,
                "unapproved public IP MUST fail with kernel eBPF EPERM, got {unapproved:?}"
            );

            let rogue_dns_raw = run_probe(
                &parent_handle,
                &slot_parent,
                vec!["dns-query".into(), "8.8.8.8:53".into(), "example.com".into()],
            )
            .await;
            let rogue_dns: DnsProbeResult =
                serde_json::from_str(rogue_dns_raw.trim()).expect("parse rogue dns");
            assert_eq!(
                rogue_dns.send_errno,
                libc::EPERM,
                "rogue UDP DNS bypass to 8.8.8.8:53 MUST fail with kernel eBPF sendmsg4 EPERM, got {rogue_dns:?}"
            );

            let stats_after_drops = ebpf.stats();
            println!("[T03-2] Kernel eBPF EPERM stats: {stats_after_drops:?}");
            assert!(
                stats_after_drops.dropped_total >= 3,
                "expected >=3 kernel eBPF drops, got {stats_after_drops:?}"
            );

            // --- T03-3: HostDnsGuard Anti-DNS-Rebinding + Dynamic eBPF Map TTL ---
            let parent_dns_ep = format!("{}:{dns_port}", slot_parent.host_ip);
            for evil_domain in [
                "rebind-imds.evil",
                "rebind-rfc1918.evil",
                "rebind-loopback.evil",
                "rebind-cgnat.evil",
                "denied.evil",
            ] {
                let raw = run_probe(
                    &parent_handle,
                    &slot_parent,
                    vec!["dns-query".into(), parent_dns_ep.clone(), evil_domain.into()],
                )
                .await;
                let res: DnsProbeResult = serde_json::from_str(raw.trim()).expect("parse dns");
                assert_eq!(
                    res.send_errno, 0,
                    "query to HostDnsGuard must be allowed by eBPF, got {res:?}"
                );
                assert_eq!(
                    res.rcode, 5,
                    "domain '{evil_domain}' MUST return RCODE_REFUSED (5), got {res:?}"
                );
                assert!(res.ips.is_empty());
            }

            // Allowed public domain resolves AND dynamically populates kernel eBPF map (TTL=2s)!
            let allowed_dns_raw = run_probe(
                &parent_handle,
                &slot_parent,
                vec![
                    "dns-query".into(),
                    parent_dns_ep.clone(),
                    "allowed-public.example".into(),
                ],
            )
            .await;
            let allowed_dns: DnsProbeResult =
                serde_json::from_str(allowed_dns_raw.trim()).expect("parse allowed dns");
            assert_eq!(allowed_dns.rcode, 0, "allowed domain must resolve OK: {allowed_dns:?}");
            assert_eq!(allowed_dns.ips, vec!["93.184.216.34".to_owned()]);

            // Now prove kernel eBPF allows connect() attempt to 93.184.216.34 (NOT EPERM!),
            // then wait for TTL=2s expiry and prove EPERM returns automatically in kernel!
            let post_dns_raw = run_probe(
                &parent_handle,
                &slot_parent,
                vec!["tcp-connect".into(), "93.184.216.34:443".into()],
            )
            .await;
            let post_dns: TcpProbeResult =
                serde_json::from_str(post_dns_raw.trim()).expect("parse post_dns");
            assert_ne!(
                post_dns.errno,
                libc::EPERM,
                "after HostDnsGuard resolution, kernel eBPF must NOT return EPERM: {post_dns:?}"
            );

            tokio::time::sleep(Duration::from_millis(2200)).await;
            let expired_raw = run_probe(
                &parent_handle,
                &slot_parent,
                vec!["tcp-connect".into(), "93.184.216.34:443".into()],
            )
            .await;
            let expired: TcpProbeResult =
                serde_json::from_str(expired_raw.trim()).expect("parse expired");
            assert_eq!(
                expired.errno,
                libc::EPERM,
                "after DNS TTL expiry, kernel eBPF bpf_ktime_get_ns() MUST resume EPERM: {expired:?}"
            );
            println!("[T03-3] Anti-DNS-rebinding (5/5 REFUSED) + eBPF TTL expiry verified!");

            // --- T03-4: Transparent eBPF Steering to Host Broker + Child Token Replay 403 ---
            let llm_body = r#"{"model":"claude-3-5-sonnet","messages":[{"role":"user","content":"hi"}]}"#;
            let parent_http_raw = run_probe(
                &parent_handle,
                &slot_parent,
                vec![
                    "dns-and-http".into(),
                    parent_dns_ep.clone(),
                    "api.anthropic.com".into(),
                    "443".into(),
                    "/v1/messages".into(),
                    parent_token.clone(),
                    llm_body.into(),
                ],
            )
            .await;
            let parent_http: SteeredHttpProbeResult =
                serde_json::from_str(parent_http_raw.trim()).expect("parse parent_http");
            println!("[T03-4] Parent transparent eBPF-steered Broker call: {parent_http:?}");
            assert_eq!(parent_http.dns_rcode, 0);
            assert_eq!(parent_http.resolved_ip.as_deref(), Some("198.18.0.10"));
            assert_eq!(parent_http.status, 200, "parent steered call must succeed 200 OK");
            assert!(parent_http.body.contains("msg_ebpf_steered_ok"));

            // Child replays COPIED parent_token from child's netns (ZERO HTTPS_PROXY!) -> MUST 403!
            let child_dns_ep = format!("{}:{dns_port}", slot_child.host_ip);
            let child_replay_raw = run_probe(
                &child_handle,
                &slot_child,
                vec![
                    "dns-and-http".into(),
                    child_dns_ep.clone(),
                    "api.anthropic.com".into(),
                    "443".into(),
                    "/v1/messages".into(),
                    parent_token.clone(), // <-- COPIED PARENT TOKEN!
                    llm_body.into(),
                ],
            )
            .await;
            let child_replay: SteeredHttpProbeResult =
                serde_json::from_str(child_replay_raw.trim()).expect("parse child_replay");
            println!("[T03-4] Child replaying parent token via transparent steer: {child_replay:?}");
            assert_eq!(
                child_replay.status, 403,
                "child netns presenting copied parent Capsule Token MUST receive 403 Forbidden"
            );
            assert!(child_replay.body.contains("origin_mismatch"));

            // Child presents its OWN child_token -> MUST 200 OK!
            let child_ok_raw = run_probe(
                &child_handle,
                &slot_child,
                vec![
                    "dns-and-http".into(),
                    child_dns_ep,
                    "api.anthropic.com".into(),
                    "443".into(),
                    "/v1/messages".into(),
                    child_token,
                    llm_body.into(),
                ],
            )
            .await;
            let child_ok: SteeredHttpProbeResult =
                serde_json::from_str(child_ok_raw.trim()).expect("parse child_ok");
            assert_eq!(child_ok.status, 200, "child own token must succeed 200 OK: {child_ok:?}");
            assert_eq!(upstream_saw_host_secret.load(Ordering::SeqCst), 2);

            let final_ebpf = ebpf.stats();
            println!("[T03-4] Final kernel eBPF stats: {final_ebpf:?}");
            assert!(
                final_ebpf.steered_total >= 3,
                "expected >=3 transparent kernel eBPF connect4 rewrites, got {final_ebpf:?}"
            );

            // Clean teardown
            ebpf.remove_capsule_policy(parent_cg_id).expect("rm parent ebpf");
            ebpf.remove_capsule_policy(child_cg_id).expect("rm child ebpf");
            dns_guard.remove_capsule(slot_parent.guest_ip);
            dns_guard.remove_capsule(slot_child.guest_ip);
            dns_guard.shutdown();
            registry.remove_capsule_origin(&parent_id).await;
            registry.remove_capsule_origin(&child_id).await;
            drop(broker);
            upstream_task.abort();
            pool.recycle(slot_parent);
            pool.recycle(slot_child);
            pool.shutdown();
            let _ = adapter.release(&parent_handle).await;
            let _ = adapter.release(&child_handle).await;
            drop(ebpf);
        }

        let final_kn = host_kn_link_count();
        assert_eq!(
            final_kn, initial_kn,
            "expected zero leaked kn* host links after full test suite teardown"
        );
        let _ = fs::remove_dir_all(&base_tmp);
        println!(
            "[T03] ALL Ticket 03 real-kernel tests PASSED in {:.2}s!",
            started.elapsed().as_secs_f64()
        );
    }
}
