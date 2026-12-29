use karyon_broker::{BROKER_AUDIENCE, CapsuleTokenSigner, CapsuleTokenVerifier};
use karyon_control::mtls::{
    extract_dns_and_ip_sans_from_cert_der, init_ca_in_dir, issue_node_cert_in_dir,
    issue_raft_peer_cert_in_dir, issue_server_cert_in_dir, resolve_tls_server_name,
    rotate_ca_in_dir, write_secret_file_0600,
};
use karyon_control::{
    ControlService, HttpAuthConfig, MtlsClusterBundle, NetworkFaultController, NodeTlsIdentity,
    RaftControlConfig, RaftControlNode, RaftPeerNode, ReplicatedCasStore, StateEngine,
    build_http_router_with_auth, serve_mtls_yamux_acceptor_bound, serve_router_with_tls,
};
use karyon_node::connect_outbound_mtls_yamux;
use karyon_schema::{
    BudgetPoolId, CapsuleId, CapsuleSpec, CapsuleTokenClaims, Epoch, ExtraMountSpec, Namespace,
    NodeId, RegisteredHostVolume, SystemClock,
};
use reqwest::StatusCode;
use rustls::CertificateError;
use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio_rustls::{TlsAcceptor, TlsConnector};

fn test_tempdir() -> tempfile::TempDir {
    #[cfg(target_os = "linux")]
    {
        tempfile::tempdir_in("/var/tmp").expect("tempdir in /var/tmp")
    }
    #[cfg(not(target_os = "linux"))]
    {
        tempfile::tempdir().expect("tempdir")
    }
}

const SERVER_DNS: &str = "srv1.karyon.test";

struct OfflinePki {
    _tmp: tempfile::TempDir,
    ca: PathBuf,
    server: PathBuf,
    node: PathBuf,
    node_id: NodeId,
}

impl OfflinePki {
    fn new() -> Self {
        let tmp = test_tempdir();
        let ca = tmp.path().join("issuer");
        let server = tmp.path().join("server");
        let node = tmp.path().join("worker");
        let node_id = NodeId::new("worker-a");
        init_ca_in_dir(&ca, Some("Karyon test issuer"), 3650, false).unwrap();
        issue_server_cert_in_dir(
            &ca,
            &server,
            &[SERVER_DNS.to_owned()],
            &["127.0.0.2".parse().unwrap()],
            365,
        )
        .unwrap();
        issue_node_cert_in_dir(&ca, &node, &node_id, 365).unwrap();
        Self {
            _tmp: tmp,
            ca,
            server,
            node,
            node_id,
        }
    }

    fn bundle(&self) -> MtlsClusterBundle {
        MtlsClusterBundle::load_or_create_for_server(&self.server).unwrap()
    }

    fn identity(&self) -> NodeTlsIdentity {
        MtlsClusterBundle::load_or_provision_node_identity(&self.node, &self.node_id).unwrap()
    }
}

// TLS 1.3 clients may finish before the server validates the client certificate.
// Observe each endpoint's handshake result directly.
async fn handshake(
    server: Arc<rustls::ServerConfig>,
    client: Arc<rustls::ClientConfig>,
    target: &str,
) -> (std::io::Result<()>, std::io::Result<()>) {
    let (s, c) = tokio::io::duplex(64 * 1024);
    let acceptor = TlsAcceptor::from(server);
    let connector = TlsConnector::from(client);
    let name = rustls::pki_types::ServerName::try_from(target.to_owned()).unwrap();
    tokio::time::timeout(Duration::from_secs(3), async {
        let (accepted, connected) = tokio::join!(acceptor.accept(s), connector.connect(name, c));
        (accepted.map(|_| ()), connected.map(|_| ()))
    })
    .await
    .expect("handshake completes")
}

async fn expect_mtls(server: Arc<rustls::ServerConfig>, client: Arc<rustls::ClientConfig>) {
    let (accepted, connected) = handshake(server, client, SERVER_DNS).await;
    accepted.expect("server verifies client");
    connected.expect("client verifies server");
}

fn certificate_error(result: std::io::Result<()>) -> CertificateError {
    let err = result.expect_err("verifier must reject the certificate");
    match err
        .get_ref()
        .and_then(|cause| cause.downcast_ref::<rustls::Error>())
    {
        Some(rustls::Error::InvalidCertificate(cause)) => cause.clone(),
        _ => panic!("expected a local certificate verification failure, got {err:?}"),
    }
}

#[tokio::test]
async fn raft_client_sends_rpc_only_to_the_expected_authorized_peer() {
    use karyon_control::raft::TcpRaftNetworkFactory;
    use openraft::network::{RPCOption, RaftNetwork, RaftNetworkFactory};
    use tokio::io::AsyncReadExt;

    let pki = OfflinePki::new();
    let bundle = pki.bundle();
    issue_raft_peer_cert_in_dir(&pki.ca, &pki.server, 7, &[SERVER_DNS.into()], &[], 365).unwrap();
    let peer = bundle
        .load_or_build_raft_peer_tls(&pki.server, 7, None, Some(SERVER_DNS.into()))
        .unwrap();
    let servers = [
        (peer.server_config.clone(), 7, vec![7], true),
        (peer.server_config.clone(), 8, vec![7, 8], false),
        (peer.server_config.clone(), 7, vec![8], false),
        (bundle.build_server_config().unwrap(), 7, vec![7], false),
    ];
    for (mut server, target, allowed, should_send) in servers {
        // The client drops an unauthorized TLS connection immediately. Finishing
        // the server handshake must not depend on sending session tickets to it.
        Arc::make_mut(&mut server).send_tls13_tickets = 0;
        let mut client_tls = peer.clone();
        client_tls.allowed_peer_ids = Some(allowed.into_iter().collect());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let observed = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut stream = TlsAcceptor::from(server).accept(tcp).await.unwrap();
            // Both ServerAuth-only and Raft leaves can finish TLS. Only an
            // authorized Raft peer should see any bytes of the RPC frame.
            stream.read_u8().await.is_ok()
        });
        let mut factory =
            TcpRaftNetworkFactory::with_tls(7, NetworkFaultController::new(), Some(client_tls));
        let mut client = factory
            .new_client(target, &RaftPeerNode::new(addr.to_string()))
            .await;
        let vote = openraft::raft::VoteRequest::new(openraft::Vote::new(1, 7), None);
        let _ = client
            .vote(vote, RPCOption::new(Duration::from_secs(2)))
            .await;
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(3), observed)
                .await
                .unwrap()
                .unwrap(),
            should_send
        );
    }
}

#[tokio::test]
async fn listeners_serve_last_good_then_rotated_fingerprint_without_restart() {
    use sha2::{Digest, Sha256};
    use tokio::io::AsyncReadExt;

    let pki = OfflinePki::new();
    for https in [false, true] {
        let bundle = pki.bundle();
        let config = if https {
            bundle
                .build_reloadable_https_server_config(&pki.server)
                .unwrap()
        } else {
            bundle.build_reloadable_server_config(&pki.server).unwrap()
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let acceptor = TlsAcceptor::from(config);
            for _ in 0..4 {
                let (tcp, _) = listener.accept().await.unwrap();
                let mut stream = acceptor.accept(tcp).await.unwrap();
                stream.write_u8(1).await.unwrap();
                stream.flush().await.unwrap();
            }
        });
        let fingerprint = || async {
            let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
            // A fresh client config forces a full handshake for every observation.
            let connector = TlsConnector::from(pki.identity().build_client_config().unwrap());
            let mut tls = connector
                .connect(SERVER_DNS.try_into().unwrap(), tcp)
                .await
                .unwrap();
            assert_eq!(tls.read_u8().await.unwrap(), 1);
            let leaf = &tls.get_ref().1.peer_certificates().unwrap()[0];
            hex::encode(Sha256::digest(leaf.as_ref()))
        };
        let initial = fingerprint().await;
        assert_eq!(
            initial,
            hex::encode(Sha256::digest(&bundle.server_cert_der))
        );
        let key_path = pki.server.join("server.key.der");
        std::fs::remove_file(&key_path).unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(fingerprint().await, initial);
        // A valid private key paired with the previous cert simulates a rotation
        // interrupted between the two file replacements.
        write_secret_file_0600(&key_path, &pki.identity().node_key_der).unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(fingerprint().await, initial);
        issue_server_cert_in_dir(&pki.ca, &pki.server, &[SERVER_DNS.into()], &[], 365).unwrap();
        let rotated = hex::encode(Sha256::digest(
            std::fs::read(pki.server.join("server.cert.der")).unwrap(),
        ));
        assert_ne!(rotated, initial);
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(fingerprint().await, rotated);
        task.await.unwrap();
    }
}

#[tokio::test]
async fn mtls_rejects_mismatched_server_names_and_wrong_leaf_usages() {
    let pki = OfflinePki::new();
    let mut bundle = pki.bundle();
    let mut identity = pki.identity();
    let server = bundle.build_server_config().unwrap();
    let client = identity.build_client_config().unwrap();
    expect_mtls(server.clone(), client.clone()).await;
    for wrong_name in ["other.internal", "10.200.99.99"] {
        let (_, connected) = handshake(server.clone(), client.clone(), wrong_name).await;
        assert!(matches!(
            certificate_error(connected),
            CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. }
        ));
    }
    bundle.server_cert_der = identity.node_cert_der.clone();
    bundle.server_key_der = identity.node_key_der.clone();
    let (_, connected) = handshake(bundle.build_server_config().unwrap(), client, SERVER_DNS).await;
    assert!(matches!(
        certificate_error(connected),
        CertificateError::InvalidPurpose | CertificateError::InvalidPurposeContext { .. }
    ));
    let server_material = pki.bundle();
    identity.node_cert_der = server_material.server_cert_der;
    identity.node_key_der = server_material.server_key_der;
    let (accepted, _) =
        handshake(server, identity.build_client_config().unwrap(), SERVER_DNS).await;
    assert!(matches!(
        certificate_error(accepted),
        CertificateError::InvalidPurpose | CertificateError::InvalidPurposeContext { .. }
    ));
}

#[tokio::test]
async fn expired_server_and_node_leaves_are_rejected_by_the_verifying_endpoint() {
    use rcgen::{
        BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    };
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
    let ca_key = KeyPair::generate().unwrap();
    let ca = params.self_signed(&ca_key).unwrap();
    let issuer = Issuer::from_params(&params, &ca_key);
    let issue = |purpose, expired| {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec![SERVER_DNS.to_owned()]).unwrap();
        params.extended_key_usages = vec![purpose];
        if expired {
            params.not_before = rcgen::date_time_ymd(2010, 1, 1);
            params.not_after = rcgen::date_time_ymd(2011, 1, 1);
        }
        let cert = params.signed_by(&key, &issuer).unwrap();
        (cert.der().to_vec(), key.serialize_der())
    };
    let pki = OfflinePki::new();
    let mut bundle = pki.bundle();
    let mut identity = pki.identity();
    bundle.ca_cert_der = ca.der().to_vec();
    identity.ca_cert_der = ca.der().to_vec();
    (bundle.server_cert_der, bundle.server_key_der) =
        issue(ExtendedKeyUsagePurpose::ServerAuth, false);
    (identity.node_cert_der, identity.node_key_der) =
        issue(ExtendedKeyUsagePurpose::ClientAuth, false);
    let server = bundle.build_server_config().unwrap();
    let client = identity.build_client_config().unwrap();
    expect_mtls(server.clone(), client.clone()).await;
    (bundle.server_cert_der, bundle.server_key_der) =
        issue(ExtendedKeyUsagePurpose::ServerAuth, true);
    let (_, connected) = handshake(bundle.build_server_config().unwrap(), client, SERVER_DNS).await;
    assert!(matches!(
        certificate_error(connected),
        CertificateError::Expired | CertificateError::ExpiredContext { .. }
    ));
    (identity.node_cert_der, identity.node_key_der) =
        issue(ExtendedKeyUsagePurpose::ClientAuth, true);
    let (accepted, _) =
        handshake(server, identity.build_client_config().unwrap(), SERVER_DNS).await;
    assert!(matches!(
        certificate_error(accepted),
        CertificateError::Expired | CertificateError::ExpiredContext { .. }
    ));
}

#[tokio::test]
async fn concurrent_ca_init_has_one_usable_winner_and_failed_rotation_preserves_trust() {
    use sha2::{Digest, Sha256};
    let tmp = test_tempdir();
    let ca = tmp.path().join("issuer");
    let start = std::sync::Barrier::new(4);
    let winners = std::thread::scope(|scope| {
        let contenders: Vec<_> = (0..4)
            .map(|_| {
                scope.spawn(|| {
                    start.wait();
                    init_ca_in_dir(&ca, None, 3650, false).is_ok()
                })
            })
            .collect();
        contenders
            .into_iter()
            .map(|thread| usize::from(thread.join().unwrap()))
            .sum::<usize>()
    });
    assert_eq!(winners, 1);

    let deployment = tmp.path().join("server");
    let worker = tmp.path().join("worker");
    let id = NodeId::new("worker-a");
    issue_server_cert_in_dir(&ca, &deployment, &[SERVER_DNS.into()], &[], 365).unwrap();
    issue_node_cert_in_dir(&ca, &worker, &id, 365).unwrap();
    let server = MtlsClusterBundle::load_or_create_for_server(&deployment).unwrap();
    let client = NodeTlsIdentity::load_node_only(&worker, &id).unwrap();
    expect_mtls(
        server.build_server_config().unwrap(),
        client.build_client_config().unwrap(),
    )
    .await;

    rotate_ca_in_dir(&ca, None, None, 3650, false).unwrap();
    let fingerprints = || {
        ["ca.cert.der", "ca.key.der", "ca-prev.cert.der"]
            .map(|name| Sha256::digest(std::fs::read(ca.join(name)).unwrap()))
    };
    let before = fingerprints();
    let invalid_out = tmp.path().join("invalid-deployment");
    std::fs::create_dir_all(invalid_out.join("ca-prev.cert.der")).unwrap();
    assert!(rotate_ca_in_dir(&ca, Some(&invalid_out), None, 3650, false).is_err());
    assert_eq!(fingerprints(), before);
    assert!(!invalid_out.join("ca.cert.der").exists());
}

#[tokio::test]
async fn ca_rotation_accepts_both_issuers_until_finalization() {
    let pki = OfflinePki::new();
    let dns = [SERVER_DNS.to_owned()];
    issue_raft_peer_cert_in_dir(&pki.ca, &pki.server, 1, &dns, &[], 365).unwrap();
    let old_node = pki.identity();
    let ca1 = old_node.ca_cert_der.clone();
    rotate_ca_in_dir(
        &pki.ca,
        Some(&pki.server),
        Some("Karyon test issuer"),
        3650,
        false,
    )
    .unwrap();
    let ca2 = std::fs::read(pki.ca.join("ca.cert.der")).unwrap();
    assert_ne!(ca1, ca2);
    assert_eq!(
        std::fs::read(pki.server.join("ca-prev.cert.der")).unwrap(),
        ca1
    );
    let dual_bundle = pki.bundle();
    let peer1 = dual_bundle
        .load_or_build_raft_peer_tls(&pki.server, 1, None, None)
        .unwrap();
    issue_raft_peer_cert_in_dir(&pki.ca, &pki.server, 2, &dns, &[], 365).unwrap();
    let peer2 = dual_bundle
        .load_or_build_raft_peer_tls(&pki.server, 2, None, None)
        .unwrap();
    expect_mtls(peer1.server_config, peer2.client_config).await;
    expect_mtls(peer2.server_config, peer1.client_config).await;

    issue_node_cert_in_dir(&pki.ca, &pki.node, &pki.node_id, 365).unwrap();
    let dual_node = pki.identity();
    assert_eq!(
        std::fs::read(pki.node.join("ca-prev.cert.der")).unwrap(),
        ca1
    );
    let client = dual_node.build_client_config().unwrap();
    expect_mtls(dual_bundle.build_server_config().unwrap(), client.clone()).await;
    issue_server_cert_in_dir(&pki.ca, &pki.server, &dns, &[], 365).unwrap();
    expect_mtls(pki.bundle().build_server_config().unwrap(), client.clone()).await;

    // Both clients still trust CA2, but this client's own leaf was signed by CA1.
    let mut retired_node = dual_node;
    retired_node.node_cert_der = old_node.node_cert_der;
    retired_node.node_key_der = old_node.node_key_der;
    let retired_client = retired_node.build_client_config().unwrap();
    expect_mtls(
        pki.bundle().build_server_config().unwrap(),
        retired_client.clone(),
    )
    .await;
    rotate_ca_in_dir(&pki.ca, Some(&pki.server), None, 3650, true).unwrap();
    assert_eq!(std::fs::read(pki.ca.join("ca.cert.der")).unwrap(), ca2);
    assert!(!pki.ca.join("ca-prev.cert.der").exists());
    assert!(!pki.server.join("ca-prev.cert.der").exists());
    let final_server = pki.bundle().build_server_config().unwrap();
    expect_mtls(final_server.clone(), client).await;
    let (accepted, _) = handshake(final_server, retired_client, SERVER_DNS).await;
    assert_eq!(certificate_error(accepted), CertificateError::UnknownIssuer);
    issue_node_cert_in_dir(&pki.ca, &pki.node, &pki.node_id, 365).unwrap();
    assert!(!pki.node.join("ca-prev.cert.der").exists());
    assert!(!pki.node.join("ca.key.der").exists());
    assert!(!pki.server.join("ca.key.der").exists());
}

#[test]
fn tls_server_names_preserve_the_requested_dns_or_ip() {
    use rustls::pki_types::ServerName;
    for (addr, name_override, expected) in [
        ("srv1.karyon.test:7789", None, SERVER_DNS),
        (SERVER_DNS, None, SERVER_DNS),
        ("127.0.0.2:7789", None, "127.0.0.2"),
        ("[2001:db8::1]:7789", None, "2001:db8::1"),
        ("2001:db8::1", None, "2001:db8::1"),
        ("127.0.0.2:7789", Some(" srv1.karyon.test "), SERVER_DNS),
        ("127.0.0.2:7789", Some(" "), "127.0.0.2"),
    ] {
        assert_eq!(
            resolve_tls_server_name(addr, name_override).unwrap(),
            ServerName::try_from(expected.to_owned()).unwrap()
        );
    }
    assert!(resolve_tls_server_name("bad name:7789", None).is_err());
    assert!(resolve_tls_server_name("127.0.0.2:7789", Some("bad name")).is_err());
}

#[test]
fn offline_issuance_requires_sans_and_loaders_require_matching_peer_files() {
    let pki = OfflinePki::new();
    let ca_der = std::fs::read(pki.ca.join("ca.cert.der")).unwrap();
    assert!(init_ca_in_dir(&pki.ca, None, 365, false).is_err());
    assert_eq!(std::fs::read(pki.ca.join("ca.cert.der")).unwrap(), ca_der);
    assert!(issue_server_cert_in_dir(&pki.ca, &pki.server, &[], &[], 365).is_err());
    assert!(issue_raft_peer_cert_in_dir(&pki.ca, &pki.server, 7, &[], &[], 365).is_err());
    let bundle = pki.bundle();
    assert!(
        bundle
            .load_or_build_raft_peer_tls(&pki.server, 7, None, None)
            .is_err()
    );
    let ips = [
        "10.200.1.7".parse().unwrap(),
        "2001:db8::7".parse().unwrap(),
    ];
    let dns = [SERVER_DNS.to_owned()];
    let report = issue_raft_peer_cert_in_dir(&pki.ca, &pki.server, 7, &dns, &ips, 42).unwrap();
    let der = std::fs::read(pki.server.join("raft-peer-7.cert.der")).unwrap();
    assert_eq!(
        extract_dns_and_ip_sans_from_cert_der(&der),
        (dns.to_vec(), ips.to_vec())
    );
    let json = serde_json::to_value(report).unwrap();
    assert_eq!(json["validDays"], 42);
    assert_eq!(json["spiffeUri"], "spiffe://karyon/raft-peer/7");
    assert_eq!(json["dnsSans"][0], SERVER_DNS);
    assert!(json["keyPath"].is_string());
    assert!(!pki.server.join("ca.key.der").exists());
    assert!(!pki.node.join("ca.key.der").exists());
    let key = std::fs::read(pki.server.join("raft-peer-7.key.der")).unwrap();
    std::fs::write(
        pki.server.join("raft-peer-8.cert.der"),
        &bundle.server_cert_der,
    )
    .unwrap();
    write_secret_file_0600(
        &pki.server.join("raft-peer-8.key.der"),
        &bundle.server_key_der,
    )
    .unwrap();
    assert!(
        bundle
            .load_or_build_raft_peer_tls(&pki.server, 8, None, None)
            .is_err()
    );
    std::fs::write(pki.server.join("raft-peer-8.cert.der"), &der).unwrap();
    write_secret_file_0600(&pki.server.join("raft-peer-8.key.der"), &key).unwrap();
    assert!(
        bundle
            .load_or_build_raft_peer_tls(&pki.server, 8, None, None)
            .is_err()
    );
    std::fs::write(pki.node.join("node-worker-a.cert.der"), &der).unwrap();
    write_secret_file_0600(&pki.node.join("node-worker-a.key.der"), &key).unwrap();
    assert!(NodeTlsIdentity::load_node_only(&pki.node, &pki.node_id).is_err());
    std::fs::remove_file(pki.server.join("server.key.der")).unwrap();
    assert!(MtlsClusterBundle::load_or_create_for_server(&pki.server).is_err());
    assert!(!pki.server.join("ca.key.der").exists());
}

#[cfg(unix)]
#[test]
fn offline_and_runtime_loaders_reject_publicly_readable_private_keys() {
    use std::os::unix::fs::PermissionsExt;
    let pki = OfflinePki::new();
    let bundle = pki.bundle();
    issue_raft_peer_cert_in_dir(&pki.ca, &pki.server, 7, &[SERVER_DNS.into()], &[], 365).unwrap();
    for path in [
        pki.ca.join("ca.key.der"),
        pki.server.join("server.key.der"),
        pki.server.join("raft-peer-7.key.der"),
        pki.node.join("node-worker-a.key.der"),
    ] {
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    }
    assert!(issue_node_cert_in_dir(&pki.ca, &pki.node, &pki.node_id, 365).is_err());
    assert!(MtlsClusterBundle::load_or_create_for_server(&pki.server).is_err());
    assert!(
        bundle
            .load_or_build_raft_peer_tls(&pki.server, 7, None, None)
            .is_err()
    );
    assert!(NodeTlsIdentity::load_node_only(&pki.node, &pki.node_id).is_err());
}

#[tokio::test]
async fn node_tunnel_accepts_ip_and_dns_sans_and_rejects_a_raft_client() {
    let pki = OfflinePki::new();
    let bundle = pki.bundle();
    let listener = tokio::net::TcpListener::bind("127.0.0.2:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, mut registered) = tokio::sync::mpsc::unbounded_channel();
    let acceptor = tokio::spawn(serve_mtls_yamux_acceptor_bound(
        listener,
        bundle.build_server_config().unwrap(),
        move |node, _, _, _| {
            let _ = tx.send(node);
        },
    ));
    for server_name in ["", " srv1.karyon.test "] {
        let tunnel = connect_outbound_mtls_yamux(
            addr,
            server_name,
            pki.identity().build_client_config().unwrap(),
            pki.node_id.clone(),
            "valid".into(),
        )
        .await
        .unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), registered.recv())
                .await
                .unwrap(),
            Some(pki.node_id.clone())
        );
        tunnel.driver_task.abort();
    }
    issue_raft_peer_cert_in_dir(&pki.ca, &pki.server, 7, &[SERVER_DNS.into()], &[], 365).unwrap();
    let raft = bundle
        .load_or_build_raft_peer_tls(&pki.server, 7, None, None)
        .unwrap();
    let attempted = tokio::time::timeout(
        Duration::from_secs(2),
        connect_outbound_mtls_yamux(
            addr,
            SERVER_DNS,
            raft.client_config,
            pki.node_id.clone(),
            "raft-client".into(),
        ),
    )
    .await
    .unwrap();
    if let Ok(tunnel) = attempted {
        tokio::time::timeout(Duration::from_secs(2), tunnel.driver_task)
            .await
            .expect("bound acceptor closes the wrong-role tunnel")
            .unwrap();
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(250), registered.recv())
            .await
            .is_err()
    );
    acceptor.abort();
}

#[tokio::test]
async fn k05_k07_fail_closed_auth_zero_active_keys_and_token_scoping() {
    let tmp = test_tempdir();
    let engine = Arc::new(
        StateEngine::open(&tmp.path().join("control.sqlite"), Arc::new(SystemClock))
            .expect("open db"),
    );
    let control = ControlService::new(engine, CapsuleTokenSigner::generate());
    // K05: Durable auth with NO static admin token and ZERO active keys in DB MUST fail closed!
    let auth = HttpAuthConfig::with_durable_auth(control.api_keys().clone(), None);
    let router = build_http_router_with_auth(control.clone(), auth);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let base = format!("http://{addr}");

    // 1. 0 active keys in DB -> anonymous request MUST be rejected with 401!
    let r_unauth = client.get(format!("{base}/v1/capsules")).send().await.unwrap();
    assert_eq!(
        r_unauth.status(),
        StatusCode::UNAUTHORIZED,
        "durable auth with 0 active keys MUST fail closed (K05)"
    );
    assert_eq!(
        client.get(format!("{base}/v1/tokens")).send().await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );

    // 2. Seed admin + team-a (non-admin) + team-b (non-admin) durable keys
    let (admin_tok, admin_rec) = control
        .api_keys()
        .create_key(Namespace::new("admin"), "cluster-admin", true, None)
        .unwrap();
    let (tok_a, rec_a) = control
        .api_keys()
        .create_key(Namespace::new("team-a"), "key-a", false, None)
        .unwrap();
    let (tok_b, rec_b) = control
        .api_keys()
        .create_key(Namespace::new("team-b"), "key-b", false, None)
        .unwrap();

    // 3. K07: Non-admin A CANNOT mint admin token or foreign-namespace token!
    let r_esc_admin = client
        .post(format!("{base}/v1/tokens"))
        .bearer_auth(&tok_a)
        .json(&serde_json::json!({ "namespace": "team-a", "isAdmin": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_esc_admin.status(), StatusCode::FORBIDDEN);

    let r_esc_ns = client
        .post(format!("{base}/v1/tokens"))
        .bearer_auth(&tok_a)
        .json(&serde_json::json!({ "namespace": "team-b", "isAdmin": false }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_esc_ns.status(), StatusCode::FORBIDDEN);

    // 4. K07: Non-admin A listing tokens sees ONLY team-a (never team-b or admin)!
    let listed_a: Vec<serde_json::Value> = client
        .get(format!("{base}/v1/tokens"))
        .bearer_auth(&tok_a)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(listed_a.len(), 1);
    assert_eq!(listed_a[0]["keyId"], rec_a.key_id);

    // 5. K07: Non-admin A CANNOT revoke team-b's key or admin's key!
    assert_eq!(
        client
            .post(format!("{base}/v1/tokens/{}/revoke", rec_b.key_id))
            .bearer_auth(&tok_a)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        client
            .post(format!("{base}/v1/tokens/{}/revoke", admin_rec.key_id))
            .bearer_auth(&tok_a)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // 6. Non-admin A CAN revoke its own key; admin revokes B and itself -> back to 0 active keys!
    assert_eq!(
        client
            .post(format!("{base}/v1/tokens/{}/revoke", rec_a.key_id))
            .bearer_auth(&tok_a)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        client
            .post(format!("{base}/v1/tokens/{}/revoke", rec_b.key_id))
            .bearer_auth(&admin_tok)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        client
            .post(format!("{base}/v1/tokens/{}/revoke", admin_rec.key_id))
            .bearer_auth(&admin_tok)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NO_CONTENT
    );
    let _ = tok_b;

    // K05: After revoking the LAST active key, server STILL rejects unauthenticated callers (401)!
    assert_eq!(
        client
            .get(format!("{base}/v1/capsules"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED,
        "revoking last durable key must NEVER reopen anonymous access (K05)"
    );

    srv.abort();
}

#[tokio::test]
async fn k04_control_rejects_unregistered_host_mounts_and_resolves_registered_volumes() {
    let tmp = test_tempdir();
    let engine = Arc::new(
        StateEngine::open(&tmp.path().join("control.sqlite"), Arc::new(SystemClock)).unwrap(),
    );
    let control = ControlService::new(engine, CapsuleTokenSigner::generate());
    let ro_dir = tmp.path().join("datasets-ro");
    std::fs::create_dir_all(&ro_dir).unwrap();
    control.register_host_volume(RegisteredHostVolume {
        name: "datasets-ro".into(),
        host_path: ro_dir.to_string_lossy().into_owned(),
        allowed_namespaces: vec![Namespace::new("team-a")],
        allow_rw: false,
    });

    // 1. Non-admin raw host_path mount -> Forbidden
    let mut raw_spec = CapsuleSpec::minimal_for_test("karyon/app:1");
    raw_spec.namespace = Namespace::new("team-a");
    raw_spec.mounts.push(ExtraMountSpec {
        host_path: "/etc".into(),
        volume_name: None,
        guest_path: "/mnt/etc".into(),
        read_only: true,
        forkable_hint: false,
    });
    assert!(
        control
            .authorize_and_resolve_mounts(&mut raw_spec, &Namespace::new("team-a"), false)
            .is_err(),
        "non-admin raw host_path mount must be rejected (K04)"
    );

    // 2. Non-admin raw agent_code host_path -> Forbidden
    let mut agent_code_spec = CapsuleSpec::minimal_for_test("karyon/app:1");
    agent_code_spec.namespace = Namespace::new("team-a");
    agent_code_spec.agent_code = Some(ExtraMountSpec {
        host_path: "/etc".into(),
        volume_name: None,
        guest_path: "/agent".into(),
        read_only: true,
        forkable_hint: false,
    });
    assert!(
        control
            .authorize_and_resolve_mounts(&mut agent_code_spec, &Namespace::new("team-a"), false)
            .is_err(),
        "non-admin raw agent_code host_path must be rejected (K04)"
    );

    // 3. Wrong namespace referencing registered volume -> Forbidden
    let mut wrong_ns = CapsuleSpec::minimal_for_test("karyon/app:1");
    wrong_ns.namespace = Namespace::new("team-b");
    wrong_ns.mounts.push(ExtraMountSpec {
        host_path: String::new(),
        volume_name: Some("datasets-ro".into()),
        guest_path: "/data".into(),
        read_only: true,
        forkable_hint: false,
    });
    assert!(
        control
            .authorize_and_resolve_mounts(&mut wrong_ns, &Namespace::new("team-b"), false)
            .is_err()
    );

    // 4. Requesting read_only=false on a read-only registered volume -> Forbidden
    let mut rw_denied = CapsuleSpec::minimal_for_test("karyon/app:1");
    rw_denied.namespace = Namespace::new("team-a");
    rw_denied.mounts.push(ExtraMountSpec {
        host_path: String::new(),
        volume_name: Some("datasets-ro".into()),
        guest_path: "/data".into(),
        read_only: false,
        forkable_hint: false,
    });
    assert!(
        control
            .authorize_and_resolve_mounts(&mut rw_denied, &Namespace::new("team-a"), false)
            .is_err()
    );

    // 5. Authorized volume resolves trusted host_path even if caller tried to spoof host_path!
    let mut valid_spec = CapsuleSpec::minimal_for_test("karyon/app:1");
    valid_spec.namespace = Namespace::new("team-a");
    valid_spec.mounts.push(ExtraMountSpec {
        host_path: "/etc/shadow".into(), // spoof attempt ignored!
        volume_name: Some("datasets-ro".into()),
        guest_path: "/data".into(),
        read_only: true,
        forkable_hint: false,
    });
    control
        .authorize_and_resolve_mounts(&mut valid_spec, &Namespace::new("team-a"), false)
        .expect("authorized registered volume must succeed");
    assert_eq!(
        valid_spec.mounts[0].host_path,
        ro_dir.to_string_lossy().into_owned(),
        "trusted registry host_path MUST overwrite caller-supplied host_path (K04)"
    );
}

#[tokio::test]
async fn k06_k08_raft_mtls_rejects_unauthenticated_peers_and_linearizable_auth_enforces_revocation() {
    let tmp = test_tempdir();
    let ca = tmp.path().join("offline-ca");
    init_ca_in_dir(&ca, Some("Karyon cluster"), 3650, false).unwrap();
    let node_dir = tmp.path().join("worker");
    let worker = NodeId::new("node-1");
    issue_node_cert_in_dir(&ca, &node_dir, &worker, 365).unwrap();
    assert!(!node_dir.join("ca.key.der").exists());
    let faults = NetworkFaultController::new();
    let clock = Arc::new(SystemClock);
    let peer_ids: BTreeSet<u64> = [1, 2, 3].into_iter().collect();

    let mut nodes = Vec::new();
    for id in 1..=3u64 {
        let listen: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let deployment = tmp.path().join(format!("control-{id}"));
        issue_server_cert_in_dir(&ca, &deployment, &[], &[listen.ip()], 365).unwrap();
        issue_raft_peer_cert_in_dir(&ca, &deployment, id, &[], &[listen.ip()], 365).unwrap();
        assert!(!deployment.join("ca.key.der").exists());
        assert!(!deployment.join("node.key.der").exists());
        let bundle = MtlsClusterBundle::load_or_create_for_server(&deployment).unwrap();
        let tls = bundle
            .load_or_build_raft_peer_tls(&deployment, id, Some(peer_ids.clone()), None)
            .unwrap();
        let mut cfg = RaftControlConfig::single_node(tmp.path().join(format!("raft-{id}")), listen)
            .with_tls(tls);
        cfg.node_id = id;
        cfg.heartbeat_interval_ms = 80;
        cfg.election_timeout_min_ms = 200;
        cfg.election_timeout_max_ms = 400;
        nodes.push(
            RaftControlNode::start(cfg, clock.clone(), faults.clone())
                .await
                .expect("start mTLS raft node"),
        );
    }

    let mut members = BTreeMap::new();
    for n in &nodes {
        members.insert(n.node_id(), RaftPeerNode::new(n.bound_addr().to_string()));
    }
    nodes[0]
        .initialize_cluster(members)
        .await
        .expect("init 3-node mTLS cluster");

    let leader_id = nodes[0]
        .wait_for_leader(Duration::from_secs(5))
        .await
        .expect("leader elected over mTLS");
    for n in &nodes {
        assert_eq!(
            n.wait_for_leader(Duration::from_secs(5)).await,
            Some(leader_id)
        );
    }
    let leader = nodes.iter().find(|n| n.node_id() == leader_id).unwrap().clone();
    let follower = nodes.iter().find(|n| n.node_id() != leader_id).unwrap().clone();

    // K06 Check 1: Raw plaintext frame sent to Leader's Raft TCP port is rejected & closed!
    {
        let mut raw = tokio::net::TcpStream::connect(leader.bound_addr())
            .await
            .unwrap();
        let fake_payload = b"{\"Forward\":{\"cmd\":{\"RegisterNode\":{\"node_id\":\"evil\",\"instance_id\":\"x\"}}}}";
        let _ = raw.write_all(&(fake_payload.len() as u32).to_be_bytes()).await;
        let _ = raw.write_all(fake_payload).await;
        let _ = raw.flush().await;
        let mut resp = [0u8; 64];
        let read_res = tokio::time::timeout(Duration::from_secs(2), tokio::io::AsyncReadExt::read(&mut raw, &mut resp)).await;
        // Either EOF/Err (TLS handshake rejected plaintext) or TLS alert bytes (never valid length-prefixed JSON)
        if let Ok(Ok(n)) = read_res
            && n > 0
        {
            assert_eq!(
                resp[0], 0x15,
                "expected TLS alert or immediate close on plaintext Raft RPC, got {:?}",
                &resp[..n]
            );
        }
    }

    // K06 Check 2: Worker Node mTLS cert (`spiffe://karyon/node/node-1`) CANNOT invoke Raft RPC!
    {
        let node_id_cert = NodeTlsIdentity::load_node_only(&node_dir, &worker).unwrap();
        let node_tls = node_id_cert.build_client_config().unwrap();
        let connector = tokio_rustls::TlsConnector::from(node_tls);
        let tcp = tokio::net::TcpStream::connect(leader.bound_addr())
            .await
            .unwrap();
        let server_name = rustls::pki_types::ServerName::from(leader.bound_addr().ip());
        let mut tls_stream = connector
            .connect(server_name, tcp)
            .await
            .expect("TLS layer accepts CA-signed client cert, then Raft rejects non-raft-peer SAN");
        let _ = tls_stream.write_all(&0u32.to_be_bytes()).await;
        let _ = tls_stream.flush().await;
        let mut buf = [0u8; 16];
        let n = tokio::time::timeout(
            Duration::from_secs(2),
            tokio::io::AsyncReadExt::read(&mut tls_stream, &mut buf),
        )
        .await
        .expect("server must close non-raft-peer connection")
        .unwrap_or(0);
        assert_eq!(
            n, 0,
            "worker Node cert (non-raft-peer SAN) MUST be rejected by Raft listener (K06)"
        );
    }

    // K08: Start HTTP routers on Leader and Follower backed by replicated OpenRaft API keys!
    let signer = CapsuleTokenSigner::generate();
    let leader_svc = ControlService::new_with_raft(leader.clone(), signer.clone());
    let follower_svc = ControlService::new_with_raft(follower.clone(), signer);
    let admin_secret = "k08-cluster-admin".to_owned();

    let leader_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let leader_http = leader_listener.local_addr().unwrap();
    let leader_router = build_http_router_with_auth(
        leader_svc.clone(),
        HttpAuthConfig::with_durable_auth(leader_svc.api_keys().clone(), Some(admin_secret.clone())),
    );
    let t_leader = tokio::spawn(async move {
        let _ = axum::serve(leader_listener, leader_router).await;
    });

    let follower_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let follower_http = follower_listener.local_addr().unwrap();
    let follower_router = build_http_router_with_auth(
        follower_svc.clone(),
        HttpAuthConfig::with_durable_auth(follower_svc.api_keys().clone(), Some(admin_secret.clone())),
    );
    let t_follower = tokio::spawn(async move {
        let _ = axum::serve(follower_listener, follower_router).await;
    });

    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    // 1. The follower forwards this write to the elected leader over pre-issued mTLS.
    let created: serde_json::Value = client
        .post(format!("http://{follower_http}/v1/tokens"))
        .bearer_auth(&admin_secret)
        .json(&serde_json::json!({ "namespace": "team-k08", "label": "replicated" }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let tenant_tok = created["token"].as_str().unwrap().to_owned();
    let key_id = created["record"]["keyId"].as_str().unwrap().to_owned();

    // 2. Immediately authenticate on FOLLOWER -> linearizable read index ensures Follower sees key -> 200 OK!
    let r_f1 = client
        .get(format!("http://{follower_http}/v1/capsules"))
        .bearer_auth(&tenant_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(
        r_f1.status(),
        StatusCode::OK,
        "replicated key must work immediately on Follower via ReadIndex (K08)"
    );

    // 3. Revoke key on Leader -> IMMEDIATELY call Follower -> MUST return 401 Unauthorized (zero stale window)!
    assert_eq!(
        client
            .post(format!("http://{leader_http}/v1/tokens/{key_id}/revoke"))
            .bearer_auth(&admin_secret)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NO_CONTENT
    );
    let r_f2 = client
        .get(format!("http://{follower_http}/v1/capsules"))
        .bearer_auth(&tenant_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(
        r_f2.status(),
        StatusCode::UNAUTHORIZED,
        "revoked API key MUST be rejected immediately on Follower (K08)"
    );

    // 4. Create a second key, then isolate Follower from Leader: partitioned Follower MUST fail closed
    // on linearizable auth rather than accepting potentially-revoked local SQLite state!
    let created2: serde_json::Value = client
        .post(format!("http://{leader_http}/v1/tokens"))
        .bearer_auth(&admin_secret)
        .json(&serde_json::json!({ "namespace": "team-k08", "label": "partitioned" }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let tok2 = created2["token"].as_str().unwrap().to_owned();
    assert_eq!(
        client
            .get(format!("http://{follower_http}/v1/capsules"))
            .bearer_auth(&tok2)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    faults.isolate_node(follower.node_id(), &[1, 2, 3]);
    let r_part = client
        .get(format!("http://{follower_http}/v1/capsules"))
        .bearer_auth(&tok2)
        .send()
        .await
        .unwrap();
    assert!(
        !r_part.status().is_success(),
        "partitioned Follower MUST fail closed on durable token auth, got {}",
        r_part.status()
    );
    faults.heal_all();

    t_leader.abort();
    t_follower.abort();
    for n in nodes {
        n.shutdown().await;
    }
}

#[tokio::test]
async fn k09_k10_k11_node_cert_binding_key_hygiene_verifier_split_and_https_cas_policy() {
    let tmp = test_tempdir();
    let tls_dir = tmp.path().join("tls");
    let bundle = MtlsClusterBundle::load_or_create_in_dir(&tls_dir).expect("create bundle");

    // K10 Check 1: Directory is 0700 and private keys are 0600 on Unix!
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir_mode = std::fs::metadata(&tls_dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700, "tls_dir must be 0700 (K10)");
        for key_file in ["ca.key.der", "server.key.der", "node.key.der"] {
            let mode = std::fs::metadata(tls_dir.join(key_file))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "{key_file} must be 0600 (K10)");
        }
    }

    // K10 Check 2: Node-only TLS directory (NO ca.key.der, NO server.key.der!) loads cleanly!
    let node_a_id = NodeId::new("node-a");
    let node_a_identity = bundle.issue_node_identity(&node_a_id).unwrap();
    let node_only_dir = tmp.path().join("node-only-tls");
    node_a_identity.save_to_dir(&node_only_dir).unwrap();
    assert!(!node_only_dir.join("ca.key.der").exists());
    assert!(!node_only_dir.join("server.key.der").exists());
    let reloaded = NodeTlsIdentity::load_node_only(&node_only_dir, &node_a_id)
        .expect("NodeTlsIdentity::load_node_only must succeed without server/CA private keys (K10)");

    // K10 Check 3: Public-key-only Ed25519 CapsuleTokenVerifier verifies tokens without holding private key!
    let signer = CapsuleTokenSigner::generate();
    let pub_bytes = signer.verifier().public_bytes();
    let verifier = CapsuleTokenVerifier::from_public_bytes(pub_bytes).unwrap();
    let now_ms = 1_700_000_000_000i64;
    let tok = signer
        .mint(&CapsuleTokenClaims {
            sub: CapsuleId::new("cap_1"),
            namespace: Namespace::new("ns"),
            budget_pool_id: BudgetPoolId::new("pool"),
            epoch: Epoch(1),
            aud: BROKER_AUDIENCE.into(),
            iat_ms: now_ms,
            exp_ms: now_ms + 60_000,
        })
        .unwrap();
    let verified = verifier.verify(&tok, now_ms + 1000).expect("verify with public key");
    assert_eq!(verified.sub, CapsuleId::new("cap_1"));

    // K09: serve_mtls_yamux_acceptor_bound rejects mismatched NodeId and unbound generic cert,
    // and accepts matching bound cert!
    let (reg_tx, mut reg_rx) = tokio::sync::mpsc::unbounded_channel::<NodeId>();
    let tun_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tun_addr = tun_listener.local_addr().unwrap();
    let tls_srv = bundle.build_server_config().unwrap();
    let accept_task = tokio::spawn(async move {
        serve_mtls_yamux_acceptor_bound(tun_listener, tls_srv, move |nid, _inst, _tx, _rx| {
            let _ = reg_tx.send(nid);
        })
        .await;
    });

    // Impersonation attempt: cert is bound to `node-a`, but RegisterNode claims `node-b` -> REJECTED!
    let spoof_res = connect_outbound_mtls_yamux(
        tun_addr,
        "localhost",
        reloaded.build_client_config().unwrap(),
        NodeId::new("node-b"),
        "inst-spoof".into(),
    )
    .await;
    if let Ok(tun) = spoof_res {
        // Server closes tunnel BEFORE calling on_node_connected
        let _ = tokio::time::timeout(Duration::from_millis(300), tun.driver_task).await;
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(150), reg_rx.recv())
            .await
            .is_err(),
        "mismatched NodeId cert MUST NOT be registered (K09)"
    );

    // Unbound legacy generic cert -> REJECTED by bound acceptor!
    let unbound_res = connect_outbound_mtls_yamux(
        tun_addr,
        "localhost",
        bundle.build_client_config().unwrap(),
        NodeId::new("node-a"),
        "inst-unbound".into(),
    )
    .await;
    if let Ok(tun) = unbound_res {
        let _ = tokio::time::timeout(Duration::from_millis(300), tun.driver_task).await;
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(150), reg_rx.recv())
            .await
            .is_err(),
        "unbound generic Node cert MUST NOT be accepted by serve_mtls_yamux_acceptor_bound (K09)"
    );

    // Matching bound cert (`spiffe://karyon/node/node-a` claiming `node-a`) -> ACCEPTED!
    let ok_tun = connect_outbound_mtls_yamux(
        tun_addr,
        "localhost",
        reloaded.build_client_config().unwrap(),
        node_a_id.clone(),
        "inst-ok".into(),
    )
    .await
    .expect("matching bound cert must connect");
    let registered = tokio::time::timeout(Duration::from_secs(2), reg_rx.recv())
        .await
        .expect("registered promptly")
        .expect("some node id");
    assert_eq!(registered, node_a_id);
    ok_tun.driver_task.abort();
    accept_task.abort();

    // K11: Control HTTPS listener + CAS peer TLS validation
    let engine = Arc::new(
        StateEngine::open(&tmp.path().join("https.sqlite"), Arc::new(SystemClock)).unwrap(),
    );
    let ctrl = ControlService::new(engine, signer);
    let router = build_http_router_with_auth(
        ctrl.clone(),
        HttpAuthConfig::with_admin_token("k11-admin"),
    );
    let https_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let https_addr = https_listener.local_addr().unwrap();
    let https_cfg = bundle.build_https_server_config().unwrap();
    let https_task = tokio::spawn(async move {
        let _ = serve_router_with_tls(https_listener, router, https_cfg).await;
    });

    let https_client = reqwest::Client::builder()
        .no_proxy()
        .add_root_certificate(bundle.build_reqwest_ca_cert().unwrap())
        .build()
        .unwrap();
    let health = https_client
        .get(format!("https://localhost:{}/v1/health", https_addr.port()))
        .send()
        .await
        .expect("HTTPS health request");
    assert_eq!(health.status(), StatusCode::OK);
    https_task.abort();

    // CAS store rejects plaintext non-loopback peer URLs and allows HTTPS / loopback
    let cas = ReplicatedCasStore::open(1, tmp.path().join("cas"), Default::default(), None)
        .unwrap()
        .with_cluster_ca_cert(&bundle.ca_cert_der)
        .unwrap();
    assert!(cas.validate_peer_url("https://10.0.0.5:7788").is_ok());
    assert!(cas.validate_peer_url("http://127.0.0.1:7788").is_ok());
    assert!(
        cas.validate_peer_url("http://10.0.0.5:7788").is_err(),
        "plaintext HTTP to non-loopback CAS peer must be rejected (K11)"
    );
    assert!(
        cas.validate_peer_url("http://peer2.internal:7788").is_err(),
        "plaintext HTTP to non-loopback hostname must be rejected (K11)"
    );
}

#[tokio::test]
async fn migrated_pending_revocation_retries_after_a_negative_ack() {
    use karyon_schema::{ControlToNodeFrame, NodeToControlFrame};
    use tokio::sync::mpsc;

    async fn next_revoke(frames: &mut mpsc::UnboundedReceiver<ControlToNodeFrame>) -> String {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                match frames.recv().await.expect("connected node") {
                    ControlToNodeFrame::RegisterAck { .. } => continue,
                    ControlToNodeFrame::RevokeGrant {
                        request_id,
                        grant_id,
                    } => {
                        assert_eq!(grant_id, "old-grant");
                        return request_id.expect("durable request ID");
                    }
                    other => panic!("unexpected frame {other:?}"),
                }
            }
        })
        .await
        .expect("pending revocation must replay")
    }

    let tmp = test_tempdir();
    let path = tmp.path().join("old.sqlite");
    let old = rusqlite::Connection::open(&path).unwrap();
    old.execute_batch(
        r#"CREATE TABLE outbox_intents (
            intent_id INTEGER PRIMARY KEY AUTOINCREMENT,
            kind TEXT NOT NULL, target_node_id TEXT NOT NULL, payload_json TEXT NOT NULL,
            created_at_ms INTEGER NOT NULL, delivered INTEGER NOT NULL DEFAULT 0
        );
        INSERT INTO outbox_intents VALUES (42, 'RevokeGrant', 'worker', '{"grantId":"old-grant"}', 1, 0);"#,
    ).unwrap();
    drop(old);
    // Reopen twice so a migration that resets or duplicates pending deliveries is visible.
    let open = || StateEngine::open(&path, Arc::new(SystemClock)).unwrap();
    let node = NodeId::new("worker");
    assert_eq!(
        open().list_pending_outbox(Some(&node)).unwrap()[0].intent_id,
        42
    );
    let engine = Arc::new(open());
    let control = ControlService::new(engine.clone(), CapsuleTokenSigner::generate());
    let (to_node, mut frames) = mpsc::unbounded_channel();
    let (to_control, from_node) = mpsc::unbounded_channel();
    control
        .attach_node(node.clone(), "instance".into(), to_node, from_node)
        .unwrap();
    let first = next_revoke(&mut frames).await;
    assert_eq!(first, "outbox_42");
    to_control
        .send(NodeToControlFrame::GrantAck {
            request_id: first.clone(),
            ok: false,
            error: Some("retry".into()),
        })
        .unwrap();
    let retry = next_revoke(&mut frames).await;
    assert_eq!(retry, first);
    let pending = engine.list_pending_outbox(Some(&node)).unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].intent_id, 42);
    to_control
        .send(NodeToControlFrame::GrantAck {
            request_id: retry,
            ok: true,
            error: None,
        })
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        while !engine.list_pending_outbox(Some(&node)).unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("successful retry must confirm the migrated intent");
    drop(to_control);
    assert!(open().list_pending_outbox(Some(&node)).unwrap().is_empty());
}

#[cfg(unix)]
mod replicated_grants {
    use super::{
        CapsuleId, CapsuleSpec, CapsuleTokenSigner, ControlService, HttpAuthConfig, Namespace,
        NetworkFaultController, NodeId, RaftControlConfig, RaftControlNode, RaftPeerNode,
        SocketAddr, SystemClock, build_http_router_with_auth, test_tempdir,
    };
    use karyon_broker::CapsuleBrokerRegistry;
    use karyon_control::{AcquireApiResponse, ParkedJobApproval};
    use karyon_hub::{CapsuleHubRegistry, send_uds_http_request};
    use karyon_node::KaryonNode;
    use karyon_oci::{CasImageStore, CountingFakeRegistry, WhiteoutMode};
    use karyon_schema::{
        ApprovalRequest, ApprovalStatus, CapabilityGrant, GrantScope, NodeTelemetry,
        NodeToControlFrame,
    };
    use karyon_substrate::{FakeMemorySubstrate, NodeOperationalJournal};
    use reqwest::{Client, RequestBuilder, Response, StatusCode};
    use rusqlite::{Connection, OpenFlags, OptionalExtension};
    use serde_json::{Value, json};
    use std::{path::Path, sync::Arc, time::Duration};
    use tokio::{sync::mpsc, task::JoinHandle};

    const IMAGE: &str = "fixture/grants:1";
    const TOOL: &str = "review-artifacts";
    const TIMEOUT: Duration = Duration::from_secs(8);

    async fn eventually(description: &str, mut condition: impl FnMut() -> bool) {
        tokio::time::timeout(TIMEOUT, async {
            while !condition() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("timed out waiting for {description}"));
    }

    async fn response(request: RequestBuilder, expected: StatusCode) -> Response {
        let response = request.send().await.expect("HTTP request");
        if response.status() != expected {
            panic!(
                "expected {expected}, got {}: {}",
                response.status(),
                response.text().await.unwrap()
            );
        }
        response
    }

    struct Server {
        raft: Arc<RaftControlNode>,
        service: Arc<ControlService>,
        http: JoinHandle<()>,
        base: String,
        db: Connection,
    }

    impl Server {
        async fn start(config: RaftControlConfig, signer: &CapsuleTokenSigner) -> Self {
            let path = config.state_dir.join("control.sqlite");
            let raft = RaftControlNode::start(
                config,
                Arc::new(SystemClock),
                NetworkFaultController::new(),
            )
            .await
            .unwrap();
            let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
            let service = ControlService::new_with_raft(raft.clone(), signer.clone());
            let auth = HttpAuthConfig::with_durable_auth(
                service.api_keys().clone(),
                Some("bootstrap".into()),
            );
            let router = build_http_router_with_auth(service.clone(), auth);
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let base = format!("http://{}", listener.local_addr().unwrap());
            let http = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
            Self {
                raft,
                service,
                http,
                base,
                db,
            }
        }

        async fn cluster(root: &Path, count: u64, signer: &CapsuleTokenSigner) -> Vec<Self> {
            let mut servers = Vec::new();
            for id in 1..=count {
                let config = config(root, id, "127.0.0.1:0".parse().unwrap());
                servers.push(Self::start(config, signer).await);
            }
            let members = servers
                .iter()
                .map(|s| {
                    (
                        s.raft.node_id(),
                        RaftPeerNode::new(s.raft.bound_addr().to_string()),
                    )
                })
                .collect();
            servers[0].raft.initialize_cluster(members).await.unwrap();
            for s in &servers {
                s.raft
                    .wait_for_leader(TIMEOUT)
                    .await
                    .expect("initial leader");
            }
            servers
        }

        async fn stop(&mut self) {
            self.http.abort();
            let _ = (&mut self.http).await;
            self.raft.shutdown().await;
        }

        async fn tenant(&self, client: &Client, ns: &str) -> String {
            let req = client
                .post(format!("{}/v1/tokens", self.base))
                .bearer_auth("bootstrap")
                .json(&json!({"namespace": ns, "label": "grant test"}));
            let body: Value = req
                .send()
                .await
                .unwrap()
                .error_for_status()
                .unwrap()
                .json()
                .await
                .unwrap();
            body["token"].as_str().unwrap().to_owned()
        }

        async fn acquire(&self, client: &Client, ns: &str, token: &str) -> AcquireApiResponse {
            let mut spec = CapsuleSpec::minimal_for_test(IMAGE);
            spec.namespace = Namespace::new(ns);
            spec.security
                .capabilities
                .approval_required
                .push(TOOL.into());
            response(
                client
                    .post(format!("{}/v1/capsules", self.base))
                    .bearer_auth(token)
                    .json(&spec),
                StatusCode::OK,
            )
            .await
            .json()
            .await
            .unwrap()
        }

        async fn park(&self, client: &Client, token: &str, cid: &CapsuleId) -> ApprovalRequest {
            response(
                client
                    .post(format!("{}/v1/approvals", self.base))
                    .bearer_auth(token)
                    .json(&json!({"capsuleId": cid, "capabilityId": TOOL, "scope": scope()})),
                StatusCode::ACCEPTED,
            )
            .await
            .json()
            .await
            .unwrap()
        }

        fn approve(
            &self,
            client: &Client,
            token: &str,
            approval: &ApprovalRequest,
        ) -> RequestBuilder {
            client
                .post(format!(
                    "{}/v1/approvals/{}/approve",
                    self.base, approval.approval_id
                ))
                .bearer_auth(token)
        }

        fn revoke(
            &self,
            client: &Client,
            token: &str,
            cid: &CapsuleId,
            grant: &str,
        ) -> RequestBuilder {
            client
                .post(format!(
                    "{}/v1/capsules/{cid}/grants/{grant}/revoke",
                    self.base
                ))
                .bearer_auth(token)
        }

        fn delivery(&self, op: &str) -> Option<bool> {
            self.db
                .query_row(
                    "SELECT delivered FROM outbox_intents WHERE operation_id=?1",
                    [op],
                    |r| r.get(0),
                )
                .optional()
                .unwrap()
        }
    }

    fn config(root: &Path, id: u64, addr: SocketAddr) -> RaftControlConfig {
        let mut config = RaftControlConfig::single_node(root.join(format!("server-{id}")), addr);
        config.node_id = id;
        config
    }

    fn scope() -> GrantScope {
        GrantScope::Generic {
            resource: "artifacts".into(),
            actions: vec!["review".into()],
        }
    }

    fn worker(root: &Path, signer: &CapsuleTokenSigner) -> Arc<KaryonNode> {
        let journal = Arc::new(NodeOperationalJournal::open(&root.join("journal.sqlite")).unwrap());
        let substrate =
            Arc::new(FakeMemorySubstrate::new(root.join("storage"), journal.clone()).unwrap());
        let images = Arc::new(
            CasImageStore::new_with_mode(
                root.join("oci"),
                8 << 20,
                vec![],
                Arc::new(CountingFakeRegistry::new_two_images(
                    (IMAGE, 256),
                    ("fixture/base:1", 256),
                )),
                WhiteoutMode::SidecarForTest,
            )
            .unwrap(),
        );
        KaryonNode::new(
            NodeId::new("worker"),
            root.join("runtime"),
            substrate,
            images,
            journal,
            Arc::new(CapsuleBrokerRegistry::new(signer.clone(), root.join("b")).unwrap()),
            Arc::new(CapsuleHubRegistry::new(root.join("h")).unwrap()),
            None,
        )
        .unwrap()
    }

    // Keep the real Node handler and Hub alive across transport failures. The test can hold
    // a successful GrantAck after the Node applies it, then forward it or disconnect the tunnel.
    struct Link {
        worker: JoinHandle<()>,
        relay: JoinHandle<()>,
        to_control: mpsc::UnboundedSender<NodeToControlFrame>,
        acks: mpsc::UnboundedReceiver<NodeToControlFrame>,
    }

    impl Link {
        async fn attach(gateway: &Server, node: &Arc<KaryonNode>, hold_acks: bool) -> Self {
            let (to_node, from_control) = mpsc::unbounded_channel();
            let (to_control, from_node) = mpsc::unbounded_channel();
            gateway
                .service
                .attach_node_durable(
                    node.node_id().clone(),
                    node.instance_id().into(),
                    to_node,
                    from_node,
                )
                .await
                .unwrap();
            let (from_worker, mut replies) = mpsc::unbounded_channel();
            let worker = node.spawn_control_loop(from_worker, from_control, vec![]);
            let (held, acks) = mpsc::unbounded_channel();
            let control = to_control.clone();
            let relay = tokio::spawn(async move {
                let mut heartbeat = tokio::time::interval(Duration::from_secs(1));
                loop {
                    let frame = tokio::select! {
                        frame = replies.recv() => match frame { Some(frame) => frame, None => break },
                        _ = heartbeat.tick() => NodeToControlFrame::Telemetry {
                            sample: NodeTelemetry { free_memory_mb: 8192, total_memory_mb: 8192,
                                disk_available_pct: 95, ..Default::default() },
                        },
                    };
                    let dst = if hold_acks && matches!(&frame, NodeToControlFrame::GrantAck { .. })
                    {
                        &held
                    } else {
                        &control
                    };
                    if dst.send(frame).is_err() {
                        break;
                    }
                }
            });
            eventually("registered node capacity", || {
                gateway
                    .service
                    .list_node_capacities()
                    .iter()
                    .any(|c| c.node_id == *node.node_id() && c.online)
            })
            .await;
            Self {
                worker,
                relay,
                to_control,
                acks,
            }
        }

        async fn ack(&mut self) -> (String, NodeToControlFrame) {
            let ack = tokio::time::timeout(TIMEOUT, self.acks.recv())
                .await
                .expect("Node must acknowledge grant frame")
                .unwrap();
            let NodeToControlFrame::GrantAck {
                ref request_id,
                ok: true,
                ..
            } = ack
            else {
                panic!("unexpected Node reply {ack:?}");
            };
            (request_id.clone(), ack)
        }

        async fn disconnect(self, gateway: &Server, node: &KaryonNode) {
            self.relay.abort();
            self.worker.abort();
            drop(self.to_control);
            let _ = tokio::join!(self.relay, self.worker);
            eventually("gateway to observe disconnected Node", || {
                !gateway.service.is_node_connected(node.node_id())
            })
            .await;
        }
    }

    async fn assert_hub(socket: &Path, grant: &str, active: bool) {
        let (code, _, body) = send_uds_http_request(socket, "GET", "/v1/capabilities", &[], &[])
            .await
            .unwrap();
        assert_eq!(code, 200);
        let caps: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            caps["activeGrants"]
                .as_array()
                .unwrap()
                .iter()
                .any(|g| g["grantId"] == grant),
            active
        );
        let (code, _, body) = send_uds_http_request(
            socket,
            "POST",
            "/v1/plugins/activate",
            &[],
            &serde_json::to_vec(&json!({"capabilityId": TOOL})).unwrap(),
        )
        .await
        .unwrap();
        let body: Value = serde_json::from_slice(&body).unwrap();
        if active {
            assert_eq!((code, body["status"].as_str()), (200, Some("ACTIVE")));
        } else {
            assert_eq!(
                (code, body["status"].as_str()),
                (202, Some("PENDING_APPROVAL"))
            );
        }
    }

    fn client() -> Client {
        Client::builder()
            .no_proxy()
            .pool_max_idle_per_host(0)
            .timeout(Duration::from_secs(15))
            .build()
            .unwrap()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn revoke_requires_the_grants_own_namespace_and_capsule() {
        let tmp = test_tempdir();
        let signer = CapsuleTokenSigner::generate();
        let mut servers = Server::cluster(tmp.path(), 1, &signer).await;
        let s = &mut servers[0];
        let client = client();
        let a = s.tenant(&client, "ns-a").await;
        let b = s.tenant(&client, "ns-b").await;
        let node = worker(tmp.path(), &signer);
        let link = Link::attach(s, &node, false).await;
        let first = s.acquire(&client, "ns-a", &a).await.record;
        let second = s.acquire(&client, "ns-a", &a).await.record.capsule_id;
        let foreign = s.acquire(&client, "ns-b", &b).await.record.capsule_id;
        let cid = first.capsule_id;
        let grant = CapabilityGrant {
            grant_id: "grant-a".into(),
            capsule_id: cid.clone(),
            namespace: first.namespace,
            capability_id: TOOL.into(),
            scope: scope(),
            epoch: first.epoch,
            created_at_ms: 1,
            expires_at_ms: None,
            revoked: false,
        };
        response(
            client
                .post(format!("{}/v1/capsules/{cid}/grants", s.base))
                .bearer_auth(&a)
                .json(&grant),
            StatusCode::CREATED,
        )
        .await;
        let socket = node.hub().socket_path(&cid).await.unwrap();
        for (token, path_id) in [(&b, &foreign), (&a, &second)] {
            response(
                s.revoke(&client, token, path_id, &grant.grant_id),
                StatusCode::FORBIDDEN,
            )
            .await;
            assert_eq!(
                s.service.engine().list_active_grants(&cid).unwrap(),
                vec![grant.clone()]
            );
            assert_hub(&socket, &grant.grant_id, true).await;
        }
        response(
            s.revoke(&client, &a, &cid, &grant.grant_id),
            StatusCode::NO_CONTENT,
        )
        .await;
        assert!(
            s.service
                .engine()
                .list_active_grants(&cid)
                .unwrap()
                .is_empty()
        );
        assert_hub(&socket, &grant.grant_id, false).await;
        link.disconnect(s, &node).await;
        node.stop_for_restart().await;
        s.stop().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn approvals_survive_server_restart_and_grant_delivery_survives_lost_ack() {
        let tmp = test_tempdir();
        let signer = CapsuleTokenSigner::generate();
        let mut servers = Server::cluster(tmp.path(), 3, &signer).await;
        let client = client();
        let token = servers[0].tenant(&client, "ns-a").await;
        let node = worker(tmp.path(), &signer);
        let mut link = Link::attach(&servers[2], &node, true).await;
        let cid = servers[2]
            .acquire(&client, "ns-a", &token)
            .await
            .record
            .capsule_id;
        let socket = node.hub().socket_path(&cid).await.unwrap();
        let approval = servers[0].park(&client, &token, &cid).await;
        assert_eq!(approval.status, ApprovalStatus::Pending);

        let mut first = servers.remove(0);
        let restart = config(tmp.path(), first.raft.node_id(), first.raft.bound_addr());
        first.stop().await;
        drop(first);
        eventually("surviving quorum to elect its leader", || {
            servers.iter().any(|s| s.raft.is_leader())
        })
        .await;
        servers.insert(0, Server::start(restart, &signer).await);
        eventually("restarted peer to agree with the elected leader", || {
            servers.iter().any(|s| {
                s.raft.is_leader()
                    && servers
                        .iter()
                        .all(|peer| peer.raft.current_leader() == Some(s.raft.node_id()))
            })
        })
        .await;
        for s in &servers[..2] {
            let approvals: Vec<ParkedJobApproval> = response(
                client
                    .get(format!("{}/v1/approvals", s.base))
                    .bearer_auth(&token),
                StatusCode::OK,
            )
            .await
            .json()
            .await
            .unwrap();
            assert_eq!(approvals.len(), 1);
            assert_eq!(approvals[0].request, approval);
        }

        assert!(servers[2].service.is_node_connected(node.node_id()));
        assert!(!link.worker.is_finished());
        let approved: Value = response(
            servers[1].approve(&client, &token, &approval),
            StatusCode::OK,
        )
        .await
        .json()
        .await
        .unwrap();
        assert_eq!(approved["approval"]["status"], "APPROVED");
        let grant: CapabilityGrant = serde_json::from_value(approved["grant"].clone()).unwrap();
        assert_eq!(grant.capsule_id, cid);
        let (sync_id, sync_ack) = link.ack().await;
        assert!(sync_id.starts_with("outbox_") && sync_id.ends_with("_SyncGrant"));
        eventually("pending SyncGrant on all replicas", || {
            servers.iter().all(|s| s.delivery(&sync_id) == Some(false))
        })
        .await;
        assert_hub(&socket, &grant.grant_id, true).await;
        link.to_control.send(sync_ack).unwrap();
        eventually("replicated SyncGrant confirmation", || {
            servers.iter().all(|s| s.delivery(&sync_id) == Some(true))
        })
        .await;
        response(
            servers[0].approve(&client, &token, &approval),
            StatusCode::CONFLICT,
        )
        .await;

        link.disconnect(&servers[2], &node).await;
        response(
            servers[1].revoke(&client, &token, &cid, &grant.grant_id),
            StatusCode::NO_CONTENT,
        )
        .await;
        let pending = servers[1]
            .service
            .engine()
            .list_pending_outbox(Some(node.node_id()))
            .unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].kind, "RevokeGrant");
        let revoke_id = &pending[0].operation_id;
        assert!(revoke_id.starts_with("outbox_") && revoke_id.ends_with("_RevokeGrant"));
        eventually("offline revocation pending on all replicas", || {
            servers.iter().all(|s| s.delivery(revoke_id) == Some(false))
        })
        .await;
        assert_hub(&socket, &grant.grant_id, true).await;

        let mut lost_ack_link = Link::attach(&servers[2], &node, true).await;
        let (request_id, _lost_ack) = lost_ack_link.ack().await;
        assert_eq!(&request_id, revoke_id);
        assert_hub(&socket, &grant.grant_id, false).await;
        lost_ack_link.disconnect(&servers[2], &node).await;
        assert!(servers.iter().all(|s| s.delivery(revoke_id) == Some(false)));

        let mut retry = Link::attach(&servers[2], &node, true).await;
        let (retry_id, ack) = retry.ack().await;
        assert_eq!(&retry_id, revoke_id);
        retry.to_control.send(ack).unwrap();
        eventually("replicated RevokeGrant confirmation", || {
            servers.iter().all(|s| s.delivery(revoke_id) == Some(true))
        })
        .await;
        for s in &servers {
            assert!(
                s.service
                    .engine()
                    .list_pending_outbox(Some(node.node_id()))
                    .unwrap()
                    .is_empty()
            );
        }
        assert_hub(&socket, &grant.grant_id, false).await;

        let denied = servers[1].park(&client, &token, &cid).await;
        let decision: ApprovalRequest = response(
            client
                .post(format!(
                    "{}/v1/approvals/{}/deny",
                    servers[0].base, denied.approval_id
                ))
                .bearer_auth(&token),
            StatusCode::OK,
        )
        .await
        .json()
        .await
        .unwrap();
        assert_eq!(decision.status, ApprovalStatus::Denied);
        response(
            servers[2].approve(&client, &token, &denied),
            StatusCode::CONFLICT,
        )
        .await;

        let cancelled = servers[1].park(&client, &token, &cid).await;
        response(
            client
                .post(format!("{}/v1/capsules/{cid}/release", servers[2].base))
                .bearer_auth(&token),
            StatusCode::OK,
        )
        .await;
        for s in &servers {
            let rows: Vec<ParkedJobApproval> = response(
                client
                    .get(format!("{}/v1/approvals", s.base))
                    .bearer_auth(&token),
                StatusCode::OK,
            )
            .await
            .json()
            .await
            .unwrap();
            assert_eq!(
                rows.iter()
                    .find(|a| a.request.approval_id == cancelled.approval_id)
                    .unwrap()
                    .request
                    .status,
                ApprovalStatus::Cancelled
            );
        }
        response(
            servers[0].approve(&client, &token, &cancelled),
            StatusCode::CONFLICT,
        )
        .await;
        retry.disconnect(&servers[2], &node).await;
        node.stop_for_restart().await;
        for s in &mut servers {
            s.stop().await;
        }
    }
}
