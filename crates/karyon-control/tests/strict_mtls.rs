#![cfg(target_os = "linux")]

use karyon_control::MtlsClusterBundle;
use karyon_control::mtls::{
    issue_node_cert_in_dir, issue_raft_peer_cert_in_dir, issue_server_cert_in_dir,
    write_secret_file_0600,
};
use karyon_schema::NodeId;
use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyIdMethod, KeyPair, KeyUsagePurpose};
use std::path::Path;
use std::process::Command;

// Exercise a second TLS implementation. A rustls-only round trip accepts leaves without AKI.
fn strict_handshake(dir: &Path, server: &str, client: &str, hostname: &str) {
    let result = Command::new("python3")
        .args(["-I", "-c", include_str!("support/strict_mtls.py")])
        .args([server, client, hostname])
        .current_dir(dir)
        .output()
        .expect("python3 with OpenSSL-backed ssl");
    assert!(
        result.status.success(),
        "strict mTLS {client} -> {server} ({hostname}): {}",
        String::from_utf8_lossy(&result.stderr)
    );
}

#[test]
fn strict_mtls_accepts_local_bootstrap_and_reissued_cluster_leaves() {
    let tmp = tempfile::tempdir_in("/var/tmp").unwrap();
    let ca = tmp.path().join("issuer");
    let bundle = MtlsClusterBundle::load_or_create_in_dir(&ca).unwrap();
    strict_handshake(&ca, "server", "node", "localhost");
    issue_and_verify(&ca, &tmp.path().join("issued"));
    assert_eq!(
        std::fs::read(ca.join("ca.cert.der")).unwrap(),
        bundle.ca_cert_der
    );
}

#[test]
fn strict_mtls_uses_the_retained_ca_subject_key_identifier() {
    let tmp = tempfile::tempdir_in("/var/tmp").unwrap();
    let ca = tmp.path().join("issuer");
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    // Exercise an issuer whose CN equals the server's CN across repeated issuance.
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "karyon-server");
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params.key_identifier_method = KeyIdMethod::PreSpecified(vec![0x42; 20]);
    let key = KeyPair::generate().unwrap();
    let cert = params.self_signed(&key).unwrap();
    write_secret_file_0600(&ca.join("ca.key.der"), &key.serialize_der()).unwrap();
    std::fs::write(ca.join("ca.cert.der"), cert.der()).unwrap();
    let out = tmp.path().join("issued");
    issue_and_verify(&ca, &out);
    issue_and_verify(&ca, &out);
    let retained = std::fs::read(ca.join("ca.cert.der")).unwrap();
    assert_eq!(retained.as_slice(), cert.der().as_ref());
}

fn issue_and_verify(ca: &Path, out: &Path) {
    let dns = ["c1.karyon.test".to_owned()];
    let ips = ["127.0.0.2".parse().unwrap()];
    issue_server_cert_in_dir(ca, out, &dns, &ips, 30).unwrap();
    issue_node_cert_in_dir(ca, out, &NodeId::new("n1"), 30).unwrap();
    for id in [1, 2] {
        issue_raft_peer_cert_in_dir(ca, out, id, &dns, &ips, 30).unwrap();
    }
    strict_handshake(out, "server", "node-n1", "127.0.0.2");
    strict_handshake(out, "raft-peer-1", "raft-peer-2", &dns[0]);
}
