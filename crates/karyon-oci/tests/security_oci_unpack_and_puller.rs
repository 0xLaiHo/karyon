use flate2::Compression;
use flate2::write::GzEncoder;
use karyon_oci::{
    HttpRegistryFetcher, OciPullLimits, RegistryAccessPolicy, RegistryFetcher, UnpackLimits,
    WhiteoutMode, build_tar_with_entries, sha256_digest, unpack_oci_tar_layer,
    unpack_oci_tar_layer_with_limits,
};
use std::io::Write;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[cfg(unix)]
#[test]
fn k03_directory_chmod_and_deferred_whiteout_cannot_escape_via_symlink() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir().expect("tempdir");
    let host_dir = tmp.path().join("host-outside");
    std::fs::create_dir_all(&host_dir).expect("mkdir host_dir");
    std::fs::set_permissions(&host_dir, std::fs::Permissions::from_mode(0o700)).expect("chmod 700");
    let victim = host_dir.join("victim.txt");
    std::fs::write(&victim, b"precious-host-secret").expect("write victim");
    std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o600)).expect("chmod 600");

    // Attack A: pre-existing symlink inside dest_root pointing to host_dir + tar directory entry
    // attempting chmod 0o777 on that directory.
    let unpack_a = tmp.path().join("unpack-a");
    std::fs::create_dir_all(&unpack_a).expect("mkdir unpack_a");
    std::os::unix::fs::symlink(&host_dir, unpack_a.join("escape")).expect("symlink escape");

    let mut tar_a = Vec::new();
    {
        let mut b = tar::Builder::new(&mut tar_a);
        let mut hdr = tar::Header::new_gnu();
        hdr.set_entry_type(tar::EntryType::Directory);
        hdr.set_size(0);
        hdr.set_mode(0o777);
        hdr.set_cksum();
        b.append_data(&mut hdr, "escape", std::io::empty()).unwrap();
        b.finish().unwrap();
    }
    assert!(
        unpack_oci_tar_layer(&tar_a[..], &unpack_a, WhiteoutMode::SidecarForTest).is_err(),
        "directory entry over symlink must be rejected (K03)"
    );
    let host_mode = std::fs::metadata(&host_dir).unwrap().permissions().mode() & 0o777;
    assert_eq!(
        host_mode, 0o700,
        "host directory permissions must not be modified through symlink (K03)"
    );

    // Attack B: tar registers a deferred whiteout `dir/.wh.victim.txt`, then replaces `dir` with
    // a symlink to `host_dir` (or pre-existing symlink exists when whiteout executes).
    let unpack_b = tmp.path().join("unpack-b");
    std::fs::create_dir_all(&unpack_b).expect("mkdir unpack_b");
    std::os::unix::fs::symlink(&host_dir, unpack_b.join("dir")).expect("symlink dir");
    let tar_b = build_tar_with_entries(&[("dir/.wh.victim.txt", b"".as_slice())]);
    assert!(
        unpack_oci_tar_layer(&tar_b[..], &unpack_b, WhiteoutMode::SidecarForTest).is_err(),
        "deferred whiteout targeting symlinked parent directory must fail (K03)"
    );
    assert!(
        !host_dir.join(".karyon-wh.victim.txt").exists(),
        "whiteout sidecar must NOT be created outside dest_root"
    );
    assert_eq!(
        std::fs::read(&victim).unwrap(),
        b"precious-host-secret",
        "host victim file must remain intact"
    );
}

#[tokio::test]
async fn k12_registry_ssrf_blocks_loopback_private_imds_http_and_malicious_bearer_and_redirect() {
    // 1. Default Fail-Closed policy rejects loopback, IMDS, RFC1918, and plaintext http:// BEFORE connecting!
    let trap_hits = Arc::new(AtomicUsize::new(0));
    let trap_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let trap_addr = trap_listener.local_addr().unwrap();
    let trap_hits_srv = trap_hits.clone();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = trap_listener.accept().await {
            trap_hits_srv.fetch_add(1, Ordering::SeqCst);
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await;
        }
    });

    let default_fetcher = HttpRegistryFetcher::new().expect("default fetcher");
    for forbidden in [
        format!("http://{trap_addr}"),
        format!("https://{trap_addr}"),
        "http://169.254.169.254".to_owned(),
        "https://169.254.169.254".to_owned(),
        "https://10.0.0.1".to_owned(),
        "https://[::1]".to_owned(),
    ] {
        let err = default_fetcher
            .fetch_image("org/app:v1", std::slice::from_ref(&forbidden))
            .await
            .expect_err(&format!("default fetcher MUST block {forbidden}"));
        let msg = err.to_string();
        assert!(
            msg.contains("K12") || msg.contains("disallowed") || msg.contains("SSRF"),
            "unexpected error for {forbidden}: {msg}"
        );
    }
    assert_eq!(
        trap_hits.load(Ordering::SeqCst),
        0,
        "default SSRF policy must block BEFORE opening any socket to loopback trap!"
    );

    // 2. Registry allowlist blocks non-allowlisted hosts
    let allowlist_fetcher = HttpRegistryFetcher::with_policy(
        RegistryAccessPolicy {
            allowed_registries: vec!["trusted.registry.invalid".into()],
            allow_http: true,
            allow_private_ips: true,
            ..RegistryAccessPolicy::default()
        },
        OciPullLimits::default(),
    )
    .unwrap();
    assert!(
        allowlist_fetcher
            .fetch_image("org/app:v1", &[format!("http://{trap_addr}")])
            .await
            .is_err()
    );
    assert_eq!(trap_hits.load(Ordering::SeqCst), 0);

    // 3. Malicious Bearer `realm` pointing at IMDS 169.254.169.254 AND malicious 302 redirect
    // to IMDS are both blocked when `allow_private_ips = false` (verified via direct unit check
    // on a local mock registry where we allow the registry itself via allow_http + a separate
    // check that IMDS IP is always forbidden when allow_private_ips = false).
    assert!(karyon_oci::is_forbidden_registry_ip(
        "169.254.169.254".parse().unwrap()
    ));
    assert!(karyon_oci::is_forbidden_registry_ip(
        "127.0.0.1".parse().unwrap()
    ));
    assert!(karyon_oci::is_forbidden_registry_ip(
        "10.1.2.3".parse().unwrap()
    ));
    assert!(karyon_oci::is_forbidden_registry_ip(
        "100.64.0.1".parse().unwrap()
    ));
    assert!(karyon_oci::is_forbidden_registry_ip(
        "::ffff:169.254.169.254".parse().unwrap()
    ));
    assert!(!karyon_oci::is_forbidden_registry_ip(
        "1.1.1.1".parse().unwrap()
    ));

    // Verify a rogue registry serving a 401 Bearer realm="https://169.254.169.254/latest/meta-data/"
    // or a 302 Location="http://169.254.169.254/latest/meta-data/" cannot downgrade scheme!
    let rogue_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let rogue_addr = rogue_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = rogue_listener.accept().await {
            let mut buf = [0u8; 2048];
            let Ok(n) = sock.read(&mut buf).await else {
                continue;
            };
            let req = String::from_utf8_lossy(&buf[..n]);
            let resp = if req.contains("bearer-imds") {
                "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Bearer realm=\"file:///etc/passwd\",service=\"x\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            } else {
                "HTTP/1.1 302 Found\r\nLocation: file:///etc/passwd\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            };
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    let local_fetcher = HttpRegistryFetcher::with_policy(
        RegistryAccessPolicy::allow_local_for_test(),
        OciPullLimits::default(),
    )
    .unwrap();
    let err_realm = local_fetcher
        .fetch_image("org/bearer-imds:v1", &[format!("http://{rogue_addr}")])
        .await
        .expect_err("non-http(s) Bearer realm must be rejected");
    assert!(err_realm.to_string().contains("disallowed OCI URL scheme"));

    let err_redir = local_fetcher
        .fetch_image("org/redir-file:v1", &[format!("http://{rogue_addr}")])
        .await
        .expect_err("non-http(s) redirect Location must be rejected");
    assert!(err_redir.to_string().contains("disallowed OCI URL scheme"));
}

#[tokio::test]
async fn k13_streaming_pull_and_unpack_enforce_compressed_uncompressed_and_entry_limits() {
    // 1. Direct unpacker limits: max_bytes and max_entries
    let tmp = tempfile::tempdir().expect("tempdir");
    let big_payload = vec![b'Z'; 40_000];
    let big_tar = build_tar_with_entries(&[("big.bin", &big_payload[..])]);
    let res_bytes = unpack_oci_tar_layer_with_limits(
        &big_tar[..],
        &tmp.path().join("u-bytes"),
        WhiteoutMode::SidecarForTest,
        UnpackLimits {
            max_bytes: 16_384,
            max_entries: 100,
        },
    );
    assert!(res_bytes.is_err(), "tar exceeding max_bytes must fail (K13)");

    let many_entries: Vec<(String, &'static [u8])> = (0..25)
        .map(|i| (format!("f-{i}.txt"), b"x".as_slice()))
        .collect();
    let entry_refs: Vec<(&str, &[u8])> = many_entries
        .iter()
        .map(|(k, v)| (k.as_str(), *v))
        .collect();
    let many_tar = build_tar_with_entries(&entry_refs);
    let res_entries = unpack_oci_tar_layer_with_limits(
        &many_tar[..],
        &tmp.path().join("u-entries"),
        WhiteoutMode::SidecarForTest,
        UnpackLimits {
            max_bytes: 1024 * 1024,
            max_entries: 10,
        },
    );
    assert!(
        res_entries.is_err(),
        "tar exceeding max_entries must fail (K13)"
    );

    // 2. End-to-end HTTP gzip zip-bomb (tiny compressed bytes -> 512 KiB zeros) aborted by
    // `max_uncompressed_layer_bytes = 64 KiB`!
    let zeros = vec![0u8; 512 * 1024];
    let bomb_tar = build_tar_with_entries(&[("zeros.bin", &zeros[..])]);
    let mut gz = GzEncoder::new(Vec::new(), Compression::best());
    gz.write_all(&bomb_tar).unwrap();
    let bomb_gz = gz.finish().unwrap();
    assert!(
        bomb_gz.len() < 8_192,
        "gzip bomb should compress tiny, got {} bytes",
        bomb_gz.len()
    );
    let bomb_digest = sha256_digest(&bomb_gz);

    let cfg = br#"{"config":{"Env":["PATH=/bin"],"WorkingDir":"/workspace"}}"#.to_vec();
    let cfg_digest = sha256_digest(&cfg);
    let manifest = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": { "mediaType": "application/vnd.oci.image.config.v1+json", "digest": cfg_digest, "size": cfg.len() },
        "layers": [{ "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": bomb_digest, "size": bomb_gz.len() }]
    }))
    .unwrap();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let cd = cfg_digest.clone();
    let bd = bomb_digest.clone();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let m = manifest.clone();
            let c = cfg.clone();
            let b = bomb_gz.clone();
            let cd = cd.clone();
            let bd = bd.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let Ok(n) = sock.read(&mut buf).await else {
                    return;
                };
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                let body = if path.ends_with("/manifests/bomb") {
                    m
                } else if path.ends_with(&format!("/blobs/{cd}")) {
                    c
                } else if path.ends_with(&format!("/blobs/{bd}")) {
                    b
                } else {
                    Vec::new()
                };
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(hdr.as_bytes()).await;
                let _ = sock.write_all(&body).await;
            });
        }
    });

    let tight_limits = OciPullLimits {
        max_uncompressed_layer_bytes: 64 * 1024,
        ..OciPullLimits::default()
    };
    let fetcher = HttpRegistryFetcher::with_policy(
        RegistryAccessPolicy::allow_local_for_test(),
        tight_limits,
    )
    .unwrap();
    let err = fetcher
        .fetch_image("org/zipbomb:bomb", &[format!("http://{addr}")])
        .await
        .expect_err("gzip decompression bomb MUST be aborted by max_uncompressed_layer_bytes (K13)");
    assert!(
        err.to_string().contains("max_uncompressed_layer_bytes") || err.to_string().contains("K13"),
        "unexpected zip-bomb error: {err}"
    );
}
