use karyon_oci::{
    CasImageStore, CountingFakeRegistry, ImageStore, WhiteoutMode, build_tar_with_entries,
    build_tar_with_entry, unpack_oci_tar_layer,
};
use std::collections::BTreeMap;
use std::sync::Arc;

#[tokio::test]
async fn unpacker_blocks_traversal_converts_whiteouts_and_lru_never_evicts_pinned_layers() {
    let tmp = tempfile::tempdir().unwrap();
    let bad_tar = build_tar_with_entry("../../etc/passwd", b"x");
    assert!(
        unpack_oci_tar_layer(&bad_tar[..], tmp.path(), WhiteoutMode::SidecarForTest).is_err()
    );

    // Out-of-order whiteout + opaque directory + normal file creation in same layer
    let wh_dir = tmp.path().join("wh-test");
    std::fs::create_dir_all(&wh_dir).unwrap();
    let wh_tar = build_tar_with_entries(&[
        ("dir/.wh..wh..opq", b"".as_slice()),
        ("dir/new.txt", b"hello".as_slice()),
        ("old/.wh.gone.txt", b"".as_slice()),
        // Same-layer whiteout followed by file creation MUST NOT erase the created file
        ("recreate/.wh.keep.txt", b"".as_slice()),
        ("recreate/keep.txt", b"kept".as_slice()),
    ]);
    let stats =
        unpack_oci_tar_layer(&wh_tar[..], &wh_dir, WhiteoutMode::SidecarForTest).unwrap();
    assert_eq!(stats.whiteouts_converted, 1);
    assert_eq!(stats.opaque_dirs_marked, 1);
    assert!(wh_dir.join("dir/new.txt").exists());
    assert!(wh_dir.join("dir/.karyon-opaque").exists());
    assert!(wh_dir.join("old/.karyon-wh.gone.txt").exists());
    assert_eq!(
        std::fs::read(wh_dir.join("recreate/keep.txt")).unwrap(),
        b"kept"
    );
    assert!(!wh_dir.join("recreate/.karyon-wh.keep.txt").exists());

    // Single-flight pull & pin-protected LRU eviction
    let fetcher = Arc::new(CountingFakeRegistry::new_two_images(
        ("img:a", 6_000),
        ("img:b", 6_000),
    ));
    let store = Arc::new(
        CasImageStore::new_with_mode(
            tmp.path().join("cas"),
            /* max_bytes */ 8_000,
            vec![],
            fetcher.clone(),
            WhiteoutMode::SidecarForTest,
        )
        .unwrap(),
    );

    // Concurrent pull of img:a must single-flight to 1 fetch
    let (r1, r2) = tokio::join!(store.prepare_image("img:a"), store.prepare_image("img:a"));
    let img_a = r1.unwrap();
    let img_a_dup = r2.unwrap();
    assert_eq!(img_a.manifest_digest, img_a_dup.manifest_digest);
    assert_eq!(fetcher.fetch_count("img:a"), 1);

    let pin = store.acquire_layer_pin(&img_a.layer_digests);
    let _img_b = store.prepare_image("img:b").await.unwrap();
    // Even though max_bytes (8000) is exceeded, img:a's pinned layers MUST survive eviction!
    for dir in &img_a.lower_dirs_top_first {
        assert!(dir.exists(), "pinned layer {} was evicted!", dir.display());
    }

    // After releasing the pin, triggering eviction removes unpinned LRU layers
    drop(pin);
    store.release_layer_pin(&img_a.layer_digests);
    store.evict_if_needed().await.unwrap();
    assert!(
        img_a.lower_dirs_top_first.iter().any(|d| !d.exists()),
        "unpinned img:a layer should be eligible for LRU eviction"
    );
}

#[tokio::test]
async fn imports_docker_archive_with_verified_digests_and_env() {
    let tmp = tempfile::tempdir().unwrap();
    let archive_path = tmp.path().join("sample-image.tar");
    let mut env = BTreeMap::new();
    env.insert("PATH".into(), "/usr/local/bin:/usr/bin:/bin".into());
    env.insert("APP_MODE".into(), "test".into());

    let expected_digest = karyon_oci::write_sample_docker_archive(
        &archive_path,
        &[
            vec![("etc/os-release", b"NAME=KaryonTest\n".as_slice())],
            vec![
                ("workspace/seed.txt", b"seed-v0".as_slice()),
                ("etc/.wh.unused", b"".as_slice()),
            ],
        ],
        &env,
        Some("/workspace"),
    )
    .unwrap();

    let fetcher = Arc::new(CountingFakeRegistry::empty());
    let store = CasImageStore::new_with_mode(
        tmp.path().join("cas"),
        64 * 1024 * 1024,
        vec![],
        fetcher,
        WhiteoutMode::SidecarForTest,
    )
    .unwrap();

    let prepared = store.import_docker_archive(&archive_path).await.unwrap();
    assert_eq!(prepared.manifest_digest, expected_digest);
    assert_eq!(prepared.layer_digests.len(), 2);
    assert_eq!(prepared.lower_dirs_top_first.len(), 2);
    assert_eq!(
        prepared.image_env.get("APP_MODE").map(String::as_str),
        Some("test")
    );
    assert_eq!(
        prepared.working_dir.as_deref(),
        Some(std::path::Path::new("/workspace"))
    );
    // Top-first ordering: layer[1] (index 0 in lower_dirs_top_first) has workspace/seed.txt
    assert!(prepared.lower_dirs_top_first[0].join("workspace/seed.txt").exists());
    assert!(prepared.lower_dirs_top_first[1].join("etc/os-release").exists());
}

#[cfg(target_os = "linux")]
#[test]
fn linux_native_overlay_whiteout_and_opaque_xattr_when_root() {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;

    // SAFETY: geteuid has no safety invariants.
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("skipping OverlayNative root whiteout check (non-root)");
        return;
    }

    let tmp = tempfile::tempdir_in("/tmp").unwrap();
    let tar_bytes = build_tar_with_entries(&[
        ("opaque_dir/.wh..wh..opq", b"".as_slice()),
        ("opaque_dir/fresh.txt", b"ok".as_slice()),
        ("sub/.wh.deleted.txt", b"".as_slice()),
    ]);
    let stats = unpack_oci_tar_layer(&tar_bytes[..], tmp.path(), WhiteoutMode::OverlayNative).unwrap();
    assert_eq!(stats.whiteouts_converted, 1);
    assert_eq!(stats.opaque_dirs_marked, 1);

    // Verify (0, 0) character device whiteout
    let wh_path = tmp.path().join("sub/deleted.txt");
    let meta = std::fs::symlink_metadata(&wh_path).unwrap();
    assert_eq!(meta.mode() & libc::S_IFMT, libc::S_IFCHR);
    assert_eq!(meta.rdev(), libc::makedev(0, 0));

    // Verify trusted.overlay.opaque="y" xattr
    let opq_path = CString::new(tmp.path().join("opaque_dir").as_os_str().as_bytes()).unwrap();
    let attr = CString::new("trusted.overlay.opaque").unwrap();
    let mut val = [0u8; 8];
    // SAFETY: valid pointers and length.
    let n = unsafe {
        libc::lgetxattr(
            opq_path.as_ptr(),
            attr.as_ptr(),
            val.as_mut_ptr().cast(),
            val.len(),
        )
    };
    assert_eq!(n, 1);
    assert_eq!(&val[..1], b"y");
}

#[cfg(unix)]
#[test]
fn implicit_directories_preserve_guest_modes_under_private_umask() {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    use std::os::unix::process::CommandExt;

    const CHILD: &str = "KARYON_OCI_TEST_PRIVATE_UMASK_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let mut child = std::process::Command::new(std::env::current_exe().unwrap());
        child
            .args([
                "--exact",
                "implicit_directories_preserve_guest_modes_under_private_umask",
                "--nocapture",
            ])
            .env(CHILD, "1");
        // SAFETY: umask is async-signal-safe and only changes the forked child's mask.
        unsafe {
            child.pre_exec(|| {
                libc::umask(0o077);
                Ok(())
            });
        }
        assert!(child.status().unwrap().success());
        return;
    }

    let root = tempfile::tempdir().unwrap();
    std::fs::DirBuilder::new()
        .mode(0o777)
        .create(root.path().join("existing"))
        .unwrap();
    let mut builder = tar::Builder::new(Vec::new());
    for (path, kind, mode) in [
        ("lib/nested/guest.so", tar::EntryType::Regular, 0o755),
        ("existing/file", tar::EntryType::Regular, 0o644),
        ("private", tar::EntryType::Directory, 0o710),
        ("private/file", tar::EntryType::Regular, 0o640),
        ("late/file", tar::EntryType::Regular, 0o644),
        ("late", tar::EntryType::Directory, 0o750),
    ] {
        let mut header = tar::Header::new_ustar();
        header.set_entry_type(kind);
        header.set_size(0);
        header.set_mode(mode);
        builder
            .append_data(&mut header, path, std::io::empty())
            .unwrap();
    }
    let layer = builder.into_inner().unwrap();
    unpack_oci_tar_layer(&layer[..], root.path(), WhiteoutMode::SidecarForTest).unwrap();
    for (path, expected) in [
        ("lib", 0o755),
        ("lib/nested", 0o755),
        ("existing", 0o700),
        ("private", 0o710),
        ("late", 0o750),
    ] {
        let mode = std::fs::metadata(root.path().join(path)).unwrap().mode();
        assert_eq!(mode & 0o7777, expected, "{path}");
    }
}

#[cfg(unix)]
#[test]
fn unpacker_strips_setuid_and_setgid_bits() {
    use std::os::unix::fs::MetadataExt;
    let tmp = tempfile::tempdir().unwrap();
    let mut tar_bytes = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut tar_bytes);
        let payload = b"#!/bin/sh\necho hi\n";
        let mut hdr = tar::Header::new_ustar();
        hdr.set_size(payload.len() as u64);
        hdr.set_mode(0o6755); // SUID + SGID + rwxr-xr-x
        hdr.set_cksum();
        builder
            .append_data(&mut hdr, "bin/suid_tool", &payload[..])
            .unwrap();
        builder.finish().unwrap();
    }
    unpack_oci_tar_layer(&tar_bytes[..], tmp.path(), WhiteoutMode::SidecarForTest).unwrap();
    let mode = std::fs::metadata(tmp.path().join("bin/suid_tool"))
        .unwrap()
        .mode();
    assert_eq!(
        mode & 0o6000,
        0,
        "SUID/SGID bits must be stripped during OCI unpack, got mode {mode:#o}"
    );
}

#[tokio::test]
async fn eviction_pause_and_pin_by_paths_protect_layers_across_store_restart() {
    let tmp = tempfile::tempdir().unwrap();
    let cas_root = tmp.path().join("cas");
    let fetcher = Arc::new(CountingFakeRegistry::new_two_images(
        ("img:a", 6_000),
        ("img:b", 6_000),
    ));

    // Initial run: pull img:a and remember its lower_dirs
    let store1 = CasImageStore::new_with_mode(
        cas_root.clone(),
        8_000,
        vec![],
        fetcher.clone(),
        WhiteoutMode::SidecarForTest,
    )
    .unwrap();
    let img_a = store1.prepare_image("img:a").await.unwrap();
    drop(store1);

    // Simulated Node restart: reopen CasImageStore, pause eviction, re-pin surviving Capsule's
    // lower_dirs by path, unpause eviction, then pull img:b -> img:a MUST NOT be evicted!
    let store2 = CasImageStore::new_with_mode(
        cas_root,
        8_000,
        vec![],
        fetcher,
        WhiteoutMode::SidecarForTest,
    )
    .unwrap();
    store2.set_eviction_paused(true);
    let repinned = store2.pin_layers_by_paths(&img_a.lower_dirs_top_first);
    assert_eq!(repinned.len(), img_a.layer_digests.len());
    store2.set_eviction_paused(false);

    let _img_b = store2.prepare_image("img:b").await.unwrap();
    for dir in &img_a.lower_dirs_top_first {
        assert!(
            dir.exists(),
            "re-pinned layer {} must survive post-restart LRU eviction!",
            dir.display()
        );
    }
}

#[tokio::test]
async fn http_registry_fetcher_handles_bearer_auth_and_multiarch_image_index() {
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use karyon_oci::{HttpRegistryFetcher, RegistryFetcher, parse_bearer_challenge, sha256_digest};
    use std::io::Write;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // Unit-check Bearer challenge parser
    let (realm, svc, scope) = parse_bearer_challenge(
        r#"Bearer realm="https://auth.docker.io/token",service="registry.docker.io",scope="repository:library/alpine:pull""#,
    )
    .unwrap();
    assert_eq!(realm, "https://auth.docker.io/token");
    assert_eq!(svc.as_deref(), Some("registry.docker.io"));
    assert_eq!(scope.as_deref(), Some("repository:library/alpine:pull"));

    // Prepare real config + gzipped tar layer + platform manifest + multi-arch index
    let cfg_bytes = serde_json::to_vec(&serde_json::json!({
        "config": {
            "Env": ["FOO=bar"],
            "WorkingDir": "/workspace"
        }
    }))
    .unwrap();
    let cfg_digest = sha256_digest(&cfg_bytes);

    let layer_tar = build_tar_with_entries(&[("workspace/hello.txt", b"from-index".as_slice())]);
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(&layer_tar).unwrap();
    let layer_gz = gz.finish().unwrap();
    let layer_gz_digest = sha256_digest(&layer_gz);

    let arch = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    };
    let plat_manifest = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": cfg_digest,
            "size": cfg_bytes.len()
        },
        "layers": [{
            "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
            "digest": layer_gz_digest,
            "size": layer_gz.len()
        }]
    }))
    .unwrap();
    let plat_digest = sha256_digest(&plat_manifest);

    let index_bytes = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": [
            {
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
                "size": 10,
                "platform": { "os": "windows", "architecture": "amd64" }
            },
            {
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": plat_digest,
                "size": plat_manifest.len(),
                "platform": { "os": "linux", "architecture": arch }
            }
        ]
    }))
    .unwrap();

    // Spin up a tiny local mock OCI registry enforcing Bearer auth + serving the multi-arch index
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let plat_digest_srv = plat_digest.clone();
    let cfg_digest_srv = cfg_digest.clone();
    let layer_digest_srv = layer_gz_digest.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let index_b = index_bytes.clone();
            let plat_b = plat_manifest.clone();
            let cfg_b = cfg_bytes.clone();
            let layer_b = layer_gz.clone();
            let pd = plat_digest_srv.clone();
            let cd = cfg_digest_srv.clone();
            let ld = layer_digest_srv.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let Ok(n) = sock.read(&mut buf).await else {
                    return;
                };
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                let path = first_line.split_whitespace().nth(1).unwrap_or("/");
                let has_bearer = req.to_ascii_lowercase().contains("authorization: bearer mock-tok-123");

                let (status, extra_hdr, body): (&str, String, Vec<u8>) = if path.starts_with("/token") {
                    (
                        "200 OK",
                        "Content-Type: application/json\r\n".into(),
                        br#"{"token":"mock-tok-123"}"#.to_vec(),
                    )
                } else if !has_bearer {
                    (
                        "401 Unauthorized",
                        format!(
                            "WWW-Authenticate: Bearer realm=\"http://{addr}/token\",service=\"mock-reg\",scope=\"repository:org/app:pull\"\r\n"
                        ),
                        Vec::new(),
                    )
                } else if path == "/v2/org/app/manifests/v1" {
                    (
                        "200 OK",
                        "Content-Type: application/vnd.oci.image.index.v1+json\r\n".into(),
                        index_b,
                    )
                } else if path == format!("/v2/org/app/manifests/{pd}") {
                    (
                        "200 OK",
                        "Content-Type: application/vnd.oci.image.manifest.v1+json\r\n".into(),
                        plat_b,
                    )
                } else if path == format!("/v2/org/app/blobs/{cd}") {
                    ("200 OK", String::new(), cfg_b)
                } else if path == format!("/v2/org/app/blobs/{ld}") {
                    ("200 OK", String::new(), layer_b)
                } else {
                    ("404 Not Found", String::new(), Vec::new())
                };

                let hdr = format!(
                    "HTTP/1.1 {status}\r\n{extra_hdr}Content-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(hdr.as_bytes()).await;
                let _ = sock.write_all(&body).await;
            });
        }
    });

    let fetcher = HttpRegistryFetcher::with_policy(
        karyon_oci::RegistryAccessPolicy::allow_local_for_test(),
        karyon_oci::OciPullLimits::default(),
    )
    .unwrap();
    let img = fetcher
        .fetch_image("org/app:v1", &[format!("http://{addr}")])
        .await
        .unwrap();
    assert_eq!(img.manifest_digest, plat_digest);
    assert_eq!(img.image_env.get("FOO").map(String::as_str), Some("bar"));
    assert_eq!(img.layers_bottom_first.len(), 1);
    assert_eq!(img.layers_bottom_first[0].tar_bytes, layer_tar);
}
