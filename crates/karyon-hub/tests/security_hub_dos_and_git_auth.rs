#![cfg(unix)]

use karyon_hub::{
    CapsuleHubServer, GitObjectFormat, GitRemoteConfig, GitSmartHttpGuard, GrantManager,
    HubServerLimits, InMemoryLayerMounter, send_uds_http_request,
};
use karyon_schema::{
    CapabilityGrant, CapsuleId, Epoch, GitGrantScope, GrantScope, Namespace,
};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

#[tokio::test]
async fn k17_hub_uds_enforces_concurrency_line_body_timeout_and_pre_body_admission() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let limits = HubServerLimits {
        max_conns_per_capsule: 2,
        max_conns_total: 4,
        max_line_bytes: 256,
        max_headers: 8,
        max_body_bytes: 1024,
        header_read_timeout: Duration::from_millis(250),
        body_read_timeout: Duration::from_millis(250),
    };
    let hub = CapsuleHubServer::with_components(
        tmp.path().join("hub"),
        Arc::new(GrantManager::new()),
        Arc::new(InMemoryLayerMounter::default()),
        None,
    )
    .expect("hub")
    .with_limits(limits);

    let cid = CapsuleId::new("cap_k17");
    let sock = hub
        .stage_capsule_hub(cid.clone(), Namespace::new("team-k17"), Epoch(1), true)
        .await
        .expect("stage hub");

    // 1. Oversized first line without newline (>256 bytes) -> 413 Payload Too Large!
    {
        let mut s = UnixStream::connect(&sock).await.unwrap();
        let huge_line = format!("GET /{} HTTP/1.1\r\n\r\n", "A".repeat(400));
        s.write_all(huge_line.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).await.unwrap();
        let text = String::from_utf8_lossy(&resp);
        assert!(
            text.starts_with("HTTP/1.1 413"),
            "oversized line must return 413, got: {text}"
        );
    }

    // 2. Oversized Content-Length (>1024) -> immediately 413 without reading body!
    {
        let mut s = UnixStream::connect(&sock).await.unwrap();
        s.write_all(
            b"POST /v1/mcp HTTP/1.1\r\nHost: localhost\r\nContent-Length: 999999\r\n\r\n",
        )
        .await
        .unwrap();
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).await.unwrap();
        let text = String::from_utf8_lossy(&resp);
        assert!(
            text.starts_with("HTTP/1.1 413"),
            "oversized Content-Length must return 413 immediately, got: {text}"
        );
    }

    // 3. Slowloris header timeout (250ms) -> 408 Request Timeout!
    {
        let mut s = UnixStream::connect(&sock).await.unwrap();
        s.write_all(b"GET /v1/capabilities HTTP/1.1\r\n").await.unwrap();
        // Do not finish headers; server must time out promptly
        let mut resp = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), s.read_to_end(&mut resp))
            .await
            .expect("slowloris must time out cleanly")
            .unwrap();
        let text = String::from_utf8_lossy(&resp);
        assert!(
            text.starts_with("HTTP/1.1 408"),
            "slowloris must return 408, got: {text}"
        );
    }

    // 4. Per-Capsule concurrency limit (max_conns_per_capsule = 2): hold 2 connections open,
    // 3rd connection immediately receives 503 Service Unavailable!
    {
        let _hold1 = UnixStream::connect(&sock).await.unwrap();
        let _hold2 = UnixStream::connect(&sock).await.unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;
        let mut third = UnixStream::connect(&sock).await.unwrap();
        let mut resp = Vec::new();
        let res = tokio::time::timeout(Duration::from_secs(2), third.read_to_end(&mut resp))
            .await
            .expect("3rd conn rejected immediately");
        if let Err(e) = res {
            assert!(
                e.kind() == std::io::ErrorKind::ConnectionReset && !resp.is_empty(),
                "unexpected read error on 3rd conn: {e}"
            );
        }
        let text = String::from_utf8_lossy(&resp);
        assert!(
            text.starts_with("HTTP/1.1 503"),
            "exceeding per-capsule concurrency limit must return 503, got: {text}"
        );
    }
    // Wait briefly for held connections to drop & release permits
    tokio::time::sleep(Duration::from_millis(50)).await;

    // 5. Admission closed -> rejects BEFORE waiting for body bytes!
    hub.set_admission_open(&cid, false).await.unwrap();
    {
        let mut s = UnixStream::connect(&sock).await.unwrap();
        // Advertise 512-byte body but send ZERO body bytes; server MUST reject 503 immediately!
        s.write_all(b"POST /v1/mcp HTTP/1.1\r\nHost: localhost\r\nContent-Length: 512\r\n\r\n")
            .await
            .unwrap();
        let mut resp = Vec::new();
        tokio::time::timeout(Duration::from_millis(120), s.read_to_end(&mut resp))
            .await
            .expect("closed admission must reject BEFORE body read timeout (K17)")
            .unwrap();
        let text = String::from_utf8_lossy(&resp);
        assert!(
            text.starts_with("HTTP/1.1 503"),
            "closed admission must return 503 before body read, got: {text}"
        );
    }

    hub.release_capsule_hub(&cid).await;
}

#[cfg(target_os = "linux")]
mod atomic_layers {
    use super::{Arc, CapsuleHubServer, CapsuleId, Duration, Epoch, GrantManager, Namespace};
    use karyon_hub::{
        CapabilityLayerMounter, LinuxToolsLayerMounter, send_uds_http_request,
        validate_capability_layer_id,
    };
    use karyon_schema::CapabilityPolicy;
    use serde_json::{Value, json};
    use std::ffi::CString;
    use std::fs;
    use std::io::{self, BufRead, BufReader, Read, Write};
    use std::os::fd::{AsFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::os::unix::net::UnixStream;
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Stdio};
    use std::time::Instant;

    #[test]
    fn invalid_layer_paths_fail_before_mount() {
        for bad in [
            "",
            ".hidden",
            "../etc",
            "a..b",
            "a/b",
            "a\\b",
            "nul\0",
            "中文",
            &"x".repeat(129),
        ] {
            assert!(validate_capability_layer_id(bad).is_err(), "{bad:?}");
        }
        for good in ["X-1.0_a", "_test", &"a".repeat(128)] {
            assert!(validate_capability_layer_id(good).is_ok());
        }
        let tmp = tempfile::tempdir().unwrap();
        let layers = tmp.path().join("layers");
        let stage = tmp.path().join("stage");
        let cid = CapsuleId::new("test");
        fs::create_dir(&layers).unwrap();
        fs::create_dir(&stage).unwrap();
        let mounter = LinuxToolsLayerMounter::new(layers.clone());
        assert!(
            mounter
                .mount_readonly_layer(&cid, "valid")
                .unwrap_err()
                .contains("no active")
        );
        mounter.register_capsule_tools_stage(&cid, stage.clone());
        symlink(tmp.path(), layers.join("outside")).unwrap();
        assert!(mounter.mount_readonly_layer(&cid, "outside").is_err());
        assert!(!stage.join("outside").exists());
        fs::create_dir(layers.join("valid")).unwrap();
        symlink(tmp.path(), stage.join("valid")).unwrap();
        assert!(mounter.mount_readonly_layer(&cid, "valid").is_err());
        assert!(stage.join("valid").is_symlink());
        mounter.unregister_capsule_tools_stage(&cid);
        assert!(
            mounter
                .mount_readonly_layer(&cid, "valid")
                .unwrap_err()
                .contains("no active")
        );
    }

    fn mount(src: Option<&Path>, dst: &Path, flags: libc::c_ulong) {
        let src = src.map(|p| CString::new(p.as_os_str().as_bytes()).unwrap());
        let dst = CString::new(dst.as_os_str().as_bytes()).unwrap();
        // SAFETY: both paths live through the syscall. These bind/propagation operations
        // require neither filesystem type nor data.
        let rc = unsafe {
            libc::mount(
                src.as_ref().map_or(std::ptr::null(), |s| s.as_ptr()),
                dst.as_ptr(),
                std::ptr::null(),
                flags,
                std::ptr::null(),
            )
        };
        assert_eq!(rc, 0, "mount {dst:?}: {}", io::Error::last_os_error());
    }

    fn new_mount_namespace(propagation: libc::c_ulong) {
        // SAFETY: unshare affects only the calling test thread. No mount is changed before
        // making the new namespace private (host) or slave (guest).
        assert_eq!(
            unsafe { libc::unshare(libc::CLONE_NEWNS) },
            0,
            "{}",
            io::Error::last_os_error()
        );
        mount(None, Path::new("/"), libc::MS_REC | propagation);
    }

    struct Stage {
        path: PathBuf,
        cid: CapsuleId,
        mounter: Arc<LinuxToolsLayerMounter>,
    }

    impl Drop for Stage {
        fn drop(&mut self) {
            let _ = self.mounter.unmount_capsule_layers(&self.cid);
            let _ = rustix::mount::unmount(&self.path, rustix::mount::UnmountFlags::DETACH);
        }
    }

    struct Guest(Child);

    impl Drop for Guest {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    // Child half of the same test executable. The socket on stdin synchronizes each check
    // without starting a fresh process or entering a different namespace per measurement.
    fn probe_guest(root: &Path) {
        new_mount_namespace(libc::MS_SLAVE);
        let guest = root.join("guest");
        mount(
            Some(&root.join("stage")),
            &guest,
            libc::MS_BIND | libc::MS_REC,
        );
        mount(None, &guest, libc::MS_SLAVE | libc::MS_REC);
        mount(
            None,
            &guest,
            libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV,
        );
        let mut socket = UnixStream::from(io::stdin().as_fd().try_clone_to_owned().unwrap());
        let reader = BufReader::new(socket.try_clone().unwrap());
        assert!(!guest.join("demo-tool/tool.txt").exists());
        socket.write_all(b"R").unwrap();
        for command in reader.lines() {
            let cap = command.unwrap();
            match cap.as_str() {
                "done" => break,
                "empty" => assert!(fs::read_dir(&guest).unwrap().next().is_none()),
                "demo-tool" => {
                    let layer = guest.join(&cap);
                    let file = layer.join("tool.txt");
                    assert_eq!(fs::read(&file).unwrap(), b"demo\n");
                    assert_eq!(
                        fs::metadata(&layer).unwrap().permissions().mode() & 0o777,
                        0o777
                    );
                    for path in [file, layer.join("new-file")] {
                        assert_eq!(
                            fs::write(path, b"changed").unwrap_err().raw_os_error(),
                            Some(libc::EROFS)
                        );
                    }
                }
                _ => assert!(
                    fs::metadata(guest.join(cap).join("tool.txt"))
                        .unwrap()
                        .is_file()
                ),
            }
            socket.write_all(b"R").unwrap();
        }
    }

    fn wait_for_guest(channel: &mut UnixStream) {
        let mut reply = [0];
        channel
            .read_exact(&mut reply)
            .expect("guest namespace probe");
        assert_eq!(&reply, b"R");
    }

    async fn post(sock: &Path, route: &str, body: Value) -> (u16, Value) {
        let (status, _, response) = send_uds_http_request(
            sock,
            "POST",
            route,
            &[],
            &serde_json::to_vec(&body).unwrap(),
        )
        .await
        .unwrap();
        (status, serde_json::from_slice(&response).unwrap())
    }

    #[tokio::test]
    async fn hot_mount_propagates_readonly_and_cached_mounts_meet_p95() {
        const GUEST_ROOT: &str = "KARYON_TEST_HOT_MOUNT_GUEST_ROOT";
        if let Some(root) = std::env::var_os(GUEST_ROOT) {
            probe_guest(Path::new(&root));
            return;
        }
        assert!(
            rustix::process::geteuid().is_root(),
            "run the mount test as root on native ext4/XFS"
        );
        new_mount_namespace(libc::MS_PRIVATE);
        let tmp = tempfile::tempdir_in("/var/tmp").unwrap();
        let fs_type = rustix::fs::statfs(tmp.path()).unwrap().f_type;
        assert!(
            matches!(fs_type, 0xef53 | 0x58465342),
            "test requires ext4/XFS under /var/tmp"
        );
        let layers = tmp.path().join("layers");
        let stage_path = tmp.path().join("stage");
        let demo = layers.join("demo-tool");
        fs::create_dir_all(&demo).unwrap();
        fs::write(demo.join("tool.txt"), b"demo\n").unwrap();
        fs::set_permissions(&demo, fs::Permissions::from_mode(0o777)).unwrap();
        fs::set_permissions(demo.join("tool.txt"), fs::Permissions::from_mode(0o666)).unwrap();
        let cached_caps: Vec<_> = (0..200).map(|n| format!("cached-{n}")).collect();
        for cap in &cached_caps {
            let cached = layers.join(cap);
            fs::create_dir(&cached).unwrap();
            fs::write(cached.join("tool.txt"), b"cached").unwrap();
        }
        fs::create_dir(&stage_path).unwrap();
        fs::create_dir(tmp.path().join("guest")).unwrap();
        let mounter = Arc::new(LinuxToolsLayerMounter::new(layers));
        let cid = CapsuleId::new("capsule");
        mount(Some(&stage_path), &stage_path, libc::MS_BIND);
        let stage = Stage {
            path: stage_path,
            cid: cid.clone(),
            mounter: mounter.clone(),
        };
        mount(None, &stage.path, libc::MS_PRIVATE);
        mount(None, &stage.path, libc::MS_SHARED);
        let (mut channel, child_channel) = UnixStream::pair().unwrap();
        channel
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut guest = Guest(
            Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "atomic_layers::hot_mount_propagates_readonly_and_cached_mounts_meet_p95",
                ])
                .env(GUEST_ROOT, tmp.path())
                .stdin(Stdio::from(OwnedFd::from(child_channel)))
                .spawn()
                .unwrap(),
        );
        wait_for_guest(&mut channel);
        let hub = CapsuleHubServer::with_components(
            tmp.path().join("hub"),
            Arc::new(GrantManager::new()),
            mounter.clone(),
            None,
        )
        .unwrap();
        hub.register_capsule_tools_stage(&cid, stage.path.clone());
        let mut on_demand = vec!["demo-tool".into(), "missing".into(), "../etc".into()];
        on_demand.extend_from_slice(&cached_caps);
        let policy = CapabilityPolicy {
            on_demand,
            ..Default::default()
        };
        let sock = hub
            .stage_capsule_hub_with_policy(
                cid.clone(),
                Namespace::new("tenant"),
                Epoch(1),
                true,
                policy,
            )
            .await
            .unwrap();

        let (status, activation) = post(
            &sock,
            "/v1/plugins/activate",
            json!({"capabilityId":"demo-tool"}),
        )
        .await;
        assert_eq!(status, 200, "{activation}");
        assert_eq!(activation["status"], "MOUNTED");
        assert_eq!(activation["mountPath"], "/run/karyon/tools/demo-tool");
        writeln!(channel, "demo-tool").unwrap();
        wait_for_guest(&mut channel);
        // A detached resident keeps the kernel mount after the Hub loses its
        // registration. Reattaching must validate the source and reuse the
        // existing tree, preserving guest EROFS and single-unmount cleanup.
        hub.unregister_capsule_tools_stage(&cid);
        let wrong_layers = tmp.path().join("other-layers");
        fs::create_dir_all(wrong_layers.join("demo-tool")).unwrap();
        let other = LinuxToolsLayerMounter::new(wrong_layers);
        other.register_capsule_tools_stage(&cid, stage.path.clone());
        assert!(other.mount_readonly_layer(&cid, "demo-tool").is_err());
        let writable = tmp.path().join("writable-stage");
        let target = writable.join("demo-tool");
        fs::create_dir_all(&target).unwrap();
        mount(Some(&demo), &target, libc::MS_BIND);
        hub.register_capsule_tools_stage(&cid, writable);
        assert!(mounter.mount_readonly_layer(&cid, "demo-tool").is_err());
        rustix::mount::unmount(&target, rustix::mount::UnmountFlags::DETACH).unwrap();
        hub.register_capsule_tools_stage(&cid, stage.path.clone());
        let rpc = |cap: &str| {
            json!({"jsonrpc":"2.0","id":1,"method":"tools/call",
            "params":{"name":"karyon.capabilities.activate","arguments":{"capabilityId":cap}}})
        };
        let (status, response) = post(&sock, "/v1/mcp", rpc("demo-tool")).await;
        assert_eq!(status, 200, "{response}");
        assert_eq!(response["result"]["mountPath"], activation["mountPath"]);
        writeln!(channel, "demo-tool").unwrap();
        wait_for_guest(&mut channel);
        for (cap, expected) in [("denied", 403), ("missing", 500), ("../etc", 500)] {
            assert_eq!(post(&sock, "/v1/mcp", rpc(cap)).await.0, expected);
            assert_eq!(
                post(&sock, "/v1/plugins/activate", json!({"capabilityId":cap}))
                    .await
                    .0,
                expected
            );
        }

        let mut elapsed = Vec::with_capacity(200);
        for cap in cached_caps {
            let request = json!({ "capabilityId": cap });
            let start = Instant::now();
            let (status, response) = post(&sock, "/v1/plugins/activate", request).await;
            assert_eq!(status, 200, "{response}");
            writeln!(channel, "{cap}").unwrap();
            wait_for_guest(&mut channel);
            elapsed.push(start.elapsed());
        }
        elapsed.sort_unstable();
        let p95 = elapsed[189];
        mounter.unmount_capsule_layers(&cid).unwrap();
        assert!(fs::read_dir(&stage.path).unwrap().next().is_none());
        writeln!(channel, "empty").unwrap();
        wait_for_guest(&mut channel);
        writeln!(channel, "done").unwrap();
        assert!(guest.0.wait().unwrap().success());
        hub.release_capsule_hub(&cid).await;
        assert!(
            p95 < Duration::from_millis(1),
            "mount to guest stat p95 {p95:?}"
        );
    }
}

#[tokio::test]
async fn approval_required_activation_and_listing_follow_revocation() {
    let tmp = tempfile::tempdir().unwrap();
    let cid = CapsuleId::new("with-grant");
    let namespace = Namespace::new("tenant");
    let hub = CapsuleHubServer::new(tmp.path().join("hub")).unwrap();
    let policy = karyon_schema::CapabilityPolicy {
        approval_required: vec!["publish".into()],
        ..Default::default()
    };
    let sock = hub
        .stage_capsule_hub_with_policy(cid.clone(), namespace.clone(), Epoch(1), true, policy)
        .await
        .unwrap();
    hub.issue_grant(CapabilityGrant {
        grant_id: "grant-publish".into(),
        capsule_id: cid.clone(),
        namespace,
        capability_id: "publish".into(),
        scope: GrantScope::Generic {
            resource: "demo".into(),
            actions: vec!["use".into()],
        },
        epoch: Epoch(1),
        created_at_ms: 0,
        expires_at_ms: None,
        revoked: false,
    });
    for (count, status, name) in [(1, 200, "ACTIVE"), (0, 202, "PENDING_APPROVAL")] {
        let (code, _, body) = send_uds_http_request(&sock, "GET", "/v1/capabilities", &[], &[])
            .await
            .unwrap();
        assert_eq!(code, 200);
        let listed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(listed["activeGrants"].as_array().unwrap().len(), count);
        let (code, _, body) = send_uds_http_request(
            &sock,
            "POST",
            "/v1/plugins/activate",
            &[],
            br#"{"capabilityId":"publish"}"#,
        )
        .await
        .unwrap();
        let response: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(code, status);
        assert_eq!(response["status"], name);
        if count == 1 {
            assert!(hub.grants().revoke_grant("grant-publish"));
        }
    }
    hub.release_capsule_hub(&cid).await;
}

#[tokio::test]
async fn o2_git_info_refs_requires_active_git_grant_for_matching_repo() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let bare = tmp.path().join("remote.git");
    let status = Command::new("git")
        .args(["init", "--bare"])
        .arg(&bare)
        .status()
        .expect("git init --bare");
    assert!(status.success());

    let grants = Arc::new(GrantManager::new());
    let guard = Arc::new(
        GitSmartHttpGuard::open(&tmp.path().join("git.sqlite"), grants.clone()).expect("guard"),
    );
    guard.register_remote(GitRemoteConfig {
        canonical_repo: "org/secret-repo".into(),
        bare_repo_path: bare,
        object_format: GitObjectFormat::Sha1,
        host_auth_secret: None,
    });

    let hub = CapsuleHubServer::with_components(
        tmp.path().join("hub"),
        grants.clone(),
        Arc::new(InMemoryLayerMounter::default()),
        Some(guard),
    )
    .expect("hub");

    let cid = CapsuleId::new("cap_o2");
    let ns = Namespace::new("team-o2");
    let sock = hub
        .stage_capsule_hub(cid.clone(), ns.clone(), Epoch(1), true)
        .await
        .expect("stage hub");

    // 1. No Git grant -> 403 Forbidden (O2)!
    let (s1, _, _) = send_uds_http_request(
        &sock,
        "GET",
        "/v1/git/org/secret-repo/info/refs?service=git-receive-pack",
        &[],
        &[],
    )
    .await
    .unwrap();
    assert_eq!(s1, 403, "ungranted capsule must not read info/refs (O2)");

    // 2. Grant for a DIFFERENT repo -> STILL 403 Forbidden!
    grants.issue_grant(CapabilityGrant {
        grant_id: "grt-other".into(),
        capsule_id: cid.clone(),
        namespace: ns.clone(),
        capability_id: "git.push".into(),
        scope: GrantScope::Git(GitGrantScope {
            repo: "org/other-repo".into(),
            ref_patterns: vec!["refs/heads/*".into()],
            allow_force: false,
            allow_delete: false,
        }),
        epoch: Epoch(1),
        created_at_ms: 0,
        expires_at_ms: None,
        revoked: false,
    });
    let (s2, _, _) = send_uds_http_request(
        &sock,
        "GET",
        "/v1/git/org/secret-repo/info/refs?service=git-receive-pack",
        &[],
        &[],
    )
    .await
    .unwrap();
    assert_eq!(s2, 403, "grant for different repo must not unlock info/refs");

    // 3. Grant for matching repo at matching epoch -> 200 OK!
    grants.issue_grant(CapabilityGrant {
        grant_id: "grt-match".into(),
        capsule_id: cid.clone(),
        namespace: ns,
        capability_id: "git.push".into(),
        scope: GrantScope::Git(GitGrantScope {
            repo: "org/secret-repo".into(),
            ref_patterns: vec!["refs/heads/fix/*".into()],
            allow_force: false,
            allow_delete: false,
        }),
        epoch: Epoch(1),
        created_at_ms: 0,
        expires_at_ms: None,
        revoked: false,
    });
    let (s3, _, body3) = send_uds_http_request(
        &sock,
        "GET",
        "/v1/git/org/secret-repo/info/refs?service=git-receive-pack",
        &[],
        &[],
    )
    .await
    .unwrap();
    assert_eq!(s3, 200);
    assert!(String::from_utf8_lossy(&body3).contains("git-receive-pack"));

    // 4. Revoke matching grant -> back to 403 Forbidden!
    grants.revoke_grant("grt-match");
    let (s4, _, _) = send_uds_http_request(
        &sock,
        "GET",
        "/v1/git/org/secret-repo/info/refs?service=git-receive-pack",
        &[],
        &[],
    )
    .await
    .unwrap();
    assert_eq!(s4, 403, "revoked grant must block info/refs immediately (O2)");

    hub.release_capsule_hub(&cid).await;
}
