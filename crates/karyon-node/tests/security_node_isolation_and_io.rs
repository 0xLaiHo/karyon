#[cfg(target_os = "linux")]
#[path = "../../karyon-control/tests/support/karyon_binary.rs"]
mod binary;

use karyon_broker::{CapsuleBrokerRegistry, CapsuleTokenSigner};
use karyon_control::{LocalityScheduler, NodeCapacitySnapshot, SchedulingRequest};
use karyon_drivers::{DriverBootstrapCtx, PinnedSessionDriver, write_atomic_under_root};
use karyon_hub::CapsuleHubRegistry;
use karyon_node::{KaryonNode, pack_workspace_dir_no_follow};
use karyon_oci::{CasImageStore, CountingFakeRegistry, WhiteoutMode};
use karyon_schema::{
    BudgetPoolId, CapsuleId, CapsuleSpec, Epoch, ExtraMountSpec, Namespace, NodeId,
    NodeToControlFrame, RegisteredHostVolume,
};
use karyon_substrate::{FakeMemorySubstrate, NodeOperationalJournal, Substrate};
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Arc;

#[tokio::test]
async fn k01_turn_file_write_blocks_traversal_and_symlink_escape() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let host_secret_dir = tmp.path().join("host-outside");
    let ws = tmp.path().join("workspace");
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&host_secret_dir).unwrap();
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::create_dir_all(&home).unwrap();
    let victim = host_secret_dir.join("victim.txt");
    std::fs::write(&victim, b"original-host-secret").unwrap();

    // 1. Direct write_atomic_under_root blocks traversal and absolute paths
    assert!(write_atomic_under_root(&ws, "../host-outside/pwn.txt", b"evil").is_err());
    assert!(write_atomic_under_root(&ws, "/etc/pwn.txt", b"evil").is_err());
    assert!(!host_secret_dir.join("pwn.txt").exists());

    // 2. Unix symlink directory AND symlink leaf escapes blocked atomically via openat(O_NOFOLLOW)
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&host_secret_dir, ws.join("escape_dir")).unwrap();
        std::os::unix::fs::symlink(&victim, ws.join("escape_leaf.txt")).unwrap();
        assert!(
            write_atomic_under_root(&ws, "escape_dir/pwn.txt", b"evil").is_err(),
            "symlink parent dir escape must fail (K01)"
        );
        assert!(
            write_atomic_under_root(&ws, "escape_leaf.txt", b"overwritten").is_err(),
            "symlink leaf overwrite must fail (K01)"
        );
        assert!(!host_secret_dir.join("pwn.txt").exists());
        assert_eq!(std::fs::read(&victim).unwrap(), b"original-host-secret");
    }

    // 3. PinnedSessionDriver::run_turn enforces the exact same root boundary!
    let driver = PinnedSessionDriver::new(
        DriverBootstrapCtx {
            capsule_id: CapsuleId::new("cap_k01"),
            epoch: Epoch(1),
            workspace_dir: ws.clone(),
            home_dir: home,
        },
        None,
    )
    .expect("bootstrap pinned driver");

    assert!(
        driver
            .run_turn("attack", Some(("../host-outside/pwn2.txt", b"evil")))
            .await
            .is_err(),
        "PinnedSessionDriver::run_turn must reject .. traversal (K01)"
    );
    #[cfg(unix)]
    assert!(
        driver
            .run_turn("attack", Some(("escape_dir/pwn2.txt", b"evil")))
            .await
            .is_err(),
        "PinnedSessionDriver::run_turn must reject symlink escape (K01)"
    );
    assert!(
        driver
            .run_turn("benign", Some(("nested/ok.txt", b"safe-content")))
            .await
            .is_ok()
    );
    assert_eq!(std::fs::read(ws.join("nested/ok.txt")).unwrap(), b"safe-content");
}

#[cfg(unix)]
#[test]
fn k02_archive_export_never_dereferences_symlinks_into_host() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let host_dir = tmp.path().join("host-secrets");
    let ws_dir = tmp.path().join("workspace");
    std::fs::create_dir_all(&host_dir).unwrap();
    std::fs::create_dir_all(&ws_dir).unwrap();

    let secret_bytes = b"TOP_SECRET_HOST_CREDENTIAL_K02_DO_NOT_LEAK";
    let secret_file = host_dir.join("secret.key");
    std::fs::write(&secret_file, secret_bytes).unwrap();
    std::fs::write(ws_dir.join("normal.txt"), b"hello-workspace").unwrap();

    // Plant both a file symlink and a directory symlink pointing outside workspace
    std::os::unix::fs::symlink(&secret_file, ws_dir.join("leak.key")).unwrap();
    std::os::unix::fs::symlink(&host_dir, ws_dir.join("leak_dir")).unwrap();

    let gz_bytes = pack_workspace_dir_no_follow(&ws_dir).expect("export archive");

    // Decompress and inspect every tar entry: secret bytes MUST NOT appear anywhere!
    let mut tar_plain = Vec::new();
    std::io::Read::read_to_end(
        &mut flate2::read::GzDecoder::new(&gz_bytes[..]),
        &mut tar_plain,
    )
    .unwrap();
    assert!(
        !tar_plain
            .windows(secret_bytes.len())
            .any(|w| w == secret_bytes),
        "host secret leaked into exported tar archive via symlink! (K02)"
    );

    let mut archive = tar::Archive::new(&tar_plain[..]);
    let mut saw_normal = false;
    let mut saw_symlink = false;
    for entry in archive.entries().unwrap() {
        let e = entry.unwrap();
        let path = e.path().unwrap().to_string_lossy().into_owned();
        if path == "normal.txt" {
            assert_eq!(e.header().entry_type(), tar::EntryType::Regular);
            saw_normal = true;
        } else if path == "leak.key" {
            assert_eq!(
                e.header().entry_type(),
                tar::EntryType::Symlink,
                "symlink must be archived as Symlink metadata, never dereferenced"
            );
            assert_eq!(e.header().size().unwrap(), 0);
            saw_symlink = true;
        }
    }
    assert!(saw_normal && saw_symlink);
}

#[test]
fn workspace_export_requires_the_source_and_preserves_complete_binary_files() {
    use std::io::Read;
    let dir = tempfile::tempdir().unwrap();
    assert!(karyon_node::pack_workspace_dir_no_follow(&dir.path().join("missing")).is_err());
    let bytes: Vec<_> = (0..200_000).map(|n| (n % 241) as u8).collect();
    std::fs::write(dir.path().join("binary"), &bytes).unwrap();
    let gzip = karyon_node::pack_workspace_dir_no_follow(dir.path()).unwrap();
    let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(&gzip[..]));
    let mut entries = archive.entries().unwrap();
    let mut file = entries.next().unwrap().unwrap();
    let mut restored = Vec::new();
    file.read_to_end(&mut restored).unwrap();
    assert_eq!(restored, bytes);
    assert!(entries.next().is_none());
}

#[tokio::test]
async fn k04_k14_node_enforces_registered_volumes_and_hard_disk_quota_requirements() {
    async fn acquire_result(
        frames: &mut tokio::sync::mpsc::UnboundedReceiver<NodeToControlFrame>,
        expected_request: &str,
    ) -> (bool, Option<String>) {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                match frames.recv().await.expect("Node control channel closed") {
                    NodeToControlFrame::Telemetry { .. } => continue,
                    NodeToControlFrame::AcquireResult { request_id, ok, error, .. } => {
                        assert_eq!(request_id, expected_request);
                        return (ok, error);
                    }
                    other => panic!("unexpected frame: {other:?}"),
                }
            }
        })
        .await
        .expect("timed out waiting for AcquireResult")
    }

    let tmp = tempfile::tempdir().expect("tempdir");
    let journal = Arc::new(NodeOperationalJournal::open(&tmp.path().join("j.sqlite")).unwrap());
    let substrate: Arc<dyn Substrate> =
        Arc::new(FakeMemorySubstrate::new(tmp.path().join("sub"), journal.clone()).unwrap());
    let mut reg = CountingFakeRegistry::empty();
    let layer = karyon_oci::build_tar_with_entries(&[("workspace/seed.txt", b"ok".as_slice())]);
    reg.insert_image(
        "karyon/test:1",
        karyon_oci::FetchedImage {
            manifest_digest: "sha256:k04test".into(),
            layers_bottom_first: vec![karyon_oci::FetchedLayer {
                digest: karyon_oci::sha256_digest(&layer),
                tar_bytes: layer,
            }],
            image_env: Default::default(),
            working_dir: Some(PathBuf::from("/workspace")),
        },
    );
    let image_store = Arc::new(
        CasImageStore::new_with_mode(
            tmp.path().join("oci"),
            64 * 1024 * 1024,
            vec![],
            Arc::new(reg),
            WhiteoutMode::SidecarForTest,
        )
        .unwrap(),
    );
    let signer = CapsuleTokenSigner::generate();
    let broker = Arc::new(
        CapsuleBrokerRegistry::new_with_verifier(signer.verifier(), tmp.path().join("broker"))
            .unwrap(),
    );
    let hub = Arc::new(CapsuleHubRegistry::new(tmp.path().join("hub")).unwrap());
    let node = KaryonNode::new(
        NodeId::new("node-sec"),
        tmp.path().join("rt"),
        substrate,
        image_store,
        journal,
        broker,
        hub,
        None,
    )
    .unwrap();
    node.set_enforce_registered_volumes(true);
    let safe_vol = tmp.path().join("safe-vol");
    std::fs::create_dir_all(&safe_vol).unwrap();
    node.register_host_volume(RegisteredHostVolume {
        name: "safe-vol".into(),
        host_path: safe_vol.to_string_lossy().into_owned(),
        allowed_namespaces: vec![Namespace::new("team-a")],
        allow_rw: false,
    });

    // K04: Drive AcquireCapsule frame directly to Node with unregistered raw mount -> MUST fail!
    let (tx_c2n, rx_c2n) = tokio::sync::mpsc::unbounded_channel();
    let (tx_n2c, mut rx_n2c) = tokio::sync::mpsc::unbounded_channel();
    let loop_task = node.spawn_control_loop(tx_n2c, rx_c2n, vec![]);

    let mut bad_mount = CapsuleSpec::minimal_for_test("karyon/test:1");
    bad_mount.namespace = Namespace::new("team-a");
    bad_mount.mounts.push(ExtraMountSpec {
        host_path: "/etc".into(),
        volume_name: None,
        guest_path: "/mnt/etc".into(),
        read_only: true,
        forkable_hint: false,
    });
    tx_c2n
        .send(karyon_schema::ControlToNodeFrame::AcquireCapsule {
            request_id: "req-k04-bad".into(),
            capsule_id: CapsuleId::new("cap_k04_bad"),
            budget_pool_id: BudgetPoolId::new("pool"),
            epoch: Epoch(1),
            spec: Box::new(bad_mount),
            capsule_token: "tok".into(),
        })
        .unwrap();
    let (ok, error) = acquire_result(&mut rx_n2c, "req-k04-bad").await;
    assert!(!ok, "Node MUST reject unregistered raw host mount (K04)");
    let msg = error.unwrap_or_default();
    assert!(
        msg.contains("unregistered raw host_path") || msg.contains("K04"),
        "unexpected K04 error: {msg}"
    );

    // K14: Requesting `require_hard_disk_quota = true` on a Node without hard quota backing -> MUST fail!
    let mut hard_quota_spec = CapsuleSpec::minimal_for_test("karyon/test:1");
    hard_quota_spec.namespace = Namespace::new("team-a");
    hard_quota_spec.security.require_hard_disk_quota = true;
    tx_c2n
        .send(karyon_schema::ControlToNodeFrame::AcquireCapsule {
            request_id: "req-k14-bad".into(),
            capsule_id: CapsuleId::new("cap_k14_bad"),
            budget_pool_id: BudgetPoolId::new("pool"),
            epoch: Epoch(1),
            spec: Box::new(hard_quota_spec),
            capsule_token: "tok".into(),
        })
        .unwrap();
    let (ok, error) = acquire_result(&mut rx_n2c, "req-k14-bad").await;
    assert!(!ok, "Node without hard disk quota MUST reject require_hard_disk_quota (K14)");
    assert!(error.unwrap_or_default().contains("K14"));

    drop(tx_c2n);
    let _ = loop_task.await;

    // K14 Scheduler test: LocalityScheduler skips DirectoryTracked node and selects hard-quota node!
    let sched = LocalityScheduler::new();
    let req = SchedulingRequest {
        image: "karyon/test:1".into(),
        repo: None,
        required_memory_mb: 512,
        require_hard_disk_quota: true,
    };
    let nodes = vec![
        NodeCapacitySnapshot {
            node_id: NodeId::new("node-dir-tracked"),
            cached_images: HashSet::from(["karyon/test:1".into()]),
            cached_repos: HashSet::new(),
            free_memory_mb: 32_000,
            total_memory_mb: 32_000,
            active_capsules: 0,
            taints: vec![],
            online: true,
            supports_hard_disk_quota: false,
        },
        NodeCapacitySnapshot {
            node_id: NodeId::new("node-dmthin"),
            cached_images: HashSet::new(),
            cached_repos: HashSet::new(),
            free_memory_mb: 8_000,
            total_memory_mb: 16_000,
            active_capsules: 0,
            taints: vec![],
            online: true,
            supports_hard_disk_quota: true,
        },
    ];
    let picked = sched.select_node(&nodes, &req).expect("select hard-quota node");
    assert_eq!(picked.node_id, NodeId::new("node-dmthin"));
    assert!(
        sched.select_node(&nodes[..1], &req).is_err(),
        "only DirectoryTracked node available must return NodeUnavailable for require_hard_disk_quota (K14)"
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn k15_k16_o1_linux_exec_output_cap_timeout_kill_reap_and_pinned_ebpf_links() {
    use karyon_substrate::{
        CgroupV2Controller, DEFAULT_CGROUP_SLICE, EbpfPolicyEngine, IsolatedExecRequest,
        LinuxNamespaceAdapter, QuotaBackingMode, VolumePool, ebpf_pin_dir_for_capsule,
        is_bpffs_mounted,
    };
    use std::collections::BTreeSet;
    use std::process::Command;

    // SAFETY: geteuid has no safety invariants.
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("skipping Linux root K15/K16/O1 test (non-root)");
        return;
    }

    let karyon_bin = binary::karyon_binary();

    let tmp = tempfile::tempdir_in("/tmp").expect("linux tmp");

    // 1. K14 real kernel ENOSPC verification on a 4 MiB SparseExt4Loop volume
    if std::path::Path::new("/usr/sbin/mkfs.ext4").exists()
        || std::path::Path::new("/sbin/mkfs.ext4").exists()
    {
        let pool = VolumePool::new(tmp.path().join("volpool"), QuotaBackingMode::SparseExt4Loop)
            .expect("volpool");
        if let Ok(alloc) = pool.allocate_writable_root("cap-k14-enospc", 4) {
            let big = vec![0xABu8; 6 * 1024 * 1024];
            let write_res = std::fs::write(alloc.mount_dir.join("overflow.bin"), &big);
            let _ = pool.release_writable_root(&alloc);
            assert!(
                write_res.is_err(),
                "6 MiB write into 4 MiB hard-quota SparseExt4Loop volume MUST fail with ENOSPC (K14)"
            );
        }
    }

    // 2. Build minimal runnable Linux rootfs containing /bin/sh + /bin/dd + /bin/sleep + shared libs
    let mut layer = tar::Builder::new(Vec::new());
    let mut files: BTreeSet<String> = BTreeSet::new();
    for bin in ["/bin/sh", "/bin/dd", "/bin/sleep"] {
        if !std::path::Path::new(bin).exists() {
            continue;
        }
        files.insert(bin.to_owned());
        let ldd = Command::new("ldd").arg(bin).output().expect("ldd");
        if ldd.status.success() {
            files.extend(
                String::from_utf8_lossy(&ldd.stdout)
                    .split_whitespace()
                    .filter(|s| s.starts_with('/'))
                    .map(str::to_owned),
            );
        }
    }
    for f in files {
        let data = std::fs::read(&f).expect("read host bin/lib");
        let mut h = tar::Header::new_gnu();
        h.set_size(data.len() as u64);
        h.set_mode(0o755);
        h.set_cksum();
        layer
            .append_data(&mut h, f.trim_start_matches('/'), &data[..])
            .unwrap();
    }
    let layer_bytes = layer.into_inner().unwrap();
    let img_dir = tmp.path().join("img-layer");
    karyon_oci::unpack_oci_tar_layer(&layer_bytes[..], &img_dir, WhiteoutMode::OverlayNative)
        .expect("unpack rootfs");

    let prepared = karyon_oci::PreparedImage {
        manifest_digest: "sha256:k15k16".into(),
        layer_digests: vec!["sha256:layer0".into()],
        lower_dirs_top_first: vec![img_dir],
        image_env: [("PATH".into(), "/bin:/usr/bin".into())].into_iter().collect(),
        working_dir: Some(PathBuf::from("/workspace")),
    };

    let journal = Arc::new(NodeOperationalJournal::open(&tmp.path().join("j.sqlite")).unwrap());
    let adapter = LinuxNamespaceAdapter::new_with_init_binary(
        tmp.path().join("sub"),
        journal,
        QuotaBackingMode::DirectoryTracked,
        DEFAULT_CGROUP_SLICE,
        Some(karyon_bin),
    )
    .expect("linux adapter");

    let cap_id = CapsuleId::new("cap-k15-k16-sec");
    let spec = CapsuleSpec::minimal_for_test("local/k15:1");
    let handle = adapter
        .acquire(cap_id.clone(), &spec, &prepared)
        .await
        .expect("acquire linux capsule");

    // K15: Guest writes 2 MiB to stdout while max_output_bytes is 8192 -> bounded + truncated = true!
    let flood_out = adapter
        .exec_isolated(
            &handle,
            &spec,
            &IsolatedExecRequest {
                program: "/bin/sh".into(),
                args: vec![
                    "-c".into(),
                    "dd if=/dev/zero bs=65536 count=32 2>/dev/null".into(),
                ],
                cwd: Some("/workspace".into()),
                env: Default::default(),
                image_env: prepared.image_env.clone(),
                timeout_ms: Some(10_000),
                max_output_bytes: Some(8_192),
            },
        )
        .await
        .expect("bounded stdout flood must complete cleanly (K15)");
    assert_eq!(flood_out.exit_code, 0);
    assert_eq!(flood_out.stdout.len(), 8_192);
    assert!(flood_out.truncated, "truncated flag must be true (K15)");

    // K16: Guest spawns background descendant sleeps; timeout_ms=300 MUST kill ALL descendants
    // and reap BEFORE returning Err!
    let t0 = std::time::Instant::now();
    let timeout_err = adapter
        .exec_isolated(
            &handle,
            &spec,
            &IsolatedExecRequest {
                program: "/bin/sh".into(),
                args: vec!["-c".into(), "sleep 60 & sleep 60 & wait".into()],
                cwd: Some("/workspace".into()),
                env: Default::default(),
                image_env: prepared.image_env.clone(),
                timeout_ms: Some(300),
                max_output_bytes: Some(8_192),
            },
        )
        .await
        .expect_err("long-running exec must time out (K16)");
    assert!(
        timeout_err.to_string().contains("timed out"),
        "unexpected error: {timeout_err}"
    );
    assert!(
        t0.elapsed() < std::time::Duration::from_secs(5),
        "timeout kill+reap must return promptly"
    );

    let info = adapter
        .capsule_container_info(&cap_id)
        .await
        .expect("resident container PID 1 remains alive after exec timeout");
    let cg_dir = adapter.capsule_cgroup(&cap_id).expect("cgroup path");
    let procs_after =
        std::fs::read_to_string(cg_dir.join("cgroup.procs")).expect("read cgroup.procs");
    let pids: Vec<u32> = procs_after
        .split_whitespace()
        .map(|s| s.parse().expect("PID"))
        .collect();
    assert_eq!(
        pids,
        vec![info.pid1_host],
        "timed-out guest descendants survived"
    );

    adapter.release(&handle).await.expect("release capsule");
    assert!(!cg_dir.exists());
    assert!(!std::path::Path::new(&format!("/proc/{}", info.pid1_host)).exists());

    // O1: Pinned eBPF `bpf_link`s survive owner drop (simulating Node SIGKILL) and unpin cleanly!
    if is_bpffs_mounted() {
        let cg = CgroupV2Controller::open_strict(DEFAULT_CGROUP_SLICE).expect("cgroup ctrl");
        let o1_id = "cap-o1-pin-test";
        let o1_cg = cg
            .ensure_capsule_cgroup_strict(o1_id, 500, 64, 32)
            .expect("o1 cgroup");
        let pin_dir = ebpf_pin_dir_for_capsule(o1_id);
        let engine = EbpfPolicyEngine::attach_to_cgroup_pinned(&o1_cg, &pin_dir)
            .expect("attach pinned ebpf");
        assert_eq!(engine.pin_dir(), Some(pin_dir.as_path()));
        // Drop engine WITHOUT unpinning -> simulates abrupt karyon-node SIGKILL!
        drop(engine);
        assert!(
            pin_dir.join("connect4_link").exists() && pin_dir.join("sendmsg4_link").exists(),
            "pinned bpf_links MUST survive process/engine drop in bpffs (O1)"
        );
        // Explicit Release unpins and cleans up bpffs directory completely!
        EbpfPolicyEngine::unpin_capsule_dir(&pin_dir);
        assert!(
            !pin_dir.exists(),
            "unpin_capsule_dir MUST remove pinned links cleanly on Capsule Release (O1)"
        );
        let _ = cg.remove_capsule_cgroup(o1_id);
    }
}
