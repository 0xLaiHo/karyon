#![cfg(target_os = "linux")]

use karyon_drivers::{
    AgentDriver, BranchContext, DriverBootstrapCtx, ExecSessionlessDriver, PinnedSessionDriver,
    QuiesceFaultMode,
};
use karyon_oci::{CasImageStore, CountingFakeRegistry, ImageStore, WhiteoutMode};
use karyon_schema::{
    CapsuleId, CapsuleSpec, Epoch, ExtraMountSpec, ForkKey, Namespace, NodeId,
};
use karyon_substrate::{
    GcState, LinuxEnvironmentManifest, LinuxNamespaceAdapter, NodeOperationalJournal,
    OverlayFsBackend, QuotaBackingMode, Substrate, SubstrateError, VolumePool,
    WorkspaceChangeKind,
};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

fn require_root() -> bool {
    // SAFETY: geteuid has no safety requirements.
    unsafe { libc::geteuid() == 0 }
}

async fn create_pinned_test_image(
    root: &Path,
) -> (karyon_oci::PreparedImage, String) {
    let archive_path = root.join("pinned-m1-image.tar");
    let mut env = BTreeMap::new();
    env.insert("PATH".into(), "/usr/local/bin:/usr/bin:/bin".into());

    let digest = karyon_oci::write_sample_docker_archive(
        &archive_path,
        &[
            vec![
                ("etc/os-release", b"NAME=KaryonM1Base\n".as_slice()),
                ("workspace/keep.txt", b"keep-v0".as_slice()),
                ("workspace/to_delete.txt", b"delete-me".as_slice()),
                ("workspace/to_rename.txt", b"rename-v0".as_slice()),
                ("workspace/opaque_dir/old_a.txt", b"old-a".as_slice()),
                ("workspace/opaque_dir/old_b.txt", b"old-b".as_slice()),
            ],
            vec![("home/agent/.profile", b"# karyon m1\n".as_slice())],
        ],
        &env,
        Some("/workspace"),
    )
    .unwrap();

    let fetcher = Arc::new(CountingFakeRegistry::empty());
    let store = CasImageStore::new_with_mode(
        root.join("cas"),
        128 * 1024 * 1024,
        vec![],
        fetcher,
        WhiteoutMode::OverlayNative,
    )
    .unwrap();
    let prepared = store.import_docker_archive(&archive_path).await.unwrap();
    (prepared, digest)
}

#[tokio::test]
async fn task_4a_real_kernel_overlayfs_hardlink_ab_semantics_and_driver_quiesce() {
    if !require_root() {
        eprintln!("SKIP task_4a_real_kernel_overlayfs_hardlink_ab_semantics_and_driver_quiesce: requires root");
        return;
    }

    // Use native WSL2/Linux ext4 under /var/tmp (never /mnt/c!)
    let tmp = tempfile::tempdir_in("/var/tmp").unwrap();
    let manifest = LinuxEnvironmentManifest::collect(tmp.path()).unwrap();
    assert!(manifest.overlayfs_supported, "kernel must support overlayfs");
    assert_eq!(
        manifest.state_dir_fs_type, "ext4",
        "Task 4A state_dir must reside on native ext4, got {}",
        manifest.state_dir_fs_type
    );
    eprintln!(
        "[4A ENV MANIFEST] kernel={} distro={} arch={} wsl2={} fs={} cgroupv2={} controllers={:?}",
        manifest.kernel_release,
        manifest.distro_pretty_name,
        manifest.arch,
        manifest.is_wsl2,
        manifest.state_dir_fs_type,
        manifest.cgroup_v2_mounted,
        manifest.cgroup_v2_controllers
    );

    // =========================================================================
    // 1. Hard-link A/B fixture: `index=off` (v0.1 production) vs `index=on` (regression control)
    // =========================================================================
    for &index_on in &[false, true] {
        let label = if index_on { "index=on (control)" } else { "index=off (v0.1 prod)" };
        let case_dir = tmp.path().join(if index_on { "hl_on" } else { "hl_off" });
        let lower = case_dir.join("lower");
        let gen0_upper = case_dir.join("gen0_upper");
        let gen0_work = case_dir.join("gen0_work");
        let gen0_merged = case_dir.join("gen0_merged");
        fs::create_dir_all(&lower).unwrap();

        // Create hard-link pair a.txt and b.txt sharing one lower inode with content "v0"
        fs::write(lower.join("a.txt"), b"v0").unwrap();
        fs::hard_link(lower.join("a.txt"), lower.join("b.txt")).unwrap();

        let opts_gen0 = OverlayFsBackend::mount_overlay_for_index_control_test(
            std::slice::from_ref(&lower),
            &gen0_upper,
            &gen0_work,
            &gen0_merged,
            index_on,
        )
        .unwrap();

        // Write ONLY through a.txt in Gen0
        fs::write(gen0_merged.join("a.txt"), b"v1").unwrap();
        let gen0_a = fs::read_to_string(gen0_merged.join("a.txt")).unwrap();
        let gen0_b = fs::read_to_string(gen0_merged.join("b.txt")).unwrap();
        karyon_substrate::linux::fsync_tree(&gen0_upper).unwrap();
        karyon_substrate::linux::unmount_path(&gen0_merged).unwrap();

        // Promote gen0_upper as Gen1 lower with a fresh workdir
        let gen1_upper = case_dir.join("gen1_upper");
        let gen1_work = case_dir.join("gen1_work");
        let gen1_merged = case_dir.join("gen1_merged");
        let opts_gen1 = OverlayFsBackend::mount_overlay_for_index_control_test(
            &[gen0_upper.clone(), lower.clone()],
            &gen1_upper,
            &gen1_work,
            &gen1_merged,
            index_on,
        )
        .unwrap();
        let gen1_a = fs::read_to_string(gen1_merged.join("a.txt")).unwrap();
        let gen1_b = fs::read_to_string(gen1_merged.join("b.txt")).unwrap();
        karyon_substrate::linux::unmount_path(&gen1_merged).unwrap();

        eprintln!(
            "[4A HARDLINK {label}] Gen0=({gen0_a},{gen0_b}) Gen1=({gen1_a},{gen1_b}) opts0=[{opts_gen0}] opts1=[{opts_gen1}]"
        );

        if !index_on {
            // Production v0.1 contract: visible contents at quiescence stay identical across sealing
            assert_eq!((gen0_a.as_str(), gen0_b.as_str()), ("v1", "v0"));
            assert_eq!((gen1_a.as_str(), gen1_b.as_str()), ("v1", "v0"));
            assert!(!opts_gen0.contains("index=on"));
            assert!(!opts_gen1.contains("index=on"));
        } else {
            // Regression control on WSL2 6.18.58: Gen0 sees (v1, v1), Gen1 reverts b.txt to (v1, v0)
            assert_eq!(gen1_a, "v1");
            assert_eq!(gen1_b, "v0");
            if manifest.kernel_release.starts_with("6.18.58") {
                assert_eq!((gen0_a.as_str(), gen0_b.as_str()), ("v1", "v1"));
            }
        }
    }

    // =========================================================================
    // 2. Full OverlayFS semantics: whiteout, opaque dir, rename, Gen2, parent-first release,
    //    read-only ExtraMount inheritance, writable ExtraMount rejection, open_tree hot-mount
    // =========================================================================
    let journal = Arc::new(NodeOperationalJournal::open(&tmp.path().join("node.sqlite")).unwrap());
    let adapter = LinuxNamespaceAdapter::new(
        tmp.path().join("sub"),
        journal.clone(),
        QuotaBackingMode::DirectoryTracked,
    )
    .unwrap();
    let (prepared_image, pinned_digest) = create_pinned_test_image(tmp.path()).await;
    eprintln!("[4A OCI] pinned_manifest_digest={pinned_digest}");

    let ro_host = tmp.path().join("ext_ro_host");
    fs::create_dir_all(&ro_host).unwrap();
    fs::write(ro_host.join("model.bin"), b"readonly-model-bytes").unwrap();

    let mut spec = CapsuleSpec::minimal_for_test("karyon-m1:pinned");
    spec.mounts.push(ExtraMountSpec {
        host_path: ro_host.to_string_lossy().into_owned(),
        volume_name: None,
        guest_path: "/mnt/models".into(),
        read_only: true,
        forkable_hint: false,
    });

    let t_acq = Instant::now();
    let parent = adapter
        .acquire(CapsuleId::new("cap_parent"), &spec, &prepared_image)
        .await
        .unwrap();
    let acq_us = t_acq.elapsed().as_micros();
    eprintln!(
        "[4A ACQUIRE] elapsed_us={acq_us} effective_opts={}",
        parent.branch.effective_mount_options
    );
    assert!(!parent.branch.effective_mount_options.contains("index=on"));

    // Verify read-only external mount is readable and rejects writes (EROFS)
    assert_eq!(
        fs::read(parent.branch.merged_root.join("mnt/models/model.bin")).unwrap(),
        b"readonly-model-bytes"
    );
    assert!(fs::write(parent.branch.merged_root.join("mnt/models/evil"), b"x").is_err());

    // Mutate Gen0: delete file (whiteout), recreate directory (opaque), rename file, add new file
    fs::remove_file(parent.branch.workspace_dir.join("to_delete.txt")).unwrap();
    fs::remove_dir_all(parent.branch.workspace_dir.join("opaque_dir")).unwrap();
    fs::create_dir_all(parent.branch.workspace_dir.join("opaque_dir")).unwrap();
    fs::write(
        parent.branch.workspace_dir.join("opaque_dir/fresh.txt"),
        b"opaque-new",
    )
    .unwrap();
    fs::rename(
        parent.branch.workspace_dir.join("to_rename.txt"),
        parent.branch.workspace_dir.join("renamed.txt"),
    )
    .unwrap();
    // Create a malicious .git/config and hook to ensure diff_workspace NEVER executes them
    fs::create_dir_all(parent.branch.workspace_dir.join(".git/hooks")).unwrap();
    fs::write(
        parent.branch.workspace_dir.join(".git/config"),
        b"[core]\n\tfsmonitor = touch /tmp/karyon_pwned\n",
    )
    .unwrap();

    // Run Turn 1 via real PinnedSessionDriver
    let parent_driver = PinnedSessionDriver::new(
        DriverBootstrapCtx {
            capsule_id: parent.capsule_id.clone(),
            epoch: Epoch(1),
            workspace_dir: parent.branch.workspace_dir.clone(),
            home_dir: parent.branch.home_dir.clone(),
        },
        None,
    )
    .unwrap();
    let turn1 = parent_driver
        .run_turn("step-1", Some(("turn.txt", b"turn-1-base")))
        .await
        .unwrap();
    assert_eq!(turn1.turn_seq, 1);

    // Test 2a: Driver quiesce TIMEOUT -> aborts Fork WITHOUT sealing, parent recovers & stays healthy!
    parent_driver.set_fault_mode(QuiesceFaultMode::HangMs(250)).await;
    let timeout_res = parent_driver.quiesce_for_fork(Duration::from_millis(40)).await;
    assert!(timeout_res.is_err(), "quiesce timeout must fail cleanly");
    let recovered_ckpt = parent_driver.abort_and_recover_parent().await.unwrap();
    assert_eq!(recovered_ckpt.turn_seq, 1);

    // Test 2b: Active writer -> returns CapsuleBusy!
    adapter.mark_writer_active(&parent.capsule_id, true).await;
    let busy_res = adapter
        .stage_fork(
            &ForkKey::new(Namespace::new("default"), "req-busy"),
            &parent,
            &spec,
            &CapsuleId::new("cap_never"),
            &recovered_ckpt,
        )
        .await;
    assert!(matches!(busy_res, Err(SubstrateError::CapsuleBusy(_))));
    adapter.mark_writer_active(&parent.capsule_id, false).await;

    // Test 2c: Real quiesce_for_fork + OverlayFS Gen0 -> Gen1 Fork
    let t_q = Instant::now();
    let ckpt_k1 = parent_driver
        .quiesce_for_fork(Duration::from_millis(1000))
        .await
        .unwrap();
    let quiesce_us = t_q.elapsed().as_micros();

    let fork1_res = adapter
        .stage_fork(
            &ForkKey::new(Namespace::new("default"), "req-4a-1"),
            &parent,
            &spec,
            &CapsuleId::new("cap_child"),
            &ckpt_k1,
        )
        .await
        .unwrap();
    eprintln!(
        "[4A FORK Gen0->Gen1] quiesce_us={quiesce_us} sync_seal_us={} stage_mount_us={} opts={}",
        fork1_res.timings_us.sync_seal_us,
        fork1_res.timings_us.stage_mount_us,
        fork1_res.effective_mount_options
    );

    let parent_h = karyon_substrate::CapsuleHandle {
        capsule_id: parent.capsule_id.clone(),
        branch: fork1_res.parent_branch.clone(),
    };
    let child_h = karyon_substrate::CapsuleHandle {
        capsule_id: CapsuleId::new("cap_child"),
        branch: fork1_res.child_branch.clone(),
    };

    // Verify whiteout, opaque dir, rename, and inherited RO mount on BOTH branches
    for h in [&parent_h, &child_h] {
        assert!(!h.branch.workspace_dir.join("to_delete.txt").exists());
        assert!(!h.branch.workspace_dir.join("opaque_dir/old_a.txt").exists());
        assert_eq!(
            fs::read(h.branch.workspace_dir.join("opaque_dir/fresh.txt")).unwrap(),
            b"opaque-new"
        );
        assert!(!h.branch.workspace_dir.join("to_rename.txt").exists());
        assert_eq!(
            fs::read(h.branch.workspace_dir.join("renamed.txt")).unwrap(),
            b"rename-v0"
        );
        assert_eq!(
            fs::read(h.branch.merged_root.join("mnt/models/model.bin")).unwrap(),
            b"readonly-model-bytes"
        );
        assert!(fs::write(h.branch.merged_root.join("mnt/models/fail"), b"1").is_err());
    }

    // Resume parent & child sessions independently from the exact same cut k=1
    let resumed_p = parent_driver
        .resume(
            &ckpt_k1,
            &BranchContext {
                capsule_id: parent_h.capsule_id.clone(),
                epoch: Epoch(1),
                workspace_dir: parent_h.branch.workspace_dir.clone(),
                home_dir: parent_h.branch.home_dir.clone(),
            },
        )
        .await
        .unwrap();

    let child_driver = PinnedSessionDriver::new(
        DriverBootstrapCtx {
            capsule_id: child_h.capsule_id.clone(),
            epoch: Epoch(1),
            workspace_dir: child_h.branch.workspace_dir.clone(),
            home_dir: child_h.branch.home_dir.clone(),
        },
        None,
    )
    .unwrap();
    let resumed_c = child_driver
        .resume(
            &ckpt_k1,
            &BranchContext {
                capsule_id: child_h.capsule_id.clone(),
                epoch: Epoch(1),
                workspace_dir: child_h.branch.workspace_dir.clone(),
                home_dir: child_h.branch.home_dir.clone(),
            },
        )
        .await
        .unwrap();

    assert_ne!(
        resumed_p.session_id, resumed_c.session_id,
        "parent and child must resume with distinct independent session IDs"
    );

    // Advance parent:k+1 and child:k+1 independently and confirm zero cross-contamination
    let p_t2 = parent_driver
        .run_turn("parent-next", Some(("turn.txt", b"parent-turn-2")))
        .await
        .unwrap();
    let c_t2 = child_driver
        .run_turn("child-next", Some(("turn.txt", b"child-turn-2")))
        .await
        .unwrap();
    assert_eq!(p_t2.turn_seq, 2);
    assert_eq!(c_t2.turn_seq, 2);
    assert_eq!(
        adapter.read_file(&parent_h, "turn.txt").await.unwrap(),
        b"parent-turn-2"
    );
    assert_eq!(
        adapter.read_file(&child_h, "turn.txt").await.unwrap(),
        b"child-turn-2"
    );
    assert_eq!(
        parent_driver.load_persisted_session().unwrap().turns[1].prompt,
        "parent-next"
    );
    assert_eq!(
        child_driver.load_persisted_session().unwrap().turns[1].prompt,
        "child-next"
    );

    // Second-generation Fork (Gen1 -> Gen2 grandchild from child)
    let ckpt_c2 = child_driver
        .quiesce_for_fork(Duration::from_millis(1000))
        .await
        .unwrap();
    let fork2_res = adapter
        .stage_fork(
            &ForkKey::new(Namespace::new("default"), "req-4a-2"),
            &child_h,
            &spec,
            &CapsuleId::new("cap_grandchild"),
            &ckpt_c2,
        )
        .await
        .unwrap();
    let child_h2 = karyon_substrate::CapsuleHandle {
        capsule_id: child_h.capsule_id.clone(),
        branch: fork2_res.parent_branch.clone(),
    };
    let grandchild_h = karyon_substrate::CapsuleHandle {
        capsule_id: CapsuleId::new("cap_grandchild"),
        branch: fork2_res.child_branch.clone(),
    };
    assert_eq!(
        adapter.read_file(&grandchild_h, "turn.txt").await.unwrap(),
        b"child-turn-2"
    );

    // Live <1ms Capability read-only hot-mount via open_tree + mount_setattr + move_mount!
    let plugin_src = tmp.path().join("plugin_pdf");
    fs::create_dir_all(&plugin_src).unwrap();
    fs::write(plugin_src.join("SKILL.md"), b"# PDF Toolkit\n").unwrap();
    let mut hot_mount_samples_us = Vec::new();
    for i in 0..20 {
        let dst_rel = format!("/plugins/pdf-{i}");
        let us = adapter
            .mount_readonly_layer(&grandchild_h, &plugin_src, Path::new(&dst_rel))
            .await
            .unwrap();
        hot_mount_samples_us.push(us);
    }
    hot_mount_samples_us.sort_unstable();
    let hm_p50 = hot_mount_samples_us[hot_mount_samples_us.len() / 2];
    let hm_p95 = hot_mount_samples_us[(hot_mount_samples_us.len() * 95) / 100];
    eprintln!(
        "[4A HOT-MOUNT open_tree+mount_setattr+move_mount] n={} p50_us={hm_p50} p95_us={hm_p95} max_us={}",
        hot_mount_samples_us.len(),
        hot_mount_samples_us.last().copied().unwrap_or(0)
    );
    assert_eq!(
        fs::read(grandchild_h.branch.merged_root.join("plugins/pdf-0/SKILL.md")).unwrap(),
        b"# PDF Toolkit\n"
    );
    assert!(
        fs::write(
            grandchild_h.branch.merged_root.join("plugins/pdf-0/tamper"),
            b"no"
        )
        .is_err()
    );

    // Parent-first release -> child and grandchild MUST remain fully readable and diff against family baseline!
    let t_rel = Instant::now();
    adapter.release(&parent_h).await.unwrap();
    let rel_us = t_rel.elapsed().as_micros();
    eprintln!("[4A LOGICAL RELEASE] elapsed_us={rel_us}");
    assert_eq!(
        adapter.read_file(&child_h2, "keep.txt").await.unwrap(),
        b"keep-v0"
    );
    assert_eq!(
        adapter.read_file(&grandchild_h, "turn.txt").await.unwrap(),
        b"child-turn-2"
    );
    let diffs = adapter.diff_workspace(&grandchild_h).await.unwrap();
    assert!(diffs.iter().any(|d| d.rel_path == "turn.txt" && d.change == WorkspaceChangeKind::Added));
    assert!(
        diffs
            .iter()
            .any(|d| d.rel_path == "to_delete.txt" && d.change == WorkspaceChangeKind::Deleted)
    );
    // Ensure malicious .git/config fsmonitor was NEVER executed
    assert!(!Path::new("/tmp/karyon_pwned").exists());

    // Sessionless exec driver explicitly reports sessionless=true
    let exec_drv = ExecSessionlessDriver::new(grandchild_h.branch.workspace_dir.clone());
    let exec_ckpt = exec_drv
        .quiesce_for_fork(Duration::from_millis(500))
        .await
        .unwrap();
    assert!(exec_ckpt.sessionless);
    assert!(exec_ckpt.session_id.is_none());

    // Release child & grandchild -> sealed ancestor transitions to LocallyUnpinned (NOT deleted yet!)
    let sealed_gen = fork1_res.sealed_generation_id.clone();
    adapter.release(&child_h2).await.unwrap();
    adapter.release(&grandchild_h).await.unwrap();
    let rec = journal.get_generation(&sealed_gen).unwrap().unwrap();
    assert_eq!(rec.gc_state, GcState::LocallyUnpinned);
    assert!(adapter.overlay().generation_path(&sealed_gen).exists());

    // Only explicit Control permit drains & physically deletes the sealed generation
    let permit = karyon_schema::GcPermit {
        permit_id: "permit-4a-1".into(),
        generation_id: sealed_gen.clone(),
        node_id: NodeId::new("wsl2-node"),
        control_epoch: Epoch(1),
        issued_at_ms: 1_000,
    };
    let ev = adapter.drain_and_delete_generation(&permit).await.unwrap();
    assert_eq!(ev.generation_id, sealed_gen);
    assert!(!adapter.overlay().generation_path(&sealed_gen).exists());

    // =========================================================================
    // 3. Writable external mount rejection on real Linux adapter BEFORE mutating parent
    // =========================================================================
    let rw_host = tmp.path().join("ext_rw_host");
    fs::create_dir_all(&rw_host).unwrap();
    let mut rw_spec = CapsuleSpec::minimal_for_test("karyon-m1:pinned");
    rw_spec.mounts.push(ExtraMountSpec {
        host_path: rw_host.to_string_lossy().into_owned(),
        volume_name: None,
        guest_path: "/mnt/shared-rw".into(),
        read_only: false,
        forkable_hint: true,
    });
    let rw_cap = adapter
        .acquire(CapsuleId::new("cap_rw_linux"), &rw_spec, &prepared_image)
        .await
        .unwrap();
    let rw_fork = adapter
        .stage_fork(
            &ForkKey::new(Namespace::new("default"), "req-rw-linux"),
            &rw_cap,
            &rw_spec,
            &CapsuleId::new("cap_rw_child"),
            &exec_ckpt,
        )
        .await;
    assert!(rw_fork.is_err(), "writable external mount MUST reject Fork on Linux");
    // Parent stays intact and mounted
    assert!(karyon_substrate::linux::is_mount_point(
        &rw_cap.branch.merged_root
    ));
    adapter.release(&rw_cap).await.unwrap();

    // =========================================================================
    // 4. Offline sparse ext4 template + loopback volume smoke check (ADR-0011, ADR-0014)
    // =========================================================================
    let pool = VolumePool::new(tmp.path().join("loop-pool"), QuotaBackingMode::SparseExt4Loop)
        .unwrap();
    let vol = pool.allocate_writable_root("quota-smoke", 16).unwrap();
    assert!(karyon_substrate::linux::is_mount_point(&vol.mount_dir));
    fs::write(vol.mount_dir.join("probe.txt"), b"ext4-loop-ok").unwrap();
    assert_eq!(
        fs::read(vol.mount_dir.join("probe.txt")).unwrap(),
        b"ext4-loop-ok"
    );
    pool.release_writable_root(&vol).unwrap();
    assert!(!karyon_substrate::linux::is_mount_point(&vol.mount_dir));
}
