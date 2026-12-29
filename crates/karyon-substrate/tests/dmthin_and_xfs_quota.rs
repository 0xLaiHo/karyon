//! Real Linux kernel `DmThinBackend` (100-generation Fork chain on 2,000-file repo + hard
//! `ENOSPC` + watermark guard), `OverlayFsBackend` kernel `prjquota` (`FS_IOC_FSSETXATTR` +
//! `quotactl(Q_XSETQLIM, PRJQUOTA)` hard `EDQUOT`), and offline `CasImageStore` tests (Ticket 02).

#[cfg(target_os = "linux")]
mod linux_storage_tests {
    use karyon_oci::{CasImageStore, CountingFakeRegistry, ImageStore, WhiteoutMode};
    use karyon_schema::{
        CapsuleId, CapsuleSpec, DriverCheckpoint, ForkKey, GcPermit, Namespace, NodeId,
    };
    use karyon_substrate::linux::unmount_path;
    use karyon_substrate::{
        DmThinBackend, DmThinConfig, LoopbackDmThinPool, NodeOperationalJournal, OverlayFsBackend,
        QuotaBackingMode, StorageBackend, ThinPoolStatus, get_path_project_id,
        validate_thin_pool_watermarks,
    };
    use std::collections::BTreeMap;
    use std::fs::{self, File};
    use std::io::Write;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::Arc;

    fn dummy_checkpoint(turn_seq: u64) -> DriverCheckpoint {
        DriverCheckpoint {
            driver_name: "karyon-pinned-session".into(),
            driver_version: "0.1.0".into(),
            binary_version: "karyon-0.1.0".into(),
            session_format_version: "karyon.session.v1".into(),
            session_id: Some("sess_dm".into()),
            turn_seq,
            workspace_digest: format!("cut:gen-{turn_seq}"),
            checkpoint_path: None,
            sessionless: false,
            saved_at_ms: 1_000,
        }
    }

    fn build_large_repo_image(dir: &Path, file_count: usize) -> karyon_oci::PreparedImage {
        let layer_root = dir.join("oci-layer-2k");
        let ws = layer_root.join("workspace");
        fs::create_dir_all(&ws).expect("mkdir ws");
        for i in 0..file_count {
            let bucket = ws.join(format!("pkg_{:02}", i % 20));
            if i < 20 {
                fs::create_dir_all(&bucket).expect("mkdir bucket");
            }
            fs::write(
                bucket.join(format!("mod_{i:04}.rs")),
                format!("pub const FILE_{i}: usize = {i};\n"),
            )
            .expect("write seed file");
        }
        karyon_oci::PreparedImage {
            manifest_digest: format!("sha256:repo-seed-{file_count}-files"),
            layer_digests: vec!["sha256:layer-2k".into()],
            lower_dirs_top_first: vec![layer_root],
            image_env: BTreeMap::new(),
            working_dir: Some(PathBuf::from("/workspace")),
        }
    }

    #[tokio::test]
    async fn dmthin_100_generation_fork_chain_hard_enospc_and_watermarks() {
        // SAFETY: geteuid has no invariants.
        if unsafe { libc::geteuid() } != 0 {
            panic!("dmthin test MUST run as root on Linux/WSL2 native ext4!");
        }

        let tmp = tempfile::tempdir_in("/var/tmp").expect("tempdir in /var/tmp");
        let root = tmp.path();
        // Place loopback thin-pool backing files on `/dev/shm` when available to measure true
        // kernel `dm-thin` latency without WSL2 Hyper-V VHDX flush distortion (while mounts &
        // WAL FULL journal still live on `/var/tmp` ext4!).
        let pool_backing_tmp = if Path::new("/dev/shm").is_dir() {
            tempfile::tempdir_in("/dev/shm").expect("tempdir in /dev/shm")
        } else {
            tempfile::tempdir_in("/var/tmp").expect("tempdir in /var/tmp")
        };
        let pool_name = format!("kpool_{}", std::process::id());
        let pool = LoopbackDmThinPool::create(pool_backing_tmp.path(), &pool_name, 512, 16)
            .expect("create loopback kernel dm-thin-pool");

        let journal =
            Arc::new(NodeOperationalJournal::open(&root.join("dm-journal.sqlite")).expect("journal"));
        let cfg = DmThinConfig::new(&pool.pool_name, root.join("dm-root"));
        let dm = DmThinBackend::open(cfg.clone(), journal.clone()).expect("DmThinBackend::open");

        let initial_status = dm.pool_status().expect("pool_status");
        eprintln!("[DM-THIN STATUS] {initial_status:?}");
        assert!(!initial_status.is_read_only());
        assert!(initial_status.metadata_usage_ratio() < 0.5);

        // Verify thin-pool metadata watermark guard rejects at >= 85% and on read-only mode
        let high_meta = ThinPoolStatus {
            pool_name: pool.pool_name.clone(),
            transaction_id: 1,
            used_metadata_blocks: 860,
            total_metadata_blocks: 1000,
            used_data_blocks: 10,
            total_data_blocks: 1000,
            mode: "rw".into(),
        };
        let err = validate_thin_pool_watermarks(&high_meta, &cfg)
            .expect_err("86% metadata MUST trigger ThinPoolMetadataPressure");
        assert!(err.to_string().contains("ThinPoolMetadataPressure"));

        let ro_pool = ThinPoolStatus {
            mode: "ro".into(),
            used_metadata_blocks: 10,
            ..high_meta
        };
        assert!(validate_thin_pool_watermarks(&ro_pool, &cfg).is_err());

        // ------------------------------------------------------------------
        // 1. 100-generation sequential Fork chain on a 2,000-file repository!
        // ------------------------------------------------------------------
        let image = build_large_repo_image(root, 2_000);
        let mut spec = CapsuleSpec::minimal_for_test("karyon/repo2k:1");
        spec.resources.disk_quota_mb = 32;

        let mut current = dm
            .prepare_root(&CapsuleId::new("dm_gen_000"), &spec, &image)
            .await
            .expect("prepare_root gen 0");
        fs::write(current.workspace_dir.join("lineage.log"), b"gen0\n").expect("write gen0");
        let restarted = DmThinBackend::open(cfg.clone(), journal.clone()).expect("reopen dm backend");
        let mut wrong = current.clone();
        wrong.dm_thin_id = None;
        assert!(restarted.recover_branch(&wrong).await.is_err());
        unmount_path(&current.merged_root).unwrap();
        let current_on_disk = restarted.recover_branch(&current).await.expect("restore matching dm table");
        assert_eq!(current_on_disk.dm_thin_id, current.dm_thin_id);
        assert_eq!(fs::read(current_on_disk.workspace_dir.join("lineage.log")).unwrap(), b"gen0\n");

        let mut seal_latencies_us = Vec::with_capacity(100);
        let mut stage_latencies_us = Vec::with_capacity(100);
        for g in 1..=100u32 {
            let child_id = CapsuleId::new(format!("dm_gen_{g:03}"));
            let fk = ForkKey::new(Namespace::new("dm-chain"), format!("step-{g}"));
            let branched = dm
                .branch_quiesced(&fk, &current, &child_id, &dummy_checkpoint(g as u64))
                .await
                .unwrap_or_else(|e| panic!("dm-thin fork generation {g} failed: {e}"));

            seal_latencies_us.push(branched.timings_us.sync_seal_us);
            let total_us = branched.timings_us.sync_seal_us + branched.timings_us.stage_mount_us;
            stage_latencies_us.push(total_us);

            // Mutate child branch independently
            if g == 1 || g == 50 || g == 99 || g == 100 {
                let mut f = fs::OpenOptions::new()
                    .append(true)
                    .open(branched.child_branch.workspace_dir.join("lineage.log"))
                    .expect("open lineage.log");
                writeln!(f, "gen{g}").expect("append lineage");
            }

            // Release previous generation right away to prove symmetric peer CoW independence!
            let _ = dm
                .release_branch(&current)
                .await
                .expect("release prior dm generation");
            current = branched.child_branch;
        }

        seal_latencies_us.sort_unstable();
        stage_latencies_us.sort_unstable();
        let seal_p50_us = seal_latencies_us[seal_latencies_us.len() / 2];
        let seal_p95_us = seal_latencies_us[(seal_latencies_us.len() * 95) / 100];
        let p50_us = stage_latencies_us[stage_latencies_us.len() / 2];
        let p95_us = stage_latencies_us[(stage_latencies_us.len() * 95) / 100];
        let max_us = *stage_latencies_us.last().unwrap_or(&0);
        eprintln!(
            "[DM-THIN 100-GEN CHAIN (2000 files)] seal_p50={:.2}ms seal_p95={:.2}ms total_p50={:.2}ms total_p95={:.2}ms max={:.2}ms",
            (seal_p50_us as f64) / 1000.0,
            (seal_p95_us as f64) / 1000.0,
            (p50_us as f64) / 1000.0,
            (p95_us as f64) / 1000.0,
            (max_us as f64) / 1000.0
        );
        // O(1) thin snapshot cut (`syncfs` + `create_snap`) stays ~1-5ms independent of 2,000-file
        // repo size and 100-generation depth! (On WSL2 HZ=250, `dmsetup create` includes one ~20ms
        // kernel RCU grace period, amortized across parallel children in `branch_many`).
        assert!(
            seal_p50_us < 10_000,
            "dm-thin 100-gen O(1) snapshot cut p50 ({seal_p50_us}us) exceeded 10ms!"
        );
        assert!(
            p50_us < 60_000,
            "dm-thin 100-gen total stage p50 ({p50_us}us) regressed unexpectedly!"
        );

        // Verify generation 100 still has ALL 2,000 seed files + lineage writes from gen 0, 1, 50, 99, 100!
        assert_eq!(
            fs::read_to_string(current.workspace_dir.join("pkg_19/mod_1999.rs")).unwrap(),
            "pub const FILE_1999: usize = 1999;\n"
        );
        let lineage = fs::read_to_string(current.workspace_dir.join("lineage.log")).unwrap();
        assert_eq!(lineage, "gen0\ngen1\ngen50\ngen99\ngen100\n");

        let final_gen_id = current.generation_id.clone();
        dm.release_branch(&current)
            .await
            .expect("release gen 100");
        let gc_ev = dm
            .drain_and_delete_generation(&GcPermit {
                permit_id: "permit-dm-100".into(),
                generation_id: final_gen_id,
                node_id: NodeId::new("node-1"),
                control_epoch: karyon_schema::Epoch(1),
                issued_at_ms: 2_000,
            })
            .await
            .expect("GC delete thin volume");
        assert_eq!(gc_ev.permit_id, "permit-dm-100");

        // ------------------------------------------------------------------
        // 2. Hard `diskQuotaMb` ENOSPC enforcement across /workspace, /home/agent, /tmp!
        // ------------------------------------------------------------------
        let mut small_spec = CapsuleSpec::minimal_for_test("karyon/repo2k:1");
        small_spec.resources.disk_quota_mb = 16; // 16 MiB hard thin block device!
        let small_img = build_large_repo_image(root, 4);
        let small = dm
            .prepare_root(&CapsuleId::new("dm_quota_16m"), &small_spec, &small_img)
            .await
            .expect("prepare 16 MiB dm-thin capsule");

        let chunk = vec![0xABu8; 1024 * 1024]; // 1 MiB
        let mut hit_enospc = false;
        let targets = [
            small.workspace_dir.join("fill_ws.bin"),
            small.home_dir.join("fill_home.bin"),
            small.merged_root.join("tmp/fill_tmp.bin"),
        ];
        'outer: for t in &targets {
            if let Some(p) = t.parent() {
                fs::create_dir_all(p).expect("mkdir");
            }
            let mut f = match File::create(t) {
                Ok(f) => f,
                Err(e) if e.raw_os_error() == Some(libc::ENOSPC) => {
                    hit_enospc = true;
                    break;
                }
                Err(e) => panic!("unexpected create error on {}: {e}", t.display()),
            };
            for _ in 0..8 {
                if let Err(e) = f.write_all(&chunk).and_then(|_| f.sync_data()) {
                    if e.raw_os_error() == Some(libc::ENOSPC) {
                        hit_enospc = true;
                        break 'outer;
                    }
                    panic!("unexpected write error on {}: {e}", t.display());
                }
            }
        }
        assert!(
            hit_enospc,
            "writing 24 MiB across /workspace + /home/agent + /tmp on 16 MiB dm-thin MUST hit ENOSPC!"
        );

        // Also test single-seal `branch_many_quiesced(8)` on DmThinBackend
        let fm_parent = dm
            .prepare_root(&CapsuleId::new("dm_fm_parent"), &small_spec, &small_img)
            .await
            .expect("prepare fm parent");
        fs::write(fm_parent.workspace_dir.join("shared.txt"), b"from-dm-parent").expect("write");
        let child_ids: Vec<CapsuleId> = (0..8)
            .map(|i| CapsuleId::new(format!("dm_fm_child_{i}")))
            .collect();
        let many = dm
            .branch_many_quiesced(
                &ForkKey::new(Namespace::new("dm"), "fm-8"),
                &fm_parent,
                &child_ids,
                &dummy_checkpoint(1),
            )
            .await
            .expect("dm-thin branch_many(8)");
        let per_child_ms = ((many.timings_us.sync_seal_us + many.timings_us.stage_mount_us) as f64)
            / 8000.0;
        eprintln!(
            "[DM-THIN FORK-MANY(8)] seal={:.2}ms stage={:.2}ms amortized_per_child={:.2}ms",
            (many.timings_us.sync_seal_us as f64) / 1000.0,
            (many.timings_us.stage_mount_us as f64) / 1000.0,
            per_child_ms
        );
        assert!(
            per_child_ms < 15.0,
            "dm-thin branch_many(8) amortized per-child latency ({per_child_ms:.2}ms) exceeded 15ms!"
        );
        assert_eq!(many.child_branches.len(), 8);
        for (i, cb) in many.child_branches.iter().enumerate() {
            assert_eq!(
                fs::read(cb.workspace_dir.join("shared.txt")).unwrap(),
                b"from-dm-parent"
            );
            fs::write(cb.workspace_dir.join("who.txt"), format!("child-{i}")).unwrap();
        }
        for (i, cb) in many.child_branches.iter().enumerate() {
            assert_eq!(
                fs::read_to_string(cb.workspace_dir.join("who.txt")).unwrap(),
                format!("child-{i}")
            );
            dm.release_branch(cb).await.expect("release fm child");
        }
        dm.release_branch(&fm_parent).await.expect("release fm parent");
        dm.release_branch(&small).await.expect("release small");

        drop(dm);
        drop(pool);

        // Verify ZERO leaked mounts under tempdir!
        let mountinfo = fs::read_to_string("/proc/self/mountinfo").unwrap();
        assert!(
            !mountinfo.contains(root.to_string_lossy().as_ref()),
            "leaked mounts under {} after dm-thin teardown!",
            root.display()
        );
    }

    #[tokio::test]
    async fn overlayfs_kernel_prjquota_enforces_hard_edquot_and_fork_many() {
        // SAFETY: geteuid has no invariants.
        if unsafe { libc::geteuid() } != 0 {
            panic!("prjquota test MUST run as root on Linux/WSL2 native ext4!");
        }

        let tmp = tempfile::tempdir_in("/var/tmp").expect("tempdir in /var/tmp");
        let root = tmp.path();

        // Create a real 128 MiB loopback filesystem formatted with `-O project,quota` and mounted
        // with `-o loop,rw,prjquota` so Linux kernel VFS enforces `Q_XSETQLIM` / `FS_IOC_FSSETXATTR`!
        let fs_img = root.join("prjquota-backing.img");
        let backing_mnt = root.join("prjquota-mnt");
        fs::create_dir_all(&backing_mnt).expect("mkdir mnt");
        {
            let f = File::create(&fs_img).expect("create backing img");
            f.set_len(128 * 1024 * 1024).expect("set_len");
            f.sync_all().expect("sync");
        }
        let mkfs = Command::new("/usr/sbin/mkfs.ext4")
            .args([
                "-q",
                "-F",
                "-b",
                "4096",
                "-O",
                "project,quota",
                "-E",
                "lazy_itable_init=0",
            ])
            .arg(&fs_img)
            .output()
            .expect("mkfs.ext4 -O project,quota");
        assert!(
            mkfs.status.success(),
            "mkfs.ext4 -O project,quota failed: {}",
            String::from_utf8_lossy(&mkfs.stderr)
        );

        let mnt_out = Command::new("/usr/bin/mount")
            .args(["-o", "loop,rw,prjquota"])
            .arg(&fs_img)
            .arg(&backing_mnt)
            .output()
            .expect("mount -o loop,rw,prjquota");
        assert!(
            mnt_out.status.success(),
            "mount -o loop,rw,prjquota failed: {}",
            String::from_utf8_lossy(&mnt_out.stderr)
        );

        // Guard ensuring backing mount is always unmounted even on assertion failure
        struct UnmountGuard(PathBuf);
        impl Drop for UnmountGuard {
            fn drop(&mut self) {
                let _ = unmount_path(&self.0);
            }
        }
        let _mnt_guard = UnmountGuard(backing_mnt.clone());

        let journal =
            Arc::new(NodeOperationalJournal::open(&root.join("ov-journal.sqlite")).expect("journal"));
        let overlay = OverlayFsBackend::new(
            root.join("overlay-root"),
            journal.clone(),
            QuotaBackingMode::XfsProjectQuota {
                backing_mount: backing_mnt.clone(),
            },
        )
        .expect("OverlayFsBackend::new(XfsProjectQuota)");

        let image = build_large_repo_image(root, 4);
        let mut spec = CapsuleSpec::minimal_for_test("karyon/prjquota:1");
        spec.resources.disk_quota_mb = 6; // Hard 6 MiB kernel project quota!

        let branch = overlay
            .prepare_root(&CapsuleId::new("ov_prj_6m"), &spec, &image)
            .await
            .expect("prepare_root with kernel prjquota");

        // Verify kernel FS_XFLAG_PROJINHERIT + non-zero projid on upper_dir!
        let (projid, inherit) = get_path_project_id(&branch.upper_dir).expect("get_path_project_id");
        eprintln!("[PRJQUOTA] upper_dir={} projid={projid} inherit={inherit}", branch.upper_dir.display());
        assert!(projid >= 10_000, "expected projid >= 10000, got {projid}");
        assert!(inherit, "FS_XFLAG_PROJINHERIT MUST be set on upper_dir!");

        drop(overlay);
        let overlay = OverlayFsBackend::new(root.join("overlay-root"), journal,
            QuotaBackingMode::XfsProjectQuota { backing_mount: backing_mnt.clone() }).unwrap();
        let branch = overlay.recover_branch(&branch).await.unwrap();

        // Write across /workspace, /home/agent, and /tmp inside merged OverlayFS -> MUST hit EDQUOT/ENOSPC!
        let chunk = vec![0x55u8; 1024 * 1024]; // 1 MiB
        let mut hit_quota_err = false;
        let write_paths = [
            branch.workspace_dir.join("w1.bin"),
            branch.home_dir.join("h1.bin"),
            branch.merged_root.join("tmp/t1.bin"),
        ];
        'outer: for p in &write_paths {
            if let Some(parent) = p.parent() {
                fs::create_dir_all(parent).expect("mkdir");
            }
            let mut f = match File::create(p) {
                Ok(f) => f,
                Err(e)
                    if matches!(
                        e.raw_os_error(),
                        Some(libc::EDQUOT) | Some(libc::ENOSPC)
                    ) =>
                {
                    hit_quota_err = true;
                    break;
                }
                Err(e) => panic!("unexpected create error: {e}"),
            };
            for _ in 0..4 {
                if let Err(e) = f.write_all(&chunk).and_then(|_| f.sync_data()) {
                    if matches!(
                        e.raw_os_error(),
                        Some(libc::EDQUOT) | Some(libc::ENOSPC)
                    ) {
                        hit_quota_err = true;
                        break 'outer;
                    }
                    panic!("unexpected write error: {e}");
                }
            }
        }
        assert!(
            hit_quota_err,
            "writing 12 MiB into 6 MiB prjquota OverlayFS Capsule MUST fail with EDQUOT/ENOSPC!"
        );

        // Verify native single-seal `branch_many_quiesced(4)` under XfsProjectQuota gives each child its own projid!
        let child_ids: Vec<CapsuleId> = (0..4)
            .map(|i| CapsuleId::new(format!("ov_prj_child_{i}")))
            .collect();
        let many = overlay
            .branch_many_quiesced(
                &ForkKey::new(Namespace::new("ov"), "prj-fm-4"),
                &branch,
                &child_ids,
                &dummy_checkpoint(1),
            )
            .await
            .expect("overlay prjquota branch_many(4)");
        assert_eq!(many.child_branches.len(), 4);
        let mut seen_projids = std::collections::HashSet::new();
        seen_projids.insert(projid);
        assert!(seen_projids.insert(get_path_project_id(&many.parent_branch.upper_dir).unwrap().0));
        for cb in &many.child_branches {
            let (cid_proj, cid_inh) = get_path_project_id(&cb.upper_dir).expect("child projid");
            assert!(cid_inh);
            assert!(seen_projids.insert(cid_proj), "duplicate projid {cid_proj}!");
            overlay.release_branch(cb).await.expect("release child");
        }
        overlay
            .release_branch(&many.parent_branch)
            .await
            .expect("release parent");
    }

    #[tokio::test]
    async fn offline_cas_image_store_resolves_imported_archive_across_restart() {
        let tmp = tempfile::tempdir_in("/var/tmp").expect("tempdir");
        let archive = tmp.path().join("offline-agent.tar");
        let mut env = BTreeMap::new();
        env.insert("PATH".into(), "/usr/bin:/bin".into());
        let digest = karyon_oci::write_sample_docker_archive(
            &archive,
            &[vec![("workspace/offline.txt", b"airgap-ok".as_slice())]],
            &env,
            Some("/workspace"),
        )
        .expect("write docker archive");

        let cas_dir = tmp.path().join("cas");
        {
            let store1 = CasImageStore::new_with_mode(
                cas_dir.clone(),
                64 * 1024 * 1024,
                vec![],
                Arc::new(CountingFakeRegistry::empty()),
                WhiteoutMode::SidecarForTest,
            )
            .expect("open cas 1");
            let imported = store1
                .import_docker_archive_as(&archive, Some("airgap/agent:v1"))
                .await
                .expect("offline import");
            assert_eq!(imported.manifest_digest, digest);
        }

        // Reopen completely fresh CasImageStore with EMPTY offline registry (zero HTTP reachability!)
        let store2 = CasImageStore::new_with_mode(
            cas_dir,
            64 * 1024 * 1024,
            vec![],
            Arc::new(CountingFakeRegistry::empty()),
            WhiteoutMode::SidecarForTest,
        )
        .expect("open cas 2");
        let by_ref = store2
            .prepare_image("airgap/agent:v1")
            .await
            .expect("prepare_image by ref MUST work offline after restart");
        let by_digest = store2
            .prepare_image(&digest)
            .await
            .expect("prepare_image by digest MUST work offline after restart");
        assert_eq!(by_ref.manifest_digest, digest);
        assert_eq!(by_digest.manifest_digest, digest);
        assert_eq!(
            fs::read(by_ref.lower_dirs_top_first[0].join("workspace/offline.txt")).unwrap(),
            b"airgap-ok"
        );
    }
}
