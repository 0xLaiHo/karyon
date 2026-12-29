#![cfg(target_os = "linux")]

use karyon_oci::PreparedImage;
use karyon_schema::{
    BudgetPoolId, CapsuleId, CapsuleLifecycle, CapsuleSpec, DriverCheckpoint, Epoch, ForkKey,
    Namespace,
};
use karyon_substrate::linux::{is_mount_point, unmount_path};
use karyon_substrate::{
    JournalCapsuleRecord, NodeOperationalJournal, OverlayFsBackend, QuotaBackingMode,
    StorageBackend,
};
use std::{fs, os::unix::fs::PermissionsExt, path::Path, sync::Arc};

fn mode(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

#[tokio::test]
#[ignore = "requires Linux 6.8+ lowerdir+, native ext4/XFS and CAP_SYS_ADMIN"]
async fn deep_overlay_preserves_lower_order_and_recovers_beyond_one_page() {
    let dir = tempfile::tempdir_in("/var/tmp").unwrap();
    let storage = OverlayFsBackend::new(
        dir.path().join("node"),
        Arc::new(NodeOperationalJournal::open(&dir.path().join("node.sqlite")).unwrap()),
        QuotaBackingMode::DirectoryTracked,
    )
    .unwrap();
    const LAYERS: usize = 60;
    let lowers: Vec<_> = (0..LAYERS)
        .map(|i| {
            let path = dir
                .path()
                .join(format!("layer {i:02},part:{}", "x".repeat(64)));
            fs::create_dir(&path).unwrap();
            path
        })
        .collect();
    let joined_len = "lowerdir=".len()
        + lowers.iter().map(|p| p.as_os_str().len()).sum::<usize>()
        + (LAYERS - 1);
    assert!(joined_len > 4500);
    fs::write(lowers[0].join("shared"), "top").unwrap();
    fs::write(lowers[LAYERS - 1].join("shared"), "bottom").unwrap();
    fs::write(lowers[LAYERS - 1].join("bottom-only"), "last layer").unwrap();

    let image = PreparedImage {
        manifest_digest: "deep-overlay".into(),
        layer_digests: vec![],
        lower_dirs_top_first: lowers,
        image_env: Default::default(),
        working_dir: None,
    };
    let branch = storage
        .prepare_root(
            &CapsuleId::new("deep"),
            &CapsuleSpec::minimal_for_test("pinned"),
            &image,
        )
        .await
        .unwrap();
    let shared = fs::read_to_string(branch.merged_root.join("shared"));
    let bottom = fs::read_to_string(branch.merged_root.join("bottom-only"));
    // Exercise matches_layers against the live mount, including a mismatch past byte 4096.
    let mut reordered = branch.clone();
    reordered.lower_dirs_top_first.swap(LAYERS - 2, LAYERS - 1);
    let mismatch = storage.recover_branch(&reordered).await;
    let recovered = storage.recover_branch(&branch).await;
    unmount_path(&branch.merged_root).unwrap();
    assert!(!is_mount_point(&branch.merged_root));

    assert_eq!(shared.unwrap(), "top");
    assert_eq!(bottom.unwrap(), "last layer");
    assert!(mismatch.is_err());
    let options = recovered.unwrap().effective_mount_options;
    assert_eq!(options, branch.effective_mount_options);
    assert!(options.len() > 4500);
    // OverlayFS omits index when it equals the module default.
    match options.split(',').find_map(|o| o.strip_prefix("index=")) {
        Some(value) => assert_eq!(value, "off"),
        None => {
            let default = fs::read_to_string("/sys/module/overlay/parameters/index").unwrap();
            assert!(matches!(default.trim(), "N" | "0"));
        }
    }
}

#[tokio::test]
#[ignore = "requires a native filesystem and CAP_SYS_ADMIN for real OverlayFS mounts"]
async fn reopen_latest_branch_and_undo_interrupted_storage_cut() {
    let dir = tempfile::tempdir_in("/var/tmp").unwrap();
    let db = dir.path().join("node.sqlite");
    let root = dir.path().join("node");
    let open = || {
        let journal = Arc::new(NodeOperationalJournal::open(&db).unwrap());
        (
            OverlayFsBackend::new(
                root.clone(),
                journal.clone(),
                QuotaBackingMode::DirectoryTracked,
            )
            .unwrap(),
            journal,
        )
    };
    let (storage, journal) = open();
    let spec = CapsuleSpec::minimal_for_test("pinned");
    let parent_id = CapsuleId::new("parent");
    let child_id = CapsuleId::new("child");
    let image = PreparedImage {
        manifest_digest: "test".into(),
        layer_digests: vec![],
        lower_dirs_top_first: vec![],
        image_env: Default::default(),
        working_dir: None,
    };
    let initial = storage
        .prepare_root(&parent_id, &spec, &image)
        .await
        .unwrap();
    assert_eq!(mode(&initial.merged_root), 0o755);
    assert_eq!(mode(&initial.merged_root.join("home")), 0o755);
    journal
        .upsert_capsule(&JournalCapsuleRecord {
            capsule_id: parent_id.clone(),
            namespace: Namespace::new("test"),
            epoch: Epoch(1),
            budget_pool_id: BudgetPoolId::new("pool"),
            lifecycle: CapsuleLifecycle::Ready,
            branch: initial.clone(),
            last_checkpoint: None,
        })
        .unwrap();
    let checkpoint = DriverCheckpoint {
        driver_name: "exec".into(),
        driver_version: "1".into(),
        binary_version: "1".into(),
        session_format_version: "1".into(),
        session_id: None,
        turn_seq: 0,
        workspace_digest: "cut".into(),
        checkpoint_path: None,
        sessionless: true,
        saved_at_ms: 1,
    };
    fs::write(initial.workspace_dir.join("state"), "before cut").unwrap();
    let cut = storage
        .branch_quiesced(
            &ForkKey::new(Namespace::new("test"), "one"),
            &initial,
            &child_id,
            &checkpoint,
        )
        .await
        .unwrap();
    fs::write(
        cut.parent_branch.workspace_dir.join("state"),
        "latest parent",
    )
    .unwrap();
    fs::write(cut.child_branch.workspace_dir.join("state"), "latest child").unwrap();
    assert_eq!(mode(&cut.parent_branch.merged_root), 0o755);
    assert_eq!(mode(&cut.child_branch.merged_root), 0o755);
    let witness = journal.load_capsules().unwrap().remove(0).branch;
    assert_eq!(witness, cut.parent_branch);
    assert!(storage.recover_branch(&initial).await.is_err());
    // Roll back the logical transaction after all physical mounts have switched, then
    // throw away this backend. No Node compensation code runs before the fresh open.
    let fault = rusqlite::Connection::open(&db).unwrap();
    fault.execute_batch("CREATE TRIGGER interrupted BEFORE INSERT ON generations BEGIN SELECT RAISE(ABORT,'cut interrupted'); END;").unwrap();
    let unfinished = CapsuleId::new("unfinished");
    assert!(
        storage
            .branch_quiesced(
                &ForkKey::new(Namespace::new("test"), "two"),
                &witness,
                &unfinished,
                &checkpoint
            )
            .await
            .is_err()
    );
    drop(storage);
    drop(journal);
    drop(fault);
    let (storage, journal) = open();
    let parent = storage
        .recover_branch(&journal.load_capsules().unwrap().remove(0).branch)
        .await
        .unwrap();
    assert_eq!(parent.generation_id, witness.generation_id);
    assert_eq!(
        fs::read_to_string(parent.workspace_dir.join("state")).unwrap(),
        "latest parent"
    );
    assert!(!is_mount_point(&root.join("branches/unfinished/merged")));
    assert!(storage.recover_branch(&parent).await.is_ok());

    // A stored mode may also be intentional. Reopening a generation preserves it.
    fs::set_permissions(&cut.child_branch.merged_root, fs::Permissions::from_mode(0o700)).unwrap();
    unmount_path(&cut.child_branch.merged_root).unwrap();
    let child = storage.recover_branch(&cut.child_branch).await.unwrap();
    assert_eq!(mode(&child.merged_root), 0o700);
    assert_eq!(
        fs::read_to_string(child.workspace_dir.join("state")).unwrap(),
        "latest child"
    );
    unmount_path(&child.merged_root).unwrap();
    fs::rename(&child.upper_dir, dir.path().join("missing-upper")).unwrap();
    assert!(storage.recover_branch(&child).await.is_err());
    assert!(!child.upper_dir.exists());
    unmount_path(&parent.merged_root).unwrap();
}
