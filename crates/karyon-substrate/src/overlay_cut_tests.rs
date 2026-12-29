use super::*;

#[test]
fn cut_intent_and_committed_parent_never_describe_different_transactions() {
    let temp = tempfile::tempdir().unwrap();
    let db = temp.path().join("node.sqlite");
    let reopened = || NodeOperationalJournal::open(&db).unwrap();
    let parent = CapsuleId::new("parent");
    let mount = temp.path().join("merged");
    let initial = BranchStorageInfo {
        capsule_id: parent.clone(),
        generation_id: "before".into(),
        family_baseline_id: "baseline".into(),
        family_baseline_path: temp.path().join("baseline"),
        lower_dirs_top_first: vec![],
        upper_dir: temp.path().join("before/upper"),
        work_dir: temp.path().join("before/work"),
        merged_root: mount.clone(),
        workspace_dir: mount.join("workspace"),
        home_dir: mount.join("home/agent"),
        effective_mount_options: "rw".into(),
        readonly_mounts: vec![],
        quota_volume_path: None,
        ancestor_generation_ids: vec![],
        disk_quota_mb: 1,
        dm_thin_id: None,
        dm_device_name: None,
    };
    let journal = reopened();
    journal
        .record_root_prepared(
            &parent,
            "baseline",
            &initial.family_baseline_path,
            "before",
            temp.path(),
            &mount,
            "rw",
        )
        .unwrap();
    journal
        .upsert_capsule(&JournalCapsuleRecord {
            capsule_id: parent.clone(),
            namespace: Namespace::new("test"),
            epoch: Epoch(7),
            budget_pool_id: BudgetPoolId::new("pool"),
            lifecycle: CapsuleLifecycle::Ready,
            branch: initial.clone(),
            last_checkpoint: None,
        })
        .unwrap();
    let child = CapsuleId::new("child");
    journal
        .begin_overlay_cut(
            &parent,
            &PendingOverlayCut {
                sealed_generation: "before".into(),
                next_generation: "after".into(),
                children: vec![(child.clone(), "child-gen".into())],
            },
        )
        .unwrap();
    drop(journal);

    let journal = reopened();
    let mut next = initial.clone();
    next.generation_id = "after".into();
    next.upper_dir = temp.path().join("after/upper");
    next.work_dir = temp.path().join("after/work");
    next.lower_dirs_top_first.push(initial.upper_dir.clone());
    let children = vec![(
        child,
        "child-gen".to_owned(),
        temp.path().join("child-gen"),
        temp.path().join("child"),
        "rw".to_owned(),
    )];
    let commit = |sealed: &str| {
        journal.commit_overlay_generations(
            &parent,
            sealed,
            "baseline",
            &[],
            Some(("after", temp.path(), &mount, "rw")),
            &children,
            Some(&next),
        )
    };
    assert!(commit("missing").is_err());
    assert_eq!(journal.load_capsules().unwrap()[0].branch, initial);
    assert_eq!(
        journal
            .pending_overlay_cut(&parent)
            .unwrap()
            .unwrap()
            .sealed_generation,
        "before"
    );
    commit("before").unwrap();
    drop(journal);
    let journal = reopened();
    assert!(journal.pending_overlay_cut(&parent).unwrap().is_none());
    assert_eq!(journal.load_capsules().unwrap()[0].branch, next);
    assert_eq!(
        journal
            .get_generation("child-gen")
            .unwrap()
            .unwrap()
            .local_ref_count,
        1
    );
}
